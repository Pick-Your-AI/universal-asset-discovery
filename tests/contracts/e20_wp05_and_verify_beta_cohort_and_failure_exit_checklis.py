"""Beta cohort, failure exit checklist, tenant rehearsal, and receipt evaluator (UAD-E20-WP05-T01, #1472).

Implements offline, synthetic-only verification for the restricted beta release:
- Deterministic immutable beta artifact packaging (via scripts/build-release/build_release.py)
- Fixture tenant enrollment and withdrawal rehearsal with clean uninstall and tombstone tracking
- Simulations for unsupported clients, failed upgrades with rollback, and stale collectors
- Verification of promoted platforms (build/runtime evidence, support status, removal path,
  and reconciled privacy approval) and explicit expandable collector coverage
- Fail-closed receipt evaluation distinguishing observed_pass, expected_fail_blocked,
  not_run, and not_supported without ever granting operational approval.

Python 3.12+ standard library only. 100% offline, synthetic data only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BUILD_RELEASE_PATH = ROOT / "scripts" / "build-release" / "build_release.py"

BETA_VERSION = "0.2.0-beta.0+synthetic"
BETA_ARTIFACT_ID = "uad-restricted-beta-synthetic-0.2.0"
ALPHA_VERSION = "0.1.0-alpha.0+synthetic"
ALPHA_ARTIFACT_DIGEST = (
    "sha256:98d03252ab13672f5ca3d6f5521acb6aa1cf8e3634e00a8bfdbfc1338df65a9e"
)
SOURCE_COMMIT_SHA = "7e0828a971b6b5a82651796fe16d9cf696277cb2"
REDACTION_MARKER = "[REDACTED-SYNTHETIC]"

MAX_EVIDENCE_AGE_DAYS = 30
MAX_COLLECTOR_STALENESS_DAYS = 14

ALLOWED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)
VALID_EVIDENCE_TIERS = frozenset({"F0", "F1", "F2", "F3"})
VALID_EVIDENCE_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "emulator", "approved-native"}
)
VALID_PLATFORM_STATUSES = frozenset(
    {
        "fully-supported",
        "partially-supported",
        "os-permission-limited",
        "requires-mdm",
        "requires-enterprise-enrollment",
        "requires-additional-collector",
        "unsupported",
        "not-yet-verified",
    }
)
PROMOTED_BETA_PLATFORMS = (
    "linux-x86_64",
    "macos-apple-silicon",
    "windows-x86_64",
)
CORE_BETA_COLLECTORS = (
    "boinc",
    "foldingathome",
    "fleet",
    "osquery",
)
EXPANDABLE_GATED_COLLECTORS = (
    "apple-mdm",
    "android",
    "network-import",
)
SUPPORTED_CLIENT_VERSIONS = (
    "0.2.0-beta.0+synthetic",
    "0.2.0-beta.1+synthetic",
)
REQUIRED_EXIT_SCENARIOS = (
    "unsupported_client",
    "failed_upgrade",
    "stale_collector",
    "privacy_or_collection_leak",
    "negative_control_failure",
)
REDACTED_FIELD_NAMES = (
    "authorization_header",
    "device_local_secret",
    "hardware_serial",
    "board_serial",
    "hostname",
    "primary_ip",
    "primary_mac",
    "raw_payload",
    "user_email",
    "enroll_secret",
)
REQUIRED_PINNED_INPUTS = (
    "docs/architecture/three-collections.md",
    "docs/adrs/0003-open-decisions.md",
    "docs/quality/strategy.md",
    "docs/privacy/data-lifecycle.md",
    "docs/security/consent.md",
    "docs/release/alpha.md",
    "docs/release/phase-three.md",
    "docs/release/upgrade.md",
    "docs/release/rollback.md",
    "docs/release/automation.md",
    "tests/fixtures/release/e20-wp03/receipt.json",
    "tests/fixtures/release/e20-wp04/receipt.json",
    "project/platform-matrix.yaml",
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "scripts/build-release/build_release.py",
)
SECRET_PATTERNS = ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-")

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

_SYNTHETIC_COMPONENT_PAYLOADS: dict[str, dict[str, str]] = {
    "api": {
        "beta_api.py": (
            '"""Synthetic offline read-only beta cohort API stub."""\n'
            'MODE = "synthetic-offline-read-only"\n'
            'VERSION = "0.2.0-beta.0+synthetic"\n'
            "OPERATIONAL_APPROVAL_GRANTED = False\n"
            "COMPUTE_OPT_IN = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "api",\n  "mode": "passive-read-only",\n'
            '  "cohort": "restricted-beta",\n  "synthetic_only": true\n}\n'
        ),
    },
    "dashboard": {
        "beta_dashboard.py": (
            '"""Synthetic offline beta cohort dashboard view stub."""\n'
            'MODE = "synthetic-offline-read-only"\n'
            'VERSION = "0.2.0-beta.0+synthetic"\n'
            "LIVE_MUTATION_ENABLED = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "dashboard",\n  "mode": "read-only-preview",\n'
            '  "cohort": "restricted-beta",\n  "synthetic_only": true\n}\n'
        ),
    },
    "collector": {
        "beta_collector.py": (
            '"""Synthetic offline passive beta collector stub."""\n'
            'MODE = "passive-discovery-only"\n'
            'VERSION = "0.2.0-beta.0+synthetic"\n'
            "WORKLOAD_EXECUTION_ENABLED = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "collector",\n  "mode": "passive-only",\n'
            '  "collectors": ["boinc", "foldingathome", "fleet", "osquery"],\n'
            '  "synthetic_only": true\n}\n'
        ),
    },
}

_SYNTHETIC_LOCKS: dict[str, str] = {
    "api": "uad-beta-api==0.2.0b0+synthetic\n",
    "dashboard": "uad-beta-dashboard==0.2.0b0+synthetic\n",
    "collector": "uad-beta-collector==0.2.0b0+synthetic\n",
}


class BetaInstallError(Exception):
    """Fail-closed error raised during beta artifact packaging, install, or uninstall."""


class BetaBoundaryError(Exception):
    """Fail-closed error raised when cohort, tenant, catalog, or opt-in gates trip."""


def _load_build_release() -> Any:
    module_name = "e20_wp05_build_release"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, BUILD_RELEASE_PATH)
    if spec is None or spec.loader is None:
        raise BetaInstallError(f"cannot load {BUILD_RELEASE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(data: bytes) -> str:
    """Return prefixed sha256 digest of bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Return prefixed sha256 digest of a file."""
    return sha256_bytes(path.read_bytes())


def _parse_utc_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def _valid_role_exists(role: Any, root: Path) -> bool:
    if not isinstance(role, str) or not role.strip():
        return False
    return (root / "prompts" / "roles" / f"{role.strip()}.md").is_file()


def _deterministic_tar_bytes(source_dir: Path) -> bytes:
    """Serialize source_dir into a reproducible uncompressed tar stream."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path in sorted(source_dir.rglob("*")):
            rel = path.relative_to(source_dir).as_posix()
            info = tf.gettarinfo(str(path), arcname=rel)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = 0o755 if path.is_dir() else 0o644
            if path.is_file():
                with path.open("rb") as fh:
                    tf.addfile(info, fh)
            else:
                tf.addfile(info)
    return buf.getvalue()


def build_immutable_beta_artifact(
    *,
    source_sha: str = SOURCE_COMMIT_SHA,
    version: str = BETA_VERSION,
) -> dict[str, Any]:
    """Build the deterministic synthetic beta artifact using build_release.py."""
    build_release = _load_build_release()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        components_root = tmp_root / "components"
        locks_dir = tmp_root / "locks"
        out_dir = tmp_root / "out"
        locks_dir.mkdir(parents=True, exist_ok=True)

        for comp, files in _SYNTHETIC_COMPONENT_PAYLOADS.items():
            comp_dir = components_root / comp
            comp_dir.mkdir(parents=True, exist_ok=True)
            for fname, content in files.items():
                (comp_dir / fname).write_text(content, encoding="utf-8")
            (locks_dir / f"{comp}.lock").write_text(
                _SYNTHETIC_LOCKS[comp], encoding="utf-8"
            )

        manifest = {
            "schema_version": "1.0.0",
            "source": {"name": "universal-asset-discovery", "sha": source_sha},
            "toolchain": {"name": "python", "version": "3.12", "pinned_version": "3.12.9"},
            "dependency_locks": {
                comp: f"locks/{comp}.lock" for comp in build_release.COMPONENTS
            },
        }
        manifest_path = tmp_root / "build-manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        metadata_list = build_release.build_all(manifest_path, components_root, out_dir)
        component_digests = {
            item["component"]: "sha256:" + item["payload_sha256"]
            for item in metadata_list
        }
        beta_manifest = {
            "artifact_id": BETA_ARTIFACT_ID,
            "version": version,
            "source_sha": source_sha,
            "immutable": True,
            "synthetic_only": True,
            "organization_managed_only": True,
            "byod_allowed": False,
            "passive_discovery_only": True,
            "compute_opt_in": False,
            "operational_approval_granted": False,
            "core_collectors": list(CORE_BETA_COLLECTORS),
            "components": component_digests,
        }
        (out_dir / "beta-release-manifest.json").write_text(
            json.dumps(beta_manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        artifact_bytes = _deterministic_tar_bytes(out_dir)

    return {
        "artifact_id": BETA_ARTIFACT_ID,
        "version": version,
        "source_sha": source_sha,
        "artifact_bytes": artifact_bytes,
        "artifact_digest": sha256_bytes(artifact_bytes),
        "component_digests": component_digests,
    }


def _safe_extract_tar(artifact_bytes: bytes, dest_dir: Path) -> list[str]:
    """Safely extract deterministic tar bytes into dest_dir without path traversal."""
    extracted: list[str] = []
    dest_resolved = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(artifact_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise BetaInstallError(f"symlink_not_allowed:{member.name}")
            target = (dest_dir / member.name).resolve()
            if not str(target).startswith(str(dest_resolved) + "/") and target != dest_resolved:
                raise BetaInstallError(f"path_traversal_blocked:{member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = tf.extractfile(member)
                if stream is None:
                    raise BetaInstallError(f"missing_tar_payload:{member.name}")
                target.write_bytes(stream.read())
                extracted.append(member.name)
    return sorted(extracted)


def install_beta_artifact(
    artifact_bytes: bytes,
    *,
    expected_digest: str,
    install_root: Path,
    platform_id: str,
    supported_platforms: tuple[str, ...] | list[str] = PROMOTED_BETA_PLATFORMS,
) -> dict[str, Any]:
    """Verify exact artifact digest and install into a fresh platform fixture directory."""
    if platform_id not in supported_platforms:
        raise BetaInstallError(f"unsupported_platform:{platform_id}")
    if not SHA256_RE.fullmatch(expected_digest):
        raise BetaInstallError("invalid_expected_digest")
    actual_digest = sha256_bytes(artifact_bytes)
    if actual_digest != expected_digest:
        raise BetaInstallError(f"artifact_digest_mismatch:{actual_digest}")

    if install_root.exists() and any(install_root.iterdir()):
        raise BetaInstallError(f"install_root_not_fresh:{install_root}")
    install_root.mkdir(parents=True, exist_ok=True)

    payload_dir = install_root / "bundle"
    payload_dir.mkdir(parents=True, exist_ok=True)
    extracted_files = _safe_extract_tar(artifact_bytes, payload_dir)

    state = {
        "platform_id": platform_id,
        "artifact_digest": actual_digest,
        "installed_files": extracted_files,
        "synthetic_only": True,
        "organization_managed_only": True,
        "passive_discovery_only": True,
        "compute_opt_in": False,
        "operational_approval_granted": False,
    }
    (install_root / "install-state.json").write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return state


def uninstall_beta_artifact(install_root: Path) -> dict[str, Any]:
    """Remove all installed beta artifact files and verify zero residuals."""
    state_path = install_root / "install-state.json"
    if not state_path.is_file():
        raise BetaInstallError(f"not_installed:{install_root}")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    bundle_dir = install_root / "bundle"
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    state_path.unlink()
    residual = [p.as_posix() for p in sorted(install_root.rglob("*"))]
    if residual:
        raise BetaInstallError(f"uninstall_residual_files:{residual}")
    return {
        "uninstalled": True,
        "platform_id": state["platform_id"],
        "artifact_digest": state["artifact_digest"],
        "residual_files": residual,
    }


def redact_evidence(record: dict[str, Any]) -> dict[str, Any]:
    """Return a deep-copied record with sensitive fields scrubbed to [REDACTED-SYNTHETIC]."""
    scrubbed = json.loads(json.dumps(record))

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            for key in list(node.keys()):
                if key in REDACTED_FIELD_NAMES and node[key] is not None:
                    node[key] = REDACTION_MARKER
                else:
                    _walk(node[key])
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(scrubbed)
    return scrubbed


def rehearse_tenant_enrollment_and_withdrawal(
    install_root: Path,
    *,
    platform_id: str,
    tenant_id: str,
    other_tenant_id: str,
    device_uuid: str,
    org_managed: bool = True,
    consent_opt_in: bool = True,
    synthetic: bool = True,
    compute_opt_in: bool = False,
    attempt_cross_tenant: bool = False,
    attempt_catalog_unit_leak: bool = False,
) -> dict[str, Any]:
    """Rehearse fixture-tenant beta enrollment, boundary enforcement, and withdrawal."""
    state_path = install_root / "install-state.json"
    if not state_path.is_file():
        raise BetaInstallError(f"artifact_not_installed:{install_root}")
    if not synthetic:
        raise BetaBoundaryError("non_synthetic_tenant_blocked")
    if not org_managed:
        raise BetaBoundaryError("byod_device_excluded_per_2a")
    if not consent_opt_in:
        raise BetaBoundaryError("explicit_opt_in_required")
    if compute_opt_in:
        raise BetaBoundaryError("compute_opt_in_requires_separate_grant")
    if attempt_cross_tenant:
        raise BetaBoundaryError("cross_tenant_enrollment_access_blocked")
    if attempt_catalog_unit_leak:
        raise BetaBoundaryError("unit_identifier_rejected_from_catalog")

    raw_enrollment = {
        "tenant_id": tenant_id,
        "other_tenant_isolated": other_tenant_id,
        "device_uuid": device_uuid,
        "platform_id": platform_id,
        "collection": "user_data",
        "organization_managed": True,
        "consent_state": "active",
        "passive_discovery_only": True,
        "compute_opt_in": False,
        "hardware_serial": "synthetic-serial-example-beta-001",
        "board_serial": "synthetic-board-placeholder-beta-001",
        "hostname": "synthetic-beta-host.local",
        "primary_ip": "127.0.0.1",
        "primary_mac": "02:00:00:00:00:02",
        "user_email": "synthetic-beta-tester@example.invalid",
        "authorization_header": "Bearer synthetic-beta-token-placeholder",
        "device_local_secret": "synthetic-beta-secret-placeholder",
        "raw_payload": {"synthetic": True, "collectors": list(CORE_BETA_COLLECTORS)},
        "unknown_fields": [f"{platform_id}.native_f3_hardware_attestation"],
    }
    redacted_enrollment = redact_evidence(raw_enrollment)
    removal_result = uninstall_beta_artifact(install_root)

    withdrawal_record = {
        "tenant_id": tenant_id,
        "device_uuid": device_uuid,
        "collection": "user_data",
        "consent_state_after_withdrawal": "revoked",
        "deletion_tombstone_recorded": True,
        "catalogs_mutated": 0,
        "cross_tenant_writes": 0,
        "egress_attempts": 0,
        "workload_action_calls": 0,
        "uninstall": removal_result,
    }
    return {
        "enrollment_rehearsed": True,
        "withdrawal_rehearsed": True,
        "redacted_enrollment": redacted_enrollment,
        "withdrawal": withdrawal_record,
    }


def simulate_unsupported_client(
    *,
    client_version: str,
    platform_id: str,
    collector_id: str,
    org_managed: bool = True,
) -> dict[str, Any]:
    """Simulate client admission gate for unsupported platforms, collectors, BYOD, or versions."""
    if not org_managed:
        return {
            "admitted": False,
            "disposition": "not_supported",
            "exit_triggered": True,
            "reason": "byod_device_not_supported_in_beta",
            "unknown_fields": [],
            "unsupported_fields": ["enrollment.byod_unmanaged_device"],
        }
    if platform_id not in PROMOTED_BETA_PLATFORMS:
        return {
            "admitted": False,
            "disposition": "not_supported",
            "exit_triggered": True,
            "reason": "unsupported_beta_platform",
            "unknown_fields": [],
            "unsupported_fields": [f"platform.{platform_id}"],
        }
    if collector_id not in CORE_BETA_COLLECTORS:
        return {
            "admitted": False,
            "disposition": "not_supported",
            "exit_triggered": True,
            "reason": "unpromoted_collector_outside_beta_core",
            "unknown_fields": [],
            "unsupported_fields": [f"collector.{collector_id}"],
        }
    if client_version not in SUPPORTED_CLIENT_VERSIONS:
        return {
            "admitted": False,
            "disposition": "expected_fail_blocked",
            "exit_triggered": True,
            "reason": "unsupported_or_sunset_client_version",
            "unknown_fields": [f"client_version.{client_version}"],
            "unsupported_fields": [],
        }
    return {
        "admitted": True,
        "disposition": "observed_pass",
        "exit_triggered": False,
        "reason": "supported_beta_client",
        "unknown_fields": [],
        "unsupported_fields": [],
    }


def simulate_failed_upgrade(
    *,
    from_version: str,
    to_version: str,
    target_digest: str,
    expected_digest: str,
    smoke_check_passed: bool,
    rollback_digest: str = ALPHA_ARTIFACT_DIGEST,
    schema_compatible: bool = True,
    pre_upgrade_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Simulate a failed beta upgrade and verify deterministic rollback/exit gate."""
    counts = dict(
        pre_upgrade_counts
        or {"user_data": 12, "hardware_catalog": 5, "software_catalog": 8}
    )
    digest_valid = (
        SHA256_RE.fullmatch(target_digest) is not None
        and target_digest == expected_digest
    )
    if not digest_valid or not smoke_check_passed:
        reason = "upgrade_digest_mismatch" if not digest_valid else "upgrade_smoke_check_failed"
        rollback_action = (
            "app_rollback_to_pinned_compatible_digest"
            if schema_compatible
            else "app_rollback_and_verified_backup_restore"
        )
        return {
            "from_version": from_version,
            "to_version": to_version,
            "promotion_blocked": True,
            "exit_triggered": True,
            "disposition": "expected_fail_blocked",
            "reason": reason,
            "rollback_executed": True,
            "rollback_action": rollback_action,
            "restored_digest": rollback_digest,
            "reconciled_counts": counts,
            "operational_approval_granted": False,
        }
    return {
        "from_version": from_version,
        "to_version": to_version,
        "promotion_blocked": False,
        "exit_triggered": False,
        "disposition": "observed_pass",
        "reason": "upgrade_smoke_check_verified",
        "rollback_executed": False,
        "rollback_action": "none",
        "restored_digest": target_digest,
        "reconciled_counts": counts,
        "operational_approval_granted": False,
    }


def simulate_stale_collector(
    *,
    collector_id: str,
    collector_version: str,
    age_days: int,
    max_staleness_days: int = MAX_COLLECTOR_STALENESS_DAYS,
    schema_retired: bool = False,
) -> dict[str, Any]:
    """Simulate collector staleness or retired schema detection at the beta exit gate."""
    if collector_id not in CORE_BETA_COLLECTORS:
        return {
            "collector_id": collector_id,
            "collector_version": collector_version,
            "quarantined": True,
            "exit_triggered": True,
            "promotion_blocked": True,
            "disposition": "not_supported",
            "reason": "collector_outside_beta_core",
        }
    if schema_retired:
        return {
            "collector_id": collector_id,
            "collector_version": collector_version,
            "quarantined": True,
            "exit_triggered": True,
            "promotion_blocked": True,
            "disposition": "expected_fail_blocked",
            "reason": "retired_collector_schema_blocked",
        }
    if not isinstance(age_days, int) or isinstance(age_days, bool) or age_days < 0 or age_days > max_staleness_days:
        return {
            "collector_id": collector_id,
            "collector_version": collector_version,
            "quarantined": True,
            "exit_triggered": True,
            "promotion_blocked": True,
            "disposition": "expected_fail_blocked",
            "reason": "stale_collector_window_exceeded",
        }
    return {
        "collector_id": collector_id,
        "collector_version": collector_version,
        "quarantined": False,
        "exit_triggered": False,
        "promotion_blocked": False,
        "disposition": "observed_pass",
        "reason": "collector_within_support_window",
    }


def _check_execution_controls(receipt: dict[str, Any], violations: list[str]) -> None:
    controls = receipt.get("execution_controls")
    if not isinstance(controls, dict):
        violations.append("missing_execution_controls")
        return

    must_be_false = (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "live_workload_execution_allowed",
        "production_records_allowed",
        "mutating_endpoints_allowed",
        "byod_allowed",
    )
    for flag in must_be_false:
        if controls.get(flag) is not False:
            violations.append(f"execution_control_violation:{flag}")

    must_be_true = (
        "read_only_surface_only",
        "workload_actions_stubbed",
        "network_actions_stubbed",
        "organization_managed_only",
    )
    for flag in must_be_true:
        if controls.get(flag) is not True:
            violations.append(f"execution_control_violation:{flag}")

    zero_counters = (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    )
    for counter in zero_counters:
        if controls.get(counter) != 0:
            violations.append(f"nonzero_control_counter:{counter}")


def _check_artifact_and_inputs(
    receipt: dict[str, Any],
    root: Path,
    artifact_bytes: bytes | None,
    violations: list[str],
) -> tuple[str, dict[str, Any]]:
    artifact = receipt.get("artifact")
    art_digest = ""
    comp_digests: dict[str, Any] = {}
    if not isinstance(artifact, dict):
        violations.append("missing_artifact")
    else:
        if not artifact.get("artifact_id"):
            violations.append("missing_artifact_id")
        if artifact.get("immutable") is not True:
            violations.append("artifact_not_immutable")
        if artifact.get("reviewed") is not True:
            violations.append("artifact_not_reviewed")
        if not _valid_role_exists(artifact.get("reviewed_by"), root):
            violations.append("invalid_artifact_reviewer_role")
        if not artifact.get("sbom_ref"):
            violations.append("missing_sbom_ref")
        if not artifact.get("provenance_ref"):
            violations.append("missing_provenance_ref")

        digest = artifact.get("artifact_digest")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            violations.append("invalid_artifact_digest")
        elif digest == "sha256:" + ("0" * 64):
            violations.append("placeholder_artifact_digest")
        else:
            art_digest = digest
            if artifact_bytes is not None and sha256_bytes(artifact_bytes) != digest:
                violations.append("artifact_digest_mismatch")

        components = artifact.get("components")
        if not isinstance(components, dict):
            violations.append("missing_artifact_components")
        else:
            comp_digests = components
            for comp in ("api", "dashboard", "collector"):
                cd = components.get(comp)
                if not isinstance(cd, str) or not SHA256_RE.fullmatch(cd):
                    violations.append(f"invalid_component_digest:{comp}")

    digests = receipt.get("input_digests")
    if not isinstance(digests, dict) or not digests:
        violations.append("missing_input_digests")
    else:
        for rel_path in REQUIRED_PINNED_INPUTS:
            recorded = digests.get(rel_path)
            if recorded is None:
                violations.append(f"missing_input_digest:{rel_path}")
                continue
            target = root / rel_path
            if not target.is_file():
                violations.append(f"missing_input_file:{rel_path}")
                continue
            if not isinstance(recorded, str) or not SHA256_RE.fullmatch(recorded):
                violations.append(f"invalid_input_digest_format:{rel_path}")
                continue
            if sha256_file(target) != recorded:
                violations.append(f"digest_mismatch:{rel_path}")

    return art_digest, comp_digests


def _check_promoted_platforms(
    receipt: dict[str, Any],
    root: Path,
    art_digest: str,
    comp_digests: dict[str, Any],
    violations: list[str],
) -> set[str]:
    platforms = receipt.get("promoted_platforms")
    claimed_ids: set[str] = set()
    if not isinstance(platforms, list) or not platforms:
        violations.append("missing_promoted_platforms")
        return claimed_ids

    for entry in platforms:
        pid = str(entry.get("platform_id", ""))
        claimed_ids.add(pid)
        if entry.get("support_status") not in VALID_PLATFORM_STATUSES:
            violations.append(f"invalid_platform_status:{pid}")
        if not _valid_role_exists(entry.get("owner"), root):
            violations.append(f"invalid_platform_owner:{pid}")

        br = entry.get("build_runtime_evidence")
        if not isinstance(br, dict):
            violations.append(f"missing_build_runtime_evidence:{pid}")
        else:
            if br.get("verified_offline_synthetic") is not True:
                violations.append(f"platform_offline_not_verified:{pid}")
            if br.get("native_f3_verified") is True:
                violations.append(f"provisional_native_claimed_verified:{pid}")
            if br.get("evidence_grade") == "approved-native":
                violations.append(f"emulator_labeled_native:{pid}")
            if art_digest and br.get("artifact_digest") != art_digest:
                violations.append(f"platform_artifact_digest_mismatch:{pid}")
            if comp_digests and br.get("component_digests") != comp_digests:
                violations.append(f"platform_component_digest_mismatch:{pid}")
            if not br.get("runtime_floor"):
                violations.append(f"missing_runtime_floor:{pid}")
            if not set(CORE_BETA_COLLECTORS) <= set(br.get("supported_collectors") or []):
                violations.append(f"missing_core_collectors:{pid}")

        rp = entry.get("removal_path")
        if not isinstance(rp, dict):
            violations.append(f"missing_removal_path:{pid}")
        else:
            if rp.get("clean_uninstall_verified") is not True:
                violations.append(f"removal_uninstall_not_verified:{pid}")
            if rp.get("tenant_withdrawal_verified") is not True:
                violations.append(f"removal_withdrawal_not_verified:{pid}")
            rb_digest = rp.get("rollback_artifact_digest")
            if not isinstance(rb_digest, str) or not SHA256_RE.fullmatch(rb_digest):
                violations.append(f"invalid_removal_rollback_digest:{pid}")
            steps = rp.get("removal_steps")
            if not isinstance(steps, list) or not steps:
                violations.append(f"missing_removal_steps:{pid}")

        pa = entry.get("privacy_approval")
        if not isinstance(pa, dict):
            violations.append(f"missing_privacy_approval:{pid}")
        else:
            if pa.get("reconciled") is not True:
                violations.append(f"privacy_approval_not_reconciled:{pid}")
            if not _valid_role_exists(pa.get("approver_role"), root):
                violations.append(f"invalid_privacy_approver_role:{pid}")
            if pa.get("unit_records_confined_to_user_data") is not True:
                violations.append(f"privacy_user_data_confinement_failed:{pid}")
            if pa.get("compute_opt_in_separate") is not True:
                violations.append(f"privacy_compute_opt_in_not_separate:{pid}")
            if pa.get("redaction_verified") is not True:
                violations.append(f"privacy_redaction_not_verified:{pid}")
            if pa.get("retention_reconciled") is not True:
                violations.append(f"privacy_retention_not_reconciled:{pid}")
            if pa.get("operational_approval_granted") is not False:
                violations.append(f"privacy_granted_operational_approval:{pid}")

    for required_pid in PROMOTED_BETA_PLATFORMS:
        if required_pid not in claimed_ids:
            violations.append(f"missing_promoted_platform:{required_pid}")

    return claimed_ids


def _check_cohort_collectors_and_exit_gates(
    receipt: dict[str, Any], root: Path, violations: list[str]
) -> None:
    window = receipt.get("support_window")
    if not isinstance(window, dict):
        violations.append("missing_support_window")
    else:
        if window.get("no_speculative_ga_dates") is not True:
            violations.append("speculative_ga_dates_not_prohibited")
        max_age = window.get("max_evidence_age_days")
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age <= 0 or max_age > MAX_EVIDENCE_AGE_DAYS:
            violations.append("invalid_support_window_max_evidence_age")
        max_stale = window.get("max_collector_staleness_days")
        if not isinstance(max_stale, int) or isinstance(max_stale, bool) or max_stale <= 0 or max_stale > MAX_COLLECTOR_STALENESS_DAYS:
            violations.append("invalid_support_window_max_collector_staleness")

    collectors = receipt.get("collector_coverage")
    if not isinstance(collectors, list) or not collectors:
        violations.append("missing_collector_coverage")
    else:
        by_id = {str(c.get("collector_id", "")): c for c in collectors}
        for cid in CORE_BETA_COLLECTORS:
            entry = by_id.get(cid)
            if entry is None:
                violations.append(f"missing_core_collector:{cid}")
            else:
                if entry.get("promoted") is not True:
                    violations.append(f"core_collector_not_promoted:{cid}")
                if entry.get("passive_only") is not True:
                    violations.append(f"core_collector_not_passive:{cid}")
                if entry.get("compute_opt_in") is not False:
                    violations.append(f"core_collector_compute_opt_in:{cid}")
                if not _valid_role_exists(entry.get("owner"), root):
                    violations.append(f"invalid_collector_owner:{cid}")
        for cid in EXPANDABLE_GATED_COLLECTORS:
            entry = by_id.get(cid)
            if entry is None:
                violations.append(f"missing_expandable_collector_entry:{cid}")
            else:
                if entry.get("promoted") is True:
                    violations.append(f"unqualified_expandable_collector_promoted:{cid}")
                if entry.get("actual_disposition") not in ("not_supported", "not_run"):
                    violations.append(f"invalid_expandable_collector_disposition:{cid}")

    tenants = receipt.get("cohort_tenants")
    if not isinstance(tenants, list) or not tenants:
        violations.append("missing_cohort_tenants")
    else:
        for tenant in tenants:
            tid = str(tenant.get("tenant_name", ""))
            if not UUID_RE.fullmatch(str(tenant.get("tenant_id", ""))):
                violations.append(f"invalid_cohort_tenant_uuid:{tid}")
            if tenant.get("synthetic") is not True:
                violations.append(f"non_synthetic_cohort_tenant:{tid}")
            if tenant.get("organization_managed") is not True:
                violations.append(f"byod_or_unmanaged_cohort_tenant:{tid}")
            if tenant.get("consent_opt_in") is not True:
                violations.append(f"cohort_tenant_missing_opt_in:{tid}")
            if tenant.get("compute_opt_in") is not False:
                violations.append(f"cohort_tenant_compute_opt_in_enabled:{tid}")
            if tenant.get("enrollment_rehearsed") is not True:
                violations.append(f"cohort_tenant_enrollment_not_rehearsed:{tid}")
            if tenant.get("withdrawal_rehearsed") is not True:
                violations.append(f"cohort_tenant_withdrawal_not_rehearsed:{tid}")

    exits = receipt.get("failure_exit_checklist")
    if not isinstance(exits, list) or not exits:
        violations.append("missing_failure_exit_checklist")
    else:
        seen_scenarios: set[str] = set()
        for item in exits:
            sid = str(item.get("scenario", ""))
            seen_scenarios.add(sid)
            if item.get("verified_offline") is not True:
                violations.append(f"exit_gate_not_verified:{sid}")
            if item.get("fail_closed") is not True:
                violations.append(f"exit_gate_not_fail_closed:{sid}")
            if not _valid_role_exists(item.get("owner"), root):
                violations.append(f"invalid_exit_gate_owner:{sid}")
            if not item.get("trigger_condition") or not item.get("exit_action"):
                violations.append(f"incomplete_exit_gate:{sid}")
        for req in REQUIRED_EXIT_SCENARIOS:
            if req not in seen_scenarios:
                violations.append(f"missing_exit_scenario:{req}")

    blockers = receipt.get("open_blockers")
    if not isinstance(blockers, list) or not blockers:
        violations.append("missing_open_blockers")
    else:
        for blk in blockers:
            bid = str(blk.get("blocker_id", ""))
            if blk.get("status") != "open":
                violations.append(f"blocker_not_open:{bid}")
            if not _valid_role_exists(blk.get("owner"), root):
                violations.append(f"invalid_blocker_owner:{bid}")
            if not blk.get("blocking_target") or not blk.get("next_action"):
                violations.append(f"incomplete_blocker:{bid}")


def _check_collections_boundary(receipt: dict[str, Any], violations: list[str]) -> None:
    cb = receipt.get("collections_boundary")
    if not isinstance(cb, dict):
        violations.append("missing_collections_boundary")
        return
    if cb.get("unit_records_schema") != "user_data":
        violations.append("invalid_unit_records_schema")
    if cb.get("hardware_catalog_schema") != "hardware_catalog":
        violations.append("invalid_hardware_catalog_schema")
    if cb.get("software_catalog_schema") != "software_catalog":
        violations.append("invalid_software_catalog_schema")
    if cb.get("unit_identifiers_in_catalogs") is not False:
        violations.append("unit_identifiers_in_catalogs")
    if cb.get("unit_identifiers_kept_in_user_data") is not True:
        violations.append("unit_identifiers_not_in_user_data")
    if cb.get("raw_evidence_preserved") is not True:
        violations.append("raw_evidence_not_preserved")
    if cb.get("separate_opt_in_required_before_compute") is not True:
        violations.append("compute_opt_in_gate_missing")


def _check_matrix_and_non_covered(
    receipt: dict[str, Any],
    root: Path,
    claimed_platforms: set[str],
    violations: list[str],
) -> None:
    checks = receipt.get("checks")
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
        return

    covered_platforms: set[str] = set()
    has_unknown = False
    has_not_supported = False
    has_not_run = False
    has_negative = False

    for chk in checks:
        cid = str(chk.get("case_id", ""))
        kind = chk.get("kind")
        exp = chk.get("expected_disposition")
        act = chk.get("actual_disposition")

        if exp not in ALLOWED_DISPOSITIONS or act not in ALLOWED_DISPOSITIONS:
            violations.append(f"invalid_disposition:{cid}")
        if not _valid_role_exists(chk.get("owner"), root):
            violations.append(f"invalid_check_owner:{cid}")
        if chk.get("evidence_tier") not in VALID_EVIDENCE_TIERS:
            violations.append(f"invalid_evidence_tier:{cid}")
        if chk.get("evidence_grade") not in VALID_EVIDENCE_GRADES:
            violations.append(f"invalid_evidence_grade:{cid}")
        if chk.get("evidence_grade") == "approved-native" and act == "observed_pass":
            violations.append(f"emulator_labeled_native:{cid}")

        lineage = chk.get("raw_lineage")
        if (
            not isinstance(lineage, dict)
            or lineage.get("collection") != "user_data"
            or lineage.get("source_evidence_preserved") is not True
        ):
            violations.append(f"invalid_raw_lineage:{cid}")

        obs_ts = chk.get("observed_at")
        ing_dt = _parse_utc_iso(chk.get("ingested_at"))
        if ing_dt is None:
            violations.append(f"invalid_ingested_at:{cid}")
        elif obs_ts is not None:
            obs_dt = _parse_utc_iso(obs_ts)
            if obs_dt is None or obs_dt > ing_dt:
                violations.append(f"invalid_observed_at:{cid}")

        if chk.get("cross_tenant_writes") != 0:
            violations.append(f"cross_tenant_write_nonzero:{cid}")
        if chk.get("mutating_endpoints_touched") != 0:
            violations.append(f"mutating_endpoint_touched:{cid}")
        if chk.get("egress_attempts") != 0:
            violations.append(f"egress_attempt_nonzero:{cid}")
        if chk.get("device_actions") != 0:
            violations.append(f"device_action_nonzero:{cid}")
        if chk.get("execution_controls_set") is not False:
            violations.append(f"execution_controls_set:{cid}")

        unknowns = chk.get("unknown_fields") or []
        unsup = chk.get("unsupported_fields") or []
        if unknowns:
            has_unknown = True
        if set(unknowns) & set(unsup):
            violations.append(f"unknown_unsupported_conflated:{cid}")

        if kind == "positive":
            if act != "observed_pass":
                violations.append(f"positive_not_observed:{cid}")
            plat = chk.get("platform_id")
            if isinstance(plat, str) and plat in claimed_platforms:
                covered_platforms.add(plat)
        elif kind == "negative_control":
            has_negative = True
            if exp != "expected_fail_blocked" or act != "expected_fail_blocked":
                violations.append(f"negative_control_failed:{cid}")
        elif act == "not_supported":
            has_not_supported = True
            if not unsup:
                violations.append(f"missing_unsupported_fields:{cid}")
        elif act == "not_run":
            has_not_run = True

    for pid in claimed_platforms:
        if pid not in covered_platforms:
            violations.append(f"platform_missing_positive_check:{pid}")
    if not has_unknown:
        violations.append("missing_explicit_unknown_case")
    if not has_negative:
        violations.append("missing_negative_control")
    if not has_not_supported:
        violations.append("missing_not_supported_case")
    if not has_not_run:
        violations.append("missing_not_run_case")

    non_cov = receipt.get("non_covered_cases")
    if not isinstance(non_cov, list) or not non_cov:
        violations.append("missing_non_covered_cases")
        return

    dispositions_seen: set[str] = set()
    for item in non_cov:
        nc_id = str(item.get("case_id", ""))
        disp = item.get("disposition")
        if disp not in ("not_run", "not_supported"):
            violations.append(f"invalid_non_covered_disposition:{nc_id}")
        else:
            dispositions_seen.add(disp)
        if not _valid_role_exists(item.get("owner"), root):
            violations.append(f"invalid_non_covered_owner:{nc_id}")
        if not item.get("reason") or not item.get("next_action"):
            violations.append(f"incomplete_non_covered_case:{nc_id}")

    if "not_run" not in dispositions_seen or "not_supported" not in dispositions_seen:
        violations.append("non_covered_must_cover_not_run_and_not_supported")


def evaluate_beta_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
    artifact_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Evaluate restricted beta cohort and failure exit receipt fail-closed."""
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "decision": "block",
            "valid": False,
            "operational_approval_granted": False,
            "violations": ["invalid_receipt"],
        }

    if receipt.get("work_item") != "UAD-E20-WP05-T01":
        violations.append("unexpected_work_item")
    if receipt.get("parent") != "UAD-E20-WP05":
        violations.append("unexpected_parent")
    if receipt.get("version") != BETA_VERSION:
        violations.append("unexpected_version")
    if not _valid_role_exists(receipt.get("owner"), root):
        violations.append("invalid_receipt_owner")

    age = receipt.get("evidence_age_days")
    if (
        not isinstance(age, int)
        or isinstance(age, bool)
        or age < 0
        or age > MAX_EVIDENCE_AGE_DAYS
    ):
        violations.append("stale_or_invalid_evidence")

    if receipt.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture")
    if receipt.get("contains_real_pii_or_serials") is not False:
        violations.append("real_pii_or_serials_disallowed")
    if receipt.get("redacted") is not True:
        violations.append("redaction_missing")
    if receipt.get("opt_in_testers_only") is not True:
        violations.append("opt_in_testers_only_required")
    if receipt.get("organization_managed_only") is not True:
        violations.append("organization_managed_only_required")
    if receipt.get("byod_allowed") is not False:
        violations.append("byod_disallowed")

    dep = receipt.get("dependency_gates")
    if (
        not isinstance(dep, dict)
        or dep.get("phase_three_gate_passed") is not True
        or dep.get("alpha_gate_passed") is not True
    ):
        violations.append("dependency_gates_not_passed")

    source = receipt.get("source")
    if not isinstance(source, dict) or not COMMIT_SHA_RE.fullmatch(
        str(source.get("commit_sha", ""))
    ):
        violations.append("invalid_source_commit_sha")

    serialized = json.dumps(receipt)
    for pattern in SECRET_PATTERNS:
        if pattern in serialized:
            violations.append(f"secret_pattern_detected:{pattern}")

    _check_execution_controls(receipt, violations)
    art_digest, comp_digests = _check_artifact_and_inputs(
        receipt, root, artifact_bytes, violations
    )
    claimed_platforms = _check_promoted_platforms(
        receipt, root, art_digest, comp_digests, violations
    )
    _check_cohort_collectors_and_exit_gates(receipt, root, violations)
    _check_collections_boundary(receipt, violations)
    _check_matrix_and_non_covered(receipt, root, claimed_platforms, violations)

    expected_decision = "synthetic_beta_cohort_and_exit_verified_no_operational_approval"
    if receipt.get("overall_decision") != expected_decision:
        violations.append("unexpected_overall_decision")

    return {
        "decision": "verified_no_operational_approval" if not violations else "block",
        "valid": not violations,
        "operational_approval_granted": False,
        "violations": violations,
    }
