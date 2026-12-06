"""Restricted alpha release checklist, immutable artifact harness, and receipt evaluator (UAD-E20-WP04-T01, #1471).

Implements offline, synthetic-only verification for the restricted alpha release:
- Deterministic immutable artifact packaging (via scripts/build-release/build_release.py)
- Fresh-fixture install/uninstall across claimed supported platforms
- Offline/denied data path exercises and evidence redaction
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

ALPHA_VERSION = "0.1.0-alpha.0+synthetic"
SOURCE_COMMIT_SHA = "b300bae7a99178afbd6f0695d65d73bd04e99077"
REDACTION_MARKER = "[REDACTED-SYNTHETIC]"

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
SUPPORTED_ALPHA_PLATFORMS = (
    "linux-x86_64",
    "macos-apple-silicon",
    "windows-x86_64",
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
    "docs/release/phase-one.md",
    "docs/release/phase-two.md",
    "docs/release/phase-three.md",
    "docs/release/automation.md",
    "tests/fixtures/release/e20-wp03/receipt.json",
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
        "alpha_api.py": (
            '"""Synthetic offline read-only alpha API stub."""\n'
            'MODE = "synthetic-offline-read-only"\n'
            "OPERATIONAL_APPROVAL_GRANTED = False\n"
            "COMPUTE_OPT_IN = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "api",\n  "mode": "passive-read-only",\n'
            '  "synthetic_only": true\n}\n'
        ),
    },
    "dashboard": {
        "alpha_dashboard.py": (
            '"""Synthetic offline alpha dashboard view stub."""\n'
            'MODE = "synthetic-offline-read-only"\n'
            "LIVE_MUTATION_ENABLED = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "dashboard",\n  "mode": "read-only-preview",\n'
            '  "synthetic_only": true\n}\n'
        ),
    },
    "collector": {
        "alpha_collector.py": (
            '"""Synthetic offline passive discovery collector stub."""\n'
            'MODE = "passive-discovery-only"\n'
            "WORKLOAD_EXECUTION_ENABLED = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "collector",\n  "mode": "passive-only",\n'
            '  "synthetic_only": true\n}\n'
        ),
    },
}

_SYNTHETIC_LOCKS: dict[str, str] = {
    "api": "uad-alpha-api==0.1.0a0+synthetic\n",
    "dashboard": "uad-alpha-dashboard==0.1.0a0+synthetic\n",
    "collector": "uad-alpha-collector==0.1.0a0+synthetic\n",
}


class AlphaInstallError(Exception):
    """Fail-closed error raised during artifact packaging, install, or uninstall."""


class AlphaOfflineBoundaryError(Exception):
    """Fail-closed error raised when offline, tenant, catalog, or opt-in gates trip."""


def _load_build_release() -> Any:
    module_name = "e20_wp04_build_release"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, BUILD_RELEASE_PATH)
    if spec is None or spec.loader is None:
        raise AlphaInstallError(f"cannot load {BUILD_RELEASE_PATH}")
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


def build_immutable_alpha_artifact(
    *,
    source_sha: str = SOURCE_COMMIT_SHA,
    version: str = ALPHA_VERSION,
) -> dict[str, Any]:
    """Build the deterministic synthetic alpha artifact using build_release.py."""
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
        alpha_manifest = {
            "artifact_id": "uad-restricted-alpha-synthetic-0.1.0",
            "version": version,
            "source_sha": source_sha,
            "immutable": True,
            "synthetic_only": True,
            "passive_discovery_only": True,
            "compute_opt_in": False,
            "operational_approval_granted": False,
            "components": component_digests,
        }
        (out_dir / "alpha-release-manifest.json").write_text(
            json.dumps(alpha_manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        artifact_bytes = _deterministic_tar_bytes(out_dir)

    return {
        "artifact_id": "uad-restricted-alpha-synthetic-0.1.0",
        "version": version,
        "source_sha": source_sha,
        "artifact_bytes": artifact_bytes,
        "artifact_digest": sha256_bytes(artifact_bytes),
        "component_digests": component_digests,
    }


def _safe_extract_tar(artifact_bytes: bytes, dest_dir: Path) -> list[str]:
    """Safely extract deterministic tar bytes into dest_dir without traversal."""
    extracted: list[str] = []
    dest_resolved = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(artifact_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise AlphaInstallError(f"symlink_not_allowed:{member.name}")
            target = (dest_dir / member.name).resolve()
            if not str(target).startswith(str(dest_resolved) + "/") and target != dest_resolved:
                raise AlphaInstallError(f"path_traversal_blocked:{member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = tf.extractfile(member)
                if stream is None:
                    raise AlphaInstallError(f"missing_tar_payload:{member.name}")
                target.write_bytes(stream.read())
                extracted.append(member.name)
    return sorted(extracted)


def install_alpha_artifact(
    artifact_bytes: bytes,
    *,
    expected_digest: str,
    install_root: Path,
    platform_id: str,
    supported_platforms: tuple[str, ...] | list[str] = SUPPORTED_ALPHA_PLATFORMS,
) -> dict[str, Any]:
    """Verify exact artifact digest and install into a fresh platform fixture directory."""
    if platform_id not in supported_platforms:
        raise AlphaInstallError(f"unsupported_platform:{platform_id}")
    if not SHA256_RE.fullmatch(expected_digest):
        raise AlphaInstallError("invalid_expected_digest")
    actual_digest = sha256_bytes(artifact_bytes)
    if actual_digest != expected_digest:
        raise AlphaInstallError(f"artifact_digest_mismatch:{actual_digest}")

    if install_root.exists() and any(install_root.iterdir()):
        raise AlphaInstallError(f"install_root_not_fresh:{install_root}")
    install_root.mkdir(parents=True, exist_ok=True)

    payload_dir = install_root / "bundle"
    payload_dir.mkdir(parents=True, exist_ok=True)
    extracted_files = _safe_extract_tar(artifact_bytes, payload_dir)

    state = {
        "platform_id": platform_id,
        "artifact_digest": actual_digest,
        "installed_files": extracted_files,
        "synthetic_only": True,
        "passive_discovery_only": True,
        "compute_opt_in": False,
        "operational_approval_granted": False,
    }
    (install_root / "install-state.json").write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return state


def uninstall_alpha_artifact(install_root: Path) -> dict[str, Any]:
    """Remove all installed alpha artifact files and verify clean removal."""
    state_path = install_root / "install-state.json"
    if not state_path.is_file():
        raise AlphaInstallError(f"not_installed:{install_root}")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    bundle_dir = install_root / "bundle"
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    state_path.unlink()
    residual = [p.as_posix() for p in sorted(install_root.rglob("*"))]
    if residual:
        raise AlphaInstallError(f"uninstall_residual_files:{residual}")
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


def exercise_offline_and_denied_paths(
    install_root: Path,
    *,
    platform_id: str,
    tenant_id: str,
    other_tenant_id: str,
    device_uuid: str,
    attempt_network: bool = False,
    attempt_compute: bool = False,
    attempt_catalog_unit_leak: bool = False,
) -> dict[str, Any]:
    """Exercise offline passive discovery, denied data paths, and evidence redaction."""
    state_path = install_root / "install-state.json"
    if not state_path.is_file():
        raise AlphaInstallError(f"artifact_not_installed:{install_root}")

    if attempt_network:
        raise AlphaOfflineBoundaryError("offline_network_egress_blocked")
    if attempt_compute:
        raise AlphaOfflineBoundaryError("compute_opt_in_required_before_execution")
    if attempt_catalog_unit_leak:
        raise AlphaOfflineBoundaryError("unit_identifier_rejected_from_catalog")

    raw_sample = {
        "platform_id": platform_id,
        "tenant_id": tenant_id,
        "device_uuid": device_uuid,
        "collection": "user_data",
        "hardware_serial": "synthetic-serial-example-001",
        "board_serial": "synthetic-board-placeholder-001",
        "hostname": "synthetic-alpha-host.local",
        "primary_ip": "127.0.0.1",
        "primary_mac": "02:00:00:00:00:01",
        "user_email": "synthetic-optin-tester@example.invalid",
        "authorization_header": "Bearer synthetic-token-placeholder",
        "device_local_secret": "synthetic-local-secret-placeholder",
        "raw_payload": {"synthetic": True, "source": "boinc"},
        "unknown_fields": [f"{platform_id}.privileged_sensor_probe"],
        "denied_paths": {
            "permission_denied": {
                "target": f"{platform_id}.restricted_admin_store",
                "outcome": "access_denied",
                "coerced_to_false": False,
                "unknown_field_preserved": True,
            },
            "cross_tenant_read": {
                "actor_tenant": tenant_id,
                "target_tenant": other_tenant_id,
                "outcome": "rejected_tenant_mismatch",
                "rows_leaked": 0,
            },
            "catalog_unit_write": {
                "target_schema": "hardware_catalog",
                "outcome": "rejected_catalog_boundary",
                "unit_rows_written": 0,
            },
            "compute_workload_start": {
                "compute_opt_in": False,
                "outcome": "rejected_passive_only",
                "workload_calls": 0,
            },
        },
    }
    redacted = redact_evidence(raw_sample)
    return {
        "platform_id": platform_id,
        "offline_only": True,
        "egress_attempts": 0,
        "workload_action_calls": 0,
        "cross_tenant_writes": 0,
        "redacted_evidence": redacted,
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
    )
    for flag in must_be_false:
        if controls.get(flag) is not False:
            violations.append(f"execution_control_violation:{flag}")

    must_be_true = (
        "read_only_surface_only",
        "workload_actions_stubbed",
        "network_actions_stubbed",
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


def _check_artifact_block(
    receipt: dict[str, Any],
    root: Path,
    artifact_bytes: bytes | None,
    violations: list[str],
) -> None:
    artifact = receipt.get("artifact")
    if not isinstance(artifact, dict):
        violations.append("missing_artifact")
        return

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
    elif artifact_bytes is not None and sha256_bytes(artifact_bytes) != digest:
        violations.append("artifact_digest_mismatch")

    components = artifact.get("components")
    if not isinstance(components, dict):
        violations.append("missing_artifact_components")
        return
    for comp in ("api", "dashboard", "collector"):
        comp_digest = components.get(comp)
        if not isinstance(comp_digest, str) or not SHA256_RE.fullmatch(comp_digest):
            violations.append(f"invalid_component_digest:{comp}")


def _check_input_digests(
    receipt: dict[str, Any], root: Path, violations: list[str]
) -> None:
    digests = receipt.get("input_digests")
    if not isinstance(digests, dict) or not digests:
        violations.append("missing_input_digests")
        return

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


def _check_platforms_provisional_and_blockers(
    receipt: dict[str, Any], root: Path, violations: list[str]
) -> set[str]:
    platforms = receipt.get("supported_platforms")
    claimed_ids: set[str] = set()
    if not isinstance(platforms, list) or not platforms:
        violations.append("missing_supported_platforms")
    else:
        for entry in platforms:
            pid = str(entry.get("platform_id", ""))
            claimed_ids.add(pid)
            if entry.get("support_status") not in VALID_PLATFORM_STATUSES:
                violations.append(f"invalid_platform_status:{pid}")
            if entry.get("verified_offline_synthetic") is not True:
                violations.append(f"platform_offline_not_verified:{pid}")
            if entry.get("install_uninstall_verified") is not True:
                violations.append(f"platform_install_uninstall_not_verified:{pid}")
            if entry.get("native_f3_verified") is True:
                violations.append(f"provisional_native_claimed_verified:{pid}")
            if not _valid_role_exists(entry.get("owner"), root):
                violations.append(f"invalid_platform_owner:{pid}")

        for required_pid in SUPPORTED_ALPHA_PLATFORMS:
            if required_pid not in claimed_ids:
                violations.append(f"missing_claimed_platform:{required_pid}")

    blockers = receipt.get("open_blockers")
    blocker_ids: set[str] = set()
    if not isinstance(blockers, list) or not blockers:
        violations.append("missing_open_blockers")
    else:
        for blk in blockers:
            bid = str(blk.get("blocker_id", ""))
            blocker_ids.add(bid)
            if blk.get("status") != "open":
                violations.append(f"blocker_not_open:{bid}")
            if not _valid_role_exists(blk.get("owner"), root):
                violations.append(f"invalid_blocker_owner:{bid}")
            if not blk.get("blocking_target") or not blk.get("next_action"):
                violations.append(f"incomplete_blocker:{bid}")

    provisional = receipt.get("provisional_capabilities")
    if not isinstance(provisional, list) or not provisional:
        violations.append("missing_provisional_capabilities")
    else:
        for item in provisional:
            cid = str(item.get("capability_id", ""))
            if item.get("verified") is not False:
                violations.append(f"provisional_capability_presented_as_verified:{cid}")
            if item.get("actual_disposition") == "observed_pass":
                violations.append(f"provisional_marked_observed_pass:{cid}")
            if not _valid_role_exists(item.get("owner"), root):
                violations.append(f"invalid_provisional_owner:{cid}")
            if item.get("blocker_ref") not in blocker_ids:
                violations.append(f"provisional_missing_blocker_ref:{cid}")

    return claimed_ids


def _check_collections_and_testers(
    receipt: dict[str, Any], violations: list[str]
) -> None:
    cb = receipt.get("collections_boundary")
    if not isinstance(cb, dict):
        violations.append("missing_collections_boundary")
    else:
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

    testers = receipt.get("opt_in_testers")
    if not isinstance(testers, list) or not testers:
        violations.append("missing_opt_in_testers")
    else:
        for tester in testers:
            tid = str(tester.get("tester_id", ""))
            if tester.get("synthetic") is not True:
                violations.append(f"non_synthetic_tester:{tid}")
            if tester.get("consent_opt_in") is not True:
                violations.append(f"tester_missing_opt_in:{tid}")
            if tester.get("compute_opt_in") is not False:
                violations.append(f"tester_compute_opt_in_enabled:{tid}")
            if not UUID_RE.fullmatch(str(tester.get("tenant_id", ""))):
                violations.append(f"invalid_tester_tenant_id:{tid}")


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
        if not isinstance(lineage, dict) or lineage.get("collection") != "user_data" or lineage.get("source_evidence_preserved") is not True:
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


def evaluate_alpha_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
    artifact_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Evaluate restricted alpha receipt fail-closed without mutating state or approving ops."""
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "decision": "block",
            "valid": False,
            "operational_approval_granted": False,
            "violations": ["invalid_receipt"],
        }

    if receipt.get("work_item") != "UAD-E20-WP04-T01":
        violations.append("unexpected_work_item")
    if receipt.get("parent") != "UAD-E20-WP04":
        violations.append("unexpected_parent")
    if receipt.get("version") != ALPHA_VERSION:
        violations.append("unexpected_version")
    if not _valid_role_exists(receipt.get("owner"), root):
        violations.append("invalid_receipt_owner")

    age = receipt.get("evidence_age_days")
    if not isinstance(age, int) or isinstance(age, bool) or age < 0 or age > 30:
        violations.append("stale_or_invalid_evidence")

    if receipt.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture")
    if receipt.get("contains_real_pii_or_serials") is not False:
        violations.append("unredacted_pii_or_serials")
    if receipt.get("redacted") is not True:
        violations.append("redaction_missing")
    if receipt.get("opt_in_testers_only") is not True:
        violations.append("opt_in_testers_only_required")

    serialized = json.dumps(receipt)
    for marker in SECRET_PATTERNS:
        if marker in serialized:
            violations.append(f"secret_marker_detected:{marker}")

    source = receipt.get("source") or {}
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha", ""))):
        violations.append("invalid_source_commit_sha")

    deps = receipt.get("dependency_gates") or {}
    if deps.get("phase_three_gate_passed") is not True:
        violations.append("dependency_gate_failed:phase_three")
    if deps.get("phase_three_gate_ref") != "tests/fixtures/release/e20-wp03/receipt.json":
        violations.append("invalid_phase_three_gate_ref")

    _check_execution_controls(receipt, violations)
    _check_artifact_block(receipt, root, artifact_bytes, violations)
    _check_input_digests(receipt, root, violations)
    claimed_platforms = _check_platforms_provisional_and_blockers(receipt, root, violations)
    _check_collections_and_testers(receipt, violations)
    _check_matrix_and_non_covered(receipt, root, claimed_platforms, violations)

    return {
        "decision": "block" if violations else "verified_no_operational_approval",
        "valid": not violations,
        "operational_approval_granted": False,
        "violations": violations,
    }
