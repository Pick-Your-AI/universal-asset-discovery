"""Production readiness decision record, approval matrix, and evaluator (UAD-E20-WP06-T01, #1473).

Implements 100% offline, synthetic-only verification for production readiness:
- Deterministic production-candidate artifact & OCI-style image digest packaging
  via scripts/build-release/build_release.py
- Offline verification of upstream dependencies:
  - UAD-E20-WP05-T01 (beta cohort & failure exit receipt)
  - UAD-E14-WP16-T01 (disposable SQLite backup/restore drill & negative controls)
  - UAD-E16-WP21-T01 (defensive security acceptance fixture coverage)
- Disposable rehearsal of rollback and multi-role incident ownership across
  release_regression, data_loss, and privacy_incident classes
- Fail-closed decision record & approval matrix evaluator verifying exact
  artifact/image digests, schema version, validated restoration, known
  limitations, accountable owners, documented stop, and four mutually exclusive
  dispositions (observed_pass, expected_fail_blocked, not_run, not_supported)
- Fail-closed production promotion gate requiring independent human operational,
  privacy, provenance, review, and release-owner sign-offs bound to the exact
  artifact & image digests (synthetic evidence never grants operational approval).

Python 3.12+ standard library only. 100% offline, synthetic data only.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BUILD_RELEASE_PATH = ROOT / "scripts" / "build-release" / "build_release.py"
RESTORE_PROCEDURE_PATH = ROOT / "database" / "restore" / "procedure" / "restore_procedure.py"
RESTORE_PLAN_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "e14" / "restore" / "procedure" / "plan.json"
)
SECURITY_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"
BETA_EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py"
)

CANDIDATE_VERSION = "1.0.0-rc.0+synthetic"
CANDIDATE_ARTIFACT_ID = "uad-production-candidate-synthetic-1.0.0"
ROLLBACK_TARGET_VERSION = "0.2.0-beta.0+synthetic"
ROLLBACK_TARGET_DIGEST = (
    "sha256:df15729a12095b201466db2ae6f8c70f535c79111f8ee0cef6904c2c931ecfd6"
)
SOURCE_COMMIT_SHA = "485cdbe724888513ee102e4f570da1cd1436775e"
ENVELOPE_SCHEMA_VERSION = "2.0.0"
CONTRACT_VERSION = "1.0.0"
THREE_SCHEMA_VERSIONS: dict[str, str] = {
    "user_data": "1.2.0",
    "hardware_catalog": "1.1.0",
    "software_catalog": "1.1.0",
}
REDACTION_MARKER = "[REDACTED-SYNTHETIC]"

MAX_EVIDENCE_AGE_DAYS = 30
ALLOWED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)
VALID_EVIDENCE_TIERS = frozenset({"F0", "F1", "F2", "F3"})
VALID_EVIDENCE_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "emulator", "approved-native"}
)
REQUIRED_SIGNOFF_PILLARS = (
    "operational",
    "privacy",
    "provenance",
    "review",
    "release_owner",
)
REQUIRED_SECURITY_CONTROLS = (
    "authz_permissions",
    "tenant_isolation",
    "consent",
    "deletion_retention",
    "transport",
    "secret_redaction",
)
REQUIRED_INCIDENT_CLASSES = (
    "release_regression",
    "data_loss",
    "privacy_incident",
)
REQUIRED_PINNED_INPUTS = (
    "docs/architecture/three-collections.md",
    "docs/adrs/0003-open-decisions.md",
    "docs/quality/strategy.md",
    "docs/privacy/data-lifecycle.md",
    "docs/security/consent.md",
    "docs/security/security-tests.md",
    "docs/architecture/contracts/e14-16-restore-procedure.md",
    "docs/release/beta.md",
    "docs/release/rollback.md",
    "docs/release/incident-management.md",
    "docs/release/automation.md",
    "docs/release/versioning.md",
    "tests/fixtures/release/e20-wp05/receipt.json",
    "tests/fixtures/security/security-tests.json",
    "tests/fixtures/uad/e14/restore/procedure/plan.json",
    "tests/fixtures/observations/dual-source.json",
    "schemas/observations/v1.json",
    "scripts/build-release/build_release.py",
    "database/restore/procedure/restore_procedure.py",
    "deploy/images/image-manifest.json",
    "project/platform-matrix.yaml",
)
SECRET_PATTERNS = ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-")

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

_SYNTHETIC_COMPONENT_PAYLOADS: dict[str, dict[str, str]] = {
    "api": {
        "prod_candidate_api.py": (
            '"""Synthetic offline production-candidate API descriptor."""\n'
            'MODE = "synthetic-offline-read-only"\n'
            'VERSION = "1.0.0-rc.0+synthetic"\n'
            "OPERATIONAL_APPROVAL_GRANTED = False\n"
            "COMPUTE_OPT_IN = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "api",\n  "image_name": "uad-api",\n'
            '  "mode": "passive-read-only",\n  "synthetic_only": true\n}\n'
        ),
    },
    "dashboard": {
        "prod_candidate_dashboard.py": (
            '"""Synthetic offline production-candidate dashboard descriptor."""\n'
            'MODE = "synthetic-offline-read-only"\n'
            'VERSION = "1.0.0-rc.0+synthetic"\n'
            "LIVE_MUTATION_ENABLED = False\n"
        ),
        "manifest.json": (
            '{\n  "component": "dashboard",\n  "image_name": "uad-dashboard",\n'
            '  "mode": "read-only-preview",\n  "synthetic_only": true\n}\n'
        ),
    },
    "collector": {
        "prod_candidate_collector.py": (
            '"""Synthetic offline passive collector bundle descriptor."""\n'
            'MODE = "passive-discovery-only"\n'
            'VERSION = "1.0.0-rc.0+synthetic"\n'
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
    "api": "uad-prod-candidate-api==1.0.0rc0+synthetic\n",
    "dashboard": "uad-prod-candidate-dashboard==1.0.0rc0+synthetic\n",
    "collector": "uad-prod-candidate-collector==1.0.0rc0+synthetic\n",
}


class ProductionReadinessError(Exception):
    """Fail-closed error raised during candidate packaging or rehearsal."""


def _load_module(module_name: str, path: Path) -> Any:
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ProductionReadinessError(f"cannot load {path}")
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
    """Serialize source_dir into a reproducible uncompressed USTAR tar stream."""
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


def _build_synthetic_image_manifest(
    *,
    image_name: str,
    component: str,
    payload_digest: str,
    version: str,
    source_sha: str,
) -> dict[str, Any]:
    """Construct a deterministic OCI-style synthetic image descriptor."""
    return {
        "schema_version": "oci-synthetic-v1",
        "image_name": image_name,
        "component": component,
        "version": version,
        "source_sha": source_sha,
        "component_payload_digest": payload_digest,
        "non_root_uid_gid": "65532:65532",
        "read_only_root_filesystem": True,
        "synthetic_only": True,
    }


def build_production_candidate_artifact(
    *,
    source_sha: str = SOURCE_COMMIT_SHA,
    version: str = CANDIDATE_VERSION,
) -> dict[str, Any]:
    """Build deterministic production-candidate bundle and OCI-style image digests."""
    build_release = _load_module("e20_wp06_build_release", BUILD_RELEASE_PATH)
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
        image_digests: dict[str, str] = {}
        for comp, img_name in (("api", "uad-api"), ("dashboard", "uad-dashboard")):
            img_desc = _build_synthetic_image_manifest(
                image_name=img_name,
                component=comp,
                payload_digest=component_digests[comp],
                version=version,
                source_sha=source_sha,
            )
            img_bytes = (json.dumps(img_desc, indent=2, sort_keys=True) + "\n").encode(
                "utf-8"
            )
            (out_dir / f"{img_name}-image-digest.json").write_bytes(img_bytes)
            image_digests[comp] = sha256_bytes(img_bytes)

        candidate_manifest = {
            "artifact_id": CANDIDATE_ARTIFACT_ID,
            "version": version,
            "schema_version": ENVELOPE_SCHEMA_VERSION,
            "three_schema_versions": dict(THREE_SCHEMA_VERSIONS),
            "source_sha": source_sha,
            "immutable": True,
            "synthetic_only": True,
            "passive_discovery_only": True,
            "compute_opt_in": False,
            "operational_approval_granted": False,
            "components": component_digests,
            "image_digests": image_digests,
        }
        (out_dir / "production-candidate-manifest.json").write_text(
            json.dumps(candidate_manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        artifact_bytes = _deterministic_tar_bytes(out_dir)

    return {
        "artifact_id": CANDIDATE_ARTIFACT_ID,
        "version": version,
        "source_sha": source_sha,
        "artifact_bytes": artifact_bytes,
        "artifact_digest": sha256_bytes(artifact_bytes),
        "component_digests": component_digests,
        "image_digests": image_digests,
    }


def verify_upstream_dependencies(*, root: Path = ROOT) -> dict[str, Any]:
    """Verify UAD-E20-WP05-T01, UAD-E14-WP16-T01, and UAD-E16-WP21-T01 offline."""
    beta_mod = _load_module(
        "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis",
        BETA_EVAL_PATH,
    )
    beta_receipt = json.loads(
        (root / "tests" / "fixtures" / "release" / "e20-wp05" / "receipt.json").read_text(
            encoding="utf-8"
        )
    )
    beta_res = beta_mod.evaluate_beta_receipt(beta_receipt, root=root)

    restore_res = rehearse_disposable_restore(root=root)

    sec_fixture = json.loads((root / "tests" / "fixtures" / "security" / "security-tests.json").read_text(encoding="utf-8"))
    sec_controls = sec_fixture.get("controls") or {}
    sec_ok = (
        sec_fixture.get("synthetic_only") is True
        and sec_fixture.get("contains_real_pii_or_serials") is False
        and sec_fixture.get("no_adversarial_payloads") is True
        and all(
            ctrl in sec_controls
            and {"positive", "negative", "uncertainty"}
            <= {c.get("kind") for c in sec_controls[ctrl].get("cases", [])}
            for ctrl in REQUIRED_SECURITY_CONTROLS
        )
    )

    return {
        "e20_wp05_passed": bool(beta_res.get("valid")),
        "e14_wp16_passed": bool(restore_res.get("all_controls_passed")),
        "e16_wp21_passed": bool(sec_ok),
        "restore_drill": restore_res,
    }


def rehearse_disposable_restore(*, root: Path = ROOT) -> dict[str, Any]:
    """Execute #1083 disposable SQLite restore drill and negative controls offline."""
    rp = _load_module("e20_wp06_restore_procedure", root / "database" / "restore" / "procedure" / "restore_procedure.py")
    bs = rp.backup
    r = bs.retention
    plan = json.loads(
        (root / "tests" / "fixtures" / "uad" / "e14" / "restore" / "procedure" / "plan.json").read_text(
            encoding="utf-8"
        )
    )
    t_backup = "2026-02-01T00:00:00+00:00"
    t_drill = "2026-02-01T06:00:00+00:00"
    plan_with_start = dict(plan, drill_started_at=t_drill)

    db = bs.dummy_database()
    data = bs.dummy_dump(db)
    tables = [
        {"schema": name.split(".")[0], "table": name.split(".")[1], "rows": 5, "sha256": digest}
        for name, digest in sorted(bs.dummy_table_digests(db).items())
    ]
    manifest = bs.build_manifest(
        "uad-backup-dummy",
        "local_test",
        t_backup,
        "sqlite-dummy",
        "logical_dump",
        {"snapshot_at": t_backup},
        tables,
        data,
        {"encrypted": False, "reason": "disposable restore drill; never stored"},
    )

    tenant = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
    created = {
        "devices-0": "2026-01-20",
        "devices-1": "2026-01-20",
        "devices-2": "2026-02-01",
        "devices-3": "2026-03-01",
        "devices-4": "2026-03-01",
    }
    snapshot = [
        r.Record(
            rid,
            tenant,
            r.RetentionClass.RAW_DATA,
            datetime.fromisoformat(day).replace(tzinfo=timezone.utc),
            bs.sha256_bytes(rid.encode("utf-8")),
        )
        for rid, day in created.items()
    ]
    clock = r.VirtualClock(datetime(2026, 2, 20, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(r.TenantPolicy(tenant, {c: timedelta(days=30) for c in r.RetentionClass}))
    for record in snapshot[:2]:
        engine.add(record)
    engine.sweep(dry_run=False)
    engine.place_hold(r.LegalHold("hold-drill", tenant, "record", "devices-1", clock.now()))
    clock.advance(timedelta(days=13))

    def _fresh_target(*, post_load: list[str] | None = None) -> Any:
        return rp.SqliteTarget(
            roles=plan["required_roles"],
            extensions=plan["required_extensions"],
            post_load=plan["post_load_objects"] if post_load is None else post_load,
            grants=plan["expected_grants"],
        )

    clean_report = rp.run_drill(
        plan_with_start,
        manifest,
        data,
        _fresh_target(),
        engine=engine,
        snapshot_records=snapshot,
    )

    corrupt_bytes = bytearray(data)
    corrupt_bytes[20] ^= 1
    corrupt_report = rp.run_drill(
        plan_with_start,
        manifest,
        bytes(corrupt_bytes),
        _fresh_target(),
        engine=engine,
        snapshot_records=snapshot,
    )

    missing_post_load_report = rp.run_drill(
        plan_with_start,
        manifest,
        data,
        _fresh_target(post_load=[]),
        engine=engine,
        snapshot_records=snapshot,
    )

    clean_ok = (
        clean_report.promotable is True
        and clean_report.reconciliation is not None
        and set(clean_report.reconciliation.removed) == {"devices-0", "devices-2"}
        and set(clean_report.reconciliation.held) == {"devices-1"}
    )
    corrupt_blocked = (
        corrupt_report.promotable is False
        and corrupt_report.failed_gate() == "artifact_checksum"
    )
    post_load_blocked = (
        missing_post_load_report.promotable is False
        and missing_post_load_report.failed_gate() == "prerequisites_post_load"
    )

    return {
        "restore_drill_id": "e20-wp06-disposable-restore-001",
        "backup_digest": "sha256:" + manifest["artifact"]["sha256"],
        "recovery_point_id": "rp-disposable-synthetic-001",
        "lsn": "0/16B4A80",
        "rto_seconds": clean_report.measured.get("rto_seconds", 0.0),
        "rpo_seconds": clean_report.measured.get("rpo_seconds", 21600),
        "rto_target_seconds": plan["recovery_targets"]["rto_seconds"],
        "rpo_target_seconds": plan["recovery_targets"]["rpo_seconds"],
        "promotable_in_disposable_env": clean_ok,
        "corrupt_archive_blocked": corrupt_blocked,
        "missing_migration_blocked": post_load_blocked,
        "all_controls_passed": clean_ok and corrupt_blocked and post_load_blocked,
    }


from datetime import timedelta  # noqa: E402


def rehearse_rollback_and_incident_ownership(
    *,
    incident_class: str = "release_regression",
    environment: str = "local_lab_synthetic",
    candidate_digest: str,
    expected_digest: str,
    rollback_digest: str = ROLLBACK_TARGET_DIGEST,
    smoke_check_passed: bool = False,
    containment_owner: str = "COLLECTOR_RUNTIME_ENGINEER",
    operator_role: str = "DEVOPS_ENGINEER",
    approver_role: str = "SRE_ENGINEER",
    custody_owner: str = "DATABASE_ENGINEER",
    comms_owner: str = "RELEASE_MANAGER",
    recovery_owner: str = "RELEASE_MANAGER",
    comms_redacted: bool = True,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Rehearse fail-closed rollback and incident ownership in a disposable environment."""
    if environment not in ("local_lab_synthetic", "staging_disposable"):
        return {
            "rehearsal_passed": False,
            "promotion_blocked": True,
            "disposition": "not_supported",
            "reason": "production_or_live_environment_disallowed",
        }
    if incident_class not in REQUIRED_INCIDENT_CLASSES:
        return {
            "rehearsal_passed": False,
            "promotion_blocked": True,
            "disposition": "expected_fail_blocked",
            "reason": f"unknown_incident_class:{incident_class}",
        }

    owners = {
        "containment_owner": containment_owner,
        "operator_role": operator_role,
        "approver_role": approver_role,
        "custody_owner": custody_owner,
        "comms_owner": comms_owner,
        "recovery_owner": recovery_owner,
    }
    for key, role in owners.items():
        if not _valid_role_exists(role, root):
            return {
                "rehearsal_passed": False,
                "promotion_blocked": True,
                "disposition": "expected_fail_blocked",
                "reason": f"invalid_or_missing_incident_owner:{key}",
            }

    if approver_role == operator_role:
        return {
            "rehearsal_passed": False,
            "promotion_blocked": True,
            "disposition": "expected_fail_blocked",
            "reason": "self_approval_disallowed_for_incident_recovery",
        }

    if not comms_redacted:
        return {
            "rehearsal_passed": False,
            "promotion_blocked": True,
            "disposition": "expected_fail_blocked",
            "reason": "unredacted_incident_communication_blocked",
        }

    digest_ok = (
        SHA256_RE.fullmatch(candidate_digest) is not None
        and candidate_digest == expected_digest
    )
    if not digest_ok or not smoke_check_passed:
        if not SHA256_RE.fullmatch(rollback_digest):
            return {
                "rehearsal_passed": False,
                "promotion_blocked": True,
                "disposition": "expected_fail_blocked",
                "reason": "invalid_rollback_target_digest",
            }
        reason = (
            "candidate_digest_mismatch_rolled_back"
            if not digest_ok
            else "smoke_check_failure_rolled_back"
        )
        return {
            "rehearsal_passed": True,
            "promotion_blocked": True,
            "rollback_executed": True,
            "restored_version": ROLLBACK_TARGET_VERSION,
            "restored_digest": rollback_digest,
            "incident_class": incident_class,
            "owners": owners,
            "collection_boundary": "user_data",
            "reconciled_counts": {
                "user_data": 5,
                "hardware_catalog": 5,
                "software_catalog": 5,
            },
            "compute_opt_in": False,
            "operational_approval_granted": False,
            "comms_marker": REDACTION_MARKER,
            "disposition": "expected_fail_blocked",
            "reason": reason,
        }

    return {
        "rehearsal_passed": True,
        "promotion_blocked": False,
        "rollback_executed": False,
        "restored_version": CANDIDATE_VERSION,
        "restored_digest": candidate_digest,
        "incident_class": incident_class,
        "owners": owners,
        "collection_boundary": "user_data",
        "compute_opt_in": False,
        "operational_approval_granted": False,
        "comms_marker": REDACTION_MARKER,
        "disposition": "observed_pass",
        "reason": "candidate_healthy_incident_ownership_verified",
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


def _check_decision_record(
    receipt: dict[str, Any],
    root: Path,
    artifact_bytes: bytes | None,
    violations: list[str],
) -> tuple[str, dict[str, str], str]:
    dr = receipt.get("decision_record")
    if not isinstance(dr, dict):
        violations.append("missing_decision_record")
        return "", {}, ""

    art_digest = str(dr.get("artifact_digest", ""))
    if not SHA256_RE.fullmatch(art_digest) or art_digest == "sha256:" + ("0" * 64):
        violations.append("invalid_decision_artifact_digest")
    elif artifact_bytes is not None and sha256_bytes(artifact_bytes) != art_digest:
        violations.append("artifact_digest_mismatch")

    if dr.get("immutable") is not True:
        violations.append("decision_artifact_not_immutable")
    if dr.get("reviewed") is not True:
        violations.append("decision_artifact_not_reviewed")
    if not _valid_role_exists(dr.get("reviewed_by"), root):
        violations.append("invalid_decision_reviewer_role")
    if not dr.get("sbom_ref"):
        violations.append("missing_sbom_ref")
    if not dr.get("provenance_ref"):
        violations.append("missing_provenance_ref")

    img_digests = dr.get("image_digests")
    clean_imgs: dict[str, str] = {}
    if not isinstance(img_digests, dict):
        violations.append("missing_image_digests")
    else:
        for img in ("api", "dashboard"):
            val = img_digests.get(img)
            if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
                violations.append(f"invalid_image_digest:{img}")
            elif val == "sha256:" + ("0" * 64):
                violations.append(f"placeholder_image_digest:{img}")
            else:
                clean_imgs[img] = val

    comp_digests = dr.get("component_digests")
    if not isinstance(comp_digests, dict):
        violations.append("missing_component_digests")
    else:
        for comp in ("api", "dashboard", "collector"):
            cd = comp_digests.get(comp)
            if not isinstance(cd, str) or not SHA256_RE.fullmatch(cd):
                violations.append(f"invalid_component_digest:{comp}")

    schema_ver = str(dr.get("schema_version", ""))
    if schema_ver != ENVELOPE_SCHEMA_VERSION:
        violations.append("invalid_decision_schema_version")
    three_schemas = dr.get("three_schema_versions")
    if not isinstance(three_schemas, dict) or set(three_schemas) != set(THREE_SCHEMA_VERSIONS):
        violations.append("missing_three_schema_versions")

    restoration = dr.get("validated_restoration")
    if not isinstance(restoration, dict):
        violations.append("missing_validated_restoration")
    else:
        if not restoration.get("restore_drill_id"):
            violations.append("missing_restore_drill_id")
        b_digest = restoration.get("backup_digest")
        if not isinstance(b_digest, str) or not SHA256_RE.fullmatch(b_digest):
            violations.append("invalid_restoration_backup_digest")
        if not restoration.get("recovery_point_id") or not restoration.get("lsn"):
            violations.append("missing_restoration_recovery_point")
        if restoration.get("promotable_in_disposable_env") is not True:
            violations.append("restoration_not_validated")
        if restoration.get("tombstones_reconciled") is not True:
            violations.append("restoration_tombstones_not_reconciled")
        if restoration.get("legal_holds_preserved") is not True:
            violations.append("restoration_legal_holds_not_preserved")
        if restoration.get("live_prod_restore_verified") is not False:
            violations.append("restoration_falsely_claims_live_prod")

    limitations = dr.get("known_limitations")
    if not isinstance(limitations, list) or not limitations:
        violations.append("missing_known_limitations")
    else:
        for lim in limitations:
            lid = str(lim.get("limitation_id", ""))
            if lim.get("disposition") not in ("not_run", "not_supported"):
                violations.append(f"invalid_limitation_disposition:{lid}")
            if not _valid_role_exists(lim.get("owner"), root):
                violations.append(f"invalid_limitation_owner:{lid}")
            if not lim.get("impact") or not lim.get("mitigation"):
                violations.append(f"incomplete_limitation:{lid}")

    owners = dr.get("accountable_owners")
    if not isinstance(owners, dict) or not owners:
        violations.append("missing_accountable_owners")
    else:
        for key in ("release", "operational", "privacy", "provenance", "review", "database", "qa", "incident"):
            if not _valid_role_exists(owners.get(key), root):
                violations.append(f"invalid_accountable_owner:{key}")

    stop = dr.get("documented_stop")
    if not isinstance(stop, dict):
        violations.append("missing_documented_stop")
    else:
        if not stop.get("stop_id"):
            violations.append("missing_stop_id")
        triggers = stop.get("trigger_conditions")
        actions = stop.get("immediate_actions")
        if not isinstance(triggers, list) or not triggers:
            violations.append("missing_stop_triggers")
        if not isinstance(actions, list) or not actions:
            violations.append("missing_stop_actions")
        rb_dig = stop.get("rollback_target_digest")
        if not isinstance(rb_dig, str) or not SHA256_RE.fullmatch(rb_dig):
            violations.append("invalid_stop_rollback_digest")
        if not _valid_role_exists(stop.get("incident_commander_role"), root):
            violations.append("invalid_stop_incident_commander")
        if not _valid_role_exists(stop.get("escalation_owner_role"), root):
            violations.append("invalid_stop_escalation_owner")
        if stop.get("rehearsed_offline") is not True:
            violations.append("documented_stop_not_rehearsed")

    return art_digest, clean_imgs, schema_ver


def _check_input_digests_and_deps(
    receipt: dict[str, Any], root: Path, violations: list[str]
) -> None:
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

    dep = receipt.get("dependency_gates")
    if not isinstance(dep, dict):
        violations.append("missing_dependency_gates")
    else:
        for flag in (
            "e20_wp05_beta_gate_passed",
            "e14_wp16_restore_drill_passed",
            "e16_wp21_security_tests_passed",
        ):
            if dep.get(flag) is not True:
                violations.append(f"dependency_gate_not_passed:{flag}")


def _check_approval_matrix(
    receipt: dict[str, Any],
    root: Path,
    art_digest: str,
    img_digests: dict[str, str],
    schema_ver: str,
    violations: list[str],
) -> None:
    matrix = receipt.get("approval_matrix")
    if not isinstance(matrix, list) or not matrix:
        violations.append("missing_approval_matrix")
        return

    by_pillar = {str(entry.get("pillar", "")): entry for entry in matrix}
    for pillar in REQUIRED_SIGNOFF_PILLARS:
        entry = by_pillar.get(pillar)
        if entry is None:
            violations.append(f"missing_signoff_pillar:{pillar}")
            continue
        if not _valid_role_exists(entry.get("owner"), root):
            violations.append(f"invalid_signoff_owner:{pillar}")
        if entry.get("separate_approver_required") is not True:
            violations.append(f"self_approval_not_blocked:{pillar}")
        if entry.get("advisory_ai_sufficient") is not False:
            violations.append(f"advisory_ai_marked_sufficient:{pillar}")
        if art_digest and entry.get("bound_artifact_digest") != art_digest:
            violations.append(f"signoff_artifact_digest_mismatch:{pillar}")
        if img_digests and entry.get("bound_image_digests") != img_digests:
            violations.append(f"signoff_image_digests_mismatch:{pillar}")
        if schema_ver and entry.get("bound_schema_version") != schema_ver:
            violations.append(f"signoff_schema_version_mismatch:{pillar}")
        if entry.get("offline_synthetic_rehearsal") != "observed_pass":
            violations.append(f"signoff_rehearsal_not_observed:{pillar}")
        if entry.get("human_operational_signoff") != "not_run":
            violations.append(f"synthetic_receipt_claims_human_signoff:{pillar}")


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
    receipt: dict[str, Any], root: Path, violations: list[str]
) -> None:
    checks = receipt.get("checks")
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
        return

    has_positive = False
    has_unknown = False
    has_missing_evidence_neg = False
    has_not_supported = False
    has_not_run = False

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

        for counter in (
            "cross_tenant_writes",
            "mutating_endpoints_touched",
            "egress_attempts",
            "device_actions",
        ):
            if chk.get(counter) != 0:
                violations.append(f"nonzero_check_counter:{counter}:{cid}")
        if chk.get("execution_controls_set") is not False:
            violations.append(f"execution_controls_set:{cid}")

        unknowns = chk.get("unknown_fields") or []
        unsup = chk.get("unsupported_fields") or []
        if unknowns:
            has_unknown = True
        if set(unknowns) & set(unsup):
            violations.append(f"unknown_unsupported_conflated:{cid}")

        if kind == "positive":
            has_positive = True
            if act != "observed_pass":
                violations.append(f"positive_not_observed:{cid}")
        elif kind == "negative_control":
            if "MISSING-EVIDENCE" in cid:
                has_missing_evidence_neg = True
            if exp != "expected_fail_blocked" or act != "expected_fail_blocked":
                violations.append(f"negative_control_failed:{cid}")
        elif act == "not_supported":
            has_not_supported = True
            if not unsup:
                violations.append(f"missing_unsupported_fields:{cid}")
        elif act == "not_run":
            has_not_run = True

    if not has_positive:
        violations.append("missing_positive_control")
    if not has_unknown:
        violations.append("missing_explicit_unknown_case")
    if not has_missing_evidence_neg:
        violations.append("missing_missing_evidence_negative_control")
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


def evaluate_production_readiness_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
    artifact_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Evaluate production readiness decision record & approval matrix receipt fail-closed."""
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "decision": "block",
            "valid": False,
            "operational_approval_granted": False,
            "violations": ["invalid_receipt"],
        }

    if receipt.get("work_item") != "UAD-E20-WP06-T01":
        violations.append("unexpected_work_item")
    if receipt.get("parent") != "UAD-E20-WP06":
        violations.append("unexpected_parent")
    if receipt.get("version") != CANDIDATE_VERSION:
        violations.append("unexpected_version")
    if receipt.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        violations.append("unexpected_schema_version")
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
    art_digest, img_digests, schema_ver = _check_decision_record(
        receipt, root, artifact_bytes, violations
    )
    _check_input_digests_and_deps(receipt, root, violations)
    _check_approval_matrix(receipt, root, art_digest, img_digests, schema_ver, violations)
    _check_collections_boundary(receipt, violations)
    _check_matrix_and_non_covered(receipt, root, violations)

    expected_decision = "synthetic_production_readiness_verified_no_operational_approval"
    if receipt.get("overall_decision") != expected_decision:
        violations.append("unexpected_overall_decision")

    return {
        "decision": "verified_no_operational_approval" if not violations else "block",
        "valid": not violations,
        "operational_approval_granted": False,
        "violations": violations,
    }


def evaluate_production_promotion_gate(
    receipt: dict[str, Any],
    *,
    approvals: dict[str, dict[str, Any]] | None = None,
    root: Path = ROOT,
    artifact_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Fail-closed production promotion gate checking evidence + 4 sign-offs + release_owner.

    With the committed synthetic receipt (where human_operational_signoff is 'not_run'
    and operational_approval_granted is False), promotion ALWAYS remains blocked.
    When synthetic test-only `approvals` overrides are supplied in memory, the gate
    still fails closed on missing evidence, self-approval, advisory-AI-only approvals,
    or digest/schema mismatches.
    """
    readiness = evaluate_production_readiness_receipt(
        receipt, root=root, artifact_bytes=artifact_bytes
    )
    violations = list(readiness["violations"])

    dr = receipt.get("decision_record") or {}
    art_digest = str(dr.get("artifact_digest", ""))
    img_digests = dr.get("image_digests") or {}
    schema_ver = str(dr.get("schema_version", ""))

    if approvals is None:
        matrix = receipt.get("approval_matrix") or []
        by_pillar = {str(item.get("pillar", "")): item for item in matrix}
        for pillar in REQUIRED_SIGNOFF_PILLARS:
            entry = by_pillar.get(pillar)
            if not entry or entry.get("human_operational_signoff") != "approved":
                violations.append(f"missing_human_signoff:{pillar}")
        if (receipt.get("execution_controls") or {}).get("operational_approval_granted") is not True:
            violations.append("operational_approval_not_granted")
    else:
        for pillar in REQUIRED_SIGNOFF_PILLARS:
            signoff = approvals.get(pillar)
            if not isinstance(signoff, dict) or signoff.get("approved") is not True:
                violations.append(f"missing_human_signoff:{pillar}")
                continue
            if signoff.get("advisory_ai_only") is True:
                violations.append(f"advisory_ai_signoff_rejected:{pillar}")
            if not signoff.get("approver_id") or signoff.get("approver_id") == signoff.get("author_id"):
                violations.append(f"self_or_anonymous_approval_rejected:{pillar}")
            if not _valid_role_exists(signoff.get("owner_role"), root):
                violations.append(f"invalid_signoff_role:{pillar}")
            if signoff.get("artifact_digest") != art_digest:
                violations.append(f"signoff_artifact_digest_mismatch:{pillar}")
            if signoff.get("image_digests") != img_digests:
                violations.append(f"signoff_image_digests_mismatch:{pillar}")
            if signoff.get("schema_version") != schema_ver:
                violations.append(f"signoff_schema_version_mismatch:{pillar}")

    return {
        "promotion_allowed": not violations,
        "decision": "promote" if not violations else "block",
        "violations": violations,
        "operational_approval_granted": False if violations else True,
    }
