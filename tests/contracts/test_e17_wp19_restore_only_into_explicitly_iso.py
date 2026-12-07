"""Offline contract tests for ops/backup/restore-drill.md
(UAD-E17-WP19 #1275, UAD-E17-WP19-T01 #1296, UAD-E17-WP19-T01-ST01 #1319).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only:
- Verifies target isolation (rejects production, staging, non-scratch names,
  non-empty scratch databases before mutating target state).
- Verifies pre-import encryption key, ciphertext/plaintext SHA-256 digest,
  schema_version, PostgreSQL 16 version bounds, and migration ledger parity.
- Verifies approved recovery-point log replay bounded by approved_recovery_cutoff_utc,
  ensuring synthetic deleted data is never reintroduced beyond the approved cutoff.
- Verifies three-collections separation, catalog unit-key prohibition, explicit
  nullability of unverified matches, synthetic UUID/UTC-timestamp/lineage parity,
  role/grant parity against deploy/postgres/access_matrix.json, forced RLS, and
  cross-tenant read probes.
- Verifies RPO/RTO bounds and independent verification before promotion eligibility.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
BACKUP_DIR = ROOT / "ops" / "backup"
DOC_PATH = BACKUP_DIR / "restore-drill.md"
MOD_PATH = BACKUP_DIR / "e17_wp19_restore_only_into_explicitly_iso.py"
FIXTURE_PATH = BACKUP_DIR / "e17-wp19-restore-drill-fixtures.json"
ACCESS_MATRIX_PATH = ROOT / "deploy" / "postgres" / "access_matrix.json"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp19_restore_only_into_explicitly_iso",
    MOD_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)


class StepClock:
    def __init__(self, step: float) -> None:
        self.step = step
        self.now = 0.0

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def _load_fixture_and_bundle() -> tuple[dict, dict, str]:
    fixture = m.load_json(FIXTURE_PATH)
    bundle = m.build_synthetic_bundle(fixture)
    key = bundle["policy"]["synthetic_key_material"]
    return fixture, bundle, key


# ---------------------------------------------------------------------------
# 1. Deliverables, structure, and doc parity
# ---------------------------------------------------------------------------


def test_required_deliverables_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file()
    assert MOD_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert ACCESS_MATRIX_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (BACKUP_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    fixture = m.load_json(FIXTURE_PATH)
    assert fixture["work_item"] == "UAD-E17-WP19-T01"
    assert fixture["issue_number"] == 1296
    assert fixture["parent_issue"] == 1275
    assert fixture["subtask_issue"] == 1319
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["operational_approval_granted"] is False

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP19-T01",
        "#1296",
        "#1275",
        "#1319",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "deploy/postgres/access_matrix.json",
        "approved_recovery_cutoff",
        *m.GATES,
    ):
        assert token in doc_text, token


# ---------------------------------------------------------------------------
# 2. Clean isolated restore, cutoff fencing, parity & cross-tenant probes
# ---------------------------------------------------------------------------


def test_clean_isolated_restore_meets_rpo_rto_parity_and_isolation() -> None:
    _, bundle, key = _load_fixture_and_bundle()
    target = m.ScratchSqliteTarget(name="uad_restore_scratch_e17_wp19_clean")
    report = m.run_isolated_restore_drill(bundle, target, decryption_key=key, clock=StepClock(0.25))

    assert report.failed_gate is None
    assert report.error_code is None
    assert report.promotion_eligible is True
    assert report.target_promoted is False
    assert report.target_mutated is True
    assert all(report.gates[g]["outcome"] == "pass" for g in m.GATES)

    # Timed RTO and RPO within recorded bounds
    assert report.measured_rto_seconds == 0.25
    assert report.measured_rto_seconds <= bundle["policy"]["max_rto_seconds"]
    assert report.measured_rpo_seconds == 2700.0
    assert 0.0 <= report.measured_rpo_seconds <= bundle["policy"]["max_rpo_seconds"]
    assert report.achieved_recovery_point_utc == "2026-12-01T00:45:00+00:00"

    # Post-cutoff entry seq=3 is fenced and never replayed
    assert report.skipped_post_cutoff_seqs == [3]

    # Source vs restore parity & deletion cutoff enforcement
    assert report.restore_report is not None
    assert report.restore_report["lineage_counts"] == {
        "user_data.tenants": 2,
        "user_data.devices": 2,
        "user_data.raw_envelopes": 3,
        "user_data.observations": 3,
        "hardware_catalog.hardware_products": 1,
        "software_catalog.software_releases": 1,
    }
    deleted_device = "00000000-0000-4000-8000-000000000102"
    deleted_env = "00000000-0000-4000-8000-000000000302"
    deleted_obs = "00000000-0000-4000-8000-000000000402"
    assert deleted_device not in report.restore_report["synthetic_uuids"]["user_data.devices"]
    assert deleted_env not in report.restore_report["synthetic_uuids"]["user_data.raw_envelopes"]
    assert deleted_obs not in report.restore_report["synthetic_uuids"]["user_data.observations"]

    # Unverified observations preserve null catalog_id & match_confidence
    assert report.restore_report["unverified_observation_ids"] == [
        "00000000-0000-4000-8000-000000000403",
        "00000000-0000-4000-8000-000000000404",
    ]

    # Cross-tenant probe and independent sign-off checks
    assert report.cross_tenant_probe == {
        "tenant_a_devices": 1,
        "tenant_b_devices": 1,
        "unset_tenant_rows": 0,
        "tenant_reader_raw_denied": True,
        "raw_reader_obs_denied": True,
        "catalog_reader_user_data_denied": True,
        "ingest_writer_select_denied": True,
    }
    assert report.independent_signoff is not None
    assert report.independent_signoff["deleted_data_reintroduced"] is False
    assert report.independent_signoff["cross_tenant_probe_passed"] is True


# ---------------------------------------------------------------------------
# 3. Target isolation negative controls (never mutate non-scratch targets)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "environment", "is_scratch"),
    [
        ("uad_production_primary", "production", False),
        ("uad_restore_scratch_prod", "production", True),
        ("uad_restore_scratch_staging", "staging", True),
        ("uad_restore_scratch_unflagged", "local_test", False),
        ("uad_primary", "local_test", True),
        ("postgres", "local_test", True),
    ],
)
def test_rejects_non_scratch_targets_before_mutation(name: str, environment: str, is_scratch: bool) -> None:
    _, bundle, key = _load_fixture_and_bundle()
    target = m.ScratchSqliteTarget(name=name, environment=environment, is_scratch=is_scratch)
    report = m.run_isolated_restore_drill(bundle, target, decryption_key=key)

    assert report.promotion_eligible is False
    assert report.failed_gate == "target_isolation"
    assert report.error_code == "non_scratch_target"
    assert report.target_mutated is False
    assert target.table_count() == 0
    for later_gate in m.GATES[1:]:
        assert report.gates[later_gate]["outcome"] == m.NOT_RUN_MARKER


def test_rejects_non_empty_scratch_target_before_mutation() -> None:
    _, bundle, key = _load_fixture_and_bundle()
    target = m.ScratchSqliteTarget(name="uad_restore_scratch_nonempty")
    target.db.execute("CREATE TABLE existing_table (id INTEGER PRIMARY KEY)")
    report = m.run_isolated_restore_drill(bundle, target, decryption_key=key)

    assert report.promotion_eligible is False
    assert report.failed_gate == "target_isolation"
    assert report.error_code == "target_not_empty"
    assert report.target_mutated is False


# ---------------------------------------------------------------------------
# 4. Pre-import schema, version, key, and digest negative controls
# ---------------------------------------------------------------------------


def test_rejects_schema_version_and_postgres_version_mismatches() -> None:
    _, bundle, key = _load_fixture_and_bundle()

    bad_schema = copy.deepcopy(bundle)
    bad_schema["manifest"]["schema_version"] = "2.0.0"
    r1 = m.run_isolated_restore_drill(bad_schema, m.ScratchSqliteTarget(), decryption_key=key)
    assert r1.failed_gate == "schema_and_manifest"
    assert r1.error_code == "schema_version_mismatch"
    assert r1.target_mutated is False

    bad_pg_manifest = copy.deepcopy(bundle)
    bad_pg_manifest["manifest"]["postgres_version_num"] = 170001
    r2 = m.run_isolated_restore_drill(bad_pg_manifest, m.ScratchSqliteTarget(), decryption_key=key)
    assert r2.failed_gate == "schema_and_manifest"
    assert r2.error_code == "unsupported_postgres_version"

    r3 = m.run_isolated_restore_drill(
        copy.deepcopy(bundle),
        m.ScratchSqliteTarget(postgres_version_num=150009),
        decryption_key=key,
    )
    assert r3.failed_gate == "schema_and_manifest"
    assert r3.error_code == "unsupported_postgres_version"

    bad_passive = copy.deepcopy(bundle)
    bad_passive["manifest"]["compute_opt_in_required"] = False
    r4 = m.run_isolated_restore_drill(bad_passive, m.ScratchSqliteTarget(), decryption_key=key)
    assert r4.failed_gate == "schema_and_manifest"
    assert r4.error_code == "invalid_manifest"


def test_rejects_wrong_key_and_corrupt_artifact_before_load() -> None:
    _, bundle, key = _load_fixture_and_bundle()
    wrong_key = bundle["policy"]["wrong_synthetic_key_material"]

    r_key = m.run_isolated_restore_drill(copy.deepcopy(bundle), m.ScratchSqliteTarget(), decryption_key=wrong_key)
    assert r_key.failed_gate == "digest_and_key"
    assert r_key.error_code == "wrong_decryption_key"
    assert r_key.target_mutated is False

    bad_keyref = copy.deepcopy(bundle)
    bad_keyref["envelope"]["key_ref"] = "kms://synthetic-kms/other-example-key"
    r_ref = m.run_isolated_restore_drill(bad_keyref, m.ScratchSqliteTarget(), decryption_key=key)
    assert r_ref.failed_gate == "digest_and_key"
    assert r_ref.error_code == "wrong_decryption_key"

    corrupt_bytes = copy.deepcopy(bundle)
    buf = bytearray(corrupt_bytes["envelope"]["ciphertext"])
    buf[5] ^= 0x55
    corrupt_bytes["envelope"]["ciphertext"] = bytes(buf)
    r_corrupt = m.run_isolated_restore_drill(corrupt_bytes, m.ScratchSqliteTarget(), decryption_key=key)
    assert r_corrupt.failed_gate == "digest_and_key"
    assert r_corrupt.error_code == "corrupt_artifact_digest"
    assert r_corrupt.target_mutated is False

    tampered_sha = copy.deepcopy(bundle)
    tampered_sha["manifest"]["plaintext_sha256"] = "0" * 64
    r_sha = m.run_isolated_restore_drill(tampered_sha, m.ScratchSqliteTarget(), decryption_key=key)
    assert r_sha.failed_gate == "digest_and_key"
    assert r_sha.error_code == "corrupt_artifact_digest"


# ---------------------------------------------------------------------------
# 5. Recovery-point log approval, sequence, and cutoff negative controls
# ---------------------------------------------------------------------------


def test_rejects_unapproved_corrupt_gapped_and_post_cutoff_recovery_logs() -> None:
    _, bundle, key = _load_fixture_and_bundle()

    unapproved = copy.deepcopy(bundle)
    unapproved["recovery_log"]["approved"] = False
    r1 = m.run_isolated_restore_drill(unapproved, m.ScratchSqliteTarget(), decryption_key=key)
    assert r1.failed_gate == "recovery_log_validation"
    assert r1.error_code == "unapproved_recovery_log"
    assert r1.target_mutated is False

    wrong_snap = copy.deepcopy(bundle)
    wrong_snap["recovery_log"]["snapshot_ref"] = "snap-e17-wp19-wrong-snapshot"
    r2 = m.run_isolated_restore_drill(wrong_snap, m.ScratchSqliteTarget(), decryption_key=key)
    assert r2.failed_gate == "recovery_log_validation"
    assert r2.error_code == "snapshot_ref_mismatch"

    tampered_log = copy.deepcopy(bundle)
    tampered_log["recovery_log"]["log_sha256"] = "f" * 64
    r3 = m.run_isolated_restore_drill(tampered_log, m.ScratchSqliteTarget(), decryption_key=key)
    assert r3.failed_gate == "recovery_log_validation"
    assert r3.error_code == "corrupt_recovery_log"

    gapped_log = copy.deepcopy(bundle)
    gapped_log["recovery_log"]["entries"][1]["seq"] = 4
    gapped_log["recovery_log"]["log_sha256"] = m.canonical_sha256(gapped_log["recovery_log"]["entries"])
    r4 = m.run_isolated_restore_drill(gapped_log, m.ScratchSqliteTarget(), decryption_key=key)
    assert r4.failed_gate == "recovery_log_validation"
    assert r4.error_code == "recovery_log_sequence_gap"

    r5 = m.run_isolated_restore_drill(
        copy.deepcopy(bundle),
        m.ScratchSqliteTarget(),
        decryption_key=key,
        replay_until_utc="2026-12-01T01:00:01+00:00",
    )
    assert r5.failed_gate == "recovery_log_validation"
    assert r5.error_code == "recovery_cutoff_exceeded"
    assert r5.target_mutated is False


# ---------------------------------------------------------------------------
# 6. Post-load parity, deletion reintroduction, catalog leak & role/RLS probes
# ---------------------------------------------------------------------------


def test_detects_deleted_data_reintroduction_and_catalog_unit_leaks() -> None:
    _, bundle, key = _load_fixture_and_bundle()

    def reinsert_deleted_device(t: m.ScratchSqliteTarget) -> None:
        t.db.execute(
            "INSERT INTO user_data__devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
            ("00000000-0000-4000-8000-000000000102", "00000000-0000-4000-8000-000000000001", "2026-12-01T01:20:00+00:00"),
        )
        t.db.commit()

    r_reintro = m.run_isolated_restore_drill(
        copy.deepcopy(bundle),
        m.ScratchSqliteTarget(),
        decryption_key=key,
        hooks={"integrity_and_parity": reinsert_deleted_device},
    )
    assert r_reintro.failed_gate == "integrity_and_parity"
    assert r_reintro.error_code == "deleted_data_reintroduced"
    assert r_reintro.promotion_eligible is False

    def leak_serial_to_hw_catalog(t: m.ScratchSqliteTarget) -> None:
        t.db.execute(
            "UPDATE hardware_catalog__hardware_products SET specs = ?",
            (json.dumps({"serial_number": "synthetic-leaked-unit-serial"}),),
        )
        t.db.commit()

    r_leak = m.run_isolated_restore_drill(
        copy.deepcopy(bundle),
        m.ScratchSqliteTarget(),
        decryption_key=key,
        hooks={"integrity_and_parity": leak_serial_to_hw_catalog},
    )
    assert r_leak.failed_gate == "integrity_and_parity"
    assert r_leak.error_code == "catalog_unit_leak"


def test_detects_role_grant_drift_and_rls_cross_tenant_breach() -> None:
    _, bundle, key = _load_fixture_and_bundle()

    # Grant drift: uad_tenant_reader unexpectedly granted SELECT on raw_envelopes
    drift_target = m.ScratchSqliteTarget()
    drift_target.grants["uad_tenant_reader"]["user_data.raw_envelopes"] = ["SELECT"]
    r_drift = m.run_isolated_restore_drill(copy.deepcopy(bundle), drift_target, decryption_key=key)
    assert r_drift.failed_gate == "roles_and_tenant_isolation"
    assert r_drift.error_code == "role_grant_drift"

    # RLS disabled on user_data.observations -> cross-tenant breach
    rls_target = m.ScratchSqliteTarget()
    rls_target.rls_forced_tables.discard("user_data.observations")
    r_rls = m.run_isolated_restore_drill(copy.deepcopy(bundle), rls_target, decryption_key=key)
    assert r_rls.failed_gate == "roles_and_tenant_isolation"
    assert r_rls.error_code == "cross_tenant_isolation_breach"


# ---------------------------------------------------------------------------
# 7. RPO/RTO boundaries, independent verification, and CLI suite
# ---------------------------------------------------------------------------


def test_rpo_rto_exact_boundaries_and_breaches() -> None:
    _, bundle, key = _load_fixture_and_bundle()

    # Exact RTO boundary passes (30.0 <= 30.0); 30.001 fails
    r_rto_ok = m.run_isolated_restore_drill(copy.deepcopy(bundle), m.ScratchSqliteTarget(), decryption_key=key, clock=StepClock(30.0))
    assert r_rto_ok.promotion_eligible is True
    assert r_rto_ok.measured_rto_seconds == 30.0

    r_rto_bad = m.run_isolated_restore_drill(copy.deepcopy(bundle), m.ScratchSqliteTarget(), decryption_key=key, clock=StepClock(30.001))
    assert r_rto_bad.failed_gate == "rpo_rto_bounds"
    assert r_rto_bad.error_code == "rto_breach"

    # Exact RPO boundary passes (achieved 00:45:00, incident 01:45:00 -> 3600s <= 3600s); 01:45:01 fails
    rpo_ok_bundle = copy.deepcopy(bundle)
    rpo_ok_bundle["snapshot_metadata"]["incident_occurred_at_utc"] = "2026-12-01T01:45:00+00:00"
    r_rpo_ok = m.run_isolated_restore_drill(rpo_ok_bundle, m.ScratchSqliteTarget(), decryption_key=key, clock=StepClock(0.05))
    assert r_rpo_ok.promotion_eligible is True
    assert r_rpo_ok.measured_rpo_seconds == 3600.0

    rpo_bad_bundle = copy.deepcopy(bundle)
    rpo_bad_bundle["snapshot_metadata"]["incident_occurred_at_utc"] = "2026-12-01T01:45:01+00:00"
    r_rpo_bad = m.run_isolated_restore_drill(rpo_bad_bundle, m.ScratchSqliteTarget(), decryption_key=key, clock=StepClock(0.05))
    assert r_rpo_bad.failed_gate == "rpo_rto_bounds"
    assert r_rpo_bad.error_code == "rpo_breach"

    # Future recovery point (incident before achieved point -> negative RPO) fails
    future_bundle = copy.deepcopy(bundle)
    future_bundle["snapshot_metadata"]["incident_occurred_at_utc"] = "2026-12-01T00:30:00+00:00"
    r_future = m.run_isolated_restore_drill(future_bundle, m.ScratchSqliteTarget(), decryption_key=key, clock=StepClock(0.05))
    assert r_future.failed_gate == "rpo_rto_bounds"
    assert r_future.error_code == "rpo_breach"


def test_independent_verification_rejects_self_approval_and_cli_passes() -> None:
    _, bundle, key = _load_fixture_and_bundle()
    r_self = m.run_isolated_restore_drill(
        bundle,
        m.ScratchSqliteTarget(),
        decryption_key=key,
        operator_id="synthetic-ops-runner",
        independent_verifier_id="synthetic-ops-runner",
        clock=StepClock(0.05),
    )
    assert r_self.failed_gate == "independent_verification"
    assert r_self.error_code == "self_approval_denied"
    assert r_self.promotion_eligible is False

    summary = m.run_fixture_suite(FIXTURE_PATH)
    assert summary["passed"] is True, summary["failures"]
    assert summary["scenario_count"] == 12

    proc = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_out = json.loads(proc.stdout)
    assert cli_out["passed"] is True
    assert cli_out["scenario_count"] == 12
    assert cli_out["failures"] == []
