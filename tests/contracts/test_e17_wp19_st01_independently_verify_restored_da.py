"""Offline stdlib-only contract tests for UAD-E17-WP19-T01-ST01 (#1319).

Independently verifies restored synthetic data against
``ops/backup/e17_wp19_restore_only_into_explicitly_iso.py``,
``ops/backup/restore-drill.md``, and ``deploy/postgres/access_matrix.json``
using the ST01 fixture ``tests/fixtures/ops/e17-wp19-st01/independently_verify_restored_da.json``:
- Tenant permissions & cross-tenant read probes across fixture roles
  (``uad_tenant_reader``, ``uad_raw_envelope_reader``, ``uad_catalog_reader``,
  ``uad_ingest_writer``, ``uad_app_reader``, ``uad_backup_reader``).
- Source vs. restore report parity (``snapshot_ref``, ``migration_release_id``,
  ``approved_recovery_cutoff_utc``, ``lineage_counts``, ``synthetic_uuids``,
  ``utc_timestamps``, ``lineage_links``, ``unverified_observation_ids``).
- Exact recovery cutoff enforcement (including ``== cutoff`` vs ``cutoff + 1s``)
  ensuring synthetic deleted data is never reintroduced beyond the cutoff.
- Fail-closed negative controls for cutoff, snapshot reference, deletion
  reintroduction, catalog unit-key leaks, role grant/attribute drift, RLS
  disablement, self-approval, and non-scratch targets.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

BACKUP_DIR = ROOT / "ops" / "backup"
DOC_PATH = BACKUP_DIR / "restore-drill.md"
MOD_PATH = BACKUP_DIR / "e17_wp19_restore_only_into_explicitly_iso.py"
PARENT_FIXTURE_PATH = BACKUP_DIR / "e17-wp19-restore-drill-fixtures.json"
ACCESS_MATRIX_PATH = ROOT / "deploy" / "postgres" / "access_matrix.json"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "ops"
    / "e17-wp19-st01"
    / "independently_verify_restored_da.json"
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\\\?Users\\\\?([A-Za-z0-9._-]+)\\\\?)"
)


def _load_parent_module() -> Any:
    """Load parent T01 module via spec_from_file_location with unique sys.modules key."""
    mod_name = "uad_e17_wp19_t01_restore_drill_st01_isolated"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


class StepClock:
    def __init__(self, step_seconds: float) -> None:
        self.step = step_seconds
        self.now = 0.0

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def _build_st01_bundle() -> tuple[dict[str, Any], str]:
    bundle = T01.build_synthetic_bundle(copy.deepcopy(ST01_FIXTURE))
    key = bundle["policy"]["synthetic_key_material"]
    return bundle, key


# ---------------------------------------------------------------------------
# 1. ST01 fixture hygiene, deliverables, and architectural alignment
# ---------------------------------------------------------------------------


def test_st01_fixture_hygiene_and_parent_doc_parity() -> None:
    assert ST01_FIXTURE_PATH.is_file()
    assert MOD_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ACCESS_MATRIX_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (BACKUP_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E17-WP19-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1319
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E17-WP19-T01"
    assert ST01_FIXTURE["parent_issue"] == 1296
    assert ST01_FIXTURE["epic_wp_issue"] == 1275
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False

    inv = ST01_FIXTURE["architectural_invariants"]
    assert inv["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert inv["unit_records_confined_to"] == "user_data"
    assert inv["preserve_source_payload_lineage"] is True
    assert inv["explicit_unverified_fields"] is True
    assert inv["passive_discovery_only"] is True
    assert inv["compute_opt_in_required"] is True
    assert inv["compute_execution_controls_present"] is False

    raw_fixture = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
    for rx, kind in SECRET_PATTERNS:
        assert rx.search(raw_fixture) is None, f"unexpected {kind} in ST01 fixture"
    assert LOCAL_HOME_PATH_RE.search(raw_fixture) is None

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP19-T01-ST01",
        "#1319",
        "independent_verification",
        "approved_recovery_cutoff",
        "source_report",
        "restore_report",
        "uad_tenant_reader",
        "uad_raw_envelope_reader",
        "uad_catalog_reader",
        "uad_ingest_writer",
    ):
        assert token in doc_text, token


# ---------------------------------------------------------------------------
# 2. Clean independent verification, exact cutoff fencing, and report parity
# ---------------------------------------------------------------------------


def test_st01_clean_independent_verification_and_report_parity() -> None:
    bundle, key = _build_st01_bundle()
    expected = ST01_FIXTURE["expected_positive_state"]
    target = T01.ScratchSqliteTarget(name=expected["target_name"])

    report = T01.run_isolated_restore_drill(
        bundle,
        target,
        decryption_key=key,
        clock=StepClock(0.25),
    )

    assert report.failed_gate is None
    assert report.error_code is None
    assert report.promotion_eligible is True
    assert report.target_promoted is False
    assert report.target_mutated is True
    assert all(report.gates[g]["outcome"] == "pass" for g in T01.GATES)

    # Exact recovery cutoff boundary: seq=2 (== cutoff) applied, seq=3 (cutoff + 1s) & seq=4 skipped
    assert report.achieved_recovery_point_utc == expected["expected_achieved_recovery_point_utc"]
    assert report.skipped_post_cutoff_seqs == expected["expected_skipped_post_cutoff_seqs"]
    assert report.measured_rpo_seconds == expected["expected_measured_rpo_seconds"]
    assert report.measured_rto_seconds == 0.25

    # Source vs restore report comparison across all parity dimensions
    assert report.restore_report is not None
    source_report = bundle["source_report"]
    for parity_key in (
        "snapshot_ref",
        "migration_release_id",
        "approved_recovery_cutoff_utc",
        "lineage_counts",
        "synthetic_uuids",
        "utc_timestamps",
        "lineage_links",
        "unverified_observation_ids",
        "migration_ledger",
    ):
        assert report.restore_report[parity_key] == source_report[parity_key], parity_key

    assert report.restore_report["lineage_counts"] == expected["expected_lineage_counts"]
    assert report.restore_report["unverified_observation_ids"] == expected["expected_unverified_observation_ids"]

    # Synthetic deleted data (erased at cutoff) and post-cutoff records never appear
    present_ids = {
        uid
        for table in ("user_data.devices", "user_data.raw_envelopes", "user_data.observations")
        for uid in report.restore_report["synthetic_uuids"][table]
    }
    for deleted_id in expected["expected_deleted_record_ids"]:
        assert deleted_id not in present_ids
    for post_cutoff_id in expected["expected_absent_post_cutoff_ids"]:
        assert post_cutoff_id not in present_ids

    # Backup reader confirms absence of deleted/post-cutoff records directly from restored SQLite tables
    all_restored_device_ids = {
        r["device_id"] for r in target.query_as_role("uad_backup_reader", "user_data.devices")
    }
    all_restored_env_ids = {
        r["envelope_id"] for r in target.query_as_role("uad_backup_reader", "user_data.raw_envelopes")
    }
    all_restored_obs_ids = {
        r["observation_id"] for r in target.query_as_role("uad_backup_reader", "user_data.observations")
    }
    assert "00000000-0000-4000-8000-000000001102" not in all_restored_device_ids
    assert "00000000-0000-4000-8000-000000001302" not in all_restored_env_ids
    assert "00000000-0000-4000-8000-000000001402" not in all_restored_obs_ids
    assert "00000000-0000-4000-8000-000000001305" not in all_restored_env_ids
    assert "00000000-0000-4000-8000-000000001405" not in all_restored_obs_ids

    # Unverified observations keep null catalog_id & match_confidence and quality_state == "unknown"
    obs_rows = target.query_as_role("uad_backup_reader", "user_data.observations")
    unverified_rows = [
        r for r in obs_rows if r["observation_id"] in expected["expected_unverified_observation_ids"]
    ]
    assert len(unverified_rows) == 2
    for row in unverified_rows:
        assert row["catalog_id"] is None
        assert row["match_confidence"] is None
        assert row["quality_state"] == "unknown"

    assert report.cross_tenant_probe == expected["expected_cross_tenant_probe"]
    assert report.independent_signoff == {
        "operator_id": ST01_FIXTURE["snapshot_metadata"]["operator_id"],
        "independent_verifier_id": ST01_FIXTURE["snapshot_metadata"]["independent_verifier_id"],
        "snapshot_ref": ST01_FIXTURE["snapshot_metadata"]["snapshot_ref"],
        "approved_recovery_cutoff_utc": ST01_FIXTURE["snapshot_metadata"]["approved_recovery_cutoff_utc"],
        "migration_release_id": ST01_FIXTURE["recovery_policy"]["migration_release_id"],
        "cross_tenant_probe_passed": True,
        "deleted_data_reintroduced": False,
    }

    # Parent T01 fixture suite continues to pass intact
    parent_summary = T01.run_fixture_suite(PARENT_FIXTURE_PATH)
    assert parent_summary["passed"] is True, parent_summary["failures"]


# ---------------------------------------------------------------------------
# 3. Fixture role permission matrix & cross-tenant read probes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "probe",
    ST01_FIXTURE["role_permission_probes"],
    ids=[p["probe_id"] for p in ST01_FIXTURE["role_permission_probes"]],
)
def test_st01_role_permission_probes_and_cross_tenant_isolation(probe: dict[str, Any]) -> None:
    bundle, key = _build_st01_bundle()
    target = T01.ScratchSqliteTarget(name="uad_restore_scratch_e17_wp19_st01_probe")
    report = T01.run_isolated_restore_drill(bundle, target, decryption_key=key, clock=StepClock(0.05))
    assert report.promotion_eligible is True

    if probe["expected_allowed"]:
        rows = target.query_as_role(
            probe["role"],
            probe["table"],
            tenant_id=probe["tenant_id"],
        )
        assert len(rows) == probe["expected_row_count"]
        if probe["expected_tenant_ids"]:
            expected_tenants = set(probe["expected_tenant_ids"])
            assert {r["tenant_id"] for r in rows} == expected_tenants
    else:
        with pytest.raises(PermissionError):
            target.query_as_role(
                probe["role"],
                probe["table"],
                tenant_id=probe["tenant_id"],
            )


# ---------------------------------------------------------------------------
# 4. Fail-closed negative controls (ST01 fixture-driven)
# ---------------------------------------------------------------------------


def _run_negative_case(case_id: str) -> Any:
    bundle, key = _build_st01_bundle()
    target = T01.ScratchSqliteTarget(name="uad_restore_scratch_e17_wp19_st01_neg")
    kwargs: dict[str, Any] = {"decryption_key": key, "clock": StepClock(0.05)}

    if case_id == "replay_past_cutoff_by_one_second":
        kwargs["replay_until_utc"] = "2026-12-01T01:00:01+00:00"
    elif case_id == "unapproved_recovery_log":
        bundle["recovery_log"]["approved"] = False
    elif case_id == "snapshot_ref_mismatch_log_vs_manifest":
        bundle["recovery_log"]["snapshot_ref"] = "snap-e17-wp19-st01-wrong"
    elif case_id == "corrupt_recovery_log_digest":
        bundle["recovery_log"]["log_sha256"] = "f" * 64
    elif case_id == "recovery_log_sequence_gap":
        bundle["recovery_log"]["entries"][1]["seq"] = 99
        bundle["recovery_log"]["log_sha256"] = T01.canonical_sha256(bundle["recovery_log"]["entries"])
    elif case_id == "deleted_device_reintroduced_post_load":
        def reinsert_device(t: Any) -> None:
            t.db.execute(
                "INSERT INTO user_data__devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
                (
                    "00000000-0000-4000-8000-000000001102",
                    "00000000-0000-4000-8000-000000001001",
                    "2026-12-01T01:00:01+00:00",
                ),
            )
            t.db.commit()

        kwargs["hooks"] = {"integrity_and_parity": reinsert_device}
    elif case_id == "deleted_envelope_reintroduced_post_load":
        def reinsert_envelope(t: Any) -> None:
            t.db.execute(
                "INSERT INTO user_data__devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
                (
                    "00000000-0000-4000-8000-000000001102",
                    "00000000-0000-4000-8000-000000001001",
                    "2026-12-01T01:00:01+00:00",
                ),
            )
            t.db.execute(
                """
                INSERT INTO user_data__raw_envelopes (
                    envelope_id, tenant_id, device_id, source_id, source_record_id,
                    observed_at, ingested_at, collector_version, schema_version,
                    raw_value, payload_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "00000000-0000-4000-8000-000000001302",
                    "00000000-0000-4000-8000-000000001001",
                    "00000000-0000-4000-8000-000000001102",
                    "00000000-0000-4000-8000-000000001202",
                    "synthetic-st01-boinc-002-post-cutoff",
                    "2026-12-01T01:00:01+00:00",
                    "2026-12-01T01:00:01+00:00",
                    "1.0.0",
                    "1.0.0",
                    json.dumps({"synthetic_probe": "post_cutoff_reintro"}),
                    "5" * 64,
                ),
            )
            t.db.commit()

        kwargs["hooks"] = {"integrity_and_parity": reinsert_envelope}
    elif case_id == "catalog_unit_serial_leak_hw":
        def leak_hw_serial(t: Any) -> None:
            t.db.execute(
                "UPDATE hardware_catalog__hardware_products SET specs = ?",
                (json.dumps({"serial_number": "synthetic-leaked-serial-st01"}),),
            )
            t.db.commit()

        kwargs["hooks"] = {"integrity_and_parity": leak_hw_serial}
    elif case_id == "catalog_unit_device_leak_sw":
        def leak_sw_device(t: Any) -> None:
            t.db.execute(
                "UPDATE software_catalog__software_releases SET metadata = ?",
                (json.dumps({"device_id": "00000000-0000-4000-8000-000000001101"}),),
            )
            t.db.commit()

        kwargs["hooks"] = {"integrity_and_parity": leak_sw_device}
    elif case_id == "unverified_obs_with_confidence":
        def set_unverified_confidence(t: Any) -> None:
            t.db.execute(
                "UPDATE user_data__observations SET match_confidence = 0.75 WHERE catalog_id IS NULL"
            )
            t.db.commit()

        kwargs["hooks"] = {"integrity_and_parity": set_unverified_confidence}
    elif case_id == "lineage_count_drift_source_vs_restore":
        bundle["source_report"]["lineage_counts"]["user_data.observations"] = 99
    elif case_id == "source_restore_snapshot_ref_mismatch":
        bundle["source_report"]["snapshot_ref"] = "snap-e17-wp19-st01-divergent"
    elif case_id == "source_restore_migration_release_mismatch":
        bundle["source_report"]["migration_release_id"] = "9999"
    elif case_id == "source_restore_cutoff_mismatch":
        bundle["source_report"]["approved_recovery_cutoff_utc"] = "2026-12-01T00:59:59+00:00"
    elif case_id == "grant_drift_tenant_reader_raw_envelopes":
        target.grants["uad_tenant_reader"]["user_data.raw_envelopes"] = ["SELECT"]
    elif case_id == "grant_drift_ingest_writer_select":
        target.grants["uad_ingest_writer"]["user_data.devices"] = ["SELECT", "INSERT"]
    elif case_id == "role_attr_drift_tenant_reader_bypassrls":
        target.roles["uad_tenant_reader"]["bypassrls"] = True
    elif case_id == "rls_not_forced_user_data_observations":
        target.rls_forced_tables.discard("user_data.observations")
    elif case_id == "rls_disabled_user_data_raw_envelopes":
        target.rls_enabled_tables.discard("user_data.raw_envelopes")
    elif case_id == "operator_self_approval_denied":
        kwargs["independent_verifier_id"] = bundle["snapshot_metadata"]["operator_id"]
    elif case_id == "empty_verifier_denied":
        kwargs["independent_verifier_id"] = ""
    elif case_id == "non_scratch_production_target":
        target = T01.ScratchSqliteTarget(
            name="uad_production_primary",
            environment="production",
            is_scratch=False,
        )
    else:
        raise AssertionError(f"unhandled negative control case_id: {case_id}")

    return T01.run_isolated_restore_drill(bundle, target, **kwargs)


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_control_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_control_cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    report = _run_negative_case(case["case_id"])

    assert report.promotion_eligible is case["expected_promotable"]
    assert report.target_promoted is False
    assert report.failed_gate == case["expected_failed_gate"]
    assert report.error_code == case["expected_error_code"]
    assert report.target_mutated is case["expected_target_mutated"]
    assert report.independent_signoff is None

    failed_idx = T01.GATES.index(case["expected_failed_gate"])
    for earlier_gate in T01.GATES[:failed_idx]:
        assert report.gates[earlier_gate]["outcome"] == "pass"
    assert report.gates[case["expected_failed_gate"]]["outcome"] == "fail"
    for later_gate in T01.GATES[failed_idx + 1 :]:
        assert report.gates[later_gate]["outcome"] == T01.NOT_RUN_MARKER


def test_st01_gate9_catches_lineage_counts_mismatch_directly() -> None:
    bundle, key = _build_st01_bundle()
    target = T01.ScratchSqliteTarget(name="uad_restore_scratch_e17_wp19_st01_gate9")

    def tamper_source_counts_after_gate6(_: Any) -> None:
        bundle["source_report"]["lineage_counts"]["user_data.devices"] = 999

    report = T01.run_isolated_restore_drill(
        bundle,
        target,
        decryption_key=key,
        clock=StepClock(0.05),
        hooks={"independent_verification": tamper_source_counts_after_gate6},
    )

    assert report.promotion_eligible is False
    assert report.target_promoted is False
    assert report.failed_gate == "independent_verification"
    assert report.error_code == "source_restore_report_mismatch"
    assert report.independent_signoff is None
