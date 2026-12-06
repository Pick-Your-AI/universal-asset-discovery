"""Offline contract tests for enforceable retention by data class (#1215).

Covers UAD-E16-WP13 (#1199), UAD-E16-WP13-T01 (#1215), UAD-E16-WP13-T01-ST01
(#1239), and UAD-E16-WP13-T01-ST02 (#1240) using Python 3.12+ stdlib + pytest:
  - Doc-sync parity between docs/security/retention.md and
    tests/fixtures/security/retention.json.
  - Complete class coverage (raw_lineage, device_observations,
    normalized_catalog_references, catalog_curated, audit_logs, platform_backups)
    with explicit owner, retention rule, expiry clock, and backup policy.
  - Fake clock checks around expiry boundaries, hold release, and late ingestion
    with exact affected record ID comparisons.
  - At-boundary, late, and future-dated synthetic input validation and evaluation.
  - Reprocessing preservation (observed_at preserved, TTL never extended, expired
    raw lineage fails closed).
  - Safe batched expiry job with repeatable cutoff_at, mid-scan restart across
    two tenants, idempotent rerun (0 additional changes), and unaffected active
    + catalog references.
  - Backup TTL expiry and restore-time tombstone + legal-hold reconciliation.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp13_enforceable_retention_by_data_class.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp13_enforceable_retention_by_data_class",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

CatalogCuratedEntry = MOD.CatalogCuratedEntry
ConsentState = MOD.ConsentState
DataClass = MOD.DataClass
FakeClock = MOD.FakeClock
LegalHold = MOD.LegalHold
RetentionAction = MOD.RetentionAction
RetentionError = MOD.RetentionError
RetentionErrorCode = MOD.RetentionErrorCode
RetentionRecord = MOD.RetentionRecord
RetentionStoreEngine = MOD.RetentionStoreEngine
TenantRetentionPolicy = MOD.TenantRetentionPolicy
parse_data_class_matrix_from_doc = MOD.parse_data_class_matrix_from_doc
parse_utc_timestamp = MOD.parse_utc_timestamp
validate_intake_timestamps = MOD.validate_intake_timestamps

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "retention.json"
DOC_PATH = HERE / "retention.md"
MINIMIZATION_FIXTURE = ROOT / "tests" / "fixtures" / "security" / "minimization.json"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _build_policy(raw_policy: dict, max_future_skew_seconds: int = 300) -> TenantRetentionPolicy:
    return TenantRetentionPolicy(
        tenant_id=raw_policy["tenant_id"],
        ttl={
            DataClass(cls_name): timedelta(seconds=seconds)
            for cls_name, seconds in raw_policy["ttl_seconds"].items()
        },
        consent_grace=timedelta(seconds=raw_policy["consent_grace_seconds"]),
        max_future_skew=timedelta(seconds=max_future_skew_seconds),
    )


def _record_from_dict(raw: dict) -> RetentionRecord:
    data_class = DataClass(raw["data_class"])
    collection = (
        "all_collections_platform_artifact"
        if data_class is DataClass.PLATFORM_BACKUPS
        else "user_data"
    )
    return RetentionRecord(
        record_id=raw["record_id"],
        tenant_id=raw["tenant_id"],
        data_class=data_class,
        observed_at=raw.get("observed_at"),
        ingested_at=raw["ingested_at"],
        created_at=raw["created_at"],
        payload_sha256=raw["payload_sha256"],
        device_id=raw.get("device_id"),
        source_id=raw.get("source_id"),
        source_record_id=raw.get("source_record_id"),
        reprocessed_at=raw.get("reprocessed_at"),
        catalog_id=raw.get("catalog_id"),
        match_confidence=raw.get("match_confidence"),
        unverified=raw.get("unverified", True),
        collection=collection,
    )


def _build_engine(start: str = "2026-01-01T00:00:00Z") -> tuple[dict, FakeClock, RetentionStoreEngine]:
    spec = _fixture()
    clock = FakeClock(start)
    engine = RetentionStoreEngine(clock=clock)
    skew = spec["max_future_skew_seconds"]
    for raw_pol in spec["synthetic_policies"].values():
        engine.set_policy(_build_policy(raw_pol, max_future_skew_seconds=skew))
    for raw_cat in spec["synthetic_catalog_entries"]:
        engine.add_catalog_entry(
            CatalogCuratedEntry(
                catalog_id=raw_cat["catalog_id"],
                collection=raw_cat["collection"],
                status=raw_cat["status"],
                attributes={
                    k: v
                    for k, v in raw_cat.items()
                    if k not in ("catalog_id", "collection", "status")
                },
            )
        )
    for raw_rec in spec["synthetic_records"]:
        engine.add_record(_record_from_dict(raw_rec))
    return spec, clock, engine


# ------------------------------------------------------------------ hygiene & doc-sync


def test_fixture_is_synthetic_and_secret_free() -> None:
    spec = _fixture()
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["silently_extend_retention"] is False
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "ghp_", "AKIA", "eyJ"):
        assert marker not in raw, marker


def test_doc_data_class_matrix_matches_fixture_and_minimization_classes() -> None:
    spec = _fixture()
    parsed = parse_data_class_matrix_from_doc(_doc())
    expected = [
        {
            "data_class": row["data_class"],
            "canonical_class": row["canonical_class"],
            "collection": row["collection"],
            "owner": row["owner"],
            "expiry_clock": row["expiry_clock"],
            "consent_scoped": row["consent_scoped"],
            "tombstone_on_expiry": row["tombstone_on_expiry"],
            "backup_policy": row["backup_policy"],
        }
        for row in spec["data_classes"]
    ]
    assert parsed == expected

    minimization = json.loads(MINIMIZATION_FIXTURE.read_text(encoding="utf-8"))
    allowed_canonical = set(minimization["retention_classes"])
    for row in expected:
        assert row["canonical_class"] in allowed_canonical
        assert row["owner"]
        assert row["expiry_clock"]
        assert row["backup_policy"]


# -------------------------------------------------------- collection isolation & fail-closed


def test_three_collection_boundaries_and_catalog_prohibited_fields() -> None:
    # CatalogCuratedEntry rejects unit/tenant identifiers.
    for bad_key in ("device_id", "unit_serial", "serial_number", "tenant_id", "user_id", "raw_value"):
        with pytest.raises(RetentionError) as exc_info:
            CatalogCuratedEntry(
                catalog_id="cat-bad-01",
                collection="hardware_catalog",
                attributes={bad_key: "synthetic-bad-value"},
            )
        assert exc_info.value.code == RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION

    # RetentionRecord forbids catalog_curated and wrong collections.
    with pytest.raises(RetentionError) as exc_cat:
        RetentionRecord(
            record_id="rec-bad-cat",
            tenant_id="11111111-1111-4111-8111-111111111111",
            data_class=DataClass.CATALOG_CURATED,
            ingested_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
            created_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
            payload_sha256="a" * 64,
        )
    assert exc_cat.value.code == RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION

    with pytest.raises(RetentionError) as exc_col:
        RetentionRecord(
            record_id="rec-bad-col",
            tenant_id="11111111-1111-4111-8111-111111111111",
            data_class=DataClass.DEVICE_OBSERVATIONS,
            observed_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
            ingested_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
            created_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
            payload_sha256="a" * 64,
            collection="hardware_catalog",
        )
    assert exc_col.value.code == RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION


def test_missing_policy_naive_timestamps_and_clock_rewind_fail_closed() -> None:
    spec, clock, engine = _build_engine()
    alpha = spec["tenants"]["alpha"]

    # Incomplete policy fails closed.
    with pytest.raises(RetentionError) as exc_pol:
        TenantRetentionPolicy(
            tenant_id=alpha,
            ttl={DataClass.RAW_LINEAGE: timedelta(days=30)},
        )
    assert exc_pol.value.code == RetentionErrorCode.POLICY_ERROR

    # Missing tenant policy blocks whole job before mutating any row.
    del engine.policies[spec["tenants"]["beta"]]
    clock.advance(timedelta(days=100))
    initial_count = len(engine.records)
    with pytest.raises(RetentionError) as exc_missing:
        engine.run_expiry_job("job-fail-closed-01")
    assert exc_missing.value.code == RetentionErrorCode.POLICY_ERROR
    assert len(engine.records) == initial_count
    assert engine.tombstones == {}

    # Naive timestamps fail closed.
    with pytest.raises(RetentionError) as exc_naive:
        parse_utc_timestamp(datetime(2026, 1, 1), "observed_at")
    assert exc_naive.value.code == RetentionErrorCode.INVALID_TIMESTAMP
    assert exc_naive.value.to_sanitized_dict()["details"] == {}

    # FakeClock cannot go backwards.
    with pytest.raises(RetentionError) as exc_rewind:
        clock.advance(timedelta(seconds=-1))
    assert exc_rewind.value.code == RetentionErrorCode.CLOCK_REWIND


# ------------------------------------ fake clock: expiry, hold release, late ingestion (#1215)


def test_fake_clock_around_expiry_hold_release_and_late_ingestion() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")
    scenario = spec["fake_clock_scenarios"]["expiry_and_hold_release"]
    hold_cfg = scenario["hold"]
    engine.place_hold(
        LegalHold(
            hold_id=hold_cfg["hold_id"],
            tenant_id=hold_cfg["tenant_id"],
            scope=hold_cfg["scope"],
            target_id=hold_cfg["target_id"],
            placed_at=parse_utc_timestamp(hold_cfg["placed_at"]),
        )
    )

    # 1. Before beta's 15-day raw expiry: zero records expire across either tenant.
    t_before_beta = parse_utc_timestamp(scenario["t_before_beta_raw_expiry"])
    clock.advance(t_before_beta - clock.now())
    dry_before_beta = engine.run_expiry_job("job-before-beta-raw", dry_run=True)
    assert dry_before_beta.expired_ids == ()
    assert "rec-alpha-raw-held-02" in dry_before_beta.held_ids

    # 2. Exact beta 15-day raw expiry boundary: only rec-beta-raw-01 expires (alpha untouched).
    t_at_beta = parse_utc_timestamp(scenario["t_at_beta_raw_expiry"])
    clock.advance(t_at_beta - clock.now())
    rep_beta = engine.run_expiry_job("job-at-beta-raw")
    assert list(rep_beta.expired_ids) == sorted(scenario["expected_expired_at_beta_boundary"])
    assert "rec-alpha-raw-01" in engine.records

    # 3. One second before alpha's 30-day raw expiry: zero additional records expire.
    t_before = parse_utc_timestamp(scenario["t_before_raw_expiry"])
    clock.advance(t_before - clock.now())
    dry_before = engine.run_expiry_job("job-before-raw", dry_run=True)
    assert dry_before.expired_ids == ()
    assert "rec-alpha-raw-held-02" in dry_before.held_ids

    # 4. Exact 30-day alpha raw expiry boundary:
    #    - rec-alpha-raw-01 and rec-alpha-raw-late-03 (late-ingested 24 days after observed_at!)
    #      expire immediately.
    #    - rec-alpha-raw-held-02 remains HELD.
    t_at = parse_utc_timestamp(scenario["t_at_raw_expiry"])
    clock.advance(t_at - clock.now())
    rep_boundary = engine.run_expiry_job("job-at-raw-boundary")
    assert list(rep_boundary.expired_ids) == sorted(scenario["expected_expired_at_raw_boundary"])
    assert list(rep_boundary.held_ids) == sorted(scenario["expected_held_at_raw_boundary"])
    for expired_id in scenario["expected_expired_at_raw_boundary"]:
        assert expired_id not in engine.records
        assert expired_id in engine.tombstones
    assert "rec-alpha-raw-held-02" in engine.records

    # 3. One second before hold release (2026-02-04T23:59:59Z): hold still active,
    #    so rec-alpha-raw-held-02 stays protected while rec-alpha-backup-08 (35d TTL) is not due yet.
    engine.release_hold(hold_cfg["hold_id"], released_at=hold_cfg["released_at"])
    t_before_rel = parse_utc_timestamp(scenario["t_before_hold_release"])
    clock.advance(t_before_rel - clock.now())
    rep_pre_rel = engine.run_expiry_job("job-pre-release")
    assert "rec-alpha-raw-held-02" in rep_pre_rel.held_ids
    assert "rec-alpha-raw-held-02" in engine.records

    # 4. Exact hold release instant (2026-02-05T00:00:00Z): rec-alpha-raw-held-02 expires.
    t_at_rel = parse_utc_timestamp(scenario["t_at_hold_release"])
    clock.advance(t_at_rel - clock.now())
    rep_rel = engine.run_expiry_job("job-at-release")
    assert list(rep_rel.expired_ids) == sorted(scenario["expected_expired_after_hold_release"])
    assert "rec-alpha-raw-held-02" not in engine.records
    assert "rec-alpha-raw-held-02" in engine.tombstones


# ------------------------------ ST01: at-boundary, late, and future-dated synthetic inputs


def test_at_boundary_late_future_and_audit_clock_inputs() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]
    dev1 = spec["devices"]["alpha_device_1"]
    cases = spec["fake_clock_scenarios"]["late_and_future_inputs"]

    # Boundary before vs exact TTL
    c_before = cases["at_boundary_before_ttl"]
    rec_before = RetentionRecord(
        record_id=c_before["record_id"],
        tenant_id=alpha,
        device_id=dev1,
        data_class=DataClass.RAW_LINEAGE,
        observed_at=c_before["observed_at"],
        ingested_at=c_before["ingested_at"],
        created_at=c_before["ingested_at"],
        payload_sha256="a" * 64,
    )
    assert engine.decide(rec_before, c_before["cutoff_at"]).action.value == c_before["expected_action"]

    c_exact = cases["at_boundary_exact_ttl"]
    rec_exact = RetentionRecord(
        record_id=c_exact["record_id"],
        tenant_id=alpha,
        device_id=dev1,
        data_class=DataClass.RAW_LINEAGE,
        observed_at=c_exact["observed_at"],
        ingested_at=c_exact["ingested_at"],
        created_at=c_exact["ingested_at"],
        payload_sha256="b" * 64,
    )
    assert engine.decide(rec_exact, c_exact["cutoff_at"]).action.value == c_exact["expected_action"]

    # Late ingestion arriving already past observed_at + ttl does NOT extend retention.
    c_late = cases["late_ingestion_already_expired"]
    rec_late = RetentionRecord(
        record_id=c_late["record_id"],
        tenant_id=alpha,
        device_id=dev1,
        data_class=DataClass.RAW_LINEAGE,
        observed_at=c_late["observed_at"],
        ingested_at=c_late["ingested_at"],
        created_at=c_late["ingested_at"],
        payload_sha256="c" * 64,
    )
    assert engine.decide(rec_late, c_late["cutoff_at"]).action.value == c_late["expected_action"]

    # Future-dated observed_at fails closed at intake and clamps anchor if evaluated.
    c_future = cases["future_dated_observed_at"]
    with pytest.raises(RetentionError) as exc_future:
        validate_intake_timestamps(
            observed_at=c_future["observed_at"],
            ingested_at=c_future["ingested_at"],
            max_future_skew=timedelta(seconds=spec["max_future_skew_seconds"]),
        )
    assert exc_future.value.code.value == c_future["expected_intake_error"]

    rec_future = RetentionRecord(
        record_id=c_future["record_id"],
        tenant_id=alpha,
        device_id=dev1,
        data_class=DataClass.RAW_LINEAGE,
        observed_at=c_future["observed_at"],
        ingested_at=c_future["ingested_at"],
        created_at=c_future["ingested_at"],
        payload_sha256="d" * 64,
    )
    assert engine.decide(rec_future, c_future["cutoff_at"]).action.value == c_future["expected_clamped_action"]

    # Post-cutoff ingestion is excluded from earlier repeatable cutoff.
    c_post = cases["post_cutoff_ingested"]
    rec_post = RetentionRecord(
        record_id=c_post["record_id"],
        tenant_id=alpha,
        device_id=dev1,
        data_class=DataClass.RAW_LINEAGE,
        observed_at=c_post["observed_at"],
        ingested_at=c_post["ingested_at"],
        created_at=c_post["ingested_at"],
        payload_sha256="e" * 64,
    )
    assert engine.decide(rec_post, c_post["cutoff_at"]).action.value == c_post["expected_eligibility"]

    # Audit logs explicitly use ingested_at compliance clock and stay retained on consent revocation.
    audit_rec = engine.records["rec-alpha-audit-07"]
    engine.set_consent(ConsentState(tenant_id=alpha, device_id=None, revoked_at="2026-01-05T00:00:00Z"))
    # observed_at + 365d = 2027-01-01T00:00:00Z, ingested_at = 2026-01-02T00:00:00Z -> retained!
    assert engine.decide(audit_rec, "2027-01-01T23:59:59Z").action is RetentionAction.RETAINED
    # ingested_at + 365d = 2027-01-02T00:00:00Z -> expired_ttl (not expired_consent).
    assert engine.decide(audit_rec, "2027-01-02T00:00:00Z").action is RetentionAction.EXPIRED_TTL


# ------------------------------------ reprocessing & consent & cross-tenant hold isolation


def test_reprocessing_preserves_clock_and_blocks_expired_sources() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]

    # Reprocess observation at day 25: preserves observed_at, never extends 90d TTL.
    updated_ref = engine.reprocess_record(
        "rec-alpha-catref-05",
        reprocessed_at="2026-01-26T00:00:00Z",
        catalog_id="cat-hw-synthetic-cpu-001",
        match_confidence=0.98,
        unverified=False,
    )
    assert updated_ref.observed_at == parse_utc_timestamp("2026-01-01T00:00:00Z")
    assert updated_ref.reprocessed_at == parse_utc_timestamp("2026-01-26T00:00:00Z")
    # 90 days from 2026-01-01 is 2026-04-01T00:00:00Z; must expire then despite day-25 reprocess.
    assert engine.decide(updated_ref, "2026-03-31T23:59:59Z").action is RetentionAction.RETAINED
    assert engine.decide(updated_ref, "2026-04-01T00:00:00Z").action is RetentionAction.EXPIRED_TTL

    # Reprocessing an already-expired source fails closed.
    with pytest.raises(RetentionError) as exc_exp:
        engine.reprocess_record("rec-alpha-raw-01", reprocessed_at="2026-02-01T00:00:00Z")
    assert exc_exp.value.code == RetentionErrorCode.SOURCE_EXPIRED

    # Expire rec-alpha-raw-01 -> tombstoned source also fails closed on reprocessing.
    clock.advance(timedelta(days=31))
    engine.run_expiry_job("job-reproc-expire")
    with pytest.raises(RetentionError) as exc_tomb:
        engine.reprocess_record("rec-alpha-raw-01", reprocessed_at="2026-02-01T00:00:00Z")
    assert exc_tomb.value.code == RetentionErrorCode.SOURCE_EXPIRED

    # Cross-tenant hold never protects alpha records.
    beta = spec["tenants"]["beta"]
    engine.place_hold(
        LegalHold(
            hold_id="hold-beta-tenant",
            tenant_id=beta,
            scope="tenant",
            target_id=None,
            placed_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
        )
    )
    assert engine.decide(engine.records["rec-alpha-obs-04"], "2026-04-01T00:00:00Z").action is RetentionAction.EXPIRED_TTL


def test_consent_revocation_scoped_to_consent_classes_and_overridden_by_hold() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]
    dev1 = spec["devices"]["alpha_device_1"]
    dev2 = spec["devices"]["alpha_device_2"]

    engine.place_hold(
        LegalHold(
            hold_id="hold-alpha-dev2-active",
            tenant_id=alpha,
            scope="device",
            target_id=dev2,
            placed_at=parse_utc_timestamp("2026-01-02T00:00:00Z"),
        )
    )
    engine.set_consent(ConsentState(tenant_id=alpha, device_id=None, revoked_at="2026-01-10T00:00:00Z"))

    # Alpha grace is 86400s -> expires at 2026-01-11T00:00:00Z.
    assert engine.decide(engine.records["rec-alpha-raw-01"], "2026-01-10T23:59:59Z").action is RetentionAction.RETAINED
    assert engine.decide(engine.records["rec-alpha-raw-01"], "2026-01-11T00:00:00Z").action is RetentionAction.EXPIRED_CONSENT
    assert engine.decide(engine.records["rec-alpha-obs-04"], "2026-01-11T00:00:00Z").action is RetentionAction.EXPIRED_CONSENT
    assert engine.decide(engine.records["rec-alpha-catref-05"], "2026-01-11T00:00:00Z").action is RetentionAction.EXPIRED_CONSENT

    # Legal hold on dev2 overrides consent revocation.
    assert engine.decide(engine.records["rec-alpha-raw-held-02"], "2026-01-11T00:00:00Z").action is RetentionAction.HELD
    assert dev1 != dev2

    # Audit logs and platform backups never expire from consent revocation.
    assert engine.decide(engine.records["rec-alpha-audit-07"], "2026-01-11T00:00:00Z").action is RetentionAction.RETAINED
    assert engine.decide(engine.records["rec-alpha-backup-08"], "2026-01-11T00:00:00Z").action is RetentionAction.RETAINED


# ------------------------------------ ST02: mid-scan restart, idempotency, catalog survival


def test_mid_scan_restart_two_tenants_and_idempotent_rerun() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    scenario = spec["fake_clock_scenarios"]["mid_scan_restart_two_tenants"]
    hold_cfg = spec["fake_clock_scenarios"]["expiry_and_hold_release"]["hold"]

    # Active hold on alpha device 2 (no release timestamp -> active across scan).
    engine.place_hold(
        LegalHold(
            hold_id="hold-alpha-dev2-persistent",
            tenant_id=hold_cfg["tenant_id"],
            scope=hold_cfg["scope"],
            target_id=hold_cfg["target_id"],
            placed_at=parse_utc_timestamp(hold_cfg["placed_at"]),
        )
    )

    cutoff = scenario["cutoff_at"]
    batch_size = scenario["batch_size"]
    crash_after = scenario["crash_after_batches"]

    # Phase 1: run 2 batches then simulate crash/stop midway through two tenants.
    part1 = engine.run_expiry_job(
        "job-st02-restart",
        cutoff_at=cutoff,
        batch_size=batch_size,
        stop_after_batches=crash_after,
    )
    assert part1.status == "paused_mid_scan"
    assert part1.batches_executed == crash_after
    # Tenant beta records have not been processed yet.
    assert "rec-beta-raw-01" in engine.records

    # Phase 2: resume same job_id with the same repeatable cutoff_at.
    part2 = engine.run_expiry_job(
        "job-st02-restart",
        cutoff_at=cutoff,
        batch_size=batch_size,
    )
    assert part2.status == "completed"

    all_expired = sorted(set(part1.expired_ids) | set(part2.expired_ids))
    assert all_expired == sorted(scenario["expected_expired_ids"])

    # Held record, unaffected active records across both tenants, and catalog entries remain intact.
    for held_id in scenario["expected_held_ids"]:
        assert held_id in engine.records
    for active_id in scenario["expected_unaffected_active_ids"]:
        assert active_id in engine.records
    for cat_id in scenario["expected_unaffected_catalog_ids"]:
        assert cat_id in engine.catalog_entries

    # Audit log record expired nothing and produced no tombstone.
    assert "rec-alpha-audit-07" not in engine.tombstones
    # Backup expired -> payload-free tombstone created.
    assert "rec-alpha-backup-08" in engine.tombstones
    assert not hasattr(engine.tombstones["rec-alpha-backup-08"], "raw_value")

    # Phase 3: rerunning the completed job OR starting a new scan at same cutoff changes 0 rows.
    rerun_same = engine.run_expiry_job("job-st02-restart", cutoff_at=cutoff, batch_size=batch_size)
    assert rerun_same.changed_rows == 0
    assert rerun_same.expired_ids == ()
    assert rerun_same.tombstones_written == ()

    rerun_fresh = engine.run_expiry_job("job-st02-rerun-fresh", cutoff_at=cutoff, batch_size=batch_size)
    assert rerun_fresh.changed_rows == 0
    assert rerun_fresh.expired_ids == ()
    assert rerun_fresh.tombstones_written == ()
    assert sorted(rerun_fresh.held_ids) == sorted(scenario["expected_held_ids"])

    # Reusing job_id with a different cutoff_at fails closed.
    with pytest.raises(RetentionError) as exc_mismatch:
        engine.run_expiry_job("job-st02-restart", cutoff_at="2026-04-06T00:00:00Z")
    assert exc_mismatch.value.code == RetentionErrorCode.JOB_CUTOFF_MISMATCH

    # Invalid batch size fails closed.
    with pytest.raises(RetentionError) as exc_batch:
        engine.run_expiry_job("job-bad-batch", cutoff_at=cutoff, batch_size=0)
    assert exc_batch.value.code == RetentionErrorCode.INVALID_BATCH_SIZE


# ------------------------------------ backup restore reconciliation (#1215 + E14-14 / E14-15)


def test_backup_restore_reconciliation_enforces_tombstones_holds_and_catalog_isolation() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")

    # Take snapshot at T0 containing records before expiry.
    snapshot_records = [
        engine.records["rec-alpha-raw-01"],
        engine.records["rec-alpha-raw-held-02"],
        engine.records["rec-alpha-catref-05"],
        engine.records["rec-alpha-catref-active-06"],
        engine.records["rec-alpha-audit-07"],
    ]
    snapshot_catalog = list(engine.catalog_entries.values())

    # Expire rec-alpha-raw-01 at day 35; place hold on rec-alpha-raw-held-02.
    engine.place_hold(
        LegalHold(
            hold_id="hold-restore-dev2",
            tenant_id=spec["tenants"]["alpha"],
            scope="device",
            target_id=spec["devices"]["alpha_device_2"],
            placed_at=parse_utc_timestamp("2026-01-10T00:00:00Z"),
        )
    )
    clock.advance(timedelta(days=35))
    engine.run_expiry_job("job-before-restore")
    assert "rec-alpha-raw-01" in engine.tombstones

    # Now advance to day 95 (rec-alpha-catref-05 also expired under current policy even without prior sweep).
    clock.advance(timedelta(days=60))
    restore_report = engine.reconcile_restore(
        "backup-synth-01",
        snapshot_records,
        snapshot_catalog,
    )
    assert restore_report.removed_ids == ("rec-alpha-catref-05", "rec-alpha-raw-01")
    assert restore_report.held_ids == ("rec-alpha-raw-held-02",)
    assert restore_report.kept_ids == ("rec-alpha-audit-07", "rec-alpha-catref-active-06")
    assert restore_report.catalog_kept_ids == (
        "cat-hw-synthetic-cpu-001",
        "cat-sw-synthetic-boinc-001",
    )
