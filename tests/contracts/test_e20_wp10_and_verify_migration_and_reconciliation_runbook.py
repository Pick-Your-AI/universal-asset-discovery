"""Contract tests for the migration & reconciliation runbook (UAD-E20-WP10-T01, #1477).

Exercises the offline disposable three-schema rehearsal harness, compares
`docs/release/migration.md` against `tests/fixtures/release/e20-wp10/receipt.json`,
and verifies real repository migration SQL & synthetic release trees without
live network or production data.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


harness = _load_module(
    "e20_wp10_and_verify_migration_and_reconciliation_runbook",
    HERE / "e20_wp10_and_verify_migration_and_reconciliation_runbook.py",
)
verify_postgres = _load_module(
    "e20_wp10_verify_postgres_ref",
    ROOT / "database" / "verify_postgres.py",
)
migrate_releases = _load_module(
    "e20_wp10_migrate_releases_ref",
    ROOT / "database" / "migrate" / "releases" / "migrate.py",
)

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp10" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "migration.md"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
DEVICE_A = "15941709-aeca-49bd-bad5-7bda6f21a620"
DEVICE_B = "00000000-0000-4000-8000-000000000d03"
CREATED_AT = "2026-01-01T00:00:00Z"


def _load_receipt() -> dict:
    return json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))


def _load_dual_source() -> list[dict]:
    return json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


def _malformed_row() -> dict:
    return {
        "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
        "source_record_id": "synthetic-malformed-row-001",
        "device_id": "not-a-valid-uuid",
        "observation_id": "00000000-0000-4000-8000-000000009999",
        "observed_at": "invalid-timestamp",
        "ingested_at": "",
        "schema_version": "1.0.0",
        "collector_version": "fixture-1",
        "raw_value": {"label": "Example Malformed CPU"},
        "normalized_value": {"kind": "cpu"},
    }


def test_disposable_rehearsal_matches_receipt_reconciliation_and_preserves_lineage() -> None:
    receipt = _load_receipt()
    dual_source = _load_dual_source()
    target = harness.DisposableMigrationTarget("uad_migration_rehearsal_synthetic")
    try:
        target.bootstrap_and_apply_0001()
        before_counts = target.counts_by_schema()
        assert before_counts == {
            schema: rec["before_counts"]
            for schema, rec in receipt["reconciliation_by_schema"].items()
        }

        target.seed_tenant_and_device(TENANT_A, DEVICE_A, CREATED_AT)
        target.seed_tenant_and_device(TENANT_B, DEVICE_B, CREATED_AT)
        target.insert_device_label(DEVICE_A, TENANT_A, "Example CPU A")
        target.insert_device_label(DEVICE_B, TENANT_B, "Example GPU C")
        target.insert_hardware_product(
            "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f400001",
            "ExampleVendor",
            "Example CPU A",
            {"architecture": "x86_64", "logical_processors": 8},
        )
        target.insert_software_release(
            "8c2d0b5e-4e3f-4a71-8c1d-2e3f4a500001",
            "ExamplePublisher",
            "ExampleAgent",
            "1.0.0",
            {"spdx_license": "MIT"},
        )

        # Interruption 1: expand backfill failure rolls back atomically.
        with pytest.raises(harness.MigrationRehearsalError, match="INTERRUPTED_MIGRATION_STEP"):
            target.rehearse_expand_backfill_display_name(inject_failure=True)
        null_display = target.conn.execute(
            "SELECT count(*) FROM user_data__device_labels WHERE display_name IS NULL"
        ).fetchone()[0]
        assert null_display == 2

        # Clean retry succeeds.
        updated = target.rehearse_expand_backfill_display_name(inject_failure=False)
        assert updated == 2

        # Interruption 2: mid-batch backfill failure rolls back all batch rows.
        with pytest.raises(harness.MigrationRehearsalError, match="INTERRUPTED_BACKFILL_BATCH"):
            target.backfill_observations(TENANT_A, dual_source, inject_failure_after=1)
        assert target.counts_by_schema()["user_data"]["raw_envelopes"] == 0
        assert target.counts_by_schema()["user_data"]["observations"] == 0

        # Clean backfill with valid rows + 1 malformed row -> malformed row quarantined.
        batch_summary = target.backfill_observations(
            TENANT_A,
            [*dual_source, _malformed_row()],
            quarantine_invalid=True,
        )
        assert batch_summary == harness.BackfillBatchSummary(
            inserted=4, deduplicated_skips=0, quarantined=1
        )

        # Replay of valid rows -> zero duplicates, identical IDs preserved.
        replay_summary = target.backfill_observations(TENANT_A, dual_source)
        assert replay_summary == harness.BackfillBatchSummary(
            inserted=0, deduplicated_skips=2, quarantined=0
        )

        after_counts = target.counts_by_schema()
        mutations = target.mutations_by_schema()
        for schema, expected in receipt["reconciliation_by_schema"].items():
            assert after_counts[schema] == expected["after_counts"], schema
            assert mutations[schema] == expected["mutations"], schema

        # Verify preserved device UUID, timestamps, lineage, and explicit unverified catalog links.
        rows = target.conn.execute(
            "SELECT o.observation_id, o.device_id, o.source_id, o.source_record_id, "
            "o.observed_at, o.ingested_at, o.collector_version, o.schema_version, "
            "o.catalog_id, o.match_confidence, o.quality_state, r.payload_sha256 "
            "FROM user_data__observations o "
            "JOIN user_data__raw_envelopes r ON r.envelope_id = o.envelope_id "
            "ORDER BY o.source_record_id"
        ).fetchall()
        assert len(rows) == 2
        by_sr = {row["source_record_id"]: row for row in rows}
        for orig in dual_source:
            stored = by_sr[orig["source_record_id"]]
            assert stored["observation_id"] == orig["observation_id"]
            assert stored["device_id"] == orig["device_id"]
            assert stored["source_id"] == orig["source_id"]
            assert stored["observed_at"] == orig["observed_at"]
            assert stored["ingested_at"] == orig["ingested_at"]
            assert stored["collector_version"] == orig["collector_version"]
            assert stored["schema_version"] == orig["schema_version"]
            assert stored["catalog_id"] is None
            assert stored["match_confidence"] is None
            assert stored["quality_state"] == "partial"
            assert harness.SHA256_HEX_RE.fullmatch(stored["payload_sha256"])

        quarantined_rows = target.conn.execute(
            "SELECT quarantine_reason, payload_sha256 FROM user_data__quarantined_rows"
        ).fetchall()
        assert len(quarantined_rows) == 1
        assert "invalid_device_id" in quarantined_rows[0]["quarantine_reason"]
        assert "invalid_observed_at" in quarantined_rows[0]["quarantine_reason"]
    finally:
        target.close()


@pytest.mark.parametrize(
    "bad_patch, expected_reason",
    [
        ({"device_id": "invalid-uuid"}, "invalid_device_id"),
        ({"observed_at": "2026-01-01"}, "invalid_observed_at"),
        ({"ingested_at": ""}, "invalid_ingested_at"),
        ({"source_record_id": ""}, "invalid_source_record_id"),
        ({"schema_version": "9.9.9"}, "unsupported_schema_version"),
        ({"match_confidence": 0.9, "catalog_id": None}, "match_confidence_without_catalog_id"),
    ],
)
def test_malformed_rows_quarantine_and_strict_mode_rejects(
    bad_patch: dict, expected_reason: str
) -> None:
    base = _load_dual_source()[0]
    bad = {**base, **bad_patch}
    target = harness.DisposableMigrationTarget("uad_migration_test_malformed")
    try:
        target.bootstrap_and_apply_0001()
        target.seed_tenant_and_device(TENANT_A, DEVICE_A, CREATED_AT)

        summary = target.backfill_observations(TENANT_A, [bad], quarantine_invalid=True)
        assert summary.quarantined == 1
        assert summary.inserted == 0
        q_row = target.conn.execute(
            "SELECT quarantine_reason FROM user_data__quarantined_rows"
        ).fetchone()
        assert expected_reason in q_row["quarantine_reason"]

        with pytest.raises(harness.MigrationRehearsalError, match="MALFORMED_BACKFILL_ROW"):
            target.backfill_observations(TENANT_A, [bad], quarantine_invalid=False)
    finally:
        target.close()


@pytest.mark.parametrize("forbidden_key", sorted(harness.FORBIDDEN_CATALOG_KEYS))
def test_cross_schema_unit_leakage_into_catalogs_is_blocked(forbidden_key: str) -> None:
    target = harness.DisposableMigrationTarget("uad_migration_test_isolation")
    try:
        target.bootstrap_and_apply_0001()
        with pytest.raises(harness.MigrationRehearsalError, match="CROSS_SCHEMA_UNIT_DATA_REJECTED"):
            target.insert_hardware_product(
                "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f400099",
                "ExampleVendor",
                "Example Model",
                {"nested": {forbidden_key: "synthetic-value"}},
            )
        with pytest.raises(harness.MigrationRehearsalError, match="CROSS_SCHEMA_UNIT_DATA_REJECTED"):
            target.insert_software_release(
                "8c2d0b5e-4e3f-4a71-8c1d-2e3f4a500099",
                "ExamplePub",
                "ExampleApp",
                "1.0.0",
                {forbidden_key: "synthetic-value"},
            )
        counts = target.counts_by_schema()
        assert counts["hardware_catalog"]["hardware_products"] == 0
        assert counts["software_catalog"]["software_releases"] == 0
    finally:
        target.close()


@pytest.mark.parametrize(
    "mutation",
    [
        {"device_id": DEVICE_B},
        {"observed_at": "2026-02-02T00:00:00Z"},
        {"ingested_at": "2026-02-02T00:00:01Z"},
        {"observation_id": "00000000-0000-4000-8000-00000000aaaa"},
        {"raw_value": {"label": "Tampered CPU A", "logical_cpus": 16}},
    ],
)
def test_replay_mutating_lineage_or_timestamps_is_rejected(mutation: dict) -> None:
    records = _load_dual_source()
    target = harness.DisposableMigrationTarget("uad_migration_test_lineage")
    try:
        target.bootstrap_and_apply_0001()
        target.seed_tenant_and_device(TENANT_A, DEVICE_A, CREATED_AT)
        target.seed_tenant_and_device(TENANT_A, DEVICE_B, CREATED_AT)
        target.backfill_observations(TENANT_A, records[:1])

        mutated = {**records[0], **mutation}
        with pytest.raises(harness.MigrationRehearsalError, match="LINEAGE_MUTATION_REJECTED"):
            target.backfill_observations(TENANT_A, [mutated])
        assert target.counts_by_schema()["user_data"]["observations"] == 1
    finally:
        target.close()


def test_unsafe_target_name_is_rejected() -> None:
    with pytest.raises(harness.MigrationRehearsalError, match="UNSAFE_TARGET"):
        harness.DisposableMigrationTarget("prod_primary_database")


def test_receipt_evaluation_records_rehearsal_and_blocks_operational_approval() -> None:
    receipt = _load_receipt()
    rehearsal_result = harness.evaluate_migration_receipt(receipt, stage="rehearsal")
    assert rehearsal_result["decision"] == "recorded", rehearsal_result["violations"]
    assert rehearsal_result["operational_approval_granted"] is False

    # Operational stage must block due to not_run live PG check and operational_approval_granted=False.
    operational_result = harness.evaluate_migration_receipt(receipt, stage="operational")
    assert operational_result["decision"] == "block"
    assert "not_run_blocks_operational:live-postgres-container-execution" in operational_result["violations"]
    assert "operational_approval_not_granted" in operational_result["violations"]


def test_receipt_gate_rejects_unknown_disposition_digest_mismatch_and_failed_negative_control() -> None:
    base = _load_receipt()

    unknown_disp = copy.deepcopy(base)
    unknown_disp["checks"].append(
        {
            "id": "extra-unknown-case",
            "kind": "positive",
            "expected_disposition": "observed_pass",
            "actual_disposition": "unknown",
            "mutation_committed": False,
        }
    )
    res_unknown = harness.evaluate_migration_receipt(unknown_disp, stage="rehearsal")
    assert res_unknown["decision"] == "block"
    assert "unknown_disposition:extra-unknown-case:unknown" in res_unknown["violations"]

    bad_digest = copy.deepcopy(base)
    bad_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    res_digest = harness.evaluate_migration_receipt(bad_digest, stage="rehearsal")
    assert res_digest["decision"] == "block"
    assert "digest_mismatch:schemas/observations/v1.json" in res_digest["violations"]

    failed_neg = copy.deepcopy(base)
    for check in failed_neg["checks"]:
        if check["id"] == "neg-cross-schema-unit-leakage":
            check["actual_disposition"] = "observed_pass"
            check["mutation_committed"] = True
    res_neg = harness.evaluate_migration_receipt(failed_neg, stage="rehearsal")
    assert res_neg["decision"] == "block"
    assert "negative_control_not_blocked:neg-cross-schema-unit-leakage" in res_neg["violations"]

    undocumented_ns = copy.deepcopy(base)
    undocumented_ns["checks"].append(
        {
            "id": "undocumented-out-of-scope",
            "kind": "out_of_scope",
            "expected_disposition": "not_supported",
            "actual_disposition": "not_supported",
            "mutation_committed": False,
        }
    )
    res_ns = harness.evaluate_migration_receipt(undocumented_ns, stage="rehearsal")
    assert res_ns["decision"] == "block"
    assert "not_supported_undocumented:undocumented-out-of-scope" in res_ns["violations"]


def test_receipt_gate_rejects_implicit_deploy_compute_opt_in_and_row_count_drift() -> None:
    base = _load_receipt()

    bad_flags = copy.deepcopy(base)
    bad_flags["operational_approval_granted"] = True
    bad_flags["implicit_deploy_allowed"] = True
    bad_flags["compute_participation_opt_in"] = True
    res_flags = harness.evaluate_migration_receipt(bad_flags, stage="rehearsal")
    assert res_flags["decision"] == "block"
    assert "synthetic_rehearsal_cannot_grant_operational_approval" in res_flags["violations"]
    assert "implicit_deploy_allowed" in res_flags["violations"]
    assert "implicit_compute_opt_in" in res_flags["violations"]

    bad_counts = copy.deepcopy(base)
    bad_counts["reconciliation_by_schema"]["user_data"]["after_counts"]["observations"] = 99
    res_counts = harness.evaluate_migration_receipt(bad_counts, stage="rehearsal")
    assert res_counts["decision"] == "block"
    assert "row_count_math_mismatch:user_data" in res_counts["violations"]


def test_runbook_and_receipt_independently_agree_and_detect_drift() -> None:
    receipt = _load_receipt()
    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert harness.compare_runbook_and_receipt(runbook_text, receipt) == []

    drifted_receipt = copy.deepcopy(receipt)
    drifted_receipt["overall_decision"] = "rejected_by_independent_verifier"
    drifted_receipt["owner"] = "UNKNOWN_OWNER"
    mismatches = harness.compare_runbook_and_receipt(runbook_text, drifted_receipt)
    assert "missing_overall_decision" in mismatches
    assert "missing_owner" in mismatches


def test_repo_postgres_sql_and_synthetic_release_tree_pass_static_checks() -> None:
    forward = verify_postgres.FORWARD.read_text(encoding="utf-8")
    rollback = verify_postgres.ROLLBACK.read_text(encoding="utf-8")
    assert verify_postgres.check_sql(forward, rollback) == []

    releases, readers = migrate_releases.load(
        ROOT / "database" / "migrate" / "releases" / "synthetic"
    )
    assert [r.id for r in releases] == ["0001", "0002", "0003"]
    steps = migrate_releases.plan_upgrade(releases, [], {1}, target="0002")
    dry_sql = migrate_releases.render_dry_run(steps, readers, releases)
    assert dry_sql.startswith("BEGIN;\n")
    assert dry_sql.endswith("ROLLBACK;\n")
    assert "COMMIT" not in dry_sql
