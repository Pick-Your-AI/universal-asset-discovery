"""Offline contract tests for migrations/checks/ (UAD-E17-WP09-T01 #1286, #1309).

100% offline by default using the disposable three-schema SQLite target and
synthetic N-1 / expand / contract fixtures. Optional live PostgreSQL 16 tests
run only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is explicitly set.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import shutil
import sqlite3
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECKS_DIR = ROOT / "migrations" / "checks"
MOD_PATH = CHECKS_DIR / "e17_wp09_gate_schema_changes_with_versioned_journal_valid.py"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp09_gate_schema_changes_with_versioned_journal_valid", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)

POLICY = m.load_policy()
RELEASES, READERS = m.load_releases()
R1, R2, R3 = RELEASES
SNAPSHOT = json.loads(m.N_MINUS_1_SNAPSHOT_PATH.read_text(encoding="utf-8"))
DOC = (ROOT / "docs" / "release" / "gate-schema-changes-with-versioned-journal-valid.md").read_text(
    encoding="utf-8"
)


def _copy_releases(tmp_path: Path) -> Path:
    dest = tmp_path / "releases"
    shutil.copytree(m.RELEASES_ROOT, dest)
    return dest


def _add_release(root: Path, name: str, manifest: dict, **sql_files: str) -> Path:
    rdir = root / name
    rdir.mkdir()
    (rdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for stem, content in sql_files.items():
        (rdir / f"{stem}.sql").write_text(content, encoding="utf-8")
    return rdir


def test_deliverables_layout_and_repo_conventions():
    assert CHECKS_DIR.is_dir()
    assert MOD_PATH.is_file()
    assert m.POLICY_PATH.is_file()
    assert m.READERS_PATH.is_file()
    assert m.N_MINUS_1_SNAPSHOT_PATH.is_file()
    assert (CHECKS_DIR / "README.md").is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "migrations" / "__init__.py").exists()
    assert not (CHECKS_DIR / "__init__.py").exists()
    assert not (CHECKS_DIR / "fixtures" / "__init__.py").exists()
    assert "migrations/checks/" in DOC
    assert "lock_timeout" in DOC and "uad_migrator" in DOC


def test_policy_validation_and_negative_mutations():
    assert m.validate_policy(POLICY) == []

    bad_role = copy.deepcopy(POLICY)
    bad_role["roles"]["migration_role"] = "uad_app_reader"
    assert any("migration_role" in p for p in m.validate_policy(bad_role))

    bad_compute = copy.deepcopy(POLICY)
    bad_compute["invariants"]["compute_participation_opt_in"] = True
    assert any("compute_participation_opt_in" in p for p in m.validate_policy(bad_compute))

    bad_lock = copy.deepcopy(POLICY)
    bad_lock["deadlines"]["lock_timeout_ms"] = 999999
    assert any("lock_timeout_ms" in p for p in m.validate_policy(bad_lock))

    bad_lease = copy.deepcopy(POLICY)
    bad_lease["lease"]["single_run_required"] = False
    assert any("single_run_required" in p for p in m.validate_policy(bad_lease))


@pytest.mark.parametrize(
    "name", ["lock_timeout", "statement_timeout", "idle_in_transaction_session_timeout"]
)
@pytest.mark.parametrize("value", ["0", "0s", "", "5 seconds", "999min", None])
def test_policy_rejects_deadline_strings_that_differ_from_checked_ms(name, value):
    bad = copy.deepcopy(POLICY)
    bad["deadlines"][name] = value
    assert any(f"deadlines.{name} must state" in p for p in m.validate_policy(bad))


def test_policy_accepts_equivalent_deadline_strings_and_requires_idle_ms():
    same = copy.deepcopy(POLICY)
    same["deadlines"]["lock_timeout"] = "5000ms"
    same["deadlines"]["statement_timeout"] = "30000"
    assert m.validate_policy(same) == []
    for idle_ms in (0, -1, "15000", True, None):
        bad = copy.deepcopy(POLICY)
        bad["deadlines"]["idle_in_transaction_session_timeout_ms"] = idle_ms
        assert any("idle_in_transaction_session_timeout_ms" in p for p in m.validate_policy(bad))


def test_numbered_releases_load_deterministically_with_checksums():
    assert [r.name for r in RELEASES] == [
        "0001_initial_three_schemas",
        "0002_display_name_expand",
        "0003_drop_label_contract",
    ]
    assert [sorted(r.readers) for r in RELEASES] == [[1], [1, 2], [2]]
    again, _ = m.load_releases()
    assert again == RELEASES
    assert len({r.checksum for r in RELEASES}) == 3


@pytest.mark.parametrize(
    "dir_name, manifest, sql_files, expected_msg",
    [
        (
            "0004_valid_expand",
            {"phase": "expand", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            None,
        ),
        (
            "Bad-Name",
            {"phase": "expand", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "NNNN_lowercase_name",
        ),
        (
            "0005_gap_skip",
            {"phase": "expand", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "non-contiguous",
        ),
        (
            "0003_duplicate_id",
            {"phase": "expand", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "duplicate or out-of-order",
        ),
        (
            "0004_drops_reader",
            {"phase": "expand", "readers": [1], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "preserve previous readers",
        ),
        (
            "0004_destructive_expand",
            {"phase": "expand", "readers": [2], "up": {"destructive": True}, "down": {"destructive": False}},
            {"up": "SELECT 1;", "up_archive": "SELECT 1;"},
            "cannot be destructive",
        ),
        (
            "0004_missing_archive",
            {"phase": "contract", "readers": [2], "up": {"destructive": True}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "requires up_archive.sql",
        ),
        (
            "0004_contract_retires_nothing",
            {"phase": "contract", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "must retire at least one previous reader",
        ),
        (
            "0004_unknown_reader",
            {"phase": "expand", "readers": [2, 99], "up": {"destructive": False}, "down": {"destructive": False}},
            {"up": "SELECT 1;"},
            "subset of readers.json",
        ),
    ],
)
def test_static_release_rules_fail_closed(tmp_path: Path, dir_name, manifest, sql_files, expected_msg):
    root = _copy_releases(tmp_path)
    _add_release(root, dir_name, manifest, **sql_files)
    if expected_msg is None:
        loaded, _ = m.load_releases(root, m.READERS_PATH)
        assert len(loaded) == 4
    else:
        with pytest.raises(m.ReleaseValidationError, match=expected_msg):
            m.load_releases(root, m.READERS_PATH)


def test_contract_release_still_listing_old_reader_fails_closed(tmp_path: Path):
    root = _copy_releases(tmp_path)
    manifest_path = root / "0003_drop_label_contract" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["readers"] = [1, 2]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(m.ReleaseValidationError, match="must retire at least one previous reader"):
        m.load_releases(root, m.READERS_PATH)


def test_first_release_cannot_be_contract(tmp_path: Path):
    root = tmp_path / "releases"
    root.mkdir()
    _add_release(
        root,
        "0001_contract_first",
        {"phase": "contract", "readers": [1], "up": {"destructive": False}, "down": {"destructive": False}},
        up="SELECT 1;",
    )
    with pytest.raises(m.ReleaseValidationError, match="must retire at least one previous reader"):
        m.load_releases(root, m.READERS_PATH)


def test_n_minus_1_upgrade_duplicate_ingestion_unknown_fields_and_repeat_noop():
    target = m.DisposableJournalTarget()
    try:
        ingest = target.load_n_minus_1_snapshot(SNAPSHOT)
        assert ingest == {"inserted": 3, "deduplicated_skips": 0, "quarantined": 0}
        assert target.compute_participation_opt_in is False

        # Duplicate ingestion batch is idempotently deduplicated.
        dup = target.ingest_observations(SNAPSHOT["duplicate_ingestion_batch"])
        assert dup == {"inserted": 0, "deduplicated_skips": 2, "quarantined": 0}

        # Unknown source fields preserved in raw_envelopes & flagged in observations.
        obs_rows = target.capture_lineage_snapshot()["observations"]
        raw_rows = target.capture_lineage_snapshot()["raw_envelopes"]
        unknown_obs = [o for o in obs_rows if o["source_record_id"] == "synthetic-fah-cpu-unknown-fields"][0]
        unknown_raw = [r for r in raw_rows if r["source_record_id"] == "synthetic-fah-cpu-unknown-fields"][0]
        assert "extra_vendor_flag" in json.loads(unknown_raw["raw_value"])
        assert "unknown_source_fields_preserved" in json.loads(unknown_obs["quality_reasons"])
        assert unknown_obs["catalog_id"] is None and unknown_obs["match_confidence"] is None

        before = target.capture_lineage_snapshot()
        expected_uuids = sorted(d["device_id"] for d in SNAPSHOT["devices"])
        assert [d["device_id"] for d in before["devices"]] == expected_uuids

        # Upgrade N-1 -> 0002 (expand) -> 0003 (contract) preserves all device UUIDs & lineage.
        target.upgrade(active_readers={1}, target="0002")
        assert target.capture_lineage_snapshot() == before

        token3 = m.PlannedStep(R3, "up", R3.readers).approval_token
        target.upgrade(active_readers={2}, approvals=[token3])
        assert target.capture_lineage_snapshot() == before

        # Repeat invocation is an explicit no-op and writes no duplicate journal rows.
        ledger_before = target.read_journal_events()
        assert target.upgrade(active_readers={2}, approvals=[token3]) == []
        assert target.read_journal_events() == ledger_before
        assert target.capture_lineage_snapshot() == before
    finally:
        target.close()


def test_duplicate_lineage_mutation_malformed_quarantine_and_catalog_boundary():
    target = m.DisposableJournalTarget()
    try:
        target.load_n_minus_1_snapshot(SNAPSHOT)
        # Conflicting duplicate mutating device_id fails closed.
        mutated_dup = copy.deepcopy(SNAPSHOT["duplicate_ingestion_batch"][0])
        mutated_dup["device_id"] = "00000000-0000-4000-8000-000000000d99"
        with pytest.raises(m.LineageMutationError, match="mutate lineage"):
            target.ingest_observations([mutated_dup])

        # Malformed records are quarantined, never silently dropped or mixed into observations.
        malformed = [
            {
                "envelope_id": "bad-uuid",
                "observation_id": "bad-uuid",
                "tenant_id": "not-a-uuid",
                "device_id": "not-a-uuid",
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-malformed-row",
                "observed_at": "2026-01-01T00:00:00Z",
                "ingested_at": "2026-01-01T00:00:01Z",
                "collector_version": "fixture-1",
                "schema_version": "1.0.0",
                "raw_value": {"label": "Bad"},
                "payload_sha256": "0" * 64,
            }
        ]
        res = target.ingest_observations(malformed)
        assert res == {"inserted": 0, "deduplicated_skips": 0, "quarantined": 1}
        q_count = target.conn.execute("SELECT count(*) FROM user_data__quarantined_rows").fetchone()[0]
        assert q_count == 1
    finally:
        target.close()

    # Catalog unit-data boundary rejects serial_number/device_id in hardware_catalog.
    bad_snap = copy.deepcopy(SNAPSHOT)
    bad_snap["hardware_products"][0]["specs"]["serial_number"] = "synthetic-unit-serial"
    bad_target = m.DisposableJournalTarget()
    try:
        with pytest.raises(m.CompatibilityGateError, match="serial_number"):
            bad_target.load_n_minus_1_snapshot(bad_snap)
    finally:
        bad_target.close()


def test_altered_migration_checksum_and_journal_drift_fail_closed(tmp_path: Path):
    root = _copy_releases(tmp_path)
    releases, readers = m.load_releases(root, m.READERS_PATH)
    target = m.DisposableJournalTarget(POLICY, releases, readers)
    try:
        target.upgrade(active_readers={1}, target="0002")
        applied = target.applied_releases()
        assert [rid for rid, _ in applied] == ["0001", "0002"]

        # Alter applied migration 0001 up.sql on disk -> ChecksumDriftError.
        up1 = root / "0001_initial_three_schemas" / "up.sql"
        up1.write_text(up1.read_text(encoding="utf-8") + "\n-- altered after apply\n", encoding="utf-8")
        altered_releases, _ = m.load_releases(root, m.READERS_PATH)
        with pytest.raises(m.ChecksumDriftError, match="checksum altered after apply"):
            m.plan_upgrade(altered_releases, applied, active_readers={1, 2})

        # Missing release gap or journal ahead of files -> ChecksumDriftError.
        with pytest.raises(m.ChecksumDriftError):
            m.plan_upgrade(releases, [("0002", R2.checksum)], active_readers={1, 2})
        with pytest.raises(m.ChecksumDriftError):
            m.plan_upgrade(releases[:1], applied, active_readers={1, 2})
        with pytest.raises(m.ChecksumDriftError):
            m.replay_journal([("0001", "up", R1.checksum), ("0001", "up", R1.checksum)])
        with pytest.raises(m.ChecksumDriftError):
            m.replay_journal([("0001", "up", R1.checksum), ("0002", "down", R2.checksum)])
    finally:
        target.close()


def test_single_run_lease_and_role_separation_and_rendered_sql():
    target = m.DisposableJournalTarget()
    try:
        target.load_n_minus_1_snapshot(SNAPSHOT)
        # Active lease held by runner-a blocks runner-b.
        target.acquire_lease("runner-a", "0002", now_epoch=1000, ttl_seconds=300)
        with pytest.raises(m.LeaseContentionError, match="runner-a"):
            target.upgrade(active_readers={1}, target="0002", holder_id="runner-b", now_epoch=1100)
        assert [rid for rid, _ in target.applied_releases()] == ["0001"]

        # Expired lease can be reclaimed cleanly after TTL boundary.
        target.upgrade(active_readers={1}, target="0002", holder_id="runner-b", now_epoch=1300)
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        assert target.active_lease(now_epoch=1301) is None

        # Non-migrator role cannot execute DDL.
        step3 = m.PlannedStep(R3, "up", R3.readers)
        with pytest.raises(m.RoleSeparationError, match="uad_migrator"):
            target.apply_step(
                step3,
                role="uad_app_reader",
                active_readers={2},
                approvals=[step3.approval_token],
            )
    finally:
        target.close()

    # Verify rendered PostgreSQL transaction SQL has role, lease, deadlines, and ledger.
    step2 = m.PlannedStep(R2, "up", R2.readers)
    sql = m.render_step_sql(step2, READERS, POLICY, approved=False)
    markers = [
        "SET LOCAL lock_timeout = '5s';",
        "SET LOCAL statement_timeout = '30s';",
        "SET LOCAL idle_in_transaction_session_timeout = '15s';",
        "SET LOCAL ROLE uad_migrator;",
        "pg_try_advisory_xact_lock",
        "public.uad_migration_lease",
        "ADD COLUMN display_name",
        "SET LOCAL ROLE uad_app_reader;",
        "reader_1_ok",
        "reader_2_ok",
        "ROLE_SEPARATION_VIOLATION",
        "public.uad_migration_ledger",
    ]
    positions = [sql.index(tok) for tok in markers]
    assert positions == sorted(positions)


def test_st01_expand_contract_readers_held_lock_and_interrupted_ddl():
    target = m.DisposableJournalTarget()
    try:
        target.load_n_minus_1_snapshot(SNAPSHOT)
        before_lineage = target.capture_lineage_snapshot()

        # At N-1 (0001): old reader 1 works; new reader 2 fails; 0001 rejects active reader 2.
        assert len(target.query_reader(1)) == 3
        with pytest.raises(sqlite3.OperationalError):
            target.query_reader(2)
        with pytest.raises(m.CompatibilityGateError, match="breaks active readers"):
            m.plan_upgrade(RELEASES, [], active_readers={2}, target="0001")

        # Interruption injected during 0002 expand DDL leaves zero partial columns and no version mark.
        step2 = m.PlannedStep(R2, "up", R2.readers)
        with pytest.raises(m.TransactionInterruptedError):
            target.apply_step(step2, active_readers={1}, inject_interruption=True)
        assert [rid for rid, _ in target.applied_releases()] == ["0001"]
        assert "display_name" not in target.table_columns("user_data__device_labels")
        assert target.capture_lineage_snapshot() == before_lineage

        # Clean retry succeeds -> overlap window serves BOTH v1 (1) and v2 (2).
        target.upgrade(active_readers={1}, target="0002")
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        r1_rows = target.query_reader(1, tenant_id="00000000-0000-4000-8000-00000000000a")
        r2_rows = target.query_reader(2, tenant_id="00000000-0000-4000-8000-00000000000a")
        assert len(r1_rows) == 2 and len(r2_rows) == 2
        assert [(r["device_id"], r["label"]) for r in r1_rows] == [
            (r["device_id"], r["display_name"]) for r in r2_rows
        ]

        # Contract 0003 refused while old reader 1 is active, or without valid content approval.
        step3 = m.PlannedStep(R3, "up", R3.readers)
        with pytest.raises(m.CompatibilityGateError, match="breaks active readers \\[1\\]"):
            m.plan_upgrade(RELEASES, target.applied_releases(), active_readers={1, 2}, approvals=[step3.approval_token])
        with pytest.raises(m.CompatibilityGateError, match="approve with up:0003:"):
            m.plan_upgrade(RELEASES, target.applied_releases(), active_readers={2})
        with pytest.raises(m.CompatibilityGateError):
            m.plan_upgrade(RELEASES, target.applied_releases(), active_readers={2}, approvals=["up:0003:" + "0" * 16])

        # Held lock exceeding lock_timeout boundary (5001ms > 5000ms) times out with zero partial version mark.
        with pytest.raises(m.LockTimeoutError, match="lock_timeout"):
            target.apply_step(
                step3,
                active_readers={2},
                approvals=[step3.approval_token],
                held_lock_duration_ms=5001,
                lock_timeout_ms=5000,
            )
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        assert "label" in target.table_columns("user_data__device_labels")
        assert len(target.query_reader(1)) == 3 and len(target.query_reader(2)) == 3

        # Disposable transaction interruption on 0003 rolls back archive + column drop completely.
        with pytest.raises(m.TransactionInterruptedError):
            target.apply_step(
                step3,
                active_readers={2},
                approvals=[step3.approval_token],
                inject_interruption=True,
            )
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        assert "label" in target.table_columns("user_data__device_labels")
        assert len(target.query_reader(1)) == 3 and len(target.query_reader(2)) == 3

        # Held lock within lock_timeout boundary (5000ms <= 5000ms) succeeds cleanly.
        target.apply_step(
            step3,
            active_readers={2},
            approvals=[step3.approval_token],
            held_lock_duration_ms=5000,
            lock_timeout_ms=5000,
        )
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002", "0003"]
        assert "label" not in target.table_columns("user_data__device_labels")
        assert len(target.query_reader(2)) == 3
        with pytest.raises(sqlite3.OperationalError):
            target.query_reader(1)

        # Rollback 0003 -> 0002 restores label from archive so both readers work again.
        target.rollback(active_readers={2}, target="0002")
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        assert len(target.query_reader(1)) == 3 and len(target.query_reader(2)) == 3
        assert target.capture_lineage_snapshot() == before_lineage
    finally:
        target.close()


def test_cli_check_only_json_redaction_and_live_guard(capsys, monkeypatch):
    assert m.main(["--check-only", "--json"]) == 0
    out = capsys.readouterr().out
    assert "SKIP live checks (--check-only)" in out
    m.assert_no_connection_data(out)
    parsed = json.loads(out.split("SKIP live checks", 1)[0].strip())
    assert parsed["connection_data_redacted"] is True
    assert parsed["compute_participation_opt_in"] is False
    assert parsed["held_lock_blocked"] is True
    assert parsed["interrupted_ddl_rolled_back"] is True
    assert parsed["applied_after_contract"] == ["0001", "0002", "0003"]

    with pytest.raises(ValueError, match="Connection data"):
        m.assert_no_connection_data({"dsn": "postgresql://user:example_pw@127.0.0.1:5432/uad"})

    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert m.main([]) == 2


@pytest.mark.skipif(
    m.admin_from_env() is None,
    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN",
)
def test_live_postgres_migration_journal_gate():
    result = m.run_live(m.admin_from_env())
    assert result["live_ledger_events"] == 3
    assert result["connection_data_redacted"] is True
