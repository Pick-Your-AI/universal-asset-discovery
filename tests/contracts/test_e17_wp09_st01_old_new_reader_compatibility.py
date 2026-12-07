"""Offline contract tests for UAD-E17-WP09-T01-ST01 (#1309): old/new reader compatibility.

Exercises staged expand/contract reader compatibility across fixture API versions
(1.0.0 old reader and 1.1.0 new reader), held-lock timeouts, interrupted DDL
rollbacks, single-run leases, role separation, and three-schema lineage invariance
against the parent T01 module using 100% offline stdlib-only checks.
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
ST01_FIXTURES_PATH = CHECKS_DIR / "fixtures" / "st01_old_new_reader_compatibility_cases.json"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp09_gate_schema_changes_with_versioned_journal_valid",
    MOD_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)

POLICY = m.load_policy()
RELEASES, READERS = m.load_releases()
SNAPSHOT = json.loads(m.N_MINUS_1_SNAPSHOT_PATH.read_text(encoding="utf-8"))
ST01_CASES = json.loads(ST01_FIXTURES_PATH.read_text(encoding="utf-8"))

ERROR_TYPES = {
    "LockTimeoutError": m.LockTimeoutError,
    "TransactionInterruptedError": m.TransactionInterruptedError,
    "CompatibilityGateError": m.CompatibilityGateError,
    "LeaseContentionError": m.LeaseContentionError,
    "RoleSeparationError": m.RoleSeparationError,
    "ReleaseValidationError": m.ReleaseValidationError,
}


def _release_by_id(release_id: str, releases=RELEASES):
    for rel in releases:
        if rel.release_id == release_id:
            return rel
    raise AssertionError(f"unknown release_id {release_id!r}")


def _add_release(root: Path, dir_name: str, manifest: dict, **sql_files: str) -> Path:
    rdir = root / dir_name
    rdir.mkdir()
    (rdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for stem, content in sql_files.items():
        (rdir / f"{stem}.sql").write_text(content, encoding="utf-8")
    return rdir


def _assert_readers_state(target, working_readers: list[int], failing_readers: list[int]) -> list[dict]:
    queried: list[list[dict]] = []
    for ver in working_readers:
        rows = target.query_reader(ver)
        assert len(rows) == 3
        queried.append(rows)
    if len(queried) >= 2:
        baseline_ids = [r["device_id"] for r in queried[0]]
        for other in queried[1:]:
            assert [r["device_id"] for r in other] == baseline_ids
    for ver in failing_readers:
        with pytest.raises(sqlite3.OperationalError):
            target.query_reader(ver)
    return queried[0] if queried else []


def test_st01_fixture_and_parent_policy_alignment():
    assert ST01_FIXTURES_PATH.is_file()
    assert ST01_CASES["work_item"] == "UAD-E17-WP09-T01-ST01"
    assert ST01_CASES["parent_work_item"] == "UAD-E17-WP09-T01"
    assert ST01_CASES["issue"] == 1309
    assert ST01_CASES["parent_issue"] == 1286
    assert ST01_CASES["synthetic_only"] is True
    assert ST01_CASES["non_production"] is True
    assert ST01_CASES["contains_real_pii_or_serials"] is False
    assert ST01_CASES["compute_participation_opt_in"] is False

    m.assert_no_connection_data(ST01_CASES)
    assert m.validate_policy(POLICY) == []

    supported = POLICY["compatibility"]["supported_readers"]
    for ver_str, spec in ST01_CASES["staged_reader_versions"].items():
        ver = int(ver_str)
        assert supported[ver_str]["api_version"] == spec["api_version"]
        assert supported[ver_str]["role"] == spec["role"]
        assert supported[ver_str]["required_column"] == spec["required_column"]
        assert READERS[ver] == spec["expected_query"]

    assert not (ROOT / "db").exists()
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "migrations",
        CHECKS_DIR,
        CHECKS_DIR / "fixtures",
    ):
        assert not (no_init_dir / "__init__.py").exists()


def test_st01_staged_expand_contract_reader_compatibility_and_rollback():
    target = m.DisposableJournalTarget()
    try:
        ingest = target.load_n_minus_1_snapshot(SNAPSHOT)
        assert ingest == {"inserted": 3, "deduplicated_skips": 0, "quarantined": 0}
        assert target.compute_participation_opt_in is False
        baseline_lineage = target.capture_lineage_snapshot()

        transitions = {c["case_id"]: c for c in ST01_CASES["staged_transitions"]}

        # 1. N-1 baseline (0001): old reader v1 succeeds; new reader v2 fails.
        c1 = transitions["n_minus_1_baseline_0001"]
        assert [rid for rid, _ in target.applied_releases()] == c1["expected_applied_releases"]
        assert target.table_columns("user_data__device_labels") == c1["expected_columns"]
        _assert_readers_state(target, c1["expected_supported_readers"], c1["expected_failing_readers"])

        # 2. Expand (0002): overlap window serves both v1 (label) and v2 (display_name).
        c2 = transitions["expand_overlap_window_0002"]
        r2 = _release_by_id(c2["release_id"])
        step2 = m.PlannedStep(r2, "up", r2.readers)
        sql2 = m.render_step_sql(step2, READERS, POLICY, approved=False)
        pos2 = [sql2.index(tok) for tok in c2["expected_sql_markers"]]
        assert pos2 == sorted(pos2)

        target.upgrade(active_readers=set(c2["active_readers"]), target=c2["release_id"])
        assert [rid for rid, _ in target.applied_releases()] == c2["expected_applied_releases"]
        assert target.table_columns("user_data__device_labels") == c2["expected_columns"]
        _assert_readers_state(target, c2["expected_supported_readers"], c2["expected_failing_readers"])

        for tenant_id, expected_count in c2["expected_tenant_counts"].items():
            v1_rows = target.query_reader(1, tenant_id=tenant_id)
            v2_rows = target.query_reader(2, tenant_id=tenant_id)
            assert len(v1_rows) == expected_count and len(v2_rows) == expected_count
            assert [(r["device_id"], r["tenant_id"], r["label"]) for r in v1_rows] == [
                (r["device_id"], r["tenant_id"], r["display_name"]) for r in v2_rows
            ]

        # Ingest synthetic overlap observation with unknown field while both readers are active.
        overlap_obs = ST01_CASES["synthetic_overlap_observations"]
        overlap_ingest = target.ingest_observations(overlap_obs)
        assert overlap_ingest == {"inserted": 1, "deduplicated_skips": 0, "quarantined": 0}
        assert target.compute_participation_opt_in is False
        overlap_lineage = target.capture_lineage_snapshot()
        probe_obs = [
            o for o in overlap_lineage["observations"] if o["source_record_id"] == "synthetic-st01-overlap-probe"
        ][0]
        assert probe_obs["catalog_id"] is None and probe_obs["match_confidence"] is None
        assert "unknown_source_fields_preserved" in json.loads(probe_obs["quality_reasons"])
        _assert_readers_state(target, [1, 2], [])

        # 3. Repeat invocation during overlap window is an explicit no-op.
        c_rep = transitions["overlap_idempotent_repeat_0002"]
        ledger_before = target.read_journal_events()
        repeat_res = target.upgrade(
            active_readers=set(c_rep["active_readers"]),
            target=c_rep["release_id"],
        )
        assert len(repeat_res) == c_rep["expected_planned_steps"]
        assert len(target.read_journal_events()) - len(ledger_before) == c_rep["expected_ledger_delta"]
        assert [rid for rid, _ in target.applied_releases()] == c_rep["expected_applied_releases"]

        # 4. Contract (0003): allowed once old reader v1 is retired, with valid approval and bounded lock.
        c3 = transitions["contract_retired_old_reader_0003"]
        r3 = _release_by_id(c3["release_id"])
        step3 = m.PlannedStep(r3, "up", r3.readers)
        sql3 = m.render_step_sql(step3, READERS, POLICY, approved=True)
        pos3 = [sql3.index(tok) for tok in c3["expected_sql_markers"]]
        assert pos3 == sorted(pos3)
        for forbidden in c3["forbidden_sql_markers"]:
            assert forbidden not in sql3

        target.apply_step(
            step3,
            active_readers=set(c3["active_readers"]),
            approvals=[step3.approval_token],
            held_lock_duration_ms=c3["held_lock_duration_ms"],
            lock_timeout_ms=c3["lock_timeout_ms"],
        )
        assert [rid for rid, _ in target.applied_releases()] == c3["expected_applied_releases"]
        assert target.table_columns("user_data__device_labels") == c3["expected_columns"]
        archive_count = target.conn.execute(
            f"SELECT count(*) FROM {c3['expected_archive_table']}"
        ).fetchone()[0]
        assert archive_count == c3["expected_archive_rows"]
        _assert_readers_state(target, c3["expected_supported_readers"], c3["expected_failing_readers"])
        assert target.capture_lineage_snapshot() == overlap_lineage

        # 5. Rollback 0003 -> 0002 restores label from archive so both v1 and v2 read again.
        c_rb1 = transitions["rollback_contract_to_overlap_0003_to_0002"]
        target.rollback(active_readers=set(c_rb1["active_readers"]), target=c_rb1["target_release_id"])
        assert [rid for rid, _ in target.applied_releases()] == c_rb1["expected_applied_releases"]
        assert set(target.table_columns("user_data__device_labels")) == set(c_rb1["expected_columns"])
        _assert_readers_state(target, c_rb1["expected_supported_readers"], c_rb1["expected_failing_readers"])
        assert target.capture_lineage_snapshot() == overlap_lineage

        # 6. Rollback 0002 -> 0001 drops display_name once reader v2 is retired.
        c_rb2 = transitions["rollback_expand_to_baseline_0002_to_0001"]
        target.rollback(active_readers=set(c_rb2["active_readers"]), target=c_rb2["target_release_id"])
        assert [rid for rid, _ in target.applied_releases()] == c_rb2["expected_applied_releases"]
        assert target.table_columns("user_data__device_labels") == c_rb2["expected_columns"]
        _assert_readers_state(target, c_rb2["expected_supported_readers"], c_rb2["expected_failing_readers"])
        assert target.capture_lineage_snapshot() == overlap_lineage
        assert len(baseline_lineage["devices"]) == 3
    finally:
        target.close()


@pytest.mark.parametrize(
    "case",
    ST01_CASES["held_lock_and_interruption_cases"],
    ids=[c["case_id"] for c in ST01_CASES["held_lock_and_interruption_cases"]],
)
def test_st01_held_lock_timeout_and_interruption_leave_no_partial_version_mark(case: dict):
    target = m.DisposableJournalTarget()
    try:
        target.load_n_minus_1_snapshot(SNAPSHOT)
        for rid in case["start_applied"]:
            if rid != "0001":
                target.upgrade(active_readers={1}, target=rid)

        assert [rid for rid, _ in target.applied_releases()] == case["start_applied"]
        ledger_before = target.read_journal_events()
        lineage_before = target.capture_lineage_snapshot()

        rel = _release_by_id(case["target_release"])
        step = m.PlannedStep(rel, "up", rel.readers)
        approvals = [step.approval_token] if case["use_valid_approval"] else []

        exc_cls = ERROR_TYPES[case["expected_error"]]
        with pytest.raises(exc_cls) as exc_info:
            target.apply_step(
                step,
                active_readers=set(case["active_readers"]),
                approvals=approvals,
                held_lock_duration_ms=case["held_lock_duration_ms"],
                lock_timeout_ms=case["lock_timeout_ms"],
                inject_interruption=case["inject_interruption"],
            )
        assert exc_info.value.code == case["expected_error_code"]

        # Zero partial version mark, zero partial DDL, and lease cleaned up.
        assert [rid for rid, _ in target.applied_releases()] == case["expected_applied_after"]
        assert target.read_journal_events() == ledger_before
        assert target.active_lease() is None
        assert target.capture_lineage_snapshot() == lineage_before

        cols = target.table_columns("user_data__device_labels")
        for col in case["expected_present_columns"]:
            assert col in cols
        for col in case["expected_absent_columns"]:
            assert col not in cols

        absent_table = case.get("expected_absent_table")
        if absent_table:
            exists = target.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (absent_table,),
            ).fetchone()
            assert exists is None

        _assert_readers_state(target, case["expected_working_readers"], case["expected_failing_readers"])
    finally:
        target.close()


@pytest.mark.parametrize(
    "case",
    ST01_CASES["compatibility_negative_controls"],
    ids=[c["case_id"] for c in ST01_CASES["compatibility_negative_controls"]],
)
def test_st01_compatibility_and_isolation_negative_controls(case: dict):
    exc_cls = ERROR_TYPES[case["expected_error"]]
    kind = case["kind"]

    if kind == "plan_upgrade":
        applied = [(rid, _release_by_id(rid).checksum) for rid in case["applied"]]
        approvals = list(case.get("approvals", ()))
        if case.get("use_valid_approval"):
            rel = _release_by_id(case["target"])
            approvals = [m.PlannedStep(rel, "up", rel.readers).approval_token]
        with pytest.raises(exc_cls, match=case["expected_match"]) as exc_info:
            m.plan_upgrade(
                RELEASES,
                applied,
                active_readers=set(case["active_readers"]),
                target=case["target"],
                approvals=approvals,
            )
        assert exc_info.value.code == case["expected_error_code"]
        return

    if kind == "plan_rollback":
        applied = [(rid, _release_by_id(rid).checksum) for rid in case["applied"]]
        with pytest.raises(exc_cls, match=case["expected_match"]) as exc_info:
            m.plan_rollback(
                RELEASES,
                applied,
                active_readers=set(case["active_readers"]),
                target=case["target"],
            )
        assert exc_info.value.code == case["expected_error_code"]
        return

    target = m.DisposableJournalTarget()
    try:
        target.load_n_minus_1_snapshot(SNAPSHOT)
        if kind == "query_reader":
            with pytest.raises(exc_cls, match=case["expected_match"]) as exc_info:
                target.query_reader(case["reader_version"])
            assert exc_info.value.code == case["expected_error_code"]
        elif kind == "lease_contention":
            target.acquire_lease(case["holder_a"], case["target_release"], now_epoch=1000, ttl_seconds=300)
            with pytest.raises(exc_cls, match=case["expected_match"]) as exc_info:
                target.upgrade(
                    active_readers={1},
                    target=case["target_release"],
                    holder_id=case["holder_b"],
                    now_epoch=1100,
                )
            assert exc_info.value.code == case["expected_error_code"]
            assert [rid for rid, _ in target.applied_releases()] == ["0001"]
        elif kind == "role_separation":
            target.upgrade(active_readers={1}, target="0002")
            rel = _release_by_id(case["target_release"])
            step = m.PlannedStep(rel, "up", rel.readers)
            with pytest.raises(exc_cls, match=case["expected_match"]) as exc_info:
                target.apply_step(
                    step,
                    role=case["role"],
                    active_readers={2},
                    approvals=[step.approval_token],
                )
            assert exc_info.value.code == case["expected_error_code"]
            assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        else:
            raise AssertionError(f"unexpected negative control kind {kind!r}")
    finally:
        target.close()


@pytest.mark.parametrize(
    "case",
    ST01_CASES["invalid_release_fixture_negative_controls"],
    ids=[c["case_id"] for c in ST01_CASES["invalid_release_fixture_negative_controls"]],
)
def test_st01_invalid_release_fixture_negative_controls(tmp_path: Path, case: dict):
    releases_root = tmp_path / "releases"
    shutil.copytree(m.RELEASES_ROOT, releases_root)
    _add_release(releases_root, case["dir_name"], case["manifest"], **case["sql_files"])
    with pytest.raises(m.ReleaseValidationError, match=case["expected_match"]) as exc_info:
        m.load_releases(releases_root, m.READERS_PATH)
    assert exc_info.value.code == "RELEASE_VALIDATION_FAILED"


def test_st01_multi_step_custom_expand_contract_chain_and_sql_rendering(tmp_path: Path):
    chain = ST01_CASES["multi_step_custom_expand_contract_chain"]
    releases_root = tmp_path / "releases"
    shutil.copytree(m.RELEASES_ROOT, releases_root)

    readers_data = json.loads(m.READERS_PATH.read_text(encoding="utf-8"))
    extra = chain["extra_reader"]
    readers_data[str(extra["version"])] = extra["query"]
    readers_path = tmp_path / "readers.json"
    readers_path.write_text(json.dumps(readers_data, indent=2), encoding="utf-8")

    for rel_spec in chain["releases"]:
        _add_release(releases_root, rel_spec["dir_name"], rel_spec["manifest"], **rel_spec["sql_files"])

    releases, readers = m.load_releases(releases_root, readers_path)
    assert [r.release_id for r in releases] == ["0001", "0002", "0003", "0004", "0005"]

    applied_at_0003 = [(r.release_id, r.checksum) for r in releases[:3]]
    step4_list = m.plan_upgrade(releases, applied_at_0003, active_readers={2}, target="0004")
    assert len(step4_list) == 1
    step4 = step4_list[0]
    sql4 = m.render_step_sql(step4, readers, POLICY, approved=False)
    assert "reader_2_ok" in sql4 and "reader_3_ok" in sql4
    assert "reader_1_ok" not in sql4

    applied_at_0004 = [(r.release_id, r.checksum) for r in releases[:4]]
    step5_candidate = m.PlannedStep(releases[4], "up", releases[4].readers)
    with pytest.raises(m.CompatibilityGateError, match="breaks active readers \\[2\\]"):
        m.plan_upgrade(
            releases,
            applied_at_0004,
            active_readers={2, 3},
            target="0005",
            approvals=[step5_candidate.approval_token],
        )

    step5_list = m.plan_upgrade(
        releases,
        applied_at_0004,
        active_readers={3},
        target="0005",
        approvals=[step5_candidate.approval_token],
    )
    assert len(step5_list) == 1
    sql5 = m.render_step_sql(step5_list[0], readers, POLICY, approved=True)
    assert "archive_0005_device_labels_display_name" in sql5
    assert "DROP COLUMN display_name" in sql5
    assert "reader_3_ok" in sql5 and "reader_2_ok" not in sql5

    applied_at_0005 = [(r.release_id, r.checksum) for r in releases]
    rb_steps = m.plan_rollback(releases, applied_at_0005, active_readers={3}, target="0004")
    assert len(rb_steps) == 1
    assert rb_steps[0].expected_readers == frozenset({2, 3})


def test_st01_catalog_unit_boundary_rejects_unit_fields_even_with_overlap():
    bad_snap = copy.deepcopy(SNAPSHOT)
    bad_snap["software_releases"][0]["metadata"]["device_id"] = "15941709-aeca-49bd-bad5-7bda6f21a620"
    target = m.DisposableJournalTarget()
    try:
        with pytest.raises(m.CompatibilityGateError, match="software_catalog forbidden unit key"):
            target.load_n_minus_1_snapshot(bad_snap)
    finally:
        target.close()
