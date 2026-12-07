"""Offline stdlib-only contract tests for UAD-E12-WP16-T01-ST01 (#933).

Exercises every synthetic scenario and negative control at
``tests/fixtures/uad/e12/replay/history/`` against the parent T01 module
(``services/ingest/replay/history/replay_history.py``) and contract
(``docs/architecture/contracts/e12-16-replay-history.md``).
"""
from __future__ import annotations

import copy
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "replay" / "history"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
REPLAY_MODULE_PATH = ROOT / "services" / "ingest" / "replay" / "history" / "replay_history.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-16-replay-history.md"


def _load_replay_module(source: str | None = None, module_name: str = "e12_wp16_st01_replay_history") -> Any:
    """Load replay_history.py via spec_from_file_location with sys.modules pre-registered."""
    if source is None and module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, REPLAY_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        exec(compile(source, str(REPLAY_MODULE_PATH), "exec"), mod.__dict__)
    return mod


rh = _load_replay_module()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
SPEC_DICT = CASES_DATA["spec"]
ITEMS = CASES_DATA["items"]
EXPECTED = CASES_DATA["expected"]
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _make_spec(module: Any = rh, **overrides: Any) -> Any:
    merged = {
        **SPEC_DICT,
        "schema_versions": tuple(SPEC_DICT["schema_versions"]),
        "approvals": tuple(SPEC_DICT["approvals"]),
        **overrides,
    }
    if isinstance(merged.get("schema_versions"), list):
        merged["schema_versions"] = tuple(merged["schema_versions"])
    if isinstance(merged.get("approvals"), list):
        merged["approvals"] = tuple(merged["approvals"])
    return module.ReplaySpec(**merged)


def _resolve_expected(value: Any, key: str) -> Any:
    return EXPECTED[key] if value == "=expected" else value


def _assert_projected_rows_valid(rows: list[dict[str, Any]], spec: Any) -> None:
    approvals = set(spec.approvals)
    for row in rows:
        lin = row["lineage"]
        source_env = next(
            item["envelope"]
            for item in ITEMS
            if (
                f"{item['envelope']['source_id']}/{item['envelope']['source_record_id']}" == row["key"]
                and rh.sha256(rh.canonical(item["envelope"]["raw_value"])) == lin["raw_sha256"]
            )
        )
        assert (lin["source_id"], lin["source_record_id"], lin["observed_at"], lin["ingested_at"]) == (
            source_env["source_id"],
            source_env["source_record_id"],
            source_env["observed_at"],
            source_env["ingested_at"],
        )
        assert lin["raw_sha256"] == row["observation"]["raw_lineage"]["raw_digest"]
        assert lin["raw_sha256"] == row["catalog_projection"]["lineage"]["raw_digest"]
        assert row["replay"]["contract_version"] == rh.REPLAY_CONTRACT_VERSION
        assert row["replay"]["input_digest"] == spec.input_digest
        assert row["replay"]["input_fingerprint"] == spec.input_fingerprint()
        assert row["replay"]["normalizer_version"] == spec.normalizer_version
        assert rh.normalizer.projection_leaks_unit_identity(row["catalog_projection"]) == []
        assert not rh.CONTROL_KEYS.intersection(rh._keys_at_any_depth(row))
        if row["replay"]["source_class"] == "sanitized":
            assert row["replay"]["approval_id"] in approvals


def test_fixture_layout_synthetic_labeling_and_cleanliness() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert REPLAY_MODULE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 933
        assert data["work_item"] == "UAD-E12-WP16-T01-ST01"
        assert data["parent_issue"] == 908
        assert data["parent_work_item"] == "UAD-E12-WP16-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    spec = _make_spec()
    assert rh.input_digest(ITEMS) == SPEC_DICT["input_digest"]
    assert spec.input_fingerprint() == EXPECTED["input_fingerprint"]

    required_categories = {
        "dry_run",
        "full_replay",
        "determinism",
        "nonmatching_schema",
        "interrupted_window",
        "duplicate_replay",
        "status_coverage",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert all(case.get("expected") for case in CASES)
    assert all(ctrl.get("expected") for ctrl in CONTROLS)
    assert len({case["case_id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    for path in (CASES_PATH, CONTROLS_PATH, README_PATH):
        raw = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{path.name}: matched {rx.pattern}"


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_historical_replay_fixture_cases(tmp_path: Path, case: dict[str, Any]) -> None:
    op = case["operation"]
    exp = case["expected"]
    spec = _make_spec()
    db_path = str(tmp_path / "projections.sqlite")

    if op == "dry_run":
        store = rh.ProjectionStore(db_path) if case["use_store"] else None
        try:
            report = rh.replay(spec, copy.deepcopy(ITEMS), store, dry_run=True)
            assert report["dry_run"] is exp["dry_run"]
            assert report["rows_planned"] == exp["rows_planned"]
            assert report["rows_written"] == exp["rows_written"]
            assert report["batches_committed"] == exp["batches_committed"]
            assert report["output_digest"] == _resolve_expected(exp["output_digest"], "output_digest")
            if "counts" in exp:
                assert report["counts"] == _resolve_expected(exp["counts"], "counts")
            if store is not None:
                assert len(store.rows(spec.projection_version)) == exp["store_rows"]
                assert store.checkpoint(spec.projection_version) is exp["checkpoint"]
        finally:
            if store is not None:
                store.close()
        return

    if op == "full_replay":
        store = rh.ProjectionStore(db_path)
        calls: list[tuple[Any, ...]] = []

        def _refuse_outbound(*args: Any, **kwargs: Any) -> Any:
            calls.append(args)
            raise AssertionError("outbound call attempted during historical replay")

        try:
            with (
                unittest.mock.patch.object(socket, "create_connection", side_effect=_refuse_outbound),
                unittest.mock.patch.object(socket.socket, "connect", side_effect=_refuse_outbound),
                unittest.mock.patch.object(subprocess, "Popen", side_effect=_refuse_outbound),
                unittest.mock.patch.object(urllib.request, "urlopen", side_effect=_refuse_outbound),
            ):
                report = rh.replay(spec, copy.deepcopy(ITEMS), store)

            assert len(calls) == exp["outbound_calls"]
            assert report["rows_written"] == exp["rows_written"]
            assert report["batches_committed"] == exp["batches_committed"]
            assert report["output_digest"] == _resolve_expected(exp["output_digest"], "output_digest")

            rows = store.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
            assert store.versions() == exp["versions"]
            ckpt = store.checkpoint(spec.projection_version)
            assert ckpt is not None
            assert ckpt["status"] == exp["checkpoint_status"]
            assert ckpt["next_row"] == exp["checkpoint_next_row"]
            _assert_projected_rows_valid(rows, spec)
        finally:
            store.close()
        return

    if op == "reversed_input":
        reversed_items = list(reversed(copy.deepcopy(ITEMS)))
        assert rh.input_digest(reversed_items) == spec.input_digest
        statuses, rows = rh.plan(spec, reversed_items)
        assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == EXPECTED["statuses_in_replay_order"]
        assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
        kept = next(r for r in rows if r["key"].endswith("st01-rec-0001"))
        assert kept["replay"]["source_class"] == exp["kept_source_class_for_rec_0001"]
        assert kept["replay"]["approval_id"] == exp["kept_approval_id_for_rec_0001"]
        return

    if op == "nonmatching_schema_record":
        statuses, rows = rh.plan(spec, copy.deepcopy(ITEMS))
        target = case["target_record_id"]
        matched_statuses = [s["status"] for s in statuses if s["key"].endswith(target)]
        assert matched_statuses == [exp["status"]]
        assert any(r["key"].endswith(target) for r in rows) is exp["projected"]
        return

    if op == "nonmatching_schema_spec":
        store = rh.ProjectionStore(db_path)
        bad_spec = _make_spec(schema_versions=tuple(case["schema_versions"]))
        try:
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(bad_spec, copy.deepcopy(ITEMS), store)
            assert exc_info.value.reason == exp["refused"]
            assert len(store.rows(bad_spec.projection_version)) == exp["store_rows"]
            assert store.checkpoint(bad_spec.projection_version) is exp["checkpoint"]
        finally:
            store.close()
        return

    if op == "interrupted_stop_and_resume":
        store = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ITEMS), store, stop_after_batches=case["stop_after_batches"])
            assert len(store.rows(spec.projection_version)) == exp["rows_after_stop"]
            ckpt = store.checkpoint(spec.projection_version)
            assert ckpt is not None
            assert ckpt["status"] == exp["checkpoint_status_after_stop"]
            assert ckpt["next_row"] == exp["checkpoint_next_row_after_stop"]

            resumed = rh.replay(spec, copy.deepcopy(ITEMS), store)
            assert resumed["resumed_from_row"] == exp["resumed_from_row"]
            assert resumed["rows_written"] == exp["rows_written_on_resume"]
            assert resumed["batches_committed"] == exp["batches_committed_on_resume"]
            rows = store.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
            assert store.checkpoint(spec.projection_version)["status"] == exp["checkpoint_status_after_resume"]
        finally:
            store.close()
        return

    if op == "interrupted_fault_inside_batch":
        store = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ITEMS), store, fail_inside_batch=case["fail_inside_batch"])
            assert len(store.rows(spec.projection_version)) == exp["rows_after_fault"]
            ckpt = store.checkpoint(spec.projection_version)
            assert ckpt is not None
            assert ckpt["next_row"] == exp["checkpoint_next_row_after_fault"]
            assert ckpt["status"] == exp["checkpoint_status_after_fault"]
        finally:
            store.close()

        reopened = rh.ProjectionStore(db_path)
        try:
            resumed = rh.replay(spec, copy.deepcopy(ITEMS), reopened)
            assert resumed["resumed_from_row"] == exp["resumed_from_row"]
            assert resumed["rows_written"] == exp["rows_written_on_resume"]
            rows = reopened.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
        finally:
            reopened.close()
        return

    if op == "interrupted_reopen_store":
        first = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ITEMS), first, stop_after_batches=case["stop_after_batches"])
            assert len(first.rows(spec.projection_version)) == exp["rows_after_stop"]
        finally:
            first.close()

        second = rh.ProjectionStore(db_path)
        try:
            resumed = rh.replay(spec, copy.deepcopy(ITEMS), second)
            assert resumed["resumed_from_row"] == exp["resumed_from_row"]
            assert resumed["rows_written"] == exp["rows_written_on_resume"]
            assert resumed["batches_committed"] == exp["batches_committed_on_resume"]
            rows = second.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
        finally:
            second.close()
        return

    if op == "duplicate_replay_same_version":
        store = rh.ProjectionStore(db_path)
        try:
            rh.replay(spec, copy.deepcopy(ITEMS), store)
            second = rh.replay(spec, copy.deepcopy(ITEMS), store)
            assert second["already_complete"] is exp["already_complete"]
            assert second["rows_written"] == exp["rows_written"]
            assert second["batches_committed"] == exp["batches_committed"]
            assert second["output_digest"] == _resolve_expected(exp["output_digest"], "output_digest")
            assert len(store.rows(spec.projection_version)) == exp["store_rows"]
        finally:
            store.close()
        return

    if op == "duplicate_replay_other_version":
        store = rh.ProjectionStore(db_path)
        try:
            rh.replay(spec, copy.deepcopy(ITEMS), store)
            before_v1 = store.rows(spec.projection_version)
            other_spec = replace(
                spec,
                projection_version=case["other_projection_version"],
                batch_size=case["other_batch_size"],
            )
            report = rh.replay(other_spec, copy.deepcopy(ITEMS), store)
            assert report["rows_written"] == exp["rows_written"]
            assert report["batches_committed"] == exp["batches_committed"]
            other_rows = store.rows(other_spec.projection_version)
            assert len(other_rows) == exp["store_rows"]
            assert rh.output_digest(other_rows) == _resolve_expected(exp["output_digest"], "output_digest")
            assert store.rows(spec.projection_version) == before_v1
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "duplicate_and_conflict_records":
        statuses, rows = rh.plan(spec, copy.deepcopy(ITEMS))
        assert [s["status"] for s in statuses if s["key"].endswith("st01-rec-0001")] == exp["rec_0001_statuses"]
        assert sum(1 for r in rows if r["key"].endswith("st01-rec-0001")) == exp["rec_0001_rows"]

        assert [s["status"] for s in statuses if s["key"].endswith("st01-rec-0002")] == exp["rec_0002_statuses"]
        kept_0002 = next(r for r in rows if r["key"].endswith("st01-rec-0002"))
        assert kept_0002["observation"]["raw_value"] == exp["rec_0002_kept_raw_value"]

        assert [s["status"] for s in statuses if s["key"].endswith("st01-rec-0003")] == exp["rec_0003_statuses"]
        kept_0003 = next(r for r in rows if r["key"].endswith("st01-rec-0003"))
        assert kept_0003["observation"]["normalized_value"]["value_state"] == exp["rec_0003_kept_value_state"]
        return

    if op == "status_and_scope_coverage":
        statuses, rows = rh.plan(spec, copy.deepcopy(ITEMS))
        expected_counts = _resolve_expected(exp["counts"], "counts")
        assert {k: sum(1 for s in statuses if s["status"] == k) for k in rh.STATUSES} == expected_counts
        assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == _resolve_expected(
            exp["statuses_in_replay_order"], "statuses_in_replay_order"
        )
        seen_ids = {s["key"].split("/")[1] for s in statuses}
        for excluded_id in _resolve_expected(exp["out_of_scope_record_ids"], "out_of_scope_record_ids"):
            assert excluded_id not in seen_ids
            assert not any(r["key"].endswith(excluded_id) for r in rows)
        return

    pytest.fail(f"Unhandled case operation: {op!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_historical_replay_negative_controls(tmp_path: Path, control: dict[str, Any]) -> None:
    op = control["operation"]
    exp = control["expected"]
    spec = _make_spec()
    db_path = str(tmp_path / "controls.sqlite")

    if op == "spec_refusal":
        store = rh.ProjectionStore(db_path)
        try:
            for bad_version in control["bad_projection_versions"]:
                with pytest.raises(rh.ReplayRefused) as exc_info:
                    rh.replay(replace(spec, projection_version=bad_version), copy.deepcopy(ITEMS), store)
                assert exc_info.value.reason == exp["refused"]
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "unpinned_input_refusal":
        store = rh.ProjectionStore(db_path)
        mutated = copy.deepcopy(ITEMS)
        mutated[control["item_index"]]["envelope"]["raw_value"] = control["mutated_raw_value"]
        try:
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(spec, mutated, store)
            assert exc_info.value.reason == exp["refused"]
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "spec_override_refusal":
        store = rh.ProjectionStore(db_path)
        try:
            for overrides in control["overrides_list"]:
                bad_spec = _make_spec(**overrides)
                with pytest.raises(rh.ReplayRefused) as exc_info:
                    rh.replay(bad_spec, copy.deepcopy(ITEMS), store)
                assert exc_info.value.reason == exp["refused"]
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "resume_mismatch_refusal":
        store = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ITEMS), store, stop_after_batches=control["stop_after_batches"])
            mismatched = _make_spec(**control["resume_overrides"])
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(mismatched, copy.deepcopy(ITEMS), store)
            assert exc_info.value.reason == exp["refused"]
            assert len(store.rows(spec.projection_version)) == exp["rows_preserved"]
        finally:
            store.close()
        return

    if op == "nonempty_without_checkpoint":
        store = rh.ProjectionStore(db_path)
        try:
            store.db.execute(
                "INSERT INTO projection_rows VALUES (?, ?, ?)",
                (spec.projection_version, "synthetic/preexisting", json.dumps({"synthetic": True})),
            )
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(spec, copy.deepcopy(ITEMS), store)
            assert exc_info.value.reason == exp["refused"]
            assert len(store.rows(spec.projection_version)) == exp["rows_preserved"]
            assert store.checkpoint(spec.projection_version) is None
        finally:
            store.close()
        return

    if op == "unapproved_sanitized":
        statuses, rows = rh.plan(replace(spec, approvals=()), copy.deepcopy(ITEMS))
        denied = sorted({s["key"].split("/")[1] for s in statuses if s["status"] == "sanitized_not_approved"})
        assert denied == sorted(exp["sanitized_not_approved_record_ids"])
        for record_id in denied:
            assert not any(
                r["key"].endswith(record_id) and r["replay"]["source_class"] == "sanitized" for r in rows
            )
        for record_id in exp["absent_without_raw_fallback_ids"]:
            assert not any(r["key"].endswith(record_id) for r in rows)
        return

    if op == "blocked_records_absent":
        store = rh.ProjectionStore(db_path)
        try:
            report = rh.replay(spec, copy.deepcopy(ITEMS), store)
            rows = store.rows(spec.projection_version)
            for record_id, expected_status in control["blocked_records"].items():
                matched = [s["status"] for s in report["statuses"] if s["key"].endswith(record_id)]
                assert matched == [expected_status], record_id
                assert sum(1 for r in rows if r["key"].endswith(record_id)) == exp["projected_count_for_blocked"]
        finally:
            store.close()
        return

    if op == "guard_mutation":
        source = REPLAY_MODULE_PATH.read_text(encoding="utf-8")
        old = control["old"]
        new = control["new"]
        label = control["mutation_label"]
        assert source.count(old) == 1, f"{control['control_id']}: expected unique snippet"
        mutant = _load_replay_module(
            source.replace(old, new),
            module_name=f"e12_wp16_st01_mutant_{label}",
        )
        m_spec = _make_spec(module=mutant)
        m_store = mutant.ProjectionStore(str(tmp_path / f"mutant_{label}.sqlite"))
        try:
            if label == "order":
                reversed_statuses = [s["status"] for s in mutant.plan(m_spec, list(reversed(copy.deepcopy(ITEMS))))[0]]
                assert reversed_statuses != [status for _, status in EXPECTED["statuses_in_replay_order"]]
            elif label == "tiebreak":
                kept_classes = {
                    next(r for r in mutant.plan(m_spec, dataset)[1] if r["key"].endswith("st01-rec-0001"))[
                        "replay"
                    ]["source_class"]
                    for dataset in (copy.deepcopy(ITEMS), list(reversed(copy.deepcopy(ITEMS))))
                }
                assert len(kept_classes) == 2
            elif label == "atomic":
                with pytest.raises(mutant.ReplayInterrupted):
                    mutant.replay(m_spec, copy.deepcopy(ITEMS), m_store, fail_inside_batch=1)
                assert len(m_store.rows(m_spec.projection_version)) != 2
            elif label == "fingerprint":
                with pytest.raises(mutant.ReplayInterrupted):
                    mutant.replay(m_spec, copy.deepcopy(ITEMS), m_store, stop_after_batches=1)
                mutant.replay(replace(m_spec, window_end="2026-04-10T18:00:00Z"), copy.deepcopy(ITEMS), m_store)
                assert mutant.output_digest(m_store.rows(m_spec.projection_version)) != EXPECTED["output_digest"]
            elif label == "approvals":
                with pytest.raises(mutant.ReplayInterrupted):
                    mutant.replay(m_spec, copy.deepcopy(ITEMS), m_store, stop_after_batches=1)
                with pytest.raises(Exception) as exc_info:
                    mutant.replay(replace(m_spec, approvals=()), copy.deepcopy(ITEMS), m_store)
                    assert mutant.output_digest(m_store.rows(m_spec.projection_version)) != EXPECTED["output_digest"]
                    raise AssertionError("mixed approvals without ReplayRefused")
                assert not isinstance(exc_info.value, mutant.ReplayRefused)
            elif label == "isolation":
                mutant.replay(replace(m_spec, projection_version="live"), copy.deepcopy(ITEMS), m_store)
                assert m_store.versions() == ["live"]
            elif label == "passive":
                assert any(r["key"].endswith("st01-rec-0012") for r in mutant.plan(m_spec, copy.deepcopy(ITEMS))[1])
            else:
                pytest.fail(f"Unknown mutation_label: {label!r}")
        finally:
            m_store.close()
        return

    pytest.fail(f"Unhandled negative control operation: {op!r}")
