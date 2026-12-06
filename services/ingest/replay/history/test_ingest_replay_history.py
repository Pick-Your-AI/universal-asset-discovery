"""Tests for replay into isolated projection versions (#908). Synthetic data only.

Covers the testing requirement "Dry run, nonmatching schema, interrupted window
and duplicate replay" and the acceptance criterion: same pinned input and
version give the same output with lineage and no outbound workload; the
checkpoint supports restart. Every case in replay-history-fixtures.json has an
explicit expected result and is run here.
"""
import copy
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import urllib.request

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "replay_history.py"


def load_module(source=None, name="replay_history_908"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


rh = load_module()
FIXTURE = json.loads((HERE / "replay-history-fixtures.json").read_text())
ITEMS = FIXTURE["items"]
EXPECTED = FIXTURE["expected"]
CASES = {c["name"]: c for c in FIXTURE["cases"]}
def make_spec(module):
    return module.ReplaySpec(**{**FIXTURE["spec"], "schema_versions": tuple(FIXTURE["spec"]["schema_versions"]),
                                "approvals": tuple(FIXTURE["spec"]["approvals"])})


SPEC = make_spec(rh)


@pytest.fixture
def store(tmp_path):
    s = rh.ProjectionStore(str(tmp_path / "projections.sqlite"))
    yield s
    s.close()


def expect(name, key):
    value = CASES[name]["expect"][key]
    return EXPECTED["output_digest"] if value == "=expected" else value


# --- fixture rules (ST01) ------------------------------------------------------------------------
def test_fixture_is_synthetic_pinned_and_every_case_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    assert rh.input_digest(ITEMS) == FIXTURE["spec"]["input_digest"]
    for case in FIXTURE["cases"]:
        assert case.get("run") and case.get("expect"), case["name"]
    required = {"dry-run", "nonmatching-schema-record", "nonmatching-schema-spec", "interrupted-window-stop",
                "interrupted-window-fault-inside-batch", "duplicate-replay-same-version", "duplicate-replay-other-version"}
    assert required <= set(CASES)


def test_plan_matches_the_expected_statuses_counts_and_output_digest():
    statuses, rows = rh.plan(SPEC, ITEMS)
    assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == EXPECTED["statuses_in_replay_order"]
    assert {k: sum(1 for s in statuses if s["status"] == k) for k in rh.STATUSES} == EXPECTED["counts"]
    assert len(rows) == EXPECTED["rows_planned"]
    assert rh.output_digest(rows) == EXPECTED["output_digest"]


# --- the acceptance criterion ---------------------------------------------------------------------
def test_full_replay(store):
    report = rh.replay(SPEC, ITEMS, store)
    assert (report["rows_written"], report["batches_committed"]) == (expect("full-replay", "rows_written"),
                                                                     expect("full-replay", "batches_committed"))
    assert rh.output_digest(store.rows(SPEC.projection_version)) == expect("full-replay", "output_digest")
    assert len(store.rows(SPEC.projection_version)) == expect("full-replay", "store_rows")
    assert store.checkpoint(SPEC.projection_version)["status"] == "complete"


def test_every_row_carries_lineage_and_the_pinned_replay_inputs(store):
    rh.replay(SPEC, ITEMS, store)
    for row in store.rows(SPEC.projection_version):
        lin = row["lineage"]
        env = next(i["envelope"] for i in ITEMS if i["envelope"]["source_id"] + "/" + i["envelope"]["source_record_id"] == row["key"]
                   and rh.sha256(rh.canonical(i["envelope"]["raw_value"])) == lin["raw_sha256"])
        assert (lin["source_id"], lin["source_record_id"], lin["observed_at"], lin["ingested_at"]) == \
               (env["source_id"], env["source_record_id"], env["observed_at"], env["ingested_at"])
        assert lin["raw_sha256"] == row["observation"]["raw_lineage"]["raw_digest"] == row["catalog_projection"]["lineage"]["raw_digest"]
        assert row["replay"]["input_digest"] == SPEC.input_digest
        assert row["replay"]["input_fingerprint"] == SPEC.input_fingerprint()
        assert row["replay"]["normalizer_version"] == SPEC.normalizer_version == row["observation"]["normalizer_version"]
        assert rh.normalizer.projection_leaks_unit_identity(row["catalog_projection"]) == []
    sanitized = [r for r in store.rows(SPEC.projection_version) if r["replay"]["source_class"] == "sanitized"]
    assert sanitized and {r["replay"]["approval_id"] for r in sanitized} == set(SPEC.approvals)


def test_no_outbound_workload(store, monkeypatch):
    calls = []

    def refuse(*args, **kwargs):
        calls.append(args)
        raise AssertionError("outbound call during replay")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    report = rh.replay(SPEC, ITEMS, store)
    assert len(calls) == expect("no-outbound-workload", "outbound_calls")
    assert report["output_digest"] == expect("no-outbound-workload", "output_digest")
    for row in store.rows(SPEC.projection_version):
        assert not rh.CONTROL_KEYS.intersection(rh._keys_at_any_depth(row))


def test_module_imports_no_network_process_or_queue_code():
    source = MODULE.read_text()
    for name in ("socket", "subprocess", "urllib", "http.client", "requests", "durable_queue", "observations_endpoint"):
        assert f"import {name}" not in source and f"from {name}" not in source, name


def test_record_with_workload_keys_is_not_projected():
    statuses, rows = rh.plan(SPEC, ITEMS)
    assert ["passive_only"] == [s["status"] for s in statuses if s["key"].endswith("replay-0012")]
    assert not any(r["key"].endswith("replay-0012") for r in rows)


# --- testing requirement: dry run ------------------------------------------------------------------
def test_dry_run_writes_nothing(store):
    report = rh.replay(SPEC, ITEMS, store, dry_run=True)
    assert report["rows_written"] == expect("dry-run", "rows_written")
    assert len(store.rows(SPEC.projection_version)) == expect("dry-run", "store_rows")
    assert store.checkpoint(SPEC.projection_version) is expect("dry-run", "checkpoint")
    assert report["output_digest"] == expect("dry-run", "output_digest")


def test_dry_run_needs_no_store():
    assert rh.replay(SPEC, ITEMS, None, dry_run=True)["output_digest"] == EXPECTED["output_digest"]


# --- testing requirement: nonmatching schema -------------------------------------------------------
def test_nonmatching_schema_record_is_not_projected():
    statuses, rows = rh.plan(SPEC, ITEMS)
    assert [s["status"] for s in statuses if s["key"].endswith("replay-0009")] == [expect("nonmatching-schema-record", "status")]
    assert not any(r["key"].endswith("replay-0009") for r in rows)


def test_nonmatching_schema_spec_is_refused(store):
    with pytest.raises(rh.ReplayRefused) as refused:
        rh.replay(replace(SPEC, schema_versions=("2.0.0",)), ITEMS, store)
    assert refused.value.reason == expect("nonmatching-schema-spec", "refused")
    assert len(store.rows(SPEC.projection_version)) == expect("nonmatching-schema-spec", "store_rows")


# --- testing requirement: interrupted window and checkpoint restart ---------------------------------
def test_interrupted_after_a_committed_batch_resumes_to_the_same_output(store):
    with pytest.raises(rh.ReplayInterrupted):
        rh.replay(SPEC, ITEMS, store, stop_after_batches=1)
    assert len(store.rows(SPEC.projection_version)) == expect("interrupted-window-stop", "rows_after_stop")
    assert store.checkpoint(SPEC.projection_version) == {**store.checkpoint(SPEC.projection_version), "next_row": 2, "status": "running"}
    report = rh.replay(SPEC, ITEMS, store)
    assert report["resumed_from_row"] == expect("interrupted-window-stop", "resumed_from_row")
    rows = store.rows(SPEC.projection_version)
    assert len(rows) == expect("interrupted-window-stop", "store_rows")
    assert rh.output_digest(rows) == expect("interrupted-window-stop", "output_digest")


def test_fault_inside_a_batch_rolls_that_batch_back_and_resume_completes(store):
    with pytest.raises(rh.ReplayInterrupted):
        rh.replay(SPEC, ITEMS, store, fail_inside_batch=1)
    assert len(store.rows(SPEC.projection_version)) == expect("interrupted-window-fault-inside-batch", "rows_after_fault")
    assert store.checkpoint(SPEC.projection_version)["next_row"] == 2
    report = rh.replay(SPEC, ITEMS, store)
    assert report["resumed_from_row"] == expect("interrupted-window-fault-inside-batch", "resumed_from_row")
    assert rh.output_digest(store.rows(SPEC.projection_version)) == expect("interrupted-window-fault-inside-batch", "output_digest")


def test_resume_with_another_spec_is_refused(store):
    with pytest.raises(rh.ReplayInterrupted):
        rh.replay(SPEC, ITEMS, store, stop_after_batches=1)
    other = replace(SPEC, window_end="2026-03-01T12:00:00Z")
    with pytest.raises(rh.ReplayRefused) as refused:
        rh.replay(other, ITEMS, store)
    assert refused.value.reason == expect("resume-with-other-spec", "refused")
    assert len(store.rows(SPEC.projection_version)) == 2


def test_resume_with_other_approvals_is_refused(store):
    assert replace(SPEC, approvals=()).input_fingerprint() != SPEC.input_fingerprint()
    with pytest.raises(rh.ReplayInterrupted):
        rh.replay(SPEC, ITEMS, store, stop_after_batches=1)
    with pytest.raises(rh.ReplayRefused) as refused:
        rh.replay(replace(SPEC, approvals=()), ITEMS, store)
    assert refused.value.reason == expect("resume-with-other-approvals", "refused")


def test_restart_survives_a_new_process_connection(tmp_path):
    path = str(tmp_path / "projections.sqlite")
    first = rh.ProjectionStore(path)
    with pytest.raises(rh.ReplayInterrupted):
        rh.replay(SPEC, ITEMS, first, stop_after_batches=2)
    first.close()
    second = rh.ProjectionStore(path)
    report = rh.replay(SPEC, ITEMS, second)
    assert report["resumed_from_row"] == 4
    assert rh.output_digest(second.rows(SPEC.projection_version)) == EXPECTED["output_digest"]
    second.close()


# --- testing requirement: duplicate replay ---------------------------------------------------------
def test_duplicate_replay_of_a_completed_version_writes_nothing(store):
    rh.replay(SPEC, ITEMS, store)
    report = rh.replay(SPEC, ITEMS, store)
    assert report["already_complete"] is expect("duplicate-replay-same-version", "already_complete")
    assert report["rows_written"] == expect("duplicate-replay-same-version", "rows_written")
    assert len(store.rows(SPEC.projection_version)) == expect("duplicate-replay-same-version", "store_rows")


def test_same_pinned_input_into_another_version_gives_the_same_output_and_stays_isolated(store):
    rh.replay(SPEC, ITEMS, store)
    before = store.rows(SPEC.projection_version)
    other = replace(SPEC, projection_version="replay-synthetic-b", batch_size=3)
    rh.replay(other, ITEMS, store)
    assert rh.output_digest(store.rows("replay-synthetic-b")) == expect("duplicate-replay-other-version", "output_digest")
    assert len(store.rows("replay-synthetic-b")) == expect("duplicate-replay-other-version", "store_rows")
    assert store.rows(SPEC.projection_version) == before
    assert store.versions() == ["replay-synthetic-a", "replay-synthetic-b"]


def test_duplicate_and_conflicting_records_in_the_input():
    statuses, rows = rh.plan(SPEC, ITEMS)
    first = [s["status"] for s in statuses if s["key"].endswith("replay-0001")]
    assert first[1] == expect("duplicate-record-in-input", "status_second")
    assert sum(r["key"].endswith("replay-0001") for r in rows) == expect("duplicate-record-in-input", "rows_for_key")
    second = [s["status"] for s in statuses if s["key"].endswith("replay-0002")]
    assert second[1] == expect("conflicting-record-in-input", "status_second")
    kept = next(r for r in rows if r["key"].endswith("replay-0002"))
    assert kept["observation"]["raw_value"] == expect("conflicting-record-in-input", "kept_raw_value")


def test_input_order_does_not_matter():
    reversed_items = list(reversed(ITEMS))
    spec = replace(SPEC, input_digest=rh.input_digest(reversed_items))
    assert spec.input_digest == SPEC.input_digest
    assert rh.output_digest(rh.plan(spec, reversed_items)[1]) == expect("input-order-does-not-matter", "output_digest")


def test_tie_in_the_sort_key_is_broken_by_content_not_input_order():
    for items in (ITEMS, list(reversed(ITEMS))):
        rows = rh.plan(SPEC, items)[1]
        assert rh.output_digest(rows) == expect("tie-in-sort-key", "output_digest")
        kept = next(r for r in rows if r["key"].endswith("replay-0001"))
        assert kept["replay"]["source_class"] == expect("tie-in-sort-key", "kept_source_class_for_replay-0001")


def test_same_raw_with_other_normalized_value_is_a_conflict_not_a_duplicate():
    statuses = [s["status"] for s in rh.plan(SPEC, ITEMS)[0] if s["key"].endswith("replay-0003")]
    assert statuses[1] == expect("same-raw-other-normalized-value", "status_second")


# --- refusals (negative controls) -------------------------------------------------------------------
@pytest.mark.parametrize("case, change", [
    ("live-target-refused", {"projection_version": "live"}),
    ("unavailable-normalizer-refused", {"normalizer_version": "9.9.9"}),
    ("invalid-window-refused", {"window_start": "2026-03-03T00:00:00Z"}),
])
def test_spec_refusals(store, case, change):
    with pytest.raises(rh.ReplayRefused) as refused:
        rh.replay(replace(SPEC, **change), ITEMS, store)
    assert refused.value.reason == expect(case, "refused")
    assert store.versions() == []


def test_unpinned_input_is_refused(store):
    changed = copy.deepcopy(ITEMS)
    changed[2]["envelope"]["raw_value"]["os_name"] = "Changed after pinning"
    with pytest.raises(rh.ReplayRefused) as refused:
        rh.replay(SPEC, changed, store)
    assert refused.value.reason == expect("unpinned-input-refused", "refused")


def test_unapproved_sanitized_input_is_not_projected():
    statuses, _ = rh.plan(replace(SPEC, approvals=()), ITEMS)
    assert {s["key"].split("/")[1] for s in statuses if s["status"] == "sanitized_not_approved"} == {"replay-0001", "replay-0007", "replay-0008"}


# --- negative controls: each guard, removed, changes the result --------------------------------------
MUTATIONS = [
    ("    in_scope.sort(key=lambda pair: pair[0] + (canonical(pair[1]).decode(),))   # total order: ties never fall back to input order\n", "", "order"),
    ('            if fail_inside_batch == batch_index:\n                raise ReplayInterrupted(f"fault inside batch {batch_index}")\n'
     '            store.db.execute("UPDATE replay_checkpoints SET next_row = ? WHERE projection_version = ?",\n'
     '                             (offset + len(batch), spec.projection_version))\n',
     '            store.db.execute("UPDATE replay_checkpoints SET next_row = ? WHERE projection_version = ?",\n'
     '                             (offset + len(batch), spec.projection_version))\n'
     '            store.db.execute("COMMIT"); store.db.execute("BEGIN")\n'
     '            if fail_inside_batch == batch_index:\n                raise ReplayInterrupted(f"fault inside batch {batch_index}")\n', "atomic"),
    ("        if existing[\"input_fingerprint\"] != spec.input_fingerprint():\n", "        if False:\n", "fingerprint"),
    ("    if not PROJECTION_VERSION_RE.fullmatch(spec.projection_version or \"\"):\n", "    if False:\n", "isolation"),
    ("        if found:\n            status(\"passive_only\"", "        if False:\n            status(\"passive_only\"", "passive"),
    ("pair[0] + (canonical(pair[1]).decode(),)", "pair[0]", "tiebreak"),
    ('        body["approvals"] = sorted(body["approvals"])\n', '        body.pop("approvals")\n', "approvals"),
]


@pytest.mark.parametrize("old, new, label", MUTATIONS, ids=[m[2] for m in MUTATIONS])
def test_negative_control(tmp_path, old, new, label):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name=f"replay_history_908_mutant_{label}")
    spec = make_spec(mutant)
    store = mutant.ProjectionStore(str(tmp_path / "m.sqlite"))
    try:
        if label == "order":
            reversed_items = list(reversed(ITEMS))
            assert [s["status"] for s in mutant.plan(spec, reversed_items)[0]] != \
                   [s for _, s in EXPECTED["statuses_in_replay_order"]]
        elif label == "atomic":
            with pytest.raises(mutant.ReplayInterrupted):
                mutant.replay(spec, ITEMS, store, fail_inside_batch=1)
            assert len(store.rows(spec.projection_version)) != 2          # the faulted batch leaked through
        elif label == "fingerprint":
            with pytest.raises(mutant.ReplayInterrupted):
                mutant.replay(spec, ITEMS, store, stop_after_batches=1)
            mutant.replay(replace(spec, window_end="2026-03-01T12:00:00Z"), ITEMS, store)
            assert mutant.output_digest(store.rows(spec.projection_version)) != EXPECTED["output_digest"]
        elif label == "isolation":
            mutant.replay(replace(spec, projection_version="live"), ITEMS, store)
            assert store.versions() == ["live"]
        elif label == "tiebreak":
            kept = {next(r for r in mutant.plan(spec, items)[1] if r["key"].endswith("replay-0001"))["replay"]["source_class"]
                    for items in (ITEMS, list(reversed(ITEMS)))}
            assert len(kept) == 2                                         # input order decides again
        elif label == "approvals":
            with pytest.raises(mutant.ReplayInterrupted):
                mutant.replay(spec, ITEMS, store, stop_after_batches=1)
            with pytest.raises(Exception) as error:                     # resumed with a different plan
                mutant.replay(replace(spec, approvals=()), ITEMS, store)
                assert mutant.output_digest(store.rows(spec.projection_version)) != EXPECTED["output_digest"]
                raise AssertionError("mixed")
            assert not isinstance(error.value, mutant.ReplayRefused)
        elif label == "passive":
            assert any(r["key"].endswith("replay-0012") for r in mutant.plan(spec, ITEMS)[1])
    finally:
        store.close()


def test_contract_names_every_case_and_the_fixture_location():
    contract = (rh.ROOT / "docs/architecture/contracts/e12-16-replay-history.md").read_text()
    assert "`tests/fixtures/uad/e12/replay/history/`" in contract and "`tests/contracts/uad/e12/replay/history/`" in contract
    for case in FIXTURE["cases"]:
        assert f"`{case['name']}`" in contract, case["name"]


def test_unique_basenames():
    for filename in ("replay_history.py", "test_ingest_replay_history.py", "replay-history-fixtures.json"):
        found = [p for p in rh.ROOT.rglob(filename) if ".git" not in p.parts]
        assert found == [HERE / filename], found
