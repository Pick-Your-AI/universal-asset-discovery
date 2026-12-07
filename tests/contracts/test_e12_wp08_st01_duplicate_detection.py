"""Offline contract tests for UAD-E12-WP08-T01-ST01 (#917).

Exercises synthetic duplicate-detection fixtures and negative controls at
``tests/fixtures/uad/e12/dedup/similarity/`` against the parent T01 module
(``services/ingest/dedup/similarity/dedup_similarity.py``) using Python 3.12+
standard library only, 100% offline, with synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "dedup" / "similarity"
SCENARIOS_PATH = FIXTURE_DIR / "scenarios.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
SIMILARITY_PATH = ROOT / "services" / "ingest" / "dedup" / "similarity" / "dedup_similarity.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-08-dedup-similarity.md"


def _load_similarity_module():
    module_name = "e12_wp08_st01_dedup_similarity"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, SIMILARITY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ds = _load_similarity_module()

SCENARIOS_DATA = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
SCENARIOS = SCENARIOS_DATA["scenarios"]
SCENARIOS_BY_NAME = {s["name"]: s for s in SCENARIOS}
MUTATION_CONTROLS = CONTROLS_DATA["mutation_controls"]
REJECTION_CONTROLS = CONTROLS_DATA["rejection_controls"]
INTEGRITY_CONTROLS = {c["control_id"]: c for c in CONTROLS_DATA["integrity_controls"]}


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert SCENARIOS_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert SIMILARITY_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert SCENARIOS_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert SCENARIOS_DATA["issue"] == 917
    assert SCENARIOS_DATA["parent_issue"] == 860
    assert CONTROLS_DATA["issue"] == 917
    assert CONTROLS_DATA["parent_issue"] == 860

    required_scenarios = {
        "st01-replay-identical-deliveries",
        "st01-repeated-timestamped-snapshots",
        "st01-conflicting-source-values",
        "st01-divergent-payload-same-record",
        "st01-corroboration-without-confidence-inflation",
        "st01-unknown-observed-at-counts-as-observation",
        "st01-raw-formatting-differences-semantic-match",
        "st01-tenant-and-subject-isolation",
        "st01-explicit-unknown-value-not-coerced",
    }
    assert required_scenarios <= set(SCENARIOS_BY_NAME)
    assert len(SCENARIOS_BY_NAME) == len(SCENARIOS)
    assert all(c.get("synthetic") is True for c in MUTATION_CONTROLS)
    assert all(c.get("synthetic") is True for c in REJECTION_CONTROLS)
    assert all(c.get("synthetic") is True for c in INTEGRITY_CONTROLS.values())


def test_contract_harness_runs_entire_fixture_cleanly() -> None:
    assert ds.run_fixture(SCENARIOS_PATH) == []


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_every_scenario_matches_expected_outcomes(scenario: dict) -> None:
    failures = ds.run_scenario(scenario)
    assert failures == [], f"{scenario['name']}: {failures}"


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
def test_raw_preservation_and_immutable_history_across_scenarios(scenario: dict) -> None:
    ingest = ds.SimilarityIngest(scenario.get("upstream_groups"))
    idem = ingest.idem
    expected_digests: dict[str, str] = {}
    snapshots: list[list[dict]] = []

    for step in scenario["steps"]:
        if step["op"] != "deliver":
            continue
        binding = idem.bind(
            idem.AuthenticatedNamespace(step["tenant"], step["source"]),
            step["source_record_id"],
            step["payload"],
        )
        expected_digests[binding.receipt_id] = binding.payload_digest
        before_len = len(ingest.records)
        result = ingest.ingest(
            step["tenant"],
            step["source"],
            step["source_record_id"],
            step["payload"],
        )
        if result["stored"]:
            assert len(ingest.records) == before_len + 1
            snapshots.append(copy.deepcopy(ingest.records))
        else:
            assert len(ingest.records) == before_len

    # Every stored record preserves its receipt, raw digest, idempotency key, and source link.
    for record in ingest.records:
        assert record["raw_digest"] == expected_digests[record["receipt_id"]]
        expected_key = idem.scoped_key(
            record["tenant_id"], record["source_id"], record["source_record_id"]
        )
        assert record["idempotency_key"] == expected_key

    # Earlier stored records are never mutated by subsequent deliveries.
    if snapshots:
        for idx in range(len(snapshots) - 1):
            assert ingest.records[: len(snapshots[idx])] == snapshots[idx]


def _apply_mutation(mutation_name: str):
    """Apply a named weakening mutation and return a restore callback."""
    if mutation_name == "drop_semantic_duplicate":
        original = ds.SimilarityIngest.ingest

        def wrapped(self, *args):
            res = original(self, *args)
            if res["classification"] == "semantic_duplicate":
                self.records.pop()
            return res

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    if mutation_name == "count_rebroadcast_as_observation":
        original = ds.SimilarityIngest.ingest

        def wrapped(self, *args):
            res = original(self, *args)
            if res["stored"]:
                self.records[-1]["counts_as_observation"] = True
                res["counts_as_observation"] = True
            return res

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    if mutation_name == "ignore_upstream_groups":
        original = ds.SimilarityIngest._group
        ds.SimilarityIngest._group = lambda self, source_id: source_id
        return lambda: setattr(ds.SimilarityIngest, "_group", original)

    if mutation_name == "treat_null_observed_at_as_rebroadcast":
        original = ds.SimilarityIngest.ingest

        def wrapped(self, tenant_id, source_id, source_record_id, payload):
            res = original(self, tenant_id, source_id, source_record_id, payload)
            if (
                payload.get("observed_at") is None
                and res["classification"] == "repeated_observation"
            ):
                res["classification"] = "semantic_duplicate"
                res["counts_as_observation"] = False
                self.records[-1]["classification"] = "semantic_duplicate"
                self.records[-1]["counts_as_observation"] = False
            return res

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    if mutation_name == "overwrite_divergent_payload":
        original = ds.SimilarityIngest.ingest

        def wrapped(self, *args):
            res = original(self, *args)
            if res["classification"] == "divergent_payload" and len(self.records) >= 2:
                latest = self.records.pop()
                self.records[-1] = latest
            return res

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    if mutation_name == "ignore_tenant_isolation":
        original = ds.SimilarityIngest.ingest

        def wrapped(self, tenant_id, source_id, source_record_id, payload):
            return original(self, "collapsed-synthetic-tenant", source_id, source_record_id, payload)

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    raise AssertionError(f"Unknown mutation control: {mutation_name}")


@pytest.mark.parametrize(
    "control",
    MUTATION_CONTROLS,
    ids=[c["control_id"] for c in MUTATION_CONTROLS],
)
def test_mutation_negative_controls_fail_affected_scenarios(control: dict) -> None:
    restore = _apply_mutation(control["mutation"])
    try:
        for scenario_name in control["affected_scenarios"]:
            failures = ds.run_scenario(SCENARIOS_BY_NAME[scenario_name])
            assert failures, (
                f"{control['control_id']} ({control['mutation']}) unexpectedly passed "
                f"{scenario_name}"
            )
    finally:
        restore()


@pytest.mark.parametrize(
    "control",
    REJECTION_CONTROLS,
    ids=[c["control_id"] for c in REJECTION_CONTROLS],
)
def test_rejection_negative_controls_fail_closed(control: dict) -> None:
    ingest = ds.SimilarityIngest()
    exc_map = {
        "IdempotencyError": ingest.idem.IdempotencyError,
        "KeyError": KeyError,
    }
    expected_exc = exc_map[control["expected_exception"]]

    with pytest.raises(expected_exc):
        ingest.ingest(
            control["tenant"],
            control["source"],
            control["source_record_id"],
            control["payload"],
        )
    assert ingest.records == []


def test_forged_client_idempotency_key_cannot_collide_across_namespaces() -> None:
    ctrl = INTEGRITY_CONTROLS["NC-INT-FORGED-IDEMPOTENCY-KEY-IGNORED"]
    ingest = ds.SimilarityIngest()
    payload = {
        "device_id": ctrl["device_id"],
        "subject": ctrl["subject"],
        "observed_at": "2026-03-01T00:00:00Z",
        "normalized_value": ctrl["normalized_value"],
        "idempotency_key": ctrl["forged_key"],
    }

    r1 = ingest.ingest(ctrl["tenant_a"], ctrl["source_a"], ctrl["source_record_id"], copy.deepcopy(payload))
    r2 = ingest.ingest(ctrl["tenant_b"], ctrl["source_a"], ctrl["source_record_id"], copy.deepcopy(payload))
    r3 = ingest.ingest(ctrl["tenant_a"], ctrl["source_b"], ctrl["source_record_id"], copy.deepcopy(payload))

    assert r1["classification"] == "new_observation"
    assert r2["classification"] == "new_observation"
    assert r3["classification"] == "corroboration"
    assert all(rec["idempotency_key"] != ctrl["forged_key"] for rec in ingest.records)
    assert len({rec["idempotency_key"] for rec in ingest.records}) == 3


def test_caller_payload_mutation_after_ingest_does_not_corrupt_store() -> None:
    ctrl = INTEGRITY_CONTROLS["NC-INT-CALLER-MUTATION-DOES-NOT-CORRUPT-STORE"]
    ingest = ds.SimilarityIngest()
    payload = {
        "device_id": ctrl["device_id"],
        "subject": ctrl["subject"],
        "observed_at": "2026-03-01T00:00:00Z",
        "normalized_value": ctrl["normalized_value"],
        "raw_value": {"logical_cpus": ctrl["normalized_value"]},
    }
    original_copy = copy.deepcopy(payload)
    first = ingest.ingest(ctrl["tenant"], ctrl["source"], ctrl["source_record_id"], payload)
    before_record = copy.deepcopy(ingest.records[0])

    # Mutate caller dict in place after ingest.
    payload["normalized_value"] = 999
    payload["raw_value"]["logical_cpus"] = 999
    payload["subject"] = "tampered.subject"

    assert ingest.records[0] == before_record
    replay = ingest.ingest(ctrl["tenant"], ctrl["source"], ctrl["source_record_id"], original_copy)
    assert replay["classification"] == "duplicate_delivery"
    assert replay["stored"] is False
    assert replay["receipt_id"] == first["receipt_id"]


def test_falsy_normalized_values_have_distinct_digests_and_conflict() -> None:
    ctrl = INTEGRITY_CONTROLS["NC-INT-NO-FALSY-VALUE-COERCION"]
    ingest = ds.SimilarityIngest()
    sources = [
        "b418a908-a91a-4e19-aea9-6313375a8a53",
        "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
        "4b2e9d07-81c3-4a6f-b5e8-0c7d3f19a246",
        "9f7d6c5b-4a3e-42d1-8c0f-1a2b3c4d5e6f",
    ]
    results = []
    for idx, (source_id, value) in enumerate(zip(sources, ctrl["values"], strict=True)):
        res = ingest.ingest(
            ctrl["tenant"],
            source_id,
            f"synthetic-falsy-{idx}",
            {
                "device_id": ctrl["device_id"],
                "subject": ctrl["subject"],
                "observed_at": "2026-03-01T00:00:00Z",
                "normalized_value": value,
                "raw_value": {"val": value},
            },
        )
        results.append(res)

    assert results[0]["classification"] == "new_observation"
    assert all(r["classification"] == "conflicting_value" for r in results[1:])
    assert len(ingest.records) == len(ctrl["values"])
    assert len({rec["value_digest"] for rec in ingest.records}) == len(ctrl["values"])
