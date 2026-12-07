"""Offline contract verification suite for UAD-E12-WP08-T01-ST02 (#918).

Verifies the E12-08 semantic duplicate detection contract
(``docs/architecture/contracts/e12-08-dedup-similarity.md``) against both:
- the parent ``UAD-E12-WP08-T01`` (#860) implementation and fixture
  (``services/ingest/dedup/similarity/dedup_similarity.py`` and
  ``services/ingest/dedup/similarity/dedup-similarity-fixtures.json``), and
- the sibling ``UAD-E12-WP08-T01-ST01`` (#917) synthetic fixtures and negative
  controls (``tests/fixtures/uad/e12/dedup/similarity/``).

Observes and proves the package-specific invariant:
    "Preserve source-linked raw records; separate duplicate delivery from a
    second legitimate observation."

Also records explicit unexercised capabilities without mutating parent code or
fixtures. Python 3.12+ standard library only (plus pytest), 100% offline, and
synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any, Callable
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP08-T01-ST02.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-08-dedup-similarity.md"
SIMILARITY_MODULE_PATH = ROOT / "services" / "ingest" / "dedup" / "similarity" / "dedup_similarity.py"
PARENT_FIXTURE_PATH = ROOT / "services" / "ingest" / "dedup" / "similarity" / "dedup-similarity-fixtures.json"
IDEMPOTENCY_MODULE_PATH = ROOT / "services" / "ingest" / "dedup" / "idempotency" / "ingest_idempotency.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "dedup" / "similarity"
ST01_SCENARIOS_PATH = ST01_FIXTURE_DIR / "scenarios.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"

PACKAGE_INVARIANT = (
    "Preserve source-linked raw records; separate duplicate delivery from a "
    "second legitimate observation."
)

ALL_CONTRACT_CLASSIFICATIONS = frozenset(
    {
        "duplicate_delivery",
        "new_observation",
        "semantic_duplicate",
        "repeated_observation",
        "corroboration",
        "conflicting_value",
        "divergent_payload",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "durable_postgresql_three_collection_persistence",
        "reference": "docs/architecture/contracts/e12-08-dedup-similarity.md#6-limits",
        "reason": (
            "SimilarityIngest stores records in an in-memory Python list; durable "
            "PostgreSQL user_data, hardware_catalog, and software_catalog schemas "
            "and SimilarityIngest crash-recovery replay are outside this contract."
        ),
    },
    {
        "capability": "queue_and_http_ingestion_transport",
        "reference": "docs/architecture/contracts/e12-08-dedup-similarity.md#6-limits",
        "reason": (
            "Deliveries are invoked directly on SimilarityIngest.ingest() without "
            "HTTP observation API (E12-02) or durable/retry/DLQ queue wiring "
            "(E12-12/13/14)."
        ),
    },
    {
        "capability": "source_registry_upstream_group_resolution",
        "reference": "docs/architecture/contracts/e12-08-dedup-similarity.md#4-no-confidence-inflation",
        "reason": (
            "upstream_groups is supplied as static in-memory configuration; "
            "resolving relay relationships from a live source registry is not "
            "part of this contract."
        ),
    },
    {
        "capability": "downstream_conflict_resolution_and_variant_promotion",
        "reference": "docs/architecture/contracts/e12-08-dedup-similarity.md#2-classification",
        "reason": (
            "conflicting_value and divergent_payload deliveries are preserved and "
            "flagged, while policy resolution (#282 / E12-11) and post-resolution "
            "promotion of divergent variants are unexercised here."
        ),
    },
    {
        "capability": "binary_payload_similarity_flagging",
        "reference": "services/ingest/dedup/similarity/dedup_similarity.py",
        "reason": (
            "Layer-1 E12-07 supports bytes/bytearray payloads, whereas Layer-2 "
            "SimilarityIngest.ingest() requires mapping keys (device_id, "
            "subject, normalized_value) and is exercised with JSON objects only."
        ),
    },
    {
        "capability": "passive_discovery_opt_in_and_live_collector_network",
        "reference": "prompts/work-items/UAD-E12-WP08-T01-ST02.md",
        "reason": (
            "Contract runs 100% offline with synthetic data only; compute opt-in "
            "gates and live collector telemetry are intentionally unexercised."
        ),
    },
)


def _load_module(module_name: str, path: Path) -> Any:
    """Load a Python module from path, registering sys.modules before exec."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ds = _load_module("e12_wp08_st02_dedup_similarity", SIMILARITY_MODULE_PATH)

PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(
    PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
)
ST01_SCENARIOS_DATA: dict[str, Any] = json.loads(
    ST01_SCENARIOS_PATH.read_text(encoding="utf-8")
)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)

PARENT_SCENARIOS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["scenarios"]
ST01_SCENARIOS: list[dict[str, Any]] = ST01_SCENARIOS_DATA["scenarios"]
ST01_SCENARIOS_BY_NAME: dict[str, dict[str, Any]] = {
    s["name"]: s for s in ST01_SCENARIOS
}
MUTATION_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["mutation_controls"]
REJECTION_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["rejection_controls"]
INTEGRITY_CONTROLS: dict[str, dict[str, Any]] = {
    c["control_id"]: c for c in ST01_CONTROLS_DATA["integrity_controls"]
}


def _replay_and_verify_invariant(scenario: dict[str, Any]) -> dict[str, Any]:
    """Replay a scenario step-by-step and verify raw preservation and separation invariants."""
    ingest = ds.SimilarityIngest(scenario.get("upstream_groups"))
    idem = ingest.idem
    expected_digests: dict[str, str] = {}
    snapshots: list[list[dict[str, Any]]] = []
    classifications_seen: set[str] = set()
    deliveries_count = 0
    duplicate_deliveries = 0
    legitimate_repeat_or_corrob = 0
    semantic_duplicates = 0

    for step in scenario["steps"]:
        if step["op"] != "deliver":
            continue
        deliveries_count += 1
        tenant = step["tenant"]
        source = step["source"]
        rec_id = step["source_record_id"]
        payload = copy.deepcopy(step["payload"])

        binding = idem.bind(idem.AuthenticatedNamespace(tenant, source), rec_id, payload)
        expected_digests[binding.receipt_id] = binding.payload_digest
        before_len = len(ingest.records)
        before_obs = ingest.observation_count(
            tenant, payload["device_id"], payload["subject"]
        )

        result = ingest.ingest(tenant, source, rec_id, payload)
        cls_name = result["classification"]
        classifications_seen.add(cls_name)

        if cls_name == "duplicate_delivery":
            duplicate_deliveries += 1
            assert result["stored"] is False
            assert result["counts_as_observation"] is False
            assert len(ingest.records) == before_len
            assert (
                ingest.observation_count(tenant, payload["device_id"], payload["subject"])
                == before_obs
            )
        else:
            assert result["stored"] is True
            assert len(ingest.records) == before_len + 1
            stored_rec = ingest.records[-1]
            assert stored_rec["receipt_id"] == result["receipt_id"] == binding.receipt_id
            assert stored_rec["raw_digest"] == binding.payload_digest
            assert stored_rec["idempotency_key"] == binding.idempotency_key
            assert stored_rec["tenant_id"] == tenant
            assert stored_rec["source_id"] == source
            assert stored_rec["source_record_id"] == rec_id
            assert stored_rec["device_id"] == payload["device_id"]
            assert stored_rec["subject"] == payload["subject"]

            if cls_name == "semantic_duplicate":
                semantic_duplicates += 1
                assert result["counts_as_observation"] is False
                assert (
                    ingest.observation_count(
                        tenant, payload["device_id"], payload["subject"]
                    )
                    == before_obs
                )
            elif cls_name in {"repeated_observation", "corroboration"}:
                legitimate_repeat_or_corrob += 1
                assert result["counts_as_observation"] is True
                assert (
                    ingest.observation_count(
                        tenant, payload["device_id"], payload["subject"]
                    )
                    == before_obs + 1
                )

            snapshots.append(copy.deepcopy(ingest.records))

    # Earlier stored records must never be altered or dropped by later deliveries.
    for idx in range(max(0, len(snapshots) - 1)):
        assert ingest.records[: len(snapshots[idx])] == snapshots[idx]

    # Every stored record links back to its exact raw digest and scoped key.
    for rec in ingest.records:
        assert rec["raw_digest"] == expected_digests[rec["receipt_id"]]
        assert rec["idempotency_key"] == idem.scoped_key(
            rec["tenant_id"], rec["source_id"], rec["source_record_id"]
        )

    assert len(ingest.store.events()) == deliveries_count

    return {
        "scenario": scenario["name"],
        "deliveries": deliveries_count,
        "stored_records": len(ingest.records),
        "duplicate_deliveries": duplicate_deliveries,
        "semantic_duplicates": semantic_duplicates,
        "legitimate_second_observations": legitimate_repeat_or_corrob,
        "classifications": sorted(classifications_seen),
    }


def _apply_weakening_mutation(mutation_name: str) -> Callable[[], None]:
    """Patch SimilarityIngest with a named weakening mutation; return restore hook."""
    if mutation_name == "drop_semantic_duplicate":
        original = ds.SimilarityIngest.ingest

        def wrapped(self: Any, *args: Any) -> dict[str, Any]:
            res = original(self, *args)
            if res["classification"] == "semantic_duplicate":
                self.records.pop()
            return res

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    if mutation_name == "count_rebroadcast_as_observation":
        original = ds.SimilarityIngest.ingest

        def wrapped(self: Any, *args: Any) -> dict[str, Any]:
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

        def wrapped(
            self: Any, tenant_id: str, source_id: str, source_record_id: str, payload: dict[str, Any]
        ) -> dict[str, Any]:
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

        def wrapped(self: Any, *args: Any) -> dict[str, Any]:
            res = original(self, *args)
            if res["classification"] == "divergent_payload" and len(self.records) >= 2:
                latest = self.records.pop()
                self.records[-1] = latest
            return res

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    if mutation_name == "ignore_tenant_isolation":
        original = ds.SimilarityIngest.ingest

        def wrapped(
            self: Any, tenant_id: str, source_id: str, source_record_id: str, payload: dict[str, Any]
        ) -> dict[str, Any]:
            return original(
                self, "collapsed-synthetic-tenant", source_id, source_record_id, payload
            )

        ds.SimilarityIngest.ingest = wrapped
        return lambda: setattr(ds.SimilarityIngest, "ingest", original)

    raise AssertionError(f"Unknown mutation control: {mutation_name}")


def build_contract_verification_report() -> dict[str, Any]:
    """Execute full offline ST02 contract checks and assemble the scoped report."""
    parent_failures = ds.run_fixture(PARENT_FIXTURE_PATH)
    st01_failures = ds.run_fixture(ST01_SCENARIOS_PATH)

    classifications_exercised: set[str] = set()
    scenario_summaries: list[dict[str, Any]] = []
    for scenario in [*PARENT_SCENARIOS, *ST01_SCENARIOS]:
        summary = _replay_and_verify_invariant(scenario)
        classifications_exercised.update(summary["classifications"])
        scenario_summaries.append(summary)

    mutation_caught = 0
    for control in MUTATION_CONTROLS:
        restore = _apply_weakening_mutation(control["mutation"])
        try:
            for target_name in control["affected_scenarios"]:
                failures = ds.run_scenario(ST01_SCENARIOS_BY_NAME[target_name])
                assert failures, f"{control['control_id']} passed {target_name}"
            mutation_caught += 1
        finally:
            restore()

    return {
        "work_item": "UAD-E12-WP08-T01-ST02",
        "issue": 918,
        "parent_issue": 860,
        "sibling_issue": 917,
        "synthetic": True,
        "package_specific_invariant": PACKAGE_INVARIANT,
        "invariant_verified": (
            not parent_failures
            and not st01_failures
            and ALL_CONTRACT_CLASSIFICATIONS <= classifications_exercised
        ),
        "classifications_exercised": sorted(classifications_exercised),
        "parent_fixture_failures": parent_failures,
        "st01_fixture_failures": st01_failures,
        "assertions_summary": {
            "parent_scenarios_verified": len(PARENT_SCENARIOS),
            "st01_scenarios_verified": len(ST01_SCENARIOS),
            "total_deliveries_replayed": sum(s["deliveries"] for s in scenario_summaries),
            "total_stored_records": sum(s["stored_records"] for s in scenario_summaries),
            "mutation_controls_caught": mutation_caught,
            "rejection_controls_verified": len(REJECTION_CONTROLS),
            "integrity_controls_verified": len(INTEGRITY_CONTROLS),
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


# --- 1. Contract artifacts, directory hygiene & synthetic labeling ------------


def test_contract_artifacts_layout_and_synthetic_labeling() -> None:
    for required_path in (
        WORK_ITEM_PROMPT_PATH,
        CONTRACT_DOC_PATH,
        SIMILARITY_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        IDEMPOTENCY_MODULE_PATH,
        ST01_SCENARIOS_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
    ):
        assert required_path.is_file(), f"Missing artifact: {required_path}"

    # Gate requirement: zero __init__.py in tests/contracts/ or fixture dir.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for classification in ALL_CONTRACT_CLASSIFICATIONS:
        assert f"`{classification}`" in contract_text

    assert PARENT_FIXTURE_DATA.get("synthetic") is True
    assert ST01_SCENARIOS_DATA.get("synthetic") is True
    assert ST01_CONTROLS_DATA.get("synthetic") is True
    assert ST01_SCENARIOS_DATA["issue"] == 917
    assert ST01_SCENARIOS_DATA["parent_issue"] == 860

    prompt_text = WORK_ITEM_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in prompt_text


# --- 2. Positive contract checks across parent T01 and sibling ST01 -----------


def test_parent_and_sibling_fixtures_pass_contract_harness() -> None:
    assert ds.run_fixture(PARENT_FIXTURE_PATH) == []
    assert ds.run_fixture(ST01_SCENARIOS_PATH) == []


@pytest.mark.parametrize(
    "scenario",
    PARENT_SCENARIOS,
    ids=[f"parent:{s['name']}" for s in PARENT_SCENARIOS],
)
def test_parent_t01_scenarios_and_invariant(scenario: dict[str, Any]) -> None:
    assert ds.run_scenario(scenario) == []
    _replay_and_verify_invariant(scenario)


@pytest.mark.parametrize(
    "scenario",
    ST01_SCENARIOS,
    ids=[f"st01:{s['name']}" for s in ST01_SCENARIOS],
)
def test_st01_scenarios_and_invariant(scenario: dict[str, Any]) -> None:
    assert ds.run_scenario(scenario) == []
    _replay_and_verify_invariant(scenario)


# --- 3. Package-specific invariant & testing-requirement deep checks ----------


def test_invariant_separates_duplicate_delivery_from_legitimate_observation() -> None:
    """Explicitly prove duplicate delivery vs. rebroadcast vs. second legitimate observation."""
    ingest = ds.SimilarityIngest()
    tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaa918"
    source = "b418a908-a91a-4e19-aea9-6313375a8a53"
    device = "15941709-aeca-49bd-bad5-7bda6f21a918"
    subject = "cpu.logical_processors"

    def make_payload(observed_at: str | None, value: int = 16, tag: str = "base") -> dict[str, Any]:
        return {
            "device_id": device,
            "subject": subject,
            "observed_at": observed_at,
            "normalized_value": value,
            "raw_value": {"logical_cpus": value, "synthetic_tag": tag},
        }

    # 1. First legitimate observation.
    r1 = ingest.ingest(tenant, source, "synthetic-st02-rec-1", make_payload("2026-04-01T00:00:00Z"))
    assert r1["classification"] == "new_observation"
    assert r1["stored"] is True
    assert r1["counts_as_observation"] is True

    # 2. Exact delivery retry (same source_record_id + canonically equal payload).
    r2 = ingest.ingest(tenant, source, "synthetic-st02-rec-1", make_payload("2026-04-01T00:00:00Z"))
    assert r2["classification"] == "duplicate_delivery"
    assert r2["stored"] is False
    assert r2["counts_as_observation"] is False
    assert r2["receipt_id"] == r1["receipt_id"]

    # 3. Same-timestamp rebroadcast under a new source_record_id (kept raw, not counted).
    r3 = ingest.ingest(
        tenant,
        source,
        "synthetic-st02-rec-1-rebroadcast",
        make_payload("2026-04-01T00:00:00Z", tag="rebroadcast"),
    )
    assert r3["classification"] == "semantic_duplicate"
    assert r3["stored"] is True
    assert r3["counts_as_observation"] is False
    assert r3["related"] == [r1["receipt_id"]]

    # 4. Second legitimate observation at a new timestamp (kept raw AND counted).
    r4 = ingest.ingest(tenant, source, "synthetic-st02-rec-2", make_payload("2026-04-02T00:00:00Z"))
    assert r4["classification"] == "repeated_observation"
    assert r4["stored"] is True
    assert r4["counts_as_observation"] is True
    assert set(r4["related"]) == {r1["receipt_id"], r3["receipt_id"]}

    # 5. Unknown observed_at cannot prove a rebroadcast, so it still counts.
    r5 = ingest.ingest(tenant, source, "synthetic-st02-rec-3-null", make_payload(None))
    assert r5["classification"] == "repeated_observation"
    assert r5["stored"] is True
    assert r5["counts_as_observation"] is True

    # 4 deliveries stored (r1, r3, r4, r5); 5 total delivery events; 3 counted observations.
    assert len(ingest.records) == 4
    assert len(ingest.store.events()) == 5
    assert ingest.observation_count(tenant, device, subject) == 3


def test_conflicting_values_and_divergent_payloads_preserve_all_source_records() -> None:
    ingest = ds.SimilarityIngest()
    tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaa918"
    source_a = "b418a908-a91a-4e19-aea9-6313375a8a53"
    source_b = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
    device = "15941709-aeca-49bd-bad5-7bda6f21a918"
    subject = "memory.total_bytes"

    p1 = {
        "device_id": device,
        "subject": subject,
        "observed_at": "2026-04-01T00:00:00Z",
        "normalized_value": 34359738368,
        "raw_value": {"mem_gib": 32, "synthetic_tag": "example-a"},
    }
    p2 = {
        "device_id": device,
        "subject": subject,
        "observed_at": "2026-04-01T00:00:00Z",
        "normalized_value": 68719476736,
        "raw_value": {"mem_gib": 64, "synthetic_tag": "example-b"},
    }
    p3_divergent = {
        "device_id": device,
        "subject": subject,
        "observed_at": "2026-04-01T00:00:00Z",
        "normalized_value": 137438953472,
        "raw_value": {"mem_gib": 128, "synthetic_tag": "example-divergent"},
    }

    r1 = ingest.ingest(tenant, source_a, "synthetic-conflict-1", p1)
    r2 = ingest.ingest(tenant, source_b, "synthetic-conflict-2", p2)
    r3 = ingest.ingest(tenant, source_a, "synthetic-conflict-1", p3_divergent)

    assert r1["classification"] == "new_observation"
    assert r2["classification"] == "conflicting_value"
    assert r2["related"] == [r1["receipt_id"]]
    assert r2["counts_as_observation"] is True
    assert r3["classification"] == "divergent_payload"
    assert r3["related"] == [r1["receipt_id"]]
    assert r3["counts_as_observation"] is False

    # All three variants/observations remain preserved with intact lineage.
    assert len(ingest.records) == 3
    assert ingest.observation_count(tenant, device, subject) == 2
    idem_key = ingest.idem.scoped_key(tenant, source_a, "synthetic-conflict-1")
    idem_record = ingest.store.record(idem_key)
    assert idem_record["status"] == "conflicted"
    assert len(idem_record["variants"]) == 2
    assert idem_record["first_receipt"] == r1["receipt_id"]


# --- 4. Negative controls (mutations, rejections, integrity & boundaries) -----


@pytest.mark.parametrize(
    "control",
    MUTATION_CONTROLS,
    ids=[c["control_id"] for c in MUTATION_CONTROLS],
)
def test_mutation_negative_controls_must_fail_contract(control: dict[str, Any]) -> None:
    restore = _apply_weakening_mutation(control["mutation"])
    try:
        for scenario_name in control["affected_scenarios"]:
            failures = ds.run_scenario(ST01_SCENARIOS_BY_NAME[scenario_name])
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
def test_rejection_negative_controls_fail_closed_with_clean_state(
    control: dict[str, Any],
) -> None:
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
            copy.deepcopy(control["payload"]),
        )
    assert ingest.records == []
    if expected_exc is ingest.idem.IdempotencyError:
        assert ingest.store.events() == ()
    else:
        # Layer-1 idempotency accepts valid dict envelopes before Layer-2 raises KeyError,
        # while SimilarityIngest.records remains empty (fail-closed at semantic layer).
        assert len(ingest.store.events()) == 1


def test_integrity_negative_controls_prevent_forging_mutation_and_coercion() -> None:
    ingest_forged = ds.SimilarityIngest()
    forged_ctrl = INTEGRITY_CONTROLS["NC-INT-FORGED-IDEMPOTENCY-KEY-IGNORED"]
    forged_payload = {
        "device_id": forged_ctrl["device_id"],
        "subject": forged_ctrl["subject"],
        "observed_at": "2026-03-01T00:00:00Z",
        "normalized_value": forged_ctrl["normalized_value"],
        "idempotency_key": forged_ctrl["forged_key"],
    }
    res_a = ingest_forged.ingest(
        forged_ctrl["tenant_a"],
        forged_ctrl["source_a"],
        forged_ctrl["source_record_id"],
        copy.deepcopy(forged_payload),
    )
    res_b = ingest_forged.ingest(
        forged_ctrl["tenant_b"],
        forged_ctrl["source_a"],
        forged_ctrl["source_record_id"],
        copy.deepcopy(forged_payload),
    )
    assert res_a["classification"] == "new_observation"
    assert res_b["classification"] == "new_observation"
    assert len({r["idempotency_key"] for r in ingest_forged.records}) == 2
    assert all(r["idempotency_key"] != forged_ctrl["forged_key"] for r in ingest_forged.records)

    # Caller payload mutation must not mutate stored records or replay identity.
    mut_ctrl = INTEGRITY_CONTROLS["NC-INT-CALLER-MUTATION-DOES-NOT-CORRUPT-STORE"]
    ingest_mut = ds.SimilarityIngest()
    caller_payload = {
        "device_id": mut_ctrl["device_id"],
        "subject": mut_ctrl["subject"],
        "observed_at": "2026-03-01T00:00:00Z",
        "normalized_value": mut_ctrl["normalized_value"],
        "raw_value": {"logical_cpus": mut_ctrl["normalized_value"]},
    }
    snapshot_payload = copy.deepcopy(caller_payload)
    first = ingest_mut.ingest(
        mut_ctrl["tenant"], mut_ctrl["source"], mut_ctrl["source_record_id"], caller_payload
    )
    stored_snapshot = copy.deepcopy(ingest_mut.records[0])
    caller_payload["normalized_value"] = -1
    caller_payload["raw_value"]["logical_cpus"] = -1
    assert ingest_mut.records[0] == stored_snapshot
    replay = ingest_mut.ingest(
        mut_ctrl["tenant"], mut_ctrl["source"], mut_ctrl["source_record_id"], snapshot_payload
    )
    assert replay["classification"] == "duplicate_delivery"
    assert replay["receipt_id"] == first["receipt_id"]

    # Falsy normalized values (null, false, 0, "") stay distinct.
    falsy_ctrl = INTEGRITY_CONTROLS["NC-INT-NO-FALSY-VALUE-COERCION"]
    ingest_falsy = ds.SimilarityIngest()
    falsy_sources = [
        "b418a908-a91a-4e19-aea9-6313375a8a53",
        "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
        "4b2e9d07-81c3-4a6f-b5e8-0c7d3f19a246",
        "9f7d6c5b-4a3e-42d1-8c0f-1a2b3c4d5e6f",
    ]
    for idx, (src, val) in enumerate(zip(falsy_sources, falsy_ctrl["values"], strict=True)):
        out = ingest_falsy.ingest(
            falsy_ctrl["tenant"],
            src,
            f"synthetic-st02-falsy-{idx}",
            {
                "device_id": falsy_ctrl["device_id"],
                "subject": falsy_ctrl["subject"],
                "observed_at": "2026-03-01T00:00:00Z",
                "normalized_value": val,
                "raw_value": {"val": val},
            },
        )
        expected_cls = "new_observation" if idx == 0 else "conflicting_value"
        assert out["classification"] == expected_cls
    assert len({r["value_digest"] for r in ingest_falsy.records}) == len(falsy_ctrl["values"])


# --- 5. Scoped verification report & explicit unexercised capabilities --------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract verification forbids network"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract verification forbids subprocesses"),
        ),
    ):
        report = build_contract_verification_report()

    assert report["work_item"] == "UAD-E12-WP08-T01-ST02"
    assert report["issue"] == 918
    assert report["parent_issue"] == 860
    assert report["sibling_issue"] == 917
    assert report["synthetic"] is True
    assert report["invariant_verified"] is True
    assert report["parent_fixture_failures"] == []
    assert report["st01_fixture_failures"] == []
    assert set(report["classifications_exercised"]) == ALL_CONTRACT_CLASSIFICATIONS

    summary = report["assertions_summary"]
    assert summary["parent_scenarios_verified"] == len(PARENT_SCENARIOS)
    assert summary["st01_scenarios_verified"] == len(ST01_SCENARIOS)
    assert summary["mutation_controls_caught"] == len(MUTATION_CONTROLS)
    assert summary["rejection_controls_verified"] == len(REJECTION_CONTROLS)
    assert summary["integrity_controls_verified"] == len(INTEGRITY_CONTROLS)

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    recorded_names = {entry["capability"] for entry in unexercised}
    assert {
        "durable_postgresql_three_collection_persistence",
        "queue_and_http_ingestion_transport",
        "source_registry_upstream_group_resolution",
        "downstream_conflict_resolution_and_variant_promotion",
        "binary_payload_similarity_flagging",
        "passive_discovery_opt_in_and_live_collector_network",
    } == recorded_names
    for entry in unexercised:
        assert entry["reference"]
        assert entry["reason"]
