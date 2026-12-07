"""Offline contract tests for UAD-E12-WP07-T01-ST01 (#883).

Exercises every synthetic scenario and negative control under
``tests/fixtures/uad/e12/dedup/idempotency/`` against the parent T01 module
(``services/ingest/dedup/idempotency/ingest_idempotency.py``, #859) using
Python 3.12+ standard library only (plus pytest), 100% offline.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import threading
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "dedup" / "idempotency"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
IDEMPOTENCY_PATH = ROOT / "services" / "ingest" / "dedup" / "idempotency" / "ingest_idempotency.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-07-dedup-idempotency.md"


def _load_idempotency_module() -> Any:
    module_name = "e12_wp07_st01_ingest_idempotency"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, IDEMPOTENCY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


idem = _load_idempotency_module()

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
NAMESPACES: dict[str, Any] = CASES_DATA["namespaces"]
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

SEQUENTIAL_CASES = [
    c
    for c in CASES
    if c["category"] in {"identical_retry", "two_tenants_shared_key", "two_sources_same_tenant", "conflict_and_binary"}
]
CONCURRENT_CASES = [c for c in CASES if c["category"] == "concurrent_identical_batch"]
CRASH_CASES = [c for c in CASES if c["category"] == "crash_replay"]


def _namespace(name: str) -> Any:
    raw = NAMESPACES[name]
    return idem.AuthenticatedNamespace(raw["tenant_id"], raw["source_id"])


def _payload_from_step(step: dict[str, Any]) -> dict[str, Any] | bytes:
    payload_type = step["payload_type"]
    if payload_type == "json":
        return copy.deepcopy(step["payload"])
    if payload_type == "bytes":
        return step["payload_utf8"].encode("utf-8")
    raise AssertionError(f"Unsupported payload_type: {payload_type}")


def _assert_receipt_matches(receipt: Any, expected: dict[str, Any], label: str) -> None:
    assert receipt.outcome == expected["outcome"], label
    assert receipt.idempotency_key == expected["idempotency_key"], label
    assert receipt.payload_digest == expected["payload_digest"], label
    assert receipt.receipt_id == expected["receipt_id"], label
    assert list(receipt.variants) == expected["variants"], label


def _assert_store_records(store: Any, expected_records: list[dict[str, Any]], label: str) -> None:
    assert len(store.keys()) == len(expected_records), label
    for expected_rec in expected_records:
        actual = store.record(expected_rec["idempotency_key"])
        assert actual == expected_rec, f"{label}: {expected_rec['idempotency_key']}"


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert IDEMPOTENCY_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 883
    assert CONTROLS_DATA["issue"] == 883
    assert CASES_DATA["parent_issue"] == 859
    assert CONTROLS_DATA["parent_issue"] == 859
    assert CASES_DATA["contract_version"] == idem.PROTOCOL_VERSION

    categories = {c["category"] for c in CASES}
    required_categories = {
        "identical_retry",
        "two_tenants_shared_key",
        "two_sources_same_tenant",
        "concurrent_identical_batch",
        "crash_replay",
        "conflict_and_binary",
    }
    assert required_categories <= categories
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)


@pytest.mark.parametrize("case", SEQUENTIAL_CASES, ids=[c["case_id"] for c in SEQUENTIAL_CASES])
def test_sequential_and_cross_tenant_cases(case: dict[str, Any]) -> None:
    store = idem.IngestIdempotencyStore()
    receipts_by_step: dict[str, Any] = {}

    for step in case["deliveries"]:
        ns = _namespace(step["namespace"])
        payload = _payload_from_step(step)
        binding = idem.bind(ns, step["source_record_id"], payload)
        receipt = store.deliver(binding)
        _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")
        receipts_by_step[step["step_id"]] = receipt

    cross_checks = case.get("cross_tenant_checks", {})
    if "distinct_keys" in cross_checks:
        s1, s2 = cross_checks["distinct_keys"]
        assert receipts_by_step[s1].idempotency_key != receipts_by_step[s2].idempotency_key
    if "distinct_receipts" in cross_checks:
        s1, s2 = cross_checks["distinct_receipts"]
        assert receipts_by_step[s1].receipt_id != receipts_by_step[s2].receipt_id
    if "same_digest" in cross_checks:
        s1, s2 = cross_checks["same_digest"]
        assert receipts_by_step[s1].payload_digest == receipts_by_step[s2].payload_digest

    expected_final = case["expected_final"]
    assert len(store.keys()) == expected_final["total_keys"]
    assert len(store.events()) == expected_final["total_events"]
    _assert_store_records(store, expected_final["records"], case["case_id"])


@pytest.mark.parametrize("case", CONCURRENT_CASES, ids=[c["case_id"] for c in CONCURRENT_CASES])
def test_concurrent_identical_batch_cases(case: dict[str, Any]) -> None:
    cfg = case["concurrency"]
    expected = case["expected_final"]
    ns = _namespace(cfg["namespace"])
    threads = int(cfg["threads"])
    variants = cfg["payload_variants"]
    store = idem.IngestIdempotencyStore()
    barrier = threading.Barrier(threads)
    lock = threading.Lock()
    receipts: list[Any] = []
    errors: list[BaseException] = []

    def worker(idx: int) -> None:
        try:
            payload = copy.deepcopy(variants[idx % len(variants)])
            barrier.wait()
            binding = idem.bind(ns, cfg["source_record_id"], payload)
            receipt = store.deliver(binding)
            with lock:
                receipts.append(receipt)
        except BaseException as exc:  # pragma: no cover - surfaced by assertion below
            with lock:
                errors.append(exc)

    workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()

    assert errors == []
    assert len(receipts) == threads
    assert len(store.keys()) == expected["total_keys"]
    assert len(store.events()) == expected["total_events"]
    assert len({r.receipt_id for r in receipts}) == expected["unique_receipts"]

    outcomes = [r.outcome for r in receipts]
    assert outcomes.count(idem.ACCEPTED) == expected["accepted_count"]
    assert outcomes.count(idem.DUPLICATE) == expected["duplicate_count"]
    assert outcomes.count(idem.CONFLICT) == expected["conflict_count"]
    _assert_store_records(store, expected["records"], case["case_id"])


@pytest.mark.parametrize("case", CRASH_CASES, ids=[c["case_id"] for c in CRASH_CASES])
def test_crash_replay_cases(case: dict[str, Any]) -> None:
    pre_store = idem.IngestIdempotencyStore()
    for step in case["pre_crash_deliveries"]:
        binding = idem.bind(_namespace(step["namespace"]), step["source_record_id"], _payload_from_step(step))
        receipt = pre_store.deliver(binding)
        _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")

    pre_expected = case["expected_pre_crash"]
    assert len(pre_store.keys()) == pre_expected["total_keys"]
    assert len(pre_store.events()) == pre_expected["total_events"]
    _assert_store_records(pre_store, pre_expected["records"], f"{case['case_id']}:pre_crash")

    # Simulate process crash: persist events as JSON and rebuild into a fresh store.
    persisted_json = json.dumps(
        [
            {
                "sequence": ev.sequence,
                "idempotency_key": ev.idempotency_key,
                "payload_digest": ev.payload_digest,
                "outcome": ev.outcome,
            }
            for ev in pre_store.events()
        ]
    )
    rehydrated_events = tuple(
        idem.StoreEvent(
            sequence=item["sequence"],
            idempotency_key=item["idempotency_key"],
            payload_digest=item["payload_digest"],
            outcome=item["outcome"],
        )
        for item in json.loads(persisted_json)
    )
    rebuilt = idem.IngestIdempotencyStore.replay(rehydrated_events)

    assert rebuilt.keys() == pre_store.keys()
    for key in pre_store.keys():
        assert rebuilt.record(key) == pre_store.record(key)

    for step in case["post_crash_deliveries"]:
        binding = idem.bind(_namespace(step["namespace"]), step["source_record_id"], _payload_from_step(step))
        receipt = rebuilt.deliver(binding)
        _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")

    post_expected = case["expected_post_crash"]
    assert len(rebuilt.keys()) == post_expected["total_keys"]
    _assert_store_records(rebuilt, post_expected["records"], f"{case['case_id']}:post_crash")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    ctype = control["control_type"]
    inp = control["input"]
    expected = control["expected"]

    if ctype == "namespace_validation":
        assert expected["raises"] == "IdempotencyError"
        with pytest.raises(idem.IdempotencyError) as exc_info:
            idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        assert expected["message_contains"] in str(exc_info.value)

    elif ctype in {"binding_validation", "payload_validation"}:
        assert expected["raises"] == "IdempotencyError"
        ns = idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        with pytest.raises(idem.IdempotencyError) as exc_info:
            idem.bind(ns, inp["source_record_id"], inp["payload"])
        assert expected["message_contains"] in str(exc_info.value)

    elif ctype == "namespace_isolation":
        ns = idem.AuthenticatedNamespace(inp["authenticated_tenant_id"], inp["authenticated_source_id"])
        before_payload = copy.deepcopy(inp["payload"])
        binding = idem.bind(ns, inp["source_record_id"], inp["payload"])
        assert inp["payload"] == before_payload
        assert binding.tenant_id == expected["bound_tenant_id"]
        assert binding.source_id == expected["bound_source_id"]
        for forbidden in expected["forbidden_key_substrings"]:
            assert forbidden not in binding.idempotency_key
        assert binding.idempotency_key == idem.scoped_key(
            expected["bound_tenant_id"], expected["bound_source_id"], inp["source_record_id"]
        )

    elif ctype == "conflict_preservation":
        ns = idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        store = idem.IngestIdempotencyStore()
        first_binding = idem.bind(ns, inp["source_record_id"], inp["first_payload"])
        first_receipt = store.deliver(first_binding)
        conflict_binding = idem.bind(ns, inp["source_record_id"], inp["conflicting_payload"])
        conflict_receipt = store.deliver(conflict_binding)
        replay_receipt = store.deliver(idem.bind(ns, inp["source_record_id"], inp["first_payload"]))

        assert conflict_receipt.outcome == expected["conflict_outcome"]
        assert replay_receipt.outcome == expected["replay_outcome"]
        if expected["must_preserve_first_receipt"]:
            assert replay_receipt.receipt_id == first_receipt.receipt_id
            assert store.record(first_binding.idempotency_key)["first_receipt"] == first_receipt.receipt_id
        if expected["must_not_overwrite_variants"]:
            rec = store.record(first_binding.idempotency_key)
            assert rec["status"] == expected["final_status"]
            assert len(rec["variants"]) == expected["final_variant_count"]
            assert rec["variants"] == [first_binding.payload_digest, conflict_binding.payload_digest]

    elif ctype == "cross_tenant_isolation":
        store = idem.IngestIdempotencyStore()
        b_a = idem.bind(
            idem.AuthenticatedNamespace(inp["tenant_a"], inp["source_id"]),
            inp["source_record_id"],
            inp["payload"],
        )
        b_b = idem.bind(
            idem.AuthenticatedNamespace(inp["tenant_b"], inp["source_id"]),
            inp["source_record_id"],
            inp["payload"],
        )
        r_a = store.deliver(b_a)
        r_b = store.deliver(b_b)
        assert r_a.outcome == expected["tenant_a_outcome"]
        assert r_b.outcome == expected["tenant_b_outcome"]
        assert r_b.outcome not in expected["forbidden_tenant_b_outcomes"]
        if expected["keys_must_differ"]:
            assert b_a.idempotency_key != b_b.idempotency_key
        if expected["receipts_must_differ"]:
            assert r_a.receipt_id != r_b.receipt_id
        assert len(store.keys()) == expected["total_keys"]

    elif ctype == "crash_replay_safety":
        ns = idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        pre_store = idem.IngestIdempotencyStore()
        b_flushed = idem.bind(ns, inp["source_record_id"], inp["flushed_payload"])
        b_unflushed = idem.bind(ns, inp["source_record_id"], inp["unflushed_payload"])
        pre_store.deliver(b_flushed)
        pre_store.deliver(b_unflushed)

        # Simulate crash where only the first event reached durable storage.
        durable_prefix = pre_store.events()[:1]
        rebuilt = idem.IngestIdempotencyStore.replay(durable_prefix)
        rec = rebuilt.record(b_flushed.idempotency_key)
        assert rec["status"] == expected["replayed_status"]
        assert rec["deliveries"] == expected["replayed_deliveries"]
        assert len(rec["variants"]) == expected["replayed_variant_count"]

        redelivered = rebuilt.deliver(b_unflushed)
        assert redelivered.outcome == expected["redeliver_unflushed_outcome"]
        assert redelivered.outcome not in expected["forbidden_redeliver_outcomes"]

    else:  # pragma: no cover - defensive
        raise AssertionError(f"Unknown control_type: {ctype}")


def test_empty_replay_and_bytearray_payload_contract() -> None:
    empty = idem.IngestIdempotencyStore.replay(())
    assert empty.keys() == []
    assert empty.events() == ()
    with pytest.raises(KeyError):
        empty.record("uad-idem-v1/00000000-0000-4000-8000-000000000001/missing")

    raw_bytes = b'{"synthetic":true}'
    assert idem.canonical_payload_digest(bytearray(raw_bytes)) == idem.canonical_payload_digest(raw_bytes)
