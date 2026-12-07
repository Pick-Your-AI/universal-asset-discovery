"""Offline stdlib-only contract verification suite for UAD-E12-WP07-T01-ST02 (#884).

Executes all contract checks for ``docs/architecture/contracts/e12-07-dedup-idempotency.md``
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/dedup/idempotency/``,
#883) and the parent T01 module (``services/ingest/dedup/idempotency/ingest_idempotency.py``,
#859), using Python 3.12+ standard library only (plus pytest), 100% offline.

Verifies the package-specific invariants:
1. Identical retry returns the same receipt (including canonical JSON key-order invariance).
2. Same key with different bytes conflicts and preserves all variants without overwriting
   the first receipt.
3. One durable record under concurrent retry (including concurrent identical and concurrent
   conflicting batches).
4. Cross-tenant and multi-source key isolation, crash replay determinism, and fail-closed
   negative controls.
5. Explicit recording of unexercised capabilities without mutating parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
import dataclasses
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_deduplication.deduplication import content_digest, scoped_key  # noqa: E402
from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "dedup" / "idempotency"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
IDEMPOTENCY_DIR = ROOT / "services" / "ingest" / "dedup" / "idempotency"
IDEMPOTENCY_PATH = IDEMPOTENCY_DIR / "ingest_idempotency.py"
PARENT_TESTS_PATH = IDEMPOTENCY_DIR / "test_ingest_dedup_idempotency.py"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e12_wp07_st01_idempotency.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-07-dedup-idempotency.md"

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability": "postgresql_user_data_persistence",
        "boundary": "user_data ledger table & SQL transactions",
        "verified_offline": False,
        "reason": (
            "ingest_idempotency.IngestIdempotencyStore is an in-process reference store; "
            "live PostgreSQL user_data DDL, unique constraints, and WAL crash recovery are unexercised."
        ),
    },
    {
        "capability": "upstream_authentication_boundary",
        "boundary": "E12-03 collector authentication",
        "verified_offline": False,
        "reason": (
            "AuthenticatedNamespace is constructed directly from synthetic fixtures; "
            "live token/mTLS verification at the ingestion gateway is unexercised."
        ),
    },
    {
        "capability": "multi_process_distributed_concurrency",
        "boundary": "cross-worker locking & network retry transport",
        "verified_offline": False,
        "reason": (
            "Concurrency is verified via multi-threaded threading.Barrier inside one process; "
            "multi-process or multi-pod database lock contention is unexercised."
        ),
    },
    {
        "capability": "conflict_resolution_and_catalog_matching",
        "boundary": "E12-11 conflict resolution / hardware_catalog / software_catalog",
        "verified_offline": False,
        "reason": (
            "Contract explicitly retains conflicting variants in arrival order without resolving "
            "or writing to hardware_catalog or software_catalog."
        ),
    },
    {
        "capability": "corrupt_or_out_of_order_event_log_recovery",
        "boundary": "IngestIdempotencyStore.replay(events)",
        "verified_offline": False,
        "reason": (
            "replay() assumes an ordered append-only StoreEvent sequence and rebuilds _records "
            "without validating monotonic sequence numbers or populating StoreEvent history on rebuilt.events()."
        ),
    },
)


def _load_idempotency_module() -> Any:
    """Load ingest_idempotency via spec_from_file_location with sys.modules pre-registered."""
    module_name = "e12_wp07_st02_ingest_idempotency"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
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

IDENTICAL_RETRY_CASES = [c for c in CASES if c["category"] == "identical_retry"]
CROSS_ISOLATION_CASES = [
    c for c in CASES if c["category"] in {"two_tenants_shared_key", "two_sources_same_tenant"}
]
CONFLICT_CASES = [c for c in CASES if c["category"] == "conflict_and_binary"]
CONCURRENT_CASES = [c for c in CASES if c["category"] == "concurrent_identical_batch"]
CRASH_CASES = [c for c in CASES if c["category"] == "crash_replay"]


def _offline_guard():
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline-only: no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline-only: no network")
        ),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("offline-only: no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("offline-only: no subprocess")),
    )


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
        assert store.record(expected_rec["idempotency_key"]) == expected_rec, (
            f"{label}: {expected_rec['idempotency_key']}"
        )


def _assert_binding_matches_upstream_packages(
    ns: Any, source_record_id: str, payload: dict[str, Any] | bytes, binding: Any
) -> None:
    expected_key = scoped_key(ns.tenant_id, ns.source_id, source_record_id)
    expected_digest = (
        sha256(canonical(payload)) if isinstance(payload, dict) else content_digest(bytes(payload))
    )
    assert binding.tenant_id == ns.tenant_id
    assert binding.source_id == ns.source_id
    assert binding.source_record_id == source_record_id
    assert binding.idempotency_key == expected_key
    assert binding.payload_digest == expected_digest
    assert binding.receipt_id == idem.receipt_id_for(expected_key, expected_digest)
    assert binding.idempotency_key.startswith(f"uad-idem-v1/{ns.tenant_id}/")
    assert binding.payload_digest.startswith("sha256:")
    assert binding.receipt_id.startswith("uad-receipt-v1/")


def build_contract_verification_report() -> dict[str, Any]:
    """Build a structured ST02 contract verification summary with explicit unexercised items."""
    return {
        "work_item": "UAD-E12-WP07-T01-ST02",
        "issue": 884,
        "parent_issue": 859,
        "fixture_issue": 883,
        "contract": CASES_DATA["contract"],
        "protocol_version": idem.PROTOCOL_VERSION,
        "offline_only": True,
        "synthetic_only": True,
        "exercised_invariants": [
            "identical_retry_same_receipt",
            "same_key_different_bytes_conflicts_preserves_variants",
            "one_durable_record_under_concurrent_retry",
            "two_tenants_shared_key_isolated",
            "multi_source_same_tenant_isolated",
            "crash_replay_deterministic_and_truncation_safe",
            "fail_closed_validation_and_spoof_immunity",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_st02_artifacts_contract_metadata_and_offline_isolation() -> None:
    for path in (
        FIXTURE_DIR,
        IDEMPOTENCY_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        IDEMPOTENCY_PATH,
        PARENT_TESTS_PATH,
        ST01_TESTS_PATH,
        CONTRACT_DOC_PATH,
    ):
        assert path.exists(), f"Missing required artifact: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (IDEMPOTENCY_DIR / "__init__.py").exists()

    assert idem.PROTOCOL_VERSION == "1.0.0"
    assert idem.ACCEPTED == "accepted"
    assert idem.DUPLICATE == "duplicate"
    assert idem.CONFLICT == "conflict"

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["contract"] == "uad.e12.dedup.idempotency"
    assert CASES_DATA["contract_version"] == idem.PROTOCOL_VERSION
    assert CONTROLS_DATA["contract_version"] == idem.PROTOCOL_VERSION
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "AuthenticatedNamespace",
        "IdempotencyBinding",
        "IngestIdempotencyStore",
        "StoreEvent",
        "IdempotencyError",
        "accepted",
        "duplicate",
        "conflict",
        "user_data",
    ):
        assert token in contract_doc, f"Contract doc missing '{token}'"

    for fixture_file in (CASES_PATH, CONTROLS_PATH, README_PATH):
        raw = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{fixture_file.name}: matched {rx.pattern}"

    # Verify parent implementation imports only stdlib and repo-local uad_* packages.
    tree = ast.parse(IDEMPOTENCY_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    allowed = set(sys.stdlib_module_names) | {"uad_deduplication", "uad_provenance"}
    assert imported_roots <= allowed, f"Unexpected non-stdlib imports: {imported_roots - allowed}"


@pytest.mark.parametrize("case", IDENTICAL_RETRY_CASES, ids=[c["case_id"] for c in IDENTICAL_RETRY_CASES])
def test_invariant_identical_retry_returns_same_receipt(case: dict[str, Any]) -> None:
    guard_socket, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_socket, guard_conn, guard_popen, guard_run:
        store = idem.IngestIdempotencyStore()
        receipts: list[Any] = []
        for step in case["deliveries"]:
            ns = _namespace(step["namespace"])
            payload = _payload_from_step(step)
            binding = idem.bind(ns, step["source_record_id"], payload)
            _assert_binding_matches_upstream_packages(ns, step["source_record_id"], payload, binding)
            receipt = store.deliver(binding)
            _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")
            receipts.append(receipt)

        assert len({r.receipt_id for r in receipts}) == 1
        assert receipts[0].outcome == idem.ACCEPTED
        assert all(r.outcome == idem.DUPLICATE for r in receipts[1:])
        _assert_store_records(store, case["expected_final"]["records"], case["case_id"])
        assert len(store.events()) == case["expected_final"]["total_events"]


def test_canonical_json_nested_invariance_array_sensitivity_and_defensive_copies() -> None:
    ns = _namespace("tenant_alpha_boinc")
    store = idem.IngestIdempotencyStore()

    nested_a = {
        "synthetic": True,
        "meta": {"collector": "boinc-synthetic", "flags": {"passive_only": True, "opted_in": False}},
        "ports": [1, 2],
    }
    nested_b = {
        "ports": [1, 2],
        "meta": {"flags": {"opted_in": False, "passive_only": True}, "collector": "boinc-synthetic"},
        "synthetic": True,
    }
    reordered_array = {
        "synthetic": True,
        "meta": {"collector": "boinc-synthetic", "flags": {"passive_only": True, "opted_in": False}},
        "ports": [2, 1],
    }

    b1 = idem.bind(ns, "synthetic-nested-canonical-01", nested_a)
    r1 = store.deliver(b1)
    assert r1.outcome == idem.ACCEPTED

    # Mutating caller dict after bind/deliver never alters stored state or future replays.
    nested_a["meta"]["collector"] = "mutated-after-bind"
    b2 = idem.bind(ns, "synthetic-nested-canonical-01", nested_b)
    r2 = store.deliver(b2)
    assert r2.outcome == idem.DUPLICATE
    assert r2.receipt_id == r1.receipt_id

    # JSON array element order IS semantically significant and must conflict.
    b3 = idem.bind(ns, "synthetic-nested-canonical-01", reordered_array)
    r3 = store.deliver(b3)
    assert r3.outcome == idem.CONFLICT
    assert r3.receipt_id != r1.receipt_id

    # Mutating returned record["variants"] list does not mutate store internals.
    rec = store.record(b1.idempotency_key)
    rec["variants"].append("sha256:synthetic-tamper")
    assert len(store.record(b1.idempotency_key)["variants"]) == 2


@pytest.mark.parametrize("case", CONFLICT_CASES, ids=[c["case_id"] for c in CONFLICT_CASES])
def test_invariant_same_key_different_bytes_conflicts_without_overwrite(case: dict[str, Any]) -> None:
    guard_socket, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_socket, guard_conn, guard_popen, guard_run:
        store = idem.IngestIdempotencyStore()
        for step in case["deliveries"]:
            ns = _namespace(step["namespace"])
            payload = _payload_from_step(step)
            binding = idem.bind(ns, step["source_record_id"], payload)
            _assert_binding_matches_upstream_packages(ns, step["source_record_id"], payload, binding)
            receipt = store.deliver(binding)
            _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")

        expected_final = case["expected_final"]
        assert len(store.keys()) == expected_final["total_keys"]
        assert len(store.events()) == expected_final["total_events"]
        _assert_store_records(store, expected_final["records"], case["case_id"])


def test_multi_variant_conflict_preserves_arrival_order_and_all_receipts() -> None:
    ns = _namespace("tenant_alpha_boinc")
    store = idem.IngestIdempotencyStore()
    v1 = {"synthetic": True, "revision": 1}
    v2 = {"synthetic": True, "revision": 2}
    v3 = {"synthetic": True, "revision": 3}

    b1 = idem.bind(ns, "synthetic-multi-variant-01", v1)
    b2 = idem.bind(ns, "synthetic-multi-variant-01", v2)
    b3 = idem.bind(ns, "synthetic-multi-variant-01", v3)

    r1 = store.deliver(b1)
    r2 = store.deliver(b2)
    r3 = store.deliver(b3)

    assert (r1.outcome, r2.outcome, r3.outcome) == (idem.ACCEPTED, idem.CONFLICT, idem.CONFLICT)
    assert len({r1.receipt_id, r2.receipt_id, r3.receipt_id}) == 3
    assert r3.variants == (b1.payload_digest, b2.payload_digest, b3.payload_digest)

    # Replaying every variant returns duplicate with its own deterministic receipt.
    for variant_payload, expected_receipt in ((v1, r1), (v2, r2), (v3, r3)):
        replay_receipt = store.deliver(idem.bind(ns, "synthetic-multi-variant-01", variant_payload))
        assert replay_receipt.outcome == idem.DUPLICATE
        assert replay_receipt.receipt_id == expected_receipt.receipt_id
        assert replay_receipt.variants == (b1.payload_digest, b2.payload_digest, b3.payload_digest)

    record = store.record(b1.idempotency_key)
    assert record["first_receipt"] == r1.receipt_id
    assert record["status"] == "conflicted"
    assert record["deliveries"] == 6
    assert record["variants"] == [b1.payload_digest, b2.payload_digest, b3.payload_digest]


@pytest.mark.parametrize("case", CONCURRENT_CASES, ids=[c["case_id"] for c in CONCURRENT_CASES])
def test_invariant_one_durable_record_under_concurrent_retry(case: dict[str, Any]) -> None:
    cfg = case["concurrency"]
    expected = case["expected_final"]
    ns = _namespace(cfg["namespace"])
    threads = int(cfg["threads"])
    variants = cfg["payload_variants"]

    guard_socket, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_socket, guard_conn, guard_popen, guard_run:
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
        assert len({r.receipt_id for r in receipts}) == expected["unique_receipts"]

        outcomes = [r.outcome for r in receipts]
        assert outcomes.count(idem.ACCEPTED) == expected["accepted_count"]
        assert outcomes.count(idem.DUPLICATE) == expected["duplicate_count"]
        assert outcomes.count(idem.CONFLICT) == expected["conflict_count"]

        events = store.events()
        assert len(events) == expected["total_events"]
        assert [ev.sequence for ev in events] == list(range(1, threads + 1))
        assert [ev.outcome for ev in events].count(idem.ACCEPTED) == expected["accepted_count"]
        assert [ev.outcome for ev in events].count(idem.DUPLICATE) == expected["duplicate_count"]

        _assert_store_records(store, expected["records"], case["case_id"])
        rebuilt = idem.IngestIdempotencyStore.replay(events)
        assert rebuilt.keys() == store.keys()
        assert rebuilt.record(store.keys()[0]) == store.record(store.keys()[0])


def test_concurrent_conflicting_batch_yields_one_durable_record() -> None:
    ns = _namespace("tenant_alpha_boinc")
    threads = 16
    variant_a = {"synthetic": True, "logical_cpus": 8}
    variant_b = {"synthetic": True, "logical_cpus": 32}

    store = idem.IngestIdempotencyStore()
    barrier = threading.Barrier(threads)
    lock = threading.Lock()
    receipts: list[Any] = []
    errors: list[BaseException] = []

    def worker(idx: int) -> None:
        try:
            payload = copy.deepcopy(variant_a if idx % 2 == 0 else variant_b)
            barrier.wait()
            binding = idem.bind(ns, "synthetic-concurrent-conflict-01", payload)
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
    assert len(store.keys()) == 1
    outcomes = [r.outcome for r in receipts]
    assert outcomes.count(idem.ACCEPTED) == 1
    assert outcomes.count(idem.CONFLICT) == 1
    assert outcomes.count(idem.DUPLICATE) == threads - 2
    assert len({r.receipt_id for r in receipts}) == 2

    rec = store.record(store.keys()[0])
    assert rec["status"] == "conflicted"
    assert rec["deliveries"] == threads
    assert len(rec["variants"]) == 2

    rebuilt = idem.IngestIdempotencyStore.replay(store.events())
    assert rebuilt.record(store.keys()[0]) == rec


@pytest.mark.parametrize("case", CROSS_ISOLATION_CASES, ids=[c["case_id"] for c in CROSS_ISOLATION_CASES])
def test_cross_tenant_and_multi_source_isolation(case: dict[str, Any]) -> None:
    store = idem.IngestIdempotencyStore()
    receipts_by_step: dict[str, Any] = {}

    for step in case["deliveries"]:
        ns = _namespace(step["namespace"])
        payload = _payload_from_step(step)
        binding = idem.bind(ns, step["source_record_id"], payload)
        _assert_binding_matches_upstream_packages(ns, step["source_record_id"], payload, binding)
        receipt = store.deliver(binding)
        _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")
        receipts_by_step[step["step_id"]] = receipt

    checks = case["cross_tenant_checks"]
    k1, k2 = checks["distinct_keys"]
    assert receipts_by_step[k1].idempotency_key != receipts_by_step[k2].idempotency_key
    r1, r2 = checks["distinct_receipts"]
    assert receipts_by_step[r1].receipt_id != receipts_by_step[r2].receipt_id
    d1, d2 = checks["same_digest"]
    assert receipts_by_step[d1].payload_digest == receipts_by_step[d2].payload_digest

    expected_final = case["expected_final"]
    assert len(store.keys()) == expected_final["total_keys"]
    assert len(store.events()) == expected_final["total_events"]
    _assert_store_records(store, expected_final["records"], case["case_id"])


@pytest.mark.parametrize("case", CRASH_CASES, ids=[c["case_id"] for c in CRASH_CASES])
def test_crash_replay_prefix_equivalence_and_post_crash_retries(case: dict[str, Any]) -> None:
    guard_socket, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_socket, guard_conn, guard_popen, guard_run:
        pre_store = idem.IngestIdempotencyStore()
        step_snapshots: list[dict[str, dict[str, Any]]] = []

        for step in case["pre_crash_deliveries"]:
            binding = idem.bind(
                _namespace(step["namespace"]),
                step["source_record_id"],
                _payload_from_step(step),
            )
            receipt = pre_store.deliver(binding)
            _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")
            step_snapshots.append({k: pre_store.record(k) for k in pre_store.keys()})

        _assert_store_records(pre_store, case["expected_pre_crash"]["records"], f"{case['case_id']}:pre")

        # Every prefix of the event log must replay identically to the store at that step.
        all_pre_events = pre_store.events()
        for prefix_len, expected_snapshot in enumerate(step_snapshots, start=1):
            partial = idem.IngestIdempotencyStore.replay(all_pre_events[:prefix_len])
            assert {k: partial.record(k) for k in partial.keys()} == expected_snapshot

        # Full serialized JSON crash replay + post-crash deliveries.
        serialized = json.dumps([dataclasses.asdict(ev) for ev in all_pre_events])
        rehydrated = tuple(idem.StoreEvent(**item) for item in json.loads(serialized))
        rebuilt = idem.IngestIdempotencyStore.replay(rehydrated)
        # Note: replay() rebuilds _records while keeping post-crash _events empty.
        assert rebuilt.events() == ()

        for step in case["post_crash_deliveries"]:
            binding = idem.bind(
                _namespace(step["namespace"]),
                step["source_record_id"],
                _payload_from_step(step),
            )
            receipt = rebuilt.deliver(binding)
            _assert_receipt_matches(receipt, step["expected"], f"{case['case_id']}:{step['step_id']}")

        _assert_store_records(rebuilt, case["expected_post_crash"]["records"], f"{case['case_id']}:post")

        # Combined pre + post event stream replays to the exact same post-crash state.
        combined_rebuilt = idem.IngestIdempotencyStore.replay(all_pre_events + rebuilt.events())
        assert combined_rebuilt.keys() == rebuilt.keys()
        for key in rebuilt.keys():
            assert combined_rebuilt.record(key) == rebuilt.record(key)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    ctype = control["control_type"]
    inp = control["input"]
    expected = control["expected"]

    if ctype == "namespace_validation":
        with pytest.raises(idem.IdempotencyError) as exc_info:
            idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        assert expected["message_contains"] in str(exc_info.value)

    elif ctype in {"binding_validation", "payload_validation"}:
        ns = idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        with pytest.raises(idem.IdempotencyError) as exc_info:
            idem.bind(ns, inp["source_record_id"], inp["payload"])
        assert expected["message_contains"] in str(exc_info.value)

    elif ctype == "namespace_isolation":
        ns = idem.AuthenticatedNamespace(inp["authenticated_tenant_id"], inp["authenticated_source_id"])
        binding = idem.bind(ns, inp["source_record_id"], inp["payload"])
        assert binding.tenant_id == expected["bound_tenant_id"]
        assert binding.source_id == expected["bound_source_id"]
        for forbidden in expected["forbidden_key_substrings"]:
            assert forbidden not in binding.idempotency_key

    elif ctype == "conflict_preservation":
        ns = idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        store = idem.IngestIdempotencyStore()
        r1 = store.deliver(idem.bind(ns, inp["source_record_id"], inp["first_payload"]))
        r2 = store.deliver(idem.bind(ns, inp["source_record_id"], inp["conflicting_payload"]))
        r3 = store.deliver(idem.bind(ns, inp["source_record_id"], inp["first_payload"]))
        assert r2.outcome == expected["conflict_outcome"]
        assert r3.outcome == expected["replay_outcome"]
        assert r3.receipt_id == r1.receipt_id
        rec = store.record(r1.idempotency_key)
        assert rec["first_receipt"] == r1.receipt_id
        assert rec["status"] == expected["final_status"]
        assert len(rec["variants"]) == expected["final_variant_count"]

    elif ctype == "cross_tenant_isolation":
        store = idem.IngestIdempotencyStore()
        ba = idem.bind(
            idem.AuthenticatedNamespace(inp["tenant_a"], inp["source_id"]),
            inp["source_record_id"],
            inp["payload"],
        )
        bb = idem.bind(
            idem.AuthenticatedNamespace(inp["tenant_b"], inp["source_id"]),
            inp["source_record_id"],
            inp["payload"],
        )
        ra = store.deliver(ba)
        rb = store.deliver(bb)
        assert ra.outcome == expected["tenant_a_outcome"]
        assert rb.outcome == expected["tenant_b_outcome"]
        assert rb.outcome not in expected["forbidden_tenant_b_outcomes"]
        assert ba.idempotency_key != bb.idempotency_key
        assert ra.receipt_id != rb.receipt_id
        assert len(store.keys()) == expected["total_keys"]

    elif ctype == "crash_replay_safety":
        ns = idem.AuthenticatedNamespace(inp["tenant_id"], inp["source_id"])
        pre_store = idem.IngestIdempotencyStore()
        b_flushed = idem.bind(ns, inp["source_record_id"], inp["flushed_payload"])
        b_unflushed = idem.bind(ns, inp["source_record_id"], inp["unflushed_payload"])
        pre_store.deliver(b_flushed)
        pre_store.deliver(b_unflushed)

        rebuilt = idem.IngestIdempotencyStore.replay(pre_store.events()[:1])
        rec = rebuilt.record(b_flushed.idempotency_key)
        assert rec["status"] == expected["replayed_status"]
        assert rec["deliveries"] == expected["replayed_deliveries"]
        assert len(rec["variants"]) == expected["replayed_variant_count"]
        redelivered = rebuilt.deliver(b_unflushed)
        assert redelivered.outcome == expected["redeliver_unflushed_outcome"]
        assert redelivered.outcome not in expected["forbidden_redeliver_outcomes"]

    else:  # pragma: no cover - defensive
        raise AssertionError(f"Unknown control_type: {ctype}")


def test_additional_fail_closed_boundaries_and_immutability() -> None:
    ns = _namespace("tenant_alpha_boinc")

    for bad_source_id in (None, 42, "", "   "):
        with pytest.raises(idem.IdempotencyError):
            idem.AuthenticatedNamespace("00000000-0000-4000-8000-000000000001", bad_source_id)  # type: ignore[arg-type]

    for bad_record_id in (None, 42, "", " \t\n "):
        with pytest.raises(idem.IdempotencyError):
            idem.bind(ns, bad_record_id, {"synthetic": True})  # type: ignore[arg-type]

    for bad_payload in (True, 3.14, ("synthetic",), {"synthetic"}, object()):
        with pytest.raises(idem.IdempotencyError):
            idem.canonical_payload_digest(bad_payload)  # type: ignore[arg-type]

    binding = idem.bind(ns, "synthetic-immutability-01", {"synthetic": True})
    store = idem.IngestIdempotencyStore()
    receipt = store.deliver(binding)
    event = store.events()[0]

    for frozen_obj, attr in (
        (ns, "tenant_id"),
        (binding, "idempotency_key"),
        (receipt, "receipt_id"),
        (event, "outcome"),
    ):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(frozen_obj, attr, "synthetic-tamper")


def test_verification_report_and_unexercised_capabilities_are_explicit() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP07-T01-ST02"
    assert report["issue"] == 884
    assert report["parent_issue"] == 859
    assert report["fixture_issue"] == 883
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert len(report["exercised_invariants"]) == 7

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({entry["capability"] for entry in unexercised}) == len(unexercised)
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["capability"]
        assert entry["boundary"]
        assert entry["reason"]
