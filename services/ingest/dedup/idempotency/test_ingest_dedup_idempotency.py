"""Tests for services/ingest/dedup/idempotency/ingest_idempotency.py.

Covers UAD-E12-WP07-T01: idempotency keys bound to the authenticated
tenant/source namespace and the SHA-256 canonical payload digest; identical
retries return the same receipt; same key with different bytes conflicts
while preserving every variant; cross-tenant identical keys never collide;
one durable record under concurrent retry; crash replay rebuilds identical
state.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import threading

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from ingest_idempotency import (  # noqa: E402
    AuthenticatedNamespace,
    CONFLICT,
    DUPLICATE,
    ACCEPTED,
    IdempotencyError,
    IngestIdempotencyStore,
    bind,
    canonical_payload_digest,
    receipt_id_for,
)

TENANT_A = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
TENANT_B = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0002"
SOURCE = "b418a908-a91a-4e19-aea9-6313375a8a53"
RECORD = "synthetic-record-1"

NAMESPACE_A = AuthenticatedNamespace(TENANT_A, SOURCE)


def test_binding_is_scoped_to_authenticated_namespace_and_digest() -> None:
    bound = bind(NAMESPACE_A, RECORD, {"p_ncpus": 8})
    assert bound.tenant_id == TENANT_A
    assert bound.source_id == SOURCE
    assert TENANT_A in bound.idempotency_key
    assert bound.idempotency_key.startswith("uad-idem-v1/")
    assert bound.payload_digest.startswith("sha256:")
    assert bound.receipt_id == receipt_id_for(bound.idempotency_key, bound.payload_digest)
    assert bound.receipt_id.startswith("uad-receipt-v1/")


def test_canonical_digest_ignores_json_spacing_and_key_order() -> None:
    first = canonical_payload_digest({"a": 1, "b": 2})
    second = canonical_payload_digest({"b": 2, "a": 1})
    assert first == second
    assert canonical_payload_digest({"a": 1, "b": 2}) != canonical_payload_digest({"a": 2, "b": 1})
    assert canonical_payload_digest(b'{"a":1}') != canonical_payload_digest(b'{"a":2}')
    with pytest.raises(IdempotencyError):
        canonical_payload_digest(["not", "json", "or", "bytes"])


def test_authenticated_namespace_validation() -> None:
    with pytest.raises(IdempotencyError):
        AuthenticatedNamespace("", SOURCE)
    with pytest.raises(IdempotencyError):
        AuthenticatedNamespace(TENANT_A, "  ")
    with pytest.raises(IdempotencyError):
        bind(NAMESPACE_A, "", {"a": 1})


def test_identical_retry_returns_same_receipt() -> None:
    store = IngestIdempotencyStore()
    bound = bind(NAMESPACE_A, RECORD, {"p_ncpus": 8})
    first = store.deliver(bound)
    assert first.outcome == ACCEPTED
    second = store.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 8}))
    assert second.outcome == DUPLICATE
    assert second.receipt_id == first.receipt_id
    record = store.record(bound.idempotency_key)
    assert record["deliveries"] == 2
    assert record["variants"] == [bound.payload_digest]
    assert record["status"] == "single"


def test_same_key_different_digest_conflicts_and_preserves_variants() -> None:
    store = IngestIdempotencyStore()
    original = bind(NAMESPACE_A, RECORD, {"p_ncpus": 8})
    first_receipt = store.deliver(original).receipt_id

    conflicting = bind(NAMESPACE_A, RECORD, {"p_ncpus": 16})
    conflict_receipt = store.deliver(conflicting)
    assert conflict_receipt.outcome == CONFLICT
    assert conflict_receipt.receipt_id != first_receipt
    assert set(conflict_receipt.variants) == {original.payload_digest, conflicting.payload_digest}

    # The first variant is never overwritten: its retry still returns its receipt.
    replay = store.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 8}))
    assert replay.outcome == DUPLICATE
    assert replay.receipt_id == first_receipt
    record = store.record(original.idempotency_key)
    assert record["first_receipt"] == first_receipt
    assert record["status"] == "conflicted"
    assert record["variants"] == [original.payload_digest, conflicting.payload_digest]


def test_cross_tenant_identical_records_never_collide() -> None:
    store = IngestIdempotencyStore()
    tenant_a = bind(NAMESPACE_A, RECORD, {"p_ncpus": 8})
    tenant_b = bind(AuthenticatedNamespace(TENANT_B, SOURCE), RECORD, {"p_ncpus": 8})

    assert tenant_a.idempotency_key != tenant_b.idempotency_key
    receipt_a = store.deliver(tenant_a)
    receipt_b = store.deliver(tenant_b)
    assert receipt_a.outcome == ACCEPTED
    assert receipt_b.outcome == ACCEPTED  # same record under another tenant is a new fact
    assert receipt_a.receipt_id != receipt_b.receipt_id
    assert len(store.keys()) == 2
    assert store.record(tenant_a.idempotency_key)["status"] == "single"
    assert store.record(tenant_b.idempotency_key)["status"] == "single"


def test_concurrent_identical_retry_yields_one_durable_record() -> None:
    store = IngestIdempotencyStore()
    bound = bind(NAMESPACE_A, RECORD, {"p_ncpus": 8})
    threads = 16
    barrier = threading.Barrier(threads)
    receipts: list = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        receipt = store.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 8}))
        with lock:
            receipts.append(receipt)

    workers = [threading.Thread(target=worker) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    assert len(store.keys()) == 1
    assert len({receipt.receipt_id for receipt in receipts}) == 1
    assert all(receipt.receipt_id == bound.receipt_id for receipt in receipts)
    record = store.record(bound.idempotency_key)
    assert record["deliveries"] == threads
    assert record["variants"] == [bound.payload_digest]


def test_crash_replay_rebuilds_identical_state() -> None:
    store = IngestIdempotencyStore()
    original = bind(NAMESPACE_A, RECORD, {"p_ncpus": 8})
    conflicting = bind(NAMESPACE_A, RECORD, {"p_ncpus": 16})
    store.deliver(original)
    store.deliver(conflicting)
    store.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 8}))

    rebuilt = IngestIdempotencyStore.replay(store.events())
    assert rebuilt.keys() == store.keys()
    for scoped in store.keys():
        assert rebuilt.record(scoped) == store.record(scoped)

    # Retries after the crash still return the original receipts.
    retry = rebuilt.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 8}))
    assert retry.outcome == DUPLICATE
    assert retry.receipt_id == original.receipt_id
    retry_conflict = rebuilt.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 16}))
    assert retry_conflict.receipt_id == conflicting.receipt_id


def test_store_is_deterministic_across_equivalent_replays() -> None:
    store = IngestIdempotencyStore()
    store.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 8}))
    store.deliver(bind(NAMESPACE_A, RECORD, {"p_ncpus": 16}))
    first = json.dumps(
        {scoped: store.record(scoped) for scoped in store.keys()}, sort_keys=True
    )
    rebuilt = IngestIdempotencyStore.replay(copy.deepcopy(list(store.events())))
    second = json.dumps(
        {scoped: rebuilt.record(scoped) for scoped in rebuilt.keys()}, sort_keys=True
    )
    assert first == second
