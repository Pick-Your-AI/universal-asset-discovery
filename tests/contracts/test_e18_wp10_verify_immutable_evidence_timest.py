"""Offline contract & integration tests for UAD-E18-WP10-T01 (#1352) and ST01 (#1374).

Verifies immutable evidence digests, observed/ingested timestamp separation,
retry idempotency, append-only provenance, out-of-order clock-boundary
handling, corruption rejection without promotion to accepted provenance,
three-collection separation, passive-only enforcement, and explicit recording
of unsupported inputs.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp10_verify_immutable_evidence_timest.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observations" / "e18-wp10-ingest-integrity.json"


def _load_verifier() -> Any:
    name = "e18_wp10_verify_immutable_evidence_timest"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
IDENTITIES: dict[str, str] = FIXTURE["identities"]
TENANT_A = IDENTITIES["tenant_a"]
TENANT_B = IDENTITIES["tenant_b"]
DEVICE_ID = IDENTITIES["device_id"]
CLOCK_EVENTS: list[dict[str, Any]] = FIXTURE["clock_boundary_sequence"]


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(subprocess, "Popen", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


def _fresh_verifier() -> Any:
    return v.IngestIntegrityVerifier(execution_grade="offline-synthetic")


def _seed_clock_boundary(verifier: Any) -> list[Any]:
    outcomes = []
    for item in CLOCK_EVENTS:
        outcomes.append(
            verifier.ingest_event(
                tenant_id=item["tenant_id"],
                source=item["source"],
                envelope=copy.deepcopy(item["envelope"]),
                expected_digest=item["raw_sha256"],
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo invariants, and offline synthetic-only constraints
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_boundary_invariants() -> None:
    assert FIXTURE["work_item"] == "UAD-E18-WP10-T01"
    assert FIXTURE["subtask"] == "UAD-E18-WP10-T01-ST01"
    assert FIXTURE["issue"] == 1352
    assert FIXTURE["subtask_issue"] == 1374
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["evidence_grade"] in v.ALLOWED_EXECUTION_GRADES
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()


# ---------------------------------------------------------------------------
# 2. Out-of-order clock-boundary events: history, projections & raw digests
# ---------------------------------------------------------------------------


def test_out_of_order_clock_boundary_compares_history_projections_and_digests() -> None:
    verifier = _fresh_verifier()
    outcomes = _seed_clock_boundary(verifier)

    assert all(o.status == "accepted" for o in outcomes)
    assert all(o.promoted_to_accepted_provenance is True for o in outcomes)

    # Arrival (ingested_at) order vs chronological (observed_at UTC) observation history.
    arrival = verifier.arrival_history(device_id=DEVICE_ID)
    assert [e.source_record_id for e in arrival] == [
        item["envelope"]["source_record_id"] for item in CLOCK_EVENTS
    ]
    assert [e.ingested_at for e in arrival] == sorted(e.ingested_at for e in arrival)

    chronological = verifier.chronological_history(device_id=DEVICE_ID)
    assert [e.source_record_id for e in chronological] == FIXTURE["expected_clock_boundary_order"]
    assert chronological[0].observed_at == "2026-06-14T23:59:58Z"
    assert chronological[1].observed_at == "2026-06-14T23:59:59Z"
    assert chronological[2].observed_at == "2026-06-15T00:00:01Z"
    assert chronological[3].observed_at == "2026-06-15T00:00:05Z"

    # Observed vs ingested timestamps remain distinct and verbatim across every entry.
    for entry, fixture_item in zip(arrival, CLOCK_EVENTS):
        env = fixture_item["envelope"]
        assert entry.observed_at == env["observed_at"]
        assert entry.ingested_at == env["ingested_at"]
        assert entry.observed_at != entry.ingested_at
        # Compare raw fixture digest against canonical SHA-256 and lineage contract.
        recomputed = v.sha256(v.canonical(entry.raw_value))
        assert entry.raw_sha256 == fixture_item["raw_sha256"] == recomputed
        lineage_rec = v.ingest_lineage.build_lineage(env)
        assert entry.raw_sha256 == lineage_rec.raw_sha256
        norm = v.canonical_normalizer.normalize_record(env)
        assert entry.raw_sha256 == norm["observation"]["raw_lineage"]["raw_digest"]

    # Projections carry unit-redacted provenance and never leak user_data identifiers.
    projections = verifier.projections()
    assert len(projections) == len(CLOCK_EVENTS)
    for proj in projections:
        assert v.canonical_normalizer.projection_leaks_unit_identity(proj) == []
        assert "device_id" not in proj["provenance"]
        assert "tenant_id" not in proj["provenance"]
        assert "raw_reference" not in proj["provenance"]
        assert proj["lineage"]["raw_digest"] == proj["provenance"]["raw_sha256"]
        assert proj["provenance"]["observed_at"] != proj["provenance"]["ingested_at"]

    verifier.audit_all_accepted_digests()


def test_replay_history_deterministic_ordering_across_clock_boundary(tmp_path: Path) -> None:
    items = [
        {"source_class": "raw", "approval_id": None, "envelope": {**copy.deepcopy(item["envelope"]), "tenant_id": TENANT_A}}
        for item in CLOCK_EVENTS
    ]
    reversed_items = list(reversed(items))
    spec = v.replay_history.ReplaySpec(
        tenant_id=TENANT_A,
        window_start="2026-06-14T23:59:00Z",
        window_end="2026-06-15T00:01:00Z",
        input_digest=v.replay_history.input_digest(items),
        normalizer_version=v.canonical_normalizer.NORMALIZER_VERSION,
        schema_versions=("1.0.0",),
        projection_version="replay-e18-wp10-01",
    )
    assert v.replay_history.input_digest(items) == v.replay_history.input_digest(reversed_items)

    statuses_a, rows_a = v.replay_history.plan(spec, items)
    statuses_b, rows_b = v.replay_history.plan(spec, reversed_items)
    assert statuses_a == statuses_b
    assert v.replay_history.output_digest(rows_a) == v.replay_history.output_digest(rows_b)
    assert all(s["status"] == "projected" for s in statuses_a)

    store = v.replay_history.ProjectionStore(str(tmp_path / "e18-wp10-replay.sqlite"))
    try:
        report = v.replay_history.replay(spec, items, store)
        assert report["rows_written"] == 4
        replay_again = v.replay_history.replay(spec, items, store)
        assert replay_again["already_complete"] is True
        assert replay_again["rows_written"] == 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 3. Acceptance criterion: exact replay adds no duplicate; late/new retained
# ---------------------------------------------------------------------------


def test_exact_replay_adds_no_duplicate_even_with_reordered_json_keys() -> None:
    verifier = _fresh_verifier()
    first_item = copy.deepcopy(CLOCK_EVENTS[0])
    first_out = verifier.ingest_event(
        tenant_id=first_item["tenant_id"],
        source=first_item["source"],
        envelope=copy.deepcopy(first_item["envelope"]),
        expected_digest=first_item["raw_sha256"],
    )
    assert first_out.status == "accepted"
    assert len(verifier.accepted_provenance) == 1

    # Exact replay with identical envelope.
    replay_same = verifier.ingest_event(
        tenant_id=first_item["tenant_id"],
        source=first_item["source"],
        envelope=copy.deepcopy(first_item["envelope"]),
        expected_digest=first_item["raw_sha256"],
    )
    assert replay_same.status == "duplicate"
    assert replay_same.promoted_to_accepted_provenance is False
    assert replay_same.receipt_id == first_out.receipt_id
    assert len(verifier.accepted_provenance) == 1
    assert len(verifier.projections()) == 1

    # Semantic replay: reversed dict insertion order in raw_value still hashes identically.
    reordered = copy.deepcopy(first_item["envelope"])
    raw = reordered["raw_value"]
    reordered["raw_value"] = {k: raw[k] for k in reversed(list(raw.keys()))}
    replay_reordered = verifier.ingest_event(
        tenant_id=first_item["tenant_id"],
        source=first_item["source"],
        envelope=reordered,
        expected_digest=first_item["raw_sha256"],
    )
    assert replay_reordered.status == "duplicate"
    assert replay_reordered.receipt_id == first_out.receipt_id
    assert replay_reordered.raw_sha256 == first_out.raw_sha256
    assert len(verifier.accepted_provenance) == 1


def test_late_and_new_evidence_retained_and_never_overwrites_predecessor() -> None:
    verifier = _fresh_verifier()
    _seed_clock_boundary(verifier)
    predecessor_snapshot = copy.deepcopy(verifier.accepted_provenance[0])

    # 1) Late event with earlier observed_at arrives after later events -> retained in history.
    late = copy.deepcopy(FIXTURE["late_and_conflicting_events"]["late_earlier_observed"])
    late_out = verifier.ingest_event(
        tenant_id=late["tenant_id"],
        source=late["source"],
        envelope=late["envelope"],
        expected_digest=late["raw_sha256"],
    )
    assert late_out.status == "accepted"
    assert late_out.promoted_to_accepted_provenance is True
    assert len(verifier.accepted_provenance) == 5
    chronological = verifier.chronological_history(device_id=DEVICE_ID)
    assert chronological[0].source_record_id == "synthetic-e18-wp10-late-01"
    assert chronological[0].observed_at == "2026-06-14T23:59:50Z"

    # 2) Same (tenant_id, source_id, source_record_id) with new payload -> conflict preserved, no overwrite.
    updated = copy.deepcopy(FIXTURE["late_and_conflicting_events"]["same_record_id_new_payload"])
    conflict_out = verifier.ingest_event(
        tenant_id=updated["tenant_id"],
        source=updated["source"],
        envelope=updated["envelope"],
        expected_digest=updated["raw_sha256"],
    )
    assert conflict_out.status == "conflict_preserved"
    assert conflict_out.promoted_to_accepted_provenance is True
    assert conflict_out.variant_count == 2
    assert conflict_out.receipt_id != predecessor_snapshot.receipt_id
    assert len(verifier.accepted_provenance) == 6

    # Predecessor remains byte-for-byte intact and replaying it returns its original receipt.
    assert verifier.accepted_provenance[0] == predecessor_snapshot
    replay_pred = verifier.ingest_event(
        tenant_id=CLOCK_EVENTS[0]["tenant_id"],
        source=CLOCK_EVENTS[0]["source"],
        envelope=copy.deepcopy(CLOCK_EVENTS[0]["envelope"]),
    )
    assert replay_pred.status == "duplicate"
    assert replay_pred.receipt_id == predecessor_snapshot.receipt_id


def test_pipeline_crash_retry_and_conflict_revisions_remain_idempotent() -> None:
    boinc_item = CLOCK_EVENTS[0]
    fah_item = CLOCK_EVENTS[2]
    conflict_item = FIXTURE["late_and_conflicting_events"]["same_record_id_new_payload"]

    sources = [
        v.ingest_pipeline.Source(
            IDENTITIES["boinc_source_id"],
            "boinc",
            frozenset(v.envelope_validator.SOURCE_PAYLOAD_SCHEMAS["boinc"]["raw_value"]),
        ),
        v.ingest_pipeline.Source(
            IDENTITIES["fah_source_id"],
            "fah",
            frozenset(v.envelope_validator.SOURCE_PAYLOAD_SCHEMAS["foldingathome"]["raw_value"]),
        ),
    ]
    creds = [v.ingest_pipeline.Credential("cred-test-01", TENANT_A, DEVICE_ID)]
    durable = v.ingest_pipeline.Durable()

    # Crash right after persist_raw, then restart and retry the exact observation.
    pipe_crash = v.ingest_pipeline.Pipeline(
        durable, sources, creds, v.ingest_pipeline.Faults("after_raw_persist")
    )
    body_boinc = json.dumps(boinc_item["envelope"]).encode("utf-8")
    with pytest.raises(v.ingest_pipeline.SimulatedCrash):
        pipe_crash.submit("cred-test-01", body_boinc)
    assert len(durable.raw) == 1
    first_id = next(iter(durable.raw))

    pipe_restarted = v.ingest_pipeline.Pipeline(durable, sources, creds)
    retry_receipt = pipe_restarted.submit("cred-test-01", body_boinc)
    assert retry_receipt == v.ingest_pipeline.Receipt(first_id, "duplicate")

    # Submit conflicting new payload for same source_record_id + competing source.
    conflict_receipt = pipe_restarted.submit(
        "cred-test-01", json.dumps(conflict_item["envelope"]).encode("utf-8")
    )
    assert conflict_receipt.status == "conflict_preserved"
    assert durable.raw[conflict_receipt.envelope_id].revision == 2
    assert durable.raw[conflict_receipt.envelope_id].supersedes == first_id
    assert durable.raw[first_id].raw_value == boinc_item["envelope"]["raw_value"]

    pipe_restarted.submit("cred-test-01", json.dumps(fah_item["envelope"]).encode("utf-8"))
    pipe_restarted.run_until_idle()
    assert len(durable.raw) == 3
    assert len(durable.observations) == 3


# ---------------------------------------------------------------------------
# 4. ST01 (#1374): corruption handling & typed integrity error without promotion
# ---------------------------------------------------------------------------


def test_st01_recomputed_scratch_mismatch_raises_typed_integrity_error_and_blocks_promotion(
    tmp_path: Path,
) -> None:
    verifier = _fresh_verifier()
    _seed_clock_boundary(verifier)
    baseline_count = len(verifier.accepted_provenance)
    baseline_proj_count = len(verifier.projections())

    # Recompute a fixture digest in test scratch (tmp_path) from tampered payload.
    scratch_file = tmp_path / "tamper-scratch.json"
    scratch_file.write_text(
        json.dumps(FIXTURE["corruption_controls"]["tamper_payload"], sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    mismatch_digest = "sha256:" + hashlib.sha256(scratch_file.read_bytes()).hexdigest()
    assert mismatch_digest == FIXTURE["corruption_controls"]["mismatch_digest_scratch"]

    candidate = copy.deepcopy(FIXTURE["late_and_conflicting_events"]["late_earlier_observed"])
    with pytest.raises(v.DigestMismatchIntegrityError) as excinfo:
        verifier.ingest_event(
            tenant_id=candidate["tenant_id"],
            source=candidate["source"],
            envelope=candidate["envelope"],
            expected_digest=mismatch_digest,
        )
    assert excinfo.value.code == "digest_mismatch"
    assert excinfo.value.expected_digest == mismatch_digest
    assert excinfo.value.actual_digest == candidate["raw_sha256"]

    # Zero promotion to accepted provenance or projections.
    assert len(verifier.accepted_provenance) == baseline_count
    assert len(verifier.projections()) == baseline_proj_count
    assert len(verifier.integrity_failures) == 1
    assert verifier.integrity_failures[0]["code"] == "digest_mismatch"


def test_st01_embedded_payload_sha256_mismatch_raises_typed_error_and_blocks_promotion() -> None:
    verifier = _fresh_verifier()
    candidate = copy.deepcopy(CLOCK_EVENTS[0])
    candidate["envelope"]["payload_sha256"] = FIXTURE["corruption_controls"]["mismatch_digest_scratch"]

    with pytest.raises(v.DigestMismatchIntegrityError) as excinfo:
        verifier.ingest_event(
            tenant_id=candidate["tenant_id"],
            source=candidate["source"],
            envelope=candidate["envelope"],
        )
    assert excinfo.value.code == "digest_mismatch"
    assert len(verifier.accepted_provenance) == 0
    assert len(verifier.projections()) == 0


def test_stored_evidence_and_raw_observation_tamper_are_detected() -> None:
    verifier = _fresh_verifier()
    out = verifier.ingest_event(
        tenant_id=CLOCK_EVENTS[0]["tenant_id"],
        source=CLOCK_EVENTS[0]["source"],
        envelope=copy.deepcopy(CLOCK_EVENTS[0]["envelope"]),
        expected_digest=CLOCK_EVENTS[0]["raw_sha256"],
    )
    assert verifier.verify_stored_evidence(out.receipt_id, CLOCK_EVENTS[0]["raw_sha256"]) is True

    # Simulate corruption in stored evidence & verify fail-closed typed error.
    verifier.tamper_stored_raw_for_test(
        out.receipt_id,
        FIXTURE["corruption_controls"]["tamper_payload"],
    )
    with pytest.raises(v.DigestMismatchIntegrityError):
        verifier.verify_stored_evidence(out.receipt_id, CLOCK_EVENTS[0]["raw_sha256"])
    with pytest.raises(v.DigestMismatchIntegrityError):
        verifier.audit_all_accepted_digests()

    # Cross-check database/raw_observations.py AEAD + SHA-256 tamper rejection.
    key_material = b"example-test-32byte-key-00000001"
    cipher = v.raw_observations.InsecureTestCipher({"key-test-1": key_material})
    blobs = v.raw_observations.InlineBlobStore()
    boinc_allow = frozenset(v.envelope_validator.SOURCE_PAYLOAD_SCHEMAS["boinc"]["raw_value"])
    raw_store = v.raw_observations.RawObservationStore(
        cipher=cipher,
        key_id="key-test-1",
        blobs=blobs,
        allowlists={IDENTITIES["boinc_source_id"]: boinc_allow},
    )
    env0 = CLOCK_EVENTS[0]["envelope"]
    binding = v.raw_observations.SourceBinding(
        tenant_id=TENANT_A,
        device_id=DEVICE_ID,
        source_id=env0["source_id"],
        source_record_id=env0["source_record_id"],
        observed_at=v.parse_utc_timestamp(env0["observed_at"]),
        ingested_at=v.parse_utc_timestamp(env0["ingested_at"]),
        collector_version=env0["collector_version"],
        schema_version=env0["schema_version"],
    )
    sealed = raw_store.append(binding, v.canonical(env0["raw_value"]))
    grant = v.raw_observations.ReadGrant("grant-test-1", TENANT_A, "integrity_audit")
    assert raw_store.read(sealed.envelope_id, grant) == v.canonical(env0["raw_value"])

    # Flip a byte in ciphertext blob -> IntegrityError.
    corrupted = bytearray(blobs.blobs[sealed.locator])
    corrupted[0] ^= 0xFF
    blobs.blobs[sealed.locator] = bytes(corrupted)
    with pytest.raises(v.raw_observations.IntegrityError):
        raw_store.read(sealed.envelope_id, grant)


# ---------------------------------------------------------------------------
# 5. Timestamp separation, boundary cases, and unsupported inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mutation,expected_code",
    [
        ("missing_observed_at", "missing_observed_at"),
        ("missing_ingested_at", "missing_ingested_at"),
        ("skew_ingested_before_observed", "timestamp_skew"),
        ("non_utc_offset", "invalid_timestamp"),
        ("malformed_observed_at", "invalid_timestamp"),
    ],
)
def test_timestamp_integrity_violations_reject_without_inventing_or_promoting(
    mutation: str, expected_code: str
) -> None:
    verifier = _fresh_verifier()
    candidate = copy.deepcopy(CLOCK_EVENTS[0])
    env = candidate["envelope"]
    if mutation == "missing_observed_at":
        del env["observed_at"]
    elif mutation == "missing_ingested_at":
        del env["ingested_at"]
    elif mutation == "skew_ingested_before_observed":
        env["ingested_at"] = "2026-06-15T00:00:00Z"
    elif mutation == "non_utc_offset":
        env["observed_at"] = "2026-06-15T02:00:01+02:00"
    elif mutation == "malformed_observed_at":
        env["observed_at"] = "not-a-timestamp"

    with pytest.raises(v.TimestampIntegrityError) as excinfo:
        verifier.ingest_event(
            tenant_id=candidate["tenant_id"],
            source=candidate["source"],
            envelope=env,
        )
    assert excinfo.value.code == expected_code
    assert len(verifier.accepted_provenance) == 0
    assert "observed_at" in env if mutation != "missing_observed_at" else "observed_at" not in env


def test_equal_observed_and_ingested_timestamp_boundary_succeeds() -> None:
    verifier = _fresh_verifier()
    candidate = copy.deepcopy(CLOCK_EVENTS[0])
    candidate["envelope"]["ingested_at"] = candidate["envelope"]["observed_at"]
    out = verifier.ingest_event(
        tenant_id=candidate["tenant_id"],
        source=candidate["source"],
        envelope=candidate["envelope"],
        expected_digest=candidate["raw_sha256"],
    )
    assert out.status == "accepted"
    assert verifier.accepted_provenance[0].observed_at == verifier.accepted_provenance[0].ingested_at


@pytest.mark.parametrize(
    "kind,expected_code",
    [
        ("unsupported_execution_grade", "unsupported_execution_grade"),
        ("unsupported_schema_version", "unsupported_schema_version"),
        ("unsupported_source", "unsupported_source"),
        ("passive_workload_key", "passive_phase1_violation"),
        ("compute_opt_in_true", "passive_boundary_violation"),
    ],
)
def test_unsupported_inputs_are_recorded_explicitly_and_never_promoted(
    kind: str, expected_code: str
) -> None:
    verifier = _fresh_verifier()
    candidate = copy.deepcopy(CLOCK_EVENTS[0])
    kwargs: dict[str, Any] = {
        "tenant_id": candidate["tenant_id"],
        "source": candidate["source"],
        "envelope": candidate["envelope"],
    }
    if kind == "unsupported_execution_grade":
        kwargs["evidence_grade"] = "unapproved-live-host"
    elif kind == "unsupported_schema_version":
        kwargs["envelope"]["schema_version"] = "9.9.9"
    elif kind == "unsupported_source":
        kwargs["source"] = "unregistered_synthetic_source"
    elif kind == "passive_workload_key":
        kwargs["envelope"]["raw_value"]["workload_started"] = True
    elif kind == "compute_opt_in_true":
        kwargs["compute_opt_in_granted"] = True

    with pytest.raises(v.UnsupportedInputError) as excinfo:
        verifier.ingest_event(**kwargs)
    assert excinfo.value.code == expected_code
    assert len(verifier.accepted_provenance) == 0
    assert len(verifier.unsupported_inputs) == 1
    assert verifier.unsupported_inputs[0]["code"] == expected_code


# ---------------------------------------------------------------------------
# 6. Cross-tenant isolation, unverified fields, and concurrent retries
# ---------------------------------------------------------------------------


def test_cross_tenant_isolation_and_explicit_unverified_fields() -> None:
    verifier = _fresh_verifier()
    item_a = copy.deepcopy(CLOCK_EVENTS[0])
    item_b = copy.deepcopy(CLOCK_EVENTS[0])
    item_b["tenant_id"] = TENANT_B

    out_a = verifier.ingest_event(
        tenant_id=TENANT_A,
        source=item_a["source"],
        envelope=item_a["envelope"],
    )
    out_b = verifier.ingest_event(
        tenant_id=TENANT_B,
        source=item_b["source"],
        envelope=item_b["envelope"],
    )
    assert out_a.status == "accepted"
    assert out_b.status == "accepted"
    assert out_a.idempotency_key != out_b.idempotency_key
    assert out_a.receipt_id != out_b.receipt_id
    assert len(verifier.accepted_provenance) == 2

    # Unverified / restricted fields remain explicit null/unknown, never coerced to false/0.
    unverified = copy.deepcopy(FIXTURE["explicit_unverified_event"])
    out_u = verifier.ingest_event(
        tenant_id=unverified["tenant_id"],
        source=unverified["source"],
        envelope=unverified["envelope"],
        expected_digest=unverified["raw_sha256"],
    )
    assert out_u.status == "accepted"
    entry_u = verifier.accepted_provenance[-1]
    assert entry_u.observation["verification_state"] == "unknown"
    assert entry_u.observation["typed_value"]["value"] is None
    assert entry_u.observation["typed_value"]["value"] is not False


def test_concurrent_retries_produce_single_durable_record() -> None:
    store = v.ingest_idempotency.IngestIdempotencyStore()
    ns = v.ingest_idempotency.AuthenticatedNamespace(TENANT_A, IDENTITIES["boinc_source_id"])
    env = CLOCK_EVENTS[0]["envelope"]
    threads = 12
    barrier = threading.Barrier(threads)
    receipts: list[Any] = []
    lock = threading.Lock()

    def _deliver() -> None:
        barrier.wait()
        bound = v.ingest_idempotency.bind(ns, env["source_record_id"], env["raw_value"])
        receipt = store.deliver(bound)
        with lock:
            receipts.append(receipt)

    workers = [threading.Thread(target=_deliver) for _ in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()

    assert len(store.keys()) == 1
    assert len({r.receipt_id for r in receipts}) == 1
    rec = store.record(store.keys()[0])
    assert rec["deliveries"] == threads
    assert rec["variants"] == [CLOCK_EVENTS[0]["raw_sha256"]]
    assert v.ingest_idempotency.IngestIdempotencyStore.replay(store.events()).record(
        store.keys()[0]
    ) == rec
