"""Tests for the UAD local observation buffering contract (Python 3.12+, stdlib).

Run from the repo root with::

    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_buffer/
"""

from __future__ import annotations

import json
from pathlib import Path

from uad_buffer.observation_buffer import (
    CONTRACT_VERSION_STR,
    AckResult,
    AppendResult,
    BufferStore,
    ObservationBuffer,
    apply,
)

ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = ROOT / "tests/fixtures/planning/e03/buffer.json"


def test_observation_buffer_contract_header() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["contract_version"] == CONTRACT_VERSION_STR
    assert fixture["package"] == "uad_buffer"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True


def test_observation_buffer_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        result = apply(case["input"])

        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id
        if expected["disposition"] == "refused":
            continue

        fields = result["record"]["buffer_result"]
        assert result["record"]["collection"] == "user_data", case_id
        assert result["record"]["contract_version"] == CONTRACT_VERSION_STR, case_id

        for key, value in expected.get("fields", {}).items():
            if key == "redelivered_matches_dequeued":
                continue
            assert fields[key] == value, f"{case_id}: field {key}"
        if expected.get("fields", {}).get("redelivered_matches_dequeued") is True:
            assert fields["redelivered_id"] == fields["dequeued_id"], case_id


def test_append_stable_id_and_dedupe() -> None:
    envelope = _envelope("src-1")
    buffer = _fresh_buffer()
    first = buffer.append(envelope)
    assert first.disposition == "accepted"
    assert first.observation_id is not None

    second = buffer.append(dict(envelope))
    assert second.disposition == "refused"
    assert second.reason == "already_buffered"
    assert second.observation_id == first.observation_id
    assert buffer.size() == 1


def test_recovery_restores_in_flight_after_crash() -> None:
    store = BufferStore(Path(_tmp_dir()))
    buffer = ObservationBuffer(store)
    buffer.append(_envelope("src-1"))
    dequeued = buffer.dequeue()
    assert dequeued.disposition == "accepted"

    crashed = ObservationBuffer(BufferStore(store.directory))
    report = crashed.recover()
    assert report.restored_in_flight == 1
    redelivered = crashed.dequeue()
    assert redelivered.observation_id == dequeued.observation_id


def test_ack_removes_and_unknown_ack_refused() -> None:
    store = BufferStore(Path(_tmp_dir()))
    buffer = ObservationBuffer(store)
    buffer.append(_envelope("src-1"))
    dequeued = buffer.dequeue()
    ack = buffer.ack(dequeued.observation_id or "")
    assert ack == AckResult("accepted", "ok")
    assert buffer.size() == 0

    unknown = buffer.ack("00000000-0000-4000-8000-000000000000")
    assert unknown == AckResult("refused", "unknown_ack")


def test_truncated_payload_quarantined_not_requeued() -> None:
    store = BufferStore(Path(_tmp_dir()))
    buffer = ObservationBuffer(store)
    buffer.append(_envelope("src-1"))
    buffer.append(_envelope("src-2", payload="PAYLOAD-B"))
    fingerprint = buffer.entries[1]["payload_fingerprint"]
    (store.payload_dir / fingerprint).write_text("TRUNCATED", encoding="utf-8")

    recovered = ObservationBuffer(BufferStore(store.directory))
    report = recovered.recover()
    assert report.quarantined == 1
    assert report.quarantine_reasons == ("payload_fingerprint_mismatch",)
    assert recovered.size() == 1
    assert recovered.quarantine()[0]["reason"] == "payload_fingerprint_mismatch"
    dequeued = recovered.dequeue()
    assert dequeued.observation_id == buffer.entries[0]["observation_id"]


def test_full_buffer_refuses_without_drop() -> None:
    store = BufferStore(Path(_tmp_dir()))
    buffer = ObservationBuffer(store, max_records=2)
    assert buffer.append(_envelope("src-1")).disposition == "accepted"
    assert buffer.append(_envelope("src-2", payload="B")).disposition == "accepted"
    overflow = buffer.append(_envelope("src-3", payload="C"))
    assert overflow == AppendResult("refused", "buffer_full")
    assert buffer.size() == 2


def test_logs_never_carry_payloads() -> None:
    store = BufferStore(Path(_tmp_dir()))
    buffer = ObservationBuffer(store)
    marker = "SECRET-SYNTH-PAYLOAD-MARKER"
    buffer.append(_envelope("src-1", payload=marker))
    buffer.dequeue()
    buffer.recover()
    assert not any(marker in line for line in buffer.log_lines())


def test_forbidden_collection_refused() -> None:
    result = apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "append_sequence",
            "records": [_envelope("src-1")],
        }
    )
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_target_collection"


def _envelope(source_record_id: str, payload: str = "PAYLOAD-A") -> dict:
    return {
        "source_id": "11111111-1111-4111-8111-111111111111",
        "source_record_id": source_record_id,
        "device_id": "22222222-2222-4222-8222-222222222222",
        "observed_at": "2026-02-01T00:00:00Z",
        "ingested_at": "2026-02-01T00:00:01Z",
        "collector_version": "0.1.0",
        "schema_version": "1.0.0",
        "raw_value": payload,
        "normalized_value": {"kind": "synthetic"},
        "catalog_id": None,
        "match_confidence": None,
    }


def _fresh_buffer() -> ObservationBuffer:
    return ObservationBuffer(BufferStore(Path(_tmp_dir())))


def _tmp_dir() -> str:
    import tempfile
    import uuid as _uuid

    base = Path(tempfile.gettempdir()) / "uad-buffer-tests"
    base.mkdir(exist_ok=True)
    return str(base / _uuid.uuid4().hex[:12])
