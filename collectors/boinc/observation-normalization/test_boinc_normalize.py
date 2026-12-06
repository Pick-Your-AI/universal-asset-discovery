"""Offline tests for the BOINC observation normalization contract (#370)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = REPO_ROOT / "schemas" / "observations" / "observation-envelope"
for directory in (HERE, str(SCHEMA_DIR)):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from boinc_normalize import (  # noqa: E402
    FORBIDDEN_RPCS,
    PAYLOAD_SCHEMA_ID,
    SCHEMA_VERSION,
    extract_claims,
    normalize_observation,
)
from observation_envelope import ingest_batch, validate  # noqa: E402

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "normalize.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case(fixture: dict, case_id: str) -> dict:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["schema_version"] == "2.0.0"
    assert fixture["payload_schema_id"] == PAYLOAD_SCHEMA_ID
    assert SCHEMA_VERSION == "2.0.0"
    assert FORBIDDEN_RPCS == set(fixture["forbidden_rpcs"])


def test_full_normalization() -> None:
    fixture = _load_fixture()
    case = _case(fixture, "full_normalization")
    envelope = normalize_observation(case["host_info"], case["context"])

    assert envelope["schema_version"] == "2.0.0"
    assert envelope["quality"]["state"] == "observed"
    cpu = envelope["normalized_value"]["cpu"]["logical_processors"]
    assert cpu["value"] == 16
    assert cpu["unit"] == "count"
    assert cpu["unverified"] is True
    assert envelope["normalized_value"]["benchmarks"]["fpops"]["unit"] == "flops"
    assert envelope["normalized_value"]["availability"]["disk_total_bytes"]["unit"] == "bytes"
    assert envelope["normalized_value"]["gpu"]["coprocessors"]["value"] == ("coproc_cuda",)
    assert validate(envelope) == []


def test_partial_data() -> None:
    fixture = _load_fixture()
    case = _case(fixture, "partial_data")
    envelope = normalize_observation(case["host_info"], case["context"])

    assert envelope["quality"]["state"] == "partial"
    assert envelope["normalized_value"]["host"]["os_version"]["value"] is None
    assert envelope["normalized_value"]["cpu"]["logical_processors"]["value"] == 8
    assert validate(envelope) == []


def test_units_preserved_without_coercion() -> None:
    fixture = _load_fixture()
    case = _case(fixture, "full_normalization")
    envelope = normalize_observation(case["host_info"], case["context"])

    fpops = envelope["normalized_value"]["benchmarks"]["fpops"]
    assert fpops["value"] == 5200000000.0
    assert fpops["source_value"] == "5200000000.0"
    assert fpops["unit"] == "flops"


def test_reject_invalid_type() -> None:
    fixture = _load_fixture()
    case = _case(fixture, "full_normalization")

    try:
        normalize_observation(12345, case["context"])
    except ValueError:
        pass
    else:
        raise AssertionError("non-string raw_xml must raise ValueError")

    bad_context = dict(case["context"])
    bad_context["observed_at"] = 12345
    try:
        normalize_observation(case["host_info"], bad_context)
    except ValueError:
        pass
    else:
        raise AssertionError("non-string observed_at must raise ValueError")


def test_replay_and_reuse_conflict() -> None:
    fixture = _load_fixture()
    full = _case(fixture, "full_normalization")
    partial = _case(fixture, "partial_data")

    first = normalize_observation(full["host_info"], full["context"])
    # Same idempotency key (tenant/source/source_record) but different content.
    reused_context = dict(full["context"])
    reused_context["observation_id"] = "77777777-7777-4777-8777-777777777777"
    second = normalize_observation(partial["host_info"], reused_context)

    result = ingest_batch([first, second])
    assert first["observation_id"] in result["accepted"]
    assert second["observation_id"] in result["conflicts"]


def test_zero_mutating_rpcs() -> None:
    assert "run_benchmarks" in FORBIDDEN_RPCS
    assert "set_run_mode" in FORBIDDEN_RPCS
    assert "set_gpu_mode" in FORBIDDEN_RPCS


def test_extract_claims_missing_host_info_raises() -> None:
    try:
        extract_claims("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")
