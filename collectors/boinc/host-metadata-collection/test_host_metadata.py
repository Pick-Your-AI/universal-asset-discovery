"""Offline tests for the BOINC <get_host_info> host metadata normalization contract (#354)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from normalize import (  # noqa: E402
    PRIVACY_GATED_FIELDS,
    REDACTION_SENTINELS,
    HostClaim,
    normalize_host_info,
)

REPO_ROOT = HERE.parents[2]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "host.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _assert_case(case: dict) -> None:
    metadata = normalize_host_info(case["host_info"])
    expected = case["expected"]

    for field, value in expected["values"].items():
        claim = metadata.claim(field)
        assert claim is not None, f"{case['case_id']}: missing claim {field}"
        assert claim.value == value, f"{case['case_id']}: {field}={claim.value!r} != {value!r}"
        assert isinstance(claim.value, type(value)), f"{case['case_id']}: {field} type mismatch"

    for field, unit in expected["units"].items():
        claim = metadata.claim(field)
        assert claim is not None and claim.unit == unit, f"{case['case_id']}: {field} unit"

    for field in expected["null_fields"]:
        claim = metadata.claim(field)
        assert claim is not None, f"{case['case_id']}: missing null claim {field}"
        assert claim.value is None, f"{case['case_id']}: {field} should be null"

    assert set(metadata.redacted_fields) == set(expected["redacted_fields"]), (
        f"{case['case_id']}: redacted {metadata.redacted_fields}"
    )
    assert set(metadata.excluded_fields) == set(expected["excluded_fields"]), (
        f"{case['case_id']}: excluded {metadata.excluded_fields}"
    )

    coprocessors = metadata.claim("coprocessors")
    assert coprocessors is not None
    if expected["coprocessors_contains"]:
        assert coprocessors.value is not None
        assert set(expected["coprocessors_contains"]) <= set(coprocessors.value)
    else:
        assert coprocessors.value in (None, ())


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])
    assert REDACTION_SENTINELS == set(fixture["redaction_sentinels"])


def test_normalizes_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        _assert_case(case)


def test_claims_carry_source_evidence() -> None:
    case = _load_fixture()["cases"][0]
    metadata = normalize_host_info(case["host_info"])

    cpu = metadata.claim("logical_processors")
    assert isinstance(cpu, HostClaim)
    assert cpu.source_field == "p_ncpus"
    assert cpu.source_value == "16"

    memory = metadata.claim("memory_bytes")
    assert memory.source_field == "m_nbytes"
    assert memory.source_value == "34359738368.0"


def test_accepts_full_reply_envelope_with_etx() -> None:
    case = _load_fixture()["cases"][1]
    wrapped = (
        "<boinc_gui_rpc_reply>\n"
        + case["host_info"]
        + "\n</boinc_gui_rpc_reply>\x03"
    )
    metadata = normalize_host_info(wrapped)
    assert metadata.claim("os_version").value is None
    assert metadata.claim("memory_bytes").value == 1099511627776


def test_missing_host_info_raises() -> None:
    try:
        normalize_host_info("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")
