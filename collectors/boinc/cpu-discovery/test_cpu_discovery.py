"""Offline tests for the BOINC CPU discovery contract (#356)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from cpu import (  # noqa: E402
    PRIVACY_GATED_FIELDS,
    VENDOR_MAP,
    CpuDiscovery,
    discover_cpu,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "cpu.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert VENDOR_MAP == fixture["vendor_map"]
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        result = discover_cpu(case["host_info"])
        expected = case["expected"]

        assert result.vendor == expected["vendor"], case["case_id"]
        assert result.vendor_raw == expected["vendor_raw"], case["case_id"]
        assert result.model == expected["model"], case["case_id"]
        assert result.logical_processors == expected["logical_processors"], case["case_id"]
        assert result.physical_cores is None, case["case_id"]
        assert result.sku is None, case["case_id"]
        assert set(expected["feature_flags_contains"]) <= set(result.feature_flags), case["case_id"]
        assert result.workload_executed is False, case["case_id"]


def test_logical_units_are_never_treated_as_cores() -> None:
    # p_ncpus is a logical (thread) count; physical cores stay None.
    result = discover_cpu(
        "<host_info><p_vendor>ARM</p_vendor><p_model>M</p_model><p_ncpus>16</p_ncpus></host_info>"
    )
    assert result.logical_processors == 16
    assert result.physical_cores is None


def test_no_privacy_gated_identifier_leaks() -> None:
    xml = (
        "<host_info><p_vendor>ARM</p_vendor><p_model>M</p_model><p_ncpus>4</p_ncpus>"
        "<host_cpid>leaked-cpid-value</host_cpid><domain_name>synthetic.example.invalid</domain_name>"
        "<ip_addr>10.0.0.9</ip_addr></host_info>"
    )
    result = discover_cpu(xml)
    result_fields = {f.name for f in fields(result)}
    assert result_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_accepts_full_reply_envelope_with_etx() -> None:
    wrapped = (
        "<boinc_gui_rpc_reply>\n"
        "<host_info><p_vendor>GenuineIntel</p_vendor><p_model>M</p_model><p_ncpus>8</p_ncpus></host_info>"
        "\n</boinc_gui_rpc_reply>\x03"
    )
    result = discover_cpu(wrapped)
    assert result.vendor == "Intel"
    assert result.vendor_raw == "GenuineIntel"
    assert result.logical_processors == 8


def test_missing_host_info_raises() -> None:
    try:
        discover_cpu("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")


def test_cpu_discovery_is_a_frozen_typed_result() -> None:
    result = discover_cpu("<host_info><p_vendor>ARM</p_vendor><p_ncpus>4</p_ncpus></host_info>")
    assert isinstance(result, CpuDiscovery)
