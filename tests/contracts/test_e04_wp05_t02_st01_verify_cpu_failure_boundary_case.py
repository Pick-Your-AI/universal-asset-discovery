"""Offline negative & boundary contract replay tests for UAD-E04-WP05-T02-ST01 (#392).

Verifies `tests/fixtures/planning/e04/cpu.json` negative and boundary cases
against the real BOINC CPU discovery contract
(`collectors/boinc/cpu-discovery/cpu.py`), `schemas/observations/v1.json`, and
`docs/architecture/three-collections.md`:
- Loads the CPU discovery module under a unique `sys.modules` key
  (`uad_e04_wp05_t02_st01_cpu`) registered before `exec_module`
- Verifies ARM, hybrid x86, and generic virtual machine CPU fixture coverage
  without inferring `physical_cores` or `sku`
- Replays every negative and boundary case (and positive baseline) in
  `acceptance_cases` against `discover_cpu`, checking `expected_outcome` vs
  `observed_outcome` separately while asserting `live_pass=False`,
  `synthetic_only=True`, `not_a_live_pass=True`, and zero workloads executed
- Verifies `unsupported_platforms_or_permissions` dispositions, privacy-gated
  field exclusion (`host_cpid`, `domain_name`, `ip_addr`), and three-collection
  (`user_data`, `hardware_catalog`, `software_catalog`) observation invariants.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, asdict, fields
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "cpu.json"
CPU_MODULE_PATH = ROOT / "collectors" / "boinc" / "cpu-discovery" / "cpu.py"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

MODULE_NAME = "uad_e04_wp05_t02_st01_cpu"


def _load_cpu_module() -> Any:
    """Load the BOINC CPU discovery module under a unique sys.modules key."""
    if MODULE_NAME in sys.modules:
        return sys.modules[MODULE_NAME]
    spec = importlib.util.spec_from_file_location(MODULE_NAME, CPU_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CPU_MOD = _load_cpu_module()
CONTRACT_VERSION_STR: str = _CPU_MOD.CONTRACT_VERSION_STR
PRIVACY_GATED_FIELDS: frozenset[str] = _CPU_MOD.PRIVACY_GATED_FIELDS
VENDOR_MAP: dict[str, str] = _CPU_MOD.VENDOR_MAP
CpuDiscovery = _CPU_MOD.CpuDiscovery
discover_cpu = _CPU_MOD.discover_cpu
normalize_vendor = _CPU_MOD.normalize_vendor

BOUNDARY_AND_NEGATIVE_CASE_IDS = (
    "CPU-002-HYBRID-X86-BOUNDARY",
    "CPU-003-GENERIC-VM-BOUNDARY",
    "CPU-004-MISSING-FIELDS-BOUNDARY",
    "CPU-005-ENVELOPE-ETX-AND-PRIVACY-BOUNDARY",
    "CPU-006-UNKNOWN-VENDOR-AND-NON-NUMERIC-BOUNDARY",
    "CPU-007-MISSING-HOST-INFO-NEGATIVE",
    "CPU-008-MALFORMED-XML-NEGATIVE",
)

ALL_ACCEPTANCE_CASE_IDS = (
    "CPU-001-ARM-POSITIVE",
    *BOUNDARY_AND_NEGATIVE_CASE_IDS,
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _replay_cpu_case(xml_payload: str) -> dict[str, Any]:
    """Replay a single XML payload against discover_cpu and capture observed fields."""
    try:
        result = discover_cpu(xml_payload)
    except (ValueError, ET.ParseError) as exc:
        return {
            "parsed": False,
            "exception_raised": type(exc).__name__,
            "error_message": str(exc),
            "workload_executed": False,
        }

    assert isinstance(result, CpuDiscovery)
    result_dict = asdict(result)
    assert set(result_dict.keys()).isdisjoint(PRIVACY_GATED_FIELDS)
    return {
        "parsed": True,
        "result": result,
        "vendor": result.vendor,
        "vendor_raw": result.vendor_raw,
        "model": result.model,
        "logical_processors": result.logical_processors,
        "physical_cores": result.physical_cores,
        "sku": result.sku,
        "feature_flags": list(result.feature_flags),
        "cpu_fpops": result.cpu_fpops,
        "cpu_iops": result.cpu_iops,
        "workload_executed": result.workload_executed,
        "privacy_gated_fields_excluded": set(result_dict.keys()).isdisjoint(PRIVACY_GATED_FIELDS),
    }


def test_unique_sys_modules_registration_and_metadata() -> None:
    assert MODULE_NAME.startswith("uad_e04_wp05_t02_st01_")
    assert sys.modules[MODULE_NAME] is _CPU_MOD

    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E04-WP05-T02"
    assert fixture["issue"] == 357
    assert fixture["subtask"] == {"id": "UAD-E04-WP05-T02-ST01", "issue": 392}
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_pass"] is False
    assert pre["live_operations_allowed"] is False
    assert pre["zero_workloads_executed"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False


def test_arm_hybrid_x86_and_generic_vm_cpu_coverage() -> None:
    fixture = _load_fixture()
    t01_ids = {case["case_id"] for case in fixture["cases"]}
    assert {"arm_cpu", "hybrid_x86_cpu", "generic_vm_cpu", "missing_unknown_values"} <= t01_ids

    acc_by_id = _cases_by_id(fixture)
    assert tuple(acc_by_id.keys()) == ALL_ACCEPTANCE_CASE_IDS

    arm_case = acc_by_id["CPU-001-ARM-POSITIVE"]
    hybrid_case = acc_by_id["CPU-002-HYBRID-X86-BOUNDARY"]
    vm_case = acc_by_id["CPU-003-GENERIC-VM-BOUNDARY"]

    for case, expected_vendor in (
        (arm_case, "ARM"),
        (hybrid_case, "Intel"),
        (vm_case, "QEMU"),
    ):
        observed_replay = _replay_cpu_case(case["input"]["host_info"])
        expected_outcome = case["expected_outcome"]
        recorded_observed = case["observed_outcome"]

        assert observed_replay["parsed"] is True
        assert observed_replay["vendor"] == expected_vendor
        assert observed_replay["physical_cores"] is None
        assert observed_replay["sku"] is None
        assert observed_replay["workload_executed"] is False
        assert expected_outcome["physical_cores"] is None
        assert expected_outcome["sku"] is None
        assert recorded_observed["physical_cores"] is None
        assert recorded_observed["sku"] is None
        assert recorded_observed["live_pass"] is False


def test_unsupported_platforms_and_permissions_dispositions() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_dispositions = {
        "missing_host_info_element": "VALUE_ERROR_NO_HOST_INFO",
        "malformed_xml_payload": "XML_PARSE_ERROR",
        "non_numeric_counters": "UNVERIFIED_FIELDS_NULL",
        "unknown_vendor_string": "PASSTHROUGH_UNVERIFIED",
        "topology_and_sku_inference_prohibited": "NEVER_INFERRED",
        "live_host_execution": "SYNTHETIC_ONLY",
    }
    assert set(unsupported.keys()) == set(expected_dispositions.keys())

    for key, disposition in expected_dispositions.items():
        entry = unsupported[key]
        assert entry["disposition"] == disposition
        assert isinstance(entry["reason"], str) and entry["reason"].strip()
        assert entry["not_a_live_pass"] is True


def test_separate_expected_and_observed_records_across_all_cases() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert len(cases) == len(ALL_ACCEPTANCE_CASE_IDS)

    for case in cases:
        pre = case["preconditions"]
        inp = case["input"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert inp is not expected
        assert expected is not observed
        assert inp is not observed

        assert pre["synthetic_only"] is True
        assert pre["live_operations"] is False
        assert pre["zero_workloads_executed"] is True
        assert pre["compute_opt_in_granted"] is False
        assert pre["target_collection"] == "user_data"
        assert inp["target_collection"] == "user_data"

        assert failure_state["not_a_live_pass"] is True
        assert observed["offline_verification"] is True
        assert observed["live_pass"] is False
        assert expected["workload_executed"] is False
        assert observed["workload_executed"] is False


@pytest.mark.parametrize(
    "case_id",
    [
        "CPU-001-ARM-POSITIVE",
        "CPU-002-HYBRID-X86-BOUNDARY",
        "CPU-003-GENERIC-VM-BOUNDARY",
        "CPU-004-MISSING-FIELDS-BOUNDARY",
        "CPU-005-ENVELOPE-ETX-AND-PRIVACY-BOUNDARY",
        "CPU-006-UNKNOWN-VENDOR-AND-NON-NUMERIC-BOUNDARY",
    ],
)
def test_replay_parseable_and_boundary_cases(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    expected = case["expected_outcome"]
    recorded_observed = case["observed_outcome"]

    assert case["failure_state"]["error_expected"] is False
    assert recorded_observed["live_pass"] is False
    assert case["preconditions"]["synthetic_only"] is True

    live_replay = _replay_cpu_case(case["input"]["host_info"])
    assert live_replay["parsed"] is True
    assert expected["parsed"] is True
    assert recorded_observed["parsed"] is True

    for field_name in (
        "vendor",
        "vendor_raw",
        "model",
        "logical_processors",
        "physical_cores",
        "sku",
        "feature_flags",
        "cpu_fpops",
        "cpu_iops",
        "workload_executed",
    ):
        assert live_replay[field_name] == expected[field_name], f"{case_id}: expected {field_name}"
        assert live_replay[field_name] == recorded_observed[field_name], (
            f"{case_id}: observed {field_name}"
        )

    assert live_replay["physical_cores"] is None
    assert live_replay["sku"] is None
    assert live_replay["workload_executed"] is False

    result_obj = live_replay["result"]
    assert {f.name for f in fields(result_obj)}.isdisjoint(PRIVACY_GATED_FIELDS)
    with pytest.raises(FrozenInstanceError):
        setattr(result_obj, "physical_cores", 2)

    if case_id == "CPU-005-ENVELOPE-ETX-AND-PRIVACY-BOUNDARY":
        assert expected["privacy_gated_fields_excluded"] is True
        assert recorded_observed["privacy_gated_fields_excluded"] is True
        assert live_replay["privacy_gated_fields_excluded"] is True
        serialised = json.dumps(asdict(result_obj))
        for gated in (
            "synthetic-cpid-placeholder-001",
            "synthetic.example.invalid",
            "192.0.2.10",
        ):
            assert gated not in serialised

    if case_id == "CPU-006-UNKNOWN-VENDOR-AND-NON-NUMERIC-BOUNDARY":
        assert case["failure_state"]["disposition"] == "UNVERIFIED_FIELDS_NULL"
        assert live_replay["vendor"] == live_replay["vendor_raw"] == "SyntheticVendorX"
        assert live_replay["model"] is None
        assert live_replay["logical_processors"] is None
        assert live_replay["cpu_fpops"] is None
        assert live_replay["cpu_iops"] is None


@pytest.mark.parametrize(
    "case_id",
    [
        "CPU-007-MISSING-HOST-INFO-NEGATIVE",
        "CPU-008-MALFORMED-XML-NEGATIVE",
    ],
)
def test_replay_negative_cases_fail_closed(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert failure_state["error_expected"] is True
    assert failure_state["not_a_live_pass"] is True
    assert recorded_observed["live_pass"] is False
    assert case["preconditions"]["synthetic_only"] is True

    live_replay = _replay_cpu_case(case["input"]["host_info"])
    assert live_replay["parsed"] is False
    assert expected["parsed"] is False
    assert recorded_observed["parsed"] is False
    assert live_replay["workload_executed"] is False

    assert live_replay["exception_raised"] == expected["expected_exception"]
    assert live_replay["exception_raised"] == recorded_observed["exception_raised"]

    if "error_substring" in expected:
        assert expected["error_substring"] in live_replay["error_message"]
        assert recorded_observed["error_substring"] in live_replay["error_message"]

    if case_id == "CPU-008-MALFORMED-XML-NEGATIVE":
        obs = case["input"]["synthetic_observation"]
        assert obs["quality"]["state"] == expected["quality_state"] == recorded_observed["quality_state"]
        norm = obs["normalized_value"]
        assert norm["vendor"] is None
        assert norm["vendor_raw"] is None
        assert norm["model"] is None
        assert norm["logical_processors"] is None
        assert norm["physical_cores"] is None
        assert norm["sku"] is None
        assert norm["workload_executed"] is False
        assert set(norm["unverified_fields"]) >= {
            "vendor",
            "vendor_raw",
            "model",
            "logical_processors",
            "physical_cores",
            "sku",
        }


def test_additional_contract_boundary_guards() -> None:
    # Whitespace-only input fails closed at XML parse boundary.
    whitespace_replay = _replay_cpu_case("   \n\x03 ")
    assert whitespace_replay["parsed"] is False
    assert whitespace_replay["exception_raised"] == "ParseError"
    assert whitespace_replay["workload_executed"] is False

    # Unrecognized root element without <host_info> fails closed with ValueError.
    other_root_replay = _replay_cpu_case("<other_reply><cpu/></other_reply>")
    assert other_root_replay["parsed"] is False
    assert other_root_replay["exception_raised"] == "ValueError"
    assert "no <host_info> element in GUI RPC reply" in other_root_replay["error_message"]

    # Vendor map lineage & unknown passthrough boundaries.
    for raw_vendor, canonical in VENDOR_MAP.items():
        assert normalize_vendor(raw_vendor) == canonical
    assert normalize_vendor("") is None
    assert normalize_vendor(None) is None
    assert normalize_vendor("UnmappedSyntheticCPU") == "UnmappedSyntheticCPU"


def test_observation_envelope_and_three_collections_separation() -> None:
    fixture = _load_fixture()
    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["private_lineage_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_by_id = _cases_by_id(fixture)
    for case_id in (
        "CPU-001-ARM-POSITIVE",
        "CPU-004-MISSING-FIELDS-BOUNDARY",
        "CPU-008-MALFORMED-XML-NEGATIVE",
    ):
        record = cases_by_id[case_id]["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["quality"]["state"] in allowed_quality_states
        assert record["normalized_value"]["physical_cores"] is None
        assert record["normalized_value"]["sku"] is None
        assert record["normalized_value"]["workload_executed"] is False
        assert "unverified_fields" in record["normalized_value"]
