"""Offline contract tests for UAD-E04-WP05-T02 (#357) and UAD-E04-WP05-T02-ST01 (#392).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e04/cpu.json` against the BOINC CPU discovery
contract (`collectors/boinc/cpu-discovery/cpu.py`, `docs/planning/e04/cpu.md`,
`schemas/observations/v1.json`, and `docs/architecture/three-collections.md`):
- Preserves all T01 `cases` (`arm_cpu`, `hybrid_x86_cpu`, `generic_vm_cpu`,
  `missing_unknown_values`) and contract metadata (`VENDOR_MAP`,
  `PRIVACY_GATED_FIELDS`, `CONTRACT_VERSION_STR`)
- Replays all 8 T02/ST01 acceptance cases (`CPU-001` through `CPU-008`)
  covering ARM, hybrid x86, generic VM CPU, missing/unknown fields, GUI RPC
  envelope + ETX delimiter + privacy-gated identifier filtering, unmapped
  vendor / non-numeric counters, missing `<host_info>` (`ValueError`), and
  malformed XML (`ParseError`)
- Enforces separated recording of `preconditions`, `input`, `expected_outcome`,
  `failure_state`, and `observed_outcome` with `live_pass=False` and
  `not_a_live_pass=True`
- Enforces PostgreSQL three-collection separation (`user_data`,
  `hardware_catalog`, `software_catalog`), `schemas/observations/v1.json`
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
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
CPU_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "cpu.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_cpu_module() -> Any:
    """Load the T01 cpu discovery module with sys.modules registered pre-exec."""
    mod_name = "uad_e04_wp05_t01_cpu"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, CPU_MODULE_PATH)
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

EXPECTED_T01_CASE_IDS = (
    "arm_cpu",
    "hybrid_x86_cpu",
    "generic_vm_cpu",
    "missing_unknown_values",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "CPU-001-ARM-POSITIVE",
    "CPU-002-HYBRID-X86-BOUNDARY",
    "CPU-003-GENERIC-VM-BOUNDARY",
    "CPU-004-MISSING-FIELDS-BOUNDARY",
    "CPU-005-ENVELOPE-ETX-AND-PRIVACY-BOUNDARY",
    "CPU-006-UNKNOWN-VENDOR-AND-NON-NUMERIC-BOUNDARY",
    "CPU-007-MISSING-HOST-INFO-NEGATIVE",
    "CPU-008-MALFORMED-XML-NEGATIVE",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def test_fixture_metadata_preconditions_and_architecture_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.cpu.v1"
    assert fixture["work_item"] == "UAD-E04-WP05-T02"
    assert fixture["issue"] == 357
    assert fixture["parent"] == {"id": "UAD-E04-WP05", "issue": 117, "spec_issue": 356}
    assert fixture["subtask"] == {"id": "UAD-E04-WP05-T02-ST01", "issue": 392}
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    assert fixture["vendor_map"] == VENDOR_MAP
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_scan_allowed"] is False
    assert pre["loopback_only"] is True
    assert pre["target_host"] == "127.0.0.1"
    assert pre["target_port"] == 31416
    assert pre["zero_workloads_executed"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["private_lineage_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text

    doc_text = CPU_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e04/cpu.json" in doc_text
    assert "physical_cores" in doc_text
    assert "workload_executed" in doc_text


def test_t01_cases_preserved_and_pass_contract() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_T01_CASE_IDS

    for case in cases:
        result = discover_cpu(case["host_info"])
        expected = case["expected"]
        assert isinstance(result, CpuDiscovery)
        assert result.vendor == expected["vendor"], case["case_id"]
        assert result.vendor_raw == expected["vendor_raw"], case["case_id"]
        assert result.model == expected["model"], case["case_id"]
        assert result.logical_processors == expected["logical_processors"], case["case_id"]
        assert result.physical_cores is None, case["case_id"]
        assert result.sku is None, case["case_id"]
        assert set(expected["feature_flags_contains"]) <= set(result.feature_flags), case["case_id"]
        assert result.workload_executed is False, case["case_id"]


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "missing_host_info_element",
        "malformed_xml_payload",
        "non_numeric_counters",
        "unknown_vendor_string",
        "topology_and_sku_inference_prohibited",
        "live_host_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key


def test_acceptance_cases_separate_preconditions_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert section in case, f"{case['case_id']} missing {section}"
        assert case["preconditions"]["synthetic_only"] is True
        assert case["preconditions"]["live_operations"] is False
        assert case["preconditions"]["zero_workloads_executed"] is True
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["preconditions"]["target_collection"] == "user_data"
        assert case["input"]["target_collection"] == "user_data"
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["workload_executed"] is False
        assert case["observed_outcome"]["workload_executed"] is False


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:6])
def test_replay_parseable_acceptance_cases_against_t01_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    result = discover_cpu(case["input"]["host_info"])
    assert isinstance(result, CpuDiscovery)
    assert expected["parsed"] is True and observed["parsed"] is True
    assert result.vendor == expected["vendor"] == observed["vendor"]
    assert result.vendor_raw == expected["vendor_raw"] == observed["vendor_raw"]
    assert result.model == expected["model"] == observed["model"]
    assert result.logical_processors == expected["logical_processors"] == observed["logical_processors"]
    assert result.physical_cores is None
    assert expected["physical_cores"] is None and observed["physical_cores"] is None
    assert result.sku is None
    assert expected["sku"] is None and observed["sku"] is None
    assert list(result.feature_flags) == expected["feature_flags"] == observed["feature_flags"]
    assert result.cpu_fpops == expected["cpu_fpops"] == observed["cpu_fpops"]
    assert result.cpu_iops == expected["cpu_iops"] == observed["cpu_iops"]
    assert result.workload_executed is False

    result_fields = {f.name for f in fields(result)}
    assert result_fields.isdisjoint(PRIVACY_GATED_FIELDS)
    with pytest.raises(FrozenInstanceError):
        setattr(result, "physical_cores", 4)


def test_replay_missing_host_info_negative_case() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CPU-007-MISSING-HOST-INFO-NEGATIVE"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(ValueError) as exc_info:
        discover_cpu(case["input"]["host_info"])

    assert expected["error_substring"] in str(exc_info.value)
    assert observed["error_substring"] in str(exc_info.value)
    assert expected["parsed"] is False and observed["parsed"] is False
    assert case["failure_state"]["error_expected"] is True


def test_replay_malformed_xml_negative_case() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CPU-008-MALFORMED-XML-NEGATIVE"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(ET.ParseError):
        discover_cpu(case["input"]["host_info"])

    assert expected["parsed"] is False and observed["parsed"] is False
    assert case["failure_state"]["error_expected"] is True
    obs = case["input"]["synthetic_observation"]
    assert obs["quality"]["state"] == expected["quality_state"] == observed["quality_state"]
    assert obs["normalized_value"]["vendor"] is None
    assert obs["normalized_value"]["logical_processors"] is None


def test_vendor_normalization_and_lineage_invariants() -> None:
    fixture = _load_fixture()
    for raw_vendor, canonical in fixture["vendor_map"].items():
        assert normalize_vendor(raw_vendor) == canonical

    assert normalize_vendor(None) is None
    assert normalize_vendor("   ") is None
    assert normalize_vendor("UnknownSyntheticVendor") == "UnknownSyntheticVendor"


def test_synthetic_observations_conform_to_v1_envelope_and_three_collections() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "CPU-001-ARM-POSITIVE",
        "CPU-004-MISSING-FIELDS-BOUNDARY",
        "CPU-008-MALFORMED-XML-NEGATIVE",
    ):
        case = cases_by_id[case_id]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["raw_value"] is not None
        assert record["quality"]["state"] in allowed_quality_states
        assert record["normalized_value"]["physical_cores"] is None
        assert record["normalized_value"]["sku"] is None
        assert record["normalized_value"]["workload_executed"] is False


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
