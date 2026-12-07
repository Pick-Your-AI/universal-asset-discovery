"""Offline contract tests for UAD-E04-WP06-T02 (#359) and UAD-E04-WP06-T02-ST01 (#393).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e04/gpu.json` against the BOINC GPU discovery contract
(`collectors/boinc/gpu-discovery/gpu_discovery.py`, `docs/planning/e04/gpu.md`,
`schemas/observations/v1.json`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys, `backend_map`, `privacy_gated_fields`,
  and 7 original `cases` unchanged so `test_boinc_gpu_discovery.py` passes
- Replays all 12 T02/ST01 acceptance cases (`GPU-001` through `GPU-012`)
  covering single NVIDIA CUDA, two same-model GPUs distinguished by ordinal,
  mixed vendor (`coproc_cuda` + `coproc_ati`), Intel OpenCL + Apple Metal in a
  full `<boinc_gui_rpc_reply>` ETX-framed envelope, driver-hidden unmapped
  accelerator preservation, absent/empty `<coprocs>` (`unknown=True`),
  unparseable `<count>`/`<available_ram>` (`partial=True`), zero `<count>`,
  privacy-gated field non-leakage, missing `<host_info>` (`ValueError`), and
  malformed XML (`ET.ParseError` + `partial` quality without fabrication)
- Verifies separated recording of `preconditions`, `input`,
  `expected_outcome`, `failure_state`, and `observed_outcome`, with
  `live_pass=False` and `not_a_live_pass=True`
- Enforces PostgreSQL three-collection separation (`user_data` vs
  `hardware_catalog` / `software_catalog`), `schemas/observations/v1.json`
  envelope compliance, and zero credentials, secrets, or real device/user
  telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import asdict, fields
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "gpu.json"
GPU_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "gpu.md"
GPU_DISCOVERY_PATH = (
    ROOT / "collectors" / "boinc" / "gpu-discovery" / "gpu_discovery.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_GPU_SPEC = importlib.util.spec_from_file_location(
    "uad_e04_wp06_t01_gpu_discovery", GPU_DISCOVERY_PATH
)
assert _GPU_SPEC is not None and _GPU_SPEC.loader is not None
_GPU_MOD = importlib.util.module_from_spec(_GPU_SPEC)
sys.modules[_GPU_SPEC.name] = _GPU_MOD
_GPU_SPEC.loader.exec_module(_GPU_MOD)

BACKEND_MAP: dict[str, tuple[str, str]] = _GPU_MOD.BACKEND_MAP
CONTRACT_VERSION_STR: str = _GPU_MOD.CONTRACT_VERSION_STR
PRIVACY_GATED_FIELDS: frozenset[str] = _GPU_MOD.PRIVACY_GATED_FIELDS
VRAM_UNIT: str = _GPU_MOD.VRAM_UNIT
GpuClaim = _GPU_MOD.GpuClaim
GpuDiscovery = _GPU_MOD.GpuDiscovery
discover_gpus = _GPU_MOD.discover_gpus

EXPECTED_T01_CASE_IDS = (
    "nvidia_cuda_single",
    "two_same_model_gpus",
    "mixed_vendor",
    "intel_gpu",
    "driver_hidden_accelerator",
    "absent_coprocs",
    "unparseable_count",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "GPU-001-NVIDIA-CUDA-SINGLE",
    "GPU-002-TWO-SAME-MODEL-GPUS-ORDINAL",
    "GPU-003-MIXED-VENDOR-CUDA-AND-ATI",
    "GPU-004-INTEL-AND-APPLE-ENVELOPE-ETX",
    "GPU-005-DRIVER-HIDDEN-UNMAPPED-ACCELERATOR",
    "GPU-006-ABSENT-AND-EMPTY-COPROCS-UNKNOWN",
    "GPU-007-UNPARSEABLE-COUNT-PARTIAL",
    "GPU-008-UNPARSEABLE-VRAM-PARTIAL",
    "GPU-009-ZERO-COUNT-BOUNDARY",
    "GPU-010-PRIVACY-GATED-FIELDS-NO-LEAK",
    "GPU-011-MISSING-HOST-INFO-REFUSED",
    "GPU-012-MALFORMED-XML-NO-FABRICATION",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})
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
    assert fixture["fixture_id"] == "uad.e04.gpu.v1"
    assert fixture["work_item"] == "UAD-E04-WP06-T02"
    assert fixture["issue"] == 359
    assert fixture["parent"] == {"id": "UAD-E04-WP06", "issue": 118, "spec_issue": 358}
    assert fixture["subtask"] == {"id": "UAD-E04-WP06-T02-ST01", "issue": 393}
    assert fixture["issue_refs"] == [
        "UAD-E04-WP06-T01",
        "UAD-E04-WP06-T02",
        "UAD-E04-WP06-T02-ST01",
    ]
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["vram_unit"] == VRAM_UNIT == "bytes"
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["zero_workload_execution"] is True
    assert pre["gpu_probing_allowed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["privacy_gated_fields_excluded_from_catalog"] is True

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text


def test_t01_keys_backend_map_and_cases_preserved_and_aligned_with_doc() -> None:
    fixture = _load_fixture()
    doc_text = GPU_DOC_PATH.read_text(encoding="utf-8")

    assert {k: tuple(v) for k, v in fixture["backend_map"].items()} == BACKEND_MAP
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS
    assert tuple(c["case_id"] for c in fixture["cases"]) == EXPECTED_T01_CASE_IDS

    for tag, (vendor, backend) in BACKEND_MAP.items():
        assert tag in doc_text
        assert vendor in doc_text
        assert backend in doc_text

    for case in fixture["cases"]:
        result = discover_gpus(case["host_info"])
        expected = case["expected"]
        assert len(result.claims) == expected["claim_count"], case["case_id"]
        assert result.unknown is expected["unknown"], case["case_id"]
        assert result.partial is expected["partial"], case["case_id"]
        assert result.workload_executed is False, case["case_id"]
        assert [c.vendor for c in result.claims] == expected["vendors"], case["case_id"]
        assert [c.backend for c in result.claims] == expected["backends"], case["case_id"]
        assert [c.available_ram_bytes for c in result.claims] == expected["vram_bytes"], case["case_id"]
        assert [c.unmapped for c in result.claims] == expected["unmapped"], case["case_id"]


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "driver_hidden_or_unmapped_accelerator",
        "absent_or_empty_coprocs",
        "unparseable_count",
        "unparseable_available_ram",
        "missing_host_info_element",
        "malformed_xml_payload",
        "privacy_gated_identifiers_present",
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
        assert case["preconditions"]["gpu_probing_allowed"] is False
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["workload_executed"] is False
        assert case["observed_outcome"]["workload_executed"] is False


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:10])
def test_replay_gpu_discovery_cases_against_t01_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    result = discover_gpus(case["input"]["host_info"])
    assert isinstance(result, GpuDiscovery)
    assert all(isinstance(c, GpuClaim) for c in result.claims)

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert result.workload_executed is False
    assert len(result.claims) == expected["claim_count"] == observed["claim_count"]
    assert result.unknown is expected["unknown"] is observed["unknown"]
    assert result.partial is expected["partial"] is observed["partial"]
    assert [c.vendor for c in result.claims] == expected["vendors"] == observed["vendors"]
    assert [c.backend for c in result.claims] == expected["backends"] == observed["backends"]
    assert [c.ordinal for c in result.claims] == expected["ordinals"] == observed["ordinals"]
    assert [c.count for c in result.claims] == expected["counts"]
    assert [c.name for c in result.claims] == expected["names"]
    assert (
        [c.available_ram_bytes for c in result.claims]
        == expected["vram_bytes"]
        == observed["vram_bytes"]
    )
    assert [c.opencl_device_version for c in result.claims] == expected["opencl_versions"]
    assert [c.source_tag for c in result.claims] == expected["source_tags"]
    assert [c.unmapped for c in result.claims] == expected["unmapped"] == observed["unmapped"]

    if case_id == "GPU-006-ABSENT-AND-EMPTY-COPROCS-UNKNOWN":
        empty_res = discover_gpus(case["input"]["empty_coprocs_host_info"])
        assert empty_res.unknown is True
        assert len(empty_res.claims) == 0
        assert empty_res.workload_executed is False


def test_two_same_model_gpus_never_merged_and_mixed_vendor_per_type_ordinals() -> None:
    fixture = _load_fixture()
    cases_by_id = _index_by_id(fixture["acceptance_cases"])

    same_model = discover_gpus(
        cases_by_id["GPU-002-TWO-SAME-MODEL-GPUS-ORDINAL"]["input"]["host_info"]
    )
    assert len(same_model.claims) == 2
    assert [c.ordinal for c in same_model.claims] == [0, 1]
    assert same_model.claims[0].name == same_model.claims[1].name
    assert same_model.claims[0] != same_model.claims[1]

    mixed = discover_gpus(
        cases_by_id["GPU-003-MIXED-VENDOR-CUDA-AND-ATI"]["input"]["host_info"]
    )
    assert [(c.vendor, c.backend, c.ordinal) for c in mixed.claims] == [
        ("NVIDIA", "CUDA", 0),
        ("AMD", "CAL/OpenCL", 0),
    ]


def test_privacy_gated_fields_never_leak_into_gpu_claims() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["GPU-010-PRIVACY-GATED-FIELDS-NO-LEAK"]
    result = discover_gpus(case["input"]["host_info"])

    claim_field_names = {f.name for f in fields(GpuClaim)}
    discovery_field_names = {f.name for f in fields(GpuDiscovery)}
    assert claim_field_names.isdisjoint(PRIVACY_GATED_FIELDS)
    assert discovery_field_names.isdisjoint(PRIVACY_GATED_FIELDS)

    serialized = json.dumps(asdict(result))
    for gated in PRIVACY_GATED_FIELDS:
        assert gated not in serialized
    for sentinel in ("synthetic-cpid", "example.invalid", "192.0.2.10", "placeholder"):
        assert sentinel not in serialized


def test_negative_missing_host_info_and_malformed_xml_fail_closed() -> None:
    fixture = _load_fixture()
    cases_by_id = _index_by_id(fixture["acceptance_cases"])

    missing_case = cases_by_id["GPU-011-MISSING-HOST-INFO-REFUSED"]
    with pytest.raises(ValueError) as exc_val:
        discover_gpus(missing_case["input"]["host_info"])
    assert missing_case["expected_outcome"]["error_substring"] in str(exc_val.value)
    assert missing_case["expected_outcome"]["claims_fabricated"] == 0
    assert missing_case["observed_outcome"]["claims_fabricated"] == 0

    malformed_case = cases_by_id["GPU-012-MALFORMED-XML-NO-FABRICATION"]
    with pytest.raises(ET.ParseError):
        discover_gpus(malformed_case["input"]["host_info"])
    obs = malformed_case["input"]["synthetic_observation"]
    assert malformed_case["expected_outcome"]["xml_rejected"] is True
    assert malformed_case["observed_outcome"]["xml_rejected"] is True
    assert malformed_case["expected_outcome"]["runtime_crashed"] is False
    assert malformed_case["observed_outcome"]["runtime_crashed"] is False
    assert obs["quality"]["state"] == malformed_case["expected_outcome"]["quality_state"]
    assert obs["normalized_value"]["claims"] == []
    assert obs["normalized_value"]["unverified_fields"] == ["coprocs"]


def test_synthetic_observations_conform_to_v1_envelope_and_three_collections() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "GPU-001-NVIDIA-CUDA-SINGLE",
        "GPU-005-DRIVER-HIDDEN-UNMAPPED-ACCELERATOR",
        "GPU-012-MALFORMED-XML-NO-FABRICATION",
    ):
        case = cases_by_id[case_id]
        assert case["input"]["target_collection"] == "user_data"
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


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
