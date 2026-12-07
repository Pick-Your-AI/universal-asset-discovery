"""Offline contract tests for UAD-E04-WP08-T02 (#363) and UAD-E04-WP08-T02-ST01 (#395).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/gpu-capability.json`` against the BOINC GPU
capability collection contract (``collectors/boinc/gpu-capability-collection/gpu_capability.py``,
``docs/planning/e04/gpu-capability.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, mappings, and 6 original test cases
  unchanged so parent T01 tests continue to pass
- Replays all 13 T02/ST01 acceptance cases (``GPU-001`` through ``GPU-013``)
  covering heterogeneous backends (CUDA / OpenCL / HIP / Metal) with exact
  byte-precision integers, absent/empty ``<coprocs>`` unknown semantics,
  malformed VRAM (non-numeric, float/unit-suffixed, negative counts), missing
  backend/runtime attributes (unmapped tags and omitted ``type`` attribute),
  duplicate provider claims (identical tags and multi-runtime same vendor)
  preserved without silent collapse, privacy-gated field exclusion, and
  missing ``<host_info>`` / malformed XML fail-closed errors
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import fields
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "gpu-capability.json"
GPU_CAPABILITY_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "gpu-capability-collection" / "gpu_capability.py"
)
GPU_CAPABILITY_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "gpu-capability.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e04_wp08_t01_gpu_capability", GPU_CAPABILITY_MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_GPU_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _GPU_MOD
_MOD_SPEC.loader.exec_module(_GPU_MOD)

BACKEND_MAP: dict[str, tuple[str, str]] = _GPU_MOD.BACKEND_MAP
CONTRACT_VERSION_STR: str = _GPU_MOD.CONTRACT_VERSION_STR
PRIVACY_GATED_FIELDS: frozenset[str] = _GPU_MOD.PRIVACY_GATED_FIELDS
VRAM_UNIT: str = _GPU_MOD.VRAM_UNIT
GpuCapability = _GPU_MOD.GpuCapability
GpuCapabilityClaim = _GPU_MOD.GpuCapabilityClaim
collect_gpu_capabilities = _GPU_MOD.collect_gpu_capabilities

EXPECTED_T01_CASE_IDS = (
    "nvidia_cuda",
    "amd_opencl",
    "amd_hip",
    "apple_metal",
    "absent_coprocs",
    "partial_unparseable_vram",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "GPU-001-POSITIVE-NVIDIA-CUDA-FULL-ENVELOPE",
    "GPU-002-POSITIVE-HETEROGENEOUS-BACKENDS-PRECISION",
    "GPU-003-BOUNDARY-ABSENT-AND-EMPTY-COPROCS-UNKNOWN",
    "GPU-004-BOUNDARY-EMPTY-VRAM-UNREPORTED",
    "GPU-005-NEGATIVE-MALFORMED-VRAM-NON-NUMERIC",
    "GPU-006-NEGATIVE-MALFORMED-VRAM-FLOAT-AND-UNIT-SUFFIX",
    "GPU-007-NEGATIVE-MALFORMED-VRAM-NEGATIVE-COUNT",
    "GPU-008-NEGATIVE-MISSING-BACKEND-UNMAPPED-TAG",
    "GPU-009-BOUNDARY-MISSING-RUNTIME-TYPE-ATTRIBUTE",
    "GPU-010-NEGATIVE-DUPLICATE-PROVIDER-IDENTICAL-TAG",
    "GPU-011-NEGATIVE-DUPLICATE-PROVIDER-MULTI-RUNTIME",
    "GPU-012-NEGATIVE-PRIVACY-GATED-IDENTIFIERS-EXCLUDED",
    "GPU-013-NEGATIVE-MISSING-HOST-INFO-AND-MALFORMED-XML",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
REQUIRED_FOCUS_AREAS = frozenset(
    {"malformed_vram", "missing_backend", "duplicate_provider_claims"}
)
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
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _walk_keys(node: Any, out_keys: set[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            out_keys.add(k)
            _walk_keys(v, out_keys)
    elif isinstance(node, list):
        for item in node:
            _walk_keys(item, out_keys)


def _validate_vram_result(result: GpuCapability) -> tuple[bool, str | None]:
    """Detect unparseable (partial) or negative VRAM counts in collected claims."""
    if result.partial:
        return True, "unparseable_vram_partial"
    for claim in result.claims:
        if (claim.available_vram_bytes is not None and claim.available_vram_bytes < 0) or (
            claim.total_vram_bytes is not None and claim.total_vram_bytes < 0
        ):
            return True, "negative_vram_bytes"
    return False, None


def _detect_missing_backend_or_runtime(result: GpuCapability) -> tuple[bool, bool]:
    """Return (missing_backend, missing_runtime) across collected claims."""
    missing_backend = any(c.backend is None or c.unmapped for c in result.claims)
    missing_runtime = any(c.runtime is None for c in result.claims)
    return missing_backend, missing_runtime


def _detect_duplicate_provider_claims(result: GpuCapability) -> list[str]:
    """Return sorted '<vendor>:<backend>' keys appearing more than once."""
    counts: Counter[str] = Counter()
    for claim in result.claims:
        mapping = BACKEND_MAP.get(claim.source_tag)
        if mapping is None:
            continue
        vendor, backend = mapping
        counts[f"{vendor}:{backend}"] += 1
    return sorted(provider for provider, count in counts.items() if count > 1)


def test_t01_keys_and_original_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["vram_unit"] == VRAM_UNIT == "bytes"
    assert {k: tuple(v) for k, v in fixture["backend_map"].items()} == BACKEND_MAP
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        result = collect_gpu_capabilities(case["host_info"])
        expected = case["expected"]
        assert len(result.claims) == expected["claim_count"], case["case_id"]
        assert result.unknown is expected["unknown"], case["case_id"]
        assert result.partial is expected["partial"], case["case_id"]
        assert [c.backend for c in result.claims] == expected["backends"], case["case_id"]
        assert [c.runtime for c in result.claims] == expected["runtimes"], case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.gpu-capability.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP08-T02"
    assert fixture["issue"] == 363
    assert fixture["parent"] == {"id": "UAD-E04-WP08", "issue": 120, "spec_issue": 362}
    assert fixture["subtask"] == {"id": "UAD-E04-WP08-T02-ST01", "issue": 395}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["active_gpu_probing_allowed"] is False
    assert pre["cuda_opencl_rocm_init_allowed"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["vram_unit"] == "bytes"
    assert pre["precision_preserving_integers"] is True

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    doc_text = GPU_CAPABILITY_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e04/gpu-capability.json" in doc_text
    assert 'VRAM_UNIT = "bytes"' in doc_text
    assert "PRIVACY_GATED_FIELDS" in doc_text


def test_passive_collector_has_no_active_gpu_probing_imports() -> None:
    module_source = GPU_CAPABILITY_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in ("pycuda", "pyopencl", "torch", "ctypes", "subprocess", "socket"):
        assert f"import {forbidden_import}" not in module_source
        assert f"from {forbidden_import}" not in module_source


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
        "live_gpu_driver_probing",
        "absent_or_empty_coprocs",
        "unmapped_coproc_tag",
        "missing_runtime_type_attribute",
        "malformed_or_non_integer_vram",
        "negative_vram_value",
        "duplicate_provider_claims",
        "missing_host_info_or_malformed_xml",
        "unverified_compute_tier_or_opt_in",
    }
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_acceptance_evidence_and_separated_case_records() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == EXPECTED_ACCEPTANCE_CASE_IDS

    classifications = {c["classification"] for c in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    focus_areas = {c["focus_area"] for c in cases}
    assert REQUIRED_FOCUS_AREAS <= focus_areas

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E04-WP08-T02"
    assert ev["issue"] == 363
    assert ev["subtask"] == {"id": "UAD-E04-WP08-T02-ST01", "issue": 395}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["required_focus_areas_verified"]) == REQUIRED_FOCUS_AREAS

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in ("preconditions", "input", "expected_outcome", "failure_state", "observed_outcome"):
            assert isinstance(case[section], dict) and case[section], f"{cid}: {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["live_pass"] is False, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:12])
def test_replay_acceptance_cases_against_gpu_capability_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    xml_payload = case["input"]["host_info_xml"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    result = collect_gpu_capabilities(xml_payload)

    assert len(result.claims) == expected["claim_count"] == observed["claim_count"]
    assert result.workload_executed is False
    if "unknown" in expected:
        assert result.unknown is expected["unknown"]
    if "partial" in expected:
        assert result.partial is expected["partial"]
    if "backends" in expected:
        assert [c.backend for c in result.claims] == expected["backends"]
    if "runtimes" in expected:
        assert [c.runtime for c in result.claims] == expected["runtimes"]
    if "opencl_versions" in expected:
        assert [c.opencl_version for c in result.claims] == expected["opencl_versions"]
    if "available_vram_bytes" in expected:
        assert [c.available_vram_bytes for c in result.claims] == expected["available_vram_bytes"]
    if "total_vram_bytes" in expected:
        assert [c.total_vram_bytes for c in result.claims] == expected["total_vram_bytes"]
    if "unverified" in expected:
        assert [c.unverified for c in result.claims] == expected["unverified"]
    if "unmapped" in expected:
        assert [c.unmapped for c in result.claims] == expected["unmapped"]
    if "source_tags" in expected:
        assert [c.source_tag for c in result.claims] == expected["source_tags"]


def test_absent_and_empty_coprocs_boundary() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "GPU-003-BOUNDARY-ABSENT-AND-EMPTY-COPROCS-UNKNOWN"
    ]
    for xml_key in ("host_info_xml", "empty_coprocs_xml"):
        result = collect_gpu_capabilities(case["input"][xml_key])
        assert result.claims == ()
        assert result.unknown is True
        assert result.partial is False
        assert result.workload_executed is False


def test_malformed_vram_cases_never_fabricate_or_guess_units() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    for cid in (
        "GPU-005-NEGATIVE-MALFORMED-VRAM-NON-NUMERIC",
        "GPU-006-NEGATIVE-MALFORMED-VRAM-FLOAT-AND-UNIT-SUFFIX",
    ):
        case = cases[cid]
        result = collect_gpu_capabilities(case["input"]["host_info_xml"])
        malformed, reason = _validate_vram_result(result)
        assert malformed is True and reason == "unparseable_vram_partial", cid
        assert result.partial is True, cid
        assert all(c.available_vram_bytes is None for c in result.claims), cid
        assert all(c.total_vram_bytes is None for c in result.claims), cid
        assert case["expected_outcome"]["malformed_vram_detected"] is True
        assert case["observed_outcome"]["malformed_vram_detected"] is True

    neg_case = cases["GPU-007-NEGATIVE-MALFORMED-VRAM-NEGATIVE-COUNT"]
    neg_result = collect_gpu_capabilities(neg_case["input"]["host_info_xml"])
    malformed_neg, neg_reason = _validate_vram_result(neg_result)
    assert malformed_neg is True
    assert neg_reason == neg_case["expected_outcome"]["malformed_vram_reason"] == "negative_vram_bytes"
    assert neg_case["expected_outcome"]["accepted_as_valid_capacity"] is False
    assert neg_case["observed_outcome"]["accepted_as_valid_capacity"] is False


def test_missing_backend_and_missing_runtime_cases() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    unmapped_case = cases["GPU-008-NEGATIVE-MISSING-BACKEND-UNMAPPED-TAG"]
    unmapped_result = collect_gpu_capabilities(unmapped_case["input"]["host_info_xml"])
    missing_backend, missing_runtime = _detect_missing_backend_or_runtime(unmapped_result)
    assert missing_backend is True
    assert missing_runtime is True
    assert unmapped_result.claims[0].backend is None
    assert unmapped_result.claims[0].runtime is None
    assert unmapped_result.claims[0].unmapped is True
    assert unmapped_result.claims[0].source_tag == "coproc_vulkan"
    assert unmapped_case["expected_outcome"]["backend_fabricated"] is False

    missing_rt_case = cases["GPU-009-BOUNDARY-MISSING-RUNTIME-TYPE-ATTRIBUTE"]
    missing_rt_result = collect_gpu_capabilities(missing_rt_case["input"]["host_info_xml"])
    missing_backend2, missing_runtime2 = _detect_missing_backend_or_runtime(missing_rt_result)
    assert missing_backend2 is False
    assert missing_runtime2 is True
    assert missing_rt_result.claims[0].backend == "CUDA"
    assert missing_rt_result.claims[0].runtime is None
    assert missing_rt_result.claims[0].unmapped is False
    assert missing_rt_case["expected_outcome"]["runtime_fabricated"] is False


def test_duplicate_provider_claims_preserved_uncollapsed_and_flagged() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    for cid, expected_dups in (
        ("GPU-010-NEGATIVE-DUPLICATE-PROVIDER-IDENTICAL-TAG", ["NVIDIA:CUDA"]),
        ("GPU-011-NEGATIVE-DUPLICATE-PROVIDER-MULTI-RUNTIME", ["AMD:OpenCL"]),
    ):
        case = cases[cid]
        result = collect_gpu_capabilities(case["input"]["host_info_xml"])
        dups = _detect_duplicate_provider_claims(result)
        assert dups == expected_dups == case["expected_outcome"]["duplicate_providers"], cid
        assert len(result.claims) == 2, cid
        assert all(c.unverified is True for c in result.claims), cid
        assert case["expected_outcome"]["duplicate_provider_detected"] is True, cid
        assert case["expected_outcome"]["silently_collapsed"] is False, cid
        assert case["observed_outcome"]["duplicate_provider_detected"] is True, cid
        assert case["observed_outcome"]["silently_collapsed"] is False, cid

    # Negative control: heterogeneous 4-vendor case has zero duplicate provider flags.
    het_case = cases["GPU-002-POSITIVE-HETEROGENEOUS-BACKENDS-PRECISION"]
    het_result = collect_gpu_capabilities(het_case["input"]["host_info_xml"])
    assert _detect_duplicate_provider_claims(het_result) == []
    assert het_case["expected_outcome"]["duplicate_provider_detected"] is False


def test_privacy_gated_fields_excluded_and_malformed_xml_fails_closed() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    for model in (GpuCapability, GpuCapabilityClaim):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)

    privacy_case = cases["GPU-012-NEGATIVE-PRIVACY-GATED-IDENTIFIERS-EXCLUDED"]
    privacy_result = collect_gpu_capabilities(privacy_case["input"]["host_info_xml"])
    assert len(privacy_result.claims) == 1
    assert privacy_result.claims[0].available_vram_bytes == 10485760000
    assert privacy_case["expected_outcome"]["privacy_gated_fields_leaked"] == []
    assert privacy_case["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert privacy_case["expected_outcome"]["exported_to_software_catalog"] == []

    err_case = cases["GPU-013-NEGATIVE-MISSING-HOST-INFO-AND-MALFORMED-XML"]
    with pytest.raises(ValueError):
        collect_gpu_capabilities(err_case["input"]["missing_host_info_xml"])
    with pytest.raises(ET.ParseError):
        collect_gpu_capabilities(err_case["input"]["malformed_xml"])
    assert err_case["expected_outcome"]["fabricated_claims"] == 0
    assert err_case["observed_outcome"]["fabricated_claims"] == 0


def test_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for cid in (
        "GPU-001-POSITIVE-NVIDIA-CUDA-FULL-ENVELOPE",
        "GPU-003-BOUNDARY-ABSENT-AND-EMPTY-COPROCS-UNKNOWN",
        "GPU-005-NEGATIVE-MALFORMED-VRAM-NON-NUMERIC",
        "GPU-008-NEGATIVE-MISSING-BACKEND-UNMAPPED-TAG",
        "GPU-010-NEGATIVE-DUPLICATE-PROVIDER-IDENTICAL-TAG",
    ):
        case = cases_by_id[cid]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys: set[str] = set()
    _walk_keys(fixture, keys)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
