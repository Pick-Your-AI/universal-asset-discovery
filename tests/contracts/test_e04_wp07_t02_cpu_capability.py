"""Offline contract tests for UAD-E04-WP07-T02 (#361) and UAD-E04-WP07-T02-ST01 (#394).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/cpu-capability.json`` against the BOINC CPU
capability collection contract (``collectors/boinc/cpu-capability-collection/cpu_capability.py``,
``collectors/boinc/cpu-capability-collection/test_boinc_cpu_capability.py``,
``docs/planning/e04/cpu-capability.md``, ``schemas/observations/v1.json``,
and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, normalization table, flag dependencies,
  privacy-gated field set, and original 4 cases without breaking T01 tests
- Verifies synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=False`` and ``not_a_live_pass=True``, and three-collections
  separation (``user_data``, ``hardware_catalog``, ``software_catalog``) with
  separate compute opt-in
- Replays all 13 positive, boundary, and negative acceptance cases
  (``CPU-CAP-001`` through ``CPU-CAP-013``) covering all 18 normalized CPU
  flags, unknown flags preserved as unknown (never unsupported), contradictory
  prerequisite chains (``avx2`` without ``avx``, ``avx512f`` without ``avx2``),
  absent/whitespace ``p_features``, non-numeric benchmarks, privacy-gated
  identifier exclusion, missing ``<host_info>`` ``ValueError``, and malformed
  XML ``ParseError``
- Verifies ST01 separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome``, plus
  ``schemas/observations/v1.json`` envelope compliance

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "cpu-capability.json"
CONTRACT_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "cpu-capability-collection" / "cpu_capability.py"
)
PARENT_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "cpu-capability-collection" / "test_boinc_cpu_capability.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "cpu-capability.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cpu_cap_mod = _load_module("uad_e04_wp07_t01_cpu_capability", CONTRACT_MODULE_PATH)

EXPECTED_T01_CASE_IDS = (
    "known_flags_with_benchmarks",
    "unknown_flags",
    "contradictory_flags",
    "absent_flags",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "CPU-CAP-001-KNOWN-FLAGS-AND-BENCHMARKS",
    "CPU-CAP-002-ARM-NEON-AND-CRYPTO-FULL-ENVELOPE",
    "CPU-CAP-003-FULL-X86-NORMALIZATION-CHAIN",
    "CPU-CAP-004-UNKNOWN-FLAGS-PRESERVED-NOT-UNSUPPORTED",
    "CPU-CAP-005-CONTRADICTORY-AVX2-WITHOUT-AVX",
    "CPU-CAP-006-CONTRADICTORY-AVX512F-WITHOUT-AVX2",
    "CPU-CAP-007-ABSENT-P-FEATURES-ELEMENT",
    "CPU-CAP-008-EMPTY-WHITESPACE-P-FEATURES",
    "CPU-CAP-009-NON-NUMERIC-BENCHMARKS-NO-FABRICATION",
    "CPU-CAP-010-PRIVACY-GATED-IDENTIFIERS-EXCLUDED",
    "CPU-CAP-011-MISSING-HOST-INFO-RAISES-VALUE-ERROR",
    "CPU-CAP-012-MALFORMED-XML-RAISES-PARSE-ERROR",
    "CPU-CAP-013-MIXED-KNOWN-UNKNOWN-AND-CONTRADICTORY",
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
        "host_cpid",
        "domain_name",
        "ip_addr",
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


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert CONTRACT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_architectural_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.cpu_capability.v1"
    assert fixture["contract_version"] == cpu_cap_mod.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP07-T02"
    assert fixture["issue"] == 361
    assert fixture["parent"] == {"id": "UAD-E04-WP07", "issue": 119, "spec_issue": 360}
    assert fixture["subtask"] == {"id": "UAD-E04-WP07-T02-ST01", "issue": 394}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["network_access"] == "disabled"
    assert pre["benchmark_execution_triggered"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["privacy_gated_fields_excluded"] is True

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text


def test_t01_contract_and_doc_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["flops_unit"] == cpu_cap_mod.FLOPS_UNIT == "flops"
    assert fixture["iops_unit"] == cpu_cap_mod.IOPS_UNIT == "iops"
    assert fixture["feature_normalization"] == cpu_cap_mod.FEATURE_NORMALIZATION
    assert fixture["flag_dependencies"] == cpu_cap_mod.FLAG_DEPENDENCIES
    assert set(fixture["privacy_gated_fields"]) == cpu_cap_mod.PRIVACY_GATED_FIELDS
    assert tuple(c["case_id"] for c in fixture["cases"]) == EXPECTED_T01_CASE_IDS

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "p_features",
        "p_fpops",
        "p_iops",
        "p_calculated",
        "unknown",
        "contradictory",
        "absent",
        "workload_executed",
        "hardware_catalog",
    ):
        assert token in doc_text, token


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_boinc_client_or_cpu_benchmark_execution",
        "compute_participation_without_opt_in",
        "missing_host_info_element",
        "malformed_or_truncated_xml_reply",
        "unknown_cpu_feature_flags",
        "contradictory_cpu_feature_hierarchy",
        "privacy_gated_host_identifiers",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert entry["disposition"], key
        assert entry["reason"], key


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
        assert case["preconditions"]["benchmark_execution_triggered"] is False
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["workload_executed"] is False
        assert case["observed_outcome"]["workload_executed"] is False


@pytest.mark.parametrize(
    "case_id",
    [
        "CPU-CAP-001-KNOWN-FLAGS-AND-BENCHMARKS",
        "CPU-CAP-002-ARM-NEON-AND-CRYPTO-FULL-ENVELOPE",
        "CPU-CAP-003-FULL-X86-NORMALIZATION-CHAIN",
        "CPU-CAP-004-UNKNOWN-FLAGS-PRESERVED-NOT-UNSUPPORTED",
        "CPU-CAP-005-CONTRADICTORY-AVX2-WITHOUT-AVX",
        "CPU-CAP-006-CONTRADICTORY-AVX512F-WITHOUT-AVX2",
        "CPU-CAP-007-ABSENT-P-FEATURES-ELEMENT",
        "CPU-CAP-008-EMPTY-WHITESPACE-P-FEATURES",
        "CPU-CAP-009-NON-NUMERIC-BENCHMARKS-NO-FABRICATION",
        "CPU-CAP-010-PRIVACY-GATED-IDENTIFIERS-EXCLUDED",
        "CPU-CAP-013-MIXED-KNOWN-UNKNOWN-AND-CONTRADICTORY",
    ],
)
def test_replay_valid_and_boundary_acceptance_cases(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    result = cpu_cap_mod.collect_capabilities(case["input"]["host_info"])

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert expected["raised_error"] is None
    assert observed["raised_error"] is None

    actual_features = [asdict(f) for f in result.features]
    actual_benchmarks = [asdict(b) for b in result.benchmarks]

    assert actual_features == expected["features"] == observed["features"]
    assert list(result.unknown_flags) == expected["unknown_flags"] == observed["unknown_flags"]
    assert result.partial is expected["partial"] is observed["partial"]
    assert actual_benchmarks == expected["benchmarks"] == observed["benchmarks"]
    assert result.workload_executed is False

    for b in result.benchmarks:
        assert b.unverified is True
        assert b.unit in (cpu_cap_mod.FLOPS_UNIT, cpu_cap_mod.IOPS_UNIT)


def test_all_normalization_table_flags_covered_by_acceptance_cases() -> None:
    fixture = _load_fixture()
    observed_flags: dict[str, str] = {}
    for case in fixture["acceptance_cases"]:
        if case["expected_outcome"]["raised_error"] is not None:
            continue
        result = cpu_cap_mod.collect_capabilities(case["input"]["host_info"])
        for claim in result.features:
            if claim.known and not claim.contradictory and claim.normalized is not None:
                observed_flags[claim.flag] = claim.normalized
    assert observed_flags == cpu_cap_mod.FEATURE_NORMALIZATION


def test_replay_error_acceptance_cases_raise_without_fabrication() -> None:
    fixture = _load_fixture()
    by_id = _index_by_id(fixture["acceptance_cases"])

    missing_case = by_id["CPU-CAP-011-MISSING-HOST-INFO-RAISES-VALUE-ERROR"]
    assert missing_case["expected_outcome"]["raised_error"] == "ValueError"
    assert missing_case["observed_outcome"]["raised_error"] == "ValueError"
    with pytest.raises(ValueError) as val_exc:
        cpu_cap_mod.collect_capabilities(missing_case["input"]["host_info"])
    assert missing_case["expected_outcome"]["error_message_contains"] in str(val_exc.value)

    malformed_case = by_id["CPU-CAP-012-MALFORMED-XML-RAISES-PARSE-ERROR"]
    assert malformed_case["expected_outcome"]["raised_error"] == "ParseError"
    assert malformed_case["observed_outcome"]["raised_error"] == "ParseError"
    with pytest.raises(ET.ParseError):
        cpu_cap_mod.collect_capabilities(malformed_case["input"]["host_info"])


def test_privacy_gated_fields_excluded_from_outputs_and_models() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CPU-CAP-010-PRIVACY-GATED-IDENTIFIERS-EXCLUDED"]
    result = cpu_cap_mod.collect_capabilities(case["input"]["host_info"])

    serialized = json.dumps(asdict(result))
    for gated_marker in (
        "example-synthetic-cpid-0001",
        "synthetic-host.example.invalid",
        "192.0.2.10",
        "synthetic-device-placeholder-001",
        "synthetic-serial-placeholder-001",
        "synthetic-tenant-placeholder-001",
        "00000000-0000-4000-8000-000000000999",
    ):
        assert gated_marker not in serialized

    for model in (cpu_cap_mod.CpuCapability, cpu_cap_mod.FeatureClaim, cpu_cap_mod.BenchmarkScore):
        model_field_names = {f.name for f in fields(model)}
        assert model_field_names.isdisjoint(cpu_cap_mod.PRIVACY_GATED_FIELDS)


def test_synthetic_observations_conform_to_v1_envelope_and_three_collections() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "CPU-CAP-001-KNOWN-FLAGS-AND-BENCHMARKS",
        "CPU-CAP-004-UNKNOWN-FLAGS-PRESERVED-NOT-UNSUPPORTED",
        "CPU-CAP-005-CONTRADICTORY-AVX2-WITHOUT-AVX",
    ):
        case = by_id[case_id]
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


def test_negative_controls_catch_dependency_and_unknown_invariants() -> None:
    with_prereq = cpu_cap_mod.collect_capabilities("<host_info><p_features>avx avx2</p_features></host_info>")
    assert all(not f.contradictory for f in with_prereq.features)
    assert with_prereq.partial is False

    without_prereq = cpu_cap_mod.collect_capabilities("<host_info><p_features>avx2</p_features></host_info>")
    assert without_prereq.features[0].contradictory is True
    assert without_prereq.partial is True

    unknown_only = cpu_cap_mod.collect_capabilities("<host_info><p_features>future_ext_example</p_features></host_info>")
    assert unknown_only.features[0].known is False
    assert unknown_only.features[0].normalized is None
    assert unknown_only.features[0].contradictory is False
    assert unknown_only.unknown_flags == ("future_ext_example",)
    assert unknown_only.partial is True


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
