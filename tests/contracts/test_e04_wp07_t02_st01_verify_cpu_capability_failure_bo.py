"""Offline negative & boundary contract replay tests for UAD-E04-WP07-T02-ST01 (#394).

Replays every negative and boundary case in
``tests/fixtures/planning/e04/cpu-capability.json`` against the real BOINC CPU
capability collection contract module
(``collectors/boinc/cpu-capability-collection/cpu_capability.py``) and the
parent T02 contract suite
(``tests/contracts/test_e04_wp07_t02_cpu_capability.py``):
- Registers unique ``sys.modules`` keys (``uad_e04_wp07_t02_st01_*``) before
  ``exec_module`` and verifies no ``__init__.py`` exists in contract, fixture,
  or documentation directories.
- Enforces separate recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``, and
  ``not_a_live_pass=True``.
- Replays every negative and boundary case in both legacy T01 ``cases``
  (``unknown_flags``, ``contradictory_flags``, ``absent_flags``) and T02
  ``acceptance_cases`` (``CPU-CAP-004`` through ``CPU-CAP-013``), plus positive
  parity checks (``CPU-CAP-001`` through ``CPU-CAP-003``), under an offline
  guard blocking network sockets and subprocess execution.
- Verifies known, unknown (preserved as unknown, never unsupported),
  contradictory prerequisite chains (``avx2`` without ``avx``, ``avx512f``
  without ``avx2``), absent/whitespace ``p_features``, non-numeric benchmarks,
  privacy-gated identifier exclusion, missing ``<host_info>`` ``ValueError``,
  malformed XML ``ParseError``, unsupported platform/permission dispositions,
  three-collections isolation (``user_data`` vs catalogs), and
  ``schemas/observations/v1.json`` envelope compliance.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError, asdict, fields
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "cpu-capability.json"
CPU_CAPABILITY_PATH = (
    ROOT / "collectors" / "boinc" / "cpu-capability-collection" / "cpu_capability.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "cpu-capability-collection" / "test_boinc_cpu_capability.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp07_t02_cpu_capability.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "cpu-capability.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP07-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp07_t02_st01_"
CPU_CAP_MODULE_KEY = f"{MODULE_KEY_PREFIX}cpu_capability"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_cpu_capability"

LEGACY_POSITIVE_CASE_IDS = ("known_flags_with_benchmarks",)
LEGACY_BOUNDARY_AND_NEGATIVE_CASE_IDS = (
    "unknown_flags",
    "contradictory_flags",
    "absent_flags",
)

ACCEPTANCE_POSITIVE_CASE_IDS = (
    "CPU-CAP-001-KNOWN-FLAGS-AND-BENCHMARKS",
    "CPU-CAP-002-ARM-NEON-AND-CRYPTO-FULL-ENVELOPE",
    "CPU-CAP-003-FULL-X86-NORMALIZATION-CHAIN",
)
ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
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

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_client_or_cpu_benchmark_execution",
        "compute_participation_without_opt_in",
        "missing_host_info_element",
        "malformed_or_truncated_xml_reply",
        "unknown_cpu_feature_flags",
        "contradictory_cpu_feature_hierarchy",
        "privacy_gated_host_identifiers",
    }
)

FORBIDDEN_ACTIVE_MODULES_IN_CONTRACT = (
    "psutil",
    "cpuinfo",
    "pycpuinfo",
    "subprocess",
    "socket",
    "urllib",
    "http",
    "ctypes",
    "os",
    "platform",
)

FORBIDDEN_PROBER_SYS_MODULES = (
    "psutil",
    "cpuinfo",
    "pycpuinfo",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
ISO_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


CPU_CAP_MOD = _load_module(CPU_CAP_MODULE_KEY, CPU_CAPABILITY_PATH)
PARENT_T02_MOD = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block network connections and subprocess calls during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _legacy_boundary_and_negative_cases() -> list[dict[str, Any]]:
    return [
        c
        for c in FIXTURE["cases"]
        if c["case_id"] in LEGACY_BOUNDARY_AND_NEGATIVE_CASE_IDS
    ]


def _acceptance_negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        c
        for c in FIXTURE["acceptance_cases"]
        if c["classification"] in {"negative", "boundary"}
    ]


def _acceptance_positive_cases() -> list[dict[str, Any]]:
    return [
        c for c in FIXTURE["acceptance_cases"] if c["classification"] == "positive"
    ]


# ------------------------------------------------------------------ isolation & alignment


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert CPU_CAP_MODULE_KEY in sys.modules
    assert sys.modules[CPU_CAP_MODULE_KEY] is CPU_CAP_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02_MOD
    assert CPU_CAP_MODULE_KEY != PARENT_T02_MODULE_KEY
    assert Path(CPU_CAP_MOD.__file__).resolve() == CPU_CAPABILITY_PATH.resolve()
    assert Path(PARENT_T02_MOD.__file__).resolve() == PARENT_T02_PATH.resolve()
    assert PARENT_T02_MOD.cpu_cap_mod is not CPU_CAP_MOD

    for attr in (
        "CONTRACT_VERSION_STR",
        "FLOPS_UNIT",
        "IOPS_UNIT",
        "FEATURE_NORMALIZATION",
        "FLAG_DEPENDENCIES",
        "PRIVACY_GATED_FIELDS",
        "FeatureClaim",
        "BenchmarkScore",
        "CpuCapability",
        "collect_capabilities",
    ):
        assert hasattr(CPU_CAP_MOD, attr), f"missing contract attribute: {attr}"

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


def test_supporting_artifacts_and_st01_prompt_alignment() -> None:
    for path in (
        FIXTURE_PATH,
        CPU_CAPABILITY_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_PATH,
        DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E04-WP07-T02-ST01",
        "not a live pass",
        "known, unknown, contradictory and absent CPU flag cases",
        "cpu-capability",
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        assert token in prompt_text, token

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text, schema_name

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


# ------------------------------------------------------------------ metadata, hygiene & inventory


def test_fixture_metadata_preconditions_and_zero_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.cpu_capability.v1"
    assert fixture["contract_version"] == CPU_CAP_MOD.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP07-T02"
    assert fixture["issue"] == 361
    assert fixture["parent"] == {"id": "UAD-E04-WP07", "issue": 119, "spec_issue": 360}
    assert fixture["subtask"] == {"id": "UAD-E04-WP07-T02-ST01", "issue": 394}
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["flops_unit"] == CPU_CAP_MOD.FLOPS_UNIT == "flops"
    assert fixture["iops_unit"] == CPU_CAP_MOD.IOPS_UNIT == "iops"
    assert fixture["feature_normalization"] == CPU_CAP_MOD.FEATURE_NORMALIZATION
    assert fixture["flag_dependencies"] == CPU_CAP_MOD.FLAG_DEPENDENCIES
    assert set(fixture["privacy_gated_fields"]) == CPU_CAP_MOD.PRIVACY_GATED_FIELDS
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
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


def test_negative_and_boundary_case_inventory_and_unsupported_matrix() -> None:
    fixture = _load_fixture()

    legacy_ids = [c["case_id"] for c in fixture["cases"]]
    assert len(legacy_ids) == len(set(legacy_ids)) == 4
    assert (
        tuple(legacy_ids)
        == LEGACY_POSITIVE_CASE_IDS + LEGACY_BOUNDARY_AND_NEGATIVE_CASE_IDS
    )

    acc_cases = fixture["acceptance_cases"]
    acc_ids = [c["case_id"] for c in acc_cases]
    assert len(acc_ids) == len(set(acc_ids)) == 13
    assert (
        tuple(c["case_id"] for c in acc_cases if c["classification"] == "positive")
        == ACCEPTANCE_POSITIVE_CASE_IDS
    )
    assert (
        tuple(
            c["case_id"]
            for c in acc_cases
            if c["classification"] in {"negative", "boundary"}
        )
        == ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


# ------------------------------------------------------------------ replay legacy T01 negative & boundary cases


@pytest.mark.parametrize(
    "case",
    _legacy_boundary_and_negative_cases(),
    ids=[case["case_id"] for case in _legacy_boundary_and_negative_cases()],
)
def test_replay_legacy_t01_negative_and_boundary_cases(case: dict[str, Any]) -> None:
    cid = case["case_id"]
    case_copy = copy.deepcopy(case)
    expected = case["expected"]

    with _offline_guard():
        result = CPU_CAP_MOD.collect_capabilities(case_copy["host_info"])

    assert case_copy == case, cid
    assert isinstance(result, CPU_CAP_MOD.CpuCapability), cid
    assert result.workload_executed is False, cid
    assert [asdict(f) for f in result.features] == expected["features"], cid
    assert list(result.unknown_flags) == expected["unknown_flags"], cid
    assert result.partial is expected["partial"], cid
    assert result.benchmarks == (), cid


# ------------------------------------------------------------------ replay acceptance negative & boundary cases


@pytest.mark.parametrize(
    "case",
    _acceptance_negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _acceptance_negative_and_boundary_cases()],
)
def test_replay_acceptance_negative_and_boundary_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    preconditions = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    # Separate preconditions, input, expected_outcome, failure_state, and observed_outcome.
    for section in (preconditions, raw_input, expected, failure_state, observed):
        assert isinstance(section, dict), cid
    assert expected is not observed, cid
    assert set(expected) != set(observed), cid

    # Synthetic-only, offline verification, never a live pass.
    assert preconditions["synthetic_only"] is True, cid
    assert preconditions["live_operations"] is False, cid
    assert preconditions["benchmark_execution_triggered"] is False, cid
    assert preconditions["compute_opt_in_granted"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert expected["workload_executed"] is False, cid
    assert observed["workload_executed"] is False, cid

    input_copy = copy.deepcopy(raw_input)

    if cid == "CPU-CAP-011-MISSING-HOST-INFO-RAISES-VALUE-ERROR":
        with _offline_guard():
            with pytest.raises(ValueError) as exc_info:
                CPU_CAP_MOD.collect_capabilities(input_copy["host_info"])
        assert input_copy == raw_input
        assert expected["raised_error"] == observed["raised_error"] == "ValueError"
        assert expected["error_message_contains"] == observed["error_message_contains"]
        assert expected["error_message_contains"] in str(exc_info.value)
        assert expected["fabricated_claims"] is False and observed["fabricated_claims"] is False
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "missing_host_info_element"
        return

    if cid == "CPU-CAP-012-MALFORMED-XML-RAISES-PARSE-ERROR":
        with _offline_guard():
            with pytest.raises(ET.ParseError):
                CPU_CAP_MOD.collect_capabilities(input_copy["host_info"])
        assert input_copy == raw_input
        assert expected["raised_error"] == observed["raised_error"] == "ParseError"
        assert expected["fabricated_claims"] is False and observed["fabricated_claims"] is False
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "malformed_xml_reply"
        return

    with _offline_guard():
        result = CPU_CAP_MOD.collect_capabilities(input_copy["host_info"])

    assert input_copy == raw_input, cid
    assert isinstance(result, CPU_CAP_MOD.CpuCapability), cid
    assert all(isinstance(f, CPU_CAP_MOD.FeatureClaim) for f in result.features), cid
    assert all(isinstance(b, CPU_CAP_MOD.BenchmarkScore) for b in result.benchmarks), cid
    assert expected["raised_error"] is None and observed["raised_error"] is None, cid
    assert result.workload_executed is False, cid

    actual_features = [asdict(f) for f in result.features]
    actual_benchmarks = [asdict(b) for b in result.benchmarks]

    assert actual_features == expected["features"] == observed["features"], cid
    assert (
        list(result.unknown_flags)
        == expected["unknown_flags"]
        == observed["unknown_flags"]
    ), cid
    assert result.partial is expected["partial"] is observed["partial"], cid
    assert actual_benchmarks == expected["benchmarks"] == observed["benchmarks"], cid
    assert expected["hardware_tier_inferred"] is False, cid
    assert observed["hardware_tier_inferred"] is False, cid

    if cid == "CPU-CAP-004-UNKNOWN-FLAGS-PRESERVED-NOT-UNSUPPORTED":
        assert failure_state["failed"] is False
        assert failure_state["reason"] == "unknown_cpu_feature_flags_preserved"
        assert expected["treated_as_unsupported"] is False
        assert observed["treated_as_unsupported"] is False
        assert result.partial is True
        assert result.unknown_flags == ("foo123", "bar456")
        assert all(
            f.normalized is None and f.known is False and f.contradictory is False
            for f in result.features[1:]
        )
        assert raw_input["target_collection"] == "user_data"
        obs = raw_input["synthetic_observation"]
        assert obs["quality"]["state"] == "partial"

    elif cid == "CPU-CAP-005-CONTRADICTORY-AVX2-WITHOUT-AVX":
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "contradictory_flag_hierarchy_missing_avx"
        assert result.partial is True
        assert result.features[0].flag == "avx2"
        assert result.features[0].contradictory is True
        assert result.features[1].flag == "aes"
        assert result.features[1].contradictory is False
        assert raw_input["target_collection"] == "user_data"
        obs = raw_input["synthetic_observation"]
        assert obs["quality"]["state"] == "conflicting"

    elif cid == "CPU-CAP-006-CONTRADICTORY-AVX512F-WITHOUT-AVX2":
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "contradictory_flag_hierarchy_missing_avx2"
        assert result.partial is True
        assert [f.contradictory for f in result.features] == [False, False, True]

    elif cid == "CPU-CAP-007-ABSENT-P-FEATURES-ELEMENT":
        assert failure_state["failed"] is False
        assert failure_state["reason"] == "absent_p_features_no_claims_invented"
        assert expected["fabricated_claims"] is False and observed["fabricated_claims"] is False
        assert result.features == ()
        assert result.unknown_flags == ()
        assert result.partial is False

    elif cid == "CPU-CAP-008-EMPTY-WHITESPACE-P-FEATURES":
        assert failure_state["failed"] is False
        assert failure_state["reason"] == "empty_p_features_no_claims_invented"
        assert expected["fabricated_claims"] is False and observed["fabricated_claims"] is False
        assert result.features == ()
        assert result.unknown_flags == ()
        assert result.partial is False

    elif cid == "CPU-CAP-009-NON-NUMERIC-BENCHMARKS-NO-FABRICATION":
        assert failure_state["failed"] is False
        assert failure_state["reason"] == "non_numeric_benchmark_omitted_not_fabricated"
        assert expected["fabricated_claims"] is False and observed["fabricated_claims"] is False
        assert result.benchmarks == ()

    elif cid == "CPU-CAP-010-PRIVACY-GATED-IDENTIFIERS-EXCLUDED":
        assert failure_state["failed"] is False
        assert failure_state["reason"] == "privacy_gated_fields_stripped_before_catalog"
        assert expected["privacy_gated_fields_leaked"] is False
        assert observed["privacy_gated_fields_leaked"] is False
        serialized = json.dumps(asdict(result))
        for gated_key in CPU_CAP_MOD.PRIVACY_GATED_FIELDS:
            assert gated_key not in serialized
        for sentinel in (
            "example-synthetic-cpid-0001",
            "synthetic-host.example.invalid",
            "192.0.2.10",
            "synthetic-device-placeholder-001",
            "synthetic-serial-placeholder-001",
            "synthetic-tenant-placeholder-001",
            "00000000-0000-4000-8000-000000000999",
        ):
            assert sentinel not in serialized
        for model in (
            CPU_CAP_MOD.CpuCapability,
            CPU_CAP_MOD.FeatureClaim,
            CPU_CAP_MOD.BenchmarkScore,
        ):
            model_fields = {f.name for f in fields(model)}
            assert model_fields.isdisjoint(CPU_CAP_MOD.PRIVACY_GATED_FIELDS)

    elif cid == "CPU-CAP-013-MIXED-KNOWN-UNKNOWN-AND-CONTRADICTORY":
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "mixed_unknown_and_contradictory_flags"
        assert result.partial is True
        assert result.unknown_flags == ("future_ext_example",)
        assert [
            (f.flag, f.known, f.normalized, f.contradictory) for f in result.features
        ] == [
            ("sse2", True, "SSE2", False),
            ("avx2", True, "AVX2", True),
            ("avx512f", True, "AVX-512 Foundation", False),
            ("future_ext_example", False, None, False),
        ]


# ------------------------------------------------------------------ positive parity checks


@pytest.mark.parametrize(
    "case",
    _acceptance_positive_cases(),
    ids=[case["case_id"] for case in _acceptance_positive_cases()],
)
def test_replay_acceptance_positive_cases_preserve_offline_isolation(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    assert case["preconditions"]["synthetic_only"] is True, cid
    assert case["preconditions"]["live_operations"] is False, cid
    assert case["failure_state"]["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid

    with _offline_guard():
        result = CPU_CAP_MOD.collect_capabilities(case["input"]["host_info"])

    assert result.workload_executed is False, cid
    assert [asdict(f) for f in result.features] == expected["features"] == observed["features"], cid
    assert (
        list(result.unknown_flags)
        == expected["unknown_flags"]
        == observed["unknown_flags"]
    ), cid
    assert result.partial is expected["partial"] is observed["partial"], cid
    assert (
        [asdict(b) for b in result.benchmarks]
        == expected["benchmarks"]
        == observed["benchmarks"]
    ), cid
    for b in result.benchmarks:
        assert b.unverified is True, cid
        assert b.unit in (CPU_CAP_MOD.FLOPS_UNIT, CPU_CAP_MOD.IOPS_UNIT), cid


# ------------------------------------------------------------------ targeted boundary & negative edge matrix


@pytest.mark.parametrize(
    (
        "xml_payload",
        "expected_features",
        "expected_unknown_flags",
        "expected_partial",
        "expected_benchmarks",
    ),
    [
        (
            "<host_info><p_features>SSE2</p_features></host_info>",
            [
                {
                    "flag": "SSE2",
                    "normalized": None,
                    "known": False,
                    "contradictory": False,
                }
            ],
            ["SSE2"],
            True,
            [],
        ),
        (
            "<host_info><p_features>avx avx2 avx512f</p_features></host_info>",
            [
                {"flag": "avx", "normalized": "AVX", "known": True, "contradictory": False},
                {"flag": "avx2", "normalized": "AVX2", "known": True, "contradictory": False},
                {
                    "flag": "avx512f",
                    "normalized": "AVX-512 Foundation",
                    "known": True,
                    "contradictory": False,
                },
            ],
            [],
            False,
            [],
        ),
        (
            "<host_info><p_features>avx512f</p_features></host_info>",
            [
                {
                    "flag": "avx512f",
                    "normalized": "AVX-512 Foundation",
                    "known": True,
                    "contradictory": True,
                }
            ],
            [],
            True,
            [],
        ),
        (
            "<host_info><p_features>sse2</p_features><p_fpops>4200000000.0</p_fpops></host_info>",
            [{"flag": "sse2", "normalized": "SSE2", "known": True, "contradictory": False}],
            [],
            False,
            [{"value": 4200000000.0, "unit": "flops", "calculated_at": None, "unverified": True}],
        ),
        (
            "<host_info><p_features>sse2</p_features><p_fpops>   </p_fpops>"
            "<p_iops>1500000000.0</p_iops><p_calculated>1735689600.0</p_calculated></host_info>",
            [{"flag": "sse2", "normalized": "SSE2", "known": True, "contradictory": False}],
            [],
            False,
            [
                {
                    "value": 1500000000.0,
                    "unit": "iops",
                    "calculated_at": "1735689600.0",
                    "unverified": True,
                }
            ],
        ),
        (
            "<boinc_gui_rpc_reply><host_info><p_features/></host_info></boinc_gui_rpc_reply>\x03",
            [],
            [],
            False,
            [],
        ),
    ],
)
def test_targeted_cpu_flag_and_benchmark_boundary_matrix(
    xml_payload: str,
    expected_features: list[dict[str, Any]],
    expected_unknown_flags: list[str],
    expected_partial: bool,
    expected_benchmarks: list[dict[str, Any]],
) -> None:
    with _offline_guard():
        result = CPU_CAP_MOD.collect_capabilities(xml_payload)

    assert result.workload_executed is False
    assert [asdict(f) for f in result.features] == expected_features
    assert list(result.unknown_flags) == expected_unknown_flags
    assert result.partial is expected_partial
    assert [asdict(b) for b in result.benchmarks] == expected_benchmarks


@pytest.mark.parametrize(
    ("bad_xml", "exc_type"),
    [
        ("", ET.ParseError),
        ("   \x03", ET.ParseError),
        ("not xml", ET.ParseError),
        ("<host_info><p_features>sse2 avx", ET.ParseError),
        ("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>", ValueError),
        ("<boinc_gui_rpc_reply><other/></boinc_gui_rpc_reply>", ValueError),
        ("<other_root><p_features>sse2</p_features></other_root>", ValueError),
    ],
)
def test_negative_malformed_or_missing_host_info_always_fail_closed(
    bad_xml: str,
    exc_type: type[Exception],
) -> None:
    with _offline_guard():
        with pytest.raises(exc_type):
            CPU_CAP_MOD.collect_capabilities(bad_xml)


def test_dataclasses_immutable_and_no_cpu_probing_modules_loaded() -> None:
    with _offline_guard():
        result = CPU_CAP_MOD.collect_capabilities(
            "<host_info><p_features>sse2</p_features>"
            "<p_fpops>5200000000.0</p_fpops><p_calculated>1735689600.0</p_calculated></host_info>"
        )

    with pytest.raises(FrozenInstanceError):
        result.workload_executed = True  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.features[0].normalized = "Mutated"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.benchmarks[0].unverified = False  # type: ignore[misc]

    for mod_name in FORBIDDEN_ACTIVE_MODULES_IN_CONTRACT:
        assert mod_name not in vars(CPU_CAP_MOD), mod_name
    for mod_name in FORBIDDEN_PROBER_SYS_MODULES:
        assert mod_name not in sys.modules, mod_name


def test_synthetic_observations_strictly_satisfy_v1_schema_and_three_collections() -> None:
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    quality_schema = obs_schema["properties"]["quality"]
    allowed_quality_keys = set(quality_schema["properties"].keys())
    allowed_quality_states = set(quality_schema["properties"]["state"]["enum"])

    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    for case_id in (
        "CPU-CAP-001-KNOWN-FLAGS-AND-BENCHMARKS",
        "CPU-CAP-004-UNKNOWN-FLAGS-PRESERVED-NOT-UNSUPPORTED",
        "CPU-CAP-005-CONTRADICTORY-AVX2-WITHOUT-AVX",
    ):
        case = cases_by_id[case_id]
        assert case["input"]["target_collection"] == "user_data", case_id
        obs = case["input"]["synthetic_observation"]
        assert required_fields <= set(obs.keys()), case_id
        assert set(obs.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), (case_id, uuid_field)
        for ts_field in ("observed_at", "ingested_at"):
            assert ISO_DATETIME_RE.fullmatch(obs[ts_field]), (case_id, ts_field)
        assert obs["schema_version"] == "1.0.0", case_id
        assert isinstance(obs["source_record_id"], str) and 1 <= len(obs["source_record_id"]) <= 256
        assert isinstance(obs["collector_version"], str) and len(obs["collector_version"]) >= 1
        assert obs["catalog_id"] is None, case_id
        assert obs["match_confidence"] is None, case_id
        assert set(obs["quality"].keys()) <= allowed_quality_keys, case_id
        assert obs["quality"]["state"] in allowed_quality_states, case_id
        assert all(isinstance(r, str) and len(r) >= 1 for r in obs["quality"]["reasons"]), case_id
