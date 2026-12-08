"""Offline negative & boundary contract replay tests for UAD-E04-WP06-T02-ST01 (#393).

Replays every negative and boundary case in
``tests/fixtures/planning/e04/gpu.json`` against the real BOINC GPU discovery
contract module (``collectors/boinc/gpu-discovery/gpu_discovery.py``) and the
parent T02 contract suite (``tests/contracts/test_e04_wp06_t02_gpu.py``):
- Registers unique ``sys.modules`` keys (``uad_e04_wp06_t02_st01_*``) before
  ``exec_module`` and verifies no ``__init__.py`` exists in contract/fixture
  directories.
- Enforces separate recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``, and
  ``not_a_live_pass=True``.
- Replays every negative and boundary case in both ``cases``
  (``driver_hidden_accelerator``, ``absent_coprocs``, ``unparseable_count``)
  and ``acceptance_cases`` (``GPU-005`` through ``GPU-012``), plus positive
  multi-GPU and mixed-vendor parity checks (``two_same_model_gpus``,
  ``mixed_vendor``, ``GPU-001`` through ``GPU-004``) under an offline guard
  blocking sockets and subprocesses.
- Verifies unsupported platform/permission dispositions, zero workload
  execution, zero fabricated claims, privacy-gated field non-leakage,
  PostgreSQL three-collection boundaries (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), and ``schemas/observations/v1.json``
  envelope compliance.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "gpu.json"
GPU_DISCOVERY_PATH = (
    ROOT / "collectors" / "boinc" / "gpu-discovery" / "gpu_discovery.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "gpu-discovery" / "test_boinc_gpu_discovery.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp06_t02_gpu.py"
GPU_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "gpu.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP06-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp06_t02_st01_"
GPU_MODULE_KEY = f"{MODULE_KEY_PREFIX}gpu_discovery"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_gpu"

LEGACY_BOUNDARY_CASE_IDS = (
    "driver_hidden_accelerator",
    "absent_coprocs",
    "unparseable_count",
)
LEGACY_POSITIVE_CASE_IDS = (
    "nvidia_cuda_single",
    "two_same_model_gpus",
    "mixed_vendor",
    "intel_gpu",
)

ACCEPTANCE_POSITIVE_CASE_IDS = (
    "GPU-001-NVIDIA-CUDA-SINGLE",
    "GPU-002-TWO-SAME-MODEL-GPUS-ORDINAL",
    "GPU-003-MIXED-VENDOR-CUDA-AND-ATI",
    "GPU-004-INTEL-AND-APPLE-ENVELOPE-ETX",
)
ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "GPU-005-DRIVER-HIDDEN-UNMAPPED-ACCELERATOR",
    "GPU-006-ABSENT-AND-EMPTY-COPROCS-UNKNOWN",
    "GPU-007-UNPARSEABLE-COUNT-PARTIAL",
    "GPU-008-UNPARSEABLE-VRAM-PARTIAL",
    "GPU-009-ZERO-COUNT-BOUNDARY",
    "GPU-010-PRIVACY-GATED-FIELDS-NO-LEAK",
    "GPU-011-MISSING-HOST-INFO-REFUSED",
    "GPU-012-MALFORMED-XML-NO-FABRICATION",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "driver_hidden_or_unmapped_accelerator",
        "absent_or_empty_coprocs",
        "unparseable_count",
        "unparseable_available_ram",
        "missing_host_info_element",
        "malformed_xml_payload",
        "privacy_gated_identifiers_present",
        "live_host_execution",
    }
)

FORBIDDEN_GPU_PROBE_MODULES = (
    "pycuda",
    "cuda",
    "cupy",
    "pyopencl",
    "torch",
    "pynvml",
    "nvidia_smi",
    "amdsmi",
    "rocm_smi",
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
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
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


GPU_MOD = _load_module(GPU_MODULE_KEY, GPU_DISCOVERY_PATH)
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


def _legacy_boundary_cases() -> list[dict[str, Any]]:
    return [c for c in FIXTURE["cases"] if c["case_id"] in LEGACY_BOUNDARY_CASE_IDS]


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
    assert GPU_MODULE_KEY in sys.modules
    assert sys.modules[GPU_MODULE_KEY] is GPU_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02_MOD
    assert PARENT_T02_MOD._GPU_MOD is not GPU_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_artifacts_and_prompt_requirements_align() -> None:
    for path in (
        FIXTURE_PATH,
        GPU_DISCOVERY_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_PATH,
        GPU_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E04-WP06-T02-ST01" in prompt_text
    assert "not a live pass" in prompt_text
    assert "two same-model GPUs" in prompt_text
    assert "mixed vendor" in prompt_text
    assert "driver-hidden accelerator" in prompt_text

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    doc_text = GPU_DOC_PATH.read_text(encoding="utf-8")
    for tag, (vendor, backend) in GPU_MOD.BACKEND_MAP.items():
        assert tag in doc_text
        assert vendor in doc_text
        assert backend in doc_text


# ------------------------------------------------------------------ metadata, hygiene & inventory


def test_fixture_metadata_preconditions_and_zero_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == GPU_MOD.CONTRACT_VERSION_STR == "1.0.0"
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
    assert fixture["vram_unit"] == GPU_MOD.VRAM_UNIT == "bytes"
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
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["privacy_gated_fields_excluded_from_catalog"] is True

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
    assert len(legacy_ids) == len(set(legacy_ids)) == 7
    assert tuple(legacy_ids) == LEGACY_POSITIVE_CASE_IDS + LEGACY_BOUNDARY_CASE_IDS

    acc_cases = fixture["acceptance_cases"]
    acc_ids = [c["case_id"] for c in acc_cases]
    assert len(acc_ids) == len(set(acc_ids)) == 12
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


# ------------------------------------------------------------------ replay legacy T01 boundary cases


@pytest.mark.parametrize(
    "case",
    _legacy_boundary_cases(),
    ids=[case["case_id"] for case in _legacy_boundary_cases()],
)
def test_replay_legacy_t01_boundary_cases(case: dict[str, Any]) -> None:
    cid = case["case_id"]
    case_copy = copy.deepcopy(case)
    expected = case["expected"]

    with _offline_guard():
        result = GPU_MOD.discover_gpus(case_copy["host_info"])

    assert case_copy == case, cid
    assert isinstance(result, GPU_MOD.GpuDiscovery), cid
    assert result.workload_executed is False, cid
    assert len(result.claims) == expected["claim_count"], cid
    assert result.unknown is expected["unknown"], cid
    assert result.partial is expected["partial"], cid
    assert [c.vendor for c in result.claims] == expected["vendors"], cid
    assert [c.backend for c in result.claims] == expected["backends"], cid
    assert [c.available_ram_bytes for c in result.claims] == expected["vram_bytes"], cid
    assert [c.unmapped for c in result.claims] == expected["unmapped"], cid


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

    # Separate input, expected_outcome, failure_state, and observed_outcome records.
    for section in (preconditions, raw_input, expected, failure_state, observed):
        assert isinstance(section, dict), cid
    assert expected is not observed, cid
    assert set(expected) != set(observed), cid

    # Synthetic-only, offline verification, never a live pass.
    assert preconditions["synthetic_only"] is True, cid
    assert preconditions["live_operations"] is False, cid
    assert preconditions["gpu_probing_allowed"] is False, cid
    assert preconditions["compute_opt_in_granted"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert expected["workload_executed"] is False, cid
    assert observed["workload_executed"] is False, cid
    assert raw_input["target_collection"] == "user_data", cid

    input_copy = copy.deepcopy(raw_input)

    if cid == "GPU-011-MISSING-HOST-INFO-REFUSED":
        with _offline_guard():
            with pytest.raises(ValueError) as exc_info:
                GPU_MOD.discover_gpus(input_copy["host_info"])
        assert input_copy == raw_input
        assert expected["raises"] == observed["raises"] == "ValueError"
        assert expected["error_substring"] in str(exc_info.value)
        assert expected["claims_fabricated"] == observed["claims_fabricated"] == 0
        assert failure_state["failed"] is True
        assert failure_state["disposition"] == "raise_value_error"
        assert failure_state["reason"] == "missing_host_info_element"
        return

    if cid == "GPU-012-MALFORMED-XML-NO-FABRICATION":
        with _offline_guard():
            with pytest.raises(ET.ParseError):
                GPU_MOD.discover_gpus(input_copy["host_info"])
        assert input_copy == raw_input
        assert expected["raises"] == observed["raises"] == "ParseError"
        assert expected["xml_rejected"] is True and observed["xml_rejected"] is True
        assert expected["runtime_crashed"] is False and observed["runtime_crashed"] is False
        assert expected["claims_fabricated"] == observed["claims_fabricated"] == 0
        assert failure_state["failed"] is True
        assert failure_state["disposition"] == "parse_error_partial_quality_no_fabrication"
        assert failure_state["reason"] == "malformed_xml_payload"
        obs = raw_input["synthetic_observation"]
        assert obs["quality"]["state"] == expected["quality_state"] == observed["quality_state"]
        assert obs["normalized_value"]["claims"] == []
        assert obs["normalized_value"]["unverified_fields"] == ["coprocs"]
        return

    with _offline_guard():
        result = GPU_MOD.discover_gpus(input_copy["host_info"])

    assert input_copy == raw_input, cid
    assert isinstance(result, GPU_MOD.GpuDiscovery), cid
    assert all(isinstance(c, GPU_MOD.GpuClaim) for c in result.claims), cid
    assert result.workload_executed is False, cid
    assert len(result.claims) == expected["claim_count"] == observed["claim_count"], cid
    assert result.unknown is expected["unknown"] is observed["unknown"], cid
    assert result.partial is expected["partial"] is observed["partial"], cid
    assert [c.vendor for c in result.claims] == expected["vendors"] == observed["vendors"], cid
    assert [c.backend for c in result.claims] == expected["backends"] == observed["backends"], cid
    assert [c.ordinal for c in result.claims] == expected["ordinals"] == observed["ordinals"], cid
    assert [c.count for c in result.claims] == expected["counts"], cid
    assert [c.name for c in result.claims] == expected["names"], cid
    assert (
        [c.available_ram_bytes for c in result.claims]
        == expected["vram_bytes"]
        == observed["vram_bytes"]
    ), cid
    assert [c.opencl_device_version for c in result.claims] == expected["opencl_versions"], cid
    assert [c.source_tag for c in result.claims] == expected["source_tags"], cid
    assert [c.unmapped for c in result.claims] == expected["unmapped"] == observed["unmapped"], cid

    if cid == "GPU-005-DRIVER-HIDDEN-UNMAPPED-ACCELERATOR":
        assert failure_state["failed"] is False
        assert failure_state["disposition"] == "preserve_unmapped_claim"
        assert failure_state["reason"] == "unmapped_coproc_tag"
        claim = result.claims[0]
        assert claim.unmapped is True
        assert claim.vendor is None and claim.backend is None
        assert claim.available_ram_bytes is None
        obs = raw_input["synthetic_observation"]
        assert obs["quality"]["state"] == "partial"
        assert obs["normalized_value"]["unverified_fields"] == [
            "vendor",
            "backend",
            "available_ram_bytes",
        ]

    elif cid == "GPU-006-ABSENT-AND-EMPTY-COPROCS-UNKNOWN":
        assert failure_state["failed"] is False
        assert failure_state["disposition"] == "unknown_never_no_gpu"
        assert failure_state["reason"] == "missing_or_empty_coprocs"
        with _offline_guard():
            empty_result = GPU_MOD.discover_gpus(input_copy["empty_coprocs_host_info"])
        assert empty_result.unknown is True
        assert empty_result.partial is False
        assert empty_result.claims == ()
        assert empty_result.workload_executed is False

    elif cid == "GPU-007-UNPARSEABLE-COUNT-PARTIAL":
        assert failure_state["failed"] is False
        assert failure_state["disposition"] == "partial_single_claim_null_count"
        assert failure_state["reason"] == "unparseable_count"
        assert result.partial is True
        assert result.claims[0].count is None
        assert result.claims[0].ordinal == 0

    elif cid == "GPU-008-UNPARSEABLE-VRAM-PARTIAL":
        assert failure_state["failed"] is False
        assert failure_state["disposition"] == "partial_null_vram_bytes"
        assert failure_state["reason"] == "unparseable_available_ram"
        assert result.partial is True
        assert result.claims[0].available_ram_bytes is None
        assert result.claims[0].available_ram_bytes != 0

    elif cid == "GPU-009-ZERO-COUNT-BOUNDARY":
        assert failure_state["failed"] is False
        assert failure_state["disposition"] == "preserve_single_zero_count_claim"
        assert failure_state["reason"] == "zero_count_reported"
        assert len(result.claims) == 1
        assert result.claims[0].count == 0
        assert result.claims[0].ordinal == 0

    elif cid == "GPU-010-PRIVACY-GATED-FIELDS-NO-LEAK":
        assert failure_state["failed"] is False
        assert failure_state["disposition"] == "excluded_from_gpu_claims_and_hardware_catalog"
        assert failure_state["reason"] == "privacy_gated_fields_stripped"
        assert expected["privacy_gated_fields_leaked"] == []
        assert observed["privacy_gated_fields_leaked"] == []
        claim_fields = {f.name for f in fields(GPU_MOD.GpuClaim)}
        discovery_fields = {f.name for f in fields(GPU_MOD.GpuDiscovery)}
        assert claim_fields.isdisjoint(GPU_MOD.PRIVACY_GATED_FIELDS)
        assert discovery_fields.isdisjoint(GPU_MOD.PRIVACY_GATED_FIELDS)
        serialized = json.dumps(asdict(result))
        for gated_key in GPU_MOD.PRIVACY_GATED_FIELDS:
            assert gated_key not in serialized
        for sentinel in (
            "synthetic-cpid-placeholder",
            "synthetic-host.example.invalid",
            "192.0.2.10",
            "synthetic-device-placeholder",
            "synthetic-serial-placeholder",
            "synthetic-tenant-placeholder",
            "00000000-0000-4000-8000-000000000010",
            "synthetic-gpu-device-placeholder",
            "synthetic-gpu-serial-placeholder",
            "synthetic-gpu-tenant-placeholder",
            "00000000-0000-4000-8000-000000000099",
        ):
            assert sentinel not in serialized


# ------------------------------------------------------------------ positive & required scenario parity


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
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert case["failure_state"]["not_a_live_pass"] is True, cid

    with _offline_guard():
        result = GPU_MOD.discover_gpus(case["input"]["host_info"])

    assert result.workload_executed is False, cid
    assert len(result.claims) == expected["claim_count"] == observed["claim_count"], cid
    assert result.unknown is expected["unknown"] is observed["unknown"], cid
    assert result.partial is expected["partial"] is observed["partial"], cid
    assert [c.vendor for c in result.claims] == expected["vendors"] == observed["vendors"], cid
    assert [c.backend for c in result.claims] == expected["backends"] == observed["backends"], cid
    assert [c.ordinal for c in result.claims] == expected["ordinals"] == observed["ordinals"], cid
    assert (
        [c.available_ram_bytes for c in result.claims]
        == expected["vram_bytes"]
        == observed["vram_bytes"]
    ), cid
    assert [c.unmapped for c in result.claims] == expected["unmapped"] == observed["unmapped"], cid


def test_required_scenarios_two_same_model_mixed_vendor_and_driver_hidden() -> None:
    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}

    # 1. Two same-model GPUs distinguished by ordinal, never merged.
    same_model_case = cases_by_id["GPU-002-TWO-SAME-MODEL-GPUS-ORDINAL"]
    with _offline_guard():
        same_model = GPU_MOD.discover_gpus(same_model_case["input"]["host_info"])
    assert len(same_model.claims) == 2
    assert [c.ordinal for c in same_model.claims] == [0, 1]
    assert same_model.claims[0].name == same_model.claims[1].name
    assert same_model.claims[0] != same_model.claims[1]

    # 2. Mixed vendor (NVIDIA CUDA + AMD CAL/OpenCL) with per-type ordinals.
    mixed_case = cases_by_id["GPU-003-MIXED-VENDOR-CUDA-AND-ATI"]
    with _offline_guard():
        mixed = GPU_MOD.discover_gpus(mixed_case["input"]["host_info"])
    assert [(c.vendor, c.backend, c.ordinal) for c in mixed.claims] == [
        ("NVIDIA", "CUDA", 0),
        ("AMD", "CAL/OpenCL", 0),
    ]

    # 3. Driver-hidden accelerator preserved as unmapped, never assumed absent.
    hidden_case = cases_by_id["GPU-005-DRIVER-HIDDEN-UNMAPPED-ACCELERATOR"]
    with _offline_guard():
        hidden = GPU_MOD.discover_gpus(hidden_case["input"]["host_info"])
    assert len(hidden.claims) == 1
    assert hidden.unknown is False
    assert hidden.claims[0].vendor is None
    assert hidden.claims[0].backend is None
    assert hidden.claims[0].unmapped is True
    assert hidden.claims[0].source_tag == "coproc_hidden_accel"


# ------------------------------------------------------------------ targeted boundary & negative edge matrix


def test_combined_two_same_model_mixed_vendor_and_driver_hidden_host() -> None:
    xml_payload = (
        "<boinc_gui_rpc_reply>\n"
        "<host_info><coprocs>"
        "<coproc_cuda><count>2</count><name>Synthetic CUDA Model X</name>"
        "<available_ram>10485760000</available_ram></coproc_cuda>"
        "<coproc_ati><count>2</count><name>Synthetic AMD B</name>"
        "<available_ram>8589934592</available_ram></coproc_ati>"
        "<coproc_hidden_accel><count>1</count>"
        "<name>Synthetic Driver-Hidden Accelerator</name></coproc_hidden_accel>"
        "</coprocs></host_info>\n"
        "</boinc_gui_rpc_reply>\x03"
    )
    with _offline_guard():
        result = GPU_MOD.discover_gpus(xml_payload)

    assert result.unknown is False
    assert result.partial is False
    assert result.workload_executed is False
    assert [(c.vendor, c.backend, c.ordinal, c.unmapped) for c in result.claims] == [
        ("NVIDIA", "CUDA", 0, False),
        ("NVIDIA", "CUDA", 1, False),
        ("AMD", "CAL/OpenCL", 0, False),
        ("AMD", "CAL/OpenCL", 1, False),
        (None, None, 0, True),
    ]


@pytest.mark.parametrize(
    ("xml_payload", "expected_partial", "expected_count", "expected_ram", "expected_name"),
    [
        (
            "<host_info><coprocs><coproc_cuda><count>-1</count>"
            "<name>Synthetic Negative Count</name>"
            "<available_ram>10485760000</available_ram></coproc_cuda></coprocs></host_info>",
            False,
            -1,
            10485760000,
            "Synthetic Negative Count",
        ),
        (
            "<host_info><coprocs><coproc_cuda><count>   </count>"
            "<name>   </name>"
            "<available_ram>   </available_ram></coproc_cuda></coprocs></host_info>",
            False,
            None,
            None,
            None,
        ),
        (
            "<host_info><coprocs><coproc_cuda><count>1.5</count>"
            "<name>Synthetic Float Count</name>"
            "<available_ram>10.5</available_ram></coproc_cuda></coprocs></host_info>",
            True,
            None,
            None,
            "Synthetic Float Count",
        ),
    ],
)
def test_boundary_count_ram_and_whitespace_fields_do_not_crash(
    xml_payload: str,
    expected_partial: bool,
    expected_count: int | None,
    expected_ram: int | None,
    expected_name: str | None,
) -> None:
    with _offline_guard():
        result = GPU_MOD.discover_gpus(xml_payload)

    assert result.unknown is False
    assert result.partial is expected_partial
    assert result.workload_executed is False
    assert len(result.claims) == 1
    claim = result.claims[0]
    assert claim.ordinal == 0
    assert claim.count == expected_count
    assert claim.available_ram_bytes == expected_ram
    assert claim.name == expected_name


@pytest.mark.parametrize(
    ("bad_xml", "exc_type"),
    [
        ("", ET.ParseError),
        ("   \x03", ET.ParseError),
        ("<host_info><coprocs><coproc_cuda>", ET.ParseError),
        ("<boinc_gui_rpc_reply><other/></boinc_gui_rpc_reply>", ValueError),
        ("<other_root><coprocs/></other_root>", ValueError),
    ],
)
def test_negative_malformed_or_missing_host_info_always_fail_closed(
    bad_xml: str,
    exc_type: type[Exception],
) -> None:
    with _offline_guard():
        with pytest.raises(exc_type):
            GPU_MOD.discover_gpus(bad_xml)


def test_gpu_claim_and_discovery_are_immutable_and_no_probe_modules_loaded() -> None:
    with _offline_guard():
        result = GPU_MOD.discover_gpus(
            "<host_info><coprocs><coproc_cuda><count>1</count>"
            "<name>Synthetic CUDA Model X</name>"
            "<available_ram>10485760000</available_ram></coproc_cuda></coprocs></host_info>"
        )

    with pytest.raises(FrozenInstanceError):
        result.workload_executed = True  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.claims[0].vendor = "Mutated"  # type: ignore[misc]

    for mod_name in FORBIDDEN_GPU_PROBE_MODULES:
        assert mod_name not in vars(GPU_MOD)
        assert mod_name not in sys.modules


def test_synthetic_observations_strictly_satisfy_v1_schema_and_three_collections() -> None:
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    quality_schema = obs_schema["properties"]["quality"]
    allowed_quality_keys = set(quality_schema["properties"].keys())
    allowed_quality_states = set(quality_schema["properties"]["state"]["enum"])

    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    for case_id in (
        "GPU-001-NVIDIA-CUDA-SINGLE",
        "GPU-005-DRIVER-HIDDEN-UNMAPPED-ACCELERATOR",
        "GPU-012-MALFORMED-XML-NO-FABRICATION",
    ):
        case = cases_by_id[case_id]
        assert case["input"]["target_collection"] == "user_data"
        obs = case["input"]["synthetic_observation"]
        assert required_fields <= set(obs.keys()), case_id
        assert set(obs.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), (case_id, uuid_field)
        for ts_field in ("observed_at", "ingested_at"):
            assert ISO_DATETIME_RE.fullmatch(obs[ts_field]), (case_id, ts_field)
        assert obs["schema_version"] == "1.0.0"
        assert isinstance(obs["source_record_id"], str) and 1 <= len(obs["source_record_id"]) <= 256
        assert isinstance(obs["collector_version"], str) and len(obs["collector_version"]) >= 1
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert set(obs["quality"].keys()) <= allowed_quality_keys
        assert obs["quality"]["state"] in allowed_quality_states
        assert all(isinstance(r, str) and len(r) >= 1 for r in obs["quality"]["reasons"])
