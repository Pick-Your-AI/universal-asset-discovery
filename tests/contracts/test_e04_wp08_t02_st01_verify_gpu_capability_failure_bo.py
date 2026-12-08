"""Offline negative & boundary contract replay tests for UAD-E04-WP08-T02-ST01 (#395).

Replays every negative and boundary case in
``tests/fixtures/planning/e04/gpu-capability.json`` against the real BOINC GPU
capability collection module
(``collectors/boinc/gpu-capability-collection/gpu_capability.py``) and parent
T02 contract module (``tests/contracts/test_e04_wp08_t02_gpu_capability.py``):
- Registers unique ``sys.modules`` keys (``uad_e04_wp08_t02_st01_*``) before
  ``exec_module`` and verifies no ``__init__.py`` exists in contract/fixture
  directories.
- Enforces separate recording and verification of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``not_a_live_pass=True``, and ``workload_executed=False``.
- Replays every negative and boundary case in both legacy ``cases``
  (``absent_coprocs``, ``partial_unparseable_vram``) and ``acceptance_cases``
  (``GPU-003`` through ``GPU-013``), plus positive controls (``GPU-001``,
  ``GPU-002``), under an offline guard blocking sockets and subprocesses.
- Validates malformed VRAM (non-numeric, float/unit-suffixed, negative counts),
  missing backend/runtime attributes (unmapped tag and omitted ``type``),
  duplicate provider claims preserved uncollapsed, privacy-gated field
  exclusion, missing ``<host_info>`` / malformed XML fail-closed errors,
  unsupported platform/permission dispositions, PostgreSQL three-collection
  isolation (``user_data`` vs catalogs), and ``schemas/observations/v1.json``
  envelope compliance.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

from collections import Counter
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "gpu-capability.json"
GPU_CAPABILITY_PATH = (
    ROOT / "collectors" / "boinc" / "gpu-capability-collection" / "gpu_capability.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "gpu-capability-collection" / "test_boinc_gpu_capability.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp08_t02_gpu_capability.py"
GPU_CAPABILITY_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "gpu-capability.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP08-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp08_t02_st01_"
GPU_CAP_MODULE_KEY = f"{MODULE_KEY_PREFIX}gpu_capability"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_gpu_capability"

LEGACY_POSITIVE_CASE_IDS = (
    "nvidia_cuda",
    "amd_opencl",
    "amd_hip",
    "apple_metal",
)
LEGACY_BOUNDARY_CASE_IDS = (
    "absent_coprocs",
    "partial_unparseable_vram",
)

ACCEPTANCE_POSITIVE_CASE_IDS = (
    "GPU-001-POSITIVE-NVIDIA-CUDA-FULL-ENVELOPE",
    "GPU-002-POSITIVE-HETEROGENEOUS-BACKENDS-PRECISION",
)
ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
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

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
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
)

REQUIRED_FOCUS_AREAS = frozenset(
    {"malformed_vram", "missing_backend", "duplicate_provider_claims"}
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
        "serial_number",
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


GPU_CAP_MOD = _load_module(GPU_CAP_MODULE_KEY, GPU_CAPABILITY_PATH)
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


def _validate_vram_result(result: Any) -> tuple[bool, str | None]:
    """Detect unparseable (partial) or negative VRAM counts in collected claims."""
    if result.partial:
        return True, "unparseable_vram_partial"
    for claim in result.claims:
        if (claim.available_vram_bytes is not None and claim.available_vram_bytes < 0) or (
            claim.total_vram_bytes is not None and claim.total_vram_bytes < 0
        ):
            return True, "negative_vram_bytes"
    return False, None


def _detect_missing_backend_or_runtime(result: Any) -> tuple[bool, bool]:
    """Return (missing_backend, missing_runtime) across collected claims."""
    missing_backend = any(c.backend is None or c.unmapped for c in result.claims)
    missing_runtime = any(c.runtime is None for c in result.claims)
    return missing_backend, missing_runtime


def _detect_duplicate_provider_claims(result: Any) -> list[str]:
    """Return sorted '<vendor>:<backend>' keys appearing more than once."""
    counts: Counter[str] = Counter()
    for claim in result.claims:
        mapping = GPU_CAP_MOD.BACKEND_MAP.get(claim.source_tag)
        if mapping is None:
            continue
        vendor, backend = mapping
        counts[f"{vendor}:{backend}"] += 1
    return sorted(provider for provider, count in counts.items() if count > 1)


def _legacy_boundary_cases() -> list[dict[str, Any]]:
    return [c for c in FIXTURE["cases"] if c["case_id"] in LEGACY_BOUNDARY_CASE_IDS]


def _acceptance_negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        c
        for c in FIXTURE["acceptance_cases"]
        if c["classification"] in {"negative", "boundary"}
    ]


def _acceptance_positive_cases() -> list[dict[str, Any]]:
    return [c for c in FIXTURE["acceptance_cases"] if c["classification"] == "positive"]


def _assert_outcome_block_matches(
    result: Any,
    outcome: dict[str, Any],
    case_id: str,
    label: str,
) -> None:
    """Assert replayed GpuCapability & validators match a fixture outcome block."""
    ctx = f"{case_id} ({label})"
    assert len(result.claims) == outcome["claim_count"], ctx
    assert result.workload_executed is outcome["workload_executed"] is False, ctx
    if "unknown" in outcome:
        assert result.unknown is outcome["unknown"], ctx
    if "partial" in outcome:
        assert result.partial is outcome["partial"], ctx
    if "backends" in outcome:
        assert [c.backend for c in result.claims] == outcome["backends"], ctx
    if "runtimes" in outcome:
        assert [c.runtime for c in result.claims] == outcome["runtimes"], ctx
    if "opencl_versions" in outcome:
        assert [c.opencl_version for c in result.claims] == outcome["opencl_versions"], ctx
    if "available_vram_bytes" in outcome:
        assert [c.available_vram_bytes for c in result.claims] == outcome["available_vram_bytes"], ctx
        for val in outcome["available_vram_bytes"]:
            if val is not None:
                assert type(val) is int, ctx
    if "total_vram_bytes" in outcome:
        assert [c.total_vram_bytes for c in result.claims] == outcome["total_vram_bytes"], ctx
        for val in outcome["total_vram_bytes"]:
            if val is not None:
                assert type(val) is int, ctx
    if "unverified" in outcome:
        assert [c.unverified for c in result.claims] == outcome["unverified"], ctx
    if "unmapped" in outcome:
        assert [c.unmapped for c in result.claims] == outcome["unmapped"], ctx
    if "source_tags" in outcome:
        assert [c.source_tag for c in result.claims] == outcome["source_tags"], ctx

    malformed_vram, _ = _validate_vram_result(result)
    if "malformed_vram_detected" in outcome:
        assert malformed_vram is outcome["malformed_vram_detected"], ctx

    missing_backend, missing_runtime = _detect_missing_backend_or_runtime(result)
    if "missing_backend_detected" in outcome:
        assert missing_backend is outcome["missing_backend_detected"], ctx
    if "missing_runtime_detected" in outcome:
        assert missing_runtime is outcome["missing_runtime_detected"], ctx

    duplicate_providers = _detect_duplicate_provider_claims(result)
    if "duplicate_provider_detected" in outcome:
        assert bool(duplicate_providers) is outcome["duplicate_provider_detected"], ctx
    if "duplicate_providers" in outcome:
        assert duplicate_providers == outcome["duplicate_providers"], ctx


# ------------------------------------------------------------------ isolation & alignment


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert GPU_CAP_MODULE_KEY.startswith(MODULE_KEY_PREFIX)
    assert PARENT_T02_MODULE_KEY.startswith(MODULE_KEY_PREFIX)
    assert GPU_CAP_MODULE_KEY != PARENT_T02_MODULE_KEY
    assert GPU_CAP_MODULE_KEY in sys.modules
    assert sys.modules[GPU_CAP_MODULE_KEY] is GPU_CAP_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02_MOD
    assert PARENT_T02_MOD._GPU_MOD is not GPU_CAP_MOD
    assert Path(GPU_CAP_MOD.__file__).resolve() == GPU_CAPABILITY_PATH.resolve()
    assert Path(PARENT_T02_MOD.__file__).resolve() == PARENT_T02_PATH.resolve()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_artifacts_and_prompt_requirements_align() -> None:
    for path in (
        FIXTURE_PATH,
        GPU_CAPABILITY_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_PATH,
        GPU_CAPABILITY_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for marker in (
        "UAD-E04-WP08-T02-ST01",
        "not a live pass",
        "malformed VRAM",
        "missing backend",
        "duplicate provider claims",
        "tests/fixtures/planning/e04/gpu-capability.json",
    ):
        assert marker in prompt_text, marker

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text, schema_name

    doc_text = GPU_CAPABILITY_DOC_PATH.read_text(encoding="utf-8")
    for doc_marker in (
        'VRAM_UNIT = "bytes"',
        "PRIVACY_GATED_FIELDS",
        "unverified",
        "unknown=True",
        "CUDA",
        "OpenCL",
        "HIP",
        "Metal",
    ):
        assert doc_marker in doc_text, doc_marker

    module_source = GPU_CAPABILITY_PATH.read_text(encoding="utf-8")
    for forbidden_import in (*FORBIDDEN_GPU_PROBE_MODULES, "ctypes", "subprocess", "socket"):
        assert f"import {forbidden_import}" not in module_source
        assert f"from {forbidden_import}" not in module_source


# ------------------------------------------------------------------ metadata, hygiene & inventory


def test_fixture_metadata_preconditions_and_zero_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == GPU_CAP_MOD.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.gpu-capability.v1"
    assert fixture["work_item"] == "UAD-E04-WP08-T02"
    assert fixture["issue"] == 363
    assert fixture["parent"] == {"id": "UAD-E04-WP08", "issue": 120, "spec_issue": 362}
    assert fixture["subtask"] == {"id": "UAD-E04-WP08-T02-ST01", "issue": 395}
    assert fixture["issue_refs"] == [
        "UAD-E04-WP08-T01",
        "UAD-E04-WP08-T02",
        "UAD-E04-WP08-T02-ST01",
    ]
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["vram_unit"] == GPU_CAP_MOD.VRAM_UNIT == "bytes"
    assert {k: tuple(v) for k, v in fixture["backend_map"].items()} == GPU_CAP_MOD.BACKEND_MAP
    assert set(fixture["privacy_gated_fields"]) == GPU_CAP_MOD.PRIVACY_GATED_FIELDS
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
    assert arch["privacy_gated_fields_excluded_from_catalogs"] is True

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw_text)

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


def test_case_inventory_unsupported_matrix_and_acceptance_evidence() -> None:
    fixture = _load_fixture()

    legacy_ids = [c["case_id"] for c in fixture["cases"]]
    assert len(legacy_ids) == len(set(legacy_ids)) == 6
    assert tuple(legacy_ids) == LEGACY_POSITIVE_CASE_IDS + LEGACY_BOUNDARY_CASE_IDS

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
    assert REQUIRED_FOCUS_AREAS <= {c["focus_area"] for c in acc_cases}

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key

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
    assert [o["case_id"] for o in ev["case_observations"]] == acc_ids

    for idx, obs in enumerate(ev["case_observations"]):
        cid = obs["case_id"]
        assert obs["classification"] == acc_cases[idx]["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions", cid
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input", cid
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome", cid
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state", cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["offline_verification"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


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
        result = GPU_CAP_MOD.collect_gpu_capabilities(case_copy["host_info"])

    assert case_copy == case, cid
    assert isinstance(result, GPU_CAP_MOD.GpuCapability), cid
    assert result.workload_executed is False, cid
    assert len(result.claims) == expected["claim_count"], cid
    assert result.unknown is expected["unknown"], cid
    assert result.partial is expected["partial"], cid
    assert [c.backend for c in result.claims] == expected["backends"], cid
    assert [c.runtime for c in result.claims] == expected["runtimes"], cid
    assert [c.opencl_version for c in result.claims] == expected["opencl_versions"], cid
    assert [c.available_vram_bytes for c in result.claims] == expected["available_vram_bytes"], cid
    assert [c.total_vram_bytes for c in result.claims] == expected["total_vram_bytes"], cid
    assert [c.unverified for c in result.claims] == expected["unverified"], cid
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
        assert isinstance(section, dict) and section, cid
    assert expected is not observed, cid
    assert set(expected.keys()) != set(observed.keys()), cid
    assert "offline_verification" in observed and "offline_verification" not in expected, cid

    # Synthetic-only, offline verification, never a live pass.
    assert preconditions["synthetic_only"] is True, cid
    assert preconditions["live_operations"] is False, cid
    assert preconditions["live_pass"] is False, cid
    assert preconditions["active_probe_allowed"] is False, cid
    assert preconditions["compute_opt_in_granted"] is False, cid
    assert preconditions["target_collection"] == "user_data", cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert failure_state["workload_executed"] is False, cid
    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["workload_executed"] is False, cid

    synthetic_only = bool(FIXTURE["synthetic_only"] and preconditions["synthetic_only"])
    live_pass = bool(
        preconditions["live_operations"] is True
        and preconditions["live_pass"] is True
        and observed["live_pass"] is True
    )
    assert synthetic_only is True, cid
    assert live_pass is False, cid

    input_copy = copy.deepcopy(raw_input)

    if cid == "GPU-013-NEGATIVE-MISSING-HOST-INFO-AND-MALFORMED-XML":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "MALFORMED_OR_MISSING_HOST_INFO"
        assert expected["missing_host_info_error"] == observed["missing_host_info_error"] == "ValueError"
        assert expected["malformed_xml_error"] == observed["malformed_xml_error"] == "ParseError"
        assert expected["fabricated_claims"] == observed["fabricated_claims"] == failure_state["fabricated_claims"] == 0
        assert expected["workload_executed"] is False and observed["workload_executed"] is False

        with _offline_guard():
            with pytest.raises(ValueError, match="no <host_info> element"):
                GPU_CAP_MOD.collect_gpu_capabilities(input_copy["missing_host_info_xml"])
            with pytest.raises(ET.ParseError):
                GPU_CAP_MOD.collect_gpu_capabilities(input_copy["malformed_xml"])
        assert input_copy == raw_input
        return

    with _offline_guard():
        result = GPU_CAP_MOD.collect_gpu_capabilities(input_copy["host_info_xml"])

    assert input_copy == raw_input, cid
    assert isinstance(result, GPU_CAP_MOD.GpuCapability), cid
    assert all(isinstance(c, GPU_CAP_MOD.GpuCapabilityClaim) for c in result.claims), cid

    # Replay parity separately against expected_outcome and observed_outcome.
    _assert_outcome_block_matches(result, expected, cid, "expected_outcome")
    _assert_outcome_block_matches(result, observed, cid, "observed_outcome")

    if cid == "GPU-003-BOUNDARY-ABSENT-AND-EMPTY-COPROCS-UNKNOWN":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "UNKNOWN_COPROCS_ABSENT"
        assert expected["inferred_no_gpu"] is False and observed["inferred_no_gpu"] is False
        with _offline_guard():
            empty_result = GPU_CAP_MOD.collect_gpu_capabilities(input_copy["empty_coprocs_xml"])
        _assert_outcome_block_matches(empty_result, expected, cid, "empty_coprocs_expected")
        _assert_outcome_block_matches(empty_result, observed, cid, "empty_coprocs_observed")

    elif cid == "GPU-004-BOUNDARY-EMPTY-VRAM-UNREPORTED":
        assert failure_state["is_failure_or_refusal"] is False
        assert failure_state["error_code"] is None
        assert result.partial is False
        assert result.claims[0].available_vram_bytes is None
        assert result.claims[0].total_vram_bytes is None

    elif cid == "GPU-005-NEGATIVE-MALFORMED-VRAM-NON-NUMERIC":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "MALFORMED_VRAM_UNPARSEABLE"
        assert failure_state["quality_state"] == "partial"
        assert expected["vram_fabricated"] is False
        malformed, reason = _validate_vram_result(result)
        assert malformed is True and reason == "unparseable_vram_partial"

    elif cid == "GPU-006-NEGATIVE-MALFORMED-VRAM-FLOAT-AND-UNIT-SUFFIX":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "MALFORMED_VRAM_NON_INTEGER"
        assert failure_state["quality_state"] == "partial"
        assert expected["unit_guessing_attempted"] is False
        malformed, reason = _validate_vram_result(result)
        assert malformed is True and reason == "unparseable_vram_partial"

    elif cid == "GPU-007-NEGATIVE-MALFORMED-VRAM-NEGATIVE-COUNT":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "MALFORMED_VRAM_NEGATIVE"
        assert failure_state["accepted_as_valid_capacity"] is False
        assert expected["accepted_as_valid_capacity"] is False
        assert observed["accepted_as_valid_capacity"] is False
        malformed, reason = _validate_vram_result(result)
        assert malformed is True
        assert reason == expected["malformed_vram_reason"] == "negative_vram_bytes"

    elif cid == "GPU-008-NEGATIVE-MISSING-BACKEND-UNMAPPED-TAG":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "MISSING_BACKEND_UNMAPPED"
        assert expected["backend_fabricated"] is False
        missing_backend, missing_runtime = _detect_missing_backend_or_runtime(result)
        assert missing_backend is True and missing_runtime is True
        assert result.claims[0].backend is None
        assert result.claims[0].runtime is None
        assert result.claims[0].unmapped is True
        assert result.claims[0].source_tag == "coproc_vulkan"

    elif cid == "GPU-009-BOUNDARY-MISSING-RUNTIME-TYPE-ATTRIBUTE":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "MISSING_RUNTIME_ATTRIBUTE"
        assert expected["runtime_fabricated"] is False
        missing_backend, missing_runtime = _detect_missing_backend_or_runtime(result)
        assert missing_backend is False and missing_runtime is True
        assert result.claims[0].backend == "CUDA"
        assert result.claims[0].runtime is None
        assert result.claims[0].unmapped is False

    elif cid == "GPU-010-NEGATIVE-DUPLICATE-PROVIDER-IDENTICAL-TAG":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "DUPLICATE_PROVIDER_CLAIMS"
        assert failure_state["silently_collapsed"] is False
        assert expected["silently_collapsed"] is False and observed["silently_collapsed"] is False
        assert _detect_duplicate_provider_claims(result) == ["NVIDIA:CUDA"]

    elif cid == "GPU-011-NEGATIVE-DUPLICATE-PROVIDER-MULTI-RUNTIME":
        assert failure_state["is_failure_or_refusal"] is True
        assert failure_state["error_code"] == "DUPLICATE_PROVIDER_MULTI_RUNTIME"
        assert failure_state["silently_collapsed"] is False
        assert expected["silently_collapsed"] is False and observed["silently_collapsed"] is False
        assert _detect_duplicate_provider_claims(result) == ["AMD:OpenCL"]

    elif cid == "GPU-012-NEGATIVE-PRIVACY-GATED-IDENTIFIERS-EXCLUDED":
        assert failure_state["is_failure_or_refusal"] is False
        assert failure_state["error_code"] is None
        assert failure_state["privacy_leaked"] is False
        assert expected["privacy_gated_fields_leaked"] == []
        assert observed["privacy_gated_fields_leaked"] == []
        assert expected["exported_to_hardware_catalog"] == []
        assert observed["exported_to_hardware_catalog"] == []
        assert expected["exported_to_software_catalog"] == []

        claim_fields = {f.name for f in fields(GPU_CAP_MOD.GpuCapabilityClaim)}
        cap_fields = {f.name for f in fields(GPU_CAP_MOD.GpuCapability)}
        assert claim_fields.isdisjoint(GPU_CAP_MOD.PRIVACY_GATED_FIELDS)
        assert cap_fields.isdisjoint(GPU_CAP_MOD.PRIVACY_GATED_FIELDS)

        serialized = json.dumps(asdict(result))
        for gated_key in GPU_CAP_MOD.PRIVACY_GATED_FIELDS:
            assert gated_key not in serialized
        for sentinel in (
            "example-cpid-placeholder",
            "example.invalid",
            "127.0.0.1",
            "example-device-id",
            "example-serial-placeholder",
            "example-tenant-placeholder",
            "00000000-0000-4000-8000-000000000363",
        ):
            assert sentinel not in serialized


# ------------------------------------------------------------------ positive & negative-control parity


@pytest.mark.parametrize(
    "case",
    _acceptance_positive_cases(),
    ids=[case["case_id"] for case in _acceptance_positive_cases()],
)
def test_replay_acceptance_positive_controls_preserve_offline_isolation(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    preconditions = case["preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert expected is not observed, cid
    assert preconditions["synthetic_only"] is True, cid
    assert preconditions["live_pass"] is False, cid
    assert failure_state["is_failure_or_refusal"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid

    with _offline_guard():
        result = GPU_CAP_MOD.collect_gpu_capabilities(case["input"]["host_info_xml"])

    _assert_outcome_block_matches(result, expected, cid, "expected_outcome")
    _assert_outcome_block_matches(result, observed, cid, "observed_outcome")
    assert _validate_vram_result(result) == (False, None), cid
    assert _detect_missing_backend_or_runtime(result) == (False, False), cid
    assert _detect_duplicate_provider_claims(result) == [], cid


# ------------------------------------------------------------------ targeted boundary & negative edge matrix


@pytest.mark.parametrize(
    ("xml_payload", "expected_partial", "expected_avail", "expected_total", "expected_runtime"),
    [
        (
            '<host_info><coprocs><coproc_cuda type="CUDA"><available_ram>0</available_ram>'
            "<total_ram>0</total_ram></coproc_cuda></coprocs></host_info>",
            False,
            0,
            0,
            "CUDA",
        ),
        (
            '<host_info><coprocs><coproc_cuda type="   "><available_ram>  </available_ram>'
            "<total_ram>\n\t</total_ram><opencl_device_version>  </opencl_device_version>"
            "</coproc_cuda></coprocs></host_info>",
            False,
            None,
            None,
            None,
        ),
        (
            '<host_info><coprocs><coproc_cuda type="CUDA"><available_ram>1e6</available_ram>'
            "<total_ram>4 GiB</total_ram></coproc_cuda></coprocs></host_info>",
            True,
            None,
            None,
            "CUDA",
        ),
        (
            '<host_info><coprocs><coproc_cuda type="CUDA"><available_ram>0x1000</available_ram>'
            "<total_ram>inf</total_ram></coproc_cuda></coprocs></host_info>",
            True,
            None,
            None,
            "CUDA",
        ),
    ],
)
def test_boundary_vram_and_blank_attribute_edge_matrix(
    xml_payload: str,
    expected_partial: bool,
    expected_avail: int | None,
    expected_total: int | None,
    expected_runtime: str | None,
) -> None:
    with _offline_guard():
        result = GPU_CAP_MOD.collect_gpu_capabilities(xml_payload)

    assert result.unknown is False
    assert result.partial is expected_partial
    assert result.workload_executed is False
    assert len(result.claims) == 1
    claim = result.claims[0]
    assert claim.backend == "CUDA"
    assert claim.runtime == expected_runtime
    assert claim.opencl_version is None
    assert claim.available_vram_bytes == expected_avail
    assert claim.total_vram_bytes == expected_total
    assert claim.unverified is True
    assert claim.unmapped is False


@pytest.mark.parametrize(
    ("bad_xml", "exc_type"),
    [
        ("", ET.ParseError),
        ("   \x03", ET.ParseError),
        ("<host_info><coprocs><coproc_cuda>", ET.ParseError),
        ("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>\x03", ValueError),
        ("<boinc_gui_rpc_reply><error>unauthorized</error></boinc_gui_rpc_reply>\x03", ValueError),
        ("<other_root><coprocs/></other_root>", ValueError),
    ],
)
def test_negative_malformed_or_missing_host_info_always_fail_closed(
    bad_xml: str,
    exc_type: type[Exception],
) -> None:
    with _offline_guard():
        with pytest.raises(exc_type):
            GPU_CAP_MOD.collect_gpu_capabilities(bad_xml)


def test_gpu_capability_models_are_immutable_and_no_probe_modules_loaded() -> None:
    with _offline_guard():
        result = GPU_CAP_MOD.collect_gpu_capabilities(
            '<host_info><coprocs><coproc_cuda type="CUDA"><available_ram>10485760000</available_ram>'
            "</coproc_cuda></coprocs></host_info>"
        )

    with pytest.raises(FrozenInstanceError):
        result.workload_executed = True  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.claims[0].backend = "Mutated"  # type: ignore[misc]

    for mod_name in FORBIDDEN_GPU_PROBE_MODULES:
        assert mod_name not in vars(GPU_CAP_MOD)
        assert mod_name not in sys.modules


# ------------------------------------------------------------------ v1 observation envelope & three collections


def test_synthetic_observations_strictly_satisfy_v1_schema_and_three_collections() -> None:
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    quality_schema = obs_schema["properties"]["quality"]
    allowed_quality_keys = set(quality_schema["properties"].keys())
    allowed_quality_states = set(quality_schema["properties"]["state"]["enum"])

    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    for case_id in (
        "GPU-001-POSITIVE-NVIDIA-CUDA-FULL-ENVELOPE",
        "GPU-003-BOUNDARY-ABSENT-AND-EMPTY-COPROCS-UNKNOWN",
        "GPU-005-NEGATIVE-MALFORMED-VRAM-NON-NUMERIC",
        "GPU-008-NEGATIVE-MISSING-BACKEND-UNMAPPED-TAG",
        "GPU-010-NEGATIVE-DUPLICATE-PROVIDER-IDENTICAL-TAG",
    ):
        case = cases_by_id[case_id]
        assert case["preconditions"]["target_collection"] == "user_data", case_id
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
