"""Offline ST01 negative and boundary contract tests for UAD-E05-WP07-T02-ST01 (#452).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/acceleration.json``
against the real Folding@home GPU acceleration capabilities contract
(``collectors/foldingathome/gpu-acceleration-capabilities/fah_gpu_acceleration.py``,
``docs/planning/e05/acceleration.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``) and asserts:
- Unique ST01 ``sys.modules`` registration (``uad_e05_wp07_t02_st01_*``) before
  ``exec_module``
- Separate recording and verification of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``workload_executed=False``
- Distinction between installed GPU (``gpu_present``), visible backend
  (``backend_visible``), and untested capability (``readiness == "unknown"``)
- Negative and boundary behaviors: disabled driver, unknown driver state,
  empty/whitespace capability values, absent GPU descriptor, unsupported backend
  keys ignored, privacy-gated identifiers excluded, non-object descriptors
  failing closed with ``ValueError``, and passive probe/command refusal
- ``user_data`` observation envelope compliance (``schemas/observations/v1.json``)
  and PostgreSQL three-collection separation.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError, asdict, fields
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "acceleration.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp07_t02_acceleration.py"
ACCELERATION_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "gpu-acceleration-capabilities"
    / "fah_gpu_acceleration.py"
)
ACCELERATION_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "acceleration.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP07-T02-ST01.md"

ST01_MODULE_KEY = "uad_e05_wp07_t02_st01_fah_gpu_acceleration"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique ST01 sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp07_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ACCEL_MOD = _load_st01_module(ST01_MODULE_KEY, ACCELERATION_MODULE_PATH)

CAPABILITIES = ("cuda", "opencl", "hip")
CAPABILITY_EVIDENCE: dict[str, dict[str, str]] = _ACCEL_MOD.CAPABILITY_EVIDENCE
CAPABILITY_KEYS: tuple[str, ...] = _ACCEL_MOD.CAPABILITY_KEYS
CONTRACT_VERSION_STR: str = _ACCEL_MOD.CONTRACT_VERSION_STR
FORBIDDEN_COMMANDS: frozenset[str] = _ACCEL_MOD.FORBIDDEN_COMMANDS
PRIVACY_GATED_FIELDS: frozenset[str] = _ACCEL_MOD.PRIVACY_GATED_FIELDS
PROBE_MODULES: frozenset[str] = _ACCEL_MOD.PROBE_MODULES
AccelerationClaim = _ACCEL_MOD.AccelerationClaim
GpuAcceleration = _ACCEL_MOD.GpuAcceleration
Readiness = _ACCEL_MOD.Readiness
assert_no_probe_modules_loaded = _ACCEL_MOD.assert_no_probe_modules_loaded
collect_acceleration = _ACCEL_MOD.collect_acceleration

POSITIVE_CASE_IDS = (
    "ACC-001-POSITIVE-NVIDIA-INSTALLED-VISIBLE-UNTESTED",
    "ACC-002-POSITIVE-AMD-HIP-OPENCL-CUDA-UNTESTED",
)

BOUNDARY_CASE_IDS = (
    "ACC-003-BOUNDARY-INSTALLED-GPU-UNTESTED-CAPABILITIES",
    "ACC-005-BOUNDARY-UNKNOWN-DRIVER-STATE-REPORTED-BACKEND",
    "ACC-007-BOUNDARY-ABSENT-GPU-DESCRIPTOR",
    "ACC-008-BOUNDARY-UNSUPPORTED-BACKEND-KEY-IGNORED",
)

NEGATIVE_CASE_IDS = (
    "ACC-004-NEGATIVE-INSTALLED-GPU-DISABLED-DRIVER",
    "ACC-006-NEGATIVE-ACTIVE-DRIVER-EMPTY-CAPABILITY-VALUE",
    "ACC-009-NEGATIVE-PRIVACY-GATED-FIELDS-EXCLUDED",
    "ACC-010-NEGATIVE-MALFORMED-NON-OBJECT-INPUT-REFUSED",
    "ACC-011-NEGATIVE-FORBIDDEN-PROBE-OR-COMMAND-REFUSED",
)

BOUNDARY_AND_NEGATIVE_GPU_REPLAY_IDS = (
    "ACC-003-BOUNDARY-INSTALLED-GPU-UNTESTED-CAPABILITIES",
    "ACC-004-NEGATIVE-INSTALLED-GPU-DISABLED-DRIVER",
    "ACC-005-BOUNDARY-UNKNOWN-DRIVER-STATE-REPORTED-BACKEND",
    "ACC-006-NEGATIVE-ACTIVE-DRIVER-EMPTY-CAPABILITY-VALUE",
    "ACC-007-BOUNDARY-ABSENT-GPU-DESCRIPTOR",
    "ACC-008-BOUNDARY-UNSUPPORTED-BACKEND-KEY-IGNORED",
    "ACC-009-NEGATIVE-PRIVACY-GATED-FIELDS-EXCLUDED",
)

EXPECTED_UNSUPPORTED_DISPOSITIONS = {
    "live_gpu_kernel_or_driver_probing": (False, "forbidden_active_probe"),
    "fah_control_or_folding_commands": (False, "forbidden_control_command"),
    "disabled_driver_with_reported_backend": (True, "negative_readiness"),
    "unknown_driver_state_with_reported_backend": (True, "unknown_readiness"),
    "untested_or_absent_capability_keys": (True, "unknown_untested_capability"),
    "empty_or_whitespace_capability_claim": (False, "negative_empty_claim"),
    "unmapped_or_unsupported_backend_key": (False, "ignored_unsupported_capability"),
    "absent_gpu_descriptor": (True, "gpu_absent_unknown"),
    "non_object_gpu_descriptor": (False, "rejected_invalid_input"),
    "privacy_gated_identifiers_present": (False, "excluded_from_claims_and_catalogs"),
    "unverified_compute_tier_or_opt_in": (False, "refused_requires_separate_opt_in"),
}

T01_LEGACY_CASE_IDS = (
    "installed_gpu_positive_backend",
    "visible_backend_negative_driver",
    "untested_capability",
    "absent_gpu",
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
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _claim_by_capability(result: GpuAcceleration, capability: str) -> AccelerationClaim:
    for claim in result.claims:
        if claim.capability == capability:
            return claim
    raise AssertionError(f"missing claim for capability {capability}")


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


def _assert_result_matches_outcome(
    result: GpuAcceleration, outcome: dict[str, Any], case_id: str
) -> None:
    """Assert a GpuAcceleration result matches an outcome dict (expected or observed)."""
    assert result.gpu_present is outcome["gpu_present"], case_id
    assert result.backend_visible is outcome["backend_visible"], case_id
    assert result.workload_executed is outcome["workload_executed"] is False, case_id
    assert len(result.claims) == len(CAPABILITIES), case_id

    for capability in CAPABILITIES:
        claim = _claim_by_capability(result, capability)
        assert claim.readiness.value == outcome["readiness"][capability], case_id
        assert claim.driver_state == outcome["driver_state"], case_id
        assert claim.unverified is outcome["unverified"] is True, case_id
        assert claim.evidence_url == CAPABILITY_EVIDENCE[capability]["evidence_url"], case_id
        assert claim.evidence_url.startswith("https://"), case_id
        if "labels" in outcome:
            assert claim.label == outcome["labels"][capability], case_id
        if "reported_values" in outcome:
            assert claim.reported_value == outcome["reported_values"][capability], case_id


# ------------------------------------------------------------------ isolation & hygiene


def test_st01_module_isolation_and_repo_layout() -> None:
    assert ST01_MODULE_KEY.startswith("uad_e05_wp07_t02_st01_")
    assert ST01_MODULE_KEY in sys.modules
    assert sys.modules[ST01_MODULE_KEY] is _ACCEL_MOD
    assert Path(_ACCEL_MOD.__file__).resolve() == ACCELERATION_MODULE_PATH.resolve()

    assert FIXTURE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert ACCELERATION_DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert WORK_ITEM_SPEC_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st01_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.acceleration.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP07-T02"
    assert fixture["issue"] == 419
    assert fixture["parent"] == {"id": "UAD-E05-WP07", "issue": 135, "impl_issue": 418}
    assert fixture["subtask"] == {"id": "UAD-E05-WP07-T02-ST01", "issue": 452}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["active_gpu_probing_allowed"] is False
    assert pre["test_kernels_allowed"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert set(pre["forbidden_commands"]) == FORBIDDEN_COMMANDS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["privacy_gated_fields_excluded_from_catalogs"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc


def test_st01_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(EXPECTED_UNSUPPORTED_DISPOSITIONS.keys()) <= set(unsupported.keys())

    for key, (expected_supported, expected_disposition) in EXPECTED_UNSUPPORTED_DISPOSITIONS.items():
        entry = unsupported[key]
        assert entry["supported"] is expected_supported, key
        assert entry["disposition"] == expected_disposition, key
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_expected_and_observed_outcomes_recorded_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)

    assert tuple(c["case_id"] for c in cases if c["classification"] == "positive") == POSITIVE_CASE_IDS
    assert tuple(c["case_id"] for c in cases if c["classification"] == "boundary") == BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in cases if c["classification"] == "negative") == NEGATIVE_CASE_IDS

    ev = fixture["acceptance_evidence"]
    assert ev["subtask"] == {"id": "UAD-E05-WP07-T02-ST01", "issue": 452}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["distinguishes_installed_gpu_visible_backend_untested_capability"] is True

    observations = ev["case_observations"]
    assert len(observations) == len(cases)

    for idx, (case, obs_entry) in enumerate(zip(cases, observations, strict=True)):
        cid = case["case_id"]
        assert obs_entry["case_id"] == cid
        assert obs_entry["classification"] == case["classification"], cid
        assert obs_entry["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs_entry["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        pre = case["preconditions"]
        expected = case["expected_outcome"]
        failure = case["failure_state"]
        observed = case["observed_outcome"]

        assert pre is not expected, cid
        assert expected is not observed, cid
        assert failure is not observed, cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["live_pass"] is False, cid
        assert pre["active_probe_allowed"] is False, cid
        assert pre["compute_opt_in_granted"] is False, cid
        assert pre["target_collection"] == "user_data", cid

        assert failure["not_a_live_pass"] is True, cid
        assert failure["workload_executed"] is False, cid

        assert "live_pass" not in expected, cid
        assert expected["workload_executed"] is False, cid

        assert observed["live_pass"] is False, cid
        assert observed["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["workload_executed"] is False, cid

        assert obs_entry["observed_outcome"]["live_pass"] is False, cid
        assert obs_entry["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs_entry["observed_outcome"]["workload_executed"] is False, cid
        assert cid in by_id


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize("case_id", BOUNDARY_AND_NEGATIVE_GPU_REPLAY_IDS)
def test_st01_replay_boundary_and_negative_gpu_cases(case_id: str) -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    idx_by_id = {c["case_id"]: i for i, c in enumerate(cases)}
    idx = idx_by_id[case_id]
    case = cases[idx]
    obs_entry = fixture["acceptance_evidence"]["case_observations"][idx]

    gpu_input = copy.deepcopy(case["input"]["gpu"])
    snapshot_before = copy.deepcopy(gpu_input)

    result = collect_acceleration(gpu_input)
    assert gpu_input == snapshot_before, f"{case_id}: collect_acceleration mutated input"
    assert isinstance(result, GpuAcceleration)
    assert all(isinstance(c, AccelerationClaim) for c in result.claims)

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    ev_observed = obs_entry["observed_outcome"]

    # Verify expected_outcome and observed_outcome independently.
    _assert_result_matches_outcome(result, expected, f"{case_id}: expected")
    _assert_result_matches_outcome(result, observed, f"{case_id}: observed")

    assert result.gpu_present is ev_observed["gpu_present"], case_id
    assert result.backend_visible is ev_observed["backend_visible"], case_id
    if "readiness" in ev_observed:
        assert {c.capability: c.readiness.value for c in result.claims} == ev_observed["readiness"]

    with pytest.raises(FrozenInstanceError):
        setattr(result, "workload_executed", True)
    with pytest.raises(FrozenInstanceError):
        setattr(result.claims[0], "unverified", False)

    assert_no_probe_modules_loaded()


def test_st01_boundary_untested_absent_unknown_driver_and_unsupported_key() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # ACC-003: installed GPU, active driver, zero reported capability keys -> untested/unknown.
    c003 = cases["ACC-003-BOUNDARY-INSTALLED-GPU-UNTESTED-CAPABILITIES"]
    r003 = collect_acceleration(c003["input"]["gpu"])
    assert c003["failure_state"]["is_failure_or_refusal"] is False
    assert c003["failure_state"]["error_code"] is None
    assert c003["expected_outcome"]["distinction"] == {
        "installed_gpu": True,
        "visible_backends": [],
        "untested_capabilities": ["cuda", "opencl", "hip"],
    }
    assert r003.gpu_present is True
    assert r003.backend_visible is False
    assert all(c.readiness is Readiness.UNKNOWN for c in r003.claims)

    # ACC-005: unrecognized driver state ("pending") and missing driver key stay unknown.
    c005 = cases["ACC-005-BOUNDARY-UNKNOWN-DRIVER-STATE-REPORTED-BACKEND"]
    r005 = collect_acceleration(c005["input"]["gpu"])
    assert c005["failure_state"]["error_code"] == "DRIVER_STATE_UNKNOWN"
    assert r005.gpu_present is True
    assert r005.backend_visible is False
    assert _claim_by_capability(r005, "cuda").driver_state == "unknown"
    assert _claim_by_capability(r005, "cuda").readiness is Readiness.UNKNOWN
    assert _claim_by_capability(r005, "cuda").reported_value == "12.2"

    omitted_driver = collect_acceleration({"vendor": "NVIDIA", "device": "RTX", "cuda": "12.2"})
    assert omitted_driver.gpu_present is True
    assert omitted_driver.backend_visible is False
    assert _claim_by_capability(omitted_driver, "cuda").driver_state == "unknown"
    assert _claim_by_capability(omitted_driver, "cuda").readiness is Readiness.UNKNOWN

    # ACC-007: empty dict and blank vendor/device descriptors yield gpu_present=False.
    c007 = cases["ACC-007-BOUNDARY-ABSENT-GPU-DESCRIPTOR"]
    for key in ("gpu", "blank_vendor_device_gpu"):
        r007 = collect_acceleration(c007["input"][key])
        assert r007.gpu_present is False
        assert r007.backend_visible is False
        assert all(c.driver_state == "unknown" for c in r007.claims)
        assert all(c.readiness is Readiness.UNKNOWN for c in r007.claims)
        assert all(c.reported_value is None for c in r007.claims)

    # ACC-008: unsupported backend keys (vulkan) are ignored without fabricating claims.
    c008 = cases["ACC-008-BOUNDARY-UNSUPPORTED-BACKEND-KEY-IGNORED"]
    r008 = collect_acceleration(c008["input"]["gpu"])
    assert c008["failure_state"]["error_code"] == "UNSUPPORTED_CAPABILITY_IGNORED"
    assert [c.capability for c in r008.claims] == list(CAPABILITY_KEYS)
    assert len(r008.claims) == c008["expected_outcome"]["claim_count"] == c008["observed_outcome"]["claim_count"] == 3
    for ignored_key in c008["expected_outcome"]["ignored_keys"]:
        assert ignored_key not in {c.capability for c in r008.claims}
    assert _claim_by_capability(r008, "opencl").readiness is Readiness.POSITIVE


def test_st01_negative_disabled_driver_and_empty_capability_values() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # ACC-004: disabled driver marks reported backends negative while absent backend stays unknown.
    c004 = cases["ACC-004-NEGATIVE-INSTALLED-GPU-DISABLED-DRIVER"]
    r004 = collect_acceleration(c004["input"]["gpu"])
    assert c004["failure_state"]["error_code"] == "DRIVER_DISABLED"
    assert c004["failure_state"]["is_failure_or_refusal"] is False
    assert r004.gpu_present is True
    assert r004.backend_visible is False
    assert {c.capability: c.readiness for c in r004.claims} == {
        "cuda": Readiness.UNKNOWN,
        "opencl": Readiness.NEGATIVE,
        "hip": Readiness.NEGATIVE,
    }
    assert c004["expected_outcome"]["distinction"]["negative_backends"] == ["opencl", "hip"]
    assert c004["expected_outcome"]["distinction"]["untested_capabilities"] == ["cuda"]

    # ACC-006: active driver with blank capability strings marks reported keys negative, value=None.
    c006 = cases["ACC-006-NEGATIVE-ACTIVE-DRIVER-EMPTY-CAPABILITY-VALUE"]
    r006 = collect_acceleration(c006["input"]["gpu"])
    assert c006["failure_state"]["error_code"] == "EMPTY_CAPABILITY_VALUE"
    assert r006.gpu_present is True
    assert r006.backend_visible is False
    assert {c.capability: c.readiness for c in r006.claims} == {
        "cuda": Readiness.NEGATIVE,
        "opencl": Readiness.NEGATIVE,
        "hip": Readiness.UNKNOWN,
    }
    assert all(c.reported_value is None for c in r006.claims)

    # Non-string capability value reported under active driver also resolves to negative/None.
    non_str = collect_acceleration({"vendor": "NVIDIA", "driver": "active", "cuda": None})
    assert _claim_by_capability(non_str, "cuda").readiness is Readiness.NEGATIVE
    assert _claim_by_capability(non_str, "cuda").reported_value is None


def test_st01_negative_privacy_gated_fields_excluded_and_malformed_input_refused() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    for model in (GpuAcceleration, AccelerationClaim):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)

    # ACC-009: privacy-gated identifiers never appear in claim output or catalog exports.
    c009 = cases["ACC-009-NEGATIVE-PRIVACY-GATED-FIELDS-EXCLUDED"]
    r009 = collect_acceleration(c009["input"]["gpu"])
    serialized = json.dumps(asdict(r009))
    for gated_key in PRIVACY_GATED_FIELDS:
        assert gated_key not in serialized
    for sentinel in (
        "example-placeholder-gpu-uuid-009",
        "example-placeholder-serial-009",
        "example-placeholder-cpid-009",
        "example-placeholder-tenant-009",
        "example-placeholder-raw-009",
    ):
        assert sentinel not in serialized
    assert c009["expected_outcome"]["privacy_gated_fields_leaked"] == []
    assert c009["observed_outcome"]["privacy_gated_fields_leaked"] == []
    assert c009["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert c009["expected_outcome"]["exported_to_software_catalog"] == []

    # ACC-010: malformed non-object inputs fail closed with ValueError and zero fabricated claims.
    c010 = cases["ACC-010-NEGATIVE-MALFORMED-NON-OBJECT-INPUT-REFUSED"]
    assert c010["failure_state"]["is_failure_or_refusal"] is True
    assert c010["failure_state"]["error_code"] == "INVALID_GPU_DESCRIPTOR"
    assert c010["expected_outcome"]["rejected"] is True is c010["observed_outcome"]["rejected"]
    assert (
        c010["expected_outcome"]["exception_type"]
        == c010["observed_outcome"]["exception_type"]
        == "ValueError"
    )
    assert c010["expected_outcome"]["fabricated_claims"] == c010["observed_outcome"]["fabricated_claims"] == 0

    for bad_input in (
        c010["input"]["gpu"],
        c010["input"]["list_gpu"],
        c010["input"]["null_gpu"],
        123,
        True,
    ):
        with pytest.raises(ValueError) as exc_info:
            collect_acceleration(bad_input)
        assert c010["expected_outcome"]["error_substring"] in str(exc_info.value)

    assert_no_probe_modules_loaded()


def test_st01_negative_forbidden_probes_and_commands_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _load_fixture()
    c011 = _cases_by_id(fixture["acceptance_cases"])[
        "ACC-011-NEGATIVE-FORBIDDEN-PROBE-OR-COMMAND-REFUSED"
    ]

    assert c011["failure_state"]["is_failure_or_refusal"] is True
    assert c011["failure_state"]["error_code"] == "PASSIVE_ONLY_SEPARATE_OPT_IN_REQUIRED"
    assert set(c011["input"]["forbidden_commands_attempted"]) == FORBIDDEN_COMMANDS
    assert set(c011["input"]["forbidden_probe_modules"]) == PROBE_MODULES

    assert c011["expected_outcome"]["refused"] is True is c011["observed_outcome"]["refused"]
    assert c011["expected_outcome"]["probe_modules_loaded"] == c011["observed_outcome"]["probe_modules_loaded"] == []
    assert c011["expected_outcome"]["commands_issued"] == c011["observed_outcome"]["commands_issued"] == []
    assert (
        c011["expected_outcome"]["compute_opt_in_granted"]
        is c011["observed_outcome"]["compute_opt_in_granted"]
        is False
    )

    assert_no_probe_modules_loaded()

    module_source = ACCELERATION_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in sorted(PROBE_MODULES | {"ctypes", "subprocess", "socket"}):
        assert f"import {forbidden_import}" not in module_source
        assert f"from {forbidden_import}" not in module_source

    # Verify assert_no_probe_modules_loaded fails closed when a probe module key is present.
    for probe_name in sorted(PROBE_MODULES):
        with monkeypatch.context() as mp:
            mp.setitem(sys.modules, probe_name, object())
            with pytest.raises(RuntimeError, match="native probe modules loaded") as exc_info:
                assert_no_probe_modules_loaded()
            assert probe_name in str(exc_info.value)

    assert_no_probe_modules_loaded()


def test_st01_replay_t01_cases_and_installed_visible_untested_distinction() -> None:
    fixture = _load_fixture()
    assert tuple(c["case_id"] for c in fixture["cases"]) == T01_LEGACY_CASE_IDS
    for case in fixture["cases"]:
        result = collect_acceleration(case["gpu"])
        exp = case["expected"]
        assert result.gpu_present is exp["gpu_present"], case["case_id"]
        assert result.backend_visible is exp["backend_visible"], case["case_id"]
        assert result.workload_executed is False, case["case_id"]
        for cap in CAPABILITIES:
            claim = _claim_by_capability(result, cap)
            assert claim.readiness.value == exp["readiness"][cap], case["case_id"]
            assert claim.reported_value == exp["reported_values"][cap], case["case_id"]
            assert claim.driver_state == exp["driver_state"], case["case_id"]
            assert claim.unverified is exp["unverified"], case["case_id"]

    cases = _cases_by_id(fixture["acceptance_cases"])
    nv = collect_acceleration(cases[POSITIVE_CASE_IDS[0]]["input"]["gpu"])
    assert nv.gpu_present is True and nv.backend_visible is True
    assert {c.capability: c.readiness for c in nv.claims} == {
        "cuda": Readiness.POSITIVE,
        "opencl": Readiness.POSITIVE,
        "hip": Readiness.UNKNOWN,
    }

    amd = collect_acceleration(cases[POSITIVE_CASE_IDS[1]]["input"]["gpu"])
    assert amd.gpu_present is True and amd.backend_visible is True
    assert {c.capability: c.readiness for c in amd.claims} == {
        "cuda": Readiness.UNKNOWN,
        "opencl": Readiness.POSITIVE,
        "hip": Readiness.POSITIVE,
    }


def test_st01_mocked_acceleration_descriptors_replay_offline() -> None:
    mock_source = Mock()
    mock_source.side_effect = [
        {"vendor": "AMD", "device": "Synthetic RX 6800", "driver": "disabled", "opencl": "2.0"},
        {"vendor": "NVIDIA", "device": "Synthetic RTX 4070", "driver": "pending", "cuda": "12.2"},
        {"vendor": "NVIDIA", "device": "Synthetic RTX 3060", "driver": "active", "cuda": ""},
        {"vendor": "NVIDIA", "device": "Synthetic RTX 3080", "driver": "active"},
        {},
        "invalid-non-object",
    ]

    disabled_res = collect_acceleration(mock_source())
    assert disabled_res.gpu_present is True
    assert disabled_res.backend_visible is False
    assert _claim_by_capability(disabled_res, "opencl").readiness is Readiness.NEGATIVE
    assert disabled_res.workload_executed is False

    unknown_drv_res = collect_acceleration(mock_source())
    assert unknown_drv_res.gpu_present is True
    assert unknown_drv_res.backend_visible is False
    assert _claim_by_capability(unknown_drv_res, "cuda").readiness is Readiness.UNKNOWN
    assert _claim_by_capability(unknown_drv_res, "cuda").reported_value == "12.2"

    empty_claim_res = collect_acceleration(mock_source())
    assert empty_claim_res.gpu_present is True
    assert empty_claim_res.backend_visible is False
    assert _claim_by_capability(empty_claim_res, "cuda").readiness is Readiness.NEGATIVE
    assert _claim_by_capability(empty_claim_res, "cuda").reported_value is None

    untested_res = collect_acceleration(mock_source())
    assert untested_res.gpu_present is True
    assert untested_res.backend_visible is False
    assert all(c.readiness is Readiness.UNKNOWN for c in untested_res.claims)

    absent_res = collect_acceleration(mock_source())
    assert absent_res.gpu_present is False
    assert absent_res.backend_visible is False
    assert all(c.readiness is Readiness.UNKNOWN for c in absent_res.claims)

    with pytest.raises(ValueError, match="gpu entry must be a JSON object"):
        collect_acceleration(mock_source())

    assert mock_source.call_count == 6
    assert_no_probe_modules_loaded()


def test_st01_synthetic_observations_v1_envelope_and_zero_secrets() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    envelope_cases = [c for c in fixture["acceptance_cases"] if "synthetic_observation" in c["input"]]
    assert len(envelope_cases) == 6
    for case in envelope_cases:
        cid = case["case_id"]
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

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"forbidden keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
