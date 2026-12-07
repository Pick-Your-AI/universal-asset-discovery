"""Offline contract tests for UAD-E05-WP07-T02 (#419) and UAD-E05-WP07-T02-ST01 (#452).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/acceleration.json`` against the Folding@home GPU
acceleration capabilities contract
(``collectors/foldingathome/gpu-acceleration-capabilities/fah_gpu_acceleration.py``,
``docs/planning/e05/acceleration.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, ``capability_evidence``,
  ``forbidden_commands``, ``privacy_gated_fields``, and 4 original ``cases``
  unchanged so parent T01 tests continue to pass
- Replays all 11 T02/ST01 acceptance cases (``ACC-001`` through ``ACC-011``)
  distinguishing installed GPU (``gpu_present``), visible backend
  (``backend_visible``), and untested capability (``readiness == "unknown"``),
  plus disabled driver, unknown driver state, empty capability values, absent
  GPU descriptor, unsupported backend keys, privacy-gated identifier
  exclusion, malformed non-object input fail-closed errors, and passive
  probe/command boundaries
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real telemetry.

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "acceleration.json"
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

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e05_wp07_t01_fah_gpu_acceleration", ACCELERATION_MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_ACCEL_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _ACCEL_MOD
_MOD_SPEC.loader.exec_module(_ACCEL_MOD)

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

EXPECTED_T01_CASE_IDS = (
    "installed_gpu_positive_backend",
    "visible_backend_negative_driver",
    "untested_capability",
    "absent_gpu",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "ACC-001-POSITIVE-NVIDIA-INSTALLED-VISIBLE-UNTESTED",
    "ACC-002-POSITIVE-AMD-HIP-OPENCL-CUDA-UNTESTED",
    "ACC-003-BOUNDARY-INSTALLED-GPU-UNTESTED-CAPABILITIES",
    "ACC-004-NEGATIVE-INSTALLED-GPU-DISABLED-DRIVER",
    "ACC-005-BOUNDARY-UNKNOWN-DRIVER-STATE-REPORTED-BACKEND",
    "ACC-006-NEGATIVE-ACTIVE-DRIVER-EMPTY-CAPABILITY-VALUE",
    "ACC-007-BOUNDARY-ABSENT-GPU-DESCRIPTOR",
    "ACC-008-BOUNDARY-UNSUPPORTED-BACKEND-KEY-IGNORED",
    "ACC-009-NEGATIVE-PRIVACY-GATED-FIELDS-EXCLUDED",
    "ACC-010-NEGATIVE-MALFORMED-NON-OBJECT-INPUT-REFUSED",
    "ACC-011-NEGATIVE-FORBIDDEN-PROBE-OR-COMMAND-REFUSED",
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


def test_t01_keys_and_original_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert CAPABILITY_KEYS == CAPABILITIES
    assert {
        k: [meta["label"], meta["evidence_url"]] for k, meta in CAPABILITY_EVIDENCE.items()
    } == fixture["capability_evidence"]
    assert set(fixture["forbidden_commands"]) == FORBIDDEN_COMMANDS
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        result = collect_acceleration(case["gpu"])
        expected = case["expected"]
        assert result.gpu_present is expected["gpu_present"], case["case_id"]
        assert result.backend_visible is expected["backend_visible"], case["case_id"]
        assert result.workload_executed is False, case["case_id"]
        for capability in CAPABILITIES:
            claim = _claim_by_capability(result, capability)
            assert claim.label == expected["labels"][capability], case["case_id"]
            assert claim.readiness.value == expected["readiness"][capability], case["case_id"]
            assert claim.reported_value == expected["reported_values"][capability], case["case_id"]
            assert claim.driver_state == expected["driver_state"], case["case_id"]
            assert claim.unverified is expected["unverified"], case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.acceleration.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP07-T02"
    assert fixture["issue"] == 419
    assert fixture["parent"] == {"id": "UAD-E05-WP07", "issue": 135, "impl_issue": 418}
    assert fixture["subtask"] == {"id": "UAD-E05-WP07-T02-ST01", "issue": 452}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP07-T01",
        "UAD-E05-WP07-T02",
        "UAD-E05-WP07-T02-ST01",
    ]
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
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["privacy_gated_fields_excluded_from_catalogs"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    doc_text = ACCELERATION_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/acceleration.json" in doc_text
    assert "CAPABILITY_EVIDENCE" in doc_text
    assert "FORBIDDEN_COMMANDS" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
        "live_gpu_kernel_or_driver_probing",
        "fah_control_or_folding_commands",
        "disabled_driver_with_reported_backend",
        "unknown_driver_state_with_reported_backend",
        "untested_or_absent_capability_keys",
        "empty_or_whitespace_capability_claim",
        "unmapped_or_unsupported_backend_key",
        "absent_gpu_descriptor",
        "non_object_gpu_descriptor",
        "privacy_gated_identifiers_present",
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
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E05-WP07-T02"
    assert ev["issue"] == 419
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
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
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


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:9])
def test_replay_acceptance_cases_against_acceleration_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    result = collect_acceleration(case["input"]["gpu"])
    assert isinstance(result, GpuAcceleration)
    assert all(isinstance(c, AccelerationClaim) for c in result.claims)
    assert len(result.claims) == len(CAPABILITIES)
    assert result.workload_executed is False

    assert result.gpu_present is expected["gpu_present"] is observed["gpu_present"]
    assert result.backend_visible is expected["backend_visible"] is observed["backend_visible"]

    for capability in CAPABILITIES:
        claim = _claim_by_capability(result, capability)
        assert claim.label == expected["labels"][capability]
        assert claim.evidence_url == CAPABILITY_EVIDENCE[capability]["evidence_url"]
        assert claim.evidence_url.startswith("https://")
        assert (
            claim.readiness.value
            == expected["readiness"][capability]
            == observed["readiness"][capability]
            if "readiness" in observed
            else claim.readiness.value == expected["readiness"][capability]
        )
        assert claim.reported_value == expected["reported_values"][capability]
        assert claim.driver_state == expected["driver_state"] == observed["driver_state"]
        assert claim.unverified is expected["unverified"] is observed["unverified"] is True


def test_distinguishes_installed_gpu_visible_backend_and_untested_capability() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # Installed NVIDIA GPU: CUDA+OpenCL visible (positive), HIP untested (unknown).
    nv = collect_acceleration(
        cases["ACC-001-POSITIVE-NVIDIA-INSTALLED-VISIBLE-UNTESTED"]["input"]["gpu"]
    )
    assert nv.gpu_present is True
    assert nv.backend_visible is True
    assert {c.capability: c.readiness for c in nv.claims} == {
        "cuda": Readiness.POSITIVE,
        "opencl": Readiness.POSITIVE,
        "hip": Readiness.UNKNOWN,
    }

    # Installed GPU with zero reported capabilities: gpu_present=True, backend_visible=False, all unknown.
    untested = collect_acceleration(
        cases["ACC-003-BOUNDARY-INSTALLED-GPU-UNTESTED-CAPABILITIES"]["input"]["gpu"]
    )
    assert untested.gpu_present is True
    assert untested.backend_visible is False
    assert all(c.readiness is Readiness.UNKNOWN for c in untested.claims)
    assert all(c.reported_value is None for c in untested.claims)

    # Installed GPU with disabled driver: gpu_present=True, backend_visible=False, reported backends negative.
    disabled = collect_acceleration(
        cases["ACC-004-NEGATIVE-INSTALLED-GPU-DISABLED-DRIVER"]["input"]["gpu"]
    )
    assert disabled.gpu_present is True
    assert disabled.backend_visible is False
    assert {c.capability: c.readiness for c in disabled.claims} == {
        "cuda": Readiness.UNKNOWN,
        "opencl": Readiness.NEGATIVE,
        "hip": Readiness.NEGATIVE,
    }

    # Absent GPU (empty dict and blank vendor/device): gpu_present=False, backend_visible=False.
    absent_case = cases["ACC-007-BOUNDARY-ABSENT-GPU-DESCRIPTOR"]
    for key in ("gpu", "blank_vendor_device_gpu"):
        absent = collect_acceleration(absent_case["input"][key])
        assert absent.gpu_present is False
        assert absent.backend_visible is False
        assert all(c.driver_state == "unknown" for c in absent.claims)
        assert all(c.readiness is Readiness.UNKNOWN for c in absent.claims)


def test_unsupported_backend_key_ignored_and_unknown_driver_boundary() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    unsupported_case = cases["ACC-008-BOUNDARY-UNSUPPORTED-BACKEND-KEY-IGNORED"]
    res_unsupported = collect_acceleration(unsupported_case["input"]["gpu"])
    assert [c.capability for c in res_unsupported.claims] == list(CAPABILITIES)
    assert len(res_unsupported.claims) == unsupported_case["expected_outcome"]["claim_count"] == 3
    assert _claim_by_capability(res_unsupported, "opencl").readiness is Readiness.POSITIVE

    unknown_drv_case = cases["ACC-005-BOUNDARY-UNKNOWN-DRIVER-STATE-REPORTED-BACKEND"]
    res_unknown_drv = collect_acceleration(unknown_drv_case["input"]["gpu"])
    cuda_claim = _claim_by_capability(res_unknown_drv, "cuda")
    assert res_unknown_drv.gpu_present is True
    assert res_unknown_drv.backend_visible is False
    assert cuda_claim.driver_state == "unknown"
    assert cuda_claim.readiness is Readiness.UNKNOWN
    assert cuda_claim.reported_value == "12.2"


def test_privacy_gated_fields_excluded_and_malformed_input_fails_closed() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    for model in (GpuAcceleration, AccelerationClaim):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)

    privacy_case = cases["ACC-009-NEGATIVE-PRIVACY-GATED-FIELDS-EXCLUDED"]
    privacy_result = collect_acceleration(privacy_case["input"]["gpu"])
    serialized = json.dumps(asdict(privacy_result))
    for gated in PRIVACY_GATED_FIELDS:
        assert gated not in serialized
    for sentinel in (
        "example-placeholder-gpu-uuid-009",
        "example-placeholder-serial-009",
        "example-placeholder-cpid-009",
        "example-placeholder-tenant-009",
        "example-placeholder-raw-009",
    ):
        assert sentinel not in serialized
    assert privacy_case["expected_outcome"]["privacy_gated_fields_leaked"] == []
    assert privacy_case["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert privacy_case["expected_outcome"]["exported_to_software_catalog"] == []

    err_case = cases["ACC-010-NEGATIVE-MALFORMED-NON-OBJECT-INPUT-REFUSED"]
    for bad_key in ("gpu", "list_gpu", "null_gpu"):
        with pytest.raises(ValueError) as exc_info:
            collect_acceleration(err_case["input"][bad_key])
        assert err_case["expected_outcome"]["error_substring"] in str(exc_info.value)
    assert err_case["expected_outcome"]["fabricated_claims"] == 0
    assert err_case["observed_outcome"]["fabricated_claims"] == 0


def test_passive_boundary_forbids_probes_and_folding_commands() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "ACC-011-NEGATIVE-FORBIDDEN-PROBE-OR-COMMAND-REFUSED"
    ]
    assert set(case["input"]["forbidden_commands_attempted"]) == FORBIDDEN_COMMANDS
    assert set(case["input"]["forbidden_probe_modules"]) == PROBE_MODULES
    assert_no_probe_modules_loaded()

    module_source = ACCELERATION_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in sorted(PROBE_MODULES | {"ctypes", "subprocess", "socket"}):
        assert f"import {forbidden_import}" not in module_source
        assert f"from {forbidden_import}" not in module_source

    assert case["expected_outcome"]["refused"] is True
    assert case["expected_outcome"]["compute_opt_in_granted"] is False
    assert case["expected_outcome"]["workload_executed"] is False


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
        "ACC-001-POSITIVE-NVIDIA-INSTALLED-VISIBLE-UNTESTED",
        "ACC-002-POSITIVE-AMD-HIP-OPENCL-CUDA-UNTESTED",
        "ACC-003-BOUNDARY-INSTALLED-GPU-UNTESTED-CAPABILITIES",
        "ACC-004-NEGATIVE-INSTALLED-GPU-DISABLED-DRIVER",
        "ACC-007-BOUNDARY-ABSENT-GPU-DESCRIPTOR",
        "ACC-010-NEGATIVE-MALFORMED-NON-OBJECT-INPUT-REFUSED",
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

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
