"""Offline ST01 negative and boundary contract tests for UAD-E05-WP05-T02-ST01 (#450).

Replays every boundary and negative case in `tests/fixtures/planning/e05/cpu.json`
against the real Folding@home v8.5 CPU detection contract
(`collectors/foldingathome/cpu-detection/cpu_models.py`,
`collectors/foldingathome/cpu-detection/cpu_detector.py`,
`collectors/foldingathome/client.py`) and checks:
- Separate recording of `preconditions`, `input`, `expected_outcome`,
  `failure_state`, and `observed_outcome`, with `live_pass=False`,
  `not_a_live_pass=True`, and `synthetic_only=True`
- Unsupported platforms and permission denials (missing `info`, missing
  `info.version`, non-object snapshot, absent `cpus`, unknown `cpu`
  architecture, virtualized QEMU/KVM/Microsoft CPUs, legacy v7 fallback
  rejection, Origin/CORS rejection, and synthetic-only execution)
- Mocked absent-core, unknown-architecture, and virtualized CPU snapshot
  responses replayed through the real `detect_cpu` contract with zero workloads
  and zero native probes
- `user_data` observation envelope compliance (`schemas/observations/v1.json`)
  and three-collection separation (`docs/architecture/three-collections.md`).

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "cpu.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp05_t02_e05_wp05_t02_cpu.py"
FAH_DIR = ROOT / "collectors" / "foldingathome"
CPU_DETECTION_DIR = FAH_DIR / "cpu-detection"
CLIENT_MODULE_PATH = FAH_DIR / "client.py"
CPU_MODELS_PATH = CPU_DETECTION_DIR / "cpu_models.py"
CPU_DETECTOR_PATH = CPU_DETECTION_DIR / "cpu_detector.py"
CPU_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "cpu.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp05_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_cpu_detector_isolated() -> Any:
    """Load cpu_detector under a unique sys.modules key bound to ST01 cpu_models."""
    prev_models = sys.modules.get("cpu_models")
    sys.modules["cpu_models"] = _CPU_MODELS_MOD
    try:
        return _load_st01_module("uad_e05_wp05_t02_st01_cpu_detector", CPU_DETECTOR_PATH)
    finally:
        if prev_models is None:
            sys.modules.pop("cpu_models", None)
        else:
            sys.modules["cpu_models"] = prev_models


_CLIENT_MOD = _load_st01_module("uad_e05_wp05_t02_st01_client", CLIENT_MODULE_PATH)
_CPU_MODELS_MOD = _load_st01_module("uad_e05_wp05_t02_st01_cpu_models", CPU_MODELS_PATH)
_CPU_DETECTOR_MOD = _load_cpu_detector_isolated()

BoundaryError = _CLIENT_MOD.BoundaryError
DiscoveryState = _CLIENT_MOD.DiscoveryState
FORBIDDEN_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
Policy = _CLIENT_MOD.Policy
assess_client = _CLIENT_MOD.assess_client
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
classify_cmd = _CLIENT_MOD.classify_cmd

CONTRACT_VERSION_STR: str = _CPU_MODELS_MOD.CONTRACT_VERSION_STR
VENDOR_MARKERS: dict[str, str] = _CPU_MODELS_MOD.VENDOR_MARKERS
CpuObservation = _CPU_MODELS_MOD.CpuObservation
QualityState = _CPU_MODELS_MOD.QualityState

assert_no_probe_modules_loaded = _CPU_DETECTOR_MOD.assert_no_probe_modules_loaded
derive_vendor = _CPU_DETECTOR_MOD.derive_vendor
detect_cpu = _CPU_DETECTOR_MOD.detect_cpu

PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)

BOUNDARY_CASE_IDS = (
    "CPU-FAH-002-ABSENT-CORE-BOUNDARY",
    "CPU-FAH-003-ARCHITECTURE-UNKNOWN-BOUNDARY",
    "CPU-FAH-004-VIRTUALIZED-CPU-BOUNDARY",
    "CPU-FAH-005-ALL-CPU-FIELDS-ABSENT-BOUNDARY",
    "CPU-FAH-006-PRIVACY-GATED-AND-INVALID-CPUS-BOUNDARY",
)

NEGATIVE_CASE_IDS = (
    "CPU-FAH-007-MISSING-VERSION-NEGATIVE",
    "CPU-FAH-008-MISSING-INFO-NEGATIVE",
    "CPU-FAH-009-NON-DICT-SNAPSHOT-NEGATIVE",
)

POSITIVE_CASE_IDS = ("CPU-FAH-001-NORMAL-INTEL-POSITIVE",)

T01_CASE_IDS = (
    "normal_intel",
    "absent_core_count",
    "architecture_unknown",
    "virtualized_cpu",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


def _detect_cpu(snapshot: Any) -> Any:
    """Invoke detect_cpu with the ST01 client module bound for BoundaryError identity."""
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        return detect_cpu(snapshot)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client


def test_st01_module_isolation_and_fixture_lineage() -> None:
    for mod_key in (
        "uad_e05_wp05_t02_st01_client",
        "uad_e05_wp05_t02_st01_cpu_models",
        "uad_e05_wp05_t02_st01_cpu_detector",
    ):
        assert mod_key in sys.modules

    assert PARENT_TEST_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert CPU_DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert not (ROOT / "db").exists()

    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E05-WP05-T02"
    assert fixture["issue"] == 415
    assert fixture["subtask"] == {"id": "UAD-E05-WP05-T02-ST01", "issue": 450}
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["zero_workloads_executed"] is True
    assert pre["zero_native_probes_loaded"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["private_lineage_schema"] == "user_data"
    assert arch["unverified_fields_explicit"] is True
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False


def test_st01_expected_and_observed_outcomes_recorded_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == (
        POSITIVE_CASE_IDS + BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS
    )

    for case in cases:
        cid = case["case_id"]
        pre = case["preconditions"]
        inp = case["input"]
        expected = case["expected_outcome"]
        failure = case["failure_state"]
        observed = case["observed_outcome"]

        assert expected is not observed, cid
        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["zero_workloads_executed"] is True, cid
        assert pre["compute_opt_in_granted"] is False, cid
        assert pre["target_collection"] == "user_data", cid
        assert inp["target_collection"] == "user_data", cid
        assert failure["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid
        assert "live_pass" not in expected, cid
        assert expected["workload_executed"] is False, cid
        assert observed["workload_executed"] is False, cid


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_entries = {
        "missing_info_branch": "BOUNDARY_ERROR_MISSING_INFO",
        "missing_info_version": "BOUNDARY_ERROR_MISSING_VERSION",
        "non_object_snapshot_payload": "BOUNDARY_ERROR_NON_OBJECT_SNAPSHOT",
        "absent_core_count_unverified": "UNVERIFIED_FIELDS_NULL",
        "architecture_unknown_unverified": "UNVERIFIED_FIELDS_NULL",
        "virtualized_cpu_and_unmatched_vendor": "NEVER_INFERRED",
        "legacy_v7_and_origin_rejected": "PERMISSION_DENIED_OR_UNSUPPORTED",
        "live_host_execution": "SYNTHETIC_ONLY",
    }
    assert set(unsupported.keys()) == set(expected_entries.keys())
    for key, disposition in expected_entries.items():
        entry = unsupported[key]
        assert entry["disposition"] == disposition, key
        assert entry["reason"], key
        assert entry["not_a_live_pass"] is True, key

    # Verify client assessment behaviors behind legacy_v7_and_origin_rejected.
    missing_decision = assess_client({"installed": False, "running": False})
    assert missing_decision.state is DiscoveryState.MISSING
    assert missing_decision.side_effects == ()

    stopped_decision = assess_client({"installed": True, "running": False})
    assert stopped_decision.state is DiscoveryState.STOPPED
    assert stopped_decision.side_effects == ()

    v7_decision = assess_client(
        {"installed": True, "running": True, "version": "7.6.21", "reachable": True}
    )
    assert v7_decision.state is DiscoveryState.UNSUPPORTED
    assert v7_decision.side_effects == ()

    unreachable_decision = assess_client(
        {"installed": True, "running": True, "version": "8.5.7", "reachable": False}
    )
    assert unreachable_decision.state is DiscoveryState.UNAVAILABLE
    assert "36330" in unreachable_decision.reason
    assert unreachable_decision.side_effects == ()

    origin_decision = assess_client(
        {
            "installed": True,
            "running": True,
            "version": "8.5.7",
            "reachable": True,
            "origin_rejected": True,
        }
    )
    assert origin_decision.state is DiscoveryState.PERMISSION_DENIED
    assert "config.xml" in origin_decision.reason
    assert origin_decision.side_effects == ()


@pytest.mark.parametrize("case_id", BOUNDARY_CASE_IDS)
def test_st01_replay_boundary_cases_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "boundary"

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["error_expected"] is False
    assert failure["not_a_live_pass"] is True
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True

    obs = _detect_cpu(case["input"]["snapshot"])
    assert isinstance(obs, CpuObservation)

    # Assert contract output against expected_outcome separately.
    assert expected["parsed"] is True
    assert obs.architecture == expected["architecture"]
    assert obs.vendor == expected["vendor"]
    assert obs.brand == expected["brand"]
    assert obs.logical_processors == expected["logical_processors"]
    assert obs.physical_cores is None and expected["physical_cores"] is None
    assert obs.quality_state.value == expected["quality_state"]
    assert list(obs.unknown_fields) == expected["unknown_fields"]
    assert obs.workload_executed is False and expected["workload_executed"] is False

    # Assert contract output against observed_outcome separately.
    assert observed["parsed"] is True
    assert obs.architecture == observed["architecture"]
    assert obs.vendor == observed["vendor"]
    assert obs.brand == observed["brand"]
    assert obs.logical_processors == observed["logical_processors"]
    assert obs.physical_cores is None and observed["physical_cores"] is None
    assert obs.quality_state.value == observed["quality_state"]
    assert list(obs.unknown_fields) == observed["unknown_fields"]
    assert obs.workload_executed is False and observed["workload_executed"] is False

    obs_field_names = {f.name for f in fields(obs)}
    assert obs_field_names.isdisjoint(PRIVACY_GATED_FIELDS)
    if expected.get("privacy_gated_fields_excluded"):
        info = case["input"]["snapshot"]["info"]
        assert PRIVACY_GATED_FIELDS <= set(info.keys())
        for gated in PRIVACY_GATED_FIELDS:
            assert not hasattr(obs, gated)

    with pytest.raises(FrozenInstanceError):
        setattr(obs, "physical_cores", 8)

    assert_no_probe_modules_loaded()


@pytest.mark.parametrize("case_id", NEGATIVE_CASE_IDS)
def test_st01_replay_negative_cases_fail_closed_with_boundary_error(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "negative"

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["error_expected"] is True
    assert failure["not_a_live_pass"] is True
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True

    with pytest.raises(BoundaryError) as exc_info:
        _detect_cpu(case["input"]["snapshot"])

    err_text = str(exc_info.value)
    assert expected["parsed"] is False
    assert expected["expected_exception"] == "BoundaryError"
    assert expected["error_substring"] in err_text
    assert expected["workload_executed"] is False

    assert observed["parsed"] is False
    assert observed["exception_raised"] == "BoundaryError"
    assert observed["error_substring"] in err_text
    assert observed["workload_executed"] is False

    assert_no_probe_modules_loaded()


def test_st01_replay_t01_cases_and_positive_case() -> None:
    fixture = _load_fixture()
    assert tuple(c["case_id"] for c in fixture["cases"]) == T01_CASE_IDS
    for case in fixture["cases"]:
        obs = _detect_cpu({"info": case["info"]})
        exp = case["expected"]
        assert obs.architecture == exp["architecture"], case["case_id"]
        assert obs.vendor == exp["vendor"], case["case_id"]
        assert obs.brand == exp["brand"], case["case_id"]
        assert obs.logical_processors == exp["logical_processors"], case["case_id"]
        assert obs.physical_cores is None, case["case_id"]
        assert obs.quality_state.value == exp["quality"], case["case_id"]
        assert obs.workload_executed is False, case["case_id"]

    pos = _cases_by_id(fixture["acceptance_cases"])[POSITIVE_CASE_IDS[0]]
    pos_obs = _detect_cpu(pos["input"]["snapshot"])
    assert pos_obs.architecture == pos["expected_outcome"]["architecture"]
    assert pos_obs.vendor == pos["expected_outcome"]["vendor"]
    assert pos_obs.brand == pos["expected_outcome"]["brand"]
    assert pos_obs.logical_processors == pos["expected_outcome"]["logical_processors"]
    assert pos_obs.physical_cores is None
    assert pos_obs.quality_state is QualityState.OBSERVED
    assert pos_obs.unknown_fields == ()
    assert pos_obs.workload_executed is False


def test_st01_mocked_absent_core_unknown_arch_and_virtualized_cpu_responses() -> None:
    mock_receiver = Mock()
    mock_receiver.side_effect = [
        {
            "info": {
                "version": "8.5.7",
                "os": "linux",
                "cpu": "amd64",
                "cpu_brand": "AMD Ryzen 9 7950X",
            }
        },
        {
            "info": {
                "version": "8.5.7",
                "os": "linux",
                "cpu_brand": "Synthetic Unknown Brand",
                "cpus": 16,
            }
        },
        {
            "info": {
                "version": "8.5.7",
                "os": "linux",
                "cpu": "x86_64",
                "cpu_brand": "QEMU Virtual CPU version 2.5+",
                "cpus": 4,
            }
        },
        {
            "info": {
                "version": "8.5.7",
                "os": "linux",
                "cpu": "x86_64",
                "cpu_brand": "Common KVM processor",
                "cpus": 2,
            }
        },
    ]

    absent_core_obs = _detect_cpu(mock_receiver())
    assert absent_core_obs.vendor == "AMD"
    assert absent_core_obs.logical_processors is None
    assert absent_core_obs.physical_cores is None
    assert absent_core_obs.quality_state is QualityState.PARTIAL
    assert absent_core_obs.unknown_fields == ("cpus",)
    assert absent_core_obs.workload_executed is False

    unknown_arch_obs = _detect_cpu(mock_receiver())
    assert unknown_arch_obs.architecture is None
    assert unknown_arch_obs.vendor is None
    assert unknown_arch_obs.logical_processors == 16
    assert unknown_arch_obs.physical_cores is None
    assert unknown_arch_obs.quality_state is QualityState.PARTIAL
    assert unknown_arch_obs.unknown_fields == ("cpu",)
    assert unknown_arch_obs.workload_executed is False

    qemu_obs = _detect_cpu(mock_receiver())
    assert qemu_obs.architecture == "x86_64"
    assert qemu_obs.vendor == "QEMU"
    assert qemu_obs.logical_processors == 4
    assert qemu_obs.physical_cores is None
    assert qemu_obs.quality_state is QualityState.OBSERVED
    assert qemu_obs.unknown_fields == ()
    assert qemu_obs.workload_executed is False

    kvm_obs = _detect_cpu(mock_receiver())
    assert kvm_obs.vendor == "KVM"
    assert kvm_obs.physical_cores is None
    assert kvm_obs.workload_executed is False

    assert mock_receiver.call_count == 4
    assert_no_probe_modules_loaded()


def test_st01_additional_boundary_and_passive_frame_controls() -> None:
    empty_strings_obs = _detect_cpu(
        {"info": {"version": "8.5.7", "cpu": "", "cpu_brand": "", "cpus": "16"}}
    )
    assert empty_strings_obs.architecture is None
    assert empty_strings_obs.brand is None
    assert empty_strings_obs.vendor is None
    assert empty_strings_obs.logical_processors is None
    assert empty_strings_obs.physical_cores is None
    assert empty_strings_obs.quality_state is QualityState.UNKNOWN
    assert empty_strings_obs.unknown_fields == ("cpus", "cpu", "cpu_brand")

    for bad_snapshot in (
        None,
        "not-a-dict",
        {"info": None},
        {"info": {"version": ""}},
        {"info": {"version": 857}},
    ):
        with pytest.raises(BoundaryError):
            _detect_cpu(bad_snapshot)

    for cmd in sorted(FORBIDDEN_COMMANDS):
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": cmd})

    assert derive_vendor("Microsoft Hv Virtual CPU") == "Microsoft"
    assert derive_vendor("Arm Neoverse N1") == "ARM"
    assert derive_vendor(None) is None
    assert_no_probe_modules_loaded()


def test_st01_synthetic_observation_lineage_and_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_with_envelopes = [
        case for case in fixture["acceptance_cases"] if "synthetic_observation" in case["input"]
    ]
    assert len(cases_with_envelopes) == 4

    for case in cases_with_envelopes:
        cid = case["case_id"]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert isinstance(record["raw_value"], dict), cid
        assert record["quality"]["state"] in allowed_quality_states, cid
        assert record["quality"]["state"] == case["expected_outcome"]["quality_state"], cid
        normalized = record["normalized_value"]
        assert normalized["physical_cores"] is None, cid
        assert normalized["workload_executed"] is False, cid
        assert "physical_cores" in normalized["unverified_fields"], cid
