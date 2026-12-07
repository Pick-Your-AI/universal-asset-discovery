"""Offline ST01 negative and boundary contract tests for UAD-E05-WP06-T02-ST01 (#451).

Replays every boundary, negative, and positive case in
``tests/fixtures/planning/e05/gpu.json`` against the real Folding@home v8.5 GPU
detection contract (``collectors/foldingathome/gpu-detection/gpu_models.py``,
``collectors/foldingathome/gpu-detection/gpu_detector.py``,
``collectors/foldingathome/client.py``) and verifies:
- Separate recording and assertion of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome``, with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``synthetic_only=True``
- Unsupported platforms and permissions (disabled driver listing, missing
  accelerator metadata, absent/empty ``info.gpus``, configured pools vs.
  physical devices, malformed snapshot boundary, invalid ``info.gpus``
  entries/types, forbidden ``hardware_catalog`` keys, native probe / command
  frame denial, and synthetic-only execution)
- Mocked mixed GPU providers, multiple identical devices (with and without PCI),
  and disabled driver listings replayed through the real ``read_info_gpus`` and
  ``to_catalog_claim`` contracts with zero workloads and zero native probes
- PostgreSQL three-collection separation (``user_data`` vs.
  ``hardware_catalog`` / ``software_catalog``) and
  ``schemas/observations/v1.json`` envelope compliance.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "gpu.json"
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e05_wp06_t02_e05_wp06_t02_gpu.py"
)
FAH_DIR = ROOT / "collectors" / "foldingathome"
GPU_DETECTION_DIR = FAH_DIR / "gpu-detection"
CLIENT_MODULE_PATH = FAH_DIR / "client.py"
GPU_MODELS_PATH = GPU_DETECTION_DIR / "gpu_models.py"
GPU_DETECTOR_PATH = GPU_DETECTION_DIR / "gpu_detector.py"
UNIT_TEST_PATH = GPU_DETECTION_DIR / "test_fah_gpu_detection.py"
GPU_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "gpu.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp06_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_gpu_detector_isolated() -> Any:
    """Load gpu_detector under a unique sys.modules key bound to ST01 gpu_models."""
    prev_models = sys.modules.get("gpu_models")
    sys.modules["gpu_models"] = _GPU_MODELS_MOD
    try:
        return _load_st01_module("uad_e05_wp06_t02_st01_gpu_detector", GPU_DETECTOR_PATH)
    finally:
        if prev_models is None:
            sys.modules.pop("gpu_models", None)
        else:
            sys.modules["gpu_models"] = prev_models


_CLIENT_MOD = _load_st01_module("uad_e05_wp06_t02_st01_client", CLIENT_MODULE_PATH)
_GPU_MODELS_MOD = _load_st01_module("uad_e05_wp06_t02_st01_gpu_models", GPU_MODELS_PATH)
_GPU_DETECTOR_MOD = _load_gpu_detector_isolated()

BoundaryError = _CLIENT_MOD.BoundaryError
DiscoveryState = _CLIENT_MOD.DiscoveryState
FORBIDDEN_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
Policy = _CLIENT_MOD.Policy
assess_client = _CLIENT_MOD.assess_client
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
classify_cmd = _CLIENT_MOD.classify_cmd

CONTRACT_VERSION_STR: str = _GPU_MODELS_MOD.CONTRACT_VERSION_STR
FORBIDDEN_CATALOG_KEYS: frozenset[str] = _GPU_MODELS_MOD.FORBIDDEN_CATALOG_KEYS
ClaimState = _GPU_MODELS_MOD.ClaimState
GpuCatalogAdmissionError = _GPU_MODELS_MOD.GpuCatalogAdmissionError
GpuDetectionError = _GPU_MODELS_MOD.GpuDetectionError
GpuObservation = _GPU_MODELS_MOD.GpuObservation
MappingState = _GPU_MODELS_MOD.MappingState
QualityState = _GPU_MODELS_MOD.QualityState
assert_catalog_admissible = _GPU_MODELS_MOD.assert_catalog_admissible
to_catalog_claim = _GPU_MODELS_MOD.to_catalog_claim

assert_no_probe_modules_loaded = _GPU_DETECTOR_MOD.assert_no_probe_modules_loaded
parse_configured_pool = _GPU_DETECTOR_MOD.parse_configured_pool
parse_gpu_entry = _GPU_DETECTOR_MOD.parse_gpu_entry
read_configured_pools = _GPU_DETECTOR_MOD.read_configured_pools
read_info_gpus = _GPU_DETECTOR_MOD.read_info_gpus

T01_CASE_IDS = (
    "case_mixed_providers",
    "case_multiple_identical_devices_no_pci",
    "case_identical_devices_distinct_pci",
    "case_disabled_driver_listing",
    "case_missing_accelerator_metadata",
)

POSITIVE_CASE_IDS = (
    "FAH-GPU-001-MIXED-PROVIDERS",
    "FAH-GPU-002-MULTIPLE-IDENTICAL-NO-PCI",
    "FAH-GPU-003-IDENTICAL-DISTINCT-PCI",
)

BOUNDARY_CASE_IDS = (
    "FAH-GPU-004-DISABLED-DRIVER-LISTING",
    "FAH-GPU-005-MISSING-ACCELERATOR-METADATA",
    "FAH-GPU-006-ABSENT-OR-EMPTY-INFO-GPUS",
    "FAH-GPU-007-CONFIGURED-POOLS-AND-SOURCE-SCOPED-ALIASES",
)

NEGATIVE_CASE_IDS = (
    "FAH-GPU-008-DICT-KEYED-AND-INVALID-INFO-GPUS",
    "FAH-GPU-009-FORBIDDEN-CATALOG-KEYS-REJECTED",
    "FAH-GPU-010-MALFORMED-SNAPSHOT-AND-COMMAND-FRAME-REFUSED",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


def _read_info_gpus(
    snapshot: Any,
    *,
    source_id: str = "fah-local",
    source_record_id: str | None = None,
) -> list[Any]:
    """Invoke read_info_gpus with the ST01 client module bound for BoundaryError identity."""
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        return read_info_gpus(
            snapshot, source_id=source_id, source_record_id=source_record_id
        )
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client


def _read_configured_pools(
    snapshot: Any,
    *,
    source_id: str = "fah-local",
    source_record_id: str | None = None,
) -> list[Any]:
    """Invoke read_configured_pools with the ST01 client module bound."""
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        return read_configured_pools(
            snapshot, source_id=source_id, source_record_id=source_record_id
        )
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client


def test_st01_module_isolation_and_fixture_lineage() -> None:
    for mod_key in (
        "uad_e05_wp06_t02_st01_client",
        "uad_e05_wp06_t02_st01_gpu_models",
        "uad_e05_wp06_t02_st01_gpu_detector",
    ):
        assert mod_key in sys.modules

    for path in (
        PARENT_TEST_PATH,
        FIXTURE_PATH,
        UNIT_TEST_PATH,
        GPU_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing path: {path.name}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E05-WP06-T02"
    assert fixture["issue"] == 417
    assert fixture["subtask"] == {"id": "UAD-E05-WP06-T02-ST01", "issue": 451}
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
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
    assert pre["native_accelerator_imports_allowed"] is False
    assert pre["socket_io_allowed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["legacy_v7_port_36330_allowed"] is False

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
    assert arch["forbidden_catalog_keys_excluded"] is True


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
        assert pre["gpu_probing_allowed"] is False, cid
        assert pre["compute_opt_in_granted"] is False, cid
        assert inp["target_collection"] in {"user_data", "hardware_catalog"}, cid
        assert failure["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid
        assert "live_pass" not in expected, cid
        assert expected["workload_executed"] is False, cid
        assert observed["workload_executed"] is False, cid


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_dispositions = {
        "disabled_driver_listing": "partial_unverified_ambiguous_never_inferred_functional",
        "missing_accelerator_metadata": "unknown_unmapped_explicit_unknown_fields",
        "absent_or_empty_info_gpus": "unknown_empty_observation_list_never_no_gpu",
        "configured_pools_as_devices": "unmapped_pool_refused_from_hardware_catalog",
        "malformed_snapshot_boundary": "fail_closed_boundary_error_zero_fabrication",
        "invalid_info_gpus_entry_or_type": "fail_closed_gpu_detection_error",
        "forbidden_catalog_keys_present": "fail_closed_catalog_admission_error",
        "native_probing_or_command_frame": "deny_by_default_zero_side_effects",
        "live_host_execution": "forbidden_offline_synthetic_only",
    }
    assert set(unsupported.keys()) == set(expected_dispositions.keys())
    for key, disposition in expected_dispositions.items():
        entry = unsupported[key]
        assert entry["disposition"] == disposition, key
        assert entry["not_a_live_pass"] is True, key
        assert entry["reason"], key

    assert set(unsupported["forbidden_catalog_keys_present"]["excluded_keys"]) == (
        FORBIDDEN_CATALOG_KEYS
    )
    assert unsupported["live_host_execution"]["live_pass"] is False

    # Verify client discovery permission/unsupported states remain passive and side-effect free.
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


def test_st01_replay_boundary_disabled_driver_and_missing_metadata() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # FAH-GPU-004: Disabled driver listing
    c4 = cases["FAH-GPU-004-DISABLED-DRIVER-LISTING"]
    assert c4["classification"] == "boundary"
    assert c4["failure_state"]["failed"] is False
    assert c4["failure_state"]["not_a_live_pass"] is True
    obs4 = _read_info_gpus(
        c4["input"]["snapshot"],
        source_id=c4["input"]["source_id"],
        source_record_id=c4["input"]["source_record_id"],
    )
    exp4 = c4["expected_outcome"]
    got4 = c4["observed_outcome"]

    assert len(obs4) == exp4["observation_count"] == 1
    assert obs4[0].driver_state == exp4["driver_state"] == "disabled"
    assert [o.mapping_state.value for o in obs4] == exp4["mapping_states"]
    assert [o.quality_state.value for o in obs4] == exp4["quality_states"]
    assert [o.claim_state.value for o in obs4] == exp4["claim_states"]
    assert [list(o.unverified_fields) for o in obs4] == exp4["unverified_fields"]
    assert obs4[0].capability_claims["opencl"] == exp4["opencl_claim"]
    assert exp4["inferred_functional"] is False
    assert exp4["workload_executed"] is False

    assert got4["offline_verification"] is True
    assert got4["live_pass"] is False
    assert len(obs4) == got4["observation_count"]
    assert obs4[0].driver_state == got4["driver_state"]
    assert [o.mapping_state.value for o in obs4] == got4["mapping_states"]
    assert [o.quality_state.value for o in obs4] == got4["quality_states"]
    assert [o.claim_state.value for o in obs4] == got4["claim_states"]
    assert [list(o.unverified_fields) for o in obs4] == got4["unverified_fields"]
    assert got4["workload_executed"] is False

    with pytest.raises(FrozenInstanceError):
        setattr(obs4[0], "driver_state", "active")

    # FAH-GPU-005: Missing accelerator metadata
    c5 = cases["FAH-GPU-005-MISSING-ACCELERATOR-METADATA"]
    assert c5["classification"] == "boundary"
    assert c5["failure_state"]["failed"] is False
    assert c5["failure_state"]["not_a_live_pass"] is True
    obs5 = _read_info_gpus(
        c5["input"]["snapshot"],
        source_id=c5["input"]["source_id"],
        source_record_id=c5["input"]["source_record_id"],
    )
    exp5 = c5["expected_outcome"]
    got5 = c5["observed_outcome"]

    assert len(obs5) == exp5["observation_count"] == 1
    assert [o.mapping_state.value for o in obs5] == exp5["mapping_states"]
    assert [o.quality_state.value for o in obs5] == exp5["quality_states"]
    assert [o.claim_state.value for o in obs5] == exp5["claim_states"]
    assert [list(o.unknown_fields) for o in obs5] == exp5["unknown_fields"]
    assert [list(o.unverified_fields) for o in obs5] == exp5["unverified_fields"]
    assert exp5["workload_executed"] is False

    assert got5["offline_verification"] is True
    assert got5["live_pass"] is False
    assert len(obs5) == got5["observation_count"]
    assert [o.mapping_state.value for o in obs5] == got5["mapping_states"]
    assert [o.quality_state.value for o in obs5] == got5["quality_states"]
    assert [o.claim_state.value for o in obs5] == got5["claim_states"]
    assert [list(o.unknown_fields) for o in obs5] == got5["unknown_fields"]
    assert got5["workload_executed"] is False

    assert_no_probe_modules_loaded()


def test_st01_replay_boundary_absent_gpus_and_configured_pools() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # FAH-GPU-006: Absent or empty info.gpus
    c6 = cases["FAH-GPU-006-ABSENT-OR-EMPTY-INFO-GPUS"]
    assert c6["classification"] == "boundary"
    assert c6["failure_state"]["failed"] is False
    assert c6["failure_state"]["not_a_live_pass"] is True
    counts = [
        len(_read_info_gpus(snap, source_id=c6["input"]["source_id"]))
        for snap in c6["input"]["snapshots"]
    ]
    exp6 = c6["expected_outcome"]
    got6 = c6["observed_outcome"]

    assert counts == exp6["observation_counts"] == [0, 0, 0, 0]
    assert exp6["assumed_no_gpu"] is False
    assert exp6["workload_executed"] is False

    assert got6["offline_verification"] is True
    assert got6["live_pass"] is False
    assert counts == got6["observation_counts"]
    assert got6["assumed_no_gpu"] is False
    assert got6["workload_executed"] is False

    # FAH-GPU-007: Configured pools and source-scoped aliases
    c7 = cases["FAH-GPU-007-CONFIGURED-POOLS-AND-SOURCE-SCOPED-ALIASES"]
    assert c7["classification"] == "boundary"
    assert c7["failure_state"]["failed"] is True
    assert c7["failure_state"]["error_type"] == "GpuCatalogAdmissionError"
    assert c7["failure_state"]["not_a_live_pass"] is True

    src_a, src_b = c7["input"]["source_ids"]
    snapshot = c7["input"]["snapshot"]
    phys_a = _read_info_gpus(snapshot, source_id=src_a)
    phys_b = _read_info_gpus(snapshot, source_id=src_b)
    pools_a = _read_configured_pools(snapshot, source_id=src_a)

    exp7 = c7["expected_outcome"]
    got7 = c7["observed_outcome"]

    assert len(phys_a) == exp7["physical_count"] == got7["physical_count"] == 1
    assert len(pools_a) == exp7["pool_count"] == got7["pool_count"] == 2
    assert [p.kind for p in pools_a] == exp7["pool_kinds"]
    assert [p.mapping_state.value for p in pools_a] == exp7["pool_mapping_states"]
    assert [p.instance_alias for p in pools_a] == exp7["pool_aliases"]
    assert phys_a[0].instance_alias == exp7["source_a_physical_alias"]
    assert phys_b[0].instance_alias == exp7["source_b_physical_alias"]
    assert (phys_a[0].instance_alias != phys_b[0].instance_alias) is got7[
        "source_aliases_distinct"
    ]

    rejected_pools = 0
    for pool in pools_a:
        with pytest.raises(GpuCatalogAdmissionError):
            to_catalog_claim(pool)
        rejected_pools += 1
    assert rejected_pools == len(pools_a)
    assert exp7["pool_catalog_exception"] == "GpuCatalogAdmissionError"
    assert got7["pool_catalog_rejected"] is True
    assert got7["offline_verification"] is True
    assert got7["live_pass"] is False

    assert_no_probe_modules_loaded()


def test_st01_replay_negative_cases_fail_closed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # FAH-GPU-008: Dict-keyed info.gpus + invalid info.gpus entries/types
    c8 = cases["FAH-GPU-008-DICT-KEYED-AND-INVALID-INFO-GPUS"]
    assert c8["classification"] == "negative"
    assert c8["failure_state"]["failed"] is True
    assert c8["failure_state"]["error_type"] == "GpuDetectionError"
    assert c8["failure_state"]["not_a_live_pass"] is True

    dict_obs = _read_info_gpus(
        c8["input"]["dict_snapshot"], source_id=c8["input"]["source_id"]
    )
    exp8 = c8["expected_outcome"]
    got8 = c8["observed_outcome"]

    assert len(dict_obs) == exp8["dict_observation_count"] == got8["dict_observation_count"]
    assert dict_obs[0].mapping_state.value == exp8["dict_mapping_state"]

    rejected_invalid = 0
    for bad_snap in c8["input"]["invalid_snapshots"]:
        with pytest.raises(GpuDetectionError):
            _read_info_gpus(bad_snap, source_id=c8["input"]["source_id"])
        rejected_invalid += 1
    assert (
        rejected_invalid
        == exp8["invalid_rejected_count"]
        == got8["invalid_rejected_count"]
        == 4
    )
    assert exp8["error_type"] == got8["error_type"] == "GpuDetectionError"
    assert exp8["claims_fabricated"] == got8["claims_fabricated"] == 0
    assert got8["offline_verification"] is True
    assert got8["live_pass"] is False

    with pytest.raises(GpuDetectionError):
        parse_gpu_entry(
            {"vendor": "nvidia"}, ordinal=-1, source_id=c8["input"]["source_id"]
        )
    with pytest.raises(GpuDetectionError):
        parse_configured_pool("not-a-dict", ordinal=0, source_id=c8["input"]["source_id"])
    with pytest.raises(GpuDetectionError):
        _read_configured_pools(
            {"info": {"version": "8.5.7"}, "gpus": "invalid-pools"},
            source_id=c8["input"]["source_id"],
        )

    # FAH-GPU-009: Forbidden hardware_catalog keys rejected
    c9 = cases["FAH-GPU-009-FORBIDDEN-CATALOG-KEYS-REJECTED"]
    assert c9["classification"] == "negative"
    assert c9["failure_state"]["failed"] is True
    assert c9["failure_state"]["error_type"] == "GpuCatalogAdmissionError"
    assert c9["failure_state"]["not_a_live_pass"] is True

    exp9 = c9["expected_outcome"]
    got9 = c9["observed_outcome"]
    clean_claim = c9["input"]["base_clean_claim"]
    assert_catalog_admissible(clean_claim)
    assert exp9["clean_claim_admitted"] is True

    sentinel = c9["input"]["synthetic_sentinel_value"]
    rejected_keys = 0
    for forbidden in FORBIDDEN_CATALOG_KEYS:
        with pytest.raises(GpuCatalogAdmissionError):
            assert_catalog_admissible({**clean_claim, forbidden: sentinel})
        rejected_keys += 1
    assert (
        rejected_keys
        == exp9["forbidden_key_count_rejected"]
        == got9["forbidden_key_count_rejected"]
        == 9
    )

    with pytest.raises(GpuCatalogAdmissionError):
        assert_catalog_admissible(c9["input"]["nested_forbidden_claim"])
    assert exp9["nested_forbidden_rejected"] is got9["nested_forbidden_rejected"] is True
    assert exp9["error_type"] == got9["error_type"] == "GpuCatalogAdmissionError"
    assert got9["offline_verification"] is True
    assert got9["live_pass"] is False

    # FAH-GPU-010: Malformed snapshots and forbidden command frames refused
    c10 = cases["FAH-GPU-010-MALFORMED-SNAPSHOT-AND-COMMAND-FRAME-REFUSED"]
    assert c10["classification"] == "negative"
    assert c10["failure_state"]["failed"] is True
    assert c10["failure_state"]["error_type"] == "BoundaryError"
    assert c10["failure_state"]["not_a_live_pass"] is True

    exp10 = c10["expected_outcome"]
    got10 = c10["observed_outcome"]

    rejected_malformed = 0
    for malformed in c10["input"]["malformed_snapshots"]:
        with pytest.raises(BoundaryError):
            _read_info_gpus(malformed, source_id=c10["input"]["source_id"])
        rejected_malformed += 1
    assert (
        rejected_malformed
        == exp10["malformed_rejected_count"]
        == got10["malformed_rejected_count"]
        == 4
    )

    rejected_frames = 0
    for frame in c10["input"]["forbidden_command_frames"]:
        assert classify_cmd(frame["cmd"], frame.get("action")) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame(frame)
        rejected_frames += 1
    assert (
        rejected_frames
        == exp10["forbidden_frames_rejected_count"]
        == got10["forbidden_frames_rejected_count"]
        == 3
    )

    for cmd in sorted(FORBIDDEN_COMMANDS):
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": cmd})

    assert exp10["error_type"] == got10["error_type"] == "BoundaryError"
    assert exp10["claims_fabricated"] == got10["claims_fabricated"] == 0
    assert exp10["runtime_crashed"] is got10["runtime_crashed"] is False
    assert (
        exp10["native_probe_modules_loaded"]
        is got10["native_probe_modules_loaded"]
        is False
    )
    assert got10["offline_verification"] is True
    assert got10["live_pass"] is False

    assert_no_probe_modules_loaded()


def test_st01_replay_t01_and_positive_cases_with_catalog_boundary() -> None:
    fixture = _load_fixture()
    assert tuple(c["case_id"] for c in fixture["cases"]) == T01_CASE_IDS
    entries_by_id = {e["entry_id"]: e for e in fixture["info_gpus"]}

    for case in fixture["cases"]:
        snapshot = {
            "info": {
                "version": "8.5.7",
                "gpus": [entries_by_id[i] for i in case["entry_ids"]],
            }
        }
        observations = _read_info_gpus(snapshot, source_id="synthetic-source-a")
        expected = case["expected"]
        if case["case_id"] == "case_mixed_providers":
            for eid, obs in zip(case["entry_ids"], observations):
                assert obs.quality_state.value == expected[eid]["quality"], eid
                assert obs.mapping_state.value == expected[eid]["mapping"], eid
        else:
            for obs in observations:
                assert obs.quality_state.value == expected["quality"], case["case_id"]
                assert obs.mapping_state.value == expected["mapping"], case["case_id"]

    cases = _cases_by_id(fixture["acceptance_cases"])
    for pos_id in POSITIVE_CASE_IDS:
        case = cases[pos_id]
        assert case["classification"] == "positive"
        assert case["failure_state"]["failed"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        obs = _read_info_gpus(
            case["input"]["snapshot"],
            source_id=case["input"]["source_id"],
            source_record_id=case["input"]["source_record_id"],
        )
        exp = case["expected_outcome"]
        got = case["observed_outcome"]
        assert all(isinstance(o, GpuObservation) for o in obs)
        assert len(obs) == exp["observation_count"] == got["observation_count"]
        assert [o.mapping_state.value for o in obs] == exp["mapping_states"] == got["mapping_states"]
        assert [o.quality_state.value for o in obs] == exp["quality_states"] == got["quality_states"]
        assert [o.claim_state.value for o in obs] == exp["claim_states"] == got["claim_states"]
        assert [list(o.unknown_fields) for o in obs] == exp["unknown_fields"]
        assert [list(o.unverified_fields) for o in obs] == exp["unverified_fields"]
        assert got["offline_verification"] is True
        assert got["live_pass"] is False

    c1_obs = _read_info_gpus(
        cases["FAH-GPU-001-MIXED-PROVIDERS"]["input"]["snapshot"],
        source_id="synthetic-source-a",
        source_record_id="fah-gpu-synthetic-001",
    )
    nv_claim = to_catalog_claim(c1_obs[0])
    assert set(nv_claim.keys()).isdisjoint(FORBIDDEN_CATALOG_KEYS)
    for omitted in ("instance_alias", "ordinal", "vram_bytes"):
        assert omitted not in nv_claim
    assert "synthetic-source-a::gpu::0" in json.dumps(asdict(c1_obs[0]))


def test_st01_mocked_mixed_providers_identical_devices_and_disabled_driver() -> None:
    """Mock mixed GPU providers, multiple identical devices, and disabled driver listing."""
    mock_snapshot_source = Mock()
    mock_snapshot_source.side_effect = [
        # 1. Mixed GPU providers: NVIDIA (CUDA+OpenCL), AMD (OpenCL), Intel (no claims)
        {
            "info": {
                "version": "8.5.7",
                "gpus": [
                    {
                        "vendor": "nvidia",
                        "device": "Mock RTX 4070",
                        "cuda": "12.4",
                        "opencl": "3.0",
                        "hip": None,
                        "pci_bus": "01",
                        "pci_slot": "00",
                        "driver": "active",
                        "vram_bytes": 12884901888,
                    },
                    {
                        "vendor": "amd",
                        "device": "Mock RX 7800 XT",
                        "cuda": None,
                        "opencl": "2.1",
                        "hip": "6.0",
                        "pci_bus": "05",
                        "pci_slot": "00",
                        "driver": "active",
                        "vram_bytes": 17179869184,
                    },
                    {
                        "vendor": "intel",
                        "device": "Mock Arc A770",
                        "cuda": None,
                        "opencl": None,
                        "hip": None,
                        "pci_bus": "00",
                        "pci_slot": "02",
                        "driver": "active",
                        "vram_bytes": None,
                    },
                ],
            }
        },
        # 2. Multiple identical devices without PCI identifiers (must remain distinct & ambiguous)
        {
            "info": {
                "version": "8.5.7",
                "gpus": [
                    {
                        "vendor": "nvidia",
                        "device": "Mock RTX 3060",
                        "cuda": "12.2",
                        "pci_bus": None,
                        "pci_slot": None,
                        "driver": "active",
                        "vram_bytes": 12884901888,
                    },
                    {
                        "vendor": "nvidia",
                        "device": "Mock RTX 3060",
                        "cuda": "12.2",
                        "pci_bus": None,
                        "pci_slot": None,
                        "driver": "active",
                        "vram_bytes": 12884901888,
                    },
                ],
            }
        },
        # 3. Multiple identical devices with distinct PCI identifiers (verified)
        {
            "info": {
                "version": "8.5.7",
                "gpus": [
                    {
                        "vendor": "nvidia",
                        "device": "Mock RTX 3060",
                        "cuda": "12.2",
                        "pci_bus": "02",
                        "pci_slot": "00",
                        "driver": "active",
                        "vram_bytes": 12884901888,
                    },
                    {
                        "vendor": "nvidia",
                        "device": "Mock RTX 3060",
                        "cuda": "12.2",
                        "pci_bus": "02",
                        "pci_slot": "01",
                        "driver": "active",
                        "vram_bytes": 12884901888,
                    },
                ],
            }
        },
        # 4. Disabled driver listing (partial, ambiguous, unverified capabilities)
        {
            "info": {
                "version": "8.5.7",
                "gpus": [
                    {
                        "vendor": "amd",
                        "device": "Mock Radeon PRO W6800",
                        "opencl": "2.0",
                        "pci_bus": "04",
                        "pci_slot": "00",
                        "driver": "disabled",
                        "vram_bytes": 34359738368,
                    }
                ],
            }
        },
    ]

    mixed_obs = _read_info_gpus(mock_snapshot_source(), source_id="mock-source-a")
    assert [o.vendor for o in mixed_obs] == ["nvidia", "amd", "intel"]
    assert [o.mapping_state for o in mixed_obs] == [
        MappingState.VERIFIED,
        MappingState.VERIFIED,
        MappingState.AMBIGUOUS,
    ]
    assert [o.quality_state for o in mixed_obs] == [
        QualityState.OBSERVED,
        QualityState.OBSERVED,
        QualityState.UNKNOWN,
    ]
    assert [o.claim_state for o in mixed_obs] == [
        ClaimState.REPORTED,
        ClaimState.REPORTED,
        ClaimState.UNKNOWN,
    ]
    assert mixed_obs[1].capability_claims["hip"] == "6.0"
    assert mixed_obs[2].unknown_fields == ("capabilities", "vram_bytes")

    identical_no_pci = _read_info_gpus(
        mock_snapshot_source(), source_id="mock-source-a"
    )
    assert len(identical_no_pci) == 2
    assert [o.instance_alias for o in identical_no_pci] == [
        "mock-source-a::gpu::0",
        "mock-source-a::gpu::1",
    ]
    assert identical_no_pci[0] != identical_no_pci[1]
    assert all(o.mapping_state is MappingState.AMBIGUOUS for o in identical_no_pci)
    assert all(o.quality_state is QualityState.OBSERVED for o in identical_no_pci)
    assert all(o.unknown_fields == ("pci_id",) for o in identical_no_pci)
    assert all(o.unverified_fields == ("capabilities",) for o in identical_no_pci)

    identical_with_pci = _read_info_gpus(
        mock_snapshot_source(), source_id="mock-source-a"
    )
    assert len(identical_with_pci) == 2
    assert all(o.mapping_state is MappingState.VERIFIED for o in identical_with_pci)
    assert [(o.pci_bus, o.pci_slot) for o in identical_with_pci] == [
        ("02", "00"),
        ("02", "01"),
    ]
    assert all(o.unknown_fields == () for o in identical_with_pci)
    assert all(o.unverified_fields == () for o in identical_with_pci)

    disabled_obs = _read_info_gpus(mock_snapshot_source(), source_id="mock-source-a")
    assert len(disabled_obs) == 1
    assert disabled_obs[0].driver_state == "disabled"
    assert disabled_obs[0].quality_state is QualityState.PARTIAL
    assert disabled_obs[0].mapping_state is MappingState.AMBIGUOUS
    assert disabled_obs[0].claim_state is ClaimState.UNVERIFIED
    assert disabled_obs[0].unverified_fields == ("capabilities",)
    assert disabled_obs[0].capability_claims["opencl"] == "2.0"

    disabled_claim = to_catalog_claim(disabled_obs[0])
    assert disabled_claim["driver_state"] == "disabled"
    assert disabled_claim["capability_claims"]["opencl"]["state"] == "unverified"
    assert disabled_claim["unverified_fields"] == ["capabilities"]
    assert set(disabled_claim.keys()).isdisjoint(FORBIDDEN_CATALOG_KEYS)

    assert mock_snapshot_source.call_count == 4
    assert_no_probe_modules_loaded()


def test_st01_synthetic_observation_lineage_and_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    cases_with_envelopes = [
        case
        for case in fixture["acceptance_cases"]
        if "synthetic_observation" in case["input"]
    ]
    assert len(cases_with_envelopes) == 3

    obs_field_names = {f.name for f in fields(GpuObservation)}
    assert obs_field_names.isdisjoint(FORBIDDEN_CATALOG_KEYS)

    for case in cases_with_envelopes:
        cid = case["case_id"]
        assert case["input"]["target_collection"] == "user_data", cid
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
        assert "unverified_fields" in record["normalized_value"], cid
        if "quality_state" in case["expected_outcome"]:
            assert record["quality"]["state"] == case["expected_outcome"]["quality_state"], cid
        elif "quality_states" in case["expected_outcome"]:
            assert record["quality"]["state"] in set(case["expected_outcome"]["quality_states"]), cid
