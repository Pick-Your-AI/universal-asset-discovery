"""Offline tests for passive Folding@home v8.5 GPU detection (#416).

Table-driven against the synthetic fixture tests/fixtures/planning/e05/gpu.json.
Covers mixed GPU providers, multiple identical devices, disabled driver
listings, explicit unknown fields, zero native probing imports, and the
hardware_catalog non-leakage guard. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
PARENT = HERE.parent  # collectors/foldingathome
if str(PARENT) not in sys.path:
    sys.path.insert(0, str(PARENT))

from gpu_detector import (  # noqa: E402
    assert_no_probe_modules_loaded,
    parse_configured_pool,
    read_configured_pools,
    read_info_gpus,
)
from gpu_models import (  # noqa: E402
    FORBIDDEN_CATALOG_KEYS,
    ClaimState,
    GpuCatalogAdmissionError,
    MappingState,
    QualityState,
    assert_catalog_admissible,
    to_catalog_claim,
)

REPO_ROOT = HERE.parents[2]  # collectors/foldingathome/gpu-detection -> repo root
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "gpu.json"

SOURCE_A = "synthetic-source-a"
SOURCE_B = "synthetic-source-b"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _snapshot_with(gpus) -> dict:
    return {"info": {"version": "8.5.7", "gpus": gpus}}


def _entry_by_id(fixture: dict, entry_id: str) -> dict:
    for entry in fixture["info_gpus"]:
        if entry["entry_id"] == entry_id:
            return entry
    raise AssertionError(f"unknown entry_id {entry_id!r}")


fixture = _load_fixture()  # module-level: shared by all tests


def test_fixture_metadata_matches_contract() -> None:
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False


def test_case_mixed_providers() -> None:
    entries = [_entry_by_id(fixture, i) for i in ("mixed_nvidia", "mixed_amd", "mixed_intel")]
    observations = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)
    assert [o.vendor for o in observations] == ["nvidia", "amd", "intel"]
    assert observations[0].capability_claims["cuda"] == "12.4"
    assert observations[1].capability_claims["opencl"] == "2.0"
    # Intel entry reports no accelerator capability claims: quality unknown.
    assert observations[2].quality_state is QualityState.UNKNOWN
    assert observations[2].claim_state is ClaimState.UNKNOWN
    assert "capabilities" in observations[2].unknown_fields


def test_case_multiple_identical_devices_no_pci() -> None:
    entries = [
        _entry_by_id(fixture, i) for i in ("identical_a_no_pci", "identical_b_no_pci")
    ]
    observations = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)
    assert len(observations) == 2
    for obs in observations:
        assert obs.mapping_state is MappingState.AMBIGUOUS
        assert obs.quality_state is QualityState.OBSERVED
        assert "pci_id" in obs.unknown_fields
    # Ordinal aliases distinguish the two; they are never merged.
    assert observations[0].instance_alias == f"{SOURCE_A}::gpu::0"
    assert observations[1].instance_alias == f"{SOURCE_A}::gpu::1"
    assert observations[0].instance_alias != observations[1].instance_alias


def test_case_identical_devices_distinct_pci() -> None:
    entries = [_entry_by_id(fixture, i) for i in ("pci_distinct_a", "pci_distinct_b")]
    observations = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)
    assert [o.mapping_state for o in observations] == [
        MappingState.VERIFIED,
        MappingState.VERIFIED,
    ]
    assert observations[0].pci_bus == "02"
    assert observations[1].pci_slot == "01"
    assert observations[0].pci_slot != observations[1].pci_slot


def test_case_disabled_driver_listing() -> None:
    entries = [_entry_by_id(fixture, "disabled_driver")]
    observations = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)
    obs = observations[0]
    assert obs.driver_state == "disabled"
    assert obs.quality_state is QualityState.PARTIAL
    assert obs.claim_state is ClaimState.UNVERIFIED
    assert obs.mapping_state is MappingState.AMBIGUOUS
    assert "capabilities" in obs.unverified_fields
    # Never inferred functional.
    assert obs.capability_claims["opencl"] == "2.0"


def test_case_missing_accelerator_metadata() -> None:
    entries = [_entry_by_id(fixture, "no_accelerator_metadata")]
    observations = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)
    obs = observations[0]
    assert obs.quality_state is QualityState.UNKNOWN
    assert obs.mapping_state is MappingState.UNMAPPED
    assert obs.claim_state is ClaimState.UNKNOWN
    assert {"capabilities", "device", "driver_state", "pci_id", "vram_bytes"} <= set(
        obs.unknown_fields
    )


def test_absent_gpus_branch_means_unknown_not_absent() -> None:
    assert read_info_gpus(_snapshot_with({}), source_id=SOURCE_A) == []
    assert read_info_gpus(_snapshot_with(None), source_id=SOURCE_A) == []
    assert read_info_gpus({"info": {"version": "8.5.7"}}, source_id=SOURCE_A) == []


def test_configured_pools_never_merge_with_physical_devices() -> None:
    physical = read_info_gpus(
        _snapshot_with([_entry_by_id(fixture, "mixed_nvidia")]), source_id=SOURCE_A
    )
    pools = read_configured_pools(
        {"info": {"version": "8.5.7"}, "gpus": fixture["configured_pools"]},
        source_id=SOURCE_A,
    )
    assert len(physical) == 1 and physical[0].kind == "physical"
    assert [p.kind for p in pools] == ["configured_pool", "configured_pool"]
    assert all(p.mapping_state is MappingState.UNMAPPED for p in pools)
    assert pools[0].instance_alias == f"{SOURCE_A}::pool::0"
    # A pool can never carry a catalog claim.
    try:
        to_catalog_claim(pools[0])
    except GpuCatalogAdmissionError:
        pass
    else:
        raise AssertionError("configured pool produced a catalog claim")


def test_instance_aliases_are_source_scoped() -> None:
    entries = [_entry_by_id(fixture, "mixed_nvidia")]
    first = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)[0]
    second = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_B)[0]
    assert first.instance_alias == f"{SOURCE_A}::gpu::0"
    assert second.instance_alias == f"{SOURCE_B}::gpu::0"
    assert first.instance_alias != second.instance_alias


def test_zero_native_probe_modules_loaded() -> None:
    assert_no_probe_modules_loaded()
    # The adapter modules must not pull in any accelerator stack.
    for name in ("gpu_detector", "gpu_models"):
        module = sys.modules[f"{name}"]
        assert not any(
            probe in sys.modules for probe in ("cuda", "cupy", "pycuda", "pyopencl", "hip")
        )


def test_catalog_claims_never_carry_unit_identity_keys() -> None:
    entries = [_entry_by_id(fixture, "mixed_nvidia")]
    obs = read_info_gpus(_snapshot_with(entries), source_id=SOURCE_A)[0]
    claim = to_catalog_claim(obs)
    rendered = json.dumps(claim)
    for forbidden in FORBIDDEN_CATALOG_KEYS:
        assert forbidden not in rendered, forbidden
    # Instance aliases and ordinals are user_data-scoped, not catalog fields.
    assert "instance_alias" not in claim
    assert "ordinal" not in claim
    assert claim["capability_claims"]["cuda"]["state"] == ClaimState.REPORTED.value


def test_catalog_admission_guard_fails_closed() -> None:
    clean = {"vendor": "nvidia", "model": "Synthetic GPU", "quality_state": "observed"}
    assert_catalog_admissible(clean)
    for forbidden in FORBIDDEN_CATALOG_KEYS:
        try:
            assert_catalog_admissible({**clean, forbidden: "synthetic-unit-identity"})
        except GpuCatalogAdmissionError:
            pass
        else:
            raise AssertionError(f"forbidden key {forbidden!r} admitted")
    # Nested forbidden keys are caught too.
    try:
        assert_catalog_admissible({**clean, "meta": {"gpu_uuid": "synthetic-uuid"}})
    except GpuCatalogAdmissionError:
        pass
    else:
        raise AssertionError("nested forbidden key admitted")


def test_malformed_snapshot_fails_closed() -> None:
    import client as client_module  # noqa: PLC0415

    for bad in (None, [], {"nope": 1}, {"info": {"version": ""}}):
        try:
            read_info_gpus(bad, source_id=SOURCE_A)
        except client_module.BoundaryError:
            pass
        else:
            raise AssertionError(f"malformed snapshot accepted: {bad!r}")
