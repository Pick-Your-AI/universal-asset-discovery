"""Tests for UAD GPU Catalog v1 contract (#587 / UAD-E08-WP09-T01).

Covers:
- Schema contract checks against gpu-catalog.schema.json
- Table-driven replay of tests/fixtures/uad/hardware-catalog/gpu-catalog.json
- Same marketing name with differing VRAM and laptop vs desktop distinction
- Integrated shared memory vs unknown dedicated VRAM (never fabricated zero)
- Marketed device capability vs runtime compatibility (unavailable APIs never inferred)
- Contradictory source specs, source corrections, and curation/license gates
- Collection boundary enforcement (unit serials, tenant/device keys, unapproved source bytes)

Standard library + pytest only; Python 3.12+.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

_SPEC = importlib.util.spec_from_file_location(
    "e08_wp09_gpu_catalog", MODULE_DIR / "e08_wp09_gpu_catalog.py"
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

GpuCatalogStore = _MOD.GpuCatalogStore
find_forbidden_unit_keys = _MOD.find_forbidden_unit_keys
find_source_byte_keys = _MOD.find_source_byte_keys
validate_gpu_record = _MOD.validate_gpu_record
verify_fixture_file = _MOD.verify_fixture_file

SCHEMA_PATH = MODULE_DIR / "gpu-catalog.schema.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "gpu-catalog.json"
)


def _base_register_op(**overrides: object) -> dict:
    payload: dict = {
        "target_collection": "hardware_catalog",
        "operation": "register_gpu_variant",
        "manufacturer_id": "mfr-synth-test",
        "family_id": "fam-synth-test",
        "model_slug": "synth-gpu-100",
        "marketing_name": "SynthGPU 100",
        "form_factor": "desktop",
        "registered_at": "2026-01-10T00:00:00Z",
        "revision": {
          "revision_status": "evidenced",
          "revision_scope": "silicon",
          "revision_label": "A1",
        },
        "memory_variant": {
            "memory_kind": "dedicated",
            "dedicated_vram_bytes": 8589934592,
            "shared_memory_pool": "none",
            "max_shared_memory_bytes": None,
            "memory_type": "GDDR6",
            "bus_width_bits": 128,
            "verification_state": "verified",
            "context": "Synthetic 8 GiB desktop baseline",
        },
        "interface": {
            "bus_type": "pcie",
            "pcie_generation": 4,
            "pcie_lanes": 16,
            "pci_vendor_id": "abcd",
            "pci_device_id": "1234",
            "pci_subsystem_vendor_id": "abcd",
            "pci_subsystem_device_id": "0001",
            "verification_state": "verified",
        },
        "evidence": [
            {
                "source_id": "synthetic:test-registry",
                "source_type": "manufacturer_datasheet",
                "license_state": "rights_cleared_synthetic",
                "recorded_at": "2026-01-10T00:00:00Z",
                "context": "Synthetic baseline evidence",
            }
        ],
    }
    payload.update(overrides)
    return payload


def test_schema_contract_is_well_formed() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    assert schema["properties"]["catalog_role"]["const"] == "passive_reference_only"
    gv_props = schema["properties"]["gpu_variant"]["properties"]
    assert gv_props["form_factor"]["enum"] == [
        "desktop",
        "laptop",
        "workstation",
        "datacenter",
        "embedded",
        "unknown",
    ]
    assert gv_props["memory_variant"]["properties"]["memory_kind"]["enum"] == [
        "dedicated",
        "integrated_shared",
        "hybrid",
        "unknown",
    ]
    assert gv_props["marketed_capabilities"]["items"]["properties"]["claim_scope"]["const"] == "marketed_hardware"
    assert gv_props["runtime_compatibility"]["items"]["properties"]["inferred"]["const"] is False
    assert gv_props["evidence"]["minItems"] == 1
    assert find_forbidden_unit_keys(schema) == []
    assert find_source_byte_keys(schema) == []


def test_fixture_cases_replay_and_digest() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    report = verify_fixture_file(FIXTURE_PATH)
    assert report["all_passed"] is True, report["unexpected_outputs"]
    assert report["case_count"] == len(fixture["cases"]) == 23
    assert len(report["fixture_sha256"]) == 64


def test_same_marketing_name_differing_vram_and_form_factor_stay_distinct() -> None:
    store = GpuCatalogStore()
    r_12g = store.apply(
        _base_register_op(
            memory_variant={
                "memory_kind": "dedicated",
                "dedicated_vram_bytes": 12 * 1024**3,
                "shared_memory_pool": "none",
                "max_shared_memory_bytes": None,
                "memory_type": "GDDR6",
                "bus_width_bits": 192,
                "verification_state": "verified",
                "context": "12 GiB desktop variant",
            }
        )
    )
    r_8g_desktop = store.apply(_base_register_op())
    r_8g_laptop = store.apply(
        _base_register_op(
            form_factor="laptop",
            memory_variant={
                "memory_kind": "dedicated",
                "dedicated_vram_bytes": 8 * 1024**3,
                "shared_memory_pool": "none",
                "max_shared_memory_bytes": None,
                "memory_type": "GDDR6",
                "bus_width_bits": 128,
                "verification_state": "verified",
                "context": "8 GiB laptop variant",
            },
        )
    )

    assert r_12g["disposition"] == "accepted"
    assert r_8g_desktop["disposition"] == "accepted"
    assert r_8g_laptop["disposition"] == "accepted"
    ids = {
        r_12g["record"]["gpu_variant"]["gpu_variant_id"],
        r_8g_desktop["record"]["gpu_variant"]["gpu_variant_id"],
        r_8g_laptop["record"]["gpu_variant"]["gpu_variant_id"],
    }
    assert len(ids) == 3
    assert len(store.variants) == 3


def test_integrated_shared_memory_and_unknown_vram_semantics() -> None:
    store = GpuCatalogStore()
    integrated = store.apply(
        _base_register_op(
            model_slug="synth-apu-igpu",
            marketing_name="SynthAPU Integrated Graphics",
            form_factor="laptop",
            revision={"revision_status": "unresolved", "revision_scope": "none", "revision_label": None},
            memory_variant={
                "memory_kind": "integrated_shared",
                "dedicated_vram_bytes": 0,
                "shared_memory_pool": "system_ram_shared",
                "max_shared_memory_bytes": 16 * 1024**3,
                "memory_type": "LPDDR5X",
                "bus_width_bits": None,
                "verification_state": "verified",
                "context": "Integrated SoC shared system RAM",
            },
            interface={
                "bus_type": "integrated_soc",
                "pcie_generation": None,
                "pcie_lanes": None,
                "pci_vendor_id": "bcde",
                "pci_device_id": "7700",
                "pci_subsystem_vendor_id": None,
                "pci_subsystem_device_id": None,
                "verification_state": "verified",
            },
        )
    )
    assert integrated["disposition"] == "accepted"
    assert integrated["record"]["gpu_variant"]["memory_variant"]["memory_kind"] == "integrated_shared"
    assert integrated["record"]["gpu_variant"]["memory_variant"]["shared_memory_pool"] == "system_ram_shared"

    # Dedicated GPU with unknown VRAM keeps null, never 0, and cannot claim verified
    bad_verified_null = store.apply(
        _base_register_op(
            model_slug="synth-bad-null",
            memory_variant={
                "memory_kind": "dedicated",
                "dedicated_vram_bytes": None,
                "shared_memory_pool": "none",
                "max_shared_memory_bytes": None,
                "memory_type": "unknown",
                "bus_width_bits": None,
                "verification_state": "verified",
                "context": "Invalid verified null",
            },
        )
    )
    assert bad_verified_null["reason"] == "invalid_memory_variant"

    # Dedicated GPU claiming 0 VRAM is refused (unknown must be null)
    bad_zero_dedicated = store.apply(
        _base_register_op(
            model_slug="synth-zero-dedicated",
            memory_variant={
                "memory_kind": "dedicated",
                "dedicated_vram_bytes": 0,
                "shared_memory_pool": "none",
                "max_shared_memory_bytes": None,
                "memory_type": "unknown",
                "bus_width_bits": None,
                "verification_state": "unknown",
                "context": "Fabricated zero",
            },
        )
    )
    assert bad_zero_dedicated["reason"] == "invalid_memory_variant"

    # Integrated GPU with pool="none" or positive dedicated_vram_bytes is refused
    bad_integrated_pool = store.apply(
        _base_register_op(
            model_slug="synth-bad-igpu",
            memory_variant={
                "memory_kind": "integrated_shared",
                "dedicated_vram_bytes": 0,
                "shared_memory_pool": "none",
                "max_shared_memory_bytes": None,
                "memory_type": "LPDDR5X",
                "bus_width_bits": None,
                "verification_state": "verified",
                "context": "Invalid pool none",
            },
        )
    )
    assert bad_integrated_pool["reason"] == "invalid_memory_variant"


def test_marketed_capability_never_infers_runtime_compatibility() -> None:
    store = GpuCatalogStore()
    reg = store.apply(_base_register_op())
    vid = reg["record"]["gpu_variant"]["gpu_variant_id"]

    cap = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_marketed_capability",
            "variant_id": vid,
            "capability": "rocm",
            "spec_version_or_level": "6.0",
            "context": "Vendor slide claims ROCm hardware target support",
            "verification_state": "unverified",
            "source_id": "synthetic:vendor-slide",
            "recorded_at": "2026-01-12T00:00:00Z",
        }
    )
    assert cap["disposition"] == "accepted"
    assert cap["record"]["gpu_variant"]["runtime_compatibility"] == []

    # Query without explicit runtime record -> unknown, inferred=False
    q_missing = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "query_runtime_compatibility",
            "variant_id": vid,
            "api": "rocm",
            "platform": "linux-x86_64",
        }
    )
    assert q_missing["disposition"] == "accepted"
    rt = q_missing["runtime_compatibility"]
    assert rt["status"] == "unknown"
    assert rt["inferred"] is False
    assert rt["marketed_capability_present"] is True

    # Conflicting runtime compatibility claims on same platform -> status=unknown, conflict=True
    store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_runtime_compatibility",
            "variant_id": vid,
            "api": "rocm",
            "platform": "linux-x86_64",
            "status": "supported",
            "context": "Kernel 6.8 test note",
            "verification_state": "unverified",
            "source_id": "synthetic:note-1",
            "recorded_at": "2026-01-13T00:00:00Z",
        }
    )
    store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_runtime_compatibility",
            "variant_id": vid,
            "api": "rocm",
            "platform": "linux-x86_64",
            "status": "unavailable",
            "context": "HSA runtime missing on consumer SKU",
            "verification_state": "verified",
            "source_id": "synthetic:note-2",
            "recorded_at": "2026-01-14T00:00:00Z",
        }
    )
    q_conflict = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "query_runtime_compatibility",
            "variant_id": vid,
            "api": "rocm",
            "platform": "linux-x86_64",
        }
    )
    assert q_conflict["runtime_compatibility"]["status"] == "unknown"
    assert q_conflict["runtime_compatibility"]["conflict"] is True
    assert q_conflict["runtime_compatibility"]["inferred"] is False


def test_contradictory_source_specs_and_source_correction() -> None:
    store = GpuCatalogStore()
    reg = store.apply(_base_register_op())
    vid = reg["record"]["gpu_variant"]["gpu_variant_id"]

    # Source A claims 250W TDP, Source B claims 285W TDP
    store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "variant_id": vid,
            "claim_id": "tdp-1",
            "field": "tdp_w",
            "value": 250,
            "unit": "W",
            "verification_state": "verified",
            "context": "Reference datasheet",
            "source_id": "synthetic:source-a",
            "recorded_at": "2026-01-11T00:00:00Z",
        }
    )
    contradictory = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "variant_id": vid,
            "claim_id": "tdp-1",
            "field": "tdp_w",
            "value": 285,
            "unit": "W",
            "verification_state": "unverified",
            "context": "OC board spec",
            "source_id": "synthetic:source-b",
            "recorded_at": "2026-01-12T00:00:00Z",
        }
    )
    gv = contradictory["record"]["gpu_variant"]
    assert gv["has_contradictory_specs"] is True
    assert len(gv["spec_claims"]) == 2
    assert gv["spec_consensus"]["tdp_w"]["status"] == "contradictory"
    assert gv["spec_consensus"]["tdp_w"]["value"] is None
    assert gv["spec_consensus"]["tdp_w"]["values"] == [250, 285]

    # Curated publication blocked while contradictory
    blocked = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "publish_variant",
            "variant_id": vid,
            "curated_by": "synthetic:curator",
            "curation_status": "curated",
            "curated_at": "2026-02-01T00:00:00Z",
        }
    )
    assert blocked["reason"] == "contradictory_spec_conflict"

    # Source B corrects its claim to 250W -> replaces in-place, resolves contradiction
    corrected = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "variant_id": vid,
            "claim_id": "tdp-1",
            "field": "tdp_w",
            "value": 250,
            "unit": "W",
            "verification_state": "verified",
            "context": "Corrected errata to 250W",
            "source_id": "synthetic:source-b",
            "recorded_at": "2026-01-15T00:00:00Z",
        }
    )
    gv2 = corrected["record"]["gpu_variant"]
    assert len(gv2["spec_claims"]) == 2
    assert gv2["has_contradictory_specs"] is False
    assert gv2["spec_consensus"]["tdp_w"]["status"] == "agreed"
    assert gv2["spec_consensus"]["tdp_w"]["value"] == 250

    published = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "publish_variant",
            "variant_id": vid,
            "curated_by": "synthetic:curator",
            "curation_status": "curated",
            "curated_at": "2026-02-02T00:00:00Z",
        }
    )
    assert published["disposition"] == "accepted"
    assert published["record"]["gpu_variant"]["published"] is True


def test_boundary_refusals_and_record_validation() -> None:
    store = GpuCatalogStore()

    # Forbidden unit/compute/source-byte keys
    for key, val, expected_reason in (
        ("publish_source_bytes", "c3ludGhldGlj", "unapproved_source_bytes"),
        ("unit_serial", "SYNTH-UNIT-001", "forbidden_unit_or_tenant_identifier"),
        ("compute_opt_in", True, "forbidden_unit_or_tenant_identifier"),
        ("workload_id", "synth-workload-1", "forbidden_unit_or_tenant_identifier"),
    ):
        res = store.apply(_base_register_op(**{key: val}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == expected_reason, key

    # Invalid PCI hex and unpaired subsystem IDs
    bad_pci = store.apply(
        _base_register_op(
            interface={
                "bus_type": "pcie",
                "pci_vendor_id": "zzzz",
                "pci_device_id": "1234",
                "verification_state": "unverified",
            }
        )
    )
    assert bad_pci["reason"] == "invalid_interface"

    unpaired_sub = store.apply(
        _base_register_op(
            interface={
                "bus_type": "pcie",
                "pci_vendor_id": "abcd",
                "pci_device_id": "1234",
                "pci_subsystem_vendor_id": "abcd",
                "pci_subsystem_device_id": None,
                "verification_state": "unverified",
            }
        )
    )
    assert unpaired_sub["reason"] == "invalid_interface"

    # Unknown variant on follow-up operations
    for op in (
        {"operation": "publish_variant", "variant_id": "00000000-0000-0000-0000-000000000000"},
        {"operation": "query_runtime_compatibility", "variant_id": "00000000-0000-0000-0000-000000000000", "api": "vulkan", "platform": "linux-x86_64"},
    ):
        res = store.apply({"target_collection": "hardware_catalog", **op})
        assert res["reason"] == "unknown_variant"

    # Record validation catches mutated invalid records
    valid = store.apply(_base_register_op())["record"]
    assert validate_gpu_record(valid) == []
    mutated = copy.deepcopy(valid)
    mutated["catalog_role"] = "active_compute"
    assert any("catalog_role" in err for err in validate_gpu_record(mutated))
    mutated2 = copy.deepcopy(valid)
    mutated2["gpu_variant"]["runtime_compatibility"].append(
        {
            "api": "cuda",
            "platform": "linux-x86_64",
            "driver_constraint": None,
            "status": "supported",
            "inferred": True,
            "context": "Bad inferred entry",
            "verification_state": "unverified",
            "source_id": "synthetic:bad",
            "recorded_at": "2026-01-10T00:00:00Z",
        }
    )
    assert any("inferred" in err for err in validate_gpu_record(mutated2))
