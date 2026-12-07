"""Offline contract tests for UAD-E08-WP09-T01-ST01 (#609).

Replays the synthetic hardware-catalog fixture at
``tests/fixtures/uad/hardware-catalog/gpu-catalog.json`` against
``schemas/hardware-catalog/gpu-catalog/e08_wp09_gpu_catalog.py`` and validates
every planned positive, negative/refusal, and boundary/edge case:

- All 23 documented ST01 cases (``GPU-001-REGISTER-DESKTOP-12G-UNPUBLISHED``
  through ``GPU-022-UNKNOWN-OPERATION-REFUSED``) replay sequentially and
  deterministically with exact expected disposition, reason, variant identity
  relationships, schema validity, and refusal metadata
- Same marketing name with differing VRAM (12 GiB vs 8 GiB) and differing
  form factor (desktop vs laptop) retain distinct deterministic
  ``gpu_variant_id`` UUIDs while identical re-registration refuses cleanly
- Integrated shared memory (``integrated_shared`` / ``system_ram_shared``)
  and unknown dedicated VRAM (``null`` with ``unknown`` verification state,
  never fabricated ``0``) behave strictly per contract
- Marketed hardware capabilities never infer runtime compatibility; explicit
  ``unavailable`` runtime APIs stay ``unavailable``; inferred runtime claims
  are refused (``cannot_infer_runtime_api``); conflicting runtime claims
  report ``status: "unknown"``, ``conflict: True``, ``inferred: False``
- Contradictory source specs preserve all parallel claims side-by-side,
  set ``has_contradictory_specs: True``, block curated publication
  (``contradictory_spec_conflict``), and resolve cleanly on in-place source
  correction
- Unapproved license states stay unpublished and block publication
  (``unapproved_license_state``), while unit serials, tenant/device/workload
  keys, and unapproved source bytes are refused recursively at any depth

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "gpu-catalog.json"
MODULE_PATH = ROOT / "schemas" / "hardware-catalog" / "gpu-catalog" / "e08_wp09_gpu_catalog.py"
SCHEMA_PATH = ROOT / "schemas" / "hardware-catalog" / "gpu-catalog" / "gpu-catalog.schema.json"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "gpu-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP09-T01-ST01.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e08_wp09_st01_gpu_catalog", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_GPU_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _GPU_MOD
_MOD_SPEC.loader.exec_module(_GPU_MOD)

CATALOG_ROLE: str = _GPU_MOD.CATALOG_ROLE
COLLECTION: str = _GPU_MOD.COLLECTION
CONTRACT_VERSION: str = _GPU_MOD.CONTRACT_VERSION
FORBIDDEN_UNIT_KEYS: frozenset[str] = _GPU_MOD.FORBIDDEN_UNIT_KEYS
FORBIDDEN_UNIT_SUBSTRINGS: tuple[str, ...] = _GPU_MOD.FORBIDDEN_UNIT_SUBSTRINGS
PUBLISHABLE_LICENSE_STATES: frozenset[str] = _GPU_MOD.PUBLISHABLE_LICENSE_STATES
SOURCE_BYTE_KEYS: frozenset[str] = _GPU_MOD.SOURCE_BYTE_KEYS
UNPUBLISHABLE_LICENSE_STATES: frozenset[str] = _GPU_MOD.UNPUBLISHABLE_LICENSE_STATES
GpuCatalogStore = _GPU_MOD.GpuCatalogStore
find_forbidden_unit_keys = _GPU_MOD.find_forbidden_unit_keys
find_source_byte_keys = _GPU_MOD.find_source_byte_keys
validate_gpu_record = _GPU_MOD.validate_gpu_record
verify_fixture_file = _GPU_MOD.verify_fixture_file

EXPECTED_CASE_IDS = (
    "GPU-001-REGISTER-DESKTOP-12G-UNPUBLISHED",
    "GPU-002-SAME-MARKETING-NAME-8G-DISTINCT",
    "GPU-003-SAME-MARKETING-NAME-LAPTOP-DISTINCT",
    "GPU-004-INTEGRATED-SHARED-MEMORY",
    "GPU-005-UNKNOWN-VRAM-NOT-FABRICATED-ZERO",
    "GPU-006-MARKETED-CAPABILITY-RECORDED",
    "GPU-007-RUNTIME-API-NOT-INFERRED-FROM-MARKETED",
    "GPU-008-EXPLICIT-UNAVAILABLE-RUNTIME-API",
    "GPU-009-QUERY-EXPLICIT-UNAVAILABLE-RUNTIME-API",
    "GPU-010-INFERRED-RUNTIME-API-REFUSED",
    "GPU-011-CONTRADICTORY-SOURCE-SPEC-PRESERVED",
    "GPU-012-PUBLISH-CONTRADICTORY-SPEC-REFUSED",
    "GPU-013-PUBLISH-WITHOUT-CURATION-REFUSED",
    "GPU-014-PUBLISH-RIGHTS-CLEARED-CURATED",
    "GPU-015A-UNAPPROVED-LICENSE-DRAFT-ACCEPTED",
    "GPU-015B-PUBLISH-UNAPPROVED-LICENSE-REFUSED",
    "GPU-016-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "GPU-017-UNIT-SERIAL-AND-TENANT-REFUSED",
    "GPU-018-NESTED-INSTALLATION-KEY-REFUSED",
    "GPU-019-WRONG-TARGET-COLLECTION-REFUSED",
    "GPU-020-DUPLICATE-VARIANT-REFUSED",
    "GPU-021-MISSING-EVIDENCE-REFUSED",
    "GPU-022-UNKNOWN-OPERATION-REFUSED",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "invalid_operation",
        "forbidden_target_collection",
        "unapproved_source_bytes",
        "forbidden_unit_or_tenant_identifier",
        "unknown_operation",
        "invalid_variant_shape",
        "invalid_revision",
        "invalid_memory_variant",
        "invalid_interface",
        "missing_evidence",
        "invalid_evidence_shape",
        "invalid_capability_shape",
        "invalid_runtime_compatibility_shape",
        "cannot_infer_runtime_api",
        "invalid_spec_claim",
        "duplicate_variant",
        "unknown_variant",
        "curation_required",
        "unapproved_license_state",
        "contradictory_spec_conflict",
        "invalid_runtime_query",
    }
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_register_op(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_gpu_variant",
        "manufacturer_id": "mfr-synth-example",
        "family_id": "fam-synth-example",
        "model_slug": "synth-gpu-example-4060",
        "marketing_name": "SynthGPU Example 4060",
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
            "context": "Synthetic 8 GiB desktop baseline example",
        },
        "interface": {
            "bus_type": "pcie",
            "pcie_generation": 4,
            "pcie_lanes": 16,
            "pci_vendor_id": "abcd",
            "pci_device_id": "4060",
            "pci_subsystem_vendor_id": "abcd",
            "pci_subsystem_device_id": "0001",
            "verification_state": "verified",
        },
        "evidence": [
            {
                "source_id": "synthetic:example-registry",
                "source_type": "manufacturer_datasheet",
                "license_state": "rights_cleared_synthetic",
                "recorded_at": "2026-01-10T00:00:00Z",
                "context": "Synthetic baseline example evidence",
            }
        ],
    }
    payload.update(overrides)
    return payload


def _replay_fixture_sequence() -> tuple[dict[str, tuple[dict[str, Any], dict[str, Any]]], Any]:
    store = GpuCatalogStore()
    variants_by_case: dict[str, str] = {}
    outcomes: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "variant_id_case" in payload:
            ref_case = payload.pop("variant_id_case")
            payload["variant_id"] = variants_by_case[ref_case]

        before_snapshot = copy.deepcopy(store.variants)
        result = copy.deepcopy(store.apply(payload))
        expected = case["expected"]

        if result.get("disposition") == "accepted" and "record" in result:
            vid = result["record"]["gpu_variant"]["gpu_variant_id"]
            if expected.get("variant_id_present"):
                variants_by_case[case_id] = vid

        outcomes[case_id] = (
            result,
            {
                "variants_before_count": len(before_snapshot),
                "variants_after_count": len(store.variants),
                "state_mutated": store.variants != before_snapshot,
                "variants_by_case": dict(variants_by_case),
            },
        )

    return outcomes, store


def test_fixture_metadata_schema_and_st01_documentation_coverage() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.gpu-catalog.v1"
    assert FIXTURE_DATA["schema_version"] == "1.0.0"
    assert FIXTURE_DATA["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in gpu-catalog.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        expected = case["expected"]
        assert expected["disposition"] in {"accepted", "refused"}, case["case_id"]
        if expected["disposition"] == "accepted":
            assert expected["reason"] == "ok", case["case_id"]
        else:
            assert expected["reason"] in EXPECTED_REFUSAL_REASONS, case["case_id"]

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert schema["properties"]["collection"]["const"] == COLLECTION
    assert schema["properties"]["catalog_role"]["const"] == CATALOG_ROLE
    assert find_forbidden_unit_keys(schema) == []
    assert find_source_byte_keys(schema) == []

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "gpu-catalog.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/gpu-catalog.json" in prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "gpu-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"missing {case_id} in planning doc"


def test_fixture_digest_and_verify_fixture_file_harness() -> None:
    digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)

    report1 = verify_fixture_file(FIXTURE_PATH)
    report2 = verify_fixture_file(FIXTURE_PATH)

    assert report1 == report2
    assert report1["fixture_id"] == "uad.gpu-catalog.v1"
    assert report1["fixture_sha256"] == digest
    assert report1["case_count"] == len(EXPECTED_CASE_IDS) == 23
    assert report1["unexpected_outputs"] == []
    assert report1["all_passed"] is True
    assert [c["case_id"] for c in report1["cases"]] == list(EXPECTED_CASE_IDS)
    assert all(c["passed"] is True for c in report1["cases"])


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_every_planned_fixture_case_individually(case_id: str) -> None:
    outcomes, store = _replay_fixture_sequence()
    case = CASES_BY_ID[case_id]
    expected = case["expected"]
    result, meta = outcomes[case_id]

    assert result["disposition"] == expected["disposition"], f"{case_id}: {result}"
    assert result["reason"] == expected["reason"], f"{case_id}: {result}"

    if expected["disposition"] == "accepted":
        if "record" in result:
            record = result["record"]
            assert validate_gpu_record(record) == [], f"{case_id}: invalid canonical record"
            gv = record["gpu_variant"]
            assert str(uuid.UUID(gv["gpu_variant_id"])) == gv["gpu_variant_id"]
            assert find_forbidden_unit_keys(record) == []
            assert find_source_byte_keys(record) == []

            if "same_variant_id_as_case" in expected:
                ref_id = meta["variants_by_case"][expected["same_variant_id_as_case"]]
                assert gv["gpu_variant_id"] == ref_id, case_id
            if "distinct_variant_from_case" in expected:
                other_id = meta["variants_by_case"][expected["distinct_variant_from_case"]]
                assert gv["gpu_variant_id"] != other_id, case_id
            if "published" in expected:
                assert gv["published"] is expected["published"], case_id
            if "has_contradictory_specs" in expected:
                assert gv["has_contradictory_specs"] is expected["has_contradictory_specs"], case_id
            if "memory_kind" in expected:
                assert gv["memory_variant"]["memory_kind"] == expected["memory_kind"], case_id
            if "dedicated_vram_bytes" in expected:
                assert (
                    gv["memory_variant"]["dedicated_vram_bytes"]
                    == expected["dedicated_vram_bytes"]
                ), case_id

        if "runtime_status" in expected:
            rt = result["runtime_compatibility"]
            assert rt["status"] == expected["runtime_status"], case_id
            assert rt["inferred"] is expected["runtime_inferred"], case_id
            assert (
                rt["marketed_capability_present"]
                is expected["marketed_capability_present"]
            ), case_id
    else:
        assert "record" not in result, case_id
        assert meta["state_mutated"] is False, f"{case_id}: refused op mutated store state"
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        if "unapproved_license_states" in expected:
            assert (
                result.get("unapproved_license_states")
                == expected["unapproved_license_states"]
            ), case_id

    # Final store contains the 6 distinct registered variants (GPU-001..005, GPU-015A).
    assert len(store.variants) == 6


def test_replay_specific_cross_case_state_transitions() -> None:
    outcomes, store = _replay_fixture_sequence()

    # GPU-001..003 share marketing_name "SynthForce GX 4060" yet remain distinct variants.
    v1 = outcomes["GPU-001-REGISTER-DESKTOP-12G-UNPUBLISHED"][0]["record"]["gpu_variant"]
    v2 = outcomes["GPU-002-SAME-MARKETING-NAME-8G-DISTINCT"][0]["record"]["gpu_variant"]
    v3 = outcomes["GPU-003-SAME-MARKETING-NAME-LAPTOP-DISTINCT"][0]["record"]["gpu_variant"]
    assert v1["marketing_name"] == v2["marketing_name"] == v3["marketing_name"] == "SynthForce GX 4060"
    assert len({v1["gpu_variant_id"], v2["gpu_variant_id"], v3["gpu_variant_id"]}) == 3

    # GPU-001 ended unpublished because GPU-011 introduced contradictory compute_units (36 vs 48)
    # and GPU-012 refused curated publish.
    gpu001_final = store.variants[v1["gpu_variant_id"]]["gpu_variant"]
    assert gpu001_final["published"] is False
    assert gpu001_final["has_contradictory_specs"] is True
    cu_consensus = gpu001_final["spec_consensus"]["compute_units"]
    assert cu_consensus["status"] == "contradictory"
    assert cu_consensus["value"] is None
    assert cu_consensus["values"] == [36, 48]
    assert cu_consensus["sources"] == ["synthetic:partner-sheet-a", "synthetic:partner-sheet-b"]

    # GPU-002 was refused by GPU-013 (missing curation) and published by GPU-014.
    gpu002_final = store.variants[v2["gpu_variant_id"]]["gpu_variant"]
    assert gpu002_final["published"] is True
    assert gpu002_final["curation"] == {
        "curated_by": "synthetic:curator-team",
        "curation_status": "curated",
        "curated_at": "2026-02-02T00:00:00Z",
    }

    # GPU-015A stays unpublished after GPU-015B refusal due to unknown_license.
    v15 = outcomes["GPU-015A-UNAPPROVED-LICENSE-DRAFT-ACCEPTED"][0]["record"]["gpu_variant"]
    assert store.variants[v15["gpu_variant_id"]]["gpu_variant"]["published"] is False


def test_variant_distinction_and_deterministic_identity_across_dimensions() -> None:
    store = GpuCatalogStore()
    baseline = store.apply(_make_register_op())
    assert baseline["disposition"] == "accepted"
    base_id = baseline["record"]["gpu_variant"]["gpu_variant_id"]

    # Varying VRAM, form_factor, silicon revision, or PCI subsystem ID yields a new variant_id.
    variants = [
        ("vram_12g", _make_register_op(memory_variant={**_make_register_op()["memory_variant"], "dedicated_vram_bytes": 12884901888})),
        ("laptop", _make_register_op(form_factor="laptop")),
        ("rev_b0", _make_register_op(revision={"revision_status": "evidenced", "revision_scope": "silicon", "revision_label": "B0"})),
        ("subsys_0002", _make_register_op(interface={**_make_register_op()["interface"], "pci_subsystem_device_id": "0002"})),
    ]
    seen_ids = {base_id}
    for label, op in variants:
        res = store.apply(op)
        assert res["disposition"] == "accepted", label
        vid = res["record"]["gpu_variant"]["gpu_variant_id"]
        assert vid not in seen_ids, label
        seen_ids.add(vid)

    # Fresh store computes identical deterministic UUID for baseline.
    store2 = GpuCatalogStore()
    again = store2.apply(_make_register_op())
    assert again["record"]["gpu_variant"]["gpu_variant_id"] == base_id

    # Duplicate registration on same store is refused cleanly.
    dup = store.apply(_make_register_op())
    assert dup == {"disposition": "refused", "reason": "duplicate_variant"}


def test_memory_variant_edges_integrated_shared_vs_unknown_vram() -> None:
    store = GpuCatalogStore()

    # Valid integrated_shared with bios_carveout and dedicated_vram_bytes=None.
    igpu = store.apply(
        _make_register_op(
            model_slug="synth-igpu-carveout",
            marketing_name="SynthIGPU Carveout",
            form_factor="embedded",
            revision={"revision_status": "unresolved", "revision_scope": "none", "revision_label": None},
            memory_variant={
                "memory_kind": "integrated_shared",
                "dedicated_vram_bytes": None,
                "shared_memory_pool": "bios_carveout",
                "max_shared_memory_bytes": 4294967296,
                "memory_type": "DDR5",
                "bus_width_bits": None,
                "verification_state": "unverified",
                "context": "Embedded SoC BIOS carveout",
            },
            interface={"bus_type": "integrated_soc", "verification_state": "verified"},
        )
    )
    assert igpu["disposition"] == "accepted"
    assert validate_gpu_record(igpu["record"]) == []

    # Invalid memory variants must all refuse with invalid_memory_variant.
    invalid_mem_cases = [
        {
            "memory_kind": "dedicated",
            "dedicated_vram_bytes": 0,
            "shared_memory_pool": "none",
            "memory_type": "unknown",
            "verification_state": "unknown",
            "context": "Fabricated zero",
        },
        {
            "memory_kind": "dedicated",
            "dedicated_vram_bytes": None,
            "shared_memory_pool": "none",
            "memory_type": "unknown",
            "verification_state": "verified",
            "context": "Cannot mark null VRAM verified",
        },
        {
            "memory_kind": "integrated_shared",
            "dedicated_vram_bytes": 0,
            "shared_memory_pool": "none",
            "memory_type": "LPDDR5X",
            "verification_state": "verified",
            "context": "Integrated must declare shared pool",
        },
        {
            "memory_kind": "integrated_shared",
            "dedicated_vram_bytes": 4294967296,
            "shared_memory_pool": "system_ram_shared",
            "memory_type": "LPDDR5X",
            "verification_state": "verified",
            "context": "Integrated cannot have positive dedicated VRAM",
        },
        {
            "memory_kind": "dedicated",
            "dedicated_vram_bytes": True,
            "shared_memory_pool": "none",
            "memory_type": "GDDR6",
            "verification_state": "verified",
            "context": "Bool is not a valid int byte count",
        },
    ]
    for idx, mem in enumerate(invalid_mem_cases):
        res = store.apply(_make_register_op(model_slug=f"synth-bad-mem-{idx}", memory_variant=mem))
        assert res == {"disposition": "refused", "reason": "invalid_memory_variant"}, idx


def test_runtime_compatibility_inference_refusals_and_conflict_handling() -> None:
    store = GpuCatalogStore()
    reg = store.apply(_make_register_op())
    vid = reg["record"]["gpu_variant"]["gpu_variant_id"]

    # Record marketed vulkan capability; runtime remains unknown + not inferred.
    assert (
        store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_marketed_capability",
                "variant_id": vid,
                "capability": "vulkan",
                "spec_version_or_level": "1.3",
                "context": "Vendor datasheet markets Vulkan 1.3 ISA",
                "verification_state": "verified",
                "source_id": "synthetic:datasheet",
                "recorded_at": "2026-01-12T00:00:00Z",
            }
        )["disposition"]
        == "accepted"
    )

    q0 = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "query_runtime_compatibility",
            "variant_id": vid,
            "api": "vulkan",
            "platform": "linux-x86_64",
        }
    )
    assert q0["runtime_compatibility"]["status"] == "unknown"
    assert q0["runtime_compatibility"]["inferred"] is False
    assert q0["runtime_compatibility"]["conflict"] is False
    assert q0["runtime_compatibility"]["marketed_capability_present"] is True

    # All inference markers refuse with cannot_infer_runtime_api.
    for marker in (
        {"inferred_from_marketed": True},
        {"inferred": True},
        {"claim_origin": "inferred"},
    ):
        res = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_runtime_compatibility",
                "variant_id": vid,
                "api": "vulkan",
                "platform": "linux-x86_64",
                "status": "supported",
                "context": "Inferred claim",
                "verification_state": "unverified",
                "source_id": "synthetic:inferred",
                "recorded_at": "2026-01-13T00:00:00Z",
                **marker,
            }
        )
        assert res == {"disposition": "refused", "reason": "cannot_infer_runtime_api"}, marker

    # Conflicting explicit runtime assertions yield unknown + conflict=True + inferred=False.
    for status, src in (("supported", "synthetic:rt-a"), ("unavailable", "synthetic:rt-b")):
        assert (
            store.apply(
                {
                    "target_collection": "hardware_catalog",
                    "operation": "record_runtime_compatibility",
                    "variant_id": vid,
                    "api": "vulkan",
                    "platform": "linux-x86_64",
                    "status": status,
                    "context": f"Explicit runtime check ({status})",
                    "verification_state": "verified",
                    "source_id": src,
                    "recorded_at": "2026-01-14T00:00:00Z",
                }
            )["disposition"]
            == "accepted"
        )

    q_conflict = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "query_runtime_compatibility",
            "variant_id": vid,
            "api": "vulkan",
            "platform": "linux-x86_64",
        }
    )
    assert q_conflict["runtime_compatibility"]["status"] == "unknown"
    assert q_conflict["runtime_compatibility"]["conflict"] is True
    assert q_conflict["runtime_compatibility"]["inferred"] is False


def test_license_states_curation_and_spec_resolution_gates() -> None:
    # Every unpublishable license state stays unpublished and refuses publication.
    for idx, lic in enumerate(sorted(UNPUBLISHABLE_LICENSE_STATES)):
        store = GpuCatalogStore()
        reg = store.apply(
            _make_register_op(
                model_slug=f"synth-unpub-{idx}",
                evidence=[
                    {
                        "source_id": "synthetic:license-probe",
                        "source_type": "unreviewed_dump",
                        "license_state": lic,
                        "recorded_at": "2026-01-10T00:00:00Z",
                        "context": "Synthetic unapproved license test",
                    }
                ],
            )
        )
        assert reg["disposition"] == "accepted"
        vid = reg["record"]["gpu_variant"]["gpu_variant_id"]
        pub = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "publish_variant",
                "variant_id": vid,
                "curated_by": "synthetic:curator",
                "curation_status": "curated",
                "curated_at": "2026-02-01T00:00:00Z",
            }
        )
        assert pub == {
            "disposition": "refused",
            "reason": "unapproved_license_state",
            "unapproved_license_states": [lic],
        }

    # Every publishable license state succeeds when curated without contradictions.
    for idx, lic in enumerate(sorted(PUBLISHABLE_LICENSE_STATES)):
        store = GpuCatalogStore()
        reg = store.apply(
            _make_register_op(
                model_slug=f"synth-pub-{idx}",
                evidence=[
                    {
                        "source_id": "synthetic:cleared",
                        "source_type": "manufacturer_datasheet",
                        "license_state": lic,
                        "recorded_at": "2026-01-10T00:00:00Z",
                        "context": "Synthetic cleared license test",
                    }
                ],
            )
        )
        vid = reg["record"]["gpu_variant"]["gpu_variant_id"]
        pub = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "publish_variant",
                "variant_id": vid,
                "curated_by": "synthetic:curator",
                "curation_status": "curated",
                "curated_at": "2026-02-01T00:00:00Z",
            }
        )
        assert pub["disposition"] == "accepted"
        assert pub["record"]["gpu_variant"]["published"] is True


def test_recursive_collection_boundary_and_validation_refusals() -> None:
    store = GpuCatalogStore()

    # Collection boundary: user_data and software_catalog are refused.
    for wrong_coll in ("user_data", "software_catalog", None, ""):
        res = store.apply(_make_register_op(target_collection=wrong_coll))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Every source-byte key refuses at top-level and nested depth.
    for key in sorted(SOURCE_BYTE_KEYS):
        top = store.apply(_make_register_op(**{key: "c3ludGhldGlj"}))
        assert top == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [key],
        }
        nested = store.apply(
            _make_register_op(
                evidence=[
                    {
                        "source_id": "synthetic:nested-bytes",
                        "source_type": "manufacturer_datasheet",
                        "license_state": "rights_cleared_synthetic",
                        "recorded_at": "2026-01-10T00:00:00Z",
                        "meta": {key: "c3ludGhldGlj"},
                    }
                ]
            )
        )
        assert nested == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [key],
        }

    # Every forbidden unit/tenant/workload key & substring refuses at any depth.
    for key in sorted(FORBIDDEN_UNIT_KEYS):
        res = store.apply(_make_register_op(extra={"nested": {key: f"synthetic-{key}"}}))
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [key],
        }
    for sub in FORBIDDEN_UNIT_SUBSTRINGS:
        custom_key = f"synthetic_{sub}_example"
        res = store.apply(_make_register_op(**{custom_key: "synthetic-example"}))
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [custom_key],
        }

    # Structural validation refusals.
    assert store.apply("not-a-dict") == {"disposition": "refused", "reason": "invalid_operation"}  # type: ignore[arg-type]
    assert store.apply({"target_collection": "hardware_catalog", "operation": "nope"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply(_make_register_op(form_factor="smartphone")) == {
        "disposition": "refused",
        "reason": "invalid_variant_shape",
    }
    assert store.apply(
        _make_register_op(revision={"revision_status": "evidenced", "revision_scope": "none", "revision_label": "A1"})
    ) == {"disposition": "refused", "reason": "invalid_revision"}
    assert store.apply(
        _make_register_op(interface={"bus_type": "pcie", "pcie_lanes": 12})
    ) == {"disposition": "refused", "reason": "invalid_interface"}
    assert store.apply(_make_register_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    assert store.variants == {}


def test_fixture_and_artifacts_contain_no_real_secrets_or_unit_serials() -> None:
    for path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
