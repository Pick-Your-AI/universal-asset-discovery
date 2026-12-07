"""Offline unit and contract tests for UAD CPU Catalog v1 (#586, UAD-E08-WP08-T01).

Table-driven over tests/fixtures/uad/hardware-catalog/cpu-catalog.json plus
targeted positive, negative, and boundary tests. Standard library + pytest only;
Python 3.12+.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp08_cpu_catalog.py"
SPEC = importlib.util.spec_from_file_location("e08_wp08_cpu_catalog", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

CpuCatalogStore = MOD.CpuCatalogStore
find_forbidden_keys = MOD.find_forbidden_keys

SCHEMA_PATH = HERE / "cpu-catalog.schema.json"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "cpu-catalog.json"
DOC_PATH = REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "cpu-catalog.md"


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_cpu",
        "manufacturer_id": "mfr-synth-unit",
        "family_id": "family-synth-unit",
        "model_slug": "synth-cpu-base",
        "effective_name": "Synth CPU Base",
        "registered_at": "2026-02-01T00:00:00Z",
        "architecture": {
            "isa": "x86_64",
            "microarchitecture": "Synth-Arch",
            "bit_width": 64,
            "endianness": "little",
            "verification_state": "verified",
        },
        "topology": {
            "core_clusters": [
                {
                    "cluster_id": "c0",
                    "core_type": "homogeneous",
                    "core_count": 4,
                    "threads_per_core": 2,
                    "smt_capable": True,
                }
            ]
        },
        "evidence": [
            {
                "source_id": "synthetic:vendor-datasheet",
                "source_type": "publisher_document",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ],
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
            "rights_basis": "synthetic test data",
        },
    }
    op.update(overrides)
    return op


def _assert_matches_schema_shape(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate structural conformance to cpu-catalog.schema.json using stdlib."""
    assert set(record.keys()) == set(schema["required"])
    assert record["contract_version"] == schema["properties"]["contract_version"]["const"]
    assert record["collection"] == schema["properties"]["collection"]["const"]
    assert record["canonical_class_id"] == schema["properties"]["canonical_class_id"]["const"]

    cpu_schema = schema["properties"]["cpu"]
    cpu = record["cpu"]
    assert set(cpu.keys()) == set(cpu_schema["required"])
    assert cpu["licensing"]["source_bytes_published"] is False
    assert find_forbidden_keys(record) == []

    topo = cpu["topology"]
    assert topo["total_cores"]["unit"] == "count"
    assert topo["total_threads"]["unit"] == "count"
    for cluster in topo["core_clusters"]:
        if cluster["base_frequency"] is not None:
            assert cluster["base_frequency"]["unit"] == "Hz"
        if cluster["max_frequency"] is not None:
            assert cluster["max_frequency"]["unit"] == "Hz"
        if cluster["cache_l2"] is not None:
            assert cluster["cache_l2"]["unit"] == "byte"
    for power in cpu["power_definitions"]:
        assert power["unit"] == "W"


def test_schema_contract_and_no_forbidden_keys() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    assert schema["properties"]["canonical_class_id"]["const"] == "hw.class.compute.cpu"

    cpu_props = schema["properties"]["cpu"]["properties"]
    assert cpu_props["licensing"]["properties"]["source_bytes_published"]["const"] is False
    assert cpu_props["power_definitions"]["items"]["properties"]["unit"]["const"] == "W"
    assert schema["$defs"]["frequency_spec"]["properties"]["unit"]["const"] == "Hz"
    assert schema["$defs"]["cache_spec"]["properties"]["unit"]["const"] == "byte"
    assert schema["$defs"]["count_spec"]["properties"]["unit"]["const"] == "count"
    assert find_forbidden_keys(schema) == []


def test_fixture_cases_replay() -> None:
    raw = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    assert len(digest) == 64

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    fixture = json.loads(raw.decode("utf-8"))
    assert fixture["fixture_id"] == "uad.cpu-catalog.v1"
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["canonical_class_id"] == "hw.class.compute.cpu"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = CpuCatalogStore()
    cpus_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = dict(case["input"])
        if "cpu_id_case" in payload:
            payload["cpu_id"] = cpus_by_case[payload.pop("cpu_id_case")]

        result = store.apply(payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result["record"]
        _assert_matches_schema_shape(record, schema)
        cpu = record["cpu"]

        if expected.get("cpu_id_present"):
            assert cpu["cpu_id"], case_id
            cpus_by_case[case_id] = cpu["cpu_id"]
        if "distinct_cpu_from_case" in expected:
            assert cpu["cpu_id"] != cpus_by_case[expected["distinct_cpu_from_case"]], case_id
        if "topology_type" in expected:
            assert cpu["topology"]["topology_type"] == expected["topology_type"], case_id
        if "is_hybrid" in expected:
            assert cpu["topology"]["is_hybrid"] is expected["is_hybrid"], case_id
        if "cluster_core_types" in expected:
            assert [c["core_type"] for c in cpu["topology"]["core_clusters"]] == expected["cluster_core_types"], case_id
        if "total_cores" in expected:
            assert cpu["topology"]["total_cores"]["value"] == expected["total_cores"], case_id
        if "total_threads" in expected:
            assert cpu["topology"]["total_threads"]["value"] == expected["total_threads"], case_id
        if "stepping_status" in expected:
            assert cpu["stepping"]["stepping_status"] == expected["stepping_status"], case_id
        if "stepping_stage" in expected:
            assert cpu["stepping"]["stage"] == expected["stepping_stage"], case_id
        if "power_definitions_count" in expected:
            assert len(cpu["power_definitions"]) == expected["power_definitions_count"], case_id
        if "power_units" in expected:
            assert [p["unit"] for p in cpu["power_definitions"]] == expected["power_units"], case_id
        if "power_verification_states" in expected:
            assert [p["verification_state"] for p in cpu["power_definitions"]] == expected["power_verification_states"], case_id
        if "published" in expected:
            assert cpu["published"] == expected["published"], case_id
        if "published_as_production" in expected:
            assert cpu["published_as_production"] == expected["published_as_production"], case_id
        if "license_state" in expected:
            assert cpu["licensing"]["license_state"] == expected["license_state"], case_id

        if "follow_up_publish" in case:
            follow_up = dict(case["follow_up_publish"])
            follow_up["cpu_id"] = cpu["cpu_id"]
            follow_res = store.apply(follow_up)
            assert follow_res["disposition"] == expected["follow_up_disposition"], case_id
            assert follow_res["reason"] == expected["follow_up_reason"], case_id


def test_doc_spec_covers_all_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for case in fixture["cases"]:
        assert case["case_id"] in doc_text, f"missing {case['case_id']} in cpu-catalog.md"


def test_hybrid_cpu_three_tiers_and_scoped_claims() -> None:
    store = CpuCatalogStore()
    res = store.apply(_base_register_op(
        model_slug="synth-tri-cluster",
        topology={
            "core_clusters": [
                {
                    "cluster_id": "p0",
                    "core_type": "performance",
                    "core_count": 4,
                    "threads_per_core": 2,
                    "smt_capable": True,
                    "supported_features": ["isa.avx512_synth", "topology.smt"],
                },
                {
                    "cluster_id": "e0",
                    "core_type": "efficiency",
                    "core_count": 8,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "unsupported_features": ["isa.avx512_synth", "topology.smt"],
                },
                {
                    "cluster_id": "lpe0",
                    "core_type": "low_power_efficiency",
                    "core_count": 2,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "unsupported_features": ["isa.avx512_synth", "topology.smt"],
                },
            ]
        },
        feature_claims=[
            {
                "feature_id": "isa.avx512_synth",
                "supported": True,
                "scope": "cluster",
                "target_cluster_ids": ["p0"],
                "conditions": ["p_core_cluster_only"],
                "verification_state": "verified",
                "source_id": "synthetic:vendor-isa-manual",
            }
        ],
    ))
    assert res["disposition"] == "accepted"
    topo = res["record"]["cpu"]["topology"]
    assert topo["is_hybrid"] is True
    assert topo["total_cores"]["value"] == 14
    assert topo["total_threads"]["value"] == 18
    assert res["record"]["cpu"]["feature_claims"][0]["target_core_types"] == ["performance"]


def test_mixed_topology_cannot_be_flattened() -> None:
    store = CpuCatalogStore()
    reg = store.apply(_base_register_op(
        model_slug="synth-mixed-guard",
        topology={
            "core_clusters": [
                {
                    "cluster_id": "p0",
                    "core_type": "performance",
                    "core_count": 4,
                    "threads_per_core": 2,
                    "smt_capable": True,
                },
                {
                    "cluster_id": "e0",
                    "core_type": "efficiency",
                    "core_count": 4,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "unsupported_features": ["isa.amx_synth"],
                },
            ]
        },
    ))
    assert reg["disposition"] == "accepted"
    cpu_id = reg["record"]["cpu"]["cpu_id"]

    # Multi-core-type feature claim flattening across P and E cores is refused.
    res_multi = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "add_feature_claim",
        "cpu_id": cpu_id,
        "feature_claim": {
            "feature_id": "isa.amx_synth",
            "supported": True,
            "scope": "core_type",
            "target_core_types": ["performance", "efficiency"],
            "verification_state": "unverified",
            "source_id": "synthetic:bad-flatten",
        },
    })
    assert res_multi["disposition"] == "refused"
    assert res_multi["reason"] == "mixed_topology_flatten_refused"

    # Explicit flatten_topology flag is refused.
    res_flag = store.apply(_base_register_op(
        model_slug="synth-flatten-flag",
        topology={
            "flatten_topology": True,
            "core_clusters": [
                {"cluster_id": "c0", "core_type": "homogeneous", "core_count": 4, "threads_per_core": 1, "smt_capable": False}
            ],
        },
    ))
    assert res_flag["disposition"] == "refused"
    assert res_flag["reason"] == "mixed_topology_flatten_refused"


def test_smt_disabled_observation_vs_genuine_non_smt_sku() -> None:
    store = CpuCatalogStore()
    for obs_origin in (
        "unit_observation",
        "device_observation",
        "runtime_observation",
        "host_observation",
        "telemetry_observation",
    ):
        res = store.apply(_base_register_op(
            model_slug=f"synth-obs-{obs_origin}",
            evidence=[
                {
                    "source_id": "synthetic:probe",
                    "source_type": obs_origin,
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ],
        ))
        assert res["disposition"] == "refused", obs_origin
        assert res["reason"] == "observation_not_accepted_as_product_spec", obs_origin

    # Genuine non-SMT SKU backed by publisher datasheet is accepted.
    genuine = store.apply(_base_register_op(
        model_slug="synth-genuine-no-smt",
        topology={
            "smt_supported": False,
            "core_clusters": [
                {
                    "cluster_id": "c0",
                    "core_type": "homogeneous",
                    "core_count": 8,
                    "threads_per_core": 1,
                    "smt_capable": False,
                }
            ],
        },
    ))
    assert genuine["disposition"] == "accepted"
    assert genuine["record"]["cpu"]["topology"]["smt_supported"] is False


def test_stepping_unresolved_preproduction_and_production_separation() -> None:
    store = CpuCatalogStore()
    unresolved = store.apply(_base_register_op(model_slug="synth-step-test", stepping=None))
    preprod = store.apply(_base_register_op(
        model_slug="synth-step-test",
        stepping={"label": "A0-ES", "stage": "preproduction", "conditions": ["es_errata"]},
    ))
    prod = store.apply(_base_register_op(
        model_slug="synth-step-test",
        stepping={"label": "B0", "stage": "production", "verification_state": "verified"},
    ))
    assert unresolved["disposition"] == "accepted"
    assert preprod["disposition"] == "accepted"
    assert prod["disposition"] == "accepted"

    ids = {
        unresolved["record"]["cpu"]["cpu_id"],
        preprod["record"]["cpu"]["cpu_id"],
        prod["record"]["cpu"]["cpu_id"],
    }
    assert len(ids) == 3
    assert unresolved["record"]["cpu"]["stepping"]["stepping_status"] == "unresolved"
    assert unresolved["record"]["cpu"]["stepping"]["label"] is None

    pre_id = preprod["record"]["cpu"]["cpu_id"]
    refused_prod = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_cpu",
        "cpu_id": pre_id,
        "curated_by": "synthetic:curator",
        "curation_status": "curated",
        "curated_at": "2026-02-02T00:00:00Z",
    })
    assert refused_prod["reason"] == "preproduction_stepping_not_production"

    prod_id = prod["record"]["cpu"]["cpu_id"]
    ok_prod = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_cpu",
        "cpu_id": prod_id,
        "curated_by": "synthetic:curator",
        "curation_status": "disputed",
        "curated_at": "2026-02-02T00:00:00Z",
    })
    assert ok_prod["disposition"] == "accepted"
    assert ok_prod["record"]["cpu"]["published_as_production"] is True
    assert ok_prod["record"]["cpu"]["curation"]["curation_status"] == "disputed"


def test_units_and_unproven_specs_boundaries() -> None:
    store = CpuCatalogStore()
    # Non-Hz frequency unit rejected.
    bad_freq = store.apply(_base_register_op(
        model_slug="synth-bad-freq",
        topology={
            "core_clusters": [
                {
                    "cluster_id": "c0",
                    "core_type": "homogeneous",
                    "core_count": 4,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "base_frequency": {"value": 3200, "unit": "MHz", "verification_state": "verified"},
                }
            ]
        },
    ))
    assert bad_freq["reason"] == "invalid_unit"

    # Non-byte cache unit rejected.
    bad_cache = store.apply(_base_register_op(
        model_slug="synth-bad-cache",
        cache_specs=[
            {
                "level": "l3",
                "value": 16,
                "unit": "MiB",
                "scope": "shared_package",
                "verification_state": "verified",
            }
        ],
    ))
    assert bad_cache["reason"] == "invalid_unit"

    # Unknown state with null value is accepted; null value with verified state is refused.
    ok_unknown = store.apply(_base_register_op(
        model_slug="synth-unknown-freq",
        topology={
            "core_clusters": [
                {
                    "cluster_id": "c0",
                    "core_type": "homogeneous",
                    "core_count": 4,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "base_frequency": {"value": None, "unit": "Hz", "verification_state": "unknown"},
                }
            ]
        },
    ))
    assert ok_unknown["disposition"] == "accepted"

    bad_null_verified = store.apply(_base_register_op(
        model_slug="synth-null-verified",
        topology={
            "core_clusters": [
                {
                    "cluster_id": "c0",
                    "core_type": "homogeneous",
                    "core_count": 4,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "base_frequency": {"value": None, "unit": "Hz", "verification_state": "verified"},
                }
            ]
        },
    ))
    assert bad_null_verified["reason"] == "invalid_spec_claim"


def test_malformed_and_edge_cases_fail_closed() -> None:
    store = CpuCatalogStore()

    assert store.apply("not-a-dict")["reason"] == "invalid_cpu_shape"  # type: ignore[arg-type]
    assert store.apply(_base_register_op(operation="merge_cpus"))["reason"] == "unknown_operation"
    assert store.apply(_base_register_op(evidence=[]))["reason"] == "missing_evidence"
    assert store.apply(_base_register_op(evidence=[{"source_id": "s", "recorded_at": "bad"}]))["reason"] == "invalid_evidence_shape"
    assert store.apply(_base_register_op(
        licensing={"license_state": "unapproved_proprietary", "rights_cleared": True, "rights_basis": "bad"}
    ))["reason"] == "invalid_licensing_shape"
    assert store.apply(_base_register_op(publish_source_bytes=True))["reason"] == "unapproved_source_bytes_refused"

    # Mismatched core/thread counts refused.
    assert store.apply(_base_register_op(
        model_slug="synth-core-mismatch",
        topology={
            "total_cores": {"value": 8, "unit": "count", "verification_state": "verified"},
            "core_clusters": [
                {"cluster_id": "c0", "core_type": "homogeneous", "core_count": 4, "threads_per_core": 1, "smt_capable": False}
            ],
        },
    ))["reason"] == "invalid_topology_shape"

    # max_frequency < base_frequency refused.
    assert store.apply(_base_register_op(
        model_slug="synth-freq-invert",
        topology={
            "core_clusters": [
                {
                    "cluster_id": "c0",
                    "core_type": "homogeneous",
                    "core_count": 4,
                    "threads_per_core": 1,
                    "smt_capable": False,
                    "base_frequency": {"value": 4000000000, "unit": "Hz", "verification_state": "verified"},
                    "max_frequency": {"value": 3000000000, "unit": "Hz", "verification_state": "verified"},
                }
            ]
        },
    ))["reason"] == "invalid_topology_shape"

    # Duplicate registration refused.
    first = store.apply(_base_register_op(model_slug="synth-dup"))
    assert first["disposition"] == "accepted"
    dup = store.apply(_base_register_op(model_slug="synth-dup"))
    assert dup["reason"] == "duplicate_cpu"

    # Unknown cpu_id refused on mutating operations.
    missing_id = "00000000-0000-4000-8000-000000000000"
    assert store.apply({"operation": "publish_cpu", "cpu_id": missing_id})["reason"] == "unknown_cpu"
    assert store.apply({"operation": "add_power_definition", "cpu_id": missing_id})["reason"] == "unknown_cpu"
    assert store.apply({"operation": "add_feature_claim", "cpu_id": missing_id})["reason"] == "unknown_cpu"
