"""Contract tests for cpu-catalog.json fixture (#608, UAD-E08-WP08-T01-ST01).

Exercises every synthetic case and negative control in
tests/fixtures/uad/hardware-catalog/cpu-catalog.json against the parent T01
module (schemas/hardware-catalog/cpu-catalog/e08_wp08_cpu_catalog.py) and
contract schema (schemas/hardware-catalog/cpu-catalog/cpu-catalog.schema.json).

Python 3.12+, stdlib + pytest only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
T01_DIR = REPO_ROOT / "schemas" / "hardware-catalog" / "cpu-catalog"
MODULE_PATH = T01_DIR / "e08_wp08_cpu_catalog.py"
SCHEMA_PATH = T01_DIR / "cpu-catalog.schema.json"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "cpu-catalog.json"
DOC_PATH = REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "cpu-catalog.md"

SPEC = importlib.util.spec_from_file_location("e08_wp08_cpu_catalog_st01", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

CpuCatalogStore = MOD.CpuCatalogStore
find_forbidden_keys = MOD.find_forbidden_keys

EXPECTED_CASE_IDS = [
    "CPU-001-HYBRID-CPU-PE-CORES",
    "CPU-002-MIXED-TOPOLOGY-FLATTEN-FEATURE-REFUSED",
    "CPU-003-MIXED-TOPOLOGY-FLATTEN-SMT-REFUSED",
    "CPU-004-MIXED-TOPOLOGY-COLLAPSE-HOMOGENEOUS-REFUSED",
    "CPU-005-POWER-VARIANT-PRESERVED",
    "CPU-006-BAD-POWER-UNIT-REFUSED",
    "CPU-007-PUBLISH-HYBRID-PRESERVES-UNVERIFIED",
    "CPU-008-SMT-DISABLED-OBSERVATION-REFUSED",
    "CPU-009-SMT-DISABLED-BIOS-CLAIM-REFUSED",
    "CPU-010-PREPRODUCTION-STEPPING-ACCEPTED",
    "CPU-011-PREPRODUCTION-PUBLISH-AS-PRODUCTION-REFUSED",
    "CPU-012-PREPRODUCTION-PUBLISH-REFERENCE-ONLY",
    "CPU-013-UNAPPROVED-LICENSE-KEPT-EXPLICIT-DRAFT",
    "CPU-014-PUBLISH-UNAPPROVED-LICENSE-REFUSED",
    "CPU-015-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "CPU-016-FORBIDDEN-UNIT-SERIAL-REFUSED",
    "CPU-017-FORBIDDEN-NESTED-TENANT-DEVICE-REFUSED",
    "CPU-018-FORBIDDEN-USER-DATA-TARGET-REFUSED",
    "CPU-019-PUBLISH-WITHOUT-CURATION-REFUSED",
    "CPU-020-UNKNOWN-SPEC-VALUE-MUST-BE-NULL",
]


def _load_fixture() -> tuple[dict[str, Any], str]:
    raw = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    return json.loads(raw.decode("utf-8")), digest


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _replay_fixture() -> tuple[dict[str, dict[str, Any]], dict[str, str], str]:
    """Replay all cases in cpu-catalog.json in order and return per-case outcomes."""
    fixture, digest = _load_fixture()
    store = CpuCatalogStore()
    cpus_by_case: dict[str, str] = {}
    outcomes: dict[str, dict[str, Any]] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = dict(case["input"])
        if "cpu_id_case" in payload:
            payload["cpu_id"] = cpus_by_case[payload.pop("cpu_id_case")]

        result = copy.deepcopy(store.apply(payload))
        if result["disposition"] == "accepted":
            cpu_id = result["record"]["cpu"]["cpu_id"]
            if case["expected"].get("cpu_id_present"):
                cpus_by_case[case_id] = cpu_id

        follow_up_result: dict[str, Any] | None = None
        if "follow_up_publish" in case and result["disposition"] == "accepted":
            follow_up = dict(case["follow_up_publish"])
            follow_up["cpu_id"] = result["record"]["cpu"]["cpu_id"]
            follow_up_result = copy.deepcopy(store.apply(follow_up))

        outcomes[case_id] = {
            "case": case,
            "result": result,
            "follow_up_result": follow_up_result,
            "store_cpu_count": len(store.cpus),
        }
    return outcomes, cpus_by_case, digest


def _assert_record_matches_schema(record: dict[str, Any], schema: dict[str, Any]) -> None:
    assert set(record.keys()) == set(schema["required"])
    assert record["contract_version"] == schema["properties"]["contract_version"]["const"]
    assert record["collection"] == schema["properties"]["collection"]["const"]
    assert record["canonical_class_id"] == schema["properties"]["canonical_class_id"]["const"]

    cpu_schema = schema["properties"]["cpu"]
    cpu = record["cpu"]
    assert set(cpu.keys()) == set(cpu_schema["required"])
    assert find_forbidden_keys(record) == []
    assert cpu["licensing"]["source_bytes_published"] is False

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
    if topo["cache_l3"] is not None:
        assert topo["cache_l3"]["unit"] == "byte"
    for power in cpu["power_definitions"]:
        assert power["unit"] == "W"
    for cache_spec in cpu["cache_specs"]:
        assert cache_spec["unit"] == "byte"


def test_fixture_metadata_digest_and_doc_alignment() -> None:
    assert FIXTURE_PATH.is_file()
    fixture, digest = _load_fixture()
    assert len(digest) == 64

    assert fixture["fixture_id"] == "uad.cpu-catalog.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["canonical_class_id"] == "hw.class.compute.cpu"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    # Only the intentional negative-control cases carry forbidden serial/tenant keys.
    non_negative_inputs = [
        case["input"]
        for case in fixture["cases"]
        if case["expected"].get("reason") != "forbidden_unit_or_tenant_identifier"
    ]
    assert find_forbidden_keys(non_negative_inputs) == []

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert case_ids == EXPECTED_CASE_IDS
    assert len(set(case_ids)) == len(EXPECTED_CASE_IDS)

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for case_id in case_ids:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_every_fixture_case_asserts_expected_result_and_reason(case_id: str) -> None:
    schema = _load_schema()
    outcomes, cpus_by_case, _ = _replay_fixture()
    entry = outcomes[case_id]
    case = entry["case"]
    expected = case["expected"]
    result = entry["result"]

    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"]
        return

    record = result["record"]
    _assert_record_matches_schema(record, schema)
    cpu = record["cpu"]

    if expected.get("cpu_id_present"):
        assert cpu["cpu_id"]
    if "distinct_cpu_from_case" in expected:
        assert cpu["cpu_id"] != cpus_by_case[expected["distinct_cpu_from_case"]]
    if "topology_type" in expected:
        assert cpu["topology"]["topology_type"] == expected["topology_type"]
    if "is_hybrid" in expected:
        assert cpu["topology"]["is_hybrid"] is expected["is_hybrid"]
    if "cluster_core_types" in expected:
        assert [c["core_type"] for c in cpu["topology"]["core_clusters"]] == expected["cluster_core_types"]
    if "total_cores" in expected:
        assert cpu["topology"]["total_cores"]["value"] == expected["total_cores"]
    if "total_threads" in expected:
        assert cpu["topology"]["total_threads"]["value"] == expected["total_threads"]
    if "stepping_status" in expected:
        assert cpu["stepping"]["stepping_status"] == expected["stepping_status"]
    if "stepping_stage" in expected:
        assert cpu["stepping"]["stage"] == expected["stepping_stage"]
    if "power_definitions_count" in expected:
        assert len(cpu["power_definitions"]) == expected["power_definitions_count"]
    if "power_units" in expected:
        assert [p["unit"] for p in cpu["power_definitions"]] == expected["power_units"]
    if "power_verification_states" in expected:
        assert [p["verification_state"] for p in cpu["power_definitions"]] == expected["power_verification_states"]
    if "published" in expected:
        assert cpu["published"] is expected["published"]
    if "published_as_production" in expected:
        assert cpu["published_as_production"] is expected["published_as_production"]
    if "license_state" in expected:
        assert cpu["licensing"]["license_state"] == expected["license_state"]

    if "follow_up_publish" in case:
        follow_res = entry["follow_up_result"]
        assert follow_res is not None
        assert follow_res["disposition"] == expected["follow_up_disposition"]
        assert follow_res["reason"] == expected["follow_up_reason"]


def test_hybrid_cpu_units_variants_and_mixed_topology_guards() -> None:
    outcomes, _, _ = _replay_fixture()

    hybrid_cpu = outcomes["CPU-001-HYBRID-CPU-PE-CORES"]["result"]["record"]["cpu"]
    assert hybrid_cpu["stepping"]["stepping_status"] == "unresolved"
    assert hybrid_cpu["stepping"]["label"] is None
    assert hybrid_cpu["topology"]["is_hybrid"] is True
    assert [c["core_type"] for c in hybrid_cpu["topology"]["core_clusters"]] == [
        "performance",
        "efficiency",
    ]
    assert {c["feature_id"]: c["scope"] for c in hybrid_cpu["feature_claims"]} == {
        "isa.avx2": "package",
        "isa.avx512_synth": "core_type",
        "topology.smt": "core_type",
    }

    for flatten_case in (
        "CPU-002-MIXED-TOPOLOGY-FLATTEN-FEATURE-REFUSED",
        "CPU-003-MIXED-TOPOLOGY-FLATTEN-SMT-REFUSED",
        "CPU-004-MIXED-TOPOLOGY-COLLAPSE-HOMOGENEOUS-REFUSED",
    ):
        res = outcomes[flatten_case]["result"]
        assert res["disposition"] == "refused"
        assert res["reason"] == "mixed_topology_flatten_refused"

    # Bad power unit refusal must not mutate the existing hybrid CPU's power definitions.
    assert outcomes["CPU-006-BAD-POWER-UNIT-REFUSED"]["result"]["reason"] == "invalid_unit"
    published_cpu = outcomes["CPU-007-PUBLISH-HYBRID-PRESERVES-UNVERIFIED"]["result"]["record"]["cpu"]
    assert published_cpu["published"] is True
    assert published_cpu["published_as_production"] is True
    assert [p["definition_type"] for p in published_cpu["power_definitions"]] == [
        "base_tdp",
        "max_turbo_power",
        "configurable_tdp_down",
    ]
    assert [p["unit"] for p in published_cpu["power_definitions"]] == ["W", "W", "W"]
    assert [p["verification_state"] for p in published_cpu["power_definitions"]] == [
        "verified",
        "unverified",
        "verified",
    ]


def test_smt_disabled_observations_and_preproduction_stepping_controls() -> None:
    outcomes, cpus_by_case, _ = _replay_fixture()

    for smt_case in (
        "CPU-008-SMT-DISABLED-OBSERVATION-REFUSED",
        "CPU-009-SMT-DISABLED-BIOS-CLAIM-REFUSED",
    ):
        res = outcomes[smt_case]["result"]
        assert res["disposition"] == "refused"
        assert res["reason"] == "observation_not_accepted_as_product_spec"

    preprod_reg = outcomes["CPU-010-PREPRODUCTION-STEPPING-ACCEPTED"]["result"]["record"]["cpu"]
    assert preprod_reg["cpu_id"] != cpus_by_case["CPU-001-HYBRID-CPU-PE-CORES"]
    assert preprod_reg["stepping"]["label"] == "A0-ES"
    assert preprod_reg["stepping"]["stage"] == "preproduction"
    assert preprod_reg["stepping"]["stepping_status"] == "evidenced"

    prod_refused = outcomes["CPU-011-PREPRODUCTION-PUBLISH-AS-PRODUCTION-REFUSED"]["result"]
    assert prod_refused["disposition"] == "refused"
    assert prod_refused["reason"] == "preproduction_stepping_not_production"

    ref_published = outcomes["CPU-012-PREPRODUCTION-PUBLISH-REFERENCE-ONLY"]["result"]["record"]["cpu"]
    assert ref_published["published"] is True
    assert ref_published["published_as_production"] is False
    assert ref_published["curation"]["publication_scope"] == "preproduction_reference"


def test_collection_licensing_source_bytes_and_deterministic_replay() -> None:
    first_outcomes, _, first_digest = _replay_fixture()
    second_outcomes, _, second_digest = _replay_fixture()
    assert first_digest == second_digest

    accepted_count = sum(
        1 for entry in first_outcomes.values() if entry["result"]["disposition"] == "accepted"
    )
    refused_count = sum(
        1 for entry in first_outcomes.values() if entry["result"]["disposition"] == "refused"
    )
    assert accepted_count == 7
    assert refused_count == 13

    # Replay must be byte-for-byte deterministic across independent store instances.
    for case_id in EXPECTED_CASE_IDS:
        assert first_outcomes[case_id]["result"] == second_outcomes[case_id]["result"]
        assert (
            first_outcomes[case_id]["follow_up_result"]
            == second_outcomes[case_id]["follow_up_result"]
        )

    assert first_outcomes["CPU-014-PUBLISH-UNAPPROVED-LICENSE-REFUSED"]["result"]["reason"] == "unapproved_license_state"
    assert first_outcomes["CPU-015-UNAPPROVED-SOURCE-BYTES-REFUSED"]["result"]["reason"] == "unapproved_source_bytes_refused"
    assert first_outcomes["CPU-016-FORBIDDEN-UNIT-SERIAL-REFUSED"]["result"]["forbidden_fields"] == ["unit_serial"]
    assert first_outcomes["CPU-017-FORBIDDEN-NESTED-TENANT-DEVICE-REFUSED"]["result"]["forbidden_fields"] == [
        "device_uuid",
        "tenant_id",
    ]
    assert first_outcomes["CPU-018-FORBIDDEN-USER-DATA-TARGET-REFUSED"]["result"]["reason"] == "forbidden_target_collection"
    assert first_outcomes["CPU-019-PUBLISH-WITHOUT-CURATION-REFUSED"]["follow_up_result"]["reason"] == "curation_required"
    assert first_outcomes["CPU-020-UNKNOWN-SPEC-VALUE-MUST-BE-NULL"]["result"]["reason"] == "invalid_spec_claim"
