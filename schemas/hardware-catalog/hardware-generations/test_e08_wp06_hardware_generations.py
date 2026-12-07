"""Offline tests for schemas/hardware-catalog/hardware-generations/e08_wp06_hardware_generations.py.

Covers UAD-E08-WP06-T01 (#531): vendor-scoped generation claims with controlled
vocabulary and source dates, independent of launch dates and product family;
unverified generation remains unknown; vendor marketing name never overwrites
technical generation claim; overlapping vendor labels stay separate; revised
publication preserves lineage; mixed generation product family; unproven specs
and licensing states explicit; unapproved source bytes and unit/tenant keys
refused.

Standard library only (Python 3.12+); 100% offline synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = MODULE_DIR / "e08_wp06_hardware_generations.py"
_spec = importlib.util.spec_from_file_location("e08_wp06_hardware_generations", MODULE_PATH)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _mod
_spec.loader.exec_module(_mod)

COLLECTION = _mod.COLLECTION
CONTRACT_VERSION = _mod.CONTRACT_VERSION
HardwareGenerationCatalogStore = _mod.HardwareGenerationCatalogStore
HardwareGenerationError = _mod.HardwareGenerationError
VALID_LICENSE_STATES = _mod.VALID_LICENSE_STATES
VALID_SOURCE_APPROVAL_STATES = _mod.VALID_SOURCE_APPROVAL_STATES
VALID_VERIFICATION_STATES = _mod.VALID_VERIFICATION_STATES
VALID_VOCABULARIES = _mod.VALID_VOCABULARIES
compute_generation_id = _mod.compute_generation_id
find_forbidden_keys = _mod.find_forbidden_keys
find_raw_source_byte_keys = _mod.find_raw_source_byte_keys
load_document = _mod.load_document
validate_document = _mod.validate_document

SCHEMA_PATH = MODULE_DIR / "hardware-generations.schema.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-generations.json"
)


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _replay_fixture() -> tuple[HardwareGenerationCatalogStore, dict[str, dict]]:
    fixture = _load_fixture()
    assert fixture["collection"] == COLLECTION
    assert fixture["synthetic_only"] is True

    store = HardwareGenerationCatalogStore()
    results: dict[str, dict] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        op = copy.deepcopy(case["operation"])
        if "use_generation_id_from_case" in op:
            ref_case = op.pop("use_generation_id_from_case")
            op["generation_id"] = results[ref_case]["definition"]["generation_id"]

        result = store.apply(op)
        results[case_id] = result
        expected = case["expected"]

        assert result["disposition"] == expected["disposition"], (case_id, result)
        assert result["reason"] == expected["reason"], (case_id, result)

        if "distinct_definition_from_case" in expected:
            other = results[expected["distinct_definition_from_case"]]
            assert result["definition"]["generation_id"] != other["definition"]["generation_id"]

        record = result.get("record")
        if record is not None:
            assert validate_document(record) == [], (case_id, validate_document(record))
            if "generation_status" in expected:
                assert record["generation_status"] == expected["generation_status"], case_id
            if "effective_generation" in expected:
                assert record["effective_generation"] == expected["effective_generation"], case_id
            if expected.get("resolved_generation_is_null"):
                assert record["resolved_generation"] is None, case_id
            if "launch_date" in expected:
                assert record["launch_date"] == expected["launch_date"], case_id
            if "claim_source_date" in expected:
                assert record["technical_claims"][-1]["source_date"] == expected["claim_source_date"], case_id
            if "spec_verification_state" in expected:
                assert record["spec_claims"][0]["verification_state"] == expected["spec_verification_state"], case_id
            if "spec_license_state" in expected:
                assert record["spec_claims"][0]["license_state"] == expected["spec_license_state"], case_id
            if "marketing_names_count" in expected:
                assert len(record["marketing_names"]) == expected["marketing_names_count"], case_id
            if "same_family_different_generation_from_case" in expected:
                other_rec = results[expected["same_family_different_generation_from_case"]]["record"]
                assert record["product_family_id"] == other_rec["product_family_id"]
                assert record["effective_generation"] != other_rec["effective_generation"]
            if "superseded_claim_id" in expected:
                prior = next(
                    c for c in record["technical_claims"]
                    if c["claim_id"] == expected["superseded_claim_id"]
                )
                assert prior["status"] == "superseded"
                assert prior["superseded_by"] == op["claim_id"]
            if "technical_claims_count" in expected:
                assert len(record["technical_claims"]) == expected["technical_claims_count"], case_id
            if "published" in expected:
                assert record["published"] is expected["published"], case_id

        if "resolve_inside_at" in expected:
            inside = store.apply(
                {
                    "operation": "resolve_generation",
                    "vendor_id": op["vendor_id"],
                    "subject_id": op["subject_id"],
                    "at": expected["resolve_inside_at"],
                }
            )
            outside = store.apply(
                {
                    "operation": "resolve_generation",
                    "vendor_id": op["vendor_id"],
                    "subject_id": op["subject_id"],
                    "at": expected["resolve_outside_at"],
                }
            )
            assert inside["record"]["generation_status"] == expected["resolve_inside_status"]
            assert outside["record"]["generation_status"] == expected["resolve_outside_status"]

    return store, results


def test_schema_contract_is_self_consistent() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert schema["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert schema["properties"]["collection"]["const"] == COLLECTION
    assert schema["properties"]["generation_status"]["enum"] == ["verified", "unknown", "disputed"]
    assert tuple(schema["properties"]["resolved_generation"]["properties"]["vocabulary"]["enum"]) == VALID_VOCABULARIES
    claim_props = schema["properties"]["technical_claims"]["items"]["properties"]
    assert tuple(claim_props["verification_state"]["enum"]) == VALID_VERIFICATION_STATES
    assert tuple(claim_props["license_state"]["enum"]) == VALID_LICENSE_STATES
    assert tuple(claim_props["source_approval_state"]["enum"]) == VALID_SOURCE_APPROVAL_STATES
    assert find_forbidden_keys(schema) == []
    assert find_raw_source_byte_keys(schema) == []


def test_fixture_cases_replay_and_round_trip() -> None:
    store, _results = _replay_fixture()
    docs = store.documents()
    assert len(docs) >= 7
    for key, doc in docs.items():
        assert validate_document(doc) == [], key
        rebuilt = load_document(copy.deepcopy(doc))
        assert rebuilt.to_document(key[0], key[1]) == doc, key


def test_overlapping_vendor_labels_never_collide() -> None:
    _, results = _replay_fixture()
    alpha = results["HG-001"]["definition"]
    beta = results["HG-002"]["definition"]
    assert alpha["canonical_label"] == beta["canonical_label"] == "Gen 4"
    assert alpha["generation_code"] == beta["generation_code"] == "gen-4"
    assert alpha["generation_id"] != beta["generation_id"]
    assert alpha["generation_id"] == compute_generation_id(
        "uad-hw-ven:synthetic-alpha", "silicon_generation", "gen-4"
    )


def test_marketing_name_never_overwrites_or_synthesizes_generation() -> None:
    _, results = _replay_fixture()
    verified_doc = results["HG-006"]["record"]
    assert verified_doc["generation_status"] == "verified"
    assert verified_doc["effective_generation"] == "gen-4"
    assert verified_doc["marketing_names"][0]["marketing_name"] == "Alpha Ultra Series 9000"

    marketing_only_doc = results["HG-007"]["record"]
    assert marketing_only_doc["generation_status"] == "unknown"
    assert marketing_only_doc["effective_generation"] == "unknown"
    assert marketing_only_doc["resolved_generation"] is None


def test_mixed_generation_product_family_and_independent_launch_dates() -> None:
    _, results = _replay_fixture()
    m2 = results["HG-005"]["record"]
    m4 = results["HG-008"]["record"]
    assert m2["product_family_id"] == m4["product_family_id"] == "uad-hw-fam:synthetic-alpha-omega"
    assert m2["launch_date"] == m4["launch_date"] == "2025-04-01"
    assert m2["effective_generation"] == "gen-4"
    assert m4["effective_generation"] == "gen-3"
    assert m2["technical_claims"][0]["source_date"] == "2025-01-10"
    assert m4["technical_claims"][0]["source_date"] == "2024-09-12"


def test_validity_window_exact_boundaries() -> None:
    store, _ = _replay_fixture()
    start_inclusive = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2025-01-01",
        }
    )
    end_exclusive = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2025-12-31",
        }
    )
    assert start_inclusive["record"]["generation_status"] == "verified"
    assert end_exclusive["record"]["generation_status"] == "unknown"


def test_negative_boundaries_and_malformed_documents_fail_closed() -> None:
    store, results = _replay_fixture()

    # Duplicate definition
    dup_def = store.apply(copy.deepcopy(_load_fixture()["cases"][0]["operation"]))
    assert dup_def == {"disposition": "refused", "reason": "duplicate_generation_definition"}

    # Duplicate claim
    dup_claim = store.apply(copy.deepcopy(_load_fixture()["cases"][4]["operation"]))
    assert dup_claim == {"disposition": "refused", "reason": "duplicate_claim"}

    # Nested forbidden key inside evidence
    nested_forbidden = store.apply(
        {
            "operation": "register_generation_definition",
            "target_collection": "hardware_catalog",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "vocabulary": "microarchitecture",
            "generation_code": "arch-nested-test",
            "canonical_label": "Arch Nested",
            "source_id": "synthetic-src",
            "source_date": "2025-05-01",
            "source_approval_state": "synthetic",
            "evidence": [
                {
                    "source_id": "synthetic-src",
                    "recorded_at": "2025-05-01T00:00:00Z",
                    "evidence_ref": "synthetic://arch-nested",
                    "nested_unit_serial": "SYNTH-SERIAL-TEST-9999",
                }
            ],
        }
    )
    assert nested_forbidden["disposition"] == "refused"
    assert nested_forbidden["reason"] == "forbidden_unit_or_tenant_identifier"

    # Invalid validity window (valid_from >= valid_until)
    bad_window = store.apply(
        {
            "operation": "record_generation_claim",
            "target_collection": "hardware_catalog",
            "claim_id": "claim-bad-window",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_type": "product_model",
            "subject_id": "uad-hw-prod:synthetic-alpha-m9",
            "vocabulary": "silicon_generation",
            "generation_code": "gen-4",
            "source_id": "synthetic-src",
            "source_date": "2025-05-01",
            "valid_from": "2025-06-01",
            "valid_until": "2025-06-01",
            "source_approval_state": "synthetic",
            "evidence": [
                {
                    "source_id": "synthetic-src",
                    "recorded_at": "2025-05-01T00:00:00Z",
                    "evidence_ref": "synthetic://bad-window",
                }
            ],
        }
    )
    assert bad_window == {"disposition": "refused", "reason": "invalid_validity_window"}

    # Unknown operation and unknown subject
    assert store.apply({"operation": "unknown_op"})["reason"] == "unknown_operation"
    assert (
        store.apply(
            {
                "operation": "resolve_generation",
                "vendor_id": "uad-hw-ven:synthetic-alpha",
                "subject_id": "missing-subject",
            }
        )["reason"]
        == "unknown_subject"
    )

    # Malformed document checks
    valid_doc = copy.deepcopy(results["HG-022"]["record"])
    broken_ver = copy.deepcopy(valid_doc)
    broken_ver["contract_version"] = "9.9.9"
    assert any("contract_version" in p for p in validate_document(broken_ver))

    broken_eff = copy.deepcopy(valid_doc)
    broken_eff["effective_generation"] = "wrong"
    assert any("effective_generation" in p for p in validate_document(broken_eff))

    broken_raw = copy.deepcopy(valid_doc)
    broken_raw["raw_source_bytes"] = "SYNTHETIC_BYTES_EXAMPLE"
    assert any("raw source byte" in p for p in validate_document(broken_raw))

    with pytest.raises(HardwareGenerationError):
        load_document(broken_ver)
