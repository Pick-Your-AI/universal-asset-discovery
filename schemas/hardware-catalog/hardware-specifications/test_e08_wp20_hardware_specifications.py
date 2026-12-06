"""Offline tests for UAD Hardware Specifications contract (UAD-E08-WP20-T01, #598).

Validates schema.v1.json, replays tests/fixtures/uad/hardware-catalog/hardware-specifications.json,
verifies doc/fixture parity, and tests watts vs watt-hours, base vs boost clocks,
decimal vs binary capacity, unknown claims, zero family-average gap-filling,
licensing/source-byte guards, and collection boundary enforcement.

Standard library only (Python 3.12+); 100% offline; zero real device/unit data.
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

import pytest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp20_hardware_specifications.py"
_SPEC = importlib.util.spec_from_file_location("e08_wp20_hardware_specifications", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

HardwareSpecificationStore = _MOD.HardwareSpecificationStore
VALID_SPEC_TYPES = _MOD.VALID_SPEC_TYPES
VALID_CLAIM_STATUSES = _MOD.VALID_CLAIM_STATUSES
ALL_LICENSE_STATES = _MOD.ALL_LICENSE_STATES
REJECTED_LICENSE_STATES = _MOD.REJECTED_LICENSE_STATES

SCHEMA_PATH = HERE / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-specifications.json"
)
SPEC_DOC_PATH = (
    REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-specifications.md"
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _assert_conforms_to_schema(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a hardware-specifications record against schema.v1.json."""
    assert set(record.keys()) == set(schema["required"])
    assert record["contract_version"] == "1.0.0"
    assert record["collection"] == "hardware_catalog"

    subj_schema = schema["properties"]["subject"]
    subj = record["subject"]
    assert set(subj.keys()) == set(subj_schema["required"])
    assert isinstance(subj["subject_id"], str) and subj["subject_id"]
    assert UUID_RE.fullmatch(subj["subject_uuid"])
    assert subj["subject_type"] in subj_schema["properties"]["subject_type"]["enum"]
    assert isinstance(subj["manufacturer_id"], str) and subj["manufacturer_id"]
    assert isinstance(subj["model_slug"], str) and subj["model_slug"]
    assert subj["source_bytes_published"] is False
    assert isinstance(subj["published"], bool)
    assert isinstance(subj["rights_cleared"], bool)
    assert isinstance(subj["has_contradictory_specs"], bool)

    defs = schema["$defs"]
    assert subj["license_state"] in defs["license_state"]["enum"]

    if subj["curation"] is not None:
        cur_schema = subj_schema["properties"]["curation"]
        assert set(subj["curation"].keys()) == set(cur_schema["required"])
        assert subj["curation"]["curation_status"] in cur_schema["properties"]["curation_status"]["enum"]

    ev_schema = defs["evidence_item"]
    assert isinstance(subj["evidence"], list) and len(subj["evidence"]) >= 1
    for ev in subj["evidence"]:
        assert set(ev.keys()) == set(ev_schema["required"])
        assert ev["rights"] in ev_schema["properties"]["rights"]["enum"]
        assert ev["license_state"] in defs["license_state"]["enum"]
        assert ev["source_bytes_published"] is False

    claim_schema = defs["spec_claim"]
    for claim in subj["spec_claims"]:
        assert set(claim.keys()) == set(claim_schema["required"])
        assert claim["spec_type"] in claim_schema["properties"]["spec_type"]["enum"]
        assert claim["status"] in claim_schema["properties"]["status"]["enum"]
        assert claim["unit_standard"] in claim_schema["properties"]["unit_standard"]["enum"]
        assert isinstance(claim["condition"], dict) and len(claim["condition"]) >= 1
        assert isinstance(claim["source_revision"], str) and claim["source_revision"]
        assert claim["license_state"] in defs["license_state"]["enum"]

    res_schema = defs["spec_resolution"]
    for res in subj["spec_resolutions"]:
        assert set(res.keys()) == set(res_schema["required"])
        assert res["consensus_status"] in res_schema["properties"]["consensus_status"]["enum"]
        assert res["family_average_used"] is False
        assert isinstance(res["contradiction_flagged"], bool)


def _base_evidence(license_state: str = "rights_cleared_synthetic") -> list[dict[str, Any]]:
    rights = "synthetic" if license_state == "rights_cleared_synthetic" else "cleared"
    terms = None if rights == "synthetic" else "Synthetic Clear License v1"
    if license_state in ("unapproved_proprietary", "unknown_license"):
        rights = "not_cleared" if license_state == "unapproved_proprietary" else "unknown"
        terms = None
    return [
        {
            "issuer_id": "issuer:synthetic-test",
            "kind": "synthetic_spec",
            "source": "synthetic:test/spec-source",
            "rights": rights,
            "license_state": license_state,
            "terms": terms,
            "retrieved_at": "2026-02-01T00:00:00Z",
        }
    ]


def test_schema_contract_structure() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    defs = schema["$defs"]
    assert set(defs["spec_claim"]["properties"]["spec_type"]["enum"]) == set(VALID_SPEC_TYPES)
    assert set(defs["spec_claim"]["properties"]["status"]["enum"]) == set(VALID_CLAIM_STATUSES)
    assert set(defs["license_state"]["enum"]) == set(ALL_LICENSE_STATES - REJECTED_LICENSE_STATES)
    assert defs["evidence_item"]["properties"]["source_bytes_published"]["const"] is False
    assert defs["spec_resolution"]["properties"]["family_average_used"]["const"] is False


def test_spec_doc_covers_all_fixture_cases() -> None:
    fixture_bytes = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(fixture_bytes).hexdigest()
    assert len(digest) == 64

    fixture = json.loads(fixture_bytes.decode("utf-8"))
    doc_text = SPEC_DOC_PATH.read_text(encoding="utf-8")
    for case in fixture["cases"]:
        assert case["case_id"] in doc_text, f"{case['case_id']} missing from spec doc"


def test_e08_wp20_hardware_specifications_fixture_cases() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = HardwareSpecificationStore()
    for case in fixture["cases"]:
        case_id = case["case_id"]
        res = store.apply(copy.deepcopy(case["input"]))
        expected = case["expected"]

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        assert res["collection"] == "hardware_catalog", case_id
        if "record" in res:
            _assert_conforms_to_schema(res["record"], schema)
            subj = res["record"]["subject"]

            if "claim_count" in expected:
                assert len(subj["spec_claims"]) == expected["claim_count"], case_id
            if "has_contradictory_specs" in expected:
                assert subj["has_contradictory_specs"] is expected["has_contradictory_specs"], case_id
            if "published" in expected:
                assert subj["published"] is expected["published"], case_id
            if "rights_cleared" in expected:
                assert subj["rights_cleared"] is expected["rights_cleared"], case_id
            if "license_state" in expected:
                assert subj["license_state"] == expected["license_state"], case_id
            if "source_bytes_published" in expected:
                assert subj["source_bytes_published"] is expected["source_bytes_published"], case_id
            if "curation_status" in expected:
                assert subj["curation"]["curation_status"] == expected["curation_status"], case_id

            if "claims_check" in expected:
                claims_by_id = {c["claim_id"]: c for c in subj["spec_claims"]}
                for check in expected["claims_check"]:
                    actual = claims_by_id[check["claim_id"]]
                    for key, val in check.items():
                        assert actual[key] == val, f"{case_id}:{check['claim_id']}:{key}"

            if "resolution_check" in expected:
                rc = expected["resolution_check"]
                cond_key = json.dumps(rc["condition"], sort_keys=True, separators=(",", ":"))
                matched = [
                    r
                    for r in subj["spec_resolutions"]
                    if r["spec_name"] == rc["spec_name"] and r["condition_key"] == cond_key
                ]
                assert len(matched) == 1, case_id
                actual_res = matched[0]
                for key, val in rc.items():
                    if key == "conflicting_normalized_values":
                        actual_vals = sorted(
                            cv["normalized_value"] for cv in actual_res["conflicting_values"]
                        )
                        assert actual_vals == sorted(val), case_id
                    else:
                        assert actual_res[key] == val, f"{case_id}:res:{key}"

        if "claim_normalized_value" in expected:
            assert res["claim"]["normalized_value"] == expected["claim_normalized_value"], case_id
        if "claim_normalized_unit" in expected:
            assert res["claim"]["normalized_unit"] == expected["claim_normalized_unit"], case_id


def test_watts_versus_watt_hours_strict_dimension_separation() -> None:
    store = HardwareSpecificationStore()
    reg = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-ups-1",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-ups-1",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
        "spec_claims": [
            {
                "claim_id": "c-power-kw",
                "spec_name": "output_rating",
                "spec_type": "power",
                "value": "0.65",
                "unit": "kW",
                "condition": {"load": "continuous"},
                "source_id": "src-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "c-energy-kwh",
                "spec_name": "battery_capacity",
                "spec_type": "energy",
                "value": "1.2",
                "unit": "kWh",
                "condition": {"battery": "nominal"},
                "source_id": "src-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        ],
    })
    assert reg["disposition"] == "accepted"
    claims = {c["claim_id"]: c for c in reg["record"]["subject"]["spec_claims"]}
    assert claims["c-power-kw"]["raw_value"] == "0.65"
    assert claims["c-power-kw"]["raw_unit"] == "kW"
    assert claims["c-power-kw"]["normalized_value"] == "650"
    assert claims["c-power-kw"]["normalized_unit"] == "W"
    assert claims["c-energy-kwh"]["raw_value"] == "1.2"
    assert claims["c-energy-kwh"]["raw_unit"] == "kWh"
    assert claims["c-energy-kwh"]["normalized_value"] == "1200"
    assert claims["c-energy-kwh"]["normalized_unit"] == "Wh"

    # Incompatible dimension on record_spec_claim and compare_spec_claims.
    bad_wh_for_power = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-ups-1",
        "claim": {
            "claim_id": "c-bad-1",
            "spec_name": "output_rating",
            "spec_type": "power",
            "value": 650,
            "unit": "Wh",
            "condition": {"load": "continuous"},
            "source_id": "src-b",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        },
    })
    assert bad_wh_for_power == {"disposition": "refused", "reason": "incompatible_unit_dimension"}

    bad_compare = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-ups-1",
        "claim_id_a": "c-power-kw",
        "claim_id_b": "c-energy-kwh",
    })
    assert bad_compare == {"disposition": "refused", "reason": "incompatible_unit_dimension"}


def test_base_versus_boost_clocks_and_contradiction_not_averaged() -> None:
    store = HardwareSpecificationStore()
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-cpu-c1",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-cpu-c1",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
        "spec_claims": [
            {
                "claim_id": "base-1",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": 3400,
                "unit": "MHz",
                "condition": {"clock_mode": "base", "core_type": "performance"},
                "source_id": "src-1",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "base-2",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": "3.4",
                "unit": "GHz",
                "condition": {"clock_mode": "base", "core_type": "performance"},
                "source_id": "src-2",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "boost-1",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": "5.4",
                "unit": "GHz",
                "condition": {"clock_mode": "boost", "core_type": "performance"},
                "source_id": "src-1",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "boost-2",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": 5300,
                "unit": "MHz",
                "condition": {"clock_mode": "boost", "core_type": "performance"},
                "source_id": "src-2",
                "source_revision": "r2",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        ],
    })

    # Same-condition normalized agreement (3400 MHz == 3.4 GHz).
    eq_cmp = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-cpu-c1",
        "claim_id_a": "base-1",
        "claim_id_b": "base-2",
    })
    assert eq_cmp["disposition"] == "accepted"
    assert eq_cmp["comparison"]["outcome"] == "equivalent"
    assert eq_cmp["comparison"]["averaged"] is False

    # Different condition (base vs boost) is non-comparable.
    diff_cmp = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-cpu-c1",
        "claim_id_a": "base-1",
        "claim_id_b": "boost-1",
    })
    assert diff_cmp == {"disposition": "refused", "reason": "non_comparable_conditions"}

    # Same-condition boost disagreement flags contradiction and never averages to 5.35 GHz.
    con_cmp = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-cpu-c1",
        "claim_id_a": "boost-1",
        "claim_id_b": "boost-2",
    })
    assert con_cmp["disposition"] == "accepted"
    assert con_cmp["comparison"]["outcome"] == "contradictory"
    assert con_cmp["comparison"]["averaged"] is False

    resolved = store.apply({
        "operation": "resolve_specifications",
        "subject_id": "uad-hw-prod:synth-cpu-c1",
    })
    by_mode = {r["condition"]["clock_mode"]: r for r in resolved["resolution"]["resolutions"]}
    assert by_mode["base"]["consensus_status"] == "verified"
    assert by_mode["base"]["resolved_value"] == "3400000000"
    assert by_mode["boost"]["consensus_status"] == "contradictory"
    assert by_mode["boost"]["resolved_value"] is None
    assert by_mode["boost"]["contradiction_flagged"] is True


def test_decimal_versus_binary_capacity_precision_and_guards() -> None:
    store = HardwareSpecificationStore()
    reg = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-nvme-1",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-nvme-1",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
        "spec_claims": [
            {
                "claim_id": "cap-dec-192",
                "spec_name": "storage_capacity",
                "spec_type": "capacity",
                "value": "1.92",
                "unit": "TB",
                "condition": {"capacity_scope": "advertised_decimal"},
                "source_id": "src-oem",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "cap-iec-1tib",
                "spec_name": "storage_capacity",
                "spec_type": "capacity",
                "value": "1",
                "unit": "TiB",
                "condition": {"capacity_scope": "usable_binary"},
                "source_id": "src-os",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        ],
    })
    assert reg["disposition"] == "accepted"
    claims = {c["claim_id"]: c for c in reg["record"]["subject"]["spec_claims"]}
    assert claims["cap-dec-192"]["normalized_value"] == "1920000000000"
    assert claims["cap-dec-192"]["unit_standard"] == "si_decimal"
    assert claims["cap-iec-1tib"]["normalized_value"] == "1099511627776"
    assert claims["cap-iec-1tib"]["unit_standard"] == "iec_binary"

    # Cross-standard GB + iec_binary must fail closed.
    bad_std = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-nvme-1",
        "claim": {
            "claim_id": "cap-bad-std",
            "spec_name": "storage_capacity",
            "spec_type": "capacity",
            "value": "512",
            "unit": "GB",
            "unit_standard": "iec_binary",
            "condition": {"capacity_scope": "advertised_decimal"},
            "source_id": "src-oem",
            "source_revision": "r2",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        },
    })
    assert bad_std == {"disposition": "refused", "reason": "ambiguous_unit_standard"}


def test_unknown_claim_and_no_family_average_gap_filling() -> None:
    store = HardwareSpecificationStore()
    # Register two siblings in the same family; one has 95 W verified, second has unknown/omitted.
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-fam-a",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-fam-a",
        "product_family_id": "fam-synth-shared",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
        "spec_claims": [
            {
                "claim_id": "a-tdp",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 95,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "source_id": "src-oem",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ],
    })
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-fam-b",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-fam-b",
        "product_family_id": "fam-synth-shared",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
        "spec_claims": [
            {
                "claim_id": "b-tdp-unk",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": None,
                "unit": None,
                "condition": {"power_profile": "sustained"},
                "source_id": "src-oem",
                "source_revision": "r1",
                "status": "unknown",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ],
    })

    resolved = store.apply({
        "operation": "resolve_specifications",
        "subject_id": "uad-hw-prod:synth-fam-b",
    })
    assert resolved["disposition"] == "accepted"
    assert resolved["resolution"]["family_average_used"] is False
    tdp_res = resolved["resolution"]["resolutions"][0]
    assert tdp_res["consensus_status"] == "unknown"
    assert tdp_res["resolved_value"] is None
    assert tdp_res["resolved_unit"] == "W"

    # Family-average backfill claims are explicitly refused.
    for bad_payload in (
        {
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "subject_id": "uad-hw-prod:synth-fam-b",
            "claim": {
                "claim_id": "b-tdp-avg",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 95,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "claim_origin": "family_average",
                "source_id": "src-inferred",
                "source_revision": "r1",
                "status": "unverified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        },
        {
            "operation": "resolve_specifications",
            "subject_id": "uad-hw-prod:synth-fam-b",
            "fill_from_family_average": True,
        },
    ):
        res = store.apply(bad_payload)
        assert res == {"disposition": "refused", "reason": "family_average_fill_forbidden"}


def test_boundary_and_validation_edge_cases() -> None:
    store = HardwareSpecificationStore()
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-edge",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-edge",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
    })

    # Boolean, negative, NaN, and null-on-verified values fail closed.
    for bad_val in (True, -10, float("nan"), "not-a-number"):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "subject_id": "uad-hw-prod:synth-edge",
            "claim": {
                "claim_id": "c-bad-val",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": bad_val,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "source_id": "src-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        })
        assert res == {"disposition": "refused", "reason": "invalid_spec_value"}

    null_verified = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-edge",
        "claim": {
            "claim_id": "c-null-ver",
            "spec_name": "tdp",
            "spec_type": "power",
            "value": None,
            "unit": "W",
            "condition": {"power_profile": "sustained"},
            "source_id": "src-a",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        },
    })
    assert null_verified == {"disposition": "refused", "reason": "non_unknown_claim_requires_value"}

    # Restricted scrape and cleared-without-terms are refused.
    scrape_refused = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-scrape",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-scrape",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "restricted_scrape",
        "evidence": _base_evidence("rights_cleared_synthetic"),
    })
    assert scrape_refused == {"disposition": "refused", "reason": "unapproved_license_state"}

    no_terms = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-no-terms",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-no-terms",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_open_spec",
        "evidence": [
            {
                "issuer_id": "issuer:synthetic",
                "kind": "publisher_document",
                "source": "synthetic:doc",
                "rights": "cleared",
                "license_state": "rights_cleared_open_spec",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
    })
    assert no_terms == {"disposition": "refused", "reason": "cleared_rights_require_terms"}

    # Unknown operation refused.
    assert store.apply({"operation": "invent_specs"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }


def test_count_boolean_string_typed_claims() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = HardwareSpecificationStore()
    reg = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-typed-misc",
        "manufacturer_id": "mfr-synth",
        "model_slug": "synth-typed-misc",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": _base_evidence(),
        "spec_claims": [
            {
                "claim_id": "c-cores",
                "spec_name": "core_count",
                "spec_type": "count",
                "value": 16,
                "unit": "count",
                "condition": {"topology": "package"},
                "source_id": "src-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "c-ecc",
                "spec_name": "ecc_supported",
                "spec_type": "boolean",
                "value": True,
                "unit": None,
                "condition": {"memory_mode": "ddr5"},
                "source_id": "src-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "c-socket",
                "spec_name": "socket_type",
                "spec_type": "string",
                "value": "LGA-SYNTH-1",
                "unit": None,
                "condition": {"package": "desktop"},
                "source_id": "src-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        ],
    })
    assert reg["disposition"] == "accepted"
    _assert_conforms_to_schema(reg["record"], schema)

    # Count rejects fractional float or boolean.
    bad_count = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-typed-misc",
        "claim": {
            "claim_id": "c-bad-count",
            "spec_name": "core_count",
            "spec_type": "count",
            "value": 16.5,
            "unit": "count",
            "condition": {"topology": "package"},
            "source_id": "src-a",
            "source_revision": "r2",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        },
    })
    assert bad_count == {"disposition": "refused", "reason": "invalid_spec_value"}

    # Boolean rejects unit.
    bad_bool_unit = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-typed-misc",
        "claim": {
            "claim_id": "c-bad-bool",
            "spec_name": "ecc_supported",
            "spec_type": "boolean",
            "value": True,
            "unit": "count",
            "condition": {"memory_mode": "ddr5"},
            "source_id": "src-a",
            "source_revision": "r2",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        },
    })
    assert bad_bool_unit == {"disposition": "refused", "reason": "invalid_unit"}
