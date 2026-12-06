"""Tests for the UAD Motherboard Catalog contract (UAD-E08-WP12-T01, #590).

Replays tests/fixtures/uad/hardware-catalog/motherboard-catalog.json and tests
positive, negative, and boundary invariants offline using Python stdlib only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp12_motherboard_catalog.py"
_SPEC = importlib.util.spec_from_file_location("e08_wp12_motherboard_catalog", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

COLLECTION = _MOD.COLLECTION
MotherboardCatalogStore = _MOD.MotherboardCatalogStore
find_forbidden_keys = _MOD.find_forbidden_keys
has_unapproved_source_bytes = _MOD.has_unapproved_source_bytes
replay_fixture = _MOD.replay_fixture

SCHEMA_PATH = HERE / "motherboard-catalog.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "motherboard-catalog.json"
)


def _base_board_op(**overrides: object) -> dict:
    payload: dict = {
        "target_collection": "hardware_catalog",
        "operation": "register_board_model",
        "manufacturer_id": "mfr-synth-test",
        "model_slug": "synth-board-test",
        "marketing_name": "Synth Test Board",
        "form_factor": "ATX",
        "socket": {"value": "AM5", "verification_state": "verified"},
        "chipset": {"value": "Synth-X670E", "verification_state": "verified"},
        "supported_memory": {
            "memory_type": "DDR5",
            "max_capacity_gb": 128,
            "slots": 4,
            "channels": 2,
            "ecc_supported": True,
            "max_speed_mts": 5600,
            "verification_state": "verified",
        },
        "spec_claims": [],
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": "synthetic:test-registry",
                "source_type": "synthetic_datasheet",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "registered_at": "2026-02-01T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _base_revision_op(board_model_id: str, pcb_revision: str, **overrides: object) -> dict:
    payload: dict = {
        "target_collection": "hardware_catalog",
        "operation": "register_pcb_revision",
        "board_model_id": board_model_id,
        "pcb_revision": pcb_revision,
        "revision_status": "documented",
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": f"synthetic:rev-{pcb_revision}",
                "source_type": "synthetic_manual",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-02T00:00:00Z",
            }
        ],
        "recorded_at": "2026-02-02T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def test_schema_contract_is_strict_and_sanitized() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    board_props = schema["properties"]["board_model"]["properties"]
    assert board_props["category"]["const"] == "motherboard"
    assert board_props["evidence"]["minItems"] == 1
    assert schema["$defs"]["licensingState"]["properties"]["source_bytes_published"]["const"] is False
    assert schema["$defs"]["licensingState"]["properties"]["rights_cleared"]["const"] is True
    assert find_forbidden_keys(schema) == []


def test_fixture_cases_replay_and_retain_digest() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == COLLECTION
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    expected_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    summary = replay_fixture(FIXTURE_PATH)
    assert summary["fixture_sha256"] == expected_digest
    assert len(summary["fixture_sha256"]) == 64
    assert summary["case_count"] == len(fixture["cases"]) == 18
    assert summary["passed_count"] == 18
    assert summary["failed_count"] == 0
    assert summary["unexpected_outputs"] == []

    # Also verify detailed record fields across sequential replay
    store = MotherboardCatalogStore()
    models_by_case: dict[str, str] = {}
    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "board_model_id_case" in payload:
            payload["board_model_id"] = models_by_case[payload.pop("board_model_id_case")]
        result = store.apply(payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id
        if result["disposition"] == "accepted" and "record" in result:
            board = result["record"]["board_model"]
            if expected.get("board_model_id_present"):
                models_by_case[case_id] = board["board_model_id"]
            if "pcb_revisions_count" in expected:
                assert len(board["pcb_revisions"]) == expected["pcb_revisions_count"], case_id
            if "compatibility_notes_count" in expected:
                assert (
                    len(board["compatibility_notes"]) == expected["compatibility_notes_count"]
                ), case_id
            if "supported_memory_verification_state" in expected:
                assert (
                    board["supported_memory"]["verification_state"]
                    == expected["supported_memory_verification_state"]
                ), case_id
            if "source_bytes_published" in expected:
                assert board["licensing"]["source_bytes_published"] is expected["source_bytes_published"], case_id


def test_same_marketing_name_two_pcb_revisions_and_generic_firmware_claim() -> None:
    store = MotherboardCatalogStore()
    reg = store.apply(_base_board_op(marketing_name="Synth Pro X670E"))
    assert reg["disposition"] == "accepted"
    model_id = reg["record"]["board_model"]["board_model_id"]

    # Register two distinct PCB revisions under the same marketing name
    rev1 = store.apply(
        _base_revision_op(
            model_id,
            "1.0",
            supported_memory={
                "memory_type": "DDR5",
                "max_capacity_gb": 128,
                "slots": 4,
                "channels": 2,
                "ecc_supported": True,
                "max_speed_mts": 5600,
                "verification_state": "verified",
            },
        )
    )
    rev2 = store.apply(
        _base_revision_op(
            model_id,
            "2.0",
            supported_memory={
                "memory_type": "DDR5",
                "max_capacity_gb": 192,
                "slots": 4,
                "channels": 2,
                "ecc_supported": True,
                "max_speed_mts": 6400,
                "verification_state": "verified",
            },
        )
    )
    assert rev1["disposition"] == "accepted"
    assert rev2["disposition"] == "accepted"
    assert rev1["revision_id"] != rev2["revision_id"]

    # Lookup without PCB revision returns both revisions and never infers a default
    lookup_all = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "Synth Pro X670E",
        }
    )
    assert lookup_all["lookup"]["resolution_status"] == "ambiguous_revision"
    assert lookup_all["lookup"]["ambiguous"] is True
    assert lookup_all["lookup"]["default_revision_inferred"] is False
    assert [c["pcb_revision"] for c in lookup_all["lookup"]["candidates"]] == ["1.0", "2.0"]

    # Generic firmware support claim must be refused
    generic_claim = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_compatibility_note",
            "board_model_id": model_id,
            "board_qualifier": {"pcb_revision": "all"},
            "firmware_qualifier": {"firmware_vendor": "generic", "min_version": "any"},
            "target_component_class": "cpu",
            "target_identifier": "synth-cpu-9950x",
            "compatibility_status": "supported",
            "verification_state": "unverified",
            "note": "Generic BIOS claim without board/firmware qualifiers.",
            "licensing": {"license_state": "rights_cleared_synthetic", "rights_cleared": True},
            "evidence": [
                {
                    "source_id": "synthetic:generic",
                    "source_type": "synthetic_note",
                    "rights": "synthetic",
                    "terms": None,
                    "retrieved_at": "2026-02-03T00:00:00Z",
                }
            ],
            "recorded_at": "2026-02-03T00:00:00Z",
        }
    )
    assert generic_claim["disposition"] == "refused"
    assert generic_claim["reason"] == "missing_compatibility_qualifiers"
    assert generic_claim["missing_qualifiers"] == [
        "board_qualifier.pcb_revision",
        "firmware_qualifier.firmware_vendor",
        "firmware_qualifier.min_version",
    ]


def test_board_serial_and_host_asset_tag_rejected_at_any_depth() -> None:
    store = MotherboardCatalogStore()
    for bad_key, bad_value in (
        ("board_serial", "SYNTH-SN-1"),
        ("baseboard_serial", "SYNTH-SN-2"),
        ("serial_number", "SYNTH-SN-3"),
        ("host_asset_tag", "SYNTH-TAG-1"),
        ("asset_tag", "SYNTH-TAG-2"),
        ("chassis_asset_tag", "SYNTH-TAG-3"),
        ("device_uuid", "11111111-1111-4111-8111-111111111111"),
        ("tenant_id", "synthetic-tenant-1"),
    ):
        top_level = store.apply(_base_board_op(**{bad_key: bad_value}))
        assert top_level["disposition"] == "refused", bad_key
        assert top_level["reason"] == "forbidden_unit_or_tenant_identifier", bad_key
        assert bad_key in top_level["forbidden_fields"], bad_key

        nested = store.apply(
            _base_board_op(
                evidence=[
                    {
                        "source_id": "synthetic:nested-probe",
                        "source_type": "synthetic_datasheet",
                        "rights": "synthetic",
                        "terms": None,
                        "retrieved_at": "2026-02-01T00:00:00Z",
                        bad_key: bad_value,
                    }
                ]
            )
        )
        assert nested["disposition"] == "refused", f"nested:{bad_key}"
        assert nested["reason"] == "forbidden_unit_or_tenant_identifier", f"nested:{bad_key}"


def test_firmware_bounds_and_qualifier_filtering() -> None:
    store = MotherboardCatalogStore()
    reg = store.apply(_base_board_op())
    model_id = reg["record"]["board_model"]["board_model_id"]
    assert store.apply(_base_revision_op(model_id, "1.0"))["disposition"] == "accepted"

    # Bounded firmware window: 1.10 <= version <= 1.50
    note = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_compatibility_note",
            "board_model_id": model_id,
            "board_qualifier": {"pcb_revision": "1.0"},
            "firmware_qualifier": {
                "firmware_vendor": "Synthetic-AMI",
                "min_version": "1.10",
                "max_version": "1.50",
            },
            "target_component_class": "pcie_device",
            "target_identifier": "synth-gpu-x16",
            "compatibility_status": "conditional",
            "verification_state": "verified",
            "note": "PCIe Gen4 lane bifurcation supported for BIOS 1.10..1.50.",
            "licensing": {"license_state": "rights_cleared_synthetic", "rights_cleared": True},
            "evidence": [
                {
                    "source_id": "synthetic:qvl",
                    "source_type": "synthetic_qvl",
                    "rights": "synthetic",
                    "terms": None,
                    "retrieved_at": "2026-02-04T00:00:00Z",
                }
            ],
            "recorded_at": "2026-02-04T00:00:00Z",
        }
    )
    assert note["disposition"] == "accepted"

    # Boundary checks
    for fw_ver, expected_count in (("1.09", 0), ("1.10", 1), ("1.50", 1), ("1.51", 0)):
        res = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "resolve_compatibility",
                "board_model_id": model_id,
                "pcb_revision": "1.0",
                "firmware_version": fw_ver,
                "firmware_vendor": "Synthetic-AMI",
            }
        )
        assert res["disposition"] == "accepted", fw_ver
        assert len(res["resolution"]["matched_notes"]) == expected_count, fw_ver

    # Different firmware vendor does not match
    wrong_vendor = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_compatibility",
            "board_model_id": model_id,
            "pcb_revision": "1.0",
            "firmware_version": "1.20",
            "firmware_vendor": "Synthetic-OtherVendor",
        }
    )
    assert len(wrong_vendor["resolution"]["matched_notes"]) == 0


def test_unapproved_source_bytes_licensing_and_fail_closed_boundaries() -> None:
    store = MotherboardCatalogStore()

    # publish_source_bytes=True rejected
    pub_bytes = store.apply(_base_board_op(publish_source_bytes=True))
    assert pub_bytes["disposition"] == "refused"
    assert pub_bytes["reason"] == "unapproved_source_bytes_or_license"
    assert has_unapproved_source_bytes({"nested": [{"source_bytes": "YWJj"}]}) is True

    # Unknown verification state cannot hold non-null value
    bad_unknown_spec = store.apply(
        _base_board_op(chipset={"value": "Synth-X670E", "verification_state": "unknown"})
    )
    assert bad_unknown_spec["disposition"] == "refused"
    assert bad_unknown_spec["reason"] == "invalid_board_model_shape"

    # Missing licensing refused
    no_lic = _base_board_op()
    del no_lic["licensing"]
    assert store.apply(no_lic)["reason"] == "missing_licensing"

    # Missing evidence refused
    no_ev = _base_board_op(evidence=[])
    assert store.apply(no_ev)["reason"] == "missing_evidence"

    # Register valid model, then test duplicate model & duplicate PCB revision & unknown PCB revision
    reg = store.apply(_base_board_op())
    assert reg["disposition"] == "accepted"
    model_id = reg["record"]["board_model"]["board_model_id"]
    assert store.apply(_base_board_op())["reason"] == "duplicate_board_model"

    assert store.apply(_base_revision_op(model_id, "1.0"))["disposition"] == "accepted"
    assert store.apply(_base_revision_op(model_id, "1.0"))["reason"] == "duplicate_pcb_revision"
    assert store.apply(_base_revision_op("missing-id", "1.0"))["reason"] == "unknown_board_model"
    assert store.apply(_base_revision_op(model_id, "unknown"))["reason"] == "invalid_pcb_revision"

    # Compatibility note targeting undocumented PCB revision fails closed
    undoc_note = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_compatibility_note",
            "board_model_id": model_id,
            "board_qualifier": {"pcb_revision": "9.9"},
            "firmware_qualifier": {"firmware_vendor": "Synthetic-AMI", "exact_version": "1.00"},
            "target_component_class": "cpu",
            "target_identifier": "synth-cpu-1",
            "compatibility_status": "supported",
            "verification_state": "verified",
            "note": "Should fail for undocumented PCB revision.",
            "licensing": {"license_state": "rights_cleared_synthetic", "rights_cleared": True},
            "evidence": [
                {
                    "source_id": "synthetic:qvl",
                    "source_type": "synthetic_qvl",
                    "rights": "synthetic",
                    "terms": None,
                    "retrieved_at": "2026-02-04T00:00:00Z",
                }
            ],
            "recorded_at": "2026-02-04T00:00:00Z",
        }
    )
    assert undoc_note["reason"] == "unknown_pcb_revision"

    # Unknown operation fails closed
    assert store.apply({"operation": "auto_infer_revision"})["reason"] == "unknown_operation"
