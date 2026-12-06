"""Tests for the UAD Firmware Identification contract (UAD-E08-WP15-T01, #593).

Replays tests/fixtures/uad/hardware-catalog/firmware-identification.json and
tests positive, negative, and boundary invariants offline using Python stdlib only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp15_firmware_identification.py"
_SPEC = importlib.util.spec_from_file_location(
    "e08_wp15_firmware_identification", MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

COLLECTION = _MOD.COLLECTION
USER_DATA_COLLECTION = _MOD.USER_DATA_COLLECTION
MAX_VERSION_LENGTH = _MOD.MAX_VERSION_LENGTH
MAX_VERSION_SEGMENT_VALUE = _MOD.MAX_VERSION_SEGMENT_VALUE
MAX_VERSION_SEGMENTS = _MOD.MAX_VERSION_SEGMENTS
FirmwareCatalogStore = _MOD.FirmwareCatalogStore
find_device_installed_keys = _MOD.find_device_installed_keys
find_forbidden_keys = _MOD.find_forbidden_keys
has_flash_or_upgrade_instruction = _MOD.has_flash_or_upgrade_instruction
has_unapproved_source_bytes = _MOD.has_unapproved_source_bytes
replay_fixture = _MOD.replay_fixture

SCHEMA_PATH = HERE / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "hardware-catalog"
    / "firmware-identification.json"
)


def _base_register_op(**overrides: object) -> dict:
    payload: dict = {
        "target_collection": COLLECTION,
        "operation": "register_firmware_release",
        "manufacturer_id": "mfr-synth-test",
        "board_model_slug": "synth-board-test",
        "firmware_family": "uefi_bios",
        "firmware_version": "1.2",
        "applicable_hardware_revisions": ["1.0", "1.1"],
        "incompatible_hardware_revisions": ["2.0"],
        "revision_applicability_state": "verified",
        "spec_claims": [],
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": "synthetic:fw-test-registry",
                "source_type": "synthetic_release_note",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "recorded_at": "2026-02-01T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _base_identify_op(**overrides: object) -> dict:
    payload: dict = {
        "target_collection": USER_DATA_COLLECTION,
        "operation": "identify_device_firmware",
        "tenant_id": "tenant-synth-test-01",
        "device_id": "device-synth-test-01",
        "manufacturer_id": "mfr-synth-test",
        "board_model_slug": "synth-board-test",
        "board_revision": "1.0",
        "firmware_family": "uefi_bios",
        "installed_version": "1.2",
        "observed_at": "2026-02-02T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def test_schema_contract_is_strict_and_sanitized() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert schema["properties"]["collection"]["const"] == COLLECTION
    fw_props = schema["properties"]["firmware_release"]["properties"]
    assert fw_props["category"]["const"] == "firmware"
    assert fw_props["flash_instruction_issued"]["const"] is False
    assert fw_props["auto_upgrade_recommended"]["const"] is False
    assert fw_props["evidence"]["minItems"] == 1
    assert schema["$defs"]["licensingState"]["properties"]["rights_cleared"]["const"] is True
    assert (
        schema["$defs"]["licensingState"]["properties"]["source_bytes_published"]["const"]
        is False
    )
    user_obs = schema["$defs"]["userDataFirmwareObservation"]["properties"]
    assert user_obs["collection"]["const"] == USER_DATA_COLLECTION
    assert user_obs["hardware_catalog_mutated"]["const"] is False
    assert user_obs["flash_instruction_issued"]["const"] is False
    assert user_obs["upgrade_action"]["const"] == "none"
    assert find_forbidden_keys(schema["properties"]["firmware_release"]) == []
    assert find_device_installed_keys(schema["properties"]["firmware_release"]) == []
    assert (
        find_forbidden_keys(
            schema["$defs"]["userDataFirmwareObservation"],
            allow_user_data_context=True,
        )
        == []
    )


def test_fixture_cases_replay_and_retain_digest() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == COLLECTION
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    report = replay_fixture(FIXTURE_PATH)
    assert report["fixture_id"] == "uad.firmware-identification.v1"
    assert len(report["fixture_sha256"]) == 64
    assert report["case_count"] == 23
    assert report["failed_count"] == 0, report["unexpected_outputs"]
    assert report["passed_count"] == 23
    assert report["unexpected_outputs"] == []

    # Deterministic digest and case sequence across repeated replays
    second_report = replay_fixture(FIXTURE_PATH)
    assert second_report["fixture_sha256"] == report["fixture_sha256"]
    assert second_report["cases"] == report["cases"]


def test_two_manufacturers_version_1_2_never_collides() -> None:
    store = FirmwareCatalogStore()
    res_a = store.apply(
        _base_register_op(
            manufacturer_id="mfr-synth-alpha",
            board_model_slug="alpha-board-one",
            firmware_version="1.2",
            applicable_hardware_revisions=["1.0"],
        )
    )
    res_b = store.apply(
        _base_register_op(
            manufacturer_id="mfr-synth-beta",
            board_model_slug="beta-board-one",
            firmware_version="1.2",
            applicable_hardware_revisions=["A0"],
        )
    )
    assert res_a["disposition"] == "accepted"
    assert res_b["disposition"] == "accepted"
    id_a = res_a["record"]["firmware_release"]["firmware_release_id"]
    id_b = res_b["record"]["firmware_release"]["firmware_release_id"]
    assert id_a != id_b

    # Ambiguous lookup by version alone refuses to collapse
    ambiguous = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "lookup_firmware_release",
            "firmware_version": "1.2",
        }
    )
    assert ambiguous["disposition"] == "accepted"
    assert ambiguous["lookup"]["resolution_status"] == "ambiguous_board_model"
    assert ambiguous["lookup"]["collided"] is False
    assert ambiguous["lookup"]["resolved_release_id"] is None
    assert ambiguous["lookup"]["candidate_count"] == 2
    assert ambiguous["lookup"]["flash_instruction_issued"] is False

    # Scoped lookup isolates Manufacturer B
    scoped_b = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "lookup_firmware_release",
            "manufacturer_id": "mfr-synth-beta",
            "board_model_slug": "beta-board-one",
            "firmware_version": "1.2",
            "board_revision": "A0",
        }
    )
    assert scoped_b["lookup"]["resolution_status"] == "matched"
    assert scoped_b["lookup"]["resolved_release_id"] == id_b
    assert scoped_b["lookup"]["applicable"] is True


def test_incompatible_and_unknown_board_revisions() -> None:
    store = FirmwareCatalogStore()
    reg = store.apply(
        _base_register_op(
            applicable_hardware_revisions=["1.0", "1.1"],
            incompatible_hardware_revisions=["2.0"],
            revision_applicability_state="verified",
        )
    )
    assert reg["disposition"] == "accepted"

    # Explicit incompatible revision 2.0
    incompat = store.apply(_base_identify_op(board_revision="2.0", installed_version="1.2"))
    assert incompat["disposition"] == "accepted"
    obs = incompat["observation"]
    assert obs["identification_status"] == "incompatible_board_revision"
    assert obs["applicable_to_board_revision"] is False
    assert obs["catalog_firmware_release_id"] is None
    assert obs["flash_instruction_issued"] is False
    assert obs["upgrade_action"] == "none"

    # Unlisted revision 9.0 is not silently marked compatible
    unlisted = store.apply(_base_identify_op(board_revision="9.0", installed_version="1.2"))
    assert unlisted["observation"]["identification_status"] == "incompatible_board_revision"
    assert unlisted["observation"]["applicable_to_board_revision"] is False
    assert unlisted["observation"]["catalog_firmware_release_id"] is None

    # Unknown revision applicability keeps revisions empty and does not guess
    unk = store.apply(
        _base_register_op(
            board_model_slug="synth-board-unknown-rev",
            applicable_hardware_revisions=[],
            incompatible_hardware_revisions=[],
            revision_applicability_state=None,
        )
    )
    assert unk["disposition"] == "accepted"
    assert unk["record"]["firmware_release"]["revision_applicability_state"] == "unknown"
    assert unk["record"]["firmware_release"]["applicable_hardware_revisions"] == []

    # Contradictory unknown state with non-empty revisions refused
    bad_unk = store.apply(
        _base_register_op(
            board_model_slug="synth-board-bad-unk",
            applicable_hardware_revisions=["1.0"],
            revision_applicability_state="unknown",
        )
    )
    assert bad_unk["disposition"] == "refused"
    assert bad_unk["reason"] == "invalid_applicable_revisions"


def test_nullable_installed_version_and_overflow_boundaries() -> None:
    store = FirmwareCatalogStore()
    store.apply(_base_register_op())
    initial_release_count = len(store.releases)

    # Nullable installed_version=None succeeds cleanly in user_data
    null_res = store.apply(_base_identify_op(installed_version=None))
    assert null_res["disposition"] == "accepted"
    assert null_res["hardware_catalog_mutated"] is False
    assert null_res["observation"]["installed_version"] is None
    assert null_res["observation"]["installed_version_state"] == "unknown"
    assert null_res["observation"]["identification_status"] == "unknown_installed_version"
    assert null_res["observation"]["catalog_firmware_release_id"] is None

    # Exact MAX_VERSION_LENGTH (64 chars) is accepted (not overflow)
    exact_64 = "1." + "2" * (MAX_VERSION_LENGTH - 2)
    # Use multi-segment under 64 chars so numeric segment doesn't exceed MAX_VERSION_SEGMENT_VALUE
    bounded_64 = ".".join(["1"] * 4) + "." + "a" * (MAX_VERSION_LENGTH - 8)
    assert len(bounded_64) == MAX_VERSION_LENGTH
    ok_64 = store.apply(_base_identify_op(installed_version=bounded_64))
    assert ok_64["disposition"] == "accepted"
    assert ok_64["observation"]["identification_status"] == "unmatched_installed_version"

    # MAX_VERSION_LENGTH + 1 (65 chars) is refused as installed_version_overflow
    over_65 = bounded_64 + "z"
    assert len(over_65) == MAX_VERSION_LENGTH + 1
    bad_65 = store.apply(_base_identify_op(installed_version=over_65))
    assert bad_65["disposition"] == "refused"
    assert bad_65["reason"] == "installed_version_overflow"
    assert bad_65["installed_version_persisted"] is False
    assert bad_65["hardware_catalog_mutated"] is False

    # Segment count boundary: 8 allowed, 9 refused as overflow
    seg_8 = ".".join(["1"] * MAX_VERSION_SEGMENTS)
    assert store.apply(_base_identify_op(installed_version=seg_8))["disposition"] == "accepted"
    seg_9 = ".".join(["1"] * (MAX_VERSION_SEGMENTS + 1))
    bad_seg_9 = store.apply(_base_identify_op(installed_version=seg_9))
    assert bad_seg_9["disposition"] == "refused"
    assert bad_seg_9["reason"] == "installed_version_overflow"

    # Numeric 32-bit boundary: 2147483647 allowed, 2147483648 refused
    seg_ok = f"1.{MAX_VERSION_SEGMENT_VALUE}"
    assert store.apply(_base_identify_op(installed_version=seg_ok))["disposition"] == "accepted"
    seg_over = f"1.{MAX_VERSION_SEGMENT_VALUE + 1}"
    bad_num = store.apply(_base_identify_op(installed_version=seg_over))
    assert bad_num["disposition"] == "refused"
    assert bad_num["reason"] == "installed_version_overflow"

    # Invalid / generic installed_version refused
    for bad_ver in ("", "   ", "latest", "1.2\n3", 123):
        res = store.apply(_base_identify_op(installed_version=bad_ver))
        assert res["disposition"] == "refused"
        assert res["reason"] == "invalid_installed_version"

    # Verify hardware_catalog was never mutated by any user_data call
    assert len(store.releases) == initial_release_count


def test_collection_boundaries_and_flash_prohibition() -> None:
    store = FirmwareCatalogStore()

    # Installed firmware keys rejected in hardware_catalog even if null or nested
    for bad_payload in (
        _base_register_op(installed_version=None),
        _base_register_op(
            spec_claims=[
                {
                    "field": "nested_test",
                    "value": {"installed_firmware_version": "1.2"},
                    "unit": None,
                    "verification_state": "unverified",
                }
            ]
        ),
    ):
        res = store.apply(bad_payload)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_device_installed_firmware"

    # identify_device_firmware targeting hardware_catalog is refused
    wrong_coll = store.apply(_base_identify_op(target_collection=COLLECTION))
    assert wrong_coll["disposition"] == "refused"
    assert wrong_coll["reason"] == "forbidden_target_collection"

    # Physical unit serials refused even in user_data identification
    serial_in_user_data = store.apply(
        _base_identify_op(board_serial="synthetic-board-serial-001")
    )
    assert serial_in_user_data["disposition"] == "refused"
    assert serial_in_user_data["reason"] == "forbidden_unit_or_tenant_identifier"
    assert serial_in_user_data["forbidden_fields"] == ["board_serial"]

    # Automatic flash or upgrade operations/keys always refused
    for flash_op in (
        {"target_collection": COLLECTION, "operation": "flash_firmware"},
        _base_register_op(auto_upgrade=True),
        _base_identify_op(upgrade_command="fwupdmgr update"),
    ):
        assert has_flash_or_upgrade_instruction(flash_op) or (
            flash_op.get("operation") == "flash_firmware"
        )
        res = store.apply(flash_op)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_flash_or_upgrade_instruction"
        assert res["flash_instruction_issued"] is False
        assert res["auto_upgrade_recommended"] is False
        assert res["upgrade_action"] == "none"


def test_append_evidence_and_decision_5a_gates() -> None:
    store = FirmwareCatalogStore()
    reg = store.apply(_base_register_op(applicable_hardware_revisions=["1.0"]))
    assert reg["disposition"] == "accepted"
    release_id = reg["record"]["firmware_release"]["firmware_release_id"]

    # Append second evidence source without overwriting first
    appended = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "append_firmware_evidence",
            "firmware_release_id": release_id,
            "applicable_hardware_revisions": ["1.1"],
            "licensing": {
                "license_state": "rights_cleared_mit",
                "rights_cleared": True,
            },
            "evidence": [
                {
                    "source_id": "synthetic:second-mirror",
                    "source_type": "synthetic_advisory",
                    "rights": "cleared",
                    "terms": "MIT",
                    "retrieved_at": "2026-02-05T00:00:00Z",
                }
            ],
        }
    )
    assert appended["disposition"] == "accepted"
    fw = appended["record"]["firmware_release"]
    assert len(fw["evidence"]) == 2
    assert fw["applicable_hardware_revisions"] == ["1.0", "1.1"]

    # Conflicting revision addition is refused
    conflict = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "append_firmware_evidence",
            "firmware_release_id": release_id,
            "applicable_hardware_revisions": ["2.0"],
            "licensing": {
                "license_state": "rights_cleared_synthetic",
                "rights_cleared": True,
            },
            "evidence": copy.deepcopy(reg["record"]["firmware_release"]["evidence"]),
        }
    )
    assert conflict["disposition"] == "refused"
    assert conflict["reason"] == "conflicting_revision_applicability"

    # Unapproved source bytes and license states refused
    assert has_unapproved_source_bytes({"firmware_bytes": "synthetic-hex"}) is True
    for bad_lic in (
        {"license_state": "unknown_license", "rights_cleared": False},
        {"license_state": "restricted_scrape", "rights_cleared": True},
        {"license_state": "rights_cleared_cc0", "rights_cleared": False},
    ):
        res = store.apply(
            _base_register_op(board_model_slug="synth-lic-test", licensing=bad_lic)
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "unapproved_source_bytes_or_license"

    # Duplicate release refused
    dup = store.apply(_base_register_op())
    assert dup["disposition"] == "refused"
    assert dup["reason"] == "duplicate_firmware_release"

    # Unknown operation and invalid shape refused
    assert store.apply("not-a-dict")["reason"] == "invalid_operation_shape"  # type: ignore[arg-type]
    assert (
        store.apply({"target_collection": COLLECTION, "operation": "unknown_op"})["reason"]
        == "unknown_operation"
    )
