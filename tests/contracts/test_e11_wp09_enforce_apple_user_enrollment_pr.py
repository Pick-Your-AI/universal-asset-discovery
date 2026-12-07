"""Offline contract tests for UAD-E11-WP09-T01 (#780): Enforce Apple User Enrollment privacy boundary.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
Verifies:
  1. Only management-scoped inventory is stored; extra personal apps and
     out-of-policy device identifiers are discarded pre-persistence rather than
     masked after persistence.
  2. Absent, unverified, expired, revoked, mismatched, and removed User
     Enrollment proofs fail closed with zero persisted inventory.
  3. Managed removal (enrollment removal purge + post-removal denial, and
     managed-app scope removal without whole-device uninstall inference).
  4. Three-collections isolation (`user_data` vs `hardware_catalog` and
     `software_catalog`), tenant isolation, passive-only command refusal,
     explicit unverified fields, and contract-doc table synchronization.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
BYOD_DIR = ROOT / "collectors" / "apple" / "byod"
FIXTURE_PATH = BYOD_DIR / "e11_wp09_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-09-apple-byod.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "e11_wp09_apple_byod_policy", BYOD_DIR / "e11_wp09_apple_byod_policy.py"
)
byod = _load_module("e11_wp09_apple_byod", BYOD_DIR / "e11_wp09_apple_byod.py")

FIXTURE: dict[str, Any] = byod.load_fixture(FIXTURE_PATH)
CASE_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in FIXTURE["cases"]}


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any code attempts live network sockets or subprocesses."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    return attempted


def _build_scope(case: dict[str, Any]) -> Any:
    merged = {**FIXTURE["base_scope"], **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = byod.Pagination(**merged["pagination"])
    return byod.ByodQueryScope(command=case["command"], **merged)


def _build_proof(case: dict[str, Any]) -> Any:
    raw = case["enrollment_proof"]
    if raw is None:
        return None
    merged = {**FIXTURE["base_proof"], **raw}
    return byod.EnrollmentProof(**merged)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo invariants, and contract doc sync
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_invariants() -> None:
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["work_item"] == "UAD-E11-WP09-T01"
    assert not (ROOT / "db").exists()
    assert not (BYOD_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    apple_rows = {
        row["platform"]: row
        for row in matrix["platforms"]
        if row["platform"] in {"iPhone", "iPad", "macOS Intel", "macOS Apple Silicon"}
    }
    assert len(apple_rows) == 4
    for name, row in apple_rows.items():
        assert row["status"] == "not-yet-verified", name
        assert row["evidence"] is None, name


def test_contract_doc_tables_match_code_and_fixture() -> None:
    text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "BYOD FIELD POLICY TABLE") == policy.render_byod_field_policy_table()
    assert _block(text, "BYOD CASE TABLE") == byod.render_byod_case_table(FIXTURE)
    assert policy.APPLE_MDM_DOCUMENTATION_ROOT in text
    assert policy.USER_ENROLLMENT_GUIDE in text


# ---------------------------------------------------------------------------
# 2. Replay all fixture cases against enforce_byod_privacy_boundary
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["cases"],
    ids=[c["id"] for c in FIXTURE["cases"]],
)
def test_replay_case_matches_expected(
    case: dict[str, Any], _block_network_and_subprocesses: list[str]
) -> None:
    scope = _build_scope(case)
    proof = _build_proof(case)
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], scope, enrollment_proof=proof
    )
    expected = case["expected"]

    assert decision.status == expected["status"]
    assert decision.quality_state == expected["quality_state"]
    assert decision.persistence_allowed is expected["persistence_allowed"]
    assert decision.enrollment_proof_status == expected["enrollment_proof_status"]
    assert list(decision.partial_reasons) == expected["partial_reasons"]
    assert dict(decision.enrollment_identifiers) == expected["enrollment_identifiers"]
    assert dict(decision.device_information) == expected["device_information"]
    assert [dict(a) for a in decision.installed_applications] == expected[
        "installed_applications"
    ]
    assert dict(decision.security_info) == expected["security_info"]
    assert list(decision.discarded_field_names) == expected["discarded_field_names"]
    assert (
        decision.discarded_personal_apps_count
        == expected["discarded_personal_apps_count"]
    )
    assert (
        decision.discarded_device_identifiers_count
        == expected["discarded_device_identifiers_count"]
    )
    assert list(decision.user_data_fields) == expected["user_data_fields"]

    assert decision.post_persistence_masking_used is False
    assert decision.zero_device_control_commands is True
    assert decision.passive_discovery_only is True
    assert decision.compute_opt_in_granted is False
    assert set(decision.unverified_fields) >= {
        "device_hardware_identifiers",
        "personal_applications",
        "whole_device_app_inventory",
        "platform_matrix_verification",
    }

    if decision.persistence_allowed:
        assert decision.storage_stage == "pre_persistence_filtered"
        assert decision.persisted_record is not None
        assert decision.persisted_record["collection"] == "user_data"
        assert decision.persisted_record["catalog_id"] is None
        assert decision.persisted_record["match_confidence"] is None
        byod.verify_no_post_persistence_masking(decision.persisted_record)
    else:
        assert decision.storage_stage == "rejected_no_persistence"
        assert decision.persisted_record is None

    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Extra personal apps & out-of-policy device identifiers discarded pre-persistence
# ---------------------------------------------------------------------------


def test_extra_personal_apps_discarded_rather_than_masked_after_persistence() -> None:
    case = CASE_BY_ID["byod-installed-apps-extra-personal-apps-discarded"]
    store = byod.ByodInventoryStore()
    decision = store.ingest(
        case["response"], _build_scope(case), enrollment_proof=_build_proof(case)
    )

    assert decision.persistence_allowed is True
    assert decision.persisted_record is not None
    assert [a["Identifier"] for a in decision.installed_applications] == [
        "com.example.managed.mail"
    ]
    assert decision.discarded_personal_apps_count == 4

    # Zero personal app bundle IDs, names, or masked stubs in persisted record or store.
    forbidden_personal = (
        "com.example.personal.banking",
        "Example Personal Banking",
        "com.example.personal.social",
        "Example Personal Social",
        "com.example.personal.health",
        "Example Personal Health",
        "com.example.unverified.game",
        "Example Unverified Game",
    )
    byod.verify_no_post_persistence_masking(
        decision.persisted_record, forbidden_values=forbidden_personal
    )
    stored = store.records_for_enrollment(
        FIXTURE["base_scope"]["tenant_id"], FIXTURE["base_proof"]["enrollment_id"]
    )
    assert len(stored) == 1
    byod.verify_no_post_persistence_masking(stored[0], forbidden_values=forbidden_personal)

    # Software catalog projection must also contain only the managed app.
    proj = byod.catalog_projection(decision)
    assert [a["Identifier"] for a in proj["software_catalog"]["applications"]] == [
        "com.example.managed.mail"
    ]
    assert proj["catalog_id"] is None
    assert proj["match_confidence"] is None


def test_all_personal_apps_payload_stores_empty_managed_list_without_claiming_complete() -> None:
    case = CASE_BY_ID["byod-installed-apps-only-personal-apps-discarded"]
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], _build_scope(case), enrollment_proof=_build_proof(case)
    )
    assert decision.status == "partial"
    assert decision.installed_applications == ()
    assert decision.discarded_personal_apps_count == 2
    assert decision.persisted_record is not None
    norm = decision.persisted_record["normalized_value"]
    assert norm["personal_apps_visibility"] == "not_collected_out_of_policy"
    assert norm["whole_device_app_inventory_claimed"] is False
    assert norm["uninstall_inferred"] is False
    byod.verify_no_post_persistence_masking(
        decision.persisted_record,
        forbidden_values=("com.example.personal.notes", "com.example.personal.music"),
    )


def test_device_identifiers_outside_policy_discarded_pre_persistence() -> None:
    case = CASE_BY_ID["byod-device-info-leaked-identifiers-discarded"]
    store = byod.ByodInventoryStore()
    decision = store.ingest(
        case["response"], _build_scope(case), enrollment_proof=_build_proof(case)
    )
    assert decision.persistence_allowed is True
    assert decision.persisted_record is not None
    assert decision.discarded_device_identifiers_count == 10
    for forbidden_key in (
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "PersonalAppleID",
        "UserLongName",
    ):
        assert forbidden_key not in decision.device_information
        assert forbidden_key not in decision.enrollment_identifiers
        assert forbidden_key in decision.discarded_field_names

    forbidden_values = (
        "EXAMPLE-UDID-BYOD-LEAK-0001",
        "EXAMPLE-SERIAL-BYOD-LEAK-0001",
        "EXAMPLE-IMEI-BYOD-LEAK-0001",
        "EXAMPLE-MEID-BYOD-LEAK-0001",
        "02:00:00:00:00:11",
        "02:00:00:00:00:12",
        "02:00:00:00:00:13",
        "example-personal@example.invalid",
        "Example Personal User",
    )
    byod.verify_no_post_persistence_masking(
        decision.persisted_record, forbidden_values=forbidden_values
    )


def test_post_persistence_masking_detector_rejects_masked_or_leaked_records() -> None:
    case = CASE_BY_ID["byod-device-info-valid-proof"]
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], _build_scope(case), enrollment_proof=_build_proof(case)
    )
    assert decision.persisted_record is not None

    masked = copy.deepcopy(dict(decision.persisted_record))
    masked["device_information"]["SerialNumber"] = "[REDACTED]"
    with pytest.raises(byod.ByodContractError):
        byod.verify_no_post_persistence_masking(masked)

    masked_apps = copy.deepcopy(dict(decision.persisted_record))
    masked_apps["installed_applications"] = [{"Identifier": "***", "Name": "MASKED"}]
    with pytest.raises(byod.ByodContractError):
        byod.verify_no_post_persistence_masking(masked_apps)


# ---------------------------------------------------------------------------
# 4. Absent / invalid enrollment proof fails closed
# ---------------------------------------------------------------------------


def test_absent_and_invalid_enrollment_proofs_never_persist() -> None:
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        command="InstalledApplicationList",
        managed_apps_only=True,
        **{k: v for k, v in FIXTURE["base_scope"].items() if k != "managed_apps_only"},
    )
    response = CASE_BY_ID["byod-installed-apps-managed-only-clean"]["response"]

    bad_proofs: list[tuple[Any, str]] = [
        (None, byod.REASON_ABSENT_PROOF),
        (
            byod.EnrollmentProof(
                **{**FIXTURE["base_proof"], "enrollment_id": "   "}
            ),
            byod.REASON_ABSENT_PROOF,
        ),
        (
            byod.EnrollmentProof(**{**FIXTURE["base_proof"], "proof_status": "absent"}),
            byod.REASON_ABSENT_PROOF,
        ),
        (
            byod.EnrollmentProof(
                **{**FIXTURE["base_proof"], "proof_status": "unverified"}
            ),
            byod.REASON_UNVERIFIED_PROOF,
        ),
        (
            byod.EnrollmentProof(**{**FIXTURE["base_proof"], "proof_status": "expired"}),
            byod.REASON_EXPIRED_PROOF,
        ),
        (
            byod.EnrollmentProof(**{**FIXTURE["base_proof"], "proof_status": "revoked"}),
            byod.REASON_REVOKED_PROOF,
        ),
        (
            byod.EnrollmentProof(
                **{**FIXTURE["base_proof"], "enrollment_type": "device_enrollment"}
            ),
            byod.REASON_INVALID_ENROLLMENT_TYPE,
        ),
        (
            byod.EnrollmentProof(
                **{**FIXTURE["base_proof"], "managed_apple_account_verified": False}
            ),
            byod.REASON_UNVERIFIED_MANAGED_APPLE_ACCOUNT,
        ),
        (
            byod.EnrollmentProof(
                **{**FIXTURE["base_proof"], "apfs_volume_separation": False}
            ),
            byod.REASON_MISSING_APFS_SEPARATION,
        ),
    ]
    for proof, expected_reason in bad_proofs:
        decision = store.ingest(response, scope, enrollment_proof=proof)
        assert decision.status == "denied", expected_reason
        assert decision.persistence_allowed is False, expected_reason
        assert decision.persisted_record is None, expected_reason
        assert expected_reason in decision.partial_reasons

    # Missing EnrollmentID in response envelope also fails closed.
    no_id_resp = {"Status": "Acknowledged", "InstalledApplicationList": []}
    decision_no_id = store.ingest(
        no_id_resp, scope, enrollment_proof=byod.EnrollmentProof(**FIXTURE["base_proof"])
    )
    assert decision_no_id.status == "denied"
    assert decision_no_id.persistence_allowed is False
    assert byod.REASON_MISSING_RESPONSE_ENROLLMENT_ID in decision_no_id.partial_reasons

    assert store.records_for_tenant(FIXTURE["base_scope"]["tenant_id"]) == ()


# ---------------------------------------------------------------------------
# 5. Managed removal: enrollment removal purge + managed app scope removal
# ---------------------------------------------------------------------------


def test_managed_enrollment_removal_purges_inventory_and_blocks_subsequent_ingest() -> None:
    scenario = FIXTURE["removal_scenarios"]["enrollment_removal_purge"]
    store = byod.ByodInventoryStore()
    tenant_id = scenario["tenant_id"]
    enrollment_id = scenario["enrollment_id"]

    dev_case = CASE_BY_ID["byod-device-info-valid-proof"]
    app_case = CASE_BY_ID["byod-installed-apps-managed-only-clean"]
    proof = _build_proof(dev_case)

    d1 = store.ingest(dev_case["response"], _build_scope(dev_case), enrollment_proof=proof)
    d2 = store.ingest(app_case["response"], _build_scope(app_case), enrollment_proof=proof)
    assert d1.persistence_allowed and d2.persistence_allowed
    assert len(store.records_for_enrollment(tenant_id, enrollment_id)) == 2

    # Separate tenant remains isolated and untouched by removal on tenant_id.
    other_tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    other_scope = byod.ByodQueryScope(
        tenant_id=other_tenant,
        device_id=FIXTURE["base_scope"]["device_id"],
        enrollment_mode="byod_user_enrollment",
        command="DeviceInformation",
        queried_at="2026-12-06T12:00:00Z",
    )
    store.ingest(dev_case["response"], other_scope, enrollment_proof=proof)
    assert len(store.records_for_tenant(other_tenant)) == 1

    receipt = store.apply_managed_removal(
        tenant_id=tenant_id,
        enrollment_id=enrollment_id,
        event_type=scenario["event_type"],
        removed_at=scenario["removed_at"],
        reason=scenario["reason"],
    )
    assert receipt.purged_records_count == scenario["expected_purged_records_count"]
    assert (
        receipt.persisted_inventory_count_after
        == scenario["expected_persisted_inventory_count_after"]
    )
    assert receipt.personal_data_touched is False
    assert receipt.whole_device_uninstall_inferred is False
    assert receipt.zero_device_control_commands is True
    assert store.records_for_enrollment(tenant_id, enrollment_id) == ()

    # Subsequent ingest with the removed enrollment_id fails closed even with verified proof object.
    after_removal = store.ingest(
        app_case["response"], _build_scope(app_case), enrollment_proof=proof
    )
    assert after_removal.status == "denied"
    assert after_removal.persistence_allowed is False
    assert after_removal.persisted_record is None
    assert after_removal.partial_reasons == (byod.REASON_REMOVED_ENROLLMENT,)
    assert store.records_for_enrollment(tenant_id, enrollment_id) == ()

    # Other tenant's records were never affected.
    assert len(store.records_for_tenant(other_tenant)) == 1


def test_managed_app_scope_removal_updates_without_whole_device_uninstall_claim() -> None:
    scenario = FIXTURE["removal_scenarios"]["managed_app_scope_removal"]
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        tenant_id=scenario["tenant_id"],
        device_id=scenario["device_id"],
        enrollment_mode="byod_user_enrollment",
        command="InstalledApplicationList",
        queried_at="2026-12-06T12:00:00Z",
        managed_apps_only=True,
    )
    proof = byod.EnrollmentProof(
        **{**FIXTURE["base_proof"], "enrollment_id": scenario["enrollment_id"]}
    )

    def _app_payload(ids: list[str]) -> dict[str, Any]:
        return {
            "Status": "Acknowledged",
            "EnrollmentID": scenario["enrollment_id"],
            "InstalledApplicationList": [
                {
                    "Identifier": app_id,
                    "Name": f"Example {app_id}",
                    "Version": "1.0.0",
                    "IsManaged": True,
                }
                for app_id in ids
            ],
        }

    # Initial: 2 managed apps + 1 personal app that is discarded pre-persistence.
    initial_resp = _app_payload(scenario["initial_managed_app_ids"])
    initial_resp["InstalledApplicationList"].append(
        {
            "Identifier": "com.example.personal.keep-untouched",
            "Name": "Example Personal App",
            "Version": "1.0.0",
            "IsManaged": False,
        }
    )
    r1 = store.ingest(initial_resp, scope, enrollment_proof=proof)
    assert r1.persistence_allowed is True
    assert [a["Identifier"] for a in r1.installed_applications] == scenario[
        "initial_managed_app_ids"
    ]

    # One managed app removed from management scope.
    r2 = store.ingest(
        _app_payload(scenario["after_removal_managed_app_ids"]),
        scope,
        enrollment_proof=proof,
    )
    assert r2.status == "complete"
    assert [a["Identifier"] for a in r2.installed_applications] == scenario[
        "after_removal_managed_app_ids"
    ]
    assert r2.persisted_record is not None
    assert r2.persisted_record["normalized_value"]["uninstall_inferred"] is False
    assert (
        r2.persisted_record["normalized_value"]["personal_apps_visibility"]
        == "not_collected_out_of_policy"
    )

    # All managed apps removed from management scope (still valid managed-scope empty list).
    r3 = store.ingest(
        _app_payload(scenario["after_all_removed_managed_app_ids"]),
        scope,
        enrollment_proof=proof,
    )
    assert r3.status == "complete"
    assert r3.installed_applications == ()
    stored = store.records_for_enrollment(scenario["tenant_id"], scenario["enrollment_id"])
    assert len(stored) == 1
    assert stored[0]["installed_applications"] == []
    assert stored[0]["normalized_value"]["whole_device_app_inventory_claimed"] is False


# ---------------------------------------------------------------------------
# 6. Three collections, passive-only guards, and boundary/validation controls
# ---------------------------------------------------------------------------


def test_catalog_projection_and_policy_admission_isolate_user_data() -> None:
    dev_case = CASE_BY_ID["byod-device-info-valid-proof"]
    app_case = CASE_BY_ID["byod-installed-apps-managed-only-clean"]

    dev_dec = byod.enforce_byod_privacy_boundary(
        dev_case["response"], _build_scope(dev_case), enrollment_proof=_build_proof(dev_case)
    )
    dev_proj = byod.catalog_projection(dev_dec)
    assert dev_proj["hardware_catalog"]["ModelName"] == "iPad14,5"
    assert dev_proj["software_catalog"]["operating_system"]["OSVersion"] == "26.0"
    assert dev_proj["catalog_id"] is None
    assert dev_proj["match_confidence"] is None
    serialized = json.dumps(dev_proj)
    for forbidden in (
        FIXTURE["base_proof"]["enrollment_id"],
        FIXTURE["base_proof"]["enrollment_user_id"],
        FIXTURE["base_scope"]["tenant_id"],
        FIXTURE["base_scope"]["device_id"],
        "Example BYOD iPad",
    ):
        assert forbidden not in serialized

    app_dec = byod.enforce_byod_privacy_boundary(
        app_case["response"], _build_scope(app_case), enrollment_proof=_build_proof(app_case)
    )
    app_proj = byod.catalog_projection(app_dec)
    assert len(app_proj["software_catalog"]["applications"]) == 2
    assert "IsManaged" not in json.dumps(app_proj)

    # Rejected decision yields empty catalog projection.
    absent_case = CASE_BY_ID["byod-absent-enrollment-proof"]
    absent_dec = byod.enforce_byod_privacy_boundary(
        absent_case["response"],
        _build_scope(absent_case),
        enrollment_proof=_build_proof(absent_case),
    )
    assert byod.catalog_projection(absent_dec) == {
        "hardware_catalog": {},
        "software_catalog": {"operating_system": {}, "applications": []},
        "catalog_id": None,
        "match_confidence": None,
    }

    assert policy.catalog_admission("x.SerialNumber") == "discard_before_persistence"
    assert policy.catalog_admission("x.PersonalApplicationList") == "discard_before_persistence"
    assert policy.catalog_admission("x.EnrollmentID") == "user_data_only"
    assert policy.catalog_admission("x.ModelName") == "catalog_safe"
    assert policy.catalog_admission("x.UnknownFutureField") == "user_data_only"


def test_passive_only_command_and_compute_opt_in_guards() -> None:
    for cmd in policy.ACTIVE_COMPUTE_OR_CONTROL_COMMANDS:
        assert policy.classify_command(cmd) == "refused"
        scope = byod.ByodQueryScope(command=cmd, **FIXTURE["base_scope"])
        dec = byod.enforce_byod_privacy_boundary(
            {"Status": "Acknowledged"},
            scope,
            enrollment_proof=byod.EnrollmentProof(**FIXTURE["base_proof"]),
        )
        assert dec.status == "unsupported"
        assert dec.persistence_allowed is False
        assert dec.zero_device_control_commands is True

    with pytest.raises(byod.ByodContractError, match="compute_opt_in_granted=False"):
        byod.ByodQueryScope(
            command="DeviceInformation",
            compute_opt_in_granted=True,
            **FIXTURE["base_scope"],
        )


def test_malformed_responses_and_application_limit_boundary() -> None:
    scope_apps = byod.ByodQueryScope(
        command="InstalledApplicationList",
        managed_apps_only=True,
        **{k: v for k, v in FIXTURE["base_scope"].items() if k != "managed_apps_only"},
    )
    proof = byod.EnrollmentProof(**FIXTURE["base_proof"])

    assert (
        byod.enforce_byod_privacy_boundary(
            "not-an-object", scope_apps, enrollment_proof=proof
        ).partial_reasons
        == (byod.REASON_RESPONSE_NOT_OBJECT,)
    )
    assert (
        byod.enforce_byod_privacy_boundary(
            {"Status": "Bogus", "EnrollmentID": proof.enrollment_id},
            scope_apps,
            enrollment_proof=proof,
        ).partial_reasons
        == (byod.REASON_UNKNOWN_STATUS,)
    )
    assert (
        byod.enforce_byod_privacy_boundary(
            {"Status": "CommandFormatError", "EnrollmentID": proof.enrollment_id},
            scope_apps,
            enrollment_proof=proof,
        ).partial_reasons
        == (byod.REASON_COMMAND_FORMAT,)
    )
    assert (
        byod.enforce_byod_privacy_boundary(
            {"Status": "Idle", "EnrollmentID": proof.enrollment_id},
            scope_apps,
            enrollment_proof=proof,
        ).persistence_allowed
        is False
    )
    assert (
        byod.enforce_byod_privacy_boundary(
            {"Status": "Acknowledged", "EnrollmentID": proof.enrollment_id},
            scope_apps,
            enrollment_proof=proof,
        ).partial_reasons
        == (byod.REASON_MISSING_APP_LIST,)
    )
    assert (
        byod.enforce_byod_privacy_boundary(
            {
                "Status": "Acknowledged",
                "EnrollmentID": proof.enrollment_id,
                "InstalledApplicationList": ["bad-item"],
            },
            scope_apps,
            enrollment_proof=proof,
        ).partial_reasons
        == ("application_item_not_an_object[0]",)
    )

    # Application list exceeding MAX_APPLICATIONS is bounded and flagged.
    too_many = [
        {"Identifier": f"com.example.managed.app{i}", "Name": "App", "IsManaged": True}
        for i in range(policy.MAX_APPLICATIONS + 5)
    ]
    bounded = byod.enforce_byod_privacy_boundary(
        {
            "Status": "Acknowledged",
            "EnrollmentID": proof.enrollment_id,
            "InstalledApplicationList": too_many,
        },
        scope_apps,
        enrollment_proof=proof,
    )
    assert bounded.status == "partial"
    assert byod.REASON_APPLICATION_LIMIT in bounded.partial_reasons
    assert len(bounded.installed_applications) == policy.MAX_APPLICATIONS


def test_fixture_and_scope_validation_fail_closed() -> None:
    raw = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    with pytest.raises(byod.ByodContractError):
        byod.validate_fixture({**raw, "synthetic": False})

    upgraded = copy.deepcopy(raw)
    upgraded["apple_byod"]["platform_matrix_status"] = "fully-supported"
    with pytest.raises(byod.ByodContractError):
        byod.validate_fixture(upgraded)

    dup = copy.deepcopy(raw)
    dup["cases"][1]["id"] = dup["cases"][0]["id"]
    with pytest.raises(byod.ByodContractError):
        byod.validate_fixture(dup)

    missing_tag = copy.deepcopy(raw)
    for c in missing_tag["cases"]:
        c["tags"] = [t for t in c["tags"] if t != "absent_proof"] or ["denied"]
    with pytest.raises(byod.ByodContractError):
        byod.validate_fixture(missing_tag)

    with tempfile.TemporaryDirectory() as tmpdir:
        broken = Path(tmpdir) / "broken.json"
        broken.write_text("{bad json", encoding="utf-8")
        with pytest.raises(byod.ByodContractError):
            byod.load_fixture(broken)
        with pytest.raises(byod.ByodContractError):
            byod.load_fixture(Path(tmpdir) / "missing.json")
