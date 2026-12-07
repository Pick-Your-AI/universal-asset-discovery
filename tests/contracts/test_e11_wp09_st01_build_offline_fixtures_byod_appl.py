"""Contract tests for UAD-E11-WP09-T01-ST01 (#803): offline Apple BYOD fixtures.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
Exercises every scenario, expected output, and negative control in
``tests/fixtures/uad/e11/apple/byod/`` against the parent collector at
``collectors/apple/byod/`` (UAD-E11-WP09-T01).
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
BYOD_DIR = ROOT / "collectors" / "apple" / "byod"
POLICY_PATH = BYOD_DIR / "e11_wp09_apple_byod_policy.py"
ADAPTER_PATH = BYOD_DIR / "e11_wp09_apple_byod.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-09-apple-byod.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "byod"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUTS_PATH = FIXTURE_DIR / "expected-outputs.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"

_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("uad_e11_wp09_st01_apple_byod_policy", POLICY_PATH)
byod = _load_module("uad_e11_wp09_st01_apple_byod", ADAPTER_PATH)

_FIXTURE_DOC: dict[str, Any] = byod.load_fixture(FIXTURES_PATH)
_CASE_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in _FIXTURE_DOC["cases"]}
_EXPECTED_OUTPUTS: dict[str, Any] = json.loads(
    EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8")
)
_NEGATIVE_CONTROLS: dict[str, Any] = json.loads(
    NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
)


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any code attempts live network sockets or subprocesses."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    return attempted


def _build_scope(case: dict[str, Any]) -> Any:
    merged = {**_FIXTURE_DOC["base_scope"], **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = byod.Pagination(**merged["pagination"])
    return byod.ByodQueryScope(command=case["command"], **merged)


def _build_proof(case: dict[str, Any]) -> Any:
    raw = case["enrollment_proof"]
    if raw is None:
        return None
    merged = {**_FIXTURE_DOC["base_proof"], **raw}
    return byod.EnrollmentProof(**merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["apple_byod"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            remaining = [tag for tag in case["tags"] if tag != target]
            case["tags"] = remaining or ["denied"]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


# ---------------------------------------------------------------------------
# 1. Fixture bundle layout, synthetic markers, and repository hygiene
# ---------------------------------------------------------------------------


def test_fixture_bundle_layout_synthetic_markers_and_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert FIXTURES_PATH.is_file()
    assert EXPECTED_OUTPUTS_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert POLICY_PATH.is_file()
    assert ADAPTER_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (BYOD_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert _FIXTURE_DOC["synthetic"] is True
    assert _FIXTURE_DOC["work_item"] == "UAD-E11-WP09-T01"
    assert "contains_real_pii_or_serials=false" in _FIXTURE_DOC["description"]
    assert _EXPECTED_OUTPUTS["synthetic"] is True
    assert _EXPECTED_OUTPUTS["contains_real_pii_or_serials"] is False
    assert _EXPECTED_OUTPUTS["work_item"] == "UAD-E11-WP09-T01-ST01"
    assert _NEGATIVE_CONTROLS["synthetic"] is True
    assert _NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False
    assert _NEGATIVE_CONTROLS["work_item"] == "UAD-E11-WP09-T01-ST01"

    meta = _FIXTURE_DOC["apple_byod"]
    assert meta["documentation_root"] == policy.APPLE_MDM_DOCUMENTATION_ROOT
    assert meta["user_enrollment_guide"] == policy.USER_ENROLLMENT_GUIDE
    assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
    assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
    assert meta["platform_matrix_status"] == "not-yet-verified"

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

    all_tags = {tag for case in _FIXTURE_DOC["cases"] for tag in case["tags"]}
    assert byod.REQUIRED_TAGS <= all_tags
    assert {"denied", "deferred", "malformed", "partial", "pagination", "redacted"} <= all_tags

    commands = {case["command"] for case in _FIXTURE_DOC["cases"]}
    assert set(policy.INVENTORY_COMMANDS) <= commands

    for path in (FIXTURES_PATH, EXPECTED_OUTPUTS_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw, path.name
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), path.name
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), path.name
        for mac in _MAC_RE.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    raw_fixtures = FIXTURES_PATH.read_text(encoding="utf-8")
    assert ".example.invalid" in raw_fixtures
    assert "SYNTH-" in raw_fixtures
    assert "EXAMPLE-" in raw_fixtures


def test_expected_outputs_cover_every_fixture_case_1_to_1() -> None:
    fixture_ids = [case["id"] for case in _FIXTURE_DOC["cases"]]
    expected_proj_ids = list(_EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"])
    assert set(fixture_ids) == set(expected_proj_ids)
    assert len(fixture_ids) == len(expected_proj_ids)


# ---------------------------------------------------------------------------
# 2. Replay all fixture cases and verify expected outputs + pre-persistence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(
    case: dict[str, Any], _offline_guard: list[str]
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
        assert decision.persisted_record["post_persistence_masking_used"] is False
        byod.verify_no_post_persistence_masking(decision.persisted_record)
    else:
        assert decision.storage_stage == "rejected_no_persistence"
        assert decision.persisted_record is None

    expected_proj = _EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"][
        case["id"]
    ]
    assert byod.catalog_projection(decision) == expected_proj
    assert _offline_guard == []


@pytest.mark.parametrize(
    "case_id,invariants",
    sorted(_EXPECTED_OUTPUTS["expected_persisted_invariants_by_case_id"].items()),
)
def test_pre_persistence_discard_never_masks_post_persistence(
    case_id: str, invariants: dict[str, Any]
) -> None:
    case = _CASE_BY_ID[case_id]
    store = byod.ByodInventoryStore()
    decision = store.ingest(
        case["response"], _build_scope(case), enrollment_proof=_build_proof(case)
    )
    assert decision.persistence_allowed is True
    assert decision.storage_stage == invariants["storage_stage"]
    assert decision.post_persistence_masking_used is invariants["post_persistence_masking_used"]
    assert decision.persisted_record is not None
    assert decision.persisted_record["collection"] == invariants["collection"]

    forbidden = tuple(invariants["forbidden_markers"])
    byod.verify_no_post_persistence_masking(
        decision.persisted_record, forbidden_values=forbidden
    )
    stored = store.records_for_enrollment(
        _FIXTURE_DOC["base_scope"]["tenant_id"],
        _FIXTURE_DOC["base_proof"]["enrollment_id"],
    )
    assert len(stored) == 1
    byod.verify_no_post_persistence_masking(stored[0], forbidden_values=forbidden)


def test_only_personal_apps_fixture_keeps_empty_managed_list_without_uninstall_claim() -> None:
    case = _CASE_BY_ID["st01-byod-installed-apps-only-personal-apps-discarded"]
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


# ---------------------------------------------------------------------------
# 3. Managed removal: enrollment removal purge + managed app scope removal
# ---------------------------------------------------------------------------


def test_managed_enrollment_removal_purges_inventory_and_blocks_reingest() -> None:
    scenario = _FIXTURE_DOC["removal_scenarios"]["enrollment_removal_purge"]
    expected_out = _EXPECTED_OUTPUTS["expected_removal_outcomes"][
        "enrollment_removal_purge"
    ]
    store = byod.ByodInventoryStore()
    tenant_id = scenario["tenant_id"]
    other_tenant = scenario["other_tenant_id"]
    enrollment_id = scenario["enrollment_id"]

    dev_case = _CASE_BY_ID["st01-byod-device-info-valid-ipad"]
    app_case = _CASE_BY_ID["st01-byod-installed-apps-managed-only-clean"]
    sec_case = _CASE_BY_ID["st01-byod-security-info-redacts-secrets"]
    proof = _build_proof(dev_case)

    for case in (dev_case, app_case, sec_case):
        dec = store.ingest(case["response"], _build_scope(case), enrollment_proof=proof)
        assert dec.persistence_allowed is True

    assert len(store.records_for_enrollment(tenant_id, enrollment_id)) == 3

    other_scope = byod.ByodQueryScope(
        tenant_id=other_tenant,
        device_id=scenario["device_id"],
        enrollment_mode="byod_user_enrollment",
        command="DeviceInformation",
        queried_at=_FIXTURE_DOC["base_scope"]["queried_at"],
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
    assert receipt.purged_records_count == expected_out["purged_records_count"]
    assert (
        receipt.persisted_inventory_count_after
        == expected_out["persisted_inventory_count_after"]
    )
    assert receipt.personal_data_touched is expected_out["personal_data_touched"]
    assert (
        receipt.whole_device_uninstall_inferred
        is expected_out["whole_device_uninstall_inferred"]
    )
    assert (
        receipt.zero_device_control_commands
        is expected_out["zero_device_control_commands"]
    )
    assert store.records_for_enrollment(tenant_id, enrollment_id) == ()

    after = store.ingest(
        app_case["response"], _build_scope(app_case), enrollment_proof=proof
    )
    assert after.status == expected_out["post_removal_ingest_status"]
    assert after.persistence_allowed is False
    assert after.persisted_record is None
    assert after.partial_reasons == (expected_out["post_removal_ingest_reason"],)
    assert len(store.records_for_tenant(other_tenant)) == 1


@pytest.mark.parametrize(
    "variant",
    _FIXTURE_DOC["removal_scenarios"]["profile_removal_and_revocation_variants"],
    ids=[
        v["id"]
        for v in _FIXTURE_DOC["removal_scenarios"]["profile_removal_and_revocation_variants"]
    ],
)
def test_profile_removal_and_revocation_variants_purge_and_block(
    variant: dict[str, Any],
) -> None:
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        tenant_id=variant["tenant_id"],
        device_id=variant["device_id"],
        enrollment_mode="byod_user_enrollment",
        command="DeviceInformation",
        queried_at=_FIXTURE_DOC["base_scope"]["queried_at"],
    )
    proof = byod.EnrollmentProof(
        **{**_FIXTURE_DOC["base_proof"], "enrollment_id": variant["enrollment_id"]}
    )
    response = {
        "Status": "Acknowledged",
        "EnrollmentID": variant["enrollment_id"],
        "QueryResponses": {
            "DeviceName": "Example BYOD Removal Variant",
            "ModelName": "iPad14,5",
            "OSVersion": "18.2",
        },
    }
    first = store.ingest(response, scope, enrollment_proof=proof)
    assert first.persistence_allowed is True

    receipt = store.apply_managed_removal(
        tenant_id=variant["tenant_id"],
        enrollment_id=variant["enrollment_id"],
        event_type=variant["event_type"],
        removed_at=variant["removed_at"],
        reason=variant["reason"],
    )
    assert receipt.purged_records_count == variant["expected_purged_records_count"]
    assert (
        receipt.persisted_inventory_count_after
        == variant["expected_persisted_inventory_count_after"]
    )
    assert receipt.personal_data_touched is False

    blocked = store.ingest(response, scope, enrollment_proof=proof)
    assert blocked.status == "denied"
    assert blocked.persistence_allowed is False
    assert blocked.partial_reasons == (byod.REASON_REMOVED_ENROLLMENT,)


def test_managed_app_scope_removal_preserves_non_uninstall_semantics() -> None:
    scenario = _FIXTURE_DOC["removal_scenarios"]["managed_app_scope_removal"]
    expected_out = _EXPECTED_OUTPUTS["expected_removal_outcomes"][
        "managed_app_scope_removal"
    ]
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        tenant_id=scenario["tenant_id"],
        device_id=scenario["device_id"],
        enrollment_mode="byod_user_enrollment",
        command="InstalledApplicationList",
        queried_at=_FIXTURE_DOC["base_scope"]["queried_at"],
        managed_apps_only=True,
    )
    proof = byod.EnrollmentProof(
        **{**_FIXTURE_DOC["base_proof"], "enrollment_id": scenario["enrollment_id"]}
    )

    def _app_payload(ids: list[str], *, include_personal: bool = False) -> dict[str, Any]:
        items = [
            {
                "Identifier": app_id,
                "Name": f"Example {app_id}",
                "Version": "1.0.0",
                "IsManaged": True,
            }
            for app_id in ids
        ]
        if include_personal:
            items.append(
                {
                    "Identifier": "com.example.personal.untouched",
                    "Name": "Example Personal Untouched",
                    "Version": "1.0.0",
                    "IsManaged": False,
                }
            )
        return {
            "Status": "Acknowledged",
            "EnrollmentID": scenario["enrollment_id"],
            "InstalledApplicationList": items,
        }

    r1 = store.ingest(
        _app_payload(scenario["initial_managed_app_ids"], include_personal=True),
        scope,
        enrollment_proof=proof,
    )
    assert r1.persistence_allowed is True
    assert len(r1.installed_applications) == expected_out["initial_managed_count"]
    assert r1.persisted_record is not None
    byod.verify_no_post_persistence_masking(
        r1.persisted_record, forbidden_values=("com.example.personal.untouched",)
    )

    r2 = store.ingest(
        _app_payload(scenario["after_removal_managed_app_ids"]),
        scope,
        enrollment_proof=proof,
    )
    assert r2.status == "complete"
    assert len(r2.installed_applications) == expected_out["after_removal_managed_count"]
    assert r2.persisted_record is not None
    norm = r2.persisted_record["normalized_value"]
    assert norm["personal_apps_visibility"] == expected_out["personal_apps_visibility"]
    assert (
        norm["whole_device_app_inventory_claimed"]
        is expected_out["whole_device_app_inventory_claimed"]
    )
    assert norm["uninstall_inferred"] is expected_out["uninstall_inferred"]

    r3 = store.ingest(
        _app_payload(scenario["after_all_removed_managed_app_ids"]),
        scope,
        enrollment_proof=proof,
    )
    assert r3.status == "complete"
    assert (
        len(r3.installed_applications)
        == expected_out["after_all_removed_managed_count"]
    )


# ---------------------------------------------------------------------------
# 4. Negative controls: scopes, proofs, fixtures, commands, masking, isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    payload = {**_FIXTURE_DOC["base_scope"], "command": "DeviceInformation", **case["override"]}
    if isinstance(payload.get("pagination"), dict):
        with pytest.raises(byod.ByodContractError) as exc_info:
            payload["pagination"] = byod.Pagination(**payload["pagination"])
            byod.ByodQueryScope(**payload)
    else:
        with pytest.raises(byod.ByodContractError) as exc_info:
            byod.ByodQueryScope(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_proofs"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_proofs"]],
)
def test_negative_control_invalid_proof_fails_closed(case: dict[str, Any]) -> None:
    payload = {**_FIXTURE_DOC["base_proof"], **case["override"]}
    with pytest.raises(byod.ByodContractError) as exc_info:
        byod.EnrollmentProof(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["rejected_proof_gates"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["rejected_proof_gates"]],
)
def test_negative_control_rejected_proof_gate_never_persists(
    case: dict[str, Any],
) -> None:
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        command="InstalledApplicationList",
        **{**_FIXTURE_DOC["base_scope"], "managed_apps_only": True},
    )
    if case["proof_override"] is None:
        proof = None
    else:
        proof = byod.EnrollmentProof(
            **{**_FIXTURE_DOC["base_proof"], **case["proof_override"]}
        )
    response = case["response_override"] or {
        "Status": "Acknowledged",
        "EnrollmentID": _FIXTURE_DOC["base_proof"]["enrollment_id"],
        "InstalledApplicationList": [
            {
                "Identifier": "com.example.managed.mail",
                "Name": "Example Managed Mail",
                "Version": "3.5.0",
                "IsManaged": True,
            }
        ],
    }
    decision = store.ingest(response, scope, enrollment_proof=proof)
    assert decision.status == "denied"
    assert decision.persistence_allowed is False
    assert decision.persisted_record is None
    assert decision.enrollment_proof_status == case["expected_proof_status"]
    assert case["expected_reason"] in decision.partial_reasons
    assert store.records_for_tenant(_FIXTURE_DOC["base_scope"]["tenant_id"]) == ()


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_rejected(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(_FIXTURE_DOC, case["mutation"])
    with pytest.raises(byod.ByodContractError) as exc_info:
        byod.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("command", _NEGATIVE_CONTROLS["refused_commands"])
def test_negative_control_refused_command_fails_closed(command: str) -> None:
    assert policy.classify_command(command) == "refused"
    scope = byod.ByodQueryScope(command=command, **_FIXTURE_DOC["base_scope"])
    proof = byod.EnrollmentProof(**_FIXTURE_DOC["base_proof"])
    decision = byod.enforce_byod_privacy_boundary(
        {"Status": "Acknowledged", "EnrollmentID": proof.enrollment_id},
        scope,
        enrollment_proof=proof,
    )
    assert decision.status == "unsupported"
    assert decision.persistence_allowed is False
    assert decision.persisted_record is None
    assert decision.partial_reasons == (byod.REASON_DEVICE_CONTROL,)
    assert decision.zero_device_control_commands is True


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["malformed_and_error_responses"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["malformed_and_error_responses"]],
)
def test_negative_control_malformed_and_error_responses(case: dict[str, Any]) -> None:
    scope = byod.ByodQueryScope(
        command=case["command"],
        **{
            **_FIXTURE_DOC["base_scope"],
            "managed_apps_only": case["managed_apps_only"],
        },
    )
    proof = byod.EnrollmentProof(**_FIXTURE_DOC["base_proof"])
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], scope, enrollment_proof=proof
    )
    assert decision.status == case["expected_status"]
    assert decision.persistence_allowed is False
    assert decision.persisted_record is None
    assert decision.partial_reasons == (case["expected_reason"],)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["post_persistence_masking_controls"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["post_persistence_masking_controls"]],
)
def test_negative_control_post_persistence_masking_rejected(
    case: dict[str, Any],
) -> None:
    base_case = _CASE_BY_ID["st01-byod-device-info-valid-ipad"]
    decision = byod.enforce_byod_privacy_boundary(
        base_case["response"],
        _build_scope(base_case),
        enrollment_proof=_build_proof(base_case),
    )
    assert decision.persisted_record is not None
    tampered = copy.deepcopy(dict(decision.persisted_record))
    target = case["patch_target"]
    if target == "top_level":
        tampered.update(case["patch"])
    elif target == "installed_applications":
        tampered["installed_applications"] = case["patch"]
    else:
        tampered[target].update(case["patch"])

    with pytest.raises(byod.ByodContractError) as exc_info:
        byod.verify_no_post_persistence_masking(tampered)
    assert case["expected_error"] in str(exc_info.value)


def test_negative_control_catalog_isolation_and_admission_policies() -> None:
    controls = _NEGATIVE_CONTROLS["catalog_admission_controls"]
    for field in controls["discard_before_persistence_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "discard_before_persistence", field
    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    forbidden = controls["forbidden_in_catalog_projection"]
    for case in _FIXTURE_DOC["cases"]:
        decision = byod.enforce_byod_privacy_boundary(
            case["response"], _build_scope(case), enrollment_proof=_build_proof(case)
        )
        projection = byod.catalog_projection(decision)
        assert projection["catalog_id"] is None
        assert projection["match_confidence"] is None
        serialized = json.dumps(projection)
        for token in forbidden:
            assert token not in serialized, (case["id"], token)
