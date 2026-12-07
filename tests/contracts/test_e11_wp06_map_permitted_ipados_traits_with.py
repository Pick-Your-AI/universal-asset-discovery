"""Offline contract suite for UAD-E11-WP06-T01 (#777): iPadOS trait mapping.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Covers:
- Shared Apple envelope retention of iPadOS family (``ipados`` / ``iPad``) and
  enrollment scope across supervised, BYOD User Enrollment, unmanaged app-scoped,
  and unknown enrollment modes.
- Explicit non-equating of iPadOS and iOS (iPad vs iPhone) capabilities.
- Stale capability profile boundaries (age > 30 days, pre-pin timestamps,
  OSVersion exceeding pinned ceiling, explicit stale override).
- Unknown iPadOS model handling and zero guessed hardware revisions.
- Refusal of desktop-style app enumeration and device-control/compute commands.
- Three-collections isolation (``user_data`` vs ``hardware_catalog`` vs
  ``software_catalog``) and alignment with ``docs/architecture/contracts/e11-06-apple-ipados.md``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
IPADOS_DIR = ROOT / "collectors" / "apple" / "ipados"
FIXTURE_PATH = IPADOS_DIR / "e11_wp06_ipados_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-06-apple-ipados.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ipados_policy = _load_module(
    "e11_wp06_ipados_policy", IPADOS_DIR / "e11_wp06_ipados_policy.py"
)
ipados = _load_module(
    "e11_wp06_ipados_adapter", IPADOS_DIR / "e11_wp06_ipados_adapter.py"
)
apple_mdm = _load_module(
    "apple_mdm", ROOT / "collectors" / "apple" / "mdm" / "apple_mdm.py"
)

_RAW_FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = apple_mdm.Pagination(**merged["pagination"])
    return ipados.IpadosScope(surface=case["surface"], **merged)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline-violation call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixture_is_synthetic_pinned_and_does_not_upgrade_platform_matrix() -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    assert fixture["synthetic"] is True
    assert fixture["contract"] == "uad.e11.apple.ipados"
    assert fixture["apple_ipados"]["documentation_read_at"] == ipados_policy.DOCUMENTATION_READ_AT
    assert fixture["apple_ipados"]["platform_matrix_status"] == "not-yet-verified"
    assert (
        fixture["apple_ipados"]["profile_id"]
        == ipados_policy.PINNED_CAPABILITY_PROFILE["profile_id"]
    )

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    ipad_rows = [row for row in matrix["platforms"] if row["platform"] == "iPad"]
    assert len(ipad_rows) == 1
    assert ipad_rows[0]["status"] == "not-yet-verified"
    assert ipad_rows[0]["evidence"] is None


def test_contract_doc_tables_match_code_and_fixtures() -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "PLATFORM COMPARISON TABLE") == ipados_policy.render_platform_comparison_table()
    assert _block(doc_text, "FIELD POLICY TABLE") == ipados_policy.render_field_policy_table()
    assert _block(doc_text, "CASE TABLE") == ipados.render_case_table(fixture)
    for url in ipados_policy.PINNED_REFERENCES.values():
        assert url in doc_text, url


@pytest.mark.parametrize(
    "case",
    _RAW_FIXTURE["cases"],
    ids=[case["id"] for case in _RAW_FIXTURE["cases"]],
)
def test_replay_fixture_case_matches_contract(case: dict[str, Any]) -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    scope = _build_scope(fixture["base_scope"], case)
    record = ipados.collect_ipados_record(
        case["payload"], scope, profile=case.get("profile_override")
    )
    expected = case["expected"]

    assert record.status == expected["status"]
    assert record.os_family == expected["os_family"] == "ipados"
    assert record.device_class == expected["device_class"] == "iPad"
    assert record.scope.enrollment_mode == expected["enrollment_mode"]
    assert record.capability_profile["status"] == expected["capability_profile_status"]
    assert record.hardware_revision == expected["hardware_revision"] == "unknown"
    assert record.hardware_revision_guessed is expected["hardware_revision_guessed"] is False
    assert (
        record.desktop_app_enumeration_supported
        is expected["desktop_app_enumeration_supported"]
        is False
    )
    assert record.app_enumeration_scope == expected["app_enumeration_scope"]
    assert list(record.partial_reasons) == expected["partial_reasons"]
    assert list(record.redacted_fields) == expected["redacted_fields"]
    assert list(record.user_data_fields) == expected["user_data_fields"]

    dumped = record.to_dict()
    assert dumped["source"] == "apple_ipados"
    assert dumped["collection"] == "user_data"
    assert dumped["schema_version"] == ipados.SCHEMA_VERSION
    assert dumped["collector_version"] == ipados.COLLECTOR_VERSION
    assert dumped["source_record_id"].startswith(f"apple-ipados:{case['surface']}:")
    assert len(dumped["raw_payload_sha256"]) == 64
    assert dumped["enrollment_scope"] == scope.to_dict()
    assert dumped["passive_discovery_only"] is True
    assert dumped["zero_device_control_commands"] is True
    assert dumped["compute_opt_in_granted"] is False
    assert dumped["platform_matrix_status"] == "not-yet-verified"

    # Deterministic lineage across repeated parses
    again = ipados.collect_ipados_record(
        case["payload"], scope, profile=case.get("profile_override")
    )
    assert record.source_record_id == again.source_record_id
    assert record.raw_payload_sha256 == again.raw_payload_sha256


def test_ipados_traits_are_never_equated_with_ios() -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    # Wi-Fi-only M1 iPad with Shared iPad multi-user enabled
    wifi_case = by_id["ipados-supervised-device-wifi-only"]
    wifi_rec = ipados.collect_ipados_record(
        wifi_case["payload"], _build_scope(fixture["base_scope"], wifi_case)
    )
    assert wifi_rec.permitted_traits["os_family"] == "ipados"
    assert wifi_rec.permitted_traits["device_class"] == "iPad"
    assert wifi_rec.permitted_traits["shared_ipad_multi_user"] is True
    assert wifi_rec.permitted_traits["cellular_telemetry_state"] == "not_applicable_wifi_only"
    assert wifi_rec.permitted_traits["is_apple_silicon"] is True
    assert wifi_rec.permitted_traits["stage_manager_documented"] is True
    assert wifi_rec.permitted_traits["apple_pencil_documented"] is True
    assert "EXAMPLE-SHOULD-NOT-KEEP" not in json.dumps(wifi_rec.to_dict())

    # Cellular M1 iPad retains IMEI/MEID strictly in user_data, never catalog_projection
    cell_case = by_id["ipados-supervised-device-cellular"]
    cell_rec = ipados.collect_ipados_record(
        cell_case["payload"], _build_scope(fixture["base_scope"], cell_case)
    )
    assert cell_rec.permitted_traits["cellular_telemetry_state"] == "observed_supervised_user_data"
    assert "IMEI" in cell_rec.device_information
    assert "MEID" in cell_rec.device_information
    cell_proj = ipados.catalog_projection(cell_rec)
    cell_proj_str = json.dumps(cell_proj)
    assert "EXAMPLE-IPAD-IMEI-0002" not in cell_proj_str
    assert "EXAMPLE-IPAD-MEID-0002" not in cell_proj_str
    assert "EXAMPLE-IPAD-SERIAL-0002" not in cell_proj_str

    # iOS scope and iPhone payloads are refused/rejected
    for ios_family in ("ios", "macos", "tvos", "watchos", "visionos"):
        scope = ipados.IpadosScope(
            **{**fixture["base_scope"], "os_family": ios_family},
            surface="DeviceInformation",
        )
        rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
        assert rec.status == "unsupported"
        assert rec.device_information == {}
        assert rec.permitted_traits == {}

    # MacBook payload sent as ipados also fails closed
    mac_scope = ipados.IpadosScope(**fixture["base_scope"], surface="DeviceInformation")
    mac_rec = ipados.collect_ipados_record(
        {
            "Status": "Acknowledged",
            "UDID": "EXAMPLE-MAC-UDID",
            "QueryResponses": {
                "ModelName": "MacBookPro18,3",
                "Model": "MacBook Pro",
                "ProductName": "Mac14,7",
            },
        },
        mac_scope,
    )
    assert mac_rec.status == "malformed"
    assert mac_rec.partial_reasons == ("platform_family_mismatch_non_ipados",)
    assert mac_rec.device_information == {}


def test_capability_profile_freshness_boundaries() -> None:
    pinned_at = ipados_policy.PINNED_CAPABILITY_PROFILE["pinned_at"]
    assert pinned_at == "2026-12-06T00:00:00Z"

    # Exactly at pinned_at and +30 days -> fresh
    for eval_ts in ("2026-12-06T00:00:00Z", "2027-01-05T00:00:00Z"):
        res = ipados.evaluate_capability_profile("iPad13,4", "26.2", eval_ts)
        assert res["status"] == "fresh"
        assert res["is_stale"] is False
        assert res["traits_verified"] is True
        assert res["traits"]["soc_family"] == "Apple M1"
        assert res["hardware_revision"] == "unknown"

    # +30 days + 1 second -> stale
    over_age = ipados.evaluate_capability_profile("iPad13,4", "26.0", "2027-01-05T00:00:01Z")
    assert over_age["status"] == "stale"
    assert over_age["is_stale"] is True
    assert over_age["traits_verified"] is False
    assert over_age["traits"] == {}
    assert "profile_age_exceeded" in over_age["stale_reasons"]

    # Before pinned_at -> stale (clock skew / backdated)
    before_pin = ipados.evaluate_capability_profile("iPad13,4", "26.0", "2026-12-05T23:59:59Z")
    assert before_pin["status"] == "stale"
    assert "profile_age_exceeded" in before_pin["stale_reasons"]

    # OS version exceeding pinned ceiling (26.2) -> stale
    over_os = ipados.evaluate_capability_profile("iPad13,4", "26.3", "2026-12-06T12:00:00Z")
    assert over_os["status"] == "stale"
    assert "os_version_exceeds_pinned_ceiling" in over_os["stale_reasons"]
    assert over_os["traits"] == {}

    # Explicit stale_override -> stale
    custom_profile = copy.deepcopy(ipados_policy.PINNED_CAPABILITY_PROFILE)
    custom_profile["stale_override"] = True
    overridden = ipados.evaluate_capability_profile(
        "iPad13,4", "26.0", "2026-12-06T12:00:00Z", profile=custom_profile
    )
    assert overridden["status"] == "stale"
    assert "profile_marked_stale" in overridden["stale_reasons"]


def test_unknown_model_and_no_guessed_hardware_revision() -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    base = fixture["base_scope"]
    scope = ipados.IpadosScope(**base, surface="DeviceInformation")

    for model_name in ("iPad99,1", "", None):
        rec = ipados.collect_ipados_record(
            {
                "Status": "Acknowledged",
                "UDID": "EXAMPLE-IPAD-UNKNOWN-01",
                "QueryResponses": {
                    "DeviceName": "Example Unknown iPad",
                    **({"ModelName": model_name} if model_name is not None else {}),
                    "Model": "iPad",
                    "OSVersion": "26.0",
                    "IsSupervised": True,
                },
            },
            scope,
        )
        assert rec.status == "partial"
        assert rec.capability_profile["status"] == "unknown_model"
        assert rec.capability_profile["traits_verified"] is False
        assert rec.capability_profile["traits"] == {}
        assert rec.hardware_revision == "unknown"
        assert rec.hardware_revision_guessed is False
        assert rec.permitted_traits["is_apple_silicon"] == "unknown"
        assert rec.permitted_traits["stage_manager_documented"] == "unknown"
        assert rec.permitted_traits["apple_pencil_documented"] == "unknown"

        proj = ipados.catalog_projection(rec)
        assert proj["catalog_id"] is None
        assert proj["match_confidence"] is None
        assert proj["hardware_catalog"]["hardware_revision"] == "unknown"

    with pytest.raises(ipados.IpadosContractError, match="guessed_hardware_revision_forbidden"):
        ipados.IpadosScope(**base, surface="DeviceInformation", allow_guessed_revision=True)


@pytest.mark.parametrize(
    "desktop_surface", sorted(ipados_policy.DESKTOP_APP_ENUMERATION_SURFACES)
)
def test_desktop_style_app_enumeration_always_refused(desktop_surface: str) -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    scope = ipados.IpadosScope(**fixture["base_scope"], surface=desktop_surface)
    rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
    assert rec.status == "unsupported"
    assert rec.partial_reasons == ("desktop_app_enumeration_unsupported",)
    assert rec.desktop_app_enumeration_supported is False
    assert rec.app_enumeration_scope == "none"
    assert rec.installed_applications is None


@pytest.mark.parametrize(
    "control_cmd",
    (
        "EraseDevice",
        "DeviceLock",
        "ClearPasscode",
        "InstallProfile",
        "RemoveProfile",
        "RestartDevice",
        "compute_start",
        "run_benchmarks",
        "project_attach",
    ),
)
def test_device_control_and_compute_commands_refused(control_cmd: str) -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    scope = ipados.IpadosScope(**fixture["base_scope"], surface=control_cmd)
    rec = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-IPAD-UDID-0001"}, scope
    )
    assert rec.status == "unsupported"
    assert rec.partial_reasons == ("device_control_or_unknown_command",)
    assert rec.zero_device_control_commands is True
    assert rec.passive_discovery_only is True
    assert rec.compute_opt_in_granted is False
    assert rec.enrollment_identifiers == {}


def test_unmanaged_and_byod_boundaries_and_empty_app_list() -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    base = fixture["base_scope"]

    # Unmanaged cannot query MDM DeviceInformation or SecurityInfo
    for mdm_surface in ("DeviceInformation", "SecurityInfo"):
        scope = ipados.IpadosScope(
            **{**base, "enrollment_mode": "unmanaged_app_scoped"},
            surface=mdm_surface,
        )
        rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
        assert rec.status == "unsupported"
        assert rec.partial_reasons == ("mdm_enrollment_required_for_surface",)

    # Empty supervised InstalledApplicationList is valid, never an uninstall inference
    apps_scope = ipados.IpadosScope(**base, surface="InstalledApplicationList")
    empty_rec = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-IPAD-UDID-0001", "InstalledApplicationList": []},
        apps_scope,
    )
    assert empty_rec.status == "complete"
    assert empty_rec.installed_applications == ()
    assert empty_rec.installed_applications_complete is True


def test_catalog_projection_enforces_three_collections_boundary() -> None:
    fixture = ipados.load_fixture(FIXTURE_PATH)
    forbidden = (
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "EnrollmentID",
        "EnrollmentUserID",
        "vendorIdentifier",
        "EXAMPLE-IPAD-SERIAL",
        "EXAMPLE-IPAD-UDID",
        "EXAMPLE-IPAD-IMEI",
        "EXAMPLE-IPAD-MEID",
        "EXAMPLE-VENDOR-ID",
        "EXAMPLE-ENROLLMENT",
        "EXAMPLE-RECOVERY-KEY",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    )
    for case in fixture["cases"]:
        scope = _build_scope(fixture["base_scope"], case)
        rec = ipados.collect_ipados_record(
            case["payload"], scope, profile=case.get("profile_override")
        )
        proj = ipados.catalog_projection(rec)
        serialized = json.dumps(proj)
        assert proj["catalog_id"] is None
        assert proj["match_confidence"] is None
        for token in forbidden:
            assert token not in serialized, (case["id"], token)
        if rec.status in {"denied", "deferred", "unsupported", "malformed"}:
            assert proj["hardware_catalog"] == {}
            assert proj["software_catalog"]["applications"] == []

    for private_leaf in ("SerialNumber", "UDID", "IMEI", "vendorIdentifier", "tenant_id", "device_id", "NewUnlisted"):
        assert ipados_policy.catalog_admission(f"x.{private_leaf}") == "user_data_only"
    for safe_leaf in ("os_family", "device_class", "ModelName", "ProductName", "OSVersion", "Identifier"):
        assert ipados_policy.catalog_admission(f"x.{safe_leaf}") == "catalog_safe"
    with pytest.raises(ValueError):
        ipados_policy.catalog_admission("")


def test_negative_scope_and_fixture_validation_fail_closed() -> None:
    raw = copy.deepcopy(_RAW_FIXTURE)
    base = raw["base_scope"]

    invalid_scopes = (
        {"tenant_id": "not-a-uuid"},
        {"device_id": "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"},
        {"os_family": "android"},
        {"os_family": "ipados "},
        {"enrollment_mode": "personal_unmanaged"},
        {"surface": ""},
        {"queried_at": "2026-12-06T12:00:00+00:00"},
        {"evaluated_at": "2026-02-30T00:00:00Z"},
        {"managed_apps_only": "true"},
    )
    for override in invalid_scopes:
        data = {**base, **override}
        surface = data.pop("surface", "DeviceInformation")
        with pytest.raises(ipados.IpadosContractError):
            ipados.IpadosScope(surface=surface, **data)

    mutations = (
        lambda doc: doc.update({"synthetic": False}),
        lambda doc: doc.update({"contract": "wrong.contract"}),
        lambda doc: doc.update({"description": "  "}),
        lambda doc: doc["apple_ipados"].update({"platform_matrix_status": "fully-supported"}),
        lambda doc: doc["apple_ipados"].update({"documentation_read_at": "2020-01-01"}),
        lambda doc: doc["cases"][1].update({"id": doc["cases"][0]["id"]}),
        lambda doc: doc["cases"][0].update({"id": "Not_Kebab_Case"}),
        lambda doc: doc["cases"][0].update({"tags": ["unknown_tag"]}),
        lambda doc: [
            c.update({"tags": [t for t in c["tags"] if t != "stale_profile"] or ["ipados_supervised"]})
            for c in doc["cases"]
        ],
    )
    for mutate in mutations:
        candidate = copy.deepcopy(raw)
        mutate(candidate)
        with pytest.raises(ipados.IpadosContractError):
            ipados.validate_fixture(candidate)

    with tempfile.TemporaryDirectory() as tmpdir:
        broken = Path(tmpdir) / "broken.json"
        broken.write_text("{not valid json", encoding="utf-8")
        for target in (broken, Path(tmpdir) / "missing.json"):
            with pytest.raises(ipados.IpadosContractError):
                ipados.load_fixture(target)
