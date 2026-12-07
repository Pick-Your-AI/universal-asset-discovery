"""Comprehensive offline contract & unit tests for UAD-E11-WP05-T01 (#776).

Exercises ``collectors/apple/ios/e11_wp05_ios_capability_policy.py``,
``collectors/apple/ios/e11_wp05_ios_capability_adapter.py``,
``collectors/apple/ios/e11_wp05_ios_fixtures.json``, and
``docs/architecture/contracts/e11-05-apple-ios.md``.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
IOS_DIR = ROOT / "collectors" / "apple" / "ios"
POLICY_PATH = IOS_DIR / "e11_wp05_ios_capability_policy.py"
ADAPTER_PATH = IOS_DIR / "e11_wp05_ios_capability_adapter.py"
FIXTURE_PATH = IOS_DIR / "e11_wp05_ios_fixtures.json"
DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-05-apple-ios.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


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


policy = _load_module("e11_wp05_ios_capability_policy", POLICY_PATH)
adapter = _load_module("e11_wp05_ios_capability_adapter", ADAPTER_PATH)

_FIXTURE_DOC = adapter.load_fixture(FIXTURE_PATH)
_OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

EXPECTED_ATTRS = {
    "status": lambda rec: rec.status,
    "partial_reasons": lambda rec: list(rec.partial_reasons),
    "device_wide_software_available": lambda rec: rec.device_wide_software[
        "device_wide_software_available"
    ],
    "installed_applications_scope": lambda rec: rec.device_wide_software[
        "installed_applications_scope"
    ],
    "device_descriptors": lambda rec: dict(rec.device_descriptors),
    "self_app_bundle": lambda rec: dict(rec.self_app_bundle),
    "restricted_fields": lambda rec: {
        k: dict(v) for k, v in rec.restricted_fields.items()
    },
    "enrollment_identifiers": lambda rec: dict(rec.enrollment_identifiers),
    "redacted_fields": lambda rec: list(rec.redacted_fields),
    "user_data_fields": lambda rec: list(rec.user_data_fields),
}


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _raw_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_deliverable_layout_hygiene_and_offline_imports() -> None:
    assert IOS_DIR.is_dir()
    assert POLICY_PATH.is_file()
    assert ADAPTER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    for no_init_dir in (
        IOS_DIR,
        ROOT / "collectors" / "apple",
        ROOT / "collectors",
        ROOT / "tests" / "contracts",
        ROOT / "docs" / "architecture" / "contracts",
    ):
        assert not (no_init_dir / "__init__.py").exists(), no_init_dir
    assert not (ROOT / "db").exists()

    for src_path in (POLICY_PATH, ADAPTER_PATH):
        source = src_path.read_text(encoding="utf-8")
        for forbidden in ("socket", "urllib", "requests", "subprocess", "http.client"):
            assert forbidden not in source, (src_path.name, forbidden)


def test_pinned_references_and_doc_tables_match_code_and_fixtures() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for url in policy.REFERENCE_URLS.values():
        assert url in doc_text, url
    assert "not-yet-verified" in doc_text
    assert _block(doc_text, "CAPABILITY POLICY TABLE") == policy.render_capability_table()
    assert _block(doc_text, "FIELD POLICY TABLE") == policy.render_field_policy_table()
    assert _block(doc_text, "CASE TABLE") == adapter.render_case_table(_FIXTURE_DOC)


def test_ordinary_app_always_marks_device_wide_software_unavailable() -> None:
    for mode in (policy.UNMANAGED, policy.BYOD_USER_ENROLLMENT, policy.SUPERVISED):
        res = policy.resolve_capability(
            "device_wide_software_inventory",
            os_version="18.1",
            enrollment_mode=mode,
            channel=policy.CHANNEL_ORDINARY_APP,
        )
        assert res["status"] == policy.STATUS_UNAVAILABLE, mode
        assert res["inferred"] is False
        assert res["evidence"]["reason_code"] == "app_sandbox_isolation"


def test_device_wide_software_authorized_mdm_matrix() -> None:
    unmanaged = policy.resolve_capability(
        "device_wide_software_inventory",
        os_version="18.1",
        enrollment_mode=policy.UNMANAGED,
        channel=policy.CHANNEL_AUTHORIZED_MDM,
    )
    assert unmanaged["status"] == policy.STATUS_UNAVAILABLE

    byod = policy.resolve_capability(
        "device_wide_software_inventory",
        os_version="18.1",
        enrollment_mode=policy.BYOD_USER_ENROLLMENT,
        channel=policy.CHANNEL_AUTHORIZED_MDM,
    )
    assert byod["status"] == policy.STATUS_RESTRICTED
    assert byod["evidence"]["reason_code"] == "byod_managed_apps_only"

    supervised = policy.resolve_capability(
        "device_wide_software_inventory",
        os_version="18.1",
        enrollment_mode=policy.SUPERVISED,
        channel=policy.CHANNEL_AUTHORIZED_MDM,
    )
    assert supervised["status"] == policy.STATUS_AVAILABLE
    assert supervised["evidence"]["reason_code"] == "authorized_mdm_supervised"


def test_ios_version_thresholds_and_entitlement_rules() -> None:
    # UIDevice.name entitlement threshold at iOS 16.0.
    pre_16 = policy.resolve_capability("user_assigned_device_name", os_version="15.7")
    assert pre_16["status"] == policy.STATUS_AVAILABLE
    assert pre_16["evidence"]["reason_code"] == "pre_ios16_device_name"

    ios16_no_ent = policy.resolve_capability("user_assigned_device_name", os_version="16.0")
    assert ios16_no_ent["status"] == policy.STATUS_RESTRICTED
    assert ios16_no_ent["evidence"]["reason_code"] == "entitlement_required"

    ios18_with_ent = policy.resolve_capability(
        "user_assigned_device_name",
        os_version="18.1",
        entitlements=(policy.USER_ASSIGNED_DEVICE_NAME_ENTITLEMENT,),
    )
    assert ios18_with_ent["status"] == policy.STATUS_AVAILABLE
    assert ios18_with_ent["evidence"]["reason_code"] == "entitlement_granted"

    # ProcessInfo.isiOSAppOnMac introduced at iOS 14.0.
    pre_14 = policy.resolve_capability("isiOSAppOnMac", os_version="13.7")
    assert pre_14["status"] == policy.STATUS_UNSUPPORTED
    assert pre_14["evidence"]["reason_code"] == "os_version_not_available"
    at_14 = policy.resolve_capability("isiOSAppOnMac", os_version="14.0")
    assert at_14["status"] == policy.STATUS_AVAILABLE

    # DeviceCheck introduced at iOS 11.0 and never claims inventory.
    pre_11 = policy.resolve_capability("device_check_attestation", os_version="10.3")
    assert pre_11["status"] == policy.STATUS_UNSUPPORTED
    at_11 = policy.resolve_capability("device_check_attestation", os_version="11.0")
    assert at_11["status"] == policy.STATUS_AVAILABLE
    assert at_11["evidence"]["reason_code"] == "attestation_is_not_inventory"


def test_restricted_hardware_identifiers_and_passive_controls() -> None:
    for hw_id in policy.RESTRICTED_HARDWARE_IDS:
        assert (
            policy.resolve_capability(
                hw_id, enrollment_mode=policy.UNMANAGED, channel=policy.CHANNEL_ORDINARY_APP
            )["status"]
            == policy.STATUS_UNAVAILABLE
        )
        assert (
            policy.resolve_capability(
                hw_id,
                enrollment_mode=policy.BYOD_USER_ENROLLMENT,
                channel=policy.CHANNEL_AUTHORIZED_MDM,
            )["status"]
            == policy.STATUS_RESTRICTED
        )
        assert (
            policy.resolve_capability(
                hw_id,
                enrollment_mode=policy.SUPERVISED,
                channel=policy.CHANNEL_AUTHORIZED_MDM,
            )["status"]
            == policy.STATUS_AVAILABLE
        )

    for action in policy.CONTROL_OR_WORKLOAD_ACTIONS:
        assert policy.classify_action(action) == "refused"
        res = policy.resolve_capability(action, os_version="18.1")
        assert res["status"] == policy.STATUS_UNSUPPORTED
        assert res["inferred"] is False
        assert res["evidence"]["reason_code"] == "passive_phase1_violation"

    unknown_cap = policy.resolve_capability("nonexistent_ios_private_api", os_version="18.1")
    assert unknown_cap["status"] == policy.STATUS_UNSUPPORTED
    assert unknown_cap["inferred"] is False
    assert unknown_cap["evidence"]["reason_code"] == "unknown_capability"


def test_full_capability_matrix_sweep_has_no_inferred_values() -> None:
    contexts = (
        {"os_version": "15.0", "enrollment_mode": policy.UNMANAGED, "channel": policy.CHANNEL_ORDINARY_APP},
        {"os_version": "18.1", "enrollment_mode": policy.UNMANAGED, "channel": policy.CHANNEL_ORDINARY_APP},
        {
            "os_version": "18.1",
            "enrollment_mode": policy.UNMANAGED,
            "channel": policy.CHANNEL_ORDINARY_APP,
            "entitlements": (policy.USER_ASSIGNED_DEVICE_NAME_ENTITLEMENT,),
        },
        {"os_version": "18.1", "enrollment_mode": policy.BYOD_USER_ENROLLMENT, "channel": policy.CHANNEL_AUTHORIZED_MDM},
        {"os_version": "18.1", "enrollment_mode": policy.SUPERVISED, "channel": policy.CHANNEL_AUTHORIZED_MDM},
        {"os_version": "18.1", "enrollment_mode": policy.UNKNOWN_ENROLLMENT, "channel": policy.CHANNEL_ORDINARY_APP},
    )
    for ctx in contexts:
        all_res = policy.resolve_all(**ctx)
        assert set(all_res) == policy.CAPABILITY_IDS
        for cid, entry in all_res.items():
            assert entry["capability_id"] == cid
            assert entry["status"] in policy.CAPABILITY_DISPOSITIONS
            assert entry["inferred"] is False
            assert entry["evidence"]["os_version"] == ctx["os_version"]


def test_policy_rejects_invalid_context_inputs() -> None:
    with pytest.raises(ValueError):
        policy.resolve_capability("os_name", os_version="0.9")
    with pytest.raises(ValueError):
        policy.resolve_capability("os_name", os_version="not-a-version")
    with pytest.raises(ValueError):
        policy.resolve_capability("os_name", enrollment_mode="jailbroken")
    with pytest.raises(ValueError):
        policy.resolve_capability("os_name", channel="private_backdoor")


def test_catalog_admission_confines_unit_and_app_scoped_ids_to_user_data() -> None:
    for priv_field in (
        "serial_number",
        "udid",
        "imei",
        "meid",
        "wifi_mac",
        "bluetooth_mac",
        "ethernet_mac",
        "SerialNumber",
        "UDID",
        "IMEI",
        "WiFiMAC",
        "identifier_for_vendor",
        "enrollment_uuid",
        "EnrollmentID",
        "tenant_id",
        "device_id",
        "user_assigned_device_name",
        "DeviceName",
        "unregistered_future_field",
    ):
        assert policy.catalog_admission(f"record.{priv_field}") == "user_data_only", priv_field

    for safe_field in (
        "os_name",
        "os_version",
        "device_model",
        "hardware_machine_identifier",
        "bundle_identifier",
        "ModelName",
        "ProductName",
        "Identifier",
        "Version",
    ):
        assert policy.catalog_admission(f"record.{safe_field}") == "catalog_safe", safe_field

    with pytest.raises(ValueError):
        policy.catalog_admission("")


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(
    case: dict[str, Any], offline_guard: None
) -> None:
    scope = adapter.build_scope(_FIXTURE_DOC["base_scope"], case["scope"])
    report = adapter.adapt_ios_device_signals(case["payload"], scope)
    expected = case["expected"]

    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(report) == expected[attr_name], (case["id"], attr_name)

    dumped = report.to_dict()
    assert dumped["source"] == "apple_ios"
    assert dumped["collection"] == "user_data"
    assert dumped["platform_matrix_status"] == "not-yet-verified"
    assert dumped["passive_discovery_only"] is True
    assert dumped["zero_device_control_commands"] is True
    assert dumped["compute_opt_in_granted"] is False
    assert dumped["query_scope"] == scope.to_dict()
    assert report.device_wide_software["inferred"] is False
    assert report.device_wide_software["uninstall_inferred"] is False

    # Deterministic source_record_id and observation_id.
    again = adapter.adapt_ios_device_signals(case["payload"], scope)
    assert report.source_record_id == again.source_record_id
    assert report.observation_envelope["observation_id"] == again.observation_envelope["observation_id"]

    # Validate observation_envelope against schemas/observations/v1.json structure.
    env = report.observation_envelope
    assert set(_OBS_SCHEMA["required"]) <= set(env)
    assert set(env) <= set(_OBS_SCHEMA["properties"])
    for uuid_key in ("source_id", "device_id", "observation_id"):
        assert _UUID_RE.fullmatch(env[uuid_key]), (case["id"], uuid_key)
    assert env["schema_version"] == "1.0.0"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["observed_at"] == scope.queried_at
    assert env["ingested_at"] == scope.ingested_at
    assert env["quality"]["state"] in {"observed", "partial", "unknown", "conflicting"}

    # Denied / unsupported / unavailable / malformed cases never emit inventory payloads.
    if report.status in {"denied", "unsupported", "unavailable", "malformed"}:
        assert report.device_descriptors == {}
        assert report.self_app_bundle == {}
        assert report.device_wide_software["device_wide_software_available"] is False
        assert report.device_wide_software["installed_applications"] is None


def test_redaction_and_restricted_field_leaks_are_prevented(offline_guard: None) -> None:
    by_id = {c["id"]: c for c in _FIXTURE_DOC["cases"]}

    # Unmanaged ordinary app smuggling restricted identifiers + unentitled device name.
    smuggled = adapter.adapt_ios_device_signals(
        by_id["unmanaged-iphone-denied-device-name-and-smuggled-ids"]["payload"],
        adapter.build_scope(
            _FIXTURE_DOC["base_scope"],
            by_id["unmanaged-iphone-denied-device-name-and-smuggled-ids"]["scope"],
        ),
    )
    serialized = json.dumps(smuggled.to_dict())
    for secret_marker in (
        "EXAMPLE-REDACTED-DEVICE-NAME",
        "EXAMPLE-SERIAL-UNMANAGED-0001",
        "EXAMPLE-UDID-UNMANAGED-0001",
        "EXAMPLE-IMEI-UNMANAGED-0001",
        "02:00:00:00:00:11",
        "EXAMPLE-SHOULD-BE-DROPPED",
        "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED",
    ):
        assert secret_marker not in serialized

    # BYOD payload leaking hardware identifiers.
    byod_leak = adapter.adapt_ios_device_signals(
        by_id["managed-byod-unexpected-hardware-identifiers"]["payload"],
        adapter.build_scope(
            _FIXTURE_DOC["base_scope"],
            by_id["managed-byod-unexpected-hardware-identifiers"]["scope"],
        ),
    )
    serialized_byod = json.dumps(byod_leak.to_dict())
    for leaked in (
        "EXAMPLE-SERIAL-BYOD-NEVER-KEEP",
        "EXAMPLE-UDID-BYOD-NEVER-KEEP",
        "EXAMPLE-IMEI-BYOD-NEVER-KEEP",
        "02:00:00:00:00:22",
    ):
        assert leaked not in serialized_byod

    # URL scheme query limit (52 -> 50) never claims device-wide inventory.
    url_case = by_id["unmanaged-iphone-url-scheme-bounded"]
    url_report = adapter.adapt_ios_device_signals(
        url_case["payload"],
        adapter.build_scope(_FIXTURE_DOC["base_scope"], url_case["scope"]),
    )
    assert url_report.url_scheme_probes is not None
    assert len(url_report.url_scheme_probes["declared_schemes"]) == 50
    assert url_report.url_scheme_probes["truncated"] is True
    assert url_report.url_scheme_probes["not_device_wide_inventory"] is True
    assert url_report.device_wide_software["device_wide_software_available"] is False


def test_catalog_projection_never_leaks_unit_or_tenant_identifiers(offline_guard: None) -> None:
    forbidden_tokens = (
        "SerialNumber",
        "UDID",
        "IMEI",
        "WiFiMAC",
        "EnrollmentID",
        "identifier_for_vendor",
        "enrollment_uuid",
        "user_assigned_device_name",
        "DeviceName",
        "EXAMPLE-SERIAL",
        "EXAMPLE-UDID",
        "EXAMPLE-ENROLLMENT",
        "Example Synthetic iPhone",
        _FIXTURE_DOC["base_scope"]["tenant_id"],
        _FIXTURE_DOC["base_scope"]["device_id"],
        _FIXTURE_DOC["base_scope"]["source_id"],
    )
    for case in _FIXTURE_DOC["cases"]:
        scope = adapter.build_scope(_FIXTURE_DOC["base_scope"], case["scope"])
        report = adapter.adapt_ios_device_signals(case["payload"], scope)
        proj = adapter.catalog_projection(report)
        assert proj["catalog_id"] is None
        assert proj["match_confidence"] is None
        dumped = json.dumps(proj)
        for token in forbidden_tokens:
            assert token not in dumped, (case["id"], token)

    # Non-report input and user_data-only projection paths fail closed.
    with pytest.raises(adapter.IosContractError):
        adapter.catalog_projection("not-a-report")
    assert adapter._user_data_paths({"hardware_catalog": {"udid": "EXAMPLE-FORGED"}}) == [
        "hardware_catalog.udid"
    ]
    assert policy.catalog_admission("software_catalog.applications.udid") == "user_data_only"


def test_malformed_payload_edge_cases(offline_guard: None) -> None:
    base = _FIXTURE_DOC["base_scope"]
    ord_scope = adapter.build_scope(base, {})
    assert (
        adapter.adapt_ios_device_signals(["not", "a", "dict"], ord_scope).partial_reasons
        == (adapter.REASON_PAYLOAD_NOT_OBJECT,)
    )
    assert (
        adapter.adapt_ios_device_signals(
            {"device_descriptors": {"os_name": "iOS"}}, ord_scope
        ).partial_reasons
        == (adapter.REASON_MISSING_DESCRIPTORS,)
    )

    mdm_scope = adapter.build_scope(
        base,
        {
            "enrollment_mode": "supervised",
            "channel": "authorized_mdm",
            "management_route_authorized": True,
        },
    )
    assert (
        adapter.adapt_ios_device_signals({"Status": "Acknowledged"}, mdm_scope).partial_reasons
        == (adapter.REASON_MISSING_MDM_BLOCK,)
    )
    assert (
        adapter.adapt_ios_device_signals(
            {"QueryResponses": {"Model": "iPhone"}, "InstalledApplicationList": "bad"},
            mdm_scope,
        ).partial_reasons
        == (adapter.REASON_MISSING_MDM_BLOCK,)
    )
    assert (
        adapter.adapt_ios_device_signals(
            {"QueryResponses": {"Model": "iPhone"}, "InstalledApplicationList": ["bad-item"]},
            mdm_scope,
        ).partial_reasons
        == (f"{adapter.REASON_APP_ITEM_INVALID}[0]",)
    )

    # Unmanaged enrollment attempting authorized_mdm channel fails closed.
    unmanaged_mdm = adapter.build_scope(
        base, {"enrollment_mode": "unmanaged", "channel": "authorized_mdm"}
    )
    res = adapter.adapt_ios_device_signals({"QueryResponses": {}}, unmanaged_mdm)
    assert res.status == adapter.STATUS_UNSUPPORTED
    assert res.partial_reasons == (adapter.REASON_MDM_REQUIRES_ENROLLMENT,)

    # Application list above MAX_APPLICATIONS is bounded cleanly.
    oversized_apps = [
        {"Identifier": f"com.example.app{i}", "Name": f"App {i}", "Version": "1.0"}
        for i in range(policy.MAX_APPLICATIONS + 5)
    ]
    bounded = adapter.adapt_ios_device_signals(
        {
            "UDID": "EXAMPLE-UDID-SUPERVISED-CAP",
            "QueryResponses": {"Model": "iPhone", "OSVersion": "18.1", "IsSupervised": True},
            "InstalledApplicationList": oversized_apps,
        },
        mdm_scope,
    )
    assert bounded.status == adapter.STATUS_PARTIAL
    assert adapter.REASON_APPLICATION_LIMIT in bounded.partial_reasons
    assert len(bounded.device_wide_software["installed_applications"]) == policy.MAX_APPLICATIONS


@pytest.mark.parametrize(
    "override",
    [
        {"tenant_id": "not-a-uuid"},
        {"device_id": "11111111-2222-4333-8444-55555555555Z"},
        {"source_id": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"},
        {"platform": "android"},
        {"os_version": "0.1"},
        {"enrollment_mode": "managed"},
        {"channel": "ssh"},
        {"queried_at": "2026-12-06 12:00:00Z"},
        {"ingested_at": "2026-12-06T11:59:59Z"},
        {"action": ""},
        {"managed_apps_only": "true"},
        {"consent_granted": "yes"},
        {"compute_opt_in_granted": 1},
        {"management_route_authorized": 0},
    ],
)
def test_scope_validation_fails_closed(override: dict[str, Any]) -> None:
    with pytest.raises(adapter.IosContractError):
        adapter.build_scope(_FIXTURE_DOC["base_scope"], override)


def test_fixture_validation_negative_controls_fail_closed() -> None:
    raw = _raw_fixture()

    invalid_mutations = (
        {**raw, "synthetic": False},
        {**raw, "extra_top": True},
    )
    for bad in invalid_mutations:
        with pytest.raises(adapter.IosContractError):
            adapter.validate_fixture(bad)

    dup = copy.deepcopy(raw)
    dup["cases"][1]["id"] = dup["cases"][0]["id"]
    with pytest.raises(adapter.IosContractError):
        adapter.validate_fixture(dup)

    matrix_upgrade = copy.deepcopy(raw)
    matrix_upgrade["ios_capability"]["platform_matrix_status"] = "fully-supported"
    with pytest.raises(adapter.IosContractError):
        adapter.validate_fixture(matrix_upgrade)

    missing_category = copy.deepcopy(raw)
    for c in missing_category["cases"]:
        c["tags"] = [t for t in c["tags"] if t != "managed_byod"]
    with pytest.raises(adapter.IosContractError):
        adapter.validate_fixture(missing_category)

    unknown_case_key = copy.deepcopy(raw)
    unknown_case_key["cases"][0]["unexpected"] = 123
    with pytest.raises(adapter.IosContractError):
        adapter.validate_fixture(unknown_case_key)

    with tempfile.TemporaryDirectory() as tmpdir:
        broken = Path(tmpdir) / "broken.json"
        broken.write_text("{broken", encoding="utf-8")
        for target in (broken, Path(tmpdir) / "missing.json"):
            with pytest.raises(adapter.IosContractError):
                adapter.load_fixture(target)
