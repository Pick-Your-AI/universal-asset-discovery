"""Contract tests for UAD-E11-WP10-T01-ST01 (#805): ChromeOS discovery fixtures.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Exercises every administrator export fixture, expected output, and negative
control under ``tests/fixtures/uad/e11/chromeos/managed/`` against the parent
Chrome Management API v1 consumer at ``collectors/chromeos/managed/``.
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
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANAGED_DIR = ROOT / "collectors" / "chromeos" / "managed"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "chromeos" / "managed"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUTS_PATH = FIXTURE_DIR / "expected-outputs.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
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
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "uad_e11_wp10_st01_chrome_management_policy",
    MANAGED_DIR / "e11_wp10_chrome_management_policy.py",
)
reports = _load_module(
    "uad_e11_wp10_st01_chrome_management_reports",
    MANAGED_DIR / "e11_wp10_chrome_management_reports.py",
)

_FIXTURE_DOC = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
_EXPECTED_DOC = json.loads(EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8"))
_NEGATIVE_CONTROLS = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
_OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

EXPECTED_ATTRS = {
    "status": lambda r: r.status,
    "management_state": lambda r: r.management_state,
    "partial_reasons": lambda r: list(r.partial_reasons),
    "missing_scopes": lambda r: list(r.missing_scopes),
    "device_records": lambda r: [x.to_dict() for x in r.device_records],
    "app_records": lambda r: [x.to_dict() for x in r.app_records],
    "managed_browser_records": lambda r: [x.to_dict() for x in r.managed_browser_records],
    "redacted_fields": lambda r: list(r.redacted_fields),
    "user_data_fields": lambda r: list(r.user_data_fields),
}


def _build_scope(case: dict[str, Any], base_scope: dict[str, Any] | None = None) -> Any:
    merged = {**(base_scope or _FIXTURE_DOC["base_scope"]), **case["scope"]}
    if isinstance(merged.get("pagination"), dict):
        merged["pagination"] = reports.Pagination(**merged["pagination"])
    return reports.QueryScope(report_type=case["report_type"], **merged)


def _case_by_id(case_id: str) -> dict[str, Any]:
    return next(c for c in _FIXTURE_DOC["cases"] if c["id"] == case_id)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["chrome_management"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [tag for tag in case["tags"] if tag != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline-violation call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixture_bundle_layout_synthetic_hygiene_and_pins() -> None:
    assert FIXTURES_PATH.is_file()
    assert EXPECTED_OUTPUTS_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()

    fixture = reports.load_fixture(FIXTURES_PATH)
    assert fixture["synthetic"] is True
    assert _EXPECTED_DOC["synthetic"] is True
    assert _EXPECTED_DOC["contains_real_pii_or_serials"] is False
    assert _NEGATIVE_CONTROLS["synthetic"] is True
    assert _NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False

    meta = fixture["chrome_management"]
    assert meta["documentation_root"] == policy.CHROME_MANAGEMENT_DOCS_ROOT
    assert meta["reports_reference"] == policy.CHROME_MANAGEMENT_REPORTS_REF
    assert meta["api_service"] == policy.API_SERVICE
    assert meta["api_version"] == policy.API_VERSION
    assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
    assert meta["required_scope"] == policy.REQUIRED_READONLY_SCOPE
    assert meta["platform_matrix_platform"] == "ChromeOS"
    assert meta["platform_matrix_status"] == "not-yet-verified"

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    chromeos_entry = next(
        p for p in matrix["platforms"] if p["platform"] == "ChromeOS"
    )
    assert chromeos_entry["status"] == "not-yet-verified"
    assert chromeos_entry["evidence"] is None

    all_tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert reports.REQUIRED_TAGS <= all_tags
    assert {"allowed", "malformed", "denied", "empty", "device_control"} <= all_tags
    report_types = {case["report_type"] for case in fixture["cases"]}
    assert set(policy.APPROVED_REPORTS) <= report_types

    for path in (FIXTURES_PATH, EXPECTED_OUTPUTS_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        macs = _MAC_RE.findall(raw)
        for mac in macs:
            assert mac.startswith("02:00:00:"), (path.name, mac)

    raw_fixtures = FIXTURES_PATH.read_text(encoding="utf-8")
    assert _MAC_RE.findall(raw_fixtures), "expected locally administered MACs"
    assert ".example.invalid" in raw_fixtures
    assert "SYNTH-" in raw_fixtures
    assert "EXAMPLE-" in raw_fixtures


def test_expected_outputs_cover_every_fixture_case_1_to_1() -> None:
    fixture_ids = [case["id"] for case in _FIXTURE_DOC["cases"]]
    expected_ids = list(_EXPECTED_DOC["cases"])
    assert set(fixture_ids) == set(expected_ids)
    assert len(fixture_ids) == len(expected_ids)


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_contract_and_expected_outputs(case: dict[str, Any]) -> None:
    fixture = reports.load_fixture(FIXTURES_PATH)
    scope = _build_scope(case, fixture["base_scope"])
    parsed = reports.consume_report_page(case["response"], scope)

    expected = case["expected"]
    for attr, getter in EXPECTED_ATTRS.items():
        assert getter(parsed) == expected[attr], (case["id"], attr)

    dumped = parsed.to_dict()
    full_expected = _EXPECTED_DOC["cases"][case["id"]]
    assert dumped["source"] == reports.SOURCE
    assert dumped["api_service"] == policy.API_SERVICE
    assert dumped["api_version"] == policy.API_VERSION
    assert dumped["collection"] == full_expected["collection"] == "user_data"
    assert dumped["zero_device_control_commands"] is full_expected["zero_device_control_commands"] is True
    assert dumped["passive_only"] is full_expected["passive_only"] is True
    assert dumped["platform_matrix_status"] == full_expected["platform_matrix_status"] == "not-yet-verified"
    assert dumped["query_scope"] == scope.to_dict()
    assert dumped["source_record_id"].startswith(f"chrome-mgmt:{case['report_type']}:")

    replay = reports.consume_report_page(case["response"], scope)
    assert parsed.source_record_id == replay.source_record_id

    projection = reports.catalog_projection(parsed)
    assert projection == full_expected["catalog_projection"]

    env = reports.to_observation_envelope(
        parsed,
        source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        ingested_at="2026-12-07T01:05:00Z",
    )
    assert set(_OBS_SCHEMA["required"]) <= set(env.keys())
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert _UUID_RE.fullmatch(env[uuid_field]), uuid_field
    assert env["schema_version"] == "1.0.0"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["quality"] == full_expected["observation_quality"]
    assert env["quality"]["state"] in _OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]


def test_device_app_and_managed_browser_records_are_modeled_separately() -> None:
    case = _case_by_id("managed-installed-app-devices-separated")
    parsed = reports.consume_report_page(case["response"], _build_scope(case))
    assert len(parsed.device_records) == 1
    assert len(parsed.app_records) == 1
    assert len(parsed.managed_browser_records) == 1

    dev = parsed.device_records[0].to_dict()
    app = parsed.app_records[0].to_dict()
    br = parsed.managed_browser_records[0].to_dict()
    assert dev["record_kind"] == "device"
    assert app["record_kind"] == "app"
    assert br["record_kind"] == "managed_browser"
    assert "browserVersion" not in dev["fields"]
    assert "osVersion" not in br["fields"]
    assert "osVersion" not in app["fields"]
    assert "browserVersion" not in app["fields"]

    profile_case = _case_by_id("managed-browser-profile-versions-export")
    profile_parsed = reports.consume_report_page(
        profile_case["response"], _build_scope(profile_case)
    )
    assert profile_parsed.managed_browser_records[0].profile_scoped is True
    assert profile_parsed.device_records == ()
    assert profile_parsed.app_records == ()


def test_multi_page_admin_export_chain_truncation_cycle_and_mismatch() -> None:
    complete_exp = _EXPECTED_DOC["multi_page_exports"]["complete_two_page_apps_export"]
    p0_case, p1_case = (_case_by_id(cid) for cid in complete_exp["case_ids"])
    s0, s1 = _build_scope(p0_case), _build_scope(p1_case)

    complete = reports.consume_report_pages(
        [(s0, p0_case["response"]), (s1, p1_case["response"])]
    )
    assert complete["status"] == complete_exp["expected_status"]
    assert complete["page_count"] == complete_exp["expected_page_count"]
    assert complete["partial_reasons"] == complete_exp["expected_partial_reasons"]
    assert [r["fields"]["appId"] for r in complete["app_records"]] == complete_exp["expected_app_ids"]

    trunc_exp = _EXPECTED_DOC["multi_page_exports"]["truncated_single_page_apps_export"]
    truncated = reports.consume_report_pages([(s0, p0_case["response"])])
    assert truncated["status"] == trunc_exp["expected_status"]
    assert truncated["page_count"] == trunc_exp["expected_page_count"]
    assert truncated["partial_reasons"] == trunc_exp["expected_partial_reasons"]
    assert [r["fields"]["appId"] for r in truncated["app_records"]] == trunc_exp["expected_app_ids"]

    wrong_scope = reports.QueryScope(
        report_type="countInstalledApps",
        tenant_id=s1.tenant_id,
        customer_id=s1.customer_id,
        enrollment_state="managed",
        granted_scopes=s1.granted_scopes,
        queried_at=s1.queried_at,
        pagination=reports.Pagination(page_size=2, page_token="EXAMPLE-MISMATCHED-TOKEN"),
    )
    mismatched = reports.consume_report_pages(
        [(s0, p0_case["response"]), (wrong_scope, p1_case["response"])]
    )
    assert mismatched["status"] == "malformed"
    assert "pagination_token_mismatch" in mismatched["partial_reasons"]

    cyclic = reports.consume_report_pages(
        [
            (s0, p0_case["response"]),
            (s1, {"installedApps": [], "nextPageToken": "EXAMPLE-ADMIN-PAGE-TOKEN-1"}),
        ]
    )
    assert cyclic["status"] == "malformed"
    assert "pagination_cycle_detected" in cyclic["partial_reasons"]

    with pytest.raises(reports.ChromeManagementContractError):
        reports.consume_report_pages([])


def test_redaction_and_three_collections_catalog_isolation() -> None:
    controls = _NEGATIVE_CONTROLS["catalog_admission_controls"]
    forbidden_catalog = controls["forbidden_in_catalog_projection"]
    never_retained = controls["never_retained_secret_and_pii_values"]

    for case in _FIXTURE_DOC["cases"]:
        parsed = reports.consume_report_page(case["response"], _build_scope(case))
        serialized_record = json.dumps(parsed.to_dict())
        env_serialized = json.dumps(
            reports.to_observation_envelope(
                parsed,
                source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                ingested_at="2026-12-07T01:05:00Z",
            )
        )
        for marker in never_retained:
            assert marker not in serialized_record, (case["id"], marker)
            assert marker not in env_serialized, (case["id"], marker)

        proj = reports.catalog_projection(parsed)
        proj_serialized = json.dumps(proj)
        for token in forbidden_catalog:
            assert token not in proj_serialized, (case["id"], token)

    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {**_FIXTURE_DOC["base_scope"], "report_type": "countChromeVersions", **case["override"]}
    with pytest.raises(reports.ChromeManagementContractError) as exc_info:
        reports.QueryScope(**data)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_pagination"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_pagination"]],
)
def test_negative_control_invalid_pagination_fails_closed(case: dict[str, Any]) -> None:
    with pytest.raises(reports.ChromeManagementContractError) as exc_info:
        reports.Pagination(**case["override"])
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(_FIXTURE_DOC, case["mutation"])
    with pytest.raises(reports.ChromeManagementContractError) as exc_info:
        reports.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("report_name", _NEGATIVE_CONTROLS["unsupported_reports"])
def test_negative_control_unsupported_report_fails_closed(report_name: str) -> None:
    assert policy.classify_report(report_name) == "unsupported_report"
    if report_name:
        scope = reports.QueryScope(**{**_FIXTURE_DOC["base_scope"], "report_type": report_name})
        parsed = reports.consume_report_page({"unexpected": []}, scope)
        assert parsed.status == "unsupported"
        assert parsed.partial_reasons == ("unsupported_report",)
        assert parsed.device_records == ()
        assert parsed.app_records == ()
        assert parsed.managed_browser_records == ()


@pytest.mark.parametrize("action", _NEGATIVE_CONTROLS["refused_device_control_actions"])
def test_negative_control_device_control_action_fails_closed(action: str) -> None:
    assert policy.classify_report(action) == "refused_control"
    scope = reports.QueryScope(**{**_FIXTURE_DOC["base_scope"], "report_type": action})
    parsed = reports.consume_report_page({"serialNumber": "SYNTH-CHROME-NEVER-KEPT"}, scope)
    assert parsed.status == "unsupported"
    assert parsed.partial_reasons == ("device_control_or_write_disallowed",)
    assert parsed.device_records == ()
    assert parsed.app_records == ()
    assert parsed.managed_browser_records == ()
    assert parsed.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["malformed_responses"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["malformed_responses"]],
)
def test_negative_control_malformed_response_fails_closed(case: dict[str, Any]) -> None:
    scope_data = {**_FIXTURE_DOC["base_scope"], "report_type": case["report_type"], **case["scope_override"]}
    scope = reports.QueryScope(**scope_data)
    parsed = reports.consume_report_page(case["response"], scope)
    assert parsed.status == case["expected_status"]
    assert parsed.partial_reasons == (case["expected_reason"],)
    assert parsed.device_records == ()
    assert parsed.app_records == ()
    assert parsed.managed_browser_records == ()


def test_version_reports_use_the_api_v1_list_key_for_each_report() -> None:
    """API v1: countChromeProfileVersions returns profileBrowserVersions,
    countChromeVersions returns browserVersions. The wrong key fails closed."""
    item = {"version": "131.0.6778.96", "count": "4", "channel": "STABLE", "system": "SYSTEM_CROS"}
    cases = [
        ("countChromeProfileVersions", "profileBrowserVersions", "browserVersions", True),
        ("countChromeVersions", "browserVersions", "profileBrowserVersions", False),
    ]
    for report_type, right_key, wrong_key, profile_scoped in cases:
        scope = _build_scope({"report_type": report_type, "scope": {}})
        parsed = reports.consume_report_page({right_key: [dict(item)], "totalSize": 1}, scope)
        assert parsed.partial_reasons == (), report_type
        assert [r.profile_scoped for r in parsed.managed_browser_records] == [profile_scoped]
        wrong = reports.consume_report_page({wrong_key: [dict(item)], "totalSize": 1}, scope)
        assert wrong.partial_reasons == (reports.REASON_MISSING_REPORT_PAYLOAD,), report_type
        assert wrong.managed_browser_records == ()


_VERSION_LIST_KEYS = {
    "countChromeProfileVersions": ("profileBrowserVersions", "browserVersions"),
    "countChromeVersions": ("browserVersions", "profileBrowserVersions"),
}
# API v1 GoogleChromeManagementV1InstalledApp.appType enum (discovery revision 20261210).
_V1_APP_TYPES = {"APP_TYPE_UNSPECIFIED", "EXTENSION", "APP", "THEME", "HOSTED_APP", "ANDROID_APP"}
_FIXTURE_FILES = (FIXTURES_PATH, MANAGED_DIR / "fixtures.json")


def _walk(value: Any):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


@pytest.mark.parametrize("path", _FIXTURE_FILES, ids=["tests-fixtures", "collector-fixtures"])
def test_complete_version_report_fixtures_use_the_api_v1_list_key(path: Path) -> None:
    """Guards the regression fixed here: a profile-versions case that used browserVersions."""
    checked = 0
    for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
        keys = _VERSION_LIST_KEYS.get(case["report_type"])
        if keys is None or case["expected"]["status"] != "complete":
            continue
        right_key, wrong_key = keys
        assert right_key in case["response"], case["id"]
        assert wrong_key not in case["response"], case["id"]
        checked += 1
    assert checked >= 2


@pytest.mark.parametrize(
    "path",
    _FIXTURE_FILES + (EXPECTED_OUTPUTS_PATH,),
    ids=["tests-fixtures", "collector-fixtures", "expected-outputs"],
)
def test_fixture_app_types_are_api_v1_enum_values(path: Path) -> None:
    found = [n["appType"] for n in _walk(json.loads(path.read_text(encoding="utf-8"))) if "appType" in n]
    assert found
    assert set(found) <= _V1_APP_TYPES, sorted(set(found) - _V1_APP_TYPES)


def test_installed_app_display_name_is_retained_and_catalog_safe() -> None:
    """API v1 InstalledApp names the app in displayName (there is no appName)."""
    scope = _build_scope({"report_type": "countInstalledApps", "scope": {}})
    parsed = reports.consume_report_page(
        {"installedApps": [{"appId": "example-app-9001", "displayName": "Example App"}], "totalSize": 1},
        scope,
    )
    assert [r.fields.get("displayName") for r in parsed.app_records] == ["Example App"]
    assert policy.catalog_admission("record.displayName") == "catalog_safe"
