"""Offline contract tests for UAD-E11-WP10-T01 (#781).

Verifies the Chrome Management API v1 read-only report consumer at
``collectors/chromeos/managed/`` against synthetic administrator export
pages, unsupported reports, unmanaged ChromeOS, missing OAuth scopes, and
redacted identifiers, plus ``docs/architecture/contracts/e11-10-chromeos-managed.md``.

Python 3.12+ standard library only (with pytest runner); 100% offline.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANAGED_DIR = ROOT / "collectors" / "chromeos" / "managed"
POLICY_PATH = MANAGED_DIR / "e11_wp10_chrome_management_policy.py"
REPORTS_PATH = MANAGED_DIR / "e11_wp10_chrome_management_reports.py"
FIXTURES_PATH = MANAGED_DIR / "fixtures.json"
DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-10-chromeos-managed.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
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


policy = _load_module("e11_wp10_chrome_management_policy", POLICY_PATH)
reports = _load_module("e11_wp10_chrome_management_reports", REPORTS_PATH)

_RAW_FIXTURE = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
_FIXTURE = reports.load_fixture(FIXTURES_PATH)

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
    base = dict(base_scope or _FIXTURE["base_scope"])
    merged = {**base, **case["scope"]}
    if isinstance(merged.get("pagination"), dict):
        merged["pagination"] = reports.Pagination(**merged["pagination"])
    return reports.QueryScope(report_type=case["report_type"], **merged)


def _case_by_id(case_id: str) -> dict[str, Any]:
    return next(c for c in _FIXTURE["cases"] if c["id"] == case_id)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_collector_modules_perform_zero_network_or_subprocess_imports() -> None:
    forbidden_roots = {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ssl",
        "ftplib",
        "subprocess",
    }
    for path in (POLICY_PATH, REPORTS_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        assert not (imported & forbidden_roots), (path.name, imported & forbidden_roots)


def test_pinned_references_and_platform_matrix_status() -> None:
    assert _FIXTURE["synthetic"] is True
    meta = _FIXTURE["chrome_management"]
    assert meta["documentation_root"] == "https://developers.google.com/chrome/management"
    assert (
        meta["reports_reference"]
        == "https://developers.google.com/chrome/management/reference/rest/v1/customers.reports"
    )
    assert meta["api_service"] == "chromemanagement.googleapis.com"
    assert meta["api_version"] == "v1"
    assert meta["required_scope"] == policy.REQUIRED_READONLY_SCOPE
    assert meta["platform_matrix_status"] == "not-yet-verified"

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    chromeos_entry = next(
        p for p in matrix["platforms"] if p["platform"] == "ChromeOS"
    )
    assert chromeos_entry["status"] == "not-yet-verified"
    assert chromeos_entry["evidence"] is None


def test_fixture_covers_all_required_categories_and_approved_reports() -> None:
    all_tags = {tag for case in _FIXTURE["cases"] for tag in case["tags"]}
    assert reports.REQUIRED_TAGS <= all_tags
    report_types = {case["report_type"] for case in _FIXTURE["cases"]}
    assert set(policy.APPROVED_REPORTS) <= report_types


def test_policy_classification_and_catalog_admission_boundaries() -> None:
    for report_name in policy.APPROVED_REPORTS:
        assert policy.classify_report(report_name) == "approved_readonly"
    for action in policy.DEVICE_CONTROL_OR_WRITE_ACTIONS:
        assert policy.classify_report(action) == "refused_control"
    for bad in ("findSaasUsage", "enumeratePrintJobs", "unsupportedReport", "", None, 42):
        assert policy.classify_report(bad) == "unsupported_report"

    for leaf in (
        "serialNumber",
        "macAddress",
        "userEmail",
        "access_token",
        "deviceId",
        "machine",
        "orgUnitId",
        "tenant_id",
        "customer_id",
        "device_id",
        "unlistedFutureField",
    ):
        assert policy.catalog_admission(f"record.{leaf}") == "user_data_only", leaf

    for leaf in ("model", "report", "osVersion", "appId", "version", "browserVersion"):
        assert policy.catalog_admission(f"record.{leaf}") == "catalog_safe", leaf

    with pytest.raises(ValueError):
        policy.catalog_admission("")


@pytest.mark.parametrize(
    "case",
    _FIXTURE["cases"],
    ids=[case["id"] for case in _FIXTURE["cases"]],
)
def test_fixture_case_matches_expected_contract(case: dict[str, Any]) -> None:
    scope = _build_scope(case)
    parsed = reports.consume_report_page(case["response"], scope)

    expected = case["expected"]
    for attr, getter in EXPECTED_ATTRS.items():
        assert getter(parsed) == expected[attr], (case["id"], attr)

    dumped = parsed.to_dict()
    assert dumped["source"] == "chrome_management_reports"
    assert dumped["api_service"] == "chromemanagement.googleapis.com"
    assert dumped["api_version"] == "v1"
    assert dumped["collection"] == "user_data"
    assert dumped["zero_device_control_commands"] is True
    assert dumped["passive_only"] is True
    assert dumped["platform_matrix_status"] == "not-yet-verified"
    assert dumped["source_record_id"].startswith(
        f"chrome-mgmt:{case['report_type']}:"
    )
    assert parsed.source_record_id == reports.consume_report_page(
        case["response"], scope
    ).source_record_id
    assert dumped["query_scope"] == scope.to_dict()


def test_device_app_and_managed_browser_records_are_modeled_separately() -> None:
    case = _case_by_id("managed-app-devices-separated")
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

    profile_case = _case_by_id("managed-browser-profile-versions")
    profile_parsed = reports.consume_report_page(
        profile_case["response"], _build_scope(profile_case)
    )
    assert profile_parsed.managed_browser_records[0].profile_scoped is True
    assert profile_parsed.device_records == ()
    assert profile_parsed.app_records == ()


def test_unmanaged_chromeos_and_missing_scopes_report_unknown_without_fabrication() -> None:
    for case_id in (
        "unmanaged-chromeos-unknown",
        "unknown-enrollment-state",
        "missing-readonly-scope-unknown",
        "api-permission-denied-unknown",
    ):
        case = _case_by_id(case_id)
        parsed = reports.consume_report_page(case["response"], _build_scope(case))
        assert parsed.status == "unknown", case_id
        assert parsed.device_records == (), case_id
        assert parsed.app_records == (), case_id
        assert parsed.managed_browser_records == (), case_id

    wrong_scope = reports.QueryScope(
        report_type="countChromeVersions",
        tenant_id=_FIXTURE["base_scope"]["tenant_id"],
        customer_id=_FIXTURE["base_scope"]["customer_id"],
        enrollment_state="managed",
        granted_scopes=(policy.TELEMETRY_READONLY_SCOPE,),
        queried_at=_FIXTURE["base_scope"]["queried_at"],
    )
    parsed_wrong = reports.consume_report_page(
        {"browserVersions": [{"version": "130.0.0.0", "count": "1"}]},
        wrong_scope,
    )
    assert parsed_wrong.status == "unknown"
    assert parsed_wrong.missing_scopes == (policy.REQUIRED_READONLY_SCOPE,)
    assert parsed_wrong.partial_reasons == ("missing_required_scope",)
    assert parsed_wrong.managed_browser_records == ()


def test_unsupported_reports_and_device_control_fail_closed() -> None:
    for case_id, expected_reason in (
        ("unsupported-report-saas-usage", "unsupported_report"),
        ("unsupported-device-control-wipe", "device_control_or_write_disallowed"),
    ):
        case = _case_by_id(case_id)
        parsed = reports.consume_report_page(case["response"], _build_scope(case))
        assert parsed.status == "unsupported"
        assert parsed.partial_reasons == (expected_reason,)
        assert parsed.device_records == ()
        assert parsed.app_records == ()
        assert parsed.managed_browser_records == ()
        assert parsed.to_dict()["zero_device_control_commands"] is True


def test_paginated_admin_export_pages_chain_truncate_cycle_and_mismatch() -> None:
    p0_case = _case_by_id("pagination-admin-export-page-0")
    p1_case = _case_by_id("pagination-admin-export-page-1")
    s0, s1 = _build_scope(p0_case), _build_scope(p1_case)

    complete = reports.consume_report_pages(
        [(s0, p0_case["response"]), (s1, p1_case["response"])]
    )
    assert complete["status"] == "complete"
    assert complete["page_count"] == 2
    assert complete["partial_reasons"] == []
    assert len(complete["app_records"]) == 3
    assert [r["fields"]["appId"] for r in complete["app_records"]] == [
        "example-app-0001",
        "example-app-0002",
        "example-app-0003",
    ]

    truncated = reports.consume_report_pages([(s0, p0_case["response"])])
    assert truncated["status"] == "partial"
    assert truncated["partial_reasons"] == ["truncated_pagination_pages"]
    assert len(truncated["app_records"]) == 2

    mismatched_scope = reports.QueryScope(
        report_type="countInstalledApps",
        tenant_id=s1.tenant_id,
        customer_id=s1.customer_id,
        enrollment_state="managed",
        granted_scopes=s1.granted_scopes,
        queried_at=s1.queried_at,
        pagination=reports.Pagination(page_size=2, page_token="EXAMPLE-WRONG-TOKEN"),
    )
    mismatched = reports.consume_report_pages(
        [(s0, p0_case["response"]), (mismatched_scope, p1_case["response"])]
    )
    assert mismatched["status"] == "malformed"
    assert "pagination_token_mismatch" in mismatched["partial_reasons"]

    cyclic_resp = {**p1_case["response"], "nextPageToken": "EXAMPLE-PAGE-TOKEN-1"}
    cyclic_single = reports.consume_report_page(cyclic_resp, s1)
    assert cyclic_single.status == "malformed"
    assert cyclic_single.partial_reasons == ("pagination_cycle_detected",)

    cyclic_multi = reports.consume_report_pages(
        [
            (s0, p0_case["response"]),
            (
                s1,
                {
                    "installedApps": [],
                    "nextPageToken": "EXAMPLE-PAGE-TOKEN-1",
                },
            ),
        ]
    )
    assert cyclic_multi["status"] == "malformed"
    assert "pagination_cycle_detected" in cyclic_multi["partial_reasons"]

    with pytest.raises(reports.ChromeManagementContractError):
        reports.consume_report_pages([])


def test_redacted_identifiers_and_credentials_are_never_retained() -> None:
    case = _case_by_id("redacted-identifiers-and-credentials")
    parsed = reports.consume_report_page(case["response"], _build_scope(case))
    serialized = json.dumps(parsed.to_dict())

    for forbidden_value in (
        "EXAMPLE-REDACTED-TOKEN-0001",
        "EXAMPLE-REDACTED-API-KEY-0001",
        "EXAMPLE-SERIAL-REDACTED-0002",
        "02:00:00:00:00:02",
        "example-annotated-user",
        "Example Building 2",
    ):
        assert forbidden_value not in serialized

    assert set(parsed.redacted_fields) == {
        "access_token",
        "annotatedLocation",
        "annotatedUser",
        "api_key",
        "macAddress",
        "serialNumber",
    }


def test_catalog_projection_excludes_all_user_data_and_redacted_identifiers() -> None:
    forbidden_tokens = (
        _FIXTURE["base_scope"]["tenant_id"],
        _FIXTURE["base_scope"]["customer_id"],
        _FIXTURE["base_scope"]["org_unit_id"],
        "15941709-aeca-49bd-bad5-7bda6f21a620",
        "EXAMPLE-CHROME-DEVICE-0001",
        "EXAMPLE-CHROME-DEVICE-0002",
        "example-chromebook-01",
        "example-chromebook-02",
        "EXAMPLE-ORG-UNIT-LAB",
        "EXAMPLE-SERIAL-REDACTED-0001",
        "EXAMPLE-REDACTED-TOKEN-0001",
        "example-user@example.invalid",
    )
    for case in _FIXTURE["cases"]:
        parsed = reports.consume_report_page(case["response"], _build_scope(case))
        projection = reports.catalog_projection(parsed)
        serialized = json.dumps(projection)
        for token in forbidden_tokens:
            assert token not in serialized, (case["id"], token)

    case = _case_by_id("managed-app-devices-separated")
    parsed = reports.consume_report_page(case["response"], _build_scope(case))
    proj = reports.catalog_projection(parsed)
    assert proj["software_catalog"]["operating_systems"] == [
        {"osVersion": "130.0.6723.126"}
    ]
    assert proj["software_catalog"]["applications"] == [
        {"appId": "example-extension-id-0001"}
    ]
    assert proj["software_catalog"]["managed_browsers"] == [
        {"browserVersion": "130.0.6723.126", "profile_scoped": False}
    ]
    assert "serialNumber" in proj["redacted_from_catalog"]
    assert "deviceId" in proj["redacted_from_catalog"]


def test_observation_envelope_conforms_to_v1_schema_contract() -> None:
    schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    source_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    ingested_at = "2026-12-07T00:05:00Z"

    for case_id in (
        "managed-app-devices-separated",
        "unmanaged-chromeos-unknown",
        "missing-readonly-scope-unknown",
        "malformed-missing-payload-bucket",
    ):
        case = _case_by_id(case_id)
        parsed = reports.consume_report_page(case["response"], _build_scope(case))
        env = reports.to_observation_envelope(
            parsed, source_id=source_id, ingested_at=ingested_at
        )
        assert set(schema["required"]) <= set(env.keys())
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert re.fullmatch(
                r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}", env[uuid_field]
            ), uuid_field
        assert env["schema_version"] == "1.0.0"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["quality"]["state"] in schema["properties"]["quality"]["properties"]["state"]["enum"]


def test_scope_pagination_and_malformed_response_boundaries() -> None:
    base = dict(_FIXTURE["base_scope"])
    invalid_scopes = (
        {"tenant_id": "not-a-uuid"},
        {"customer_id": "bad customer"},
        {"enrollment_state": "supervised"},
        {"granted_scopes": [""]},
        {"queried_at": "2026-12-07 00:00:00"},
        {"device_id": "UPPERCASE-INVALID"},
        {"org_unit_id": ""},
        {"app_id": "   "},
        {"pagination": {"page_size": 0}},
        {"pagination": {"page_size": 1001}},
        {"pagination": {"page_size": True}},
        {"pagination": {"page_size": 10, "total_size": -1}},
        {"pagination": {"page_size": 10, "next_page_token": ""}},
    )
    for override in invalid_scopes:
        data = {**base, **override}
        with pytest.raises(reports.ChromeManagementContractError):
            if isinstance(data.get("pagination"), dict):
                data["pagination"] = reports.Pagination(**data["pagination"])
            reports.QueryScope(report_type="countChromeVersions", **data)

    good_scope = reports.QueryScope(report_type="countChromeVersions", **base)
    assert reports.consume_report_page("not-an-object", good_scope).partial_reasons == (
        "response_not_an_object",
    )
    assert reports.consume_report_page(
        {"browserVersions": ["bad-item"]}, good_scope
    ).partial_reasons == ("invalid_report_item",)
    assert reports.consume_report_page(
        {"browserVersions": [{"version": "130.0", "count": "-5"}]}, good_scope
    ).partial_reasons == ("invalid_report_item",)
    assert reports.consume_report_page(
        {"browserVersions": [], "nextPageToken": ""}, good_scope
    ).partial_reasons == ("invalid_pagination_metadata",)

    app_dev_scope = reports.QueryScope(
        report_type="findInstalledAppDevices", **base
    )
    assert reports.consume_report_page(
        {"devices": [{"deviceId": "EXAMPLE-D1"}]}, app_dev_scope
    ).partial_reasons == ("missing_app_id",)


def test_fixture_validation_fails_closed_on_mutations_and_bad_files(tmp_path: Path) -> None:
    bad_mutations = (
        {**_RAW_FIXTURE, "synthetic": False},
        {**_RAW_FIXTURE, "cases": []},
    )
    for doc in bad_mutations:
        with pytest.raises(reports.ChromeManagementContractError):
            reports.validate_fixture(doc)

    dup = copy.deepcopy(_RAW_FIXTURE)
    dup["cases"][1]["id"] = dup["cases"][0]["id"]
    with pytest.raises(reports.ChromeManagementContractError):
        reports.validate_fixture(dup)

    tampered_matrix = copy.deepcopy(_RAW_FIXTURE)
    tampered_matrix["chrome_management"]["platform_matrix_status"] = "fully-supported"
    with pytest.raises(reports.ChromeManagementContractError):
        reports.validate_fixture(tampered_matrix)

    missing_tag = copy.deepcopy(_RAW_FIXTURE)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "unmanaged"]
    with pytest.raises(reports.ChromeManagementContractError):
        reports.validate_fixture(missing_tag)

    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{broken", encoding="utf-8")
    for path in (bad_json, tmp_path / "missing.json"):
        with pytest.raises(reports.ChromeManagementContractError):
            reports.load_fixture(path)


def test_contract_doc_tables_match_code_and_fixture() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "FIELD POLICY TABLE") == policy.render_field_policy_table()
    assert _markdown_block(doc_text, "CASE TABLE") == reports.render_case_table(_FIXTURE)
