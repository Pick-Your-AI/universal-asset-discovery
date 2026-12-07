"""Offline contract tests for UAD-E11-WP03-T01 (#774).

Verifies read-only Android Enterprise enrollment import, managed device ref
and policy capability mapping, strict personal-app exclusion, fail-closed admin
scope enforcement, redacted pagination replay, retired enrollment handling,
explicit unverified fields, and three-collection catalog boundaries.

Python 3.12+ standard library only (with pytest); 100% offline.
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
ENTERPRISE_DIR = ROOT / "collectors" / "android" / "enterprise"
POLICY_PATH = ENTERPRISE_DIR / "e11_wp03_android_enterprise_policy.py"
IMPORTER_PATH = ENTERPRISE_DIR / "e11_wp03_android_enterprise.py"
FIXTURE_PATH = ENTERPRISE_DIR / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-03-android-enterprise.md"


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


policy = _load_module("e11_wp03_android_enterprise_policy", POLICY_PATH)
ent = _load_module("e11_wp03_android_enterprise", IMPORTER_PATH)
FIXTURE_DOC = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = ent.EnterprisePagination(**merged["pagination"])
    return ent.EnterpriseQueryScope(operation=case["operation"], **merged)


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_bundle_is_synthetic_pinned_and_secret_clean() -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    assert fixture["synthetic"] is True
    assert fixture["android_enterprise"]["documentation_root"] == policy.ANDROID_ENTERPRISE_DOCUMENTATION_ROOT
    assert fixture["android_enterprise"]["read_at"] == policy.DOCUMENTATION_READ_AT
    assert fixture["android_enterprise"]["pinned_platform"] == policy.PINNED_PLATFORM
    assert fixture["android_enterprise"]["project_platform"] == policy.PROJECT_PLATFORM
    assert fixture["android_enterprise"]["platform_matrix_status"] == "not-yet-verified"

    all_tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert ent.REQUIRED_TAGS <= all_tags

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
    assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", raw)


def test_contract_doc_tables_and_references_match_code_and_fixture() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    fixture = ent.load_fixture(FIXTURE_PATH)

    assert "Android 15 (API level 35)" in doc_text
    assert policy.ANDROID_ENTERPRISE_DOCUMENTATION_ROOT in doc_text
    assert policy.ANDROID_MANAGEMENT_API_DOCS in doc_text
    assert policy.MANAGED_PROFILES_GUIDE in doc_text
    assert policy.DEVICE_POLICY_MANAGER_DOCS in doc_text
    assert "UAD-E11-WP03-T01" in doc_text

    assert _extract_doc_block(doc_text, "FIELD POLICY TABLE") == policy.render_field_policy_table()
    assert _extract_doc_block(doc_text, "CASE TABLE") == ent.render_case_table(fixture)


def test_modules_are_offline_and_import_no_network_or_subprocess_libs() -> None:
    forbidden = {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "poplib",
        "imaplib",
        "smtplib",
        "subprocess",
        "requests",
        "httpx",
        "aiohttp",
    }
    for path in (POLICY_PATH, IMPORTER_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top not in forbidden, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                assert top not in forbidden, (path.name, node.module)


@pytest.mark.parametrize(
    "case",
    FIXTURE_DOC["cases"],
    ids=[case["id"] for case in FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(case: dict[str, Any]) -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    scope = _build_scope(fixture["base_scope"], case)
    record = ent.parse_enterprise_response(case["response"], scope)
    dumped = record.to_dict()

    for key, expected_val in case["expected"].items():
        assert dumped[key] == expected_val, (case["id"], key)

    assert dumped["source"] == "android_enterprise"
    assert dumped["schema_version"] == ent.SCHEMA_VERSION
    assert dumped["collector_version"] == ent.COLLECTOR_VERSION
    assert dumped["collection"] == "user_data"
    assert dumped["inferred"] is False
    assert dumped["zero_device_control_commands"] is True
    assert dumped["passive_compute_opt_in_required"] is True
    assert dumped["source_record_id"].startswith(f"android-enterprise:{case['operation']}:")
    assert re.fullmatch(r"[0-9a-f]{64}", dumped["source_payload_sha256"])
    assert dumped["query_scope"] == scope.to_dict()

    # Deterministic lineage across repeated replays
    replay = ent.parse_enterprise_response(case["response"], scope)
    assert replay.source_record_id == record.source_record_id
    assert replay.source_payload_sha256 == record.source_payload_sha256

    if record.status in {ent.STATUS_DENIED, ent.STATUS_UNSUPPORTED, ent.STATUS_MALFORMED}:
        assert record.managed_device_refs == ()
        assert record.policy_capabilities == {}
        assert record.managed_applications == ()


def test_redacted_pagination_replay_preserves_continuity_and_redacts_tokens() -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    page_cases = [
        by_id["redacted-pagination-page-0"],
        by_id["redacted-pagination-page-1"],
        by_id["redacted-pagination-last-page"],
    ]
    pages = [(_build_scope(fixture["base_scope"], c), c["response"]) for c in page_cases]
    summary = ent.replay_paginated_devices(pages)

    assert summary["page_count"] == 3
    assert len(summary["managed_device_refs"]) == 3
    assert len(summary["managed_applications"]) == 1
    assert summary["terminal_next_token"] is None
    assert {"authToken", "nextPageToken"} <= set(summary["redacted_fields"])

    p0, p1, p2 = summary["records"]
    assert p0.response_pagination is not None
    assert p0.response_pagination.token_redacted is True
    assert p0.response_pagination.next_token.startswith("REDACTED:")
    # Verify page-0 redacted cursor matches page-1 scope pagination token
    assert p0.response_pagination.next_token == p1.scope.pagination.next_token
    assert p1.response_pagination is not None
    assert p1.response_pagination.token_redacted is True
    assert p2.response_pagination is not None
    assert p2.response_pagination.next_token is None
    assert p2.status == ent.STATUS_COMPLETE
    assert p2.managed_device_refs == ()

    serialized = json.dumps([r.to_dict() for r in summary["records"]])
    assert "synthetic-raw-cursor-token-page-1" not in serialized
    assert "synthetic-raw-cursor-token-page-2" not in serialized
    assert "EXAMPLE-AUTH-TOKEN-NEVER-STORED" not in serialized


def test_replay_paginated_devices_negative_controls() -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}
    c0 = by_id["redacted-pagination-page-0"]
    c1 = by_id["redacted-pagination-page-1"]
    c2 = by_id["redacted-pagination-last-page"]

    with pytest.raises(ent.EnterpriseContractError, match="non-empty"):
        ent.replay_paginated_devices([])

    # Non-contiguous page_index rejected
    with pytest.raises(ent.EnterpriseContractError, match="contiguous"):
        ent.replay_paginated_devices(
            [(_build_scope(fixture["base_scope"], c1), c1["response"])]
        )

    # Wrong operation rejected
    get_case = by_id["fully-managed-device-get"]
    with pytest.raises(ent.EnterpriseContractError, match="devices.list"):
        ent.replay_paginated_devices(
            [(_build_scope(fixture["base_scope"], get_case), get_case["response"])]
        )

    # Non-terminal page missing next_token rejected
    with pytest.raises(ent.EnterpriseContractError, match="next_token"):
        ent.replay_paginated_devices(
            [
                (_build_scope(fixture["base_scope"], c0), {"devices": []}),
                (_build_scope(fixture["base_scope"], c2), c2["response"]),
            ]
        )

    # Terminal page with non-null next_token rejected
    with pytest.raises(ent.EnterpriseContractError, match="terminal page"):
        ent.replay_paginated_devices(
            [
                (_build_scope(fixture["base_scope"], c0), c0["response"]),
                (
                    _build_scope(fixture["base_scope"], c1),
                    {"devices": [], "nextPageToken": "synthetic-dangling-token"},
                ),
            ]
        )


def test_personal_apps_and_byod_hardware_ids_never_leak() -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    byod = ent.parse_enterprise_response(
        by_id["work-profile-byod-personal-apps-excluded"]["response"],
        _build_scope(fixture["base_scope"], by_id["work-profile-byod-personal-apps-excluded"]),
    )
    assert byod.excluded_personal_apps_count == 2
    assert [app["packageName"] for app in byod.managed_applications] == [
        "com.example.work.docs"
    ]
    byod_json = json.dumps(byod.to_dict())
    for personal_token in (
        "com.example.personal.excluded.social",
        "Example Personal Social",
        "com.example.personal.excluded.games",
        "Example Personal Game",
    ):
        assert personal_token not in byod_json

    byod_hw = ent.parse_enterprise_response(
        by_id["work-profile-byod-unexpected-hardware-identifiers"]["response"],
        _build_scope(
            fixture["base_scope"],
            by_id["work-profile-byod-unexpected-hardware-identifiers"],
        ),
    )
    byod_hw_json = json.dumps(byod_hw.to_dict())
    for leaked_id in (
        "EXAMPLE-BYOD-SERIAL-NEVER-RETAINED",
        "EXAMPLE-BYOD-IMEI-NEVER-RETAINED",
        "02:00:00:00:00:99",
    ):
        assert leaked_id not in byod_hw_json

    cope = ent.parse_enterprise_response(
        by_id["cope-work-and-personal-isolation"]["response"],
        _build_scope(fixture["base_scope"], by_id["cope-work-and-personal-isolation"]),
    )
    assert cope.excluded_personal_apps_count == 1
    assert cope.excluded_unverified_apps_count == 1
    cope_json = json.dumps(cope.to_dict())
    assert "com.example.personal.excluded.wallet" not in cope_json
    assert "com.example.unknown.ambiguous" not in cope_json


@pytest.mark.parametrize(
    ("entry", "expected_class"),
    [
        ({"packageName": "a", "applicationSource": "WORK_PROFILE"}, "managed"),
        ({"packageName": "a", "applicationSource": "FULLY_MANAGED"}, "managed"),
        ({"packageName": "a", "applicationSource": "DEDICATED_DEVICE"}, "managed"),
        ({"packageName": "a", "applicationSource": "MANAGED_PLAY"}, "managed"),
        ({"packageName": "a", "applicationSource": "ENTERPRISE_MANAGED"}, "managed"),
        ({"packageName": "a", "applicationSource": "PERSONAL"}, "personal"),
        ({"packageName": "a", "applicationSource": "UNMANAGED"}, "personal"),
        ({"packageName": "a", "applicationSource": "WORK_PROFILE", "profileScope": "personal"}, "personal"),
        ({"packageName": "a", "applicationSource": "WORK_PROFILE", "isPersonalProfile": True}, "personal"),
        ({"packageName": "a", "applicationSource": "WORK_PROFILE", "isWorkProfile": False}, "personal"),
        ({"packageName": "a", "applicationSource": "WORK_PROFILE", "managed": False}, "personal"),
        ({"packageName": "a"}, "unverified"),
        ({"packageName": "a", "applicationSource": "WORK_PROFILE", "profileScope": "other"}, "unverified"),
        ("not-a-dict", "unverified"),
    ],
)
def test_classify_application_entry_rules(entry: Any, expected_class: str) -> None:
    assert policy.classify_application_entry(entry) == expected_class


def test_retired_enrollment_clears_active_state_and_handles_mixed_list() -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    retired = ent.parse_enterprise_response(
        by_id["retired-enrollment-deleted"]["response"],
        _build_scope(fixture["base_scope"], by_id["retired-enrollment-deleted"]),
    )
    assert retired.status == ent.STATUS_RETIRED
    assert retired.managed_applications == ()
    assert retired.policy_capabilities == {}
    assert "com.example.stale.workapp" not in json.dumps(retired.to_dict())
    assert ent.catalog_projection(retired) == {
        "hardware_catalog": [],
        "software_catalog": {"operating_systems": [], "managed_applications": []},
    }

    # Mixed active + retired devices in a single list response
    mixed_scope = ent.EnterpriseQueryScope(
        operation="enterprises.devices.list",
        **fixture["base_scope"],
    )
    mixed_resp = {
        "devices": [
            by_id["fully-managed-device-get"]["response"],
            by_id["retired-enrollment-deleted"]["response"],
        ]
    }
    mixed = ent.parse_enterprise_response(mixed_resp, mixed_scope)
    assert mixed.status == ent.STATUS_PARTIAL
    assert ent.REASON_RETIRED_PRESENT in mixed.partial_reasons
    assert len(mixed.managed_device_refs) == 2
    assert mixed.managed_device_refs[0]["enrollment_status"] == "active"
    assert mixed.managed_device_refs[1]["enrollment_status"] == "retired"
    assert "com.example.stale.workapp" not in json.dumps(mixed.to_dict())
    proj = ent.catalog_projection(mixed)
    assert len(proj["hardware_catalog"]) == 1


@pytest.mark.parametrize(
    "operation",
    [
        "enterprises.devices.patch",
        "enterprises.devices.delete",
        "enterprises.devices.issueCommand",
        "enterprises.policies.patch",
        "enterprises.policies.delete",
        "enterprises.enrollmentTokens.create",
        "wipe",
        "lock",
        "reboot",
        "start_workload",
        "",
        None,
        123,
    ],
)
def test_non_readonly_and_control_operations_are_refused(operation: Any) -> None:
    assert policy.classify_operation(operation) == "refused"
    if isinstance(operation, str) and operation:
        scope = ent.EnterpriseQueryScope(
            operation=operation,
            **FIXTURE_DOC["base_scope"],
        )
        rec = ent.parse_enterprise_response({"devices": []}, scope)
        assert rec.status == ent.STATUS_UNSUPPORTED
        assert rec.partial_reasons == (ent.REASON_WRITE_OR_CONTROL,)
        assert rec.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    ("operation", "scopes", "expected_reason"),
    [
        ("enterprises.devices.list", (), ent.REASON_INSUFFICIENT_SCOPE),
        ("enterprises.devices.list", ("https://www.googleapis.com/auth/userinfo.email",), ent.REASON_INSUFFICIENT_SCOPE),
        ("enterprises.devices.get", ("androidmanagement.policies.readonly",), ent.REASON_INSUFFICIENT_SCOPE),
        ("enterprises.policies.get", ("androidmanagement.devices.readonly",), ent.REASON_INSUFFICIENT_SCOPE),
        ("enterprises.devices.list", ("https://www.googleapis.com/auth/androidmanagement",), ent.REASON_WRITE_SCOPE_DISALLOWED),
        ("enterprises.devices.get", ("androidmanagement.write",), ent.REASON_WRITE_SCOPE_DISALLOWED),
        ("enterprises.policies.get", ("androidmanagement.readonly", "androidmanagement"), ent.REASON_WRITE_SCOPE_DISALLOWED),
    ],
)
def test_insufficient_and_write_admin_scopes_fail_closed(
    operation: str, scopes: tuple[str, ...], expected_reason: str
) -> None:
    scope_dict = {**FIXTURE_DOC["base_scope"], "granted_scopes": list(scopes)}
    scope = ent.EnterpriseQueryScope(operation=operation, **scope_dict)
    rec = ent.parse_enterprise_response(
        {"devices": [{"name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-DEV-9", "state": "ACTIVE"}]},
        scope,
    )
    assert rec.status == ent.STATUS_DENIED
    assert rec.partial_reasons == (expected_reason,)
    assert rec.managed_device_refs == ()
    assert rec.policy_capabilities == {}
    assert rec.managed_applications == ()


def test_api_401_and_generic_api_error_fail_closed() -> None:
    scope = ent.EnterpriseQueryScope(
        operation="enterprises.devices.get",
        **FIXTURE_DOC["base_scope"],
    )
    rec_401 = ent.parse_enterprise_response(
        {"error": {"code": 401, "status": "UNAUTHENTICATED", "message": "Token expired"}},
        scope,
    )
    assert rec_401.status == ent.STATUS_DENIED
    assert rec_401.partial_reasons == (ent.REASON_INSUFFICIENT_SCOPE,)
    assert rec_401.errors == ({"code": 401, "status": "UNAUTHENTICATED", "message": "Token expired"},)

    rec_503 = ent.parse_enterprise_response(
        {"error": {"code": 503, "status": "UNAVAILABLE", "message": "Backend unavailable"}},
        scope,
    )
    assert rec_503.status == ent.STATUS_DENIED
    assert rec_503.partial_reasons == (ent.REASON_API_ERROR,)


def test_catalog_projection_rejects_all_unit_identifiers() -> None:
    fixture = ent.load_fixture(FIXTURE_PATH)
    forbidden_tokens = (
        "EXAMPLE-SERIAL-0001",
        "EXAMPLE-IMEI-0001",
        "02:00:00:00:00:11",
        "EXAMPLE-ESID-0004",
        "EXAMPLE-ENT-0001",
        "EXAMPLE-DEV-0001",
        "EXAMPLE-USER-0001",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "22222222-2222-4222-8222-222222222222",
        "com.example.personal.excluded.social",
        "com.example.personal.excluded.games",
        "com.example.personal.excluded.wallet",
        "com.example.stale.workapp",
    )
    for case in fixture["cases"]:
        scope = _build_scope(fixture["base_scope"], case)
        record = ent.parse_enterprise_response(case["response"], scope)
        projection = ent.catalog_projection(record)
        serialized = json.dumps(projection)
        for token in forbidden_tokens:
            assert token not in serialized, (case["id"], token)

    for leaf in (
        "serialNumber",
        "imei",
        "meid",
        "wifiMacAddress",
        "bluetoothMacAddress",
        "enterpriseSpecificId",
        "name",
        "userName",
        "tenant_id",
        "enterprise_id",
        "device_id",
        "unregisteredField",
    ):
        assert policy.catalog_admission(f"record.{leaf}") == "user_data_only", leaf

    for leaf in ("brand", "manufacturer", "model", "hardware", "androidVersion", "packageName", "versionName"):
        assert policy.catalog_admission(f"record.{leaf}") == "catalog_safe", leaf

    with pytest.raises(ValueError):
        policy.catalog_admission("")


def test_boundary_limits_and_malformed_payloads() -> None:
    scope_list = ent.EnterpriseQueryScope(
        operation="enterprises.devices.list",
        **FIXTURE_DOC["base_scope"],
    )
    assert ent.parse_enterprise_response("not-an-object", scope_list).status == ent.STATUS_MALFORMED

    # Non-dict device item in list
    bad_item = ent.parse_enterprise_response({"devices": ["bad"]}, scope_list)
    assert bad_item.status == ent.STATUS_MALFORMED
    assert bad_item.partial_reasons == ("device_item_not_an_object[0]",)

    # Device count limit truncation
    many_devices = [
        {"name": f"enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-D-{i}", "state": "ACTIVE"}
        for i in range(policy.MAX_DEVICES_PER_PAGE + 5)
    ]
    bounded_devices = ent.parse_enterprise_response({"devices": many_devices}, scope_list)
    assert bounded_devices.status == ent.STATUS_PARTIAL
    assert ent.REASON_DEVICE_LIMIT in bounded_devices.partial_reasons
    assert len(bounded_devices.managed_device_refs) == policy.MAX_DEVICES_PER_PAGE

    # Application count limit & invalid application item
    scope_get = ent.EnterpriseQueryScope(
        operation="enterprises.devices.get",
        **FIXTURE_DOC["base_scope"],
    )
    bad_apps_type = ent.parse_enterprise_response(
        {"name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-D-1", "state": "ACTIVE", "applicationReports": "bad"},
        scope_get,
    )
    assert bad_apps_type.status == ent.STATUS_MALFORMED
    assert bad_apps_type.partial_reasons == (ent.REASON_INVALID_APPS,)

    bad_app_item = ent.parse_enterprise_response(
        {"name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-D-1", "state": "ACTIVE", "applicationReports": [42]},
        scope_get,
    )
    assert bad_app_item.status == ent.STATUS_MALFORMED
    assert bad_app_item.partial_reasons == ("application_item_not_an_object[0]",)

    many_apps = [
        {
            "packageName": f"com.example.app{i}",
            "displayName": f"App {i}",
            "applicationSource": "FULLY_MANAGED",
        }
        for i in range(policy.MAX_APPLICATIONS_PER_DEVICE + 3)
    ]
    bounded_apps = ent.parse_enterprise_response(
        {
            "name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-D-1",
            "state": "ACTIVE",
            "applicationReports": many_apps,
        },
        scope_get,
    )
    assert bounded_apps.status == ent.STATUS_PARTIAL
    assert ent.REASON_APP_LIMIT in bounded_apps.partial_reasons
    assert len(bounded_apps.managed_applications) == policy.MAX_APPLICATIONS_PER_DEVICE

    # Missing policy payload on policies.get
    scope_pol = ent.EnterpriseQueryScope(
        operation="enterprises.policies.get",
        **FIXTURE_DOC["base_scope"],
    )
    missing_pol = ent.parse_enterprise_response({}, scope_pol)
    assert missing_pol.status == ent.STATUS_MALFORMED
    assert missing_pol.partial_reasons == (ent.REASON_MISSING_POLICY,)


@pytest.mark.parametrize(
    ("override", "expected_error"),
    [
        ({"tenant_id": "NOT-A-UUID"}, "tenant_id"),
        ({"device_id": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}, "device_id"),
        ({"enterprise_id": "   "}, "enterprise_id"),
        ({"enrollment_mode": "invalid_mode"}, "enrollment_mode"),
        ({"operation": ""}, "operation"),
        ({"granted_scopes": "androidmanagement.readonly"}, "granted_scopes"),
        ({"granted_scopes": [123]}, "granted_scopes"),
        ({"queried_at": "2026-12-06T00:00:00"}, "queried_at"),
        ({"queried_at": "2026-13-45T00:00:00Z"}, "queried_at"),
        ({"redact_page_tokens": "yes"}, "redact_page_tokens"),
    ],
)
def test_invalid_query_scope_fails_closed(override: dict[str, Any], expected_error: str) -> None:
    data = {**FIXTURE_DOC["base_scope"], "operation": "enterprises.devices.list", **override}
    with pytest.raises(ent.EnterpriseContractError, match=expected_error):
        ent.EnterpriseQueryScope(**data)


@pytest.mark.parametrize(
    ("kwargs", "expected_error"),
    [
        ({"page_index": -1, "page_size": 10}, "page_index"),
        ({"page_index": True, "page_size": 10}, "page_index"),
        ({"page_index": 0, "page_size": 0}, "page_size"),
        ({"page_index": 0, "page_size": 501}, "page_size"),
        ({"page_index": 0, "page_size": 10, "total": -1}, "total"),
        ({"page_index": 0, "page_size": 10, "next_token": ""}, "next_token"),
        ({"page_index": 0, "page_size": 10, "token_redacted": "no"}, "token_redacted"),
    ],
)
def test_invalid_pagination_fails_closed(kwargs: dict[str, Any], expected_error: str) -> None:
    with pytest.raises(ent.EnterpriseContractError, match=expected_error):
        ent.EnterprisePagination(**kwargs)


def test_invalid_fixture_mutations_fail_closed() -> None:
    base = copy.deepcopy(FIXTURE_DOC)

    non_synthetic = copy.deepcopy(base)
    non_synthetic["synthetic"] = False
    with pytest.raises(ent.EnterpriseContractError, match="synthetic"):
        ent.validate_fixture(non_synthetic)

    bad_pin = copy.deepcopy(base)
    bad_pin["android_enterprise"]["read_at"] = "1999-01-01"
    with pytest.raises(ent.EnterpriseContractError, match="read_at"):
        ent.validate_fixture(bad_pin)

    dup_id = copy.deepcopy(base)
    dup_id["cases"][1]["id"] = dup_id["cases"][0]["id"]
    with pytest.raises(ent.EnterpriseContractError, match="duplicated"):
        ent.validate_fixture(dup_id)

    bad_case_id = copy.deepcopy(base)
    bad_case_id["cases"][0]["id"] = "Not_Kebab"
    with pytest.raises(ent.EnterpriseContractError, match="kebab-case"):
        ent.validate_fixture(bad_case_id)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "retired-enrollment"]
    with pytest.raises(ent.EnterpriseContractError, match="required replay categories"):
        ent.validate_fixture(missing_tag)
