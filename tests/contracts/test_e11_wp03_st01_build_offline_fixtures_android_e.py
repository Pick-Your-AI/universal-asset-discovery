"""Offline contract tests for UAD-E11-WP03-T01-ST01 (#791).

Exercises the synthetic Android Enterprise fixture bundle at
``tests/fixtures/uad/e11/android/enterprise/`` (``fixtures.json``,
``expected-outputs.json``, and ``negative-controls.json``) against the parent
collector modules under ``collectors/android/enterprise/``.

Python 3.12+ standard library only (with pytest); 100% offline.
"""

from __future__ import annotations

import ast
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
ENTERPRISE_DIR = ROOT / "collectors" / "android" / "enterprise"
POLICY_PATH = ENTERPRISE_DIR / "e11_wp03_android_enterprise_policy.py"
IMPORTER_PATH = ENTERPRISE_DIR / "e11_wp03_android_enterprise.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-03-android-enterprise.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "enterprise"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUTS_PATH = FIXTURE_DIR / "expected-outputs.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"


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


policy = _load_module("uad_e11_wp03_st01_policy", POLICY_PATH)
ent = _load_module("uad_e11_wp03_st01_enterprise", IMPORTER_PATH)

_FIXTURE_DOC = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
_EXPECTED_DOC = json.loads(EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8"))
_NEGATIVE_DOC = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = ent.EnterprisePagination(**merged["pagination"])
    return ent.EnterpriseQueryScope(operation=case["operation"], **merged)


def _apply_fixture_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["android_enterprise"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation["value"]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [t for t in case["tags"] if t != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixture_bundle_layout_synthetic_markers_and_secret_hygiene() -> None:
    assert FIXTURE_DIR.is_dir(), FIXTURE_DIR
    assert FIXTURES_PATH.is_file(), FIXTURES_PATH
    assert EXPECTED_OUTPUTS_PATH.is_file(), EXPECTED_OUTPUTS_PATH
    assert NEGATIVE_CONTROLS_PATH.is_file(), NEGATIVE_CONTROLS_PATH
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    fixture = ent.load_fixture(FIXTURES_PATH)
    assert fixture["synthetic"] is True
    assert _EXPECTED_DOC["synthetic"] is True
    assert _EXPECTED_DOC["contains_real_pii_or_serials"] is False
    assert _NEGATIVE_DOC["synthetic"] is True
    assert _NEGATIVE_DOC["contains_real_pii_or_serials"] is False

    meta = fixture["android_enterprise"]
    assert meta["documentation_root"] == policy.ANDROID_ENTERPRISE_DOCUMENTATION_ROOT
    assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
    assert meta["pinned_platform"] == policy.PINNED_PLATFORM
    assert meta["project_platform"] == policy.PROJECT_PLATFORM
    assert meta["platform_matrix_status"] == "not-yet-verified"

    all_tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert ent.REQUIRED_TAGS <= all_tags
    assert {"fully-managed", "cope", "dedicated-device", "malformed", "partial", "redacted", "unverified-fields"} <= all_tags

    for path in (FIXTURES_PATH, EXPECTED_OUTPUTS_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw, path.name
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), path.name
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), path.name
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", raw), path.name


def test_modules_have_no_network_or_subprocess_imports_and_doc_aligns() -> None:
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

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "Android 15 (API level 35)" in doc_text
    assert policy.ANDROID_ENTERPRISE_DOCUMENTATION_ROOT in doc_text
    assert policy.ANDROID_MANAGEMENT_API_DOCS in doc_text


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(
    case: dict[str, Any], offline_guard: None
) -> None:
    fixture = ent.load_fixture(FIXTURES_PATH)
    scope = _build_scope(fixture["base_scope"], case)
    record = ent.parse_enterprise_response(case["response"], scope)
    dumped = record.to_dict()

    for key, expected_val in case["expected"].items():
        assert dumped[key] == expected_val, (case["id"], key)

    for key, inv_val in _EXPECTED_DOC["envelope_invariants"].items():
        assert dumped[key] == inv_val, (case["id"], key)

    assert dumped["source_record_id"].startswith(f"android-enterprise:{case['operation']}:")
    assert re.fullmatch(r"[0-9a-f]{64}", dumped["source_payload_sha256"])
    assert dumped["query_scope"] == scope.to_dict()

    replay = ent.parse_enterprise_response(case["response"], scope)
    assert replay.source_record_id == record.source_record_id
    assert replay.source_payload_sha256 == record.source_payload_sha256

    if record.status in {ent.STATUS_DENIED, ent.STATUS_UNSUPPORTED, ent.STATUS_MALFORMED}:
        assert record.managed_device_refs == ()
        assert record.policy_capabilities == {}
        assert record.managed_applications == ()


def test_redacted_pagination_replay_matches_expected_outputs(offline_guard: None) -> None:
    fixture = ent.load_fixture(FIXTURES_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}
    cfg = _EXPECTED_DOC["pagination_replay"]
    expected = cfg["expected"]

    pages = [
        (_build_scope(fixture["base_scope"], by_id[cid]), by_id[cid]["response"])
        for cid in cfg["case_ids"]
    ]
    summary = ent.replay_paginated_devices(pages)

    assert summary["page_count"] == expected["page_count"]
    assert len(summary["managed_device_refs"]) == expected["managed_device_count"]
    assert len(summary["managed_applications"]) == expected["managed_application_count"]
    assert summary["excluded_personal_apps_count"] == expected["excluded_personal_apps_count"]
    assert summary["excluded_unverified_apps_count"] == expected["excluded_unverified_apps_count"]
    assert summary["redacted_fields"] == expected["redacted_fields"]
    assert summary["terminal_next_token"] == expected["terminal_next_token"]

    p0, p1, p2 = summary["records"]
    assert p0.response_pagination is not None
    assert p0.response_pagination.token_redacted is True
    assert p0.response_pagination.next_token == expected["page_0_next_token"]
    assert p0.response_pagination.next_token == p1.scope.pagination.next_token

    assert p1.response_pagination is not None
    assert p1.response_pagination.token_redacted is True
    assert p1.response_pagination.next_token == expected["page_1_next_token"]

    assert p2.response_pagination is not None
    assert p2.response_pagination.next_token is None
    assert p2.status == expected["terminal_status"]
    assert p2.managed_device_refs == ()

    serialized = json.dumps([r.to_dict() for r in summary["records"]])
    for raw_token in cfg["forbidden_raw_tokens"]:
        assert raw_token not in serialized


def test_retired_enrollments_and_privacy_isolation(offline_guard: None) -> None:
    fixture = ent.load_fixture(FIXTURES_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}
    privacy = _NEGATIVE_DOC["privacy_and_scope_controls"]

    byod = ent.parse_enterprise_response(
        by_id["work-profile-byod-personal-apps-excluded"]["response"],
        _build_scope(fixture["base_scope"], by_id["work-profile-byod-personal-apps-excluded"]),
    )
    byod_json = json.dumps(byod.to_dict())
    for token in privacy["forbidden_personal_app_tokens"][:4]:
        assert token not in byod_json

    byod_hw = ent.parse_enterprise_response(
        by_id["work-profile-byod-unexpected-hardware-identifiers"]["response"],
        _build_scope(fixture["base_scope"], by_id["work-profile-byod-unexpected-hardware-identifiers"]),
    )
    byod_hw_json = json.dumps(byod_hw.to_dict())
    for token in privacy["forbidden_byod_hardware_tokens"]:
        assert token not in byod_hw_json

    cope = ent.parse_enterprise_response(
        by_id["cope-work-and-personal-isolation"]["response"],
        _build_scope(fixture["base_scope"], by_id["cope-work-and-personal-isolation"]),
    )
    cope_json = json.dumps(cope.to_dict())
    for token in privacy["forbidden_personal_app_tokens"][4:]:
        assert token not in cope_json

    retired = ent.parse_enterprise_response(
        by_id["retired-enrollment-deleted"]["response"],
        _build_scope(fixture["base_scope"], by_id["retired-enrollment-deleted"]),
    )
    assert retired.status == ent.STATUS_RETIRED
    assert retired.managed_applications == ()
    assert retired.policy_capabilities == {}
    retired_json = json.dumps(retired.to_dict())
    for token in privacy["forbidden_retired_app_tokens"]:
        assert token not in retired_json

    mixed = ent.parse_enterprise_response(
        by_id["retired-enrollment-mixed-list"]["response"],
        _build_scope(fixture["base_scope"], by_id["retired-enrollment-mixed-list"]),
    )
    assert mixed.status == ent.STATUS_PARTIAL
    assert ent.REASON_RETIRED_PRESENT in mixed.partial_reasons
    assert mixed.managed_device_refs[0]["enrollment_status"] == "active"
    assert mixed.managed_device_refs[1]["enrollment_status"] == "retired"
    mixed_json = json.dumps(mixed.to_dict())
    for token in privacy["forbidden_retired_app_tokens"]:
        assert token not in mixed_json


@pytest.mark.parametrize(
    ("case_id", "expected_projection"),
    list(_EXPECTED_DOC["catalog_projections"].items()),
    ids=list(_EXPECTED_DOC["catalog_projections"].keys()),
)
def test_expected_catalog_projections_match_and_isolate_user_data(
    case_id: str, expected_projection: dict[str, Any], offline_guard: None
) -> None:
    fixture = ent.load_fixture(FIXTURES_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}
    case = by_id[case_id]
    record = ent.parse_enterprise_response(
        case["response"], _build_scope(fixture["base_scope"], case)
    )
    projection = ent.catalog_projection(record)
    assert projection == expected_projection


def test_catalog_projection_rejects_all_forbidden_unit_tokens(offline_guard: None) -> None:
    fixture = ent.load_fixture(FIXTURES_PATH)
    controls = _NEGATIVE_DOC["catalog_admission_controls"]

    for case in fixture["cases"]:
        scope = _build_scope(fixture["base_scope"], case)
        record = ent.parse_enterprise_response(case["response"], scope)
        serialized = json.dumps(ent.catalog_projection(record))
        for token in controls["forbidden_in_catalog_projection"]:
            assert token not in serialized, (case["id"], token)

    for leaf in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{leaf}") == "user_data_only", leaf
    for leaf in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{leaf}") == "catalog_safe", leaf
    with pytest.raises(ValueError):
        policy.catalog_admission("")


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_DOC["invalid_scopes"],
    ids=[case["id"] for case in _NEGATIVE_DOC["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {**_FIXTURE_DOC["base_scope"], "operation": "enterprises.devices.list", **case["override"]}
    with pytest.raises(ent.EnterpriseContractError, match=case["expected_error"]):
        if isinstance(data.get("pagination"), dict):
            data["pagination"] = ent.EnterprisePagination(**data["pagination"])
        ent.EnterpriseQueryScope(**data)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_DOC["invalid_pagination_replays"],
    ids=[case["id"] for case in _NEGATIVE_DOC["invalid_pagination_replays"]],
)
def test_negative_control_invalid_pagination_replay_fails_closed(
    case: dict[str, Any], offline_guard: None
) -> None:
    by_id = {c["id"]: c for c in _FIXTURE_DOC["cases"]}
    kind = case["kind"]

    if kind == "empty":
        pages: list[Any] = []
    elif kind in {"non_contiguous", "wrong_operation"}:
        pages = [
            (_build_scope(_FIXTURE_DOC["base_scope"], by_id[cid]), by_id[cid]["response"])
            for cid in case["case_ids"]
        ]
    elif kind == "denied_page":
        denied_case = copy.deepcopy(by_id[case["case_ids"][0]])
        denied_case["scope"] = {
            **denied_case["scope"],
            "pagination": {"page_index": 0, "page_size": 2},
        }
        pages = [(_build_scope(_FIXTURE_DOC["base_scope"], denied_case), denied_case["response"])]
    elif kind == "missing_next_token":
        c0 = by_id["redacted-pagination-page-0"]
        c2 = by_id["redacted-pagination-last-page"]
        pages = [
            (_build_scope(_FIXTURE_DOC["base_scope"], c0), {"devices": []}),
            (_build_scope(_FIXTURE_DOC["base_scope"], c2), c2["response"]),
        ]
    elif kind == "dangling_next_token":
        c0 = by_id["redacted-pagination-page-0"]
        c1 = by_id["redacted-pagination-page-1"]
        pages = [
            (_build_scope(_FIXTURE_DOC["base_scope"], c0), c0["response"]),
            (
                _build_scope(_FIXTURE_DOC["base_scope"], c1),
                {"devices": [], "nextPageToken": "synthetic-dangling-token"},
            ),
        ]
    else:
        raise AssertionError(f"unknown invalid_pagination_replays kind: {kind!r}")

    with pytest.raises(ent.EnterpriseContractError, match=case["expected_error"]):
        ent.replay_paginated_devices(pages)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_DOC["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_DOC["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_mutation_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_fixture_mutation(_FIXTURE_DOC, case["mutation"])
    with pytest.raises(ent.EnterpriseContractError, match=case["expected_error"]):
        ent.validate_fixture(mutated)


@pytest.mark.parametrize("operation", _NEGATIVE_DOC["refused_operations"])
def test_negative_control_refused_operations(operation: str, offline_guard: None) -> None:
    assert policy.classify_operation(operation) == "refused"
    if operation:
        scope = ent.EnterpriseQueryScope(operation=operation, **_FIXTURE_DOC["base_scope"])
        rec = ent.parse_enterprise_response({"devices": []}, scope)
        assert rec.status == ent.STATUS_UNSUPPORTED
        assert rec.partial_reasons == (ent.REASON_WRITE_OR_CONTROL,)
        assert rec.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_DOC["malformed_responses"],
    ids=[case["id"] for case in _NEGATIVE_DOC["malformed_responses"]],
)
def test_negative_control_malformed_responses(
    case: dict[str, Any], offline_guard: None
) -> None:
    scope = ent.EnterpriseQueryScope(operation=case["operation"], **_FIXTURE_DOC["base_scope"])
    rec = ent.parse_enterprise_response(case["response"], scope)
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.managed_device_refs == ()
    assert rec.policy_capabilities == {}
    assert rec.managed_applications == ()


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_DOC["application_classifications"],
    ids=[f"app-class-{idx}" for idx in range(len(_NEGATIVE_DOC["application_classifications"]))],
)
def test_application_classification_rules(case: dict[str, Any]) -> None:
    assert policy.classify_application_entry(case["entry"]) == case["expected"]


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_DOC["invisible_and_denied_controls"],
    ids=[case["id"] for case in _NEGATIVE_DOC["invisible_and_denied_controls"]],
)
def test_negative_control_invisible_and_denied_stay_explicit(
    case: dict[str, Any], offline_guard: None
) -> None:
    scope_dict = {**_FIXTURE_DOC["base_scope"], **case["scope_override"]}
    scope = ent.EnterpriseQueryScope(operation=case["operation"], **scope_dict)
    rec = ent.parse_enterprise_response(case["response"], scope)
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.managed_device_refs == ()
    assert rec.policy_capabilities == {}
    assert rec.managed_applications == ()
    if "expected_api_error_status" in case:
        assert rec.errors[0]["status"] == case["expected_api_error_status"]


def test_boundary_truncation_limits(offline_guard: None) -> None:
    scope_list = ent.EnterpriseQueryScope(
        operation="enterprises.devices.list",
        **_FIXTURE_DOC["base_scope"],
    )
    many_devices = [
        {"name": f"enterprises/EXAMPLE-ENT-0001/devices/SYNTH-D-{i}", "state": "ACTIVE"}
        for i in range(policy.MAX_DEVICES_PER_PAGE + 5)
    ]
    bounded_devices = ent.parse_enterprise_response({"devices": many_devices}, scope_list)
    assert bounded_devices.status == ent.STATUS_PARTIAL
    assert ent.REASON_DEVICE_LIMIT in bounded_devices.partial_reasons
    assert len(bounded_devices.managed_device_refs) == policy.MAX_DEVICES_PER_PAGE

    scope_get = ent.EnterpriseQueryScope(
        operation="enterprises.devices.get",
        **_FIXTURE_DOC["base_scope"],
    )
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
            "name": "enterprises/EXAMPLE-ENT-0001/devices/SYNTH-D-1",
            "state": "ACTIVE",
            "applicationReports": many_apps,
        },
        scope_get,
    )
    assert bounded_apps.status == ent.STATUS_PARTIAL
    assert ent.REASON_APP_LIMIT in bounded_apps.partial_reasons
    assert len(bounded_apps.managed_applications) == policy.MAX_APPLICATIONS_PER_DEVICE
