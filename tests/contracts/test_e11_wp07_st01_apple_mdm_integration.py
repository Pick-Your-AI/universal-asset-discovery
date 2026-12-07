"""Contract verification for UAD-E11-WP07-T01-ST01 (#799) offline Apple MDM fixtures.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Exercises every scenario and negative control in
``tests/fixtures/uad/e11/apple/mdm/`` against the parent T01 module at
``collectors/apple/mdm/``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MDM_DIR = ROOT / "collectors" / "apple" / "mdm"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "mdm"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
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


policy = _load_module("apple_mdm_policy", MDM_DIR / "apple_mdm_policy.py")
mdm = _load_module("apple_mdm", MDM_DIR / "apple_mdm.py")

EXPECTED_ATTRS = {
    "status": lambda record: record.status,
    "partial_reasons": lambda record: list(record.partial_reasons),
    "enrollment_identifiers": lambda record: dict(record.enrollment_identifiers),
    "device_information": lambda record: dict(record.device_information),
    "installed_applications": lambda record: [
        dict(app) for app in record.installed_applications
    ],
    "security_info": lambda record: dict(record.security_info),
    "redacted_fields": lambda record: list(record.redacted_fields),
    "user_data_fields": lambda record: list(record.user_data_fields),
}


def _load_raw_fixtures() -> dict[str, Any]:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _load_negative_controls() -> dict[str, Any]:
    return json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = mdm.Pagination(**merged["pagination"])
    return mdm.QueryScope(command=case["command"], **merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_apple_mdm":
        mutated["apple_mdm"][mutation["key"]] = mutation["value"]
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
    elif op == "set_case_scope":
        mutated["cases"][mutation["index"]]["scope"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [tag for tag in case["tags"] if tag != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


_FIXTURE_DOC = _load_raw_fixtures()
_NEGATIVE_CONTROLS = _load_negative_controls()


def test_fixtures_bundle_is_synthetic_pinned_and_complete() -> None:
    fixture = mdm.load_fixture(FIXTURES_PATH)
    assert fixture["synthetic"] is True
    assert _NEGATIVE_CONTROLS["synthetic"] is True
    assert (
        fixture["apple_mdm"]["documentation_root"]
        == policy.APPLE_MDM_DOCUMENTATION_ROOT
    )
    assert fixture["apple_mdm"]["read_at"] == policy.DOCUMENTATION_READ_AT
    assert set(fixture["apple_mdm"]["project_platforms"]) == policy.PROJECT_PLATFORMS
    assert fixture["apple_mdm"]["platform_matrix_status"] == "not-yet-verified"

    commands = {case["command"] for case in fixture["cases"]}
    assert set(policy.INVENTORY_COMMANDS) <= commands

    all_tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert mdm.REQUIRED_TAGS <= all_tags
    assert {"redacted", "malformed", "deferred", "supervised", "partial"} <= all_tags


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(case: dict[str, Any]) -> None:
    fixture = mdm.load_fixture(FIXTURES_PATH)
    scope = _build_scope(fixture["base_scope"], case)
    record = mdm.parse_inventory_response(case["response"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(record) == expected[attr_name], (case["id"], attr_name)

    dumped = record.to_dict()
    assert dumped["source"] == "apple_mdm"
    assert dumped["collection"] == "user_data"
    assert dumped["zero_device_control_commands"] is True
    assert dumped["source_record_id"].startswith(f"apple-mdm:{case['command']}:")
    assert record.source_record_id == mdm.parse_inventory_response(
        case["response"], scope
    ).source_record_id

    assert dumped["query_scope"] == scope.to_dict()
    if record.status in {"denied", "unsupported", "deferred", "malformed"}:
        assert record.device_information == {}
        assert record.installed_applications == ()
        assert record.security_info == {}
    if record.status == "unsupported":
        assert record.enrollment_identifiers == {}


def test_pagination_chain_preserves_tokens_and_terminal_empty_page() -> None:
    fixture = mdm.load_fixture(FIXTURES_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    page_0 = mdm.parse_inventory_response(
        by_id["supervised-installed-applications-page-0"]["response"],
        _build_scope(
            fixture["base_scope"], by_id["supervised-installed-applications-page-0"]
        ),
    )
    page_1 = mdm.parse_inventory_response(
        by_id["supervised-installed-applications-page-1"]["response"],
        _build_scope(
            fixture["base_scope"], by_id["supervised-installed-applications-page-1"]
        ),
    )
    page_last = mdm.parse_inventory_response(
        by_id["supervised-installed-applications-last-page"]["response"],
        _build_scope(
            fixture["base_scope"], by_id["supervised-installed-applications-last-page"]
        ),
    )

    assert page_0.scope.pagination.page_index == 0
    assert page_0.scope.pagination.next_token == "EXAMPLE-PAGE-TOKEN-1"
    assert len(page_0.installed_applications) == 2

    assert page_1.scope.pagination.page_index == 1
    assert page_1.scope.pagination.next_token == "EXAMPLE-PAGE-TOKEN-2"
    assert len(page_1.installed_applications) == 1

    assert page_last.scope.pagination.page_index == 2
    assert page_last.scope.pagination.next_token is None
    assert page_last.status == "complete"
    assert page_last.installed_applications == ()


def test_redaction_and_byod_privacy_boundaries() -> None:
    fixture = mdm.load_fixture(FIXTURES_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    sec = mdm.parse_inventory_response(
        by_id["supervised-security-info"]["response"],
        _build_scope(fixture["base_scope"], by_id["supervised-security-info"]),
    )
    assert "EXAMPLE-RECOVERY-KEY-VALUE-NEVER-RETAINED" not in json.dumps(sec.to_dict())

    byod_leak = mdm.parse_inventory_response(
        by_id["byod-unexpected-hardware-identifiers"]["response"],
        _build_scope(
            fixture["base_scope"], by_id["byod-unexpected-hardware-identifiers"]
        ),
    )
    for hw_field in policy.DEVICE_INFORMATION_USER_DATA:
        assert hw_field not in byod_leak.device_information
        assert hw_field in byod_leak.redacted_fields
    serialized_byod = json.dumps(byod_leak.to_dict())
    for leaked_value in (
        "EXAMPLE-SERIAL-BYOD-0001",
        "EXAMPLE-UDID-BYOD-0001",
        "EXAMPLE-IMEI-BYOD-0001",
        "EXAMPLE-MEID-BYOD-0001",
        "02:00:00:00:00:05",
    ):
        assert leaked_value not in serialized_byod

    err = mdm.parse_inventory_response(
        by_id["denied-error-chain"]["response"],
        _build_scope(fixture["base_scope"], by_id["denied-error-chain"]),
    )
    assert err.errors == (
        {
            "error_code": 9001,
            "error_domain": "EXAMPLE-MDM-ErrorDomain",
            "description": "Synthetic MDM query denied by device policy",
        },
    )


def test_catalog_projection_excludes_unit_identifiers() -> None:
    fixture = mdm.load_fixture(FIXTURES_PATH)
    forbidden = _NEGATIVE_CONTROLS["catalog_admission_controls"][
        "forbidden_in_catalog_projection"
    ]
    for case in fixture["cases"]:
        scope = _build_scope(fixture["base_scope"], case)
        record = mdm.parse_inventory_response(case["response"], scope)
        projection = mdm.catalog_projection(record)
        serialized = json.dumps(projection)
        for token in forbidden:
            assert token not in serialized, (case["id"], token)

    for field in _NEGATIVE_CONTROLS["catalog_admission_controls"][
        "user_data_only_fields"
    ]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in _NEGATIVE_CONTROLS["catalog_admission_controls"][
        "catalog_safe_fields"
    ]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {**_FIXTURE_DOC["base_scope"], **case["override"]}
    command = data.pop("command", "DeviceInformation")
    with pytest.raises(mdm.MdmContractError) as exc_info:
        if isinstance(data.get("pagination"), dict):
            data["pagination"] = mdm.Pagination(**data["pagination"])
        mdm.QueryScope(command=command, **data)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(_FIXTURE_DOC, case["mutation"])
    with pytest.raises(mdm.MdmContractError) as exc_info:
        mdm.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("command", _NEGATIVE_CONTROLS["refused_commands"])
def test_negative_control_device_control_command_refused(command: str) -> None:
    assert policy.classify_command(command) == "refused"
    if command:
        scope = mdm.QueryScope(command=command, **_FIXTURE_DOC["base_scope"])
        record = mdm.parse_inventory_response(
            {"Status": "Acknowledged", "UDID": "EXAMPLE-UDID-MACOS-0001"}, scope
        )
        assert record.status == "unsupported"
        assert record.partial_reasons == ("device_control_or_unknown_command",)
        assert record.enrollment_identifiers == {}
        assert record.to_dict()["zero_device_control_commands"] is True
