"""Contract tests for synthetic acceptance evidence of project-fields (UAD-E00-WP05-T02, #159).

Covers UAD-E00-WP05-T02 (#159), UAD-E00-WP05-T02-ST01 (#197), and parent
contract UAD-E00-WP05-T01 (#158 / docs/planning/e00/project-fields.md):
- Fixture structure: preconditions/input, expected, observed, and failure_state
  recorded separately; zero telemetry, zero credentials, zero live calls.
- Typed fields (Status, Epic, Phase, Owner, Dependency metadata) with stable
  option keys and fixed-type enforcement (single_select vs text).
- Refusals on duplicate field name, option key collision, invalid field type,
  and field-value type mismatches.
- Three view filters (board, roadmap, blocked) evaluated offline against
  synthetic items without assuming ProjectV2 API filter/sort mutation support.
- Unknown view mutation and unsupported API/permission boundaries staying
  manual; known view mutation staying out of scope (read-only contract).

Standard library only (Python 3.12+); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "project-fields.json"
PARENT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "project-fields.md"
PARENT_TEST_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_project_fields.py"

PHASE_ORDER = {
    "planning": 0,
    "execution": 1,
    "review": 2,
    "delivered": 3,
}


def _load_parent_module():
    spec = importlib.util.spec_from_file_location(
        "e00_project_fields_parent_contract",
        PARENT_TEST_MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict, case_id: str) -> dict:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"Missing fixture case: {case_id}")


def _validate_field_value(registrar, field_name: str, value: object) -> str | None:
    """Validate an assignment against the fixed declared field type."""
    spec = registrar.fields[field_name]
    field_type = spec["type"]
    if field_type == "text":
        if not isinstance(value, str):
            return "type_mismatch"
        return None
    if field_type == "single_select":
        if not isinstance(value, str):
            return "type_mismatch"
        if value not in spec["option_keys"]:
            return "unknown_option_key"
        return None
    return "invalid_field_type"


def _apply_view_filter(view: dict, items: list[dict]) -> list[dict]:
    """Evaluate a view filter specification against synthetic items offline."""
    filt = view["filter"]
    field_name = filt["field"]
    op = filt["operator"]
    target = filt["value"]
    if op == "!=":
        matched = [item for item in items if item.get(field_name) != target]
    elif op == "==":
        matched = [item for item in items if item.get(field_name) == target]
    else:
        raise ValueError(f"Unsupported filter operator: {op}")

    if "sort_by" in view and view["sort_by"] == "Phase":
        matched = sorted(matched, key=lambda item: PHASE_ORDER[item["Phase"]])
    return matched


def _evaluate_unsupported_view_mutation(
    fixture: dict,
    view_name: str,
    requested_action: str,
) -> dict:
    """Simulate read-only / unsupported API view filter mutation boundary."""
    unsupported = {
        entry["id"]: entry for entry in fixture["unsupported_platforms_and_permissions"]
    }
    if requested_action == "apply_filter_via_api":
        entry = unsupported["github_projectv2_view_filter_mutation_api"]
        return {
            "view_name": view_name,
            "disposition": entry["fallback_disposition"],
            "api_mutation_issued": False,
            "unsupported_condition": entry["id"],
        }
    raise ValueError(f"Unexpected action: {requested_action}")


# ----------------------------------------------------------------- metadata & hygiene


def test_fixture_exists_and_enforces_synthetic_offline_boundaries() -> None:
    assert FIXTURE_PATH.is_file()
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "project-fields.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations_allowed"] is False
    assert fixture["no_device_or_user_telemetry"] is True
    assert fixture["no_credentials"] is True
    assert fixture["read_only_contract"] is True

    rendered = json.dumps(fixture)
    for forbidden in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "token"):
        assert forbidden not in rendered, forbidden


def test_every_case_records_preconditions_input_expected_and_observed_separately() -> None:
    fixture = _load_fixture()
    expected_case_ids = {
        "FIELD-001-TYPES-CORRECT",
        "FIELD-002-DUPLICATE-FIELD-NAME-REFUSED",
        "FIELD-003-OPTION-COLLISION-REFUSED",
        "VIEW-001-THREE-VIEW-FILTERS-CORRECT",
        "VIEW-002-UNKNOWN-VIEW-MUTATION-MANUAL",
        "MAPPING-001-EVERY-FIELD-AND-VIEW-MAPPED",
        "FIELD-004-INVALID-FIELD-TYPE-REFUSED",
        "FIELD-005-TYPE-VALUE-MISMATCH-REFUSED",
        "VIEW-003-UNSUPPORTED-API-OR-PERMISSION-MANUAL",
        "VIEW-004-KNOWN-VIEW-MUTATION-OUT-OF-SCOPE",
    }
    actual_case_ids = {case["case_id"] for case in fixture["cases"]}
    assert expected_case_ids <= actual_case_ids

    for case in fixture["cases"]:
        assert case["kind"] in {"positive", "negative", "boundary"}, case["case_id"]
        assert isinstance(case.get("preconditions"), dict) and case["preconditions"], case["case_id"]
        assert isinstance(case.get("input"), dict) and case["input"], case["case_id"]
        assert isinstance(case.get("expected"), dict) and case["expected"], case["case_id"]
        assert isinstance(case.get("observed"), dict) and case["observed"], case["case_id"]
        assert case["expected"] is not case["observed"]
        if case["kind"] in {"negative", "boundary"}:
            assert isinstance(case.get("failure_state"), dict) and case["failure_state"], case["case_id"]
            assert case["failure_state"]["refused"] is True


# ----------------------------------------------------------------- field registration & refusals


def test_positive_field_types_and_option_keys_match_parent_contract() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FIELD-001-TYPES-CORRECT")
    registrar = PARENT._build_registrar(fixture)

    assert len(registrar.fields) == case["observed"]["registered_field_count"] == 5
    assert registrar.type_of("Status") == case["expected"]["status_type"] == case["observed"]["status_type"]
    assert registrar.type_of("Epic") == case["expected"]["epic_type"] == case["observed"]["epic_type"]
    assert registrar.type_of("Phase") == case["expected"]["phase_type"] == case["observed"]["phase_type"]
    assert registrar.type_of("Owner") == case["expected"]["owner_type"] == case["observed"]["owner_type"]
    assert (
        registrar.type_of("Dependency metadata")
        == case["expected"]["dependency_type"]
        == case["observed"]["dependency_type"]
    )
    assert registrar.fields["Status"]["option_keys"] == [
        "status::todo",
        "status::ready",
        "status::in_progress",
        "status::blocked",
        "status::done",
    ]
    assert registrar.fields["Owner"]["option_keys"] == []
    assert registrar.fields["Dependency metadata"]["option_keys"] == []


@pytest.mark.parametrize(
    "case_id",
    [
        "FIELD-002-DUPLICATE-FIELD-NAME-REFUSED",
        "FIELD-003-OPTION-COLLISION-REFUSED",
        "FIELD-004-INVALID-FIELD-TYPE-REFUSED",
    ],
)
def test_negative_field_registrar_cases_refused_without_state_mutation(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    registrar = PARENT._build_registrar(fixture)
    before_fields = dict(registrar.fields)
    inp = case["input"]

    with pytest.raises(PARENT.FieldRegistrarError) as exc_info:
        registrar.register(inp["name"], inp["type"], inp["option_keys"])

    assert exc_info.value.disposition == case["expected"]["disposition"]
    assert exc_info.value.disposition == case["observed"]["disposition"]
    assert exc_info.value.disposition == case["failure_state"]["reason"]
    assert registrar.fields == before_fields
    assert len(registrar.fields) == case["observed"]["registered_field_count"] == 5


def test_boundary_fixed_field_type_value_mismatch_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FIELD-005-TYPE-VALUE-MISMATCH-REFUSED")
    registrar = PARENT._build_registrar(fixture)

    reasons = [
        _validate_field_value(registrar, item["field"], item["value"])
        for item in case["input"]["assignments"]
    ]
    assert reasons == case["expected"]["dispositions"]
    assert reasons == case["observed"]["dispositions"]
    assert reasons == case["failure_state"]["reasons"]

    # Positive sanity check on the same validator with valid synthetic values.
    assert _validate_field_value(registrar, "Owner", "synthetic-owner-placeholder") is None
    assert _validate_field_value(registrar, "Status", "status::ready") is None


# ----------------------------------------------------------------- view filters & manual boundaries


def test_three_view_filters_evaluate_correctly_on_synthetic_items() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VIEW-001-THREE-VIEW-FILTERS-CORRECT")
    views_by_name = {view["name"]: view for view in fixture["views"]}
    items = case["input"]["synthetic_items"]

    assert list(views_by_name) == case["expected"]["view_names"] == case["observed"]["view_names"]

    board_matched = _apply_view_filter(views_by_name["board"], items)
    roadmap_matched = _apply_view_filter(views_by_name["roadmap"], items)
    blocked_matched = _apply_view_filter(views_by_name["blocked"], items)

    assert [item["item_id"] for item in board_matched] == case["observed"]["board_matched_item_ids"]
    assert views_by_name["board"]["group_by"] == case["observed"]["board_group_by"]
    assert [item["item_id"] for item in roadmap_matched] == case["observed"]["roadmap_matched_item_ids"]
    assert views_by_name["roadmap"]["sort_by"] == case["observed"]["roadmap_sort_by"]
    assert [item["item_id"] for item in blocked_matched] == case["observed"]["blocked_matched_item_ids"]


def test_unknown_view_mutation_remains_manual() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VIEW-002-UNKNOWN-VIEW-MUTATION-MANUAL")
    views = PARENT.ViewRegistrar()
    for view in fixture["views"]:
        views.register(view["name"], view)
    before_names = set(views.known_views)

    dispositions = {
        name: views.mutate(name) for name in case["input"]["unknown_view_names"]
    }
    assert all(d == case["expected"]["disposition"] for d in dispositions.values())
    assert dispositions == case["observed"]["dispositions"]
    assert set(views.known_views) == before_names
    assert case["failure_state"]["silently_created"] is False
    assert case["failure_state"]["silently_dropped"] is False
    assert case["failure_state"]["requires_documented_human_setup"] is True


def test_unsupported_api_and_permission_boundary_stays_manual() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VIEW-003-UNSUPPORTED-API-OR-PERMISSION-MANUAL")
    result = _evaluate_unsupported_view_mutation(
        fixture,
        case["input"]["view_name"],
        case["input"]["requested_action"],
    )

    assert result["disposition"] == case["expected"]["disposition"] == case["observed"]["disposition"]
    assert result["api_mutation_issued"] is case["expected"]["api_mutation_issued"] is False
    assert result["unsupported_condition"] == case["observed"]["unsupported_condition"]
    assert case["failure_state"]["unsupported_platform_or_permission"] is True
    assert case["failure_state"]["requires_documented_human_setup"] is True


def test_known_view_mutation_refused_as_out_of_scope_read_only() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VIEW-004-KNOWN-VIEW-MUTATION-OUT-OF-SCOPE")
    views = PARENT.ViewRegistrar()
    for view in fixture["views"]:
        views.register(view["name"], view)

    with pytest.raises(AssertionError, match="out of scope") as exc_info:
        views.mutate(case["input"]["view_name"])

    assert case["failure_state"]["reason"] in str(exc_info.value)
    assert case["expected"]["accepted"] is False
    assert case["observed"]["error_class"] == "AssertionError"


def test_every_field_and_view_maps_to_graphql_or_documented_human_setup() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "MAPPING-001-EVERY-FIELD-AND-VIEW-MAPPED")
    doc = PARENT_DOC_PATH.read_text(encoding="utf-8")
    fields_block = doc.split("<!-- BEGIN fields -->", 1)[1].split("<!-- END fields -->", 1)[0]
    views_block = doc.split("<!-- BEGIN views -->", 1)[1].split("<!-- END views -->", 1)[0]

    assert len(fixture["fields"]) == case["observed"]["mapped_field_count"] == 5
    assert len(fixture["views"]) == case["observed"]["mapped_view_count"] == 3
    for field_entry in fixture["fields"]:
        assert field_entry["name"] in fields_block
    for view_entry in fixture["views"]:
        assert view_entry["name"] in views_block
    for marker in case["observed"]["graphql_and_setup_markers"]:
        assert marker in fields_block + views_block
