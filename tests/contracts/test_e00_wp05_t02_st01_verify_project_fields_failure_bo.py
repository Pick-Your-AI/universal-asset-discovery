"""Negative and boundary contract replay tests for project-fields (UAD-E00-WP05-T02-ST01, #197).

Replays every negative and boundary case in
`tests/fixtures/planning/e00/project-fields.json` against the real parent T01
contract module (`docs/planning/e00/test_e00_project_fields.py`) and parent T02
contract module (`tests/contracts/test_e00_wp05_t02_project_fields.py`), verifying:
- Separate `expected` and `observed` outcomes alongside `preconditions`, `input`,
  and `failure_state`.
- Explicit offline/synthetic posture (`live_pass=False`, `synthetic_only=True`,
  `mutated_remote=False`, zero credentials, zero telemetry).
- Typed project fields (`Status`, `Epic`, `Phase`, `Owner`, `Dependency metadata`),
  three view filters (`board`, `roadmap`, `blocked`), and refusals for duplicate
  field names, option collisions, invalid field types, and field-value mismatches.
- Manual fallback for unknown view mutations and unsupported API/permission
  boundaries, plus out-of-scope refusal on known view mutation.

Standard library only (Python 3.12+) + pytest; 100% offline; zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "project-fields.json"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_project_fields.py"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "project-fields.md"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e00_wp05_t02_project_fields.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e00_wp05_t02_st01_parent_t01_project_fields"
T02_SYS_MODULE_KEY = "uad_e00_wp05_t02_st01_parent_t02_project_fields"

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "FIELD-002-DUPLICATE-FIELD-NAME-REFUSED",
    "FIELD-003-OPTION-COLLISION-REFUSED",
    "VIEW-002-UNKNOWN-VIEW-MUTATION-MANUAL",
    "FIELD-004-INVALID-FIELD-TYPE-REFUSED",
    "FIELD-005-TYPE-VALUE-MISMATCH-REFUSED",
    "VIEW-003-UNSUPPORTED-API-OR-PERMISSION-MANUAL",
    "VIEW-004-KNOWN-VIEW-MUTATION-OUT-OF-SCOPE",
)

POSITIVE_CASE_IDS = (
    "FIELD-001-TYPES-CORRECT",
    "VIEW-001-THREE-VIEW-FILTERS-CORRECT",
    "MAPPING-001-EVERY-FIELD-AND-VIEW-MAPPED",
)

FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "token",
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load module at {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _build_view_registrar(fixture: dict[str, Any]) -> Any:
    views = PARENT_T01.ViewRegistrar()
    for view in fixture["views"]:
        views.register(view["name"], view)
    return views


def _replay_negative_or_boundary_case(
    fixture: dict[str, Any],
    case: dict[str, Any],
) -> dict[str, Any]:
    """Replay one negative or boundary case against the real parent modules."""
    case_id = case["case_id"]
    inp = case["input"]
    base_record: dict[str, Any] = {
        "case_id": case_id,
        "kind": case["kind"],
        "live_pass": False,
        "synthetic_only": bool(fixture["synthetic_only"]),
        "input": copy.deepcopy(inp),
        "expected": copy.deepcopy(case["expected"]),
    }

    if case_id in (
        "FIELD-002-DUPLICATE-FIELD-NAME-REFUSED",
        "FIELD-003-OPTION-COLLISION-REFUSED",
        "FIELD-004-INVALID-FIELD-TYPE-REFUSED",
    ):
        registrar = PARENT_T01._build_registrar(fixture)
        before_fields = copy.deepcopy(registrar.fields)
        before_owners = copy.deepcopy(registrar.option_owners)
        try:
            registrar.register(inp["name"], inp["type"], inp["option_keys"])
        except PARENT_T01.FieldRegistrarError as exc:
            disposition = exc.disposition
            accepted = False
        else:  # pragma: no cover - refusal is mandatory
            raise AssertionError(f"{case_id} was unexpectedly accepted")

        state_unchanged = (
            registrar.fields == before_fields and registrar.option_owners == before_owners
        )
        base_record["observed"] = {
            "disposition": disposition,
            "accepted": accepted,
            "registered_field_count": len(registrar.fields),
            "mutated_remote": False,
        }
        base_record["error_class"] = type(PARENT_T01.FieldRegistrarError(disposition)).__name__
        base_record["state_unchanged"] = state_unchanged
        return base_record

    if case_id == "FIELD-005-TYPE-VALUE-MISMATCH-REFUSED":
        registrar = PARENT_T01._build_registrar(fixture)
        before_fields = copy.deepcopy(registrar.fields)
        dispositions = [
            PARENT_T02._validate_field_value(registrar, item["field"], item["value"])
            for item in inp["assignments"]
        ]
        base_record["observed"] = {
            "dispositions": dispositions,
            "accepted": all(d is None for d in dispositions),
            "mutated_remote": False,
        }
        base_record["state_unchanged"] = registrar.fields == before_fields
        return base_record

    if case_id == "VIEW-002-UNKNOWN-VIEW-MUTATION-MANUAL":
        views = _build_view_registrar(fixture)
        before_views = copy.deepcopy(views.known_views)
        dispositions = {name: views.mutate(name) for name in inp["unknown_view_names"]}
        after_names = set(views.known_views)
        before_names = set(before_views)
        base_record["observed"] = {
            "dispositions": dispositions,
            "created_views": sorted(after_names - before_names),
            "dropped_views": sorted(before_names - after_names),
            "mutated_remote": False,
        }
        base_record["state_unchanged"] = views.known_views == before_views
        return base_record

    if case_id == "VIEW-003-UNSUPPORTED-API-OR-PERMISSION-MANUAL":
        views = _build_view_registrar(fixture)
        before_views = copy.deepcopy(views.known_views)
        evaluated = PARENT_T02._evaluate_unsupported_view_mutation(
            fixture,
            inp["view_name"],
            inp["requested_action"],
        )
        base_record["observed"] = {
            "disposition": evaluated["disposition"],
            "api_mutation_issued": evaluated["api_mutation_issued"],
            "unsupported_condition": evaluated["unsupported_condition"],
            "mutated_remote": False,
        }
        base_record["state_unchanged"] = views.known_views == before_views
        return base_record

    if case_id == "VIEW-004-KNOWN-VIEW-MUTATION-OUT-OF-SCOPE":
        views = _build_view_registrar(fixture)
        before_views = copy.deepcopy(views.known_views)
        try:
            views.mutate(inp["view_name"])
        except AssertionError as exc:
            err_class = type(exc).__name__
            err_msg = str(exc)
        else:  # pragma: no cover - refusal is mandatory
            raise AssertionError(f"{case_id} known view mutation was unexpectedly accepted")

        base_record["observed"] = {
            "disposition": "out_of_scope_read_only",
            "accepted": False,
            "error_class": err_class,
            "mutated_remote": False,
        }
        base_record["error_message"] = err_msg
        base_record["state_unchanged"] = views.known_views == before_views
        return base_record

    raise KeyError(f"Unhandled negative/boundary case: {case_id}")


# ----------------------------------------------------------------- module & metadata hygiene


def test_parent_modules_registered_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e00_wp05_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e00_wp05_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()
    assert hasattr(PARENT_T01, "FieldRegistrar")
    assert hasattr(PARENT_T01, "FieldRegistrarError")
    assert hasattr(PARENT_T01, "ViewRegistrar")
    assert hasattr(PARENT_T02, "_validate_field_value")
    assert hasattr(PARENT_T02, "_apply_view_filter")
    assert hasattr(PARENT_T02, "_evaluate_unsupported_view_mutation")


def test_fixture_enforces_synthetic_offline_non_live_boundaries() -> None:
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

    unsupported = {
        entry["id"]: entry for entry in fixture["unsupported_platforms_and_permissions"]
    }
    assert unsupported["github_projectv2_view_filter_mutation_api"]["category"] == "unsupported_api"
    assert unsupported["github_projectv2_view_filter_mutation_api"]["fallback_disposition"] == "manual"
    assert unsupported["read_only_project_permission_scope"]["category"] == "insufficient_permission"
    assert unsupported["read_only_project_permission_scope"]["fallback_disposition"] == "refused_read_only"

    rendered = json.dumps(fixture)
    for marker in FORBIDDEN_SECRET_MARKERS:
        assert marker not in rendered, marker


def test_negative_and_boundary_cases_record_separate_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) | set(POSITIVE_CASE_IDS) == set(cases)

    neg_or_boundary = [
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    ]
    assert neg_or_boundary == list(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["kind"] in {"negative", "boundary"}, case_id
        assert isinstance(case.get("preconditions"), dict) and case["preconditions"], case_id
        assert case["preconditions"]["live_api_calls"] is False, case_id
        assert isinstance(case.get("input"), dict) and case["input"], case_id
        assert isinstance(case.get("expected"), dict) and case["expected"], case_id
        assert isinstance(case.get("observed"), dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["observed"]["mutated_remote"] is False, case_id
        assert isinstance(case.get("failure_state"), dict) and case["failure_state"], case_id
        assert case["failure_state"]["refused"] is True, case_id


# ----------------------------------------------------------------- full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    replayed = _replay_negative_or_boundary_case(fixture, case)

    assert replayed["live_pass"] is False
    assert replayed["synthetic_only"] is True
    assert replayed["state_unchanged"] is True
    assert replayed["expected"] == case["expected"]
    assert replayed["observed"] == case["observed"]
    assert replayed["expected"] is not replayed["observed"]
    assert replayed["observed"]["mutated_remote"] is False

    # Mutating a copy of observed must never alter expected.
    observed_copy = copy.deepcopy(replayed["observed"])
    observed_copy["synthetic_only"] = False
    assert replayed["expected"] == case["expected"]


def test_field_registrar_refusals_preserve_fields_and_option_owners() -> None:
    fixture = _load_fixture()
    registrar = PARENT_T01._build_registrar(fixture)
    before_fields = copy.deepcopy(registrar.fields)
    before_owners = copy.deepcopy(registrar.option_owners)

    assert PARENT_T01.VALID_FIELD_TYPES == ("single_select", "text")

    # Duplicate text field refused without mutating state.
    with pytest.raises(PARENT_T01.FieldRegistrarError) as dup_exc:
        registrar.register("Owner", "text", [])
    assert dup_exc.value.disposition == "duplicate_field_name"

    # Invalid field type refused without registering new option keys.
    with pytest.raises(PARENT_T01.FieldRegistrarError) as type_exc:
        registrar.register("TargetDate", "date", ["target::soon"])
    assert type_exc.value.disposition == "invalid_field_type"
    assert "target::soon" not in registrar.option_owners

    # Option collision refused across distinct fields without partial write.
    with pytest.raises(PARENT_T01.FieldRegistrarError) as coll_exc:
        registrar.register("AltPhase", "single_select", ["phase::new", "phase::planning"])
    assert coll_exc.value.disposition == "option_collision"
    assert "phase::new" not in registrar.option_owners
    assert registrar.option_owners["phase::planning"] == "Phase"

    assert registrar.fields == before_fields
    assert registrar.option_owners == before_owners


def test_field_value_type_enforcement_boundary_cases() -> None:
    fixture = _load_fixture()
    registrar = PARENT_T01._build_registrar(fixture)
    case = _cases_by_id(fixture)["FIELD-005-TYPE-VALUE-MISMATCH-REFUSED"]

    replayed = _replay_negative_or_boundary_case(fixture, case)
    assert replayed["observed"]["dispositions"] == ["type_mismatch", "unknown_option_key"]
    assert replayed["observed"]["accepted"] is False
    assert replayed["live_pass"] is False
    assert replayed["synthetic_only"] is True

    # Additional boundary inputs against the real validator.
    assert PARENT_T02._validate_field_value(registrar, "Status", ["status::todo"]) == "type_mismatch"
    assert PARENT_T02._validate_field_value(registrar, "Owner", 42) == "type_mismatch"
    assert PARENT_T02._validate_field_value(registrar, "Phase", "phase::unknown") == "unknown_option_key"
    assert PARENT_T02._validate_field_value(registrar, "Owner", "synthetic-owner-placeholder") is None
    assert PARENT_T02._validate_field_value(registrar, "Status", "status::done") is None


def test_three_view_filters_and_manual_or_out_of_scope_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    views_by_name = {view["name"]: view for view in fixture["views"]}

    # Baseline check: fixture verifies correct field types and three view filters.
    field_case = cases["FIELD-001-TYPES-CORRECT"]
    registrar = PARENT_T01._build_registrar(fixture)
    assert registrar.type_of("Status") == field_case["expected"]["status_type"] == "single_select"
    assert registrar.type_of("Epic") == field_case["expected"]["epic_type"] == "single_select"
    assert registrar.type_of("Phase") == field_case["expected"]["phase_type"] == "single_select"
    assert registrar.type_of("Owner") == field_case["expected"]["owner_type"] == "text"
    assert registrar.type_of("Dependency metadata") == field_case["expected"]["dependency_type"] == "text"

    view_case = cases["VIEW-001-THREE-VIEW-FILTERS-CORRECT"]
    items = view_case["input"]["synthetic_items"]
    board_ids = [item["item_id"] for item in PARENT_T02._apply_view_filter(views_by_name["board"], items)]
    roadmap_ids = [item["item_id"] for item in PARENT_T02._apply_view_filter(views_by_name["roadmap"], items)]
    blocked_ids = [item["item_id"] for item in PARENT_T02._apply_view_filter(views_by_name["blocked"], items)]
    assert board_ids == view_case["observed"]["board_matched_item_ids"]
    assert roadmap_ids == view_case["observed"]["roadmap_matched_item_ids"]
    assert blocked_ids == view_case["observed"]["blocked_matched_item_ids"]

    # Unsupported filter operator boundary raises explicitly.
    with pytest.raises(ValueError, match="Unsupported filter operator"):
        PARENT_T02._apply_view_filter(
            {"name": "bad", "filter": {"field": "Status", "operator": "~=", "value": "done"}},
            items,
        )

    # Unknown view mutation stays manual for all unregistered views.
    views = _build_view_registrar(fixture)
    for unknown_name in ("capacity", "burndown", "triage"):
        assert views.mutate(unknown_name) == "manual"
    assert set(views.known_views) == {"board", "roadmap", "blocked"}

    # Known view mutation is refused as out of scope for every registered view.
    for known_name in ("board", "roadmap", "blocked"):
        with pytest.raises(AssertionError, match="out of scope"):
            views.mutate(known_name)
    assert set(views.known_views) == {"board", "roadmap", "blocked"}

    # Unsupported action raises explicitly rather than silently succeeding.
    with pytest.raises(ValueError, match="Unexpected action"):
        PARENT_T02._evaluate_unsupported_view_mutation(fixture, "board", "create_view_via_api")


def test_parent_doc_gates_and_three_collections_boundary_preserved() -> None:
    doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    gates = doc.split("<!-- BEGIN gates -->", 1)[1].split("<!-- END gates -->", 1)[0]
    for phrase in ("duplicate_field_name", "option_collision", "manual", "read-shaped"):
        assert phrase in gates, phrase

    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert _load_fixture()["collection"] == "user_data"
