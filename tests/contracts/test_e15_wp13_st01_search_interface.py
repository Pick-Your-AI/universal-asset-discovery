"""Offline contract tests for UAD-E15-WP13-T01-ST01 (#1165).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/search/interface/`` against the parent T01 module
(``apps/dashboard/search/interface/e15_wp13_provide_accessible_scoped_search_typed_results_a_model.py``),
covering:
- search debounce mock (250 ms coalescing, submit override, Escape/blank/scope cancel);
- back button (URL-safe history restore, delayed forward discard, post-tenant-change
  re-query isolation, shared-catalog survival, selected_handle restoration, root no-op);
- keyboard selection (ArrowDown/ArrowUp/Home/End/Enter/Space/Escape/Tab/Shift+Tab,
  aria_activedescendant, opaque handle selection, no focus trap);
- tenant change (monotonic tenant_epoch & request_seq fencing, private cache purge,
  requery isolation, revoked-tenant denial, tampered-epoch tenant_id rejection);
- three-collections dataset scopes (user_data, hardware_catalog, software_catalog),
  explicit unverified metadata, pending/error boundaries, URL safety, and
  passive-only privacy guards.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

MODULE_NAME = "e15_wp13_provide_accessible_scoped_search_typed_results_a_model"
MODULE_PATH = ROOT / "apps" / "dashboard" / "search" / "interface" / f"{MODULE_NAME}.py"


def _load_model():
    spec = importlib.util.spec_from_file_location(MODULE_NAME, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_model()

from services.api.architecture.contracts import PrincipalKind  # noqa: E402
from services.api.search.query import search_query  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "search" / "interface"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "search" / "interface" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-13-search-interface.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTROLS = CONTROLS_DATA["controls"]

REQUIRED_CASE_GROUPS = (
    "scope_cases",
    "delayed_tenant_cases",
    "debounce_cases",
    "back_button_cases",
    "keyboard_cases",
    "boundary_cases",
    "url_cases",
)
REQUIRED_ST01_CATEGORIES = frozenset(
    {
        "search_debounce_mock",
        "back_button",
        "keyboard_selection",
        "tenant_change",
    }
)


def _index(fixture: dict) -> search_query.SearchIndex:
    return search_query.SearchIndex(
        fixture["catalog_records"], fixture["inventory_records"]
    )


def _execute_dispatched(
    fixture: dict,
    index: search_query.SearchIndex,
    dispatched: dict,
    *,
    request_id: str = "11111111-1111-4111-8111-111111111111",
) -> dict:
    """Execute one dispatched search request offline against the synthetic SearchIndex."""
    auth = model.ScopeAuthorization(
        allowed=True,
        scope=dispatched["scope"],
        plane=model.Plane(dispatched["plane"]),
        collections=tuple(dispatched["collections"]),
        authorized_types=tuple(dispatched["authorized_types"]),
        excluded_types=(),
        request_tenant_id=dispatched["request_tenant_id"],
        denial_code=None,
        denial_reason=None,
        aria={},
    )
    outcome = model.execute_scoped_search(
        index,
        auth=auth,
        query=dispatched["query"],
        limit=dispatched["limit"],
        request_id=request_id,
        metadata_by_id=fixture["metadata_by_id"],
    )
    return {
        "request_seq": dispatched["request_seq"],
        "tenant_epoch": dispatched["tenant_epoch"],
        "request_tenant_id": dispatched["request_tenant_id"],
        "scope": dispatched["scope"],
        **outcome,
    }


def _new_session(
    fixture: dict,
    *,
    tenant_key: str = "tenant_a",
    membership_key: str | None = "__default__",
    principal_kind: PrincipalKind = PrincipalKind.INTERACTIVE_USER,
    scopes: list[str] | frozenset[str] | set[str] | None = None,
    initial_scope: str = "catalog",
    debounce_ms: int = model.DEFAULT_DEBOUNCE_MS,
) -> model.SearchInterfaceSession:
    if membership_key == "__default__":
        resolved_mkey = (
            f"{tenant_key}_active"
            if f"{tenant_key}_active" in fixture["memberships"]
            else tenant_key
        )
        membership = fixture["memberships"][resolved_mkey]
    elif membership_key is None:
        membership = None
    else:
        membership = fixture["memberships"][membership_key]

    if scopes is not None:
        effective_scopes = frozenset(scopes)
    elif membership is not None:
        effective_scopes = frozenset(membership.get("scopes", ()))
    else:
        effective_scopes = frozenset({"tenant:read", "catalog:read"})

    return model.SearchInterfaceSession(
        tenant_id=fixture["tenants"][tenant_key],
        membership=membership,
        principal_kind=principal_kind,
        scopes=effective_scopes,
        initial_scope=initial_scope,
        debounce_ms=debounce_ms,
        tenant_directory={
            fixture["tenants"]["tenant_a"]: {
                "membership": fixture["memberships"]["tenant_a_active"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
            fixture["tenants"]["tenant_b"]: {
                "membership": fixture["memberships"]["tenant_b_active"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
            fixture["tenants"]["tenant_revoked"]: {
                "membership": fixture["memberships"]["tenant_revoked"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
            fixture["tenants"]["tenant_expired"]: {
                "membership": fixture["memberships"]["tenant_expired"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
        },
    )


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1165
        assert payload["work_item"] == "UAD-E15-WP13-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E15-WP13-T01"
        assert payload["parent_issue"] == 1146
        assert payload["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    all_cases = [case for group in REQUIRED_CASE_GROUPS for case in CASES_DATA[group]]
    assert all(case.get("synthetic") is True for case in all_cases)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    case_categories = {case["category"] for case in all_cases}
    control_categories = {ctrl["category"] for ctrl in CONTROLS}
    assert REQUIRED_ST01_CATEGORIES <= case_categories
    assert REQUIRED_ST01_CATEGORIES <= control_categories


@pytest.mark.parametrize(
    "case",
    CASES_DATA["scope_cases"],
    ids=[c["id"] for c in CASES_DATA["scope_cases"]],
)
def test_scope_cases_select_authorized_dataset(case: dict) -> None:
    index = _index(CASES_DATA)
    session = _new_session(
        CASES_DATA,
        tenant_key=case["tenant_key"],
        membership_key=case["membership_key"],
        principal_kind=PrincipalKind(case["principal_kind"]),
        initial_scope=case["scope"],
    )
    session.on_input(case["query"], now_ms=10)
    doc = session.submit(now_ms=20)
    expected = case["expected"]

    assert doc["access"]["status"] == expected["access"]
    if expected["access"] == "denied":
        assert doc["content"]["state"] == "denied"
        assert doc["boundary"]["code"] == expected["code"]
        assert doc["content"]["results"] == []
        assert doc["content"]["collections_searched"] == []
        assert session.dispatched_requests == []
        return

    if expected["state"] == "error":
        assert doc["content"]["state"] == "error"
        assert doc["content"]["error"]["code"] == expected["code"]
        if "reason" in expected:
            assert doc["content"]["error"]["reason"] == expected["reason"]
        assert session.dispatched_requests == []
        return

    dispatched = session.dispatched_requests[-1]
    if expected.get("request_tenant_id") is None and "request_tenant_key" not in expected:
        assert dispatched["request_tenant_id"] is None
    if "request_tenant_key" in expected:
        assert dispatched["request_tenant_id"] == CASES_DATA["tenants"][expected["request_tenant_key"]]
    assert dispatched["collections"] == expected["collections"]

    response = _execute_dispatched(CASES_DATA, index, dispatched)
    settled = session.receive_response(response, now_ms=50)
    assert settled["content"]["state"] == expected["state"]
    assert settled["content"]["plane"] == expected["plane"]
    assert settled["content"]["collections_searched"] == expected["collections"]
    assert sorted(r["result_type"] for r in settled["content"]["results"]) == sorted(
        expected["result_types"]
    )
    assert settled["content"]["ambiguous"] is expected["ambiguous"]
    for excluded in expected.get("excluded_types", []):
        assert excluded in settled["access"]["excluded_types"]
        assert all(r["result_type"] != excluded for r in settled["content"]["results"])


@pytest.mark.parametrize(
    "case",
    CASES_DATA["debounce_cases"],
    ids=[c["id"] for c in CASES_DATA["debounce_cases"]],
)
def test_search_debounce_mock_cases(case: dict) -> None:
    mode = case["mode"]
    expected = case["expected"]

    if mode == "coalesce":
        session = _new_session(
            CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        for event in case["events"]:
            doc = session.on_input(event["text"], now_ms=event["at_ms"])
            assert doc["content"]["state"] == expected["debouncing_state"]
            assert doc["boundary"]["aria_busy"] is expected["debouncing_aria_busy"]
        assert session.dispatched_requests == []

        before = session.tick(case["tick_before_ms"])
        assert before["content"]["state"] == expected["debouncing_state"]
        assert session.dispatched_requests == []

        due = session.tick(case["tick_due_ms"])
        assert due["content"]["state"] == expected["due_state"]
        assert due["boundary"]["aria_busy"] is expected["due_aria_busy"]
        assert len(session.dispatched_requests) == expected["dispatches"]
        assert session.dispatched_requests[0]["query"] == expected["query"]

    elif mode == "submit_override":
        session = _new_session(
            CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["query"], now_ms=case["input_at_ms"])
        submitted = session.submit(now_ms=case["submit_at_ms"])
        assert submitted["content"]["state"] == expected["state_after_submit"]
        session.tick(case["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]
        assert session.dispatched_requests[0]["query"] == expected["query"]

    elif mode == "escape_cancel":
        session = _new_session(
            CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["query"], now_ms=case["input_at_ms"])
        escaped = session.handle_key("Escape", now_ms=case["escape_at_ms"])
        assert escaped["content"]["state"] == expected["state_after_escape"]
        session.tick(case["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "blank_clear":
        index = _index(CASES_DATA)
        session = _new_session(
            CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        in_flight_resp = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])
        dispatches_before = len(session.dispatched_requests)
        cleared = session.on_input(case["clear_text"], now_ms=30)
        assert cleared["content"]["state"] == expected["state_after_clear"]
        assert len(cleared["content"]["results"]) == expected["results_len"]
        assert len(session.dispatched_requests) - dispatches_before == expected["dispatches_during_clear"]
        after_late = session.receive_response(in_flight_resp, now_ms=40)
        assert after_late["content"]["state"] == expected["state_after_clear"]
        assert session.discarded_responses[-1]["disposition"] == expected["late_response_disposition"]

    elif mode == "scope_change_cancel":
        session = _new_session(
            CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["query"], now_ms=case["input_at_ms"])
        changed = session.set_scope(case["new_scope"], now_ms=case["scope_change_at_ms"])
        assert changed["content"]["state"] == expected["state_after_scope_change"]
        session.tick(case["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    else:
        pytest.fail(f"Unsupported debounce mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    CASES_DATA["back_button_cases"],
    ids=[c["id"] for c in CASES_DATA["back_button_cases"]],
)
def test_back_button_cases(case: dict) -> None:
    index = _index(CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]

    if mode == "restore_shared_cache":
        session = _new_session(CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=60)

        back_doc = session.go_back(now_ms=70)
        assert back_doc["route"]["url"] == expected["url_after_back"]
        assert back_doc["content"]["state"] == expected["state"]
        assert back_doc["content"]["history"]["can_go_back"] is expected["can_go_back"]
        assert back_doc["content"]["history"]["can_go_forward"] is expected["can_go_forward"]
        assert any(r["display_name"] == expected["expected_display_name"] for r in back_doc["content"]["results"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "discard_delayed_forward":
        session = _new_session(CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        forward_delayed = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])
        session.go_back(now_ms=60)
        after_late = session.receive_response(forward_delayed, now_ms=90)
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert after_late["route"]["url"] == expected["url_after_back"]
        assert any(r["display_name"] == expected["expected_display_name"] for r in after_late["content"]["results"])

    elif mode == "rebind_after_tenant_change":
        session = _new_session(
            CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=60)

        session.swap_tenant(CASES_DATA["tenants"][case["target_tenant"]], now_ms=70)
        back_doc = session.go_back(now_ms=80)
        assert session.last_navigation["prior_tenant_history_rebound"] is expected["prior_tenant_history_rebound"]
        assert len(back_doc["content"]["results"]) == expected["results_before_settled"]

        rebound_req = session.dispatched_requests[-1]
        assert rebound_req["request_tenant_id"] == CASES_DATA["tenants"][case["target_tenant"]]
        assert rebound_req["tenant_epoch"] == session.tenant_epoch
        settled = session.receive_response(_execute_dispatched(CASES_DATA, index, rebound_req), now_ms=90)
        serialized = json.dumps(settled)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized
        assert any(r["display_name"] == expected["expected_tenant_b_name"] for r in settled["content"]["results"])

    elif mode == "shared_catalog_across_tenant_swap":
        session = _new_session(
            CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=60)

        session.swap_tenant(CASES_DATA["tenants"][case["target_tenant"]], now_ms=70)
        back_doc = session.go_back(now_ms=80)
        assert session.last_navigation["prior_tenant_history_rebound"] is expected["prior_tenant_history_rebound"]
        assert back_doc["content"]["state"] == expected["state"]
        assert back_doc["route"]["url"] == expected["url_after_back"]
        assert any(r["display_name"] == expected["expected_display_name"] for r in back_doc["content"]["results"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "restore_selected_handle":
        session = _new_session(
            CASES_DATA,
            tenant_key=case["tenant_key"],
            initial_scope=case["scope"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.handle_key("ArrowDown")
        selected = session.handle_key("Enter")
        assert selected["content"]["selected"]["selection_handle"] == expected["selected_handle"]

        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=60)

        back_doc = session.go_back(now_ms=70)
        assert back_doc["route"]["url"] == expected["url_after_back"]
        active_desc = back_doc["search_controls"]["combobox"]["aria_activedescendant"]
        assert active_desc is not None and active_desc.startswith(expected["expected_activedescendant_prefix"])

    elif mode == "root_noop":
        session = _new_session(CASES_DATA, initial_scope=case["scope"])
        root_doc = session.go_back(now_ms=10)
        assert root_doc["content"]["history"]["can_go_back"] is expected["can_go_back"]
        assert session.last_navigation["moved"] is expected["moved"]
        assert session.last_navigation["reason"] == expected["reason"]

    else:
        pytest.fail(f"Unsupported back button mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    CASES_DATA["keyboard_cases"],
    ids=[c["id"] for c in CASES_DATA["keyboard_cases"]],
)
def test_keyboard_selection_cases(case: dict) -> None:
    index = _index(CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]
    session = _new_session(CASES_DATA, initial_scope=case["scope"])

    if mode == "navigate_options":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        ready = session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        assert len(ready["content"]["results"]) == expected["result_count"]
        assert ready["search_controls"]["combobox"]["aria_expanded"] is expected["aria_expanded_initial"]
        assert ready["search_controls"]["combobox"]["aria_activedescendant"] is None

        observed = []
        for key in case["keys"]:
            doc = session.handle_key(key)
            observed.append(doc["search_controls"]["combobox"]["aria_activedescendant"])
        assert observed == expected["activedescendant_sequence"]

    elif mode == "select_with_enter":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        doc = session.document()
        for key in case["keys"]:
            doc = session.handle_key(key)
        assert doc["content"]["selected"]["selection_handle"] == expected["selection_handle"]
        assert doc["content"]["selected"]["target_route"] == expected["target_route"]
        assert doc["search_controls"]["combobox"]["aria_expanded"] is expected["aria_expanded_after"]
        assert expected["announcement_prefix"] in doc["boundary"]["aria"]["message"]

    elif mode == "select_with_space":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        doc = session.document()
        for key in case["keys"]:
            doc = session.handle_key(key)
        assert doc["content"]["selected"]["result_type"] == expected["result_type"]
        assert doc["content"]["selected"]["selection_handle"].startswith(expected["handle_prefix"])
        assert doc["content"]["selected"]["target_route"].startswith(expected["route_prefix"])
        assert doc["search_controls"]["combobox"]["aria_expanded"] is expected["aria_expanded_after"]
        assert expected["announcement_prefix"] in doc["boundary"]["aria"]["message"]

    elif mode == "submit_without_active":
        session.on_input(case["query"], now_ms=10)
        doc = session.handle_key(case["keys"][0], now_ms=20)
        assert doc["content"]["state"] == expected["state"]
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "exit_no_trap":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        doc = session.document()
        for key in case["keys"]:
            doc = session.handle_key(key)
        assert doc["search_controls"]["combobox"]["aria_expanded"] is expected["aria_expanded"]
        assert doc["search_controls"]["combobox"]["aria_activedescendant"] is expected["aria_activedescendant"]
        assert doc["wcag"]["focus_trapped"] is expected["focus_trapped"]

    else:
        pytest.fail(f"Unsupported keyboard mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    CASES_DATA["delayed_tenant_cases"],
    ids=[c["id"] for c in CASES_DATA["delayed_tenant_cases"]],
)
def test_tenant_change_and_delayed_response_cases(case: dict) -> None:
    index = _index(CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]

    if mode == "discard_while_idle":
        session = _new_session(CASES_DATA, tenant_key=case["initial_tenant"], initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])

        after_swap = session.swap_tenant(CASES_DATA["tenants"][case["target_tenant"]], now_ms=120)
        assert after_swap["content"]["state"] == expected["state_after_swap"]
        assert after_swap["session_state"]["tenant_epoch"] == expected["epoch_after_swap"]
        assert after_swap["session_state"]["private_cache_tenants"] == expected["private_cache_tenants"]
        assert len(after_swap["content"]["results"]) == expected["results_len"]

        after_delayed = session.receive_response(delayed_a, now_ms=200)
        assert after_delayed["content"]["state"] == expected["state_after_swap"]
        assert len(after_delayed["content"]["results"]) == expected["results_len"]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert session.discarded_responses[-1]["reason"] == expected["reason"]

    elif mode == "discard_after_new_tenant_ready":
        session = _new_session(CASES_DATA, tenant_key=case["initial_tenant"], initial_scope=case["scope"])
        session.on_input(case["query_a"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])

        session.swap_tenant(CASES_DATA["tenants"][case["target_tenant"]], now_ms=120)
        session.on_input(case["query_b"], now_ms=130)
        session.submit(now_ms=140)
        ready_b = session.receive_response(
            _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=150
        )
        assert ready_b["content"]["state"] == expected["state_after_swap"]
        assert [r["display_name"] for r in ready_b["content"]["results"]] == expected["names_b"]

        after_late = session.receive_response(delayed_a, now_ms=300)
        assert [r["display_name"] for r in after_late["content"]["results"]] == expected["names_b"]
        serialized = json.dumps(after_late)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]

    elif mode == "swap_with_requery":
        session = _new_session(CASES_DATA, tenant_key=case["initial_tenant"], initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])

        swapped = session.swap_tenant(
            CASES_DATA["tenants"][case["target_tenant"]], now_ms=120, requery=True
        )
        assert swapped["session_state"]["tenant_epoch"] == expected["epoch_after_swap"]
        req_b = session.dispatched_requests[-1]
        assert req_b["request_tenant_id"] == CASES_DATA["tenants"][case["target_tenant"]]

        settled = session.receive_response(_execute_dispatched(CASES_DATA, index, req_b), now_ms=150)
        assert settled["content"]["state"] == expected["state_after_requery_settled"]
        assert [r["display_name"] for r in settled["content"]["results"]] == expected["names_b"]

        after_late_a = session.receive_response(delayed_a, now_ms=200)
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        serialized = json.dumps(after_late_a)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized

    elif mode == "swap_to_revoked":
        session = _new_session(CASES_DATA, tenant_key=case["initial_tenant"], initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=120)
        assert session.document()["session_state"]["private_cache_tenants"] == [
            CASES_DATA["tenants"][case["initial_tenant"]]
        ]

        revoked_doc = session.swap_tenant(CASES_DATA["tenants"][case["target_tenant"]], now_ms=130)
        assert revoked_doc["access"]["status"] == expected["access"]
        assert revoked_doc["content"]["state"] == expected["state"]
        assert revoked_doc["boundary"]["code"] == expected["code"]
        assert revoked_doc["access"]["reason"] == expected["reason"]
        assert revoked_doc["session_state"]["private_cache_tenants"] == expected["private_cache_tenants"]
        assert len(revoked_doc["content"]["results"]) == expected["results_len"]

    elif mode == "discard_prior_scope":
        session = _new_session(
            CASES_DATA, tenant_key=case["initial_tenant"], initial_scope=case["initial_scope"]
        )
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_devices = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])
        session.set_scope(case["target_scope"], now_ms=120)
        after_late = session.receive_response(delayed_devices, now_ms=150)
        assert len(after_late["content"]["results"]) == expected["results_len"]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert session.discarded_responses[-1]["reason"] == expected["reason"]

    else:
        pytest.fail(f"Unsupported tenant-change mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    CASES_DATA["boundary_cases"],
    ids=[c["id"] for c in CASES_DATA["boundary_cases"]],
)
def test_boundary_cases(case: dict) -> None:
    index = _index(CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]

    if mode == "slow_threshold":
        session = _new_session(CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=0)
        loading = session.submit(now_ms=0)
        assert loading["content"]["state"] == expected["loading_state"]
        assert loading["boundary"]["aria_busy"] is expected["aria_busy"]
        assert loading["boundary"]["aria"]["aria_live"] == expected["politeness"]
        assert session.tick(case["elapsed_loading_ms"])["content"]["state"] == expected["loading_state"]
        slow = session.tick(case["elapsed_slow_ms"])
        assert slow["content"]["state"] == expected["slow_state"]
        assert slow["boundary"]["aria_busy"] is expected["aria_busy"]
        assert slow["boundary"]["aria"]["aria_live"] == expected["politeness"]

    elif mode == "empty_results":
        session = _new_session(CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        empty = session.receive_response(
            _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30
        )
        assert empty["content"]["state"] == expected["state"]
        assert empty["boundary"]["aria_busy"] is expected["aria_busy"]
        assert empty["boundary"]["aria"]["aria_live"] == expected["politeness"]
        assert len(empty["content"]["results"]) == expected["results_len"]

    elif mode == "syntax_error":
        session = _new_session(CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=10)
        err_doc = session.submit(now_ms=20)
        assert err_doc["content"]["state"] == expected["state"]
        assert err_doc["content"]["error"]["code"] == expected["code"]
        assert err_doc["content"]["error"]["reason"] == expected["reason"]
        assert err_doc["content"]["error"]["retryable"] is expected["retryable"]
        assert err_doc["boundary"]["aria"]["aria_live"] == expected["politeness"]

    elif mode == "http_statuses":
        for variant in case["variants"]:
            session = _new_session(CASES_DATA, initial_scope=case["scope"])
            session.on_input(case["query"], now_ms=10)
            session.submit(now_ms=20)
            req = session.dispatched_requests[-1]
            out = session.receive_response(
                {
                    "request_seq": req["request_seq"],
                    "tenant_epoch": req["tenant_epoch"],
                    "request_tenant_id": req["request_tenant_id"],
                    "scope": req["scope"],
                    "http_status": variant["http_status"],
                },
                now_ms=30,
            )
            assert out["content"]["state"] == variant["expected_state"], variant["http_status"]
            assert out["content"]["error"]["code"] == variant["expected_code"], variant["http_status"]
            assert out["content"]["error"]["retryable"] is variant["expected_retryable"], variant["http_status"]
            assert out["boundary"]["aria"]["aria_live"] == expected["politeness"], variant["http_status"]

    else:
        pytest.fail(f"Unsupported boundary mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    CASES_DATA["url_cases"],
    ids=[c["id"] for c in CASES_DATA["url_cases"]],
)
def test_url_cases(case: dict) -> None:
    expected = case["expected"]
    if expected.get("ok"):
        parsed = model.parse_search_route(case["path"])
        assert parsed.scope == expected["scope"]
        assert parsed.q == expected["q"]
        assert parsed.limit == expected["limit"]
    elif expected["error"] == "security":
        with pytest.raises(model.SearchSecurityError) as exc_info:
            model.parse_search_route(case["path"])
        assert exc_info.value.code == expected["code"]
    else:
        with pytest.raises(model.SearchInterfaceError):
            model.parse_search_route(case["path"])


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_search_interface_negative_controls(control: dict) -> None:
    index = _index(CASES_DATA)
    expected = control["expected"]
    assert expected["must_deny"] is True
    op = control["operation"]

    if op == "debounce_early_tick":
        session = _new_session(
            CASES_DATA,
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session.on_input(control["query"], now_ms=control["input_at_ms"])
        for tick_ms in control["early_ticks_ms"]:
            doc = session.tick(tick_ms)
            assert doc["content"]["state"] == expected["state"]
            assert doc["boundary"]["aria_busy"] is expected["aria_busy"]
            assert len(session.dispatched_requests) == expected["dispatches"]

    elif op == "debounce_cancelled_no_fire":
        session_esc = _new_session(
            CASES_DATA,
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session_esc.on_input(control["query"], now_ms=100)
        esc_doc = session_esc.handle_key("Escape", now_ms=150)
        assert esc_doc["content"]["state"] == expected["state"]
        session_esc.tick(600)
        assert len(session_esc.dispatched_requests) == expected["dispatches"]

        session_clr = _new_session(
            CASES_DATA,
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session_clr.on_input(control["query"], now_ms=100)
        clr_doc = session_clr.on_input("", now_ms=150)
        assert clr_doc["content"]["state"] == expected["state"]
        session_clr.tick(600)
        assert len(session_clr.dispatched_requests) == expected["dispatches"]

    elif op == "debounce_cancelled_on_tenant_swap":
        session = _new_session(
            CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session.on_input(control["query"], now_ms=control["input_at_ms"])
        swapped = session.swap_tenant(
            CASES_DATA["tenants"][control["target_tenant"]],
            now_ms=control["swap_at_ms"],
        )
        assert swapped["content"]["state"] == expected["state"]
        assert swapped["session_state"]["pending_debounce"] is expected["pending_debounce"]
        session.tick(control["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif op == "tampered_epoch_tenant_id_rejected":
        session = _new_session(
            CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])

        session.swap_tenant(CASES_DATA["tenants"][control["target_tenant"]], now_ms=120)
        session.on_input(control["query"], now_ms=130)
        session.submit(now_ms=140)
        current_req = session.dispatched_requests[-1]

        tampered = dict(delayed_a)
        tampered["request_seq"] = current_req["request_seq"]
        tampered["tenant_epoch"] = session.tenant_epoch
        tampered["request_tenant_id"] = CASES_DATA["tenants"][control["initial_tenant"]]
        doc = session.receive_response(tampered, now_ms=150)
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["results"] == expected["results"]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert session.discarded_responses[-1]["reason"] == expected["reason"]

    elif op == "cross_tenant_item_rejected":
        session = _new_session(
            CASES_DATA,
            tenant_key=control["active_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["query"], now_ms=10)
        session.submit(now_ms=20)
        resp = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])
        poisoned = dict(resp["results"][0])
        poisoned["tenant_id"] = CASES_DATA["tenants"][control["foreign_tenant"]]
        resp["results"] = [poisoned]
        doc = session.receive_response(resp, now_ms=30)
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["error"]["code"] == expected["code"]
        assert doc["content"]["error"]["reason"] == expected["reason"]
        assert doc["content"]["results"] == expected["results"]

    elif op == "wrong_collection_plane_rejected":
        session = _new_session(
            CASES_DATA,
            tenant_key=control["active_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["query"], now_ms=10)
        session.submit(now_ms=20)
        resp = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])
        resp["results"] = [control["poisoned_item"]]
        doc = session.receive_response(resp, now_ms=30)
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["error"]["code"] == expected["code"]
        assert doc["content"]["error"]["reason"] == expected["reason"]
        assert doc["content"]["results"] == expected["results"]

        with pytest.raises(model.SearchSecurityError) as exc_info:
            model.project_typed_result(control["mismatched_raw_hit"])
        assert exc_info.value.code == expected["projection_security_code"]

    elif op == "back_button_tenant_isolation":
        session = _new_session(
            CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(control["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=60)

        swapped = session.swap_tenant(CASES_DATA["tenants"][control["target_tenant"]], now_ms=70)
        assert swapped["session_state"]["private_cache_tenants"] == expected["private_cache_tenants_after_swap"]

        back_doc = session.go_back(now_ms=80)
        assert session.last_navigation["prior_tenant_history_rebound"] is expected["prior_tenant_history_rebound"]
        assert back_doc["content"]["results"] == []
        settled = session.receive_response(
            _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=90
        )
        serialized = json.dumps(settled)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized

    elif op == "back_button_stale_forward_discarded":
        session = _new_session(CASES_DATA, initial_scope=control["scope"])
        session.on_input(control["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(control["second_query"], now_ms=40)
        session.submit(now_ms=50)
        forward_delayed = _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1])
        session.go_back(now_ms=60)
        after_late = session.receive_response(forward_delayed, now_ms=90)
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert after_late["route"]["url"] == expected["url_after_back"]

    elif op == "back_button_revoked_tenant_denied":
        session = _new_session(
            CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        session.on_input(control["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=60)

        session.swap_tenant(CASES_DATA["tenants"][control["target_tenant"]], now_ms=70)
        back_doc = session.go_back(now_ms=80)
        assert back_doc["access"]["status"] == expected["access"]
        assert back_doc["content"]["state"] == expected["state"]
        assert back_doc["boundary"]["code"] == expected["code"]
        assert back_doc["content"]["results"] == expected["results"]

    elif op == "invalid_or_inactive_keyboard":
        session = _new_session(CASES_DATA, initial_scope=control["scope"])
        for bad_key in control["unsupported_keys"]:
            with pytest.raises(model.SearchInterfaceError):
                session.handle_key(bad_key)

        # Empty results: navigation keys keep aria_activedescendant null & popup closed.
        for nav_key in ("ArrowDown", "Home", "End"):
            empty_doc = session.handle_key(nav_key)
            assert empty_doc["search_controls"]["combobox"]["aria_activedescendant"] is None
            assert empty_doc["search_controls"]["combobox"]["aria_expanded"] is False

        # Ready results: Space with no active descendant or after Escape does not select.
        session.on_input(control["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(_execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30)
        no_select = session.handle_key("Space")
        assert no_select["content"]["selected"] is expected["selected"]

        session.handle_key("ArrowDown")
        escaped = session.handle_key("Escape")
        assert escaped["search_controls"]["combobox"]["aria_expanded"] is expected["aria_expanded"]
        assert escaped["search_controls"]["combobox"]["aria_activedescendant"] is expected["aria_activedescendant"]
        assert escaped["wcag"]["focus_trapped"] is expected["focus_trapped"]
        after_space = session.handle_key("Space")
        assert after_space["content"]["selected"] is expected["selected"]

    elif op == "unauthorized_scope_variants":
        for variant in control["variants"]:
            session = _new_session(
                CASES_DATA,
                tenant_key=variant["tenant_key"],
                membership_key=variant["membership_key"],
                principal_kind=PrincipalKind(variant["principal_kind"]),
                initial_scope=variant["scope"],
            )
            session.on_input(variant["query"], now_ms=10)
            doc = session.submit(now_ms=20)
            assert doc["content"]["state"] == variant["expected_state"], variant["id"]
            assert doc["content"]["results"] == [], variant["id"]
            if variant["expected_state"] == "denied":
                assert doc["boundary"]["code"] == variant["expected_code"], variant["id"]
                assert doc["content"]["error"]["reason"] == variant["expected_reason"], variant["id"]
            else:
                assert doc["content"]["error"]["code"] == variant["expected_code"], variant["id"]
                assert doc["content"]["error"]["reason"] == variant["expected_reason"], variant["id"]
            assert session.dispatched_requests == [], variant["id"]

    elif op == "unsafe_urls_rejected":
        for entry in control["urls"]:
            if entry["error"] == "security":
                with pytest.raises(model.SearchSecurityError) as exc_info:
                    model.parse_search_route(entry["path"])
                assert exc_info.value.code == entry["code"], entry["path"]
            else:
                with pytest.raises(model.SearchInterfaceError):
                    model.parse_search_route(entry["path"])

    elif op == "malformed_and_privacy_guards":
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, bad_payload in enumerate(control["bad_fixtures"]):
                bad_path = Path(tmpdir) / f"bad_{idx}.json"
                bad_path.write_text(json.dumps(bad_payload), encoding="utf-8")
                with pytest.raises(model.SearchInterfaceError):
                    model.load_fixture(bad_path)

        for priv_key in control["private_keys_to_reject"]:
            with pytest.raises(shell_security.ShellSecurityError):
                shell_security.assert_no_private_keys({priv_key: "synthetic-placeholder"}, "test")

        with pytest.raises(model.SearchSecurityError):
            model._safe_error(http_status=400, code="UAD_AUTH_FORBIDDEN")

        session = _new_session(CASES_DATA, initial_scope="catalog")
        doc = session.document()
        assert doc["capabilities"] == expected["capabilities"]

    else:
        pytest.fail(f"Unsupported control operation {op!r}")


def test_unverified_metadata_explicit_and_parent_fixture_compatible() -> None:
    index = _index(CASES_DATA)
    session = _new_session(CASES_DATA, initial_scope="catalog")
    session.on_input("nimbus", now_ms=10)
    session.submit(now_ms=20)
    doc = session.receive_response(
        _execute_dispatched(CASES_DATA, index, session.dispatched_requests[-1]), now_ms=30
    )
    by_name = {r["display_name"]: r for r in doc["content"]["results"]}
    assert by_name["Nimbus GPU"]["verification_state"] == "unverified"
    assert by_name["Nimbus GPU"]["unverified"] is True
    assert by_name["Nimbus GPU"]["confidence_tier"] == "evidence_backed"
    assert by_name["Nimbus"]["verification_state"] == "verified"
    assert by_name["Nimbus"]["unverified"] is False
    for r in doc["content"]["results"]:
        assert r["raw_returned"] is False
        assert r["type_label"] and r["type_icon"] and r["plane_badge"]

    # Ensure parent T01 fixture remains loadable and untouched
    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    assert parent_fixture["synthetic"] is True
    rendered_table = model.render_case_table(CASES_DATA)
    assert "| `debounce_cases` |" in rendered_table
    assert "| `back_button_cases` |" in rendered_table
    assert "| `keyboard_cases` |" in rendered_table
    assert "| `delayed_tenant_cases` |" in rendered_table
