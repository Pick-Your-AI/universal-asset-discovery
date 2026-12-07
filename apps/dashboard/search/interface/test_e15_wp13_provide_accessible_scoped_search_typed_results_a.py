"""Offline tests for the accessible scoped search interface (E15-13, UAD-E15-WP13-T01, #1146).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- query type / scope selects authorized dataset across user_data,
  hardware_catalog, and software_catalog (shared catalog sends tenant_id=None;
  collectors cannot read installations; unverified fields stay explicit);
- delayed results from a prior tenant cannot render (epoch fence, tenant_id
  fence, sequence/scope fence, private cache purge, cross-tenant payload check);
- search debounce mock (250ms coalescing, submit override, Escape cancel);
- back button (URL-safe history restore, delayed forward-response discard,
  post-tenant-swap isolation);
- keyboard selection (ArrowDown/ArrowUp/Home/End/Enter/Space/Escape/Tab,
  aria_activedescendant, opaque handle selection, no focus trap);
- pending/error boundaries (idle, debouncing, loading, slow >= 1500ms, ready,
  empty, denied 401/402/403, error 400/404/429/500/503);
- WCAG 2.2 AA semantics, passive-only capabilities, and contract doc sync.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp13_provide_accessible_scoped_search_typed_results_a_model"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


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

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-13-search-interface.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _index(fixture):
    return search_query.SearchIndex(
        fixture["catalog_records"], fixture["inventory_records"]
    )


def _execute_dispatched(fixture, index, dispatched, *, request_id="11111111-1111-4111-8111-111111111111"):
    """Simulate backend execution of one dispatched UI search request."""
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
    fixture,
    *,
    tenant_key="tenant_a",
    membership_key=None,
    principal_kind=PrincipalKind.INTERACTIVE_USER,
    scopes=None,
    initial_scope="catalog",
    debounce_ms=model.DEFAULT_DEBOUNCE_MS,
):
    resolved_mkey = membership_key or (
        f"{tenant_key}_active"
        if f"{tenant_key}_active" in fixture["memberships"]
        else tenant_key
    )
    membership = fixture["memberships"][resolved_mkey]
    effective_scopes = (
        frozenset(scopes)
        if scopes is not None
        else frozenset(membership.get("scopes", ()))
    )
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


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_scope_cases_select_authorized_dataset():
    fixture = _fixture()
    index = _index(fixture)

    for case in fixture["scope_cases"]:
        session = _new_session(
            fixture,
            tenant_key=case["tenant_key"],
            membership_key=case["membership_key"],
            principal_kind=PrincipalKind(case["principal_kind"]),
            initial_scope=case["scope"],
        )
        session.on_input(case["query"], now_ms=10)
        doc = session.submit(now_ms=20)
        expected = case["expected"]

        assert doc["access"]["status"] == expected["access"], case["id"]
        if expected["access"] == "denied":
            assert doc["content"]["state"] == "denied", case["id"]
            assert doc["boundary"]["code"] == expected["code"], case["id"]
            assert doc["content"]["results"] == [], case["id"]
            assert doc["content"]["collections_searched"] == [], case["id"]
            assert session.dispatched_requests == [], case["id"]
            continue

        if expected["state"] == "error":
            assert doc["content"]["state"] == "error", case["id"]
            assert doc["content"]["error"]["code"] == expected["code"], case["id"]
            if "reason" in expected:
                assert doc["content"]["error"]["reason"] == expected["reason"], case["id"]
            assert session.dispatched_requests == [], case["id"]
            continue

        dispatched = session.dispatched_requests[-1]
        if expected.get("request_tenant_id") is None and "request_tenant_key" not in expected:
            assert dispatched["request_tenant_id"] is None, case["id"]
        if "request_tenant_key" in expected:
            assert dispatched["request_tenant_id"] == fixture["tenants"][expected["request_tenant_key"]], case["id"]
        assert dispatched["collections"] == expected["collections"], case["id"]

        response = _execute_dispatched(fixture, index, dispatched)
        settled = session.receive_response(response, now_ms=50)
        assert settled["content"]["state"] == expected["state"], case["id"]
        assert settled["content"]["plane"] == expected["plane"], case["id"]
        assert settled["content"]["collections_searched"] == expected["collections"], case["id"]
        assert sorted(r["result_type"] for r in settled["content"]["results"]) == sorted(
            expected["result_types"]
        ), case["id"]
        assert settled["content"]["ambiguous"] is expected["ambiguous"], case["id"]
        for excluded in expected.get("excluded_types", []):
            assert excluded in settled["access"]["excluded_types"], case["id"]
            assert all(r["result_type"] != excluded for r in settled["content"]["results"])


def test_delayed_prior_tenant_results_cannot_render():
    fixture = _fixture()
    index = _index(fixture)

    # Case 1: Tenant A dispatches, switches to Tenant B, Tenant A delayed response arrives.
    c1 = next(c for c in fixture["delayed_tenant_cases"] if c["id"] == "delayed-prior-tenant-response-discarded-while-idle")
    session = _new_session(fixture, tenant_key=c1["initial_tenant"], initial_scope=c1["scope"])
    session.on_input(c1["query"], now_ms=100)
    session.submit(now_ms=110)
    dispatched_a = session.dispatched_requests[-1]
    delayed_a = _execute_dispatched(fixture, index, dispatched_a)

    after_swap = session.swap_tenant(fixture["tenants"][c1["target_tenant"]], now_ms=120)
    assert after_swap["content"]["state"] == c1["expected_state_after_swap"]
    assert after_swap["content"]["results"] == []
    assert after_swap["session_state"]["private_cache_tenants"] == []

    after_delayed = session.receive_response(delayed_a, now_ms=200)
    assert after_delayed["content"]["state"] == c1["expected_state_after_swap"]
    assert after_delayed["content"]["results"] == []
    assert session.discarded_responses[-1]["disposition"] == c1["expected_disposition"]

    # Case 2: Tenant B searches and renders ready results; Tenant A delayed response arrives after.
    c2 = next(c for c in fixture["delayed_tenant_cases"] if c["id"] == "delayed-prior-tenant-response-discarded-after-new-tenant-ready")
    session2 = _new_session(fixture, tenant_key=c2["initial_tenant"], initial_scope=c2["scope"])
    session2.on_input(c2["query_a"], now_ms=100)
    session2.submit(now_ms=110)
    delayed_a2 = _execute_dispatched(fixture, index, session2.dispatched_requests[-1])

    session2.swap_tenant(fixture["tenants"][c2["target_tenant"]], now_ms=120)
    session2.on_input(c2["query_b"], now_ms=130)
    session2.submit(now_ms=140)
    resp_b = _execute_dispatched(fixture, index, session2.dispatched_requests[-1])
    ready_b = session2.receive_response(resp_b, now_ms=150)
    assert ready_b["content"]["state"] == "ready"
    names_b = [r["display_name"] for r in ready_b["content"]["results"]]
    assert "Beta Field Aurora 14" in names_b

    after_late_a = session2.receive_response(delayed_a2, now_ms=300)
    assert after_late_a["content"]["state"] == "ready"
    assert [r["display_name"] for r in after_late_a["content"]["results"]] == names_b
    assert "Alpha Lab Aurora 14" not in json.dumps(after_late_a)
    assert session2.discarded_responses[-1]["disposition"] == c2["expected_disposition"]

    # Case 3: Tampered response carrying current epoch and seq but old tenant_id is rejected.
    c3 = next(c for c in fixture["delayed_tenant_cases"] if c["id"] == "delayed-prior-tenant-tampered-epoch-tenant-id-mismatch-discarded")
    session3 = _new_session(fixture, tenant_key=c3["initial_tenant"], initial_scope=c3["scope"])
    session3.swap_tenant(fixture["tenants"][c3["target_tenant"]], now_ms=100)
    session3.on_input(c3["query"], now_ms=110)
    session3.submit(now_ms=120)
    current_req = session3.dispatched_requests[-1]
    tampered = dict(delayed_a)
    tampered["request_seq"] = current_req["request_seq"]
    tampered["tenant_epoch"] = session3.tenant_epoch
    tampered["request_tenant_id"] = fixture["tenants"][c3["initial_tenant"]]
    after_tampered = session3.receive_response(tampered, now_ms=140)
    assert after_tampered["content"]["results"] == []
    assert session3.discarded_responses[-1]["disposition"] == c3["expected_disposition"]

    # Case 4: Delayed response from prior scope discarded after switching scope.
    c4 = next(c for c in fixture["delayed_tenant_cases"] if c["id"] == "delayed-prior-scope-response-discarded")
    session4 = _new_session(fixture, tenant_key=c4["initial_tenant"], initial_scope=c4["initial_scope"])
    session4.on_input(c4["query"], now_ms=100)
    session4.submit(now_ms=110)
    delayed_devices = _execute_dispatched(fixture, index, session4.dispatched_requests[-1])
    session4.set_scope(c4["target_scope"], now_ms=120)
    after_scope_late = session4.receive_response(delayed_devices, now_ms=150)
    assert after_scope_late["content"]["results"] == []
    assert session4.discarded_responses[-1]["disposition"] == c4["expected_disposition"]


def test_cross_tenant_or_wrong_collection_payload_rejected_fail_closed():
    fixture = _fixture()
    index = _index(fixture)
    session = _new_session(fixture, tenant_key="tenant_b", initial_scope="inventory")
    session.on_input("aurora 14 laptop", now_ms=10)
    session.submit(now_ms=20)
    req = session.dispatched_requests[-1]
    resp = _execute_dispatched(fixture, index, req)

    # Inject a tenant_a tenant_id marker inside an item returned for tenant_b.
    poisoned_item = dict(resp["results"][0])
    poisoned_item["tenant_id"] = fixture["tenants"]["tenant_a"]
    resp["results"] = [poisoned_item]
    doc = session.receive_response(resp, now_ms=30)
    assert doc["content"]["state"] == "denied"
    assert doc["content"]["error"]["code"] == "UAD_AUTH_TENANT_MISMATCH"
    assert doc["content"]["results"] == []

    # Also test wrong-collection injection (hardware_catalog item returned into user_data).
    session2 = _new_session(fixture, tenant_key="tenant_b", initial_scope="devices")
    session2.on_input("aurora", now_ms=10)
    session2.submit(now_ms=20)
    req2 = session2.dispatched_requests[-1]
    bad_resp = _execute_dispatched(fixture, index, req2)
    bad_resp["results"] = [
        {
            "result_type": "hardware_product",
            "type_label": "Hardware product",
            "type_icon": "cpu",
            "plane": "shared_catalog",
            "plane_badge": "Shared Public Catalog",
            "collection": "hardware_catalog",
            "selection_handle": "prd_0123456789abcdef",
            "target_route": "/catalog/hardware/products/prd_0123456789abcdef",
            "display_name": "Aurora 14 Laptop",
            "matched_fields": ["name"],
            "match": "exact",
            "score": 3,
            "confidence_tier": "public_spec",
            "verification_state": "verified",
            "unverified": False,
            "source_label": "Hardware catalog registry",
            "raw_returned": False,
        }
    ]
    doc2 = session2.receive_response(bad_resp, now_ms=30)
    assert doc2["content"]["state"] == "denied"
    assert doc2["content"]["error"]["code"] == "UAD_AUTH_FORBIDDEN"
    assert doc2["content"]["results"] == []


def test_debounce_mock_coalesces_submits_and_cancels():
    fixture = _fixture()

    # Rapid typing coalesces to 1 dispatch.
    c1 = next(c for c in fixture["debounce_cases"] if c["id"] == "rapid-typing-coalesces-to-single-dispatch")
    session = _new_session(fixture, initial_scope=c1["scope"], debounce_ms=c1["debounce_ms"])
    for event in c1["events"]:
        doc = session.on_input(event["text"], now_ms=event["at_ms"])
        assert doc["content"]["state"] == "debouncing"
        assert doc["boundary"]["aria_busy"] is False
    assert len(session.dispatched_requests) == 0

    before = session.tick(c1["tick_before_ms"])
    assert before["content"]["state"] == "debouncing"
    assert len(session.dispatched_requests) == 0

    due = session.tick(c1["tick_due_ms"])
    assert due["content"]["state"] == "loading"
    assert due["boundary"]["aria_busy"] is True
    assert len(session.dispatched_requests) == c1["expected_dispatches"]
    assert session.dispatched_requests[0]["query"] == c1["expected_query"]

    # Submit cancels pending debounce so tick does not duplicate.
    c2 = next(c for c in fixture["debounce_cases"] if c["id"] == "submit-cancels-pending-debounce")
    session2 = _new_session(fixture, initial_scope=c2["scope"], debounce_ms=c2["debounce_ms"])
    session2.on_input(c2["query"], now_ms=c2["input_at_ms"])
    session2.submit(now_ms=c2["submit_at_ms"])
    session2.tick(c2["later_tick_ms"])
    assert len(session2.dispatched_requests) == c2["expected_dispatches"]

    # Escape cancels pending debounce without firing.
    c3 = next(c for c in fixture["debounce_cases"] if c["id"] == "escape-cancels-pending-debounce")
    session3 = _new_session(fixture, initial_scope=c3["scope"], debounce_ms=c3["debounce_ms"])
    session3.on_input(c3["query"], now_ms=c3["input_at_ms"])
    escaped = session3.handle_key("Escape", now_ms=c3["escape_at_ms"])
    assert escaped["content"]["state"] == "idle"
    session3.tick(c3["later_tick_ms"])
    assert len(session3.dispatched_requests) == c3["expected_dispatches"]

    # Blank input cancels both pending debounce and active in-flight requests.
    session4 = _new_session(fixture, initial_scope="catalog")
    session4.on_input("nimbus", now_ms=10)
    session4.submit(now_ms=20)
    assert len(session4.dispatched_requests) == 1
    cleared = session4.on_input("   ", now_ms=30)
    assert cleared["content"]["state"] == "idle"
    assert cleared["content"]["results"] == []


def test_back_button_restores_url_safe_state_and_fences_prior_tenant():
    fixture = _fixture()
    index = _index(fixture)

    # 1. Back restores prior URL-safe query & cached catalog results.
    c1 = next(c for c in fixture["back_button_cases"] if c["id"] == "back-button-restores-prior-url-safe-query")
    session = _new_session(fixture, initial_scope=c1["scope"])
    session.on_input(c1["first_query"], now_ms=10)
    session.submit(now_ms=20)
    session.receive_response(_execute_dispatched(fixture, index, session.dispatched_requests[-1]), now_ms=30)
    session.on_input(c1["second_query"], now_ms=40)
    session.submit(now_ms=50)
    session.receive_response(_execute_dispatched(fixture, index, session.dispatched_requests[-1]), now_ms=60)

    back_doc = session.go_back(now_ms=70)
    assert back_doc["route"]["url"] == c1["expected_url_after_back"]
    assert back_doc["content"]["state"] == "ready"
    assert any("Aurora" in r["display_name"] for r in back_doc["content"]["results"])

    # 2. Delayed response from abandoned forward query cannot overwrite back-button state.
    c2 = next(c for c in fixture["back_button_cases"] if c["id"] == "back-button-discards-delayed-forward-response")
    session2 = _new_session(fixture, initial_scope=c2["scope"])
    session2.on_input(c2["first_query"], now_ms=10)
    session2.submit(now_ms=20)
    session2.receive_response(_execute_dispatched(fixture, index, session2.dispatched_requests[-1]), now_ms=30)
    session2.on_input(c2["second_query"], now_ms=40)
    session2.submit(now_ms=50)
    forward_delayed = _execute_dispatched(fixture, index, session2.dispatched_requests[-1])
    session2.go_back(now_ms=60)
    after_late_forward = session2.receive_response(forward_delayed, now_ms=90)
    assert session2.discarded_responses[-1]["disposition"] == c2["expected_disposition"]
    assert after_late_forward["route"]["url"] == "/search?scope=catalog&q=aurora"

    # 3. Back button after tenant change NEVER renders prior tenant's data.
    c3 = next(c for c in fixture["back_button_cases"] if c["id"] == "back-button-after-tenant-change-never-renders-prior-tenant")
    session3 = _new_session(fixture, tenant_key=c3["initial_tenant"], initial_scope=c3["scope"])
    session3.on_input(c3["first_query"], now_ms=10)
    session3.submit(now_ms=20)
    session3.receive_response(_execute_dispatched(fixture, index, session3.dispatched_requests[-1]), now_ms=30)
    session3.on_input(c3["second_query"], now_ms=40)
    session3.submit(now_ms=50)
    session3.receive_response(_execute_dispatched(fixture, index, session3.dispatched_requests[-1]), now_ms=60)

    session3.swap_tenant(fixture["tenants"][c3["target_tenant"]], now_ms=70)
    back_after_swap = session3.go_back(now_ms=80)
    assert session3.last_navigation["prior_tenant_history_rebound"] is True
    assert back_after_swap["content"]["results"] == []
    # Re-dispatched under active tenant B only!
    rebound_req = session3.dispatched_requests[-1]
    assert rebound_req["request_tenant_id"] == fixture["tenants"][c3["target_tenant"]]
    assert rebound_req["tenant_epoch"] == session3.tenant_epoch
    settled_b = session3.receive_response(_execute_dispatched(fixture, index, rebound_req), now_ms=90)
    serialized = json.dumps(settled_b)
    for forbidden in c3["expected_forbidden_substrings"]:
        assert forbidden not in serialized
    assert any(r["display_name"] == "Beta Field Aurora 14" for r in settled_b["content"]["results"])

    # 4. Back button at root is a safe no-op.
    session4 = _new_session(fixture, initial_scope="catalog")
    root_doc = session4.go_back(now_ms=10)
    assert root_doc["content"]["history"]["can_go_back"] is False
    assert session4.last_navigation["moved"] is False
    assert session4.last_navigation["reason"] == "history_at_start"


def test_keyboard_selection_and_aria_combobox_semantics():
    fixture = _fixture()
    index = _index(fixture)

    # 1. ArrowDown / ArrowUp / Home / End update aria_activedescendant.
    c1 = next(c for c in fixture["keyboard_cases"] if c["id"] == "arrow-down-up-home-end-updates-activedescendant")
    session = _new_session(fixture, initial_scope=c1["scope"])
    session.on_input(c1["query"], now_ms=10)
    session.submit(now_ms=20)
    ready = session.receive_response(_execute_dispatched(fixture, index, session.dispatched_requests[-1]), now_ms=30)
    count = len(ready["content"]["results"])
    assert count == 3
    assert ready["search_controls"]["combobox"]["aria_expanded"] is True
    assert ready["search_controls"]["combobox"]["aria_activedescendant"] is None

    d1 = session.handle_key("ArrowDown")
    assert d1["search_controls"]["combobox"]["aria_activedescendant"] == "search-result-option-0"
    assert d1["search_controls"]["listbox"]["options"][0]["aria_selected"] is True
    d2 = session.handle_key("ArrowDown")
    assert d2["search_controls"]["combobox"]["aria_activedescendant"] == "search-result-option-1"
    d_end = session.handle_key("End")
    assert d_end["search_controls"]["combobox"]["aria_activedescendant"] == f"search-result-option-{count - 1}"
    d_home = session.handle_key("Home")
    assert d_home["search_controls"]["combobox"]["aria_activedescendant"] == "search-result-option-0"
    d_up = session.handle_key("ArrowUp")
    assert d_up["search_controls"]["combobox"]["aria_activedescendant"] is None

    # 2. Enter on highlighted option selects opaque handle & target route.
    c2 = next(c for c in fixture["keyboard_cases"] if c["id"] == "enter-on-highlighted-option-selects-opaque-handle")
    session2 = _new_session(fixture, initial_scope=c2["scope"])
    session2.on_input(c2["query"], now_ms=10)
    session2.submit(now_ms=20)
    session2.receive_response(_execute_dispatched(fixture, index, session2.dispatched_requests[-1]), now_ms=30)
    session2.handle_key("ArrowDown")
    selected_doc = session2.handle_key("Enter")
    assert selected_doc["content"]["selected"]["selection_handle"] == c2["expected_handle"]
    assert selected_doc["content"]["selected"]["target_route"] == c2["expected_route"]
    assert "Selected Device:" in selected_doc["boundary"]["aria"]["message"]

    # 3. Enter without active option submits query immediately.
    c3 = next(c for c in fixture["keyboard_cases"] if c["id"] == "enter-without-active-option-submits-search")
    session3 = _new_session(fixture, initial_scope=c3["scope"])
    session3.on_input(c3["query"], now_ms=10)
    submitted = session3.handle_key("Enter", now_ms=20)
    assert submitted["content"]["state"] == "loading"
    assert len(session3.dispatched_requests) == 1

    # 4. Escape & Tab do not trap focus.
    c4 = next(c for c in fixture["keyboard_cases"] if c["id"] == "escape-closes-listbox-without-trapping-focus")
    session4 = _new_session(fixture, initial_scope=c4["scope"])
    session4.on_input(c4["query"], now_ms=10)
    session4.submit(now_ms=20)
    session4.receive_response(_execute_dispatched(fixture, index, session4.dispatched_requests[-1]), now_ms=30)
    session4.handle_key("ArrowDown")
    escaped = session4.handle_key("Escape")
    assert escaped["search_controls"]["combobox"]["aria_expanded"] is False
    assert escaped["search_controls"]["combobox"]["aria_activedescendant"] is None
    assert escaped["wcag"]["focus_trapped"] is False
    tabbed = session4.handle_key("Tab")
    assert tabbed["search_controls"]["combobox"]["aria_expanded"] is False
    assert tabbed["wcag"]["focus_trapped"] is False


def test_boundary_states_and_accessibility_contracts():
    fixture = _fixture()
    index = _index(fixture)

    # loading -> slow threshold at 1500ms
    c_slow = next(c for c in fixture["boundary_cases"] if c["id"] == "loading-then-slow-threshold")
    session = _new_session(fixture, initial_scope=c_slow["scope"])
    session.on_input(c_slow["query"], now_ms=0)
    loading = session.submit(now_ms=0)
    assert loading["content"]["state"] == "loading"
    assert loading["boundary"]["aria_busy"] is True
    assert loading["boundary"]["aria"]["aria_live"] == c_slow["expected_politeness"]
    assert session.tick(c_slow["elapsed_loading_ms"])["content"]["state"] == "loading"
    slow = session.tick(c_slow["elapsed_slow_ms"])
    assert slow["content"]["state"] == "slow"
    assert slow["boundary"]["aria_busy"] is True
    assert slow["boundary"]["aria"]["aria_live"] == c_slow["expected_politeness"]

    # empty results
    c_empty = next(c for c in fixture["boundary_cases"] if c["id"] == "empty-results-boundary")
    session_e = _new_session(fixture, initial_scope=c_empty["scope"])
    session_e.on_input(c_empty["query"], now_ms=10)
    session_e.submit(now_ms=20)
    empty = session_e.receive_response(_execute_dispatched(fixture, index, session_e.dispatched_requests[-1]), now_ms=30)
    assert empty["content"]["state"] == c_empty["expected_state"]
    assert empty["boundary"]["aria_busy"] is False
    assert empty["boundary"]["aria"]["aria_live"] == c_empty["expected_politeness"]

    # invalid syntax error boundary
    c_bool = next(c for c in fixture["boundary_cases"] if c["id"] == "invalid-boolean-syntax-boundary")
    session_b = _new_session(fixture, initial_scope=c_bool["scope"])
    session_b.on_input(c_bool["query"], now_ms=10)
    err_doc = session_b.submit(now_ms=20)
    assert err_doc["content"]["state"] == c_bool["expected_state"]
    assert err_doc["content"]["error"]["code"] == c_bool["expected_code"]
    assert err_doc["content"]["error"]["reason"] == c_bool["expected_reason"]
    assert err_doc["boundary"]["aria"]["aria_live"] == "assertive"

    # 503 retryable server error
    c_503 = next(c for c in fixture["boundary_cases"] if c["id"] == "service-unavailable-503-retryable")
    session_503 = _new_session(fixture, initial_scope=c_503["scope"])
    session_503.on_input(c_503["query"], now_ms=10)
    session_503.submit(now_ms=20)
    req = session_503.dispatched_requests[-1]
    err_503 = session_503.receive_response(
        {
            "request_seq": req["request_seq"],
            "tenant_epoch": req["tenant_epoch"],
            "request_tenant_id": req["request_tenant_id"],
            "scope": req["scope"],
            "http_status": c_503["http_status"],
            "code": c_503["expected_code"],
        },
        now_ms=30,
    )
    assert err_503["content"]["state"] == c_503["expected_state"]
    assert err_503["content"]["error"]["code"] == c_503["expected_code"]
    assert err_503["content"]["error"]["retryable"] is c_503["expected_retryable"]
    assert err_503["boundary"]["aria"]["aria_live"] == "assertive"

    # Passive-only & WCAG 2.2 AA metadata checks
    assert err_503["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "raw_export_allowed": False,
        "actions": [],
    }
    assert err_503["wcag"]["target_size_px"] >= 44
    assert err_503["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert err_503["wcag"]["status_text_not_color_only"] is True
    assert err_503["page"]["skip_link"]["href"] == "#main-content"


def test_url_safety_and_unverified_fields_explicit():
    fixture = _fixture()
    index = _index(fixture)

    for case in fixture["url_cases"]:
        exp = case["expected"]
        if exp.get("ok"):
            parsed = model.parse_search_route(case["path"])
            assert parsed.scope == exp["scope"], case["id"]
            assert parsed.q == exp["q"], case["id"]
            assert parsed.limit == exp["limit"], case["id"]
        elif exp["error"] == "security":
            with pytest.raises(model.SearchSecurityError) as exc_info:
                model.parse_search_route(case["path"])
            assert exc_info.value.code == exp["code"], case["id"]
        else:
            with pytest.raises(model.SearchInterfaceError):
                model.parse_search_route(case["path"])

    # Unverified fields & confidence tiers stay explicit (never silently upgraded to verified)
    session = _new_session(fixture, initial_scope="catalog")
    session.on_input("nimbus", now_ms=10)
    session.submit(now_ms=20)
    doc = session.receive_response(_execute_dispatched(fixture, index, session.dispatched_requests[-1]), now_ms=30)
    by_name = {r["display_name"]: r for r in doc["content"]["results"]}
    assert by_name["Nimbus GPU"]["verification_state"] == "unverified"
    assert by_name["Nimbus GPU"]["unverified"] is True
    assert by_name["Nimbus GPU"]["confidence_tier"] == "evidence_backed"
    assert by_name["Nimbus"]["verification_state"] == "verified"
    assert by_name["Nimbus"]["unverified"] is False
    for r in doc["content"]["results"]:
        assert r["raw_returned"] is False
        assert r["type_label"] and r["type_icon"] and r["plane_badge"]
    shell_security.assert_no_private_keys(doc["content"], "search_content")


def test_input_validation_and_malformed_fixtures():
    fixture = _fixture()
    with pytest.raises(model.SearchInterfaceError):
        model.SearchInterfaceSession(
            tenant_id=fixture["tenants"]["tenant_a"],
            membership=fixture["memberships"]["tenant_a_active"],
            initial_scope="unknown_scope",
        )
    with pytest.raises(model.SearchInterfaceError):
        model.SearchInterfaceSession(
            tenant_id=fixture["tenants"]["tenant_a"],
            membership=fixture["memberships"]["tenant_a_active"],
            debounce_ms=-1,
        )
    with pytest.raises(model.SearchInterfaceError):
        model.SearchInterfaceSession(
            tenant_id=fixture["tenants"]["tenant_a"],
            membership=fixture["memberships"]["tenant_a_active"],
            limit=0,
        )

    session = _new_session(fixture, initial_scope="catalog")
    with pytest.raises(model.SearchInterfaceError):
        session.handle_key("F12")

    with tempfile.TemporaryDirectory() as tmpdir:
        bad = Path(tmpdir) / "bad.json"
        bad.write_text('{"synthetic": false}', encoding="utf-8")
        with pytest.raises(model.SearchInterfaceError):
            model.load_fixture(bad)


def test_additional_boundaries_navigation_and_denials():
    fixture = _fixture()
    index = _index(fixture)

    # Expired & missing memberships deny fail-closed on private scopes
    expired_session = _new_session(fixture, tenant_key="tenant_expired", initial_scope="inventory")
    expired_doc = expired_session.document()
    assert expired_doc["access"]["status"] == "denied"
    assert expired_doc["access"]["reason"] == "membership_expired"
    assert expired_doc["content"]["results"] == []

    missing_auth = model.authorize_search_scope(
        scope="devices",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        membership=None,
        principal_kind=PrincipalKind.INTERACTIVE_USER,
        scopes={"tenant:read"},
    )
    assert not missing_auth.allowed
    assert missing_auth.denial_reason == "membership_missing"

    # navigate_url executes URL-safe query without tenant_id in URL
    session = _new_session(fixture, initial_scope="catalog")
    nav_doc = session.navigate_url("/search?scope=hardware_catalog&q=aurora&limit=10", now_ms=10)
    assert nav_doc["content"]["state"] == "loading"
    assert nav_doc["route"]["url"] == "/search?scope=hardware_catalog&q=aurora&limit=10"
    settled = session.receive_response(_execute_dispatched(fixture, index, session.dispatched_requests[-1]), now_ms=20)
    assert settled["content"]["state"] == "ready"
    assert settled["content"]["collections_searched"] == ["hardware_catalog"]

    # Space on highlighted option activates it; Shift+Tab exits without trapping focus
    session2 = _new_session(fixture, initial_scope="catalog")
    session2.on_input("nimbus", now_ms=10)
    session2.submit(now_ms=20)
    session2.receive_response(_execute_dispatched(fixture, index, session2.dispatched_requests[-1]), now_ms=30)
    session2.handle_key("ArrowDown")
    session2.handle_key("ArrowDown")
    session2.handle_key("ArrowUp")
    assert session2.document()["search_controls"]["combobox"]["aria_activedescendant"] == "search-result-option-0"
    space_selected = session2.handle_key("Space")
    assert space_selected["content"]["selected"] is not None
    shift_tab = session2.handle_key("Shift+Tab")
    assert shift_tab["wcag"]["focus_trapped"] is False

    # limit < tied top_candidates keeps accurate handle prefixes in top_candidates
    auth_cat = model.authorize_search_scope(
        scope="catalog",
        current_tenant_id=None,
        membership=None,
        principal_kind=PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
    )
    limited = model.execute_scoped_search(
        index,
        auth=auth_cat,
        query="nimbus",
        limit=1,
        request_id="22222222-2222-4222-8222-222222222222",
        metadata_by_id=fixture["metadata_by_id"],
    )
    assert limited["truncated"] is True
    assert limited["ambiguous"] is True
    assert len(limited["top_candidates"]) == 3
    assert any(h.startswith("prd_") for h in limited["top_candidates"])
    assert any(h.startswith("swp_") for h in limited["top_candidates"])
    assert any(h.startswith("pkg_") for h in limited["top_candidates"])

    # HTTP 401/402/422/429 boundary mappings & ambiguous error mapping check
    for status, expected_state, retryable in (
        (401, "denied", False),
        (402, "denied", False),
        (422, "error", False),
        (429, "error", True),
    ):
        s_err = _new_session(fixture, initial_scope="catalog")
        s_err.on_input("nimbus", now_ms=10)
        s_err.submit(now_ms=20)
        req = s_err.dispatched_requests[-1]
        out = s_err.receive_response(
            {
                "request_seq": req["request_seq"],
                "tenant_epoch": req["tenant_epoch"],
                "request_tenant_id": req["request_tenant_id"],
                "scope": req["scope"],
                "http_status": status,
            },
            now_ms=30,
        )
        assert out["content"]["state"] == expected_state
        assert out["content"]["error"]["retryable"] is retryable

    with pytest.raises(model.SearchSecurityError):
        model._safe_error(http_status=400, code="UAD_AUTH_FORBIDDEN")


def test_contract_document_tables_match_implementation():
    fixture = _fixture()
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "SCOPE TABLE") == model.render_scope_table()
    assert _block(doc_text, "RESULT TYPE TABLE") == model.render_result_type_table()
    assert _block(doc_text, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _block(doc_text, "CASE TABLE") == model.render_case_table(fixture)
