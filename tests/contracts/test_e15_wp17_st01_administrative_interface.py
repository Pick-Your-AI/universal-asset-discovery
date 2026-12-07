"""Offline contract tests for UAD-E15-WP17-T01-ST01 (#1173).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/admin/interface/`` against the parent T01 module
(``apps/dashboard/admin/interface/e15_wp17_surface_authorized_management_status_and_read_on_model.py``),
covering:
  - Synthetic org/role/scope/membership/tenant permutations (fail-closed)
  - Expired, revoked, unauthenticated, and boundary session evaluations
  - Redacted read-only queue diagnostics, cross-tenant filtering, quarantine,
    UTC Z normalization, source lineage, and explicit unknown/unverified fields
  - Management status passive-only / user_data isolation and freshness/coverage
  - Out-of-scope destructive operations vs approved reviewed workflows
  - URL/query privacy guards, WCAG 2.2 AA semantics, and fixture loader safety

Python 3.12+ stdlib only, 100% offline, synthetic data only.
Always registers ``sys.modules[spec.name] = mod`` before ``exec_module``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

MODEL_MODULE_NAME = "e15_wp17_surface_authorized_management_status_and_read_on_model"
MODEL_MODULE_PATH = (
    ROOT / "apps" / "dashboard" / "admin" / "interface" / f"{MODEL_MODULE_NAME}.py"
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_module(MODEL_MODULE_NAME, MODEL_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "admin" / "interface"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "admin" / "interface" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-17-admin-interface.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = model.load_fixture(CONTROLS_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "AdminInterfaceContractError": model.AdminInterfaceContractError,
    "AdminInterfaceSecurityError": model.AdminInterfaceSecurityError,
}


def _patched_payload(case: dict[str, Any]) -> dict[str, Any]:
    return model.apply_patch(copy.deepcopy(CASES_DATA["base_payload"]), case["patch"])


def _auth_context_for(role: str, session_status: str) -> dict[str, Any]:
    auth_ctx = copy.deepcopy(CASES_DATA["base_payload"]["auth_context"])
    auth_ctx["membership"]["role"] = role
    auth_ctx["session"]["status"] = session_status
    return auth_ctx


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1173
        assert data["work_item"] == "UAD-E15-WP17-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP17-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8").lower()
    assert "synthetic" in readme_text
    assert "cases.json" in readme_text
    assert "negative-controls.json" in readme_text


@pytest.mark.parametrize("case", CASES_DATA["org_role_cases"], ids=lambda c: c["id"])
def test_org_role_and_tenant_permutations(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    doc = model.build_admin_interface_view(
        _patched_payload(case),
        path=case["path"],
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    exp = case["expected"]
    assert doc["route"]["plane"] == "private_user_device"
    assert doc["route"]["collection"] == "user_data"
    assert doc["access"]["status"] == exp["access"]
    assert doc["access"]["http_status"] == exp["http_status"]
    assert doc["access"]["code"] == exp["code"]
    assert doc["access"]["reason"] == exp["reason"]
    assert doc["access"]["derived_role"] == exp["derived_role"]
    assert doc["access"]["fetch_executed"] is exp["fetch_executed"]
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "destructive_operations_allowed": False,
        "actions": [],
    }

    if exp["access"] == "denied":
        assert doc["content"]["state"] == "denied"
        assert doc["content"]["management_status"] is None
        assert doc["content"]["queue_diagnostics"] is None
        assert doc["content"]["reviewed_workflows"] is None
        assert doc["accessibility"]["aria_busy"] is False
        assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
        assert doc["accessibility"]["announcement"]["role"] == "alert"
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"
        serialized = json.dumps(doc)
        assert "SYNTHETIC-TEST-RAW-PAYLOAD-001" not in serialized
        assert "Example Alpha Synthetic Research Org" not in serialized
    else:
        assert doc["content"]["state"] == "ready"
        assert doc["content"]["management_status"] is not None
        assert doc["content"]["management_status"]["collection"] == "user_data"
        assert doc["content"]["management_status"]["passive_only"] is True
        assert doc["content"]["management_status"]["compute_dispatched"] is False
        assert doc["accessibility"]["announcement"]["aria_live"] == "polite"


def test_cartesian_org_role_session_scope_matrix() -> None:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    org_alpha = CASES_DATA["organizations"]["org_alpha"]
    org_beta = CASES_DATA["organizations"]["org_beta"]
    now = CASES_DATA["now"]

    for org_status in ("active", "suspended", "archived"):
        for role in ("owner", "admin", "member", "viewer", "operator", "auditor", "billing", "guest"):
            for session_status in ("active", "expired", "revoked"):
                for has_admin_scope in (True, False):
                    for org_matches in (True, False):
                        payload = copy.deepcopy(CASES_DATA["base_payload"])
                        payload["auth_context"]["organization"]["status"] = org_status
                        payload["auth_context"]["membership"]["role"] = role
                        payload["auth_context"]["membership"]["organization_id"] = (
                            org_alpha if org_matches else org_beta
                        )
                        payload["auth_context"]["session"]["status"] = session_status
                        payload["auth_context"]["principal"]["scopes"] = (
                            ["tenant:read", "tenant:admin"] if has_admin_scope else ["tenant:read"]
                        )
                        doc = model.build_admin_interface_view(
                            payload,
                            path="/admin",
                            current_tenant_id=tenant_a,
                            now=now,
                        )
                        should_allow = (
                            org_status == "active"
                            and role in {"owner", "admin"}
                            and session_status == "active"
                            and has_admin_scope
                            and org_matches
                        )
                        if should_allow:
                            assert doc["access"]["status"] == "authorized"
                            assert doc["access"]["fetch_executed"] is True
                            assert doc["content"]["management_status"] is not None
                        else:
                            assert doc["access"]["status"] == "denied"
                            assert doc["access"]["fetch_executed"] is False
                            assert doc["content"]["management_status"] is None
                            assert doc["content"]["queue_diagnostics"] is None
                            assert doc["content"]["reviewed_workflows"] is None


@pytest.mark.parametrize("case", CASES_DATA["session_cases"], ids=lambda c: c["id"])
def test_session_expiry_revocation_and_unauthenticated_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    doc = model.build_admin_interface_view(
        _patched_payload(case),
        path="/admin/diagnostics",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=case["now"],
    )
    exp = case["expected"]
    assert doc["access"]["status"] == exp["access"]
    assert doc["access"]["http_status"] == exp["http_status"]
    assert doc["access"]["code"] == exp["code"]
    assert doc["access"]["reason"] == exp["reason"]
    assert doc["access"]["fetch_executed"] is exp["fetch_executed"]

    if exp["access"] == "denied":
        assert doc["content"]["state"] == "denied"
        assert doc["content"]["management_status"] is None
        assert doc["content"]["queue_diagnostics"] is None
        assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"
    else:
        assert doc["content"]["state"] == "ready"
        assert doc["content"]["queue_diagnostics"] is not None


@pytest.mark.parametrize("case", CASES_DATA["diagnostic_cases"], ids=lambda c: c["id"])
def test_diagnostic_redaction_quarantine_lineage_and_boundaries(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    doc = model.build_admin_interface_view(
        _patched_payload(case),
        path=case["path"],
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    exp = case["expected"]
    assert doc["access"]["status"] == exp["access"]
    assert doc["content"]["state"] == exp["state"]

    serialized = json.dumps(doc)
    for forbidden in exp.get("forbidden_substrings", ()):
        assert forbidden not in serialized, f"{case['id']}: leaked {forbidden!r}"

    if case["id"] == "redacted-queue-diagnostics-ready":
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["redacted"] is True
        assert diag["raw_payload_returned"] is False
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
        assert (
            diag["aggregates"]["quarantined_non_observation_count"]
            == exp["quarantined_non_observation_count"]
        )
        for field in exp["withheld_fields"]:
            assert field in diag["withheld_fields_summary"], field

        by_id = {item["diagnostic_id"]: item for item in diag["items"]}
        for item_id, item_exp in exp["item_assertions"].items():
            item = by_id[item_id]
            assert item["raw_payload_returned"] is False
            assert item["payload_redacted"] is True
            assert item["observed_at"] == item_exp["observed_at"]
            assert item["observed_at_status"] == item_exp["observed_at_status"]
            if "source_id" in item_exp:
                assert item["lineage"]["source_id"] == item_exp["source_id"]
            if "collector_version" in item_exp:
                assert item["lineage"]["collector_version"] == item_exp["collector_version"]
            if "unverified_fields" in item_exp:
                for uf in item_exp["unverified_fields"]:
                    assert uf in item["unverified_fields"]
            for token in item_exp["redacted_tokens"]:
                assert token in item["redacted_summary"]

    elif case["id"] == "quarantined-non-observation-item":
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
        assert (
            diag["aggregates"]["quarantined_non_observation_count"]
            == exp["quarantined_non_observation_count"]
        )
        q_item = next(
            item for item in diag["items"] if item["diagnostic_id"] == exp["quarantined_item_id"]
        )
        assert q_item["quarantined_non_observation"] is True
        assert q_item["reason_code"] == exp["quarantined_reason_code"]

    elif case["id"] == "filtered-sorted-paginated-diagnostics":
        if exp.get("management_status_hidden"):
            assert doc["content"]["management_status"] is None
        if exp.get("reviewed_workflows_hidden"):
            assert doc["content"]["reviewed_workflows"] is None
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["total_matching"] == exp["total_matching"]
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["items"][0]["diagnostic_id"] == exp["first_item_id"]

    elif case["id"] == "stale-and-partial-management-status":
        mgmt = doc["content"]["management_status"]
        assert mgmt is not None
        assert mgmt["freshness"] == exp["freshness"]
        assert mgmt["coverage"] == exp["coverage"]
        assert mgmt["count_is_lower_bound"] is exp["count_is_lower_bound"]
        assert mgmt["passive_only"] is True
        assert mgmt["compute_dispatched"] is False

    elif case["id"] == "unknown-refresh-management-status":
        mgmt = doc["content"]["management_status"]
        assert mgmt is not None
        assert mgmt["freshness"] == exp["freshness"]
        assert mgmt["coverage"] == exp["coverage"]
        assert mgmt["count_is_lower_bound"] is exp["count_is_lower_bound"]
        assert mgmt["status_label"] == exp["status_label"]
        assert mgmt["unverified_fields"] == exp["unverified_fields"]

    elif case["id"] == "empty-diagnostics":
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
        assert doc["accessibility"]["aria_busy"] is exp["aria_busy"]
        assert doc["accessibility"]["announcement"]["aria_live"] == exp["politeness"]

    elif case["id"] in {"loading-boundary", "slow-boundary"}:
        assert doc["accessibility"]["aria_busy"] is exp["aria_busy"]
        assert doc["accessibility"]["announcement"]["aria_live"] == exp["politeness"]
        assert doc["content"]["management_status"] is None
        assert doc["content"]["queue_diagnostics"] is None
        assert doc["content"]["reviewed_workflows"] is None

    elif case["id"] == "error-503-boundary":
        assert doc["content"]["error"]["code"] == exp["error_code"]
        assert doc["accessibility"]["aria_busy"] is exp["aria_busy"]
        assert doc["accessibility"]["announcement"]["aria_live"] == exp["politeness"]
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"


@pytest.mark.parametrize("case", CASES_DATA["workflow_cases"], ids=lambda c: c["id"])
def test_reviewed_workflows_authorized(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    res = model.evaluate_workflow_action(
        _auth_context_for(case["role"], case["session_status"]),
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        action_id=case["action_id"],
        workflow_review=case["workflow_review"],
        confirmation=case["confirmation"],
    )
    exp = case["expected"]
    assert res["allowed"] is exp["allowed"]
    assert res["executed"] is exp["executed"]
    assert res["http_status"] == exp["http_status"]
    assert res["code"] == exp["code"]
    assert res["reason"] == exp["reason"]
    assert res["review_verified"] is True
    assert res["destructive"] is False
    assert res["audit_event"] is not None
    assert res["audit_event"]["payload_redacted"] is True
    assert "tenant_id" not in res["audit_event"]


@pytest.mark.parametrize("case", CASES_DATA["route_query_cases"], ids=lambda c: c["id"])
def test_route_and_safe_query_round_trip(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    route, query = model.parse_admin_path(case["path"])
    assert route.name == case["expected_name"]
    assert route.template == case["expected_template"]
    assert route.plane.value == "private_user_device"
    assert route.collection == "user_data"
    assert route.required_scope == "tenant:admin"
    assert route.read_only is True
    assert query.to_query() == case["expected_query"]

    rebuilt = route.template if not query.to_query() else f"{route.template}?{query.to_query()}"
    rt_route, rt_query = model.parse_admin_path(rebuilt)
    assert rt_route == route
    assert rt_query == query


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["destructive_workflow_controls"], ids=lambda c: c["id"]
)
def test_negative_control_destructive_operations_out_of_scope(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    res = model.evaluate_workflow_action(
        _auth_context_for(ctrl_case["role"], ctrl_case["session_status"]),
        current_tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
        now=CONTROLS_DATA["now"],
        action_id=ctrl_case["action_id"],
        workflow_review=ctrl_case["workflow_review"],
        confirmation=ctrl_case["confirmation"],
    )
    exp = ctrl_case["expected"]
    assert res["allowed"] is exp["allowed"]
    assert res["executed"] is exp["executed"]
    assert res["destructive"] is exp["destructive"]
    assert res["http_status"] == exp["http_status"]
    assert res["code"] == exp["code"]
    assert res["reason"] == exp["reason"]
    assert res["audit_event"] is None


def test_negative_control_all_declared_destructive_operations_blocked_for_owner() -> None:
    owner_ctx = _auth_context_for("owner", "active")
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    for op in model.DESTRUCTIVE_OPERATIONS:
        res = model.evaluate_workflow_action(
            owner_ctx,
            current_tenant_id=tenant_a,
            now=CONTROLS_DATA["now"],
            action_id=op,
            workflow_review={
                "review_status": "approved",
                "reviewer_id": "sec_synthetic_reviewer",
                "reviewed_at": "2026-03-10T10:00:00Z",
                "ticket_ref": "SYNTH-REV-999",
            },
            confirmation=True,
        )
        assert res["allowed"] is False, op
        assert res["executed"] is False, op
        assert res["destructive"] is True, op
        assert res["http_status"] == 403, op
        assert res["code"] == "UAD_AUTH_FORBIDDEN", op
        assert res["reason"] == "destructive_operation_out_of_scope", op
        assert res["audit_event"] is None, op


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["workflow_review_controls"], ids=lambda c: c["id"]
)
def test_negative_control_workflow_review_and_confirmation_gates(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    res = model.evaluate_workflow_action(
        _auth_context_for(ctrl_case["role"], ctrl_case["session_status"]),
        current_tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
        now=CONTROLS_DATA["now"],
        action_id=ctrl_case["action_id"],
        workflow_review=ctrl_case["workflow_review"],
        confirmation=ctrl_case["confirmation"],
    )
    exp = ctrl_case["expected"]
    assert res["allowed"] is exp["allowed"]
    assert res["executed"] is exp["executed"]
    assert res["http_status"] == exp["http_status"]
    assert res["code"] == exp["code"]
    assert res["reason"] == exp["reason"]
    assert res["audit_event"] is None


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["url_and_query_security_controls"], ids=lambda c: c["id"]
)
def test_negative_control_url_and_query_security(ctrl_case: dict[str, Any]) -> None:
    assert ctrl_case["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        model.parse_admin_path(ctrl_case["path"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["payload_and_boundary_controls"], ids=lambda c: c["id"]
)
def test_negative_control_payload_and_boundary_validation(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        model.build_admin_interface_view(
            _patched_payload(ctrl_case),
            path="/admin",
            current_tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
            now=CONTROLS_DATA["now"],
        )
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["text_scrubber_controls"], ids=lambda c: c["id"]
)
def test_negative_control_text_scrubber(ctrl_case: dict[str, Any]) -> None:
    assert ctrl_case["synthetic"] is True
    scrubbed = model.scrub_diagnostic_text(ctrl_case["input"])
    assert len(scrubbed) <= model.MAX_SUMMARY_LENGTH
    for forbidden in ctrl_case["forbidden_substrings"]:
        assert forbidden not in scrubbed
    for token in ctrl_case.get("expected_tokens", ()):
        assert token in scrubbed
    if "expected_exact" in ctrl_case:
        assert scrubbed == ctrl_case["expected_exact"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"]
)
def test_negative_control_fixture_loader_requires_synthetic_true(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl_case["payload"], tmp)
        tmp.flush()
        with pytest.raises(exc_type) as exc_info:
            model.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl_case["expected_code"]


def test_accessibility_and_contract_doc_invariants() -> None:
    doc = model.build_admin_interface_view(
        copy.deepcopy(CASES_DATA["base_payload"]),
        path="/admin",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    a11y = doc["accessibility"]
    assert a11y["target_size_px"] == 44
    assert a11y["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert a11y["non_color_only"] is True
    assert a11y["skip_link"]["href"] == "#main-content"
    assert a11y["skip_link"]["first_focusable"] is True
    assert [lm["role"] for lm in a11y["landmarks"]] == [
        "banner",
        "navigation",
        "main",
        "contentinfo",
    ]
    assert a11y["keyboard"] == list(shell_a11y.KEYBOARD)

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/uad/e15/admin/interface/" in doc_text
    assert model.render_route_table() in doc_text
    assert model.render_role_matrix_table() in doc_text
    assert model.render_boundary_table() in doc_text
    assert model.render_workflow_policy_table() in doc_text
