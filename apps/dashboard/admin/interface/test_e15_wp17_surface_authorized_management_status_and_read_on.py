"""Offline tests for the E15-17 administrative interface (UAD-E15-WP17-T01, #1150).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Always registers ``sys.modules[spec.name] = mod`` before ``exec_module``.
Covers every acceptance criterion and testing requirement:
- non-admin roles cannot fetch admin data (member, viewer, operator, auditor,
  billing, guest, collector_service, demoted member with stale admin scope,
  missing tenant:admin scope, revoked/expired/missing membership, inactive org,
  cross-org, cross-tenant)
- full Cartesian org x role x session x scope permutation matrix
- expired/revoked/unauthenticated sessions and exact expiry boundary
- redacted read-only queue diagnostics (forbidden raw/identity keys stripped,
  inline UUID/email/IP/MAC/hex/credential scrubbed, source lineage and
  explicit uncertainty preserved, cross-tenant items dropped, tampered
  non-observation items quarantined)
- destructive operations out of scope except explicitly reviewed workflows
- URL/query privacy guards, collection isolation, passive-only capabilities,
  WCAG 2.2 AA semantics, boundary states, and contract document sync.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp17_surface_authorized_management_status_and_read_on_model"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_model():
    spec = importlib.util.spec_from_file_location(MODULE_NAME, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_model()

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-17-admin-interface.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base_payload"]), case["patch"])


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_org_role_fixture_cases():
    fixture = _fixture()
    for case in fixture["org_role_cases"]:
        doc = model.build_admin_interface_view(
            _payload(fixture, case),
            path="/admin",
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )
        exp = case["expected"]
        assert doc["access"]["status"] == exp["access"], case["id"]
        assert doc["access"]["http_status"] == exp["http_status"], case["id"]
        assert doc["access"]["code"] == exp["code"], case["id"]
        assert doc["access"]["reason"] == exp["reason"], case["id"]
        assert doc["access"]["derived_role"] == exp["derived_role"], case["id"]
        assert doc["access"]["fetch_executed"] is exp["fetch_executed"], case["id"]
        assert doc["capabilities"]["destructive_operations_allowed"] is False
        assert doc["capabilities"]["passive_only"] is True
        assert doc["capabilities"]["compute_opt_in_required"] is True

        if exp["access"] == "denied":
            assert doc["content"]["state"] == "denied", case["id"]
            assert doc["content"]["management_status"] is None, case["id"]
            assert doc["content"]["queue_diagnostics"] is None, case["id"]
            assert doc["content"]["reviewed_workflows"] is None, case["id"]
            assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
            assert doc["accessibility"]["announcement"]["role"] == "alert"
            serialized = json.dumps(doc)
            assert "SYNTHETIC-TEST-RAW-PAYLOAD-001" not in serialized
            assert "Example Alpha Research Org" not in serialized
        else:
            assert doc["content"]["state"] == "ready", case["id"]
            assert doc["content"]["management_status"] is not None, case["id"]
            assert doc["content"]["queue_diagnostics"] is not None, case["id"]


def test_cartesian_org_role_session_scope_permutations():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    org_a = fixture["organizations"]["org_alpha"]
    org_b = fixture["organizations"]["org_beta"]
    now = fixture["now"]

    for org_status in ("active", "suspended", "archived"):
        for role in ("owner", "admin", "member", "viewer", "operator", "auditor", "billing", "guest"):
            for session_status in ("active", "expired", "revoked"):
                for has_admin_scope in (True, False):
                    for org_matches in (True, False):
                        payload = copy.deepcopy(fixture["base_payload"])
                        payload["auth_context"]["organization"]["status"] = org_status
                        payload["auth_context"]["membership"]["role"] = role
                        payload["auth_context"]["membership"]["organization_id"] = (
                            org_a if org_matches else org_b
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


def test_expired_and_revoked_session_cases():
    fixture = _fixture()
    for case in fixture["session_cases"]:
        doc = model.build_admin_interface_view(
            _payload(fixture, case),
            path="/admin/diagnostics",
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )
        exp = case["expected"]
        assert doc["access"]["status"] == "denied", case["id"]
        assert doc["access"]["http_status"] == exp["http_status"], case["id"]
        assert doc["access"]["code"] == exp["code"], case["id"]
        assert doc["access"]["reason"] == exp["reason"], case["id"]
        assert doc["access"]["fetch_executed"] is False, case["id"]
        assert doc["content"]["management_status"] is None, case["id"]
        assert doc["content"]["queue_diagnostics"] is None, case["id"]
        assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"


def test_session_expiry_instant_boundary():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    # Just before expiry -> authorized
    doc_before = model.build_admin_interface_view(
        copy.deepcopy(fixture["base_payload"]),
        path="/admin",
        current_tenant_id=tenant_a,
        now="2026-03-10T12:59:59Z",
    )
    assert doc_before["access"]["status"] == "authorized"

    # Exactly at expiry -> fail closed
    doc_at = model.build_admin_interface_view(
        copy.deepcopy(fixture["base_payload"]),
        path="/admin",
        current_tenant_id=tenant_a,
        now="2026-03-10T13:00:00Z",
    )
    assert doc_at["access"]["status"] == "denied"
    assert doc_at["access"]["http_status"] == 401
    assert doc_at["access"]["reason"] == "session_expired"
    assert doc_at["access"]["fetch_executed"] is False


def test_diagnostic_cases_redaction_lineage_and_boundaries():
    fixture = _fixture()
    for case in fixture["diagnostic_cases"]:
        doc = model.build_admin_interface_view(
            _payload(fixture, case),
            path=case["path"],
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )
        exp = case["expected"]
        assert doc["access"]["status"] == exp["access"], case["id"]
        assert doc["content"]["state"] == exp["state"], case["id"]

        serialized = json.dumps(doc)
        for forbidden in exp.get("forbidden_substrings", []):
            assert forbidden not in serialized, (case["id"], forbidden)

        if case["id"] == "redacted-queue-diagnostics-ready":
            diag = doc["content"]["queue_diagnostics"]
            assert diag is not None
            assert diag["redacted"] is True
            assert diag["raw_payload_returned"] is False
            assert diag["returned_count"] == exp["returned_count"]
            assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
            assert diag["aggregates"]["quarantined_non_observation_count"] == exp["quarantined_non_observation_count"]
            for field in exp["withheld_fields"]:
                assert field in diag["withheld_fields_summary"], field

            items_by_id = {item["diagnostic_id"]: item for item in diag["items"]}
            item1 = items_by_id["diag_synthetic_001"]
            assert item1["observed_at"] == "2026-03-10T09:30:00Z"
            assert item1["observed_at_status"] == "known"
            assert "[REDACTED_IP]" in item1["redacted_summary"]
            assert "[REDACTED_EMAIL]" in item1["redacted_summary"]
            assert "[REDACTED_CREDENTIAL]" in item1["redacted_summary"]
            assert item1["lineage"]["source_id"] == "osquery-synthetic-01"
            assert item1["lineage"]["collector_version"] == "osquery-synthetic-1.2.0"

            item2 = items_by_id["diag_synthetic_002"]
            assert item2["observed_at"] is None
            assert item2["observed_at_status"] == "unknown"
            assert "observed_at" in item2["unverified_fields"]
            assert "collector_version" in item2["unverified_fields"]
            assert "[REDACTED_MAC]" in item2["redacted_summary"]
            assert "[REDACTED_UUID]" in item2["redacted_summary"]
            assert "[REDACTED_CREDENTIAL]" in item2["redacted_summary"]

        elif case["id"] == "quarantined-non-observation-item":
            diag = doc["content"]["queue_diagnostics"]
            assert diag["aggregates"]["quarantined_non_observation_count"] == 1
            q_item = next(i for i in diag["items"] if i["diagnostic_id"] == "diag_synthetic_001")
            assert q_item["quarantined_non_observation"] is True
            assert q_item["reason_code"] == "non_observation_kind_quarantined"

        elif case["id"] == "stale-and-partial-management-status":
            mgmt = doc["content"]["management_status"]
            assert mgmt["freshness"] == exp["freshness"]
            assert mgmt["coverage"] == exp["coverage"]
            assert mgmt["count_is_lower_bound"] is exp["count_is_lower_bound"]
            assert mgmt["passive_only"] is True
            assert mgmt["compute_dispatched"] is False

        elif case["id"] == "empty-diagnostics":
            diag = doc["content"]["queue_diagnostics"]
            assert diag["returned_count"] == 0
            assert doc["accessibility"]["announcement"]["aria_live"] == "polite"

        elif case["id"] in {"loading-boundary", "slow-boundary"}:
            assert doc["accessibility"]["aria_busy"] is exp["aria_busy"]
            assert doc["accessibility"]["announcement"]["aria_live"] == exp["politeness"]
            assert doc["content"]["management_status"] is None
            assert doc["content"]["queue_diagnostics"] is None

        elif case["id"] == "error-503-boundary":
            assert doc["content"]["error"]["code"] == exp["error_code"]
            assert doc["accessibility"]["aria_busy"] is False
            assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
            assert doc["accessibility"]["announcement"]["focus"] == "alert-region"


def test_workflow_cases_and_destructive_operations_out_of_scope():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    for case in fixture["workflow_cases"]:
        auth_ctx = copy.deepcopy(fixture["base_payload"]["auth_context"])
        auth_ctx["membership"]["role"] = case["role"]
        auth_ctx["session"]["status"] = case["session_status"]
        res = model.evaluate_workflow_action(
            auth_ctx,
            current_tenant_id=tenant_a,
            now=fixture["now"],
            action_id=case["action_id"],
            workflow_review=case["workflow_review"],
            confirmation=case["confirmation"],
        )
        exp = case["expected"]
        assert res["allowed"] is exp["allowed"], case["id"]
        assert res["executed"] is exp["executed"], case["id"]
        assert res["http_status"] == exp["http_status"], case["id"]
        assert res["code"] == exp["code"], case["id"]
        assert res["reason"] == exp["reason"], case["id"]
        if exp["allowed"]:
            assert res["review_verified"] is True
            assert res["audit_event"]["payload_redacted"] is True
            assert "tenant_id" not in res["audit_event"]
        else:
            assert res["audit_event"] is None

    # Every declared destructive operation is unconditionally denied even for owner
    owner_ctx = copy.deepcopy(fixture["base_payload"]["auth_context"])
    owner_ctx["membership"]["role"] = "owner"
    for op in model.DESTRUCTIVE_OPERATIONS:
        res = model.evaluate_workflow_action(
            owner_ctx,
            current_tenant_id=tenant_a,
            now=fixture["now"],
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
        assert res["reason"] == "destructive_operation_out_of_scope", op


def test_url_and_query_privacy_and_filtering():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    # Valid query roundtrip & filtering
    route, q = model.parse_admin_path(
        "/admin/diagnostics?section=queue_diagnostics&stage=dead_letter&source_namespace=osquery&status=dead_lettered&sort=attempts_used&order=asc&page_size=10"
    )
    assert route.name == "admin-diagnostics"
    rt_route, rt_q = model.parse_admin_path(f"/admin/diagnostics?{q.to_query()}")
    assert rt_route == route and rt_q == q

    filtered_doc = model.build_admin_interface_view(
        copy.deepcopy(fixture["base_payload"]),
        path=f"/admin/diagnostics?{q.to_query()}",
        current_tenant_id=tenant_a,
        now=fixture["now"],
    )
    assert filtered_doc["content"]["management_status"] is None
    assert filtered_doc["content"]["queue_diagnostics"]["total_matching"] == 1
    assert filtered_doc["content"]["queue_diagnostics"]["items"][0]["diagnostic_id"] == "diag_synthetic_001"

    # Private keys / private values / traversal rejected
    bad_paths = [
        "/admin/../secrets",
        "/admin?tenant_id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "/admin?device_id=cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "/admin?serial=SYNTHETIC-001",
        "/admin?session_id=sess_123",
        "/admin?token=placeholder-test",
        "/admin?stage=dev_0123456789abcdef",
        "/admin?stage=invalid_stage",
        "/admin?page_size=0",
        "/admin?page_size=101",
        "/admin/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "/unknown-admin-route",
    ]
    for bad in bad_paths:
        with pytest.raises(model.AdminInterfaceContractError):
            model.parse_admin_path(bad)


def test_payload_tenant_and_collection_boundaries():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    # Payload tenant mismatch raises security error
    mismatch_payload = copy.deepcopy(fixture["base_payload"])
    mismatch_payload["tenant_id"] = fixture["tenants"]["tenant_b"]
    with pytest.raises(model.AdminInterfaceSecurityError) as exc_info:
        model.build_admin_interface_view(
            mismatch_payload, path="/admin", current_tenant_id=tenant_a, now=fixture["now"]
        )
    assert exc_info.value.code == "tenant_scope_mismatch"

    # Non-user_data collection rejected
    bad_coll_payload = copy.deepcopy(fixture["base_payload"])
    bad_coll_payload["management_status"]["collection"] = "hardware_catalog"
    with pytest.raises(model.AdminInterfaceSecurityError) as exc_info2:
        model.build_admin_interface_view(
            bad_coll_payload, path="/admin", current_tenant_id=tenant_a, now=fixture["now"]
        )
    assert exc_info2.value.code == "invalid_collection_boundary"

    # Future refresh timestamp rejected
    future_payload = copy.deepcopy(fixture["base_payload"])
    future_payload["management_status"]["refreshed_at"] = "2026-03-11T00:00:00Z"
    with pytest.raises(model.AdminInterfaceContractError) as exc_info3:
        model.build_admin_interface_view(
            future_payload, path="/admin", current_tenant_id=tenant_a, now=fixture["now"]
        )
    assert exc_info3.value.code == "future_refresh_timestamp"


def test_scrubber_and_accessibility_invariants():
    scrubbed = model.scrub_diagnostic_text(
        "Bearer fake-test-bearer-token from 203.0.113.5 user=test@example.com "
        "id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa mac=00:11:22:33:44:55 "
        "hex=0123456789abcdef0123456789abcdef"
    )
    assert "203.0.113.5" not in scrubbed
    assert "test@example.com" not in scrubbed
    assert "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" not in scrubbed
    assert "00:11:22:33:44:55" not in scrubbed
    assert "0123456789abcdef0123456789abcdef" not in scrubbed
    assert "fake-test-bearer-token" not in scrubbed

    fixture = _fixture()
    doc = model.build_admin_interface_view(
        copy.deepcopy(fixture["base_payload"]),
        path="/admin",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    a11y = doc["accessibility"]
    assert a11y["target_size_px"] == 44
    assert a11y["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert a11y["non_color_only"] is True
    assert a11y["skip_link"]["href"] == "#main-content"
    assert a11y["skip_link"]["first_focusable"] is True
    assert [lm["role"] for lm in a11y["landmarks"]] == ["banner", "navigation", "main", "contentinfo"]
    assert a11y["keyboard"] == list(shell_a11y.KEYBOARD)


def test_contract_document_sync():
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == model.render_route_table()
    assert _block(text, "ROLE TABLE") == model.render_role_matrix_table()
    assert _block(text, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _block(text, "WORKFLOW TABLE") == model.render_workflow_policy_table()

    fixture = _fixture()
    for group in ("org_role_cases", "session_cases", "diagnostic_cases", "workflow_cases"):
        ids = [c["id"] for c in fixture[group]]
        assert len(set(ids)) == len(ids), group
        for case_id in ids:
            assert case_id in text, f"{case_id} missing from {DOC_PATH.name}"
