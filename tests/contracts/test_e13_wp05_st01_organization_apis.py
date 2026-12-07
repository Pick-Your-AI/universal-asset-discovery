"""Offline contract tests for UAD-E13-WP05-T01-ST01 (#981).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/organizations/membership/`` against the parent T01
module (``services/api/organizations/membership/membership_service.py`` and
``membership_models.py``), covering mocked membership removal and
leader/member difference. Python 3.12+ stdlib only, 100% offline, synthetic
data only.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.organizations.membership import membership_models as models  # noqa: E402
from services.api.organizations.membership import membership_service as service  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "organizations" / "membership"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-05-organizations-membership.md"

SECRET = b"synthetic-e13-membership-cursor-secret-32"

CASES_DATA = service.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _principal(name: str | None):
    if name is None:
        return None
    raw = CASES_DATA["principals"][name]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
            tenant_id=_tenant(raw["tenant_id"]),
            credential_id=raw["credential_id"],
            collector_type=raw["collector_type"],
            scopes=frozenset(raw["scopes"]),
            issuer=raw["issuer"],
            audience=raw["audience"],
            issued_at=_dt(raw["issued_at"]),
            expires_at=_dt(raw["expires_at"]),
        )
    return InteractiveUserPrincipal(
        principal_id=raw["principal_id"],
        subject_id=raw["subject_id"],
        tenant_id=_tenant(raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _target_id(case: dict) -> str:
    if "target_id" in case:
        return case["target_id"]
    return CASES_DATA["principals"][case["target"]]["principal_id"]


def _path(path_tenant: str, op: str, target_id: str | None = None) -> str:
    base = f"/api/v1/tenants/{_tenant(path_tenant)}/memberships"
    if op in {"get", "patch"}:
        assert target_id is not None
        return f"{base}/{target_id}"
    return base


def _context(
    context_tenant: str | None,
    *,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=CASES_DATA["request_id"],
        plane=plane,
        tenant_id=_tenant(context_tenant) if context_tenant is not None else None,
    )


def _store() -> service.MembershipStore:
    return service.MembershipStore(CASES_DATA["memberships"])


def _assert_no_tenant_leak(response: service.MembershipResponse, label: str) -> None:
    serialized = json.dumps(response.document)
    for tenant_uuid in CASES_DATA["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant_id {tenant_uuid}"


def _serve_single(
    store: service.MembershipStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal,
    query=None,
    body=None,
) -> service.MembershipResponse:
    response = service.serve(
        store,
        method=method,
        path=path,
        context=context,
        principal=principal,
        secret=SECRET,
        query=query,
        body=body,
        now=CASES_DATA["now"],
    )
    _assert_no_tenant_leak(response, f"{method} {path}")
    return response


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert "synthetic" in CASES_DATA["description"].lower()
    assert CONTROLS_DATA["issue"] == 981
    assert CONTROLS_DATA["work_item"] == "UAD-E13-WP05-T01-ST01"
    assert CONTROLS_DATA["parent_work_item"] == "UAD-E13-WP05-T01"
    assert CONTROLS_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_categories = {"leader_member_difference", "mocked_membership_removal"}
    assert required_categories <= {case["category"] for case in CASES}
    assert required_categories <= {ctrl["category"] for ctrl in CONTROLS}
    assert models.ROLES == ("owner", "admin", "member")
    assert [models.ROLE_RANK[role] for role in models.ROLES] == [3, 2, 1]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_organization_membership_fixture_cases(case: dict) -> None:
    store = _store()
    op = case["op"]
    expected = case["expected"]

    if op in {"list", "get", "patch"}:
        method = "PATCH" if op == "patch" else "GET"
        target_id = _target_id(case) if op in {"get", "patch"} else None
        audit_before = len(store.audit_events)
        response = _serve_single(
            store,
            method=method,
            path=_path(case["path_tenant"], op, target_id),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            query=case.get("query"),
            body=case.get("body"),
        )
        assert response.http_status == expected["http_status"], case["id"]
        doc = response.document
        if "code" in expected:
            assert doc.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(doc["items"]) == expected["items"], case["id"]
        if "member_ids" in expected:
            actual_ids = [item["membership"]["member_id"] for item in doc["items"]]
            assert actual_ids == expected["member_ids"], case["id"]
        if "visibilities" in expected:
            actual_vis = {
                item["membership"]["member_id"]: item["visibility"]
                for item in doc["items"]
            }
            assert actual_vis == expected["visibilities"], case["id"]
        if "visibility" in expected:
            assert doc["visibility"] == expected["visibility"], case["id"]
        if "role" in expected:
            assert doc["membership"]["role"] == expected["role"], case["id"]
        if "version" in expected:
            assert doc["membership"]["version"] == expected["version"], case["id"]
        if "audit" in expected:
            has_audit = doc.get("audit_event") is not None
            assert has_audit is expected["audit"], case["id"]
            if expected["audit"]:
                assert len(store.audit_events) == audit_before + 1
                event = store.audit_events[-1]
                assert isinstance(event, models.AuditEvent)
                assert event.before_role == expected["before_role"]
                assert event.after_role == expected["after_role"]
                assert "tenant_id" not in json.dumps(doc["audit_event"])
                with pytest.raises(FrozenInstanceError):
                    event.after_role = "member"
            else:
                assert len(store.audit_events) == audit_before

    elif op == "pagination_cursor_check":
        resp = _serve_single(
            store,
            method="GET",
            path=_path(case["path_tenant"], "list"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            query=case["query"],
        )
        assert resp.http_status == expected["http_status"]
        assert len(resp.document["items"]) == expected["items"]
        assert [
            item["membership"]["member_id"] for item in resp.document["items"]
        ] == expected["member_ids"]
        cursor = resp.document["next_cursor"]
        assert bool(cursor) is expected["next_cursor"]
        owner_id = CASES_DATA["principals"][case["principal"]]["principal_id"]
        decoded = pagination.decode_cursor(
            cursor,
            SECRET,
            resource=f"memberships:viewer={owner_id}:role=owner",
            tenant_id=_tenant(case["path_tenant"]),
            now=CASES_DATA["now"],
        )
        assert decoded.last_key == expected["expected_last_key"]

    elif op == "coowner_demotion_lifecycle":
        tenant_id = _tenant(case["path_tenant"])
        coowner_id = CASES_DATA["principals"][case["coowner"]]["principal_id"]
        promote_resp = _serve_single(
            store,
            method="PATCH",
            path=_path(case["path_tenant"], "patch", coowner_id),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body={
                "expected_version": 1,
                "role": "owner",
                "reason": "Synthetic promotion of co-owner before self-demotion",
            },
        )
        assert promote_resp.http_status == 200
        self_id = CASES_DATA["principals"][case["principal"]]["principal_id"]
        demote_resp = _serve_single(
            store,
            method="PATCH",
            path=_path(case["path_tenant"], "patch", self_id),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body={
                "expected_version": 2,
                "role": "admin",
                "reason": "Synthetic voluntary demotion while co-owner remains",
            },
        )
        assert demote_resp.http_status == expected["http_status"]
        assert demote_resp.document["membership"]["role"] == expected["role"]
        assert demote_resp.document["membership"]["version"] == expected["version"]
        assert (demote_resp.document.get("audit_event") is not None) is expected["audit"]
        active_owners = [
            record
            for record in store.list(tenant_id)
            if record.role == "owner" and record.status == "active"
        ]
        assert len(active_owners) == expected["remaining_active_owners"]
        assert len(store.audit_events) == 2

    elif op == "removal_lifecycle":
        principal = _principal(case["principal"])
        tenant_id = _tenant(case["path_tenant"])
        before = _serve_single(
            store,
            method="GET",
            path=_path(case["path_tenant"], "list"),
            context=_context(case["context_tenant"]),
            principal=principal,
        )
        assert before.http_status == expected["before_http_status"]
        assert len(before.document["items"]) == expected["before_items"]

        if case["removal_mode"] == "revoked":
            existing = store.get(tenant_id, principal.principal_id)
            assert existing is not None
            store.put(replace(existing, status="revoked"))
        elif case["removal_mode"] == "deleted":
            store._records.pop((tenant_id, principal.principal_id))
        else:
            pytest.fail(f"Unknown removal_mode {case['removal_mode']!r}")

        after_list = _serve_single(
            store,
            method="GET",
            path=_path(case["path_tenant"], "list"),
            context=_context(case["context_tenant"]),
            principal=principal,
        )
        assert after_list.http_status == expected["after_http_status"]
        assert after_list.document["code"] == expected["after_code"]
        assert "items" not in after_list.document

        target_id = _target_id(case)
        after_get = _serve_single(
            store,
            method="GET",
            path=_path(case["path_tenant"], "get", target_id),
            context=_context(case["context_tenant"]),
            principal=principal,
        )
        assert after_get.http_status == expected["after_http_status"]
        assert after_get.document["code"] == expected["after_code"]
        assert "membership" not in after_get.document

        if "leader_verifier" in case:
            leader_get = _serve_single(
                store,
                method="GET",
                path=_path(case["path_tenant"], "get", principal.principal_id),
                context=_context(case["context_tenant"]),
                principal=_principal(case["leader_verifier"]),
            )
            assert leader_get.http_status == expected["leader_after_get_status"]
            assert leader_get.document["code"] == expected["leader_after_get_code"]

    else:
        pytest.fail(f"Unsupported case op {op!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_organization_membership_negative_controls(control: dict) -> None:
    expected = control["expected"]
    assert expected["must_deny"] is True
    operation = control["operation"]

    if operation == "removal_fails_closed":
        for subject in control["subjects"]:
            store = _store()
            principal = _principal(subject["principal"])
            tenant_id = _tenant(control["path_tenant"])
            before = _serve_single(
                store,
                method="GET",
                path=_path(control["path_tenant"], "list"),
                context=_context(control["context_tenant"]),
                principal=principal,
            )
            assert before.http_status == expected["before_http_status"]

            mode = subject["removal_status"]
            if mode in {"revoked", "expired"}:
                record = store.get(tenant_id, principal.principal_id)
                assert record is not None
                store.put(replace(record, status=mode))
            elif mode == "deleted":
                store._records.pop((tenant_id, principal.principal_id))
            else:
                pytest.fail(f"Unsupported removal_status {mode!r}")

            audit_before = len(store.audit_events)
            for method, path, body in (
                ("GET", _path(control["path_tenant"], "list"), None),
                ("GET", _path(control["path_tenant"], "get", principal.principal_id), None),
                (
                    "PATCH",
                    _path(control["path_tenant"], "patch", principal.principal_id),
                    {"expected_version": 1, "role": "owner", "reason": "Synthetic post-removal attempt"},
                ),
            ):
                resp = _serve_single(
                    store,
                    method=method,
                    path=path,
                    context=_context(control["context_tenant"]),
                    principal=principal,
                    body=body,
                )
                assert resp.http_status == expected["after_http_status"]
                assert resp.document["code"] == expected["code"]
                for key in expected["forbidden_response_keys"]:
                    assert key not in resp.document
            assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "indistinguishable_peer_lookup":
        store = _store()
        principal = _principal(control["principal"])
        peer_id = CASES_DATA["principals"][control["peer_target"]]["principal_id"]
        unknown_id = control["unknown_member_id"]
        ctx = _context(control["context_tenant"])
        docs = []
        for path, query in (
            (_path(control["path_tenant"], "get", peer_id), None),
            (_path(control["path_tenant"], "get", unknown_id), None),
            (_path(control["path_tenant"], "list"), f"member_id={peer_id}"),
            (_path(control["path_tenant"], "list"), f"member_id={unknown_id}"),
        ):
            resp = _serve_single(store, method="GET", path=path, context=ctx, principal=principal, query=query)
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            docs.append(resp.document)
        if expected["byte_identical_error_docs"]:
            assert all(doc == docs[0] for doc in docs[1:])

    elif operation == "forbidden_member_filters":
        store = _store()
        principal = _principal(control["principal"])
        ctx = _context(control["context_tenant"])
        for query in control["queries"]:
            resp = _serve_single(
                store,
                method="GET",
                path=_path(control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
                query=query,
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]

    elif operation == "unauthorized_role_mutations":
        store = _store()
        audit_before = len(store.audit_events)
        for attempt in control["attempts"]:
            target_id = CASES_DATA["principals"][attempt["target"]]["principal_id"]
            before_record = store.get(_tenant(control["path_tenant"]), target_id)
            resp = _serve_single(
                store,
                method="PATCH",
                path=_path(control["path_tenant"], "patch", target_id),
                context=_context(control["context_tenant"]),
                principal=_principal(attempt["principal"]),
                body=attempt["body"],
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            assert store.get(_tenant(control["path_tenant"]), target_id) == before_record
        assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "last_owner_and_self_promotion_guard":
        store = _store()
        audit_before = len(store.audit_events)
        owner_id = CASES_DATA["principals"][control["principal"]]["principal_id"]
        demote = _serve_single(
            store,
            method="PATCH",
            path=_path(control["path_tenant"], "patch", owner_id),
            context=_context(control["context_tenant"]),
            principal=_principal(control["principal"]),
            body=control["demote_body"],
        )
        assert demote.http_status == expected["demote_http_status"]
        assert demote.document["code"] == expected["demote_code"]
        assert demote.document["details"]["reason"] == expected["demote_reason"]

        self_owner = _serve_single(
            store,
            method="PATCH",
            path=_path(control["path_tenant"], "patch", owner_id),
            context=_context(control["context_tenant"]),
            principal=_principal(control["principal"]),
            body=control["self_owner_body"],
        )
        assert self_owner.http_status == expected["self_owner_http_status"]
        assert self_owner.document["code"] == expected["self_owner_code"]
        assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "auth_boundary_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        list_path = _path(control["path_tenant"], "list")
        for bad_principal in (None, object()):
            resp = _serve_single(
                store, method="GET", path=list_path, context=ctx, principal=bad_principal
            )
            assert resp.http_status == expected["unauthenticated_status"]
            assert resp.document["code"] == expected["unauthenticated_code"]
            assert "items" not in resp.document

        collector_resp = _serve_single(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=_principal("collector"),
        )
        assert collector_resp.http_status == expected["collector_status"]
        assert collector_resp.document["code"] == expected["collector_code"]
        assert "items" not in collector_resp.document

    elif operation == "tenant_isolation_matrix":
        store = _store()
        principal = _principal(control["principal"])
        home = control["home_tenant"]
        other = control["other_tenant"]
        cross_target_id = CASES_DATA["principals"][control["cross_tenant_target"]]["principal_id"]

        for resp in (
            _serve_single(
                store,
                method="GET",
                path=_path(other, "list"),
                context=_context(home),
                principal=principal,
            ),
            _serve_single(
                store,
                method="GET",
                path=_path(home, "list"),
                context=_context(other),
                principal=principal,
            ),
            _serve_single(
                store,
                method="GET",
                path=_path(home, "list"),
                context=_context(None, plane=request_context.Plane.SHARED_CATALOG),
                principal=principal,
            ),
            *(
                _serve_single(
                    store,
                    method="GET",
                    path=_path(home, "list"),
                    context=_context(home),
                    principal=principal,
                    query=override_q,
                )
                for override_q in control["override_queries"]
            ),
        ):
            assert resp.http_status == expected["mismatch_http_status"]
            assert resp.document["code"] == expected["mismatch_code"]

        for method, body in (
            ("GET", None),
            (
                "PATCH",
                {"expected_version": 1, "role": "member", "reason": "Synthetic cross-tenant patch"},
            ),
        ):
            cross_resp = _serve_single(
                store,
                method=method,
                path=_path(home, "get", cross_target_id),
                context=_context(home),
                principal=principal,
                body=body,
            )
            assert cross_resp.http_status == expected["cross_target_http_status"]
            assert cross_resp.document["code"] == expected["cross_target_code"]

    elif operation == "validation_and_method_matrix":
        store = _store()
        audit_before = len(store.audit_events)
        principal = _principal(control["principal"])
        ctx = _context(control["context_tenant"])
        target_id = CASES_DATA["principals"][control["target"]]["principal_id"]

        stale_resp = _serve_single(
            store,
            method="PATCH",
            path=_path(control["path_tenant"], "patch", target_id),
            context=ctx,
            principal=principal,
            body=control["stale_body"],
        )
        assert stale_resp.http_status == expected["stale_http_status"]
        assert stale_resp.document["code"] == expected["stale_code"]
        assert stale_resp.document["details"]["current_version"] == expected["stale_current_version"]

        for bad_body in control["invalid_bodies"]:
            resp = _serve_single(
                store,
                method="PATCH",
                path=_path(control["path_tenant"], "patch", target_id),
                context=ctx,
                principal=principal,
                body=bad_body,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for bad_query in control["forbidden_queries"]:
            resp = _serve_single(
                store,
                method="GET",
                path=_path(control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
                query=bad_query,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for method in control["disallowed_methods"]:
            resp = _serve_single(
                store,
                method=method,
                path=_path(control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
            )
            assert resp.http_status == expected["method_http_status"]
            assert resp.document["code"] == expected["method_code"]

        assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "cursor_binding_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        list_path = _path(control["path_tenant"], "list")
        owner_principal = _principal(control["owner_principal"])
        first_page = _serve_single(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner_principal,
            query="limit=1",
        )
        cursor = first_page.document["next_cursor"]
        assert isinstance(cursor, str) and cursor

        bad_resp = _serve_single(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner_principal,
            query=f"limit=1&cursor={control['malformed_short_cursor']}",
        )
        assert bad_resp.http_status == expected["http_status"]
        assert bad_resp.document["code"] == expected["code"]

        owner_id = owner_principal.principal_id
        admin_id = CASES_DATA["principals"][control["admin_principal"]]["principal_id"]
        member_id = CASES_DATA["principals"][control["member_principal"]]["principal_id"]
        home_tenant = _tenant(control["path_tenant"])
        other_tenant = _tenant(control["other_tenant"])
        tampered = cursor[:-1] + ("A" if cursor[-1] != "A" else "B")

        for token, resource, tenant_id in (
            (cursor, f"memberships:viewer={admin_id}:role=admin", home_tenant),
            (cursor, f"memberships:viewer={member_id}:role=member", home_tenant),
            (cursor, f"memberships:viewer={owner_id}:role=owner:status=active", home_tenant),
            (cursor, f"memberships:viewer={owner_id}:role=owner", other_tenant),
            (tampered, f"memberships:viewer={owner_id}:role=owner", home_tenant),
        ):
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                pagination.decode_cursor(
                    token,
                    SECRET,
                    resource=resource,
                    tenant_id=tenant_id,
                    now=CASES_DATA["now"],
                )
            assert exc_info.value.code == expected["code"]

    elif operation == "store_and_fixture_validation":
        base = CASES_DATA["memberships"][0]
        for bad_memberships in (
            [base, base],
            [{**base, "role": "superuser"}],
            [{**base, "status": "pending"}],
            [{**base, "version": 0}],
            [{**base, "updated_at": "yesterday"}],
            [{**base, "effective_to": "2025-12-31T00:00:00Z"}],
        ):
            with pytest.raises(service.MembershipContractError):
                service.MembershipStore(bad_memberships)

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "non_synthetic.json"
            bad_path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
            with pytest.raises(service.MembershipContractError):
                service.load_fixture(bad_path)
            extra_path = Path(tmpdir) / "extra_key.json"
            extra_path.write_text(
                json.dumps({**CASES_DATA, "unexpected": True}), encoding="utf-8"
            )
            with pytest.raises(service.MembershipContractError):
                service.load_fixture(extra_path)

    else:
        pytest.fail(f"Unsupported control operation {operation!r}")
