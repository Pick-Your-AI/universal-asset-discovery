"""Tests for the E13-05 organization membership API.

Stdlib-only; runs under the repository's pytest command. All members,
organizations and tenants are synthetic.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.organizations.membership import membership_models as models  # noqa: E402
from services.api.organizations.membership import membership_service as service  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-05-organizations-membership.md"
SECRET = b"synthetic-membership-cursor-secret-32"
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


def _fixture():
    return service.load_fixture(FIXTURE_PATH)


def _tenant(fixture, name):
    return fixture["tenants"][name]


def _dt(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _principal(fixture, name):
    if name is None:
        return None
    raw = fixture["principals"][name]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
            tenant_id=_tenant(fixture, raw["tenant_id"]),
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
        tenant_id=_tenant(fixture, raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _target_id(fixture, case):
    if "target_id" in case:
        return case["target_id"]
    return fixture["principals"][case["target"]]["principal_id"]


def _path(fixture, case):
    base = f"/api/v1/tenants/{_tenant(fixture, case['path_tenant'])}/memberships"
    if case["op"] in {"get", "patch"}:
        return base + "/" + _target_id(fixture, case)
    return base


def _context(fixture, case):
    from services.api.architecture.contracts import request_context

    return request_context.RequestContext(
        request_id=REQUEST_ID,
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id=_tenant(fixture, case["context_tenant"]),
    )


def _store(fixture):
    return service.MembershipStore(fixture["memberships"])


def _serve(case, *, store=None, fixture=None):
    fixture = fixture or _fixture()
    store = store or _store(fixture)
    if case.get("revoke_caller"):
        caller_id = fixture["principals"][case["principal"]]["principal_id"]
        record = store.get(_tenant(fixture, case["path_tenant"]), caller_id)
        store.put(replace(record, status="revoked"))
    return service.serve(
        store,
        method="PATCH" if case["op"] == "patch" else "GET",
        path=_path(fixture, case),
        context=_context(fixture, case),
        principal=_principal(fixture, case.get("principal")),
        secret=SECRET,
        query=case.get("query"),
        body=case.get("body"),
        now=fixture["now"],
    )


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        response = _serve(case, fixture=fixture)
        expected = case["expected"]
        document = response.document
        assert response.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert document.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(document["items"]) == expected["items"], case["id"]
        if "next_cursor" in expected:
            assert bool(document["next_cursor"]) is expected["next_cursor"], case["id"]
        if "visibility" in expected:
            assert document["visibility"] == expected["visibility"], case["id"]
        if "role" in expected:
            assert document["membership"]["role"] == expected["role"], case["id"]
        if "version" in expected:
            assert document["membership"]["version"] == expected["version"], case["id"]
        if "audit" in expected:
            assert (document.get("audit_event") is not None) is expected["audit"], case[
                "id"
            ]
        if "reason" in expected:
            assert document["details"]["reason"] == expected["reason"], case["id"]
        if "current_version" in expected:
            assert (
                document["details"]["current_version"] == expected["current_version"]
            ), case["id"]


def test_member_peer_fetches_are_indistinguishable():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    peer = _serve(cases["member-fetches-peer"], fixture=fixture)
    unknown = _serve(cases["member-fetches-unknown"], fixture=fixture)
    assert peer.http_status == unknown.http_status == 404
    assert peer.document == unknown.document


def test_leader_and_member_difference():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    owner = _serve(cases["owner-lists-roster"], fixture=fixture)
    admin = _serve(cases["admin-lists-roster"], fixture=fixture)
    member = _serve(cases["member-lists-self"], fixture=fixture)
    assert len(owner.document["items"]) == 4
    assert len(admin.document["items"]) == 4
    assert len(member.document["items"]) == 1
    assert (
        member.document["items"][0]["membership"]["member_id"]
        == (fixture["principals"]["carol_member"]["principal_id"])
    )
    assert member.document["items"][0]["visibility"] == "self"
    assert {item["visibility"] for item in owner.document["items"]} <= {
        "self",
        "tenant_admin",
    }


def test_cross_tenant_isolation():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    for case in fixture["cases"]:
        response = _serve(case, fixture=fixture)
        serialized = json.dumps(response.document)
        assert tenant_a not in serialized, case["id"]
        assert tenant_b not in serialized, case["id"]
    cases = {case["id"]: case for case in fixture["cases"]}
    assert _serve(cases["cross-tenant-fetch"], fixture=fixture).http_status == 404


def test_immutable_audit_context():
    fixture = _fixture()
    store = _store(fixture)
    case = next(
        case for case in fixture["cases"] if case["id"] == "owner-promotes-member"
    )
    response = _serve(case, store=store, fixture=fixture)
    assert response.http_status == 200
    assert len(store.audit_events) == 1
    event = store.audit_events[0]
    assert isinstance(event, models.AuditEvent)
    assert event.request_id == REQUEST_ID
    assert event.actor_member_id == fixture["principals"]["alice_owner"]["principal_id"]
    assert event.actor_role == "owner"
    assert (
        event.target_member_id == fixture["principals"]["carol_member"]["principal_id"]
    )
    assert (event.before_role, event.after_role) == ("member", "admin")
    assert event.reason == "Promote Carol to administrator"
    assert event.tenant_id == _tenant(fixture, "tenant_a")
    assert "tenant_id" not in json.dumps(response.document["audit_event"])
    try:
        event.after_role = "owner"
    except FrozenInstanceError:
        pass
    else:
        raise AssertionError("audit events must be immutable")
    second = {
        **case,
        "target": "dave_member",
        "body": {"expected_version": 3, "role": "admin", "reason": "Promote Dave"},
    }
    assert _serve(second, store=store, fixture=fixture).http_status == 200
    assert len(store.audit_events) == 2
    assert store.audit_events[0] == event


def test_last_owner_protection_with_coowner():
    fixture = _fixture()
    store = _store(fixture)
    tenant = _tenant(fixture, "tenant_a")
    bob = store.get(tenant, fixture["principals"]["bob_admin"]["principal_id"])
    store.put(replace(bob, role="owner"))
    case = next(
        case for case in fixture["cases"] if case["id"] == "last-owner-self-demotion"
    )
    response = _serve(case, store=store, fixture=fixture)
    assert response.http_status == 200
    assert response.document["membership"]["role"] == "member"
    assert response.document["audit_event"] is not None
    assert len([record for record in store.list(tenant) if record.role == "owner"]) == 1


def test_membership_removal_fails_closed_without_cached_data():
    fixture = _fixture()
    store = _store(fixture)
    tenant = _tenant(fixture, "tenant_a")
    bob_id = fixture["principals"]["bob_admin"]["principal_id"]
    case = next(case for case in fixture["cases"] if case["id"] == "admin-lists-roster")
    first = _serve(case, store=store, fixture=fixture)
    assert first.http_status == 200 and first.document["items"]
    store.put(replace(store.get(tenant, bob_id), status="revoked"))
    second = _serve(case, store=store, fixture=fixture)
    assert second.http_status == 403
    assert "items" not in second.document
    assert second.document["code"] == "UAD_AUTH_FORBIDDEN"


def test_role_vocabulary_matches_the_tenant_model():
    assert models.ROLES == ("owner", "admin", "member")
    assert [models.ROLE_RANK[role] for role in models.ROLES] == [3, 2, 1]


def test_store_rejects_invalid_records():
    fixture = _fixture()
    base = fixture["memberships"][0]
    invalid = (
        [base, base],
        [{**base, "role": "superuser"}],
        [{**base, "status": "pending"}],
        [{**base, "version": 0}],
        [{**base, "updated_at": "yesterday"}],
        [{**base, "effective_to": "2025-12-31T00:00:00Z"}],
    )
    for memberships in invalid:
        try:
            service.MembershipStore(memberships)
        except service.MembershipContractError:
            continue
        raise AssertionError("expected MembershipContractError")


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            service.load_fixture(path)
        except service.MembershipContractError:
            pass
        else:
            raise AssertionError(
                "expected MembershipContractError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROLE TABLE") == service.render_role_table()
    assert _block(text, "CASE TABLE") == service.render_case_table(fixture)
