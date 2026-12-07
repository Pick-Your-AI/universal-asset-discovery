"""Offline stdlib-only contract verification suite for UAD-E13-WP05-T01-ST02 (#982).

Executes all contract verification checks against the sibling ST01 synthetic
fixtures (``tests/fixtures/uad/e13/organizations/membership/``, #981) and the
parent T01 executable contract package
(``services/api/organizations/membership/``, #916).

Verifies the package-specific invariant:
    Org collection never returns a nonmember org; role changes use immutable
    audit context.

Python 3.12+ standard library only (plus pytest). 100% offline, synthetic data
only, and records explicit unexercised capabilities without mutating parent
code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError, replace
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

WORK_ITEM_ID = "UAD-E13-WP05-T01-ST02"
ISSUE_NUMBER = 982
PARENT_WORK_ITEM_ID = "UAD-E13-WP05-T01"
PARENT_ISSUE_NUMBER = 916
SIBLING_WORK_ITEM_ID = "UAD-E13-WP05-T01-ST01"
SIBLING_ISSUE_NUMBER = 981

PACKAGE_INVARIANT = (
    "Org collection never returns a nonmember org; role changes use immutable audit context."
)

MEMBERSHIP_DIR = ROOT / "services" / "api" / "organizations" / "membership"
MODELS_PATH = MEMBERSHIP_DIR / "membership_models.py"
SERVICE_PATH = MEMBERSHIP_DIR / "membership_service.py"
PARENT_FIXTURE_PATH = MEMBERSHIP_DIR / "fixtures.json"
PARENT_TESTS_PATH = MEMBERSHIP_DIR / "test_api_organizations_membership.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-05-organizations-membership.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "organizations" / "membership"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"

ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP05-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP05-T01-ST02.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP05-T01.md"
SIBLING_ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp05_st01_organization_apis.py"

SECRET = b"synthetic-e13-wp05-st02-cursor-secret-32"

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "postgresql-user-data-and-live-http-transport",
        "capability": "PostgreSQL user_data.tenant_membership queries and live HTTP ASGI/WSGI transport",
        "owner_or_boundary": "PostgreSQL user_data schema and API HTTP gateway",
        "reason": (
            "Contract verification executes offline against the in-memory MembershipStore; "
            "live SQL queries, connection pooling, and TLS/HTTP server framing are excluded."
        ),
        "contract_deferred_keyword": "postgresql",
    },
    {
        "id": "invitations-membership-crud-and-scim",
        "capability": "Organization invitations, membership creation/deletion APIs, organization CRUD, and SCIM sync",
        "owner_or_boundary": "Adjacent E07/E13 organization lifecycle work packages",
        "reason": (
            "E13-05 scopes exclusively to authorized membership reads and owner role changes; "
            "membership removal is simulated via in-memory store mutations."
        ),
        "contract_deferred_keyword": "scim",
    },
    {
        "id": "rate-limiting-and-persistent-audit-retention",
        "capability": "Rate-limit enforcement headers and durable audit log persistence/retention",
        "owner_or_boundary": "E13-19 rate limiting and E14 audit retention schemas",
        "reason": (
            "Audit immutability is verified on frozen in-memory AuditEvent tuples; "
            "durable append-only tables, archival, and rate-limit budgets are deferred."
        ),
        "contract_deferred_keyword": "retention",
    },
    {
        "id": "platform-matrix-verification-status",
        "capability": "Live deployment environment promotion in project/platform-matrix.yaml",
        "owner_or_boundary": "Release engineering and deployment verification gates",
        "reason": (
            "Offline contract verification does not flip platform-matrix.yaml away from not-yet-verified."
        ),
        "contract_deferred_keyword": "platform-matrix.yaml",
    },
    {
        "id": "external-oidc-jwt-and-key-rotation",
        "capability": "External OIDC/JWT signature verification and pagination cursor HMAC key rotation",
        "owner_or_boundary": "E13-02 identity provider integration and secret management",
        "reason": (
            "Callers are passed as pre-validated synthetic InteractiveUserPrincipal / "
            "CollectorServicePrincipal objects with a static synthetic 32-byte cursor key."
        ),
        "contract_deferred_keyword": "in-memory store",
    },
    {
        "id": "multi-page-query-cursor-roundtrip",
        "capability": "Multi-page cursor round-trip through serve() query string above 200 characters",
        "owner_or_boundary": "services/api/organizations/membership/membership_service.py (_validate_query)",
        "reason": (
            "In parent membership_service._validate_query, MAX_FILTER_LENGTH (200) is enforced on all "
            "query values before MAX_CURSOR_LENGTH (1024), so full signed cursors (>200 chars) return "
            "UAD_REQ_INVALID_FORMAT when passed via query=; multi-page slicing and deleted-key "
            "cursor invalidation are verified directly via service._collection and pagination.decode_cursor."
        ),
        "contract_deferred_keyword": "in-memory store",
    },
)


def _load_membership_package() -> Any:
    """Load the parent T01 membership package with sys.modules registration before exec_module."""
    pkg_name = "services.api.organizations.membership"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        MEMBERSHIP_DIR / "__init__.py",
        submodule_search_locations=[str(MEMBERSHIP_DIR)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load membership package from {MEMBERSHIP_DIR}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_load_membership_package()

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

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = service.load_fixture(PARENT_FIXTURE_PATH)
CASES_DATA: dict[str, Any] = service.load_fixture(CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this verification suite executes 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline contract suite: no sockets")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no HTTP")
        ),
    ):
        yield


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant(fixture: dict[str, Any], name: str) -> str:
    return fixture["tenants"][name]


def _principal(fixture: dict[str, Any], name: str | None) -> Any:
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


def _target_id(fixture: dict[str, Any], case: dict[str, Any]) -> str:
    if "target_id" in case:
        return case["target_id"]
    return fixture["principals"][case["target"]]["principal_id"]


def _path(fixture: dict[str, Any], tenant_name: str, op: str, target_id: str | None = None) -> str:
    base = f"/api/v1/tenants/{_tenant(fixture, tenant_name)}/memberships"
    if op in {"get", "patch"}:
        assert target_id is not None
        return f"{base}/{target_id}"
    return base


def _context(
    fixture: dict[str, Any],
    tenant_name: str | None,
    *,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=fixture["request_id"],
        plane=plane,
        tenant_id=_tenant(fixture, tenant_name) if tenant_name is not None else None,
    )


def _assert_no_tenant_leak(
    fixture: dict[str, Any], response: service.MembershipResponse, label: str
) -> None:
    serialized = json.dumps(response.document, sort_keys=True)
    for tenant_uuid in fixture["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant_id {tenant_uuid}"


def _serve_checked(
    store: service.MembershipStore,
    fixture: dict[str, Any],
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal: Any,
    query: Any = None,
    body: Any = None,
    now: int | None = None,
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
        now=fixture["now"] if now is None else now,
    )
    _assert_no_tenant_leak(fixture, response, f"{method} {path}")
    assert response.headers["X-Request-Id"] == context.request_id
    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
    else:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        assert response.document["status"] == response.http_status
        assert response.document["request_id"] == context.request_id
    return response


def _verify_st01_case(case: dict[str, Any]) -> None:
    store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
    op = case["op"]
    expected = case["expected"]

    if op in {"list", "get", "patch"}:
        method = "PATCH" if op == "patch" else "GET"
        target_id = _target_id(CASES_DATA, case) if op in {"get", "patch"} else None
        audit_before = len(store.audit_events)
        resp = _serve_checked(
            store,
            CASES_DATA,
            method=method,
            path=_path(CASES_DATA, case["path_tenant"], op, target_id),
            context=_context(CASES_DATA, case["context_tenant"]),
            principal=_principal(CASES_DATA, case["principal"]),
            query=case.get("query"),
            body=case.get("body"),
        )
        assert resp.http_status == expected["http_status"], case["id"]
        doc = resp.document
        if "code" in expected:
            assert doc.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(doc["items"]) == expected["items"], case["id"]
        if "member_ids" in expected:
            assert [item["membership"]["member_id"] for item in doc["items"]] == expected["member_ids"]
        if "visibilities" in expected:
            assert {
                item["membership"]["member_id"]: item["visibility"] for item in doc["items"]
            } == expected["visibilities"]
        if "visibility" in expected:
            assert doc["visibility"] == expected["visibility"], case["id"]
        if "role" in expected:
            assert doc["membership"]["role"] == expected["role"], case["id"]
        if "version" in expected:
            assert doc["membership"]["version"] == expected["version"], case["id"]
        if "audit" in expected:
            assert (doc.get("audit_event") is not None) is expected["audit"], case["id"]
            if expected["audit"]:
                assert len(store.audit_events) == audit_before + 1
                event = store.audit_events[-1]
                assert event.before_role == expected["before_role"]
                assert event.after_role == expected["after_role"]
                assert "tenant_id" not in json.dumps(doc["audit_event"])
            else:
                assert len(store.audit_events) == audit_before

    elif op == "pagination_cursor_check":
        resp = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=_path(CASES_DATA, case["path_tenant"], "list"),
            context=_context(CASES_DATA, case["context_tenant"]),
            principal=_principal(CASES_DATA, case["principal"]),
            query=case["query"],
        )
        assert resp.http_status == expected["http_status"]
        assert len(resp.document["items"]) == expected["items"]
        assert [item["membership"]["member_id"] for item in resp.document["items"]] == expected["member_ids"]
        cursor = resp.document["next_cursor"]
        assert bool(cursor) is expected["next_cursor"]
        owner_id = CASES_DATA["principals"][case["principal"]]["principal_id"]
        decoded = pagination.decode_cursor(
            cursor,
            SECRET,
            resource=f"memberships:viewer={owner_id}:role=owner",
            tenant_id=_tenant(CASES_DATA, case["path_tenant"]),
            now=CASES_DATA["now"],
        )
        assert decoded.last_key == expected["expected_last_key"]

    elif op == "coowner_demotion_lifecycle":
        tenant_id = _tenant(CASES_DATA, case["path_tenant"])
        coowner_id = CASES_DATA["principals"][case["coowner"]]["principal_id"]
        promote_resp = _serve_checked(
            store,
            CASES_DATA,
            method="PATCH",
            path=_path(CASES_DATA, case["path_tenant"], "patch", coowner_id),
            context=_context(CASES_DATA, case["context_tenant"]),
            principal=_principal(CASES_DATA, case["principal"]),
            body={
                "expected_version": 1,
                "role": "owner",
                "reason": "Synthetic promotion of co-owner before self-demotion",
            },
        )
        assert promote_resp.http_status == 200
        self_id = CASES_DATA["principals"][case["principal"]]["principal_id"]
        demote_resp = _serve_checked(
            store,
            CASES_DATA,
            method="PATCH",
            path=_path(CASES_DATA, case["path_tenant"], "patch", self_id),
            context=_context(CASES_DATA, case["context_tenant"]),
            principal=_principal(CASES_DATA, case["principal"]),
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
            rec for rec in store.list(tenant_id) if rec.role == "owner" and rec.status == "active"
        ]
        assert len(active_owners) == expected["remaining_active_owners"]
        assert len(store.audit_events) == 2

    elif op == "removal_lifecycle":
        principal = _principal(CASES_DATA, case["principal"])
        tenant_id = _tenant(CASES_DATA, case["path_tenant"])
        before = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=_path(CASES_DATA, case["path_tenant"], "list"),
            context=_context(CASES_DATA, case["context_tenant"]),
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
            raise AssertionError(f"Unknown removal_mode {case['removal_mode']!r}")

        after_list = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=_path(CASES_DATA, case["path_tenant"], "list"),
            context=_context(CASES_DATA, case["context_tenant"]),
            principal=principal,
        )
        assert after_list.http_status == expected["after_http_status"]
        assert after_list.document["code"] == expected["after_code"]
        assert "items" not in after_list.document

        target_id = _target_id(CASES_DATA, case)
        after_get = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=_path(CASES_DATA, case["path_tenant"], "get", target_id),
            context=_context(CASES_DATA, case["context_tenant"]),
            principal=principal,
        )
        assert after_get.http_status == expected["after_http_status"]
        assert after_get.document["code"] == expected["after_code"]
        assert "membership" not in after_get.document

        if "leader_verifier" in case:
            leader_get = _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, case["path_tenant"], "get", principal.principal_id),
                context=_context(CASES_DATA, case["context_tenant"]),
                principal=_principal(CASES_DATA, case["leader_verifier"]),
            )
            assert leader_get.http_status == expected["leader_after_get_status"]
            assert leader_get.document["code"] == expected["leader_after_get_code"]
    else:
        raise AssertionError(f"Unsupported case op {op!r}")


def _verify_st01_control(control: dict[str, Any]) -> None:
    expected = control["expected"]
    assert expected["must_deny"] is True
    operation = control["operation"]

    if operation == "removal_fails_closed":
        for subject in control["subjects"]:
            store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
            principal = _principal(CASES_DATA, subject["principal"])
            tenant_id = _tenant(CASES_DATA, control["path_tenant"])
            before = _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, control["path_tenant"], "list"),
                context=_context(CASES_DATA, control["context_tenant"]),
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
                raise AssertionError(f"Unsupported removal_status {mode!r}")

            audit_before = len(store.audit_events)
            for method, path, body in (
                ("GET", _path(CASES_DATA, control["path_tenant"], "list"), None),
                ("GET", _path(CASES_DATA, control["path_tenant"], "get", principal.principal_id), None),
                (
                    "PATCH",
                    _path(CASES_DATA, control["path_tenant"], "patch", principal.principal_id),
                    {"expected_version": 1, "role": "owner", "reason": "Synthetic post-removal attempt"},
                ),
            ):
                resp = _serve_checked(
                    store,
                    CASES_DATA,
                    method=method,
                    path=path,
                    context=_context(CASES_DATA, control["context_tenant"]),
                    principal=principal,
                    body=body,
                )
                assert resp.http_status == expected["after_http_status"]
                assert resp.document["code"] == expected["code"]
                for key in expected["forbidden_response_keys"]:
                    assert key not in resp.document
            assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "indistinguishable_peer_lookup":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        principal = _principal(CASES_DATA, control["principal"])
        peer_id = CASES_DATA["principals"][control["peer_target"]]["principal_id"]
        unknown_id = control["unknown_member_id"]
        ctx = _context(CASES_DATA, control["context_tenant"])
        docs = []
        for path, query in (
            (_path(CASES_DATA, control["path_tenant"], "get", peer_id), None),
            (_path(CASES_DATA, control["path_tenant"], "get", unknown_id), None),
            (_path(CASES_DATA, control["path_tenant"], "list"), f"member_id={peer_id}"),
            (_path(CASES_DATA, control["path_tenant"], "list"), f"member_id={unknown_id}"),
        ):
            resp = _serve_checked(
                store, CASES_DATA, method="GET", path=path, context=ctx, principal=principal, query=query
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            docs.append(resp.document)
        if expected["byte_identical_error_docs"]:
            assert all(doc == docs[0] for doc in docs[1:])

    elif operation == "forbidden_member_filters":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        principal = _principal(CASES_DATA, control["principal"])
        ctx = _context(CASES_DATA, control["context_tenant"])
        for query in control["queries"]:
            resp = _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
                query=query,
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]

    elif operation == "unauthorized_role_mutations":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        audit_before = len(store.audit_events)
        for attempt in control["attempts"]:
            target_id = CASES_DATA["principals"][attempt["target"]]["principal_id"]
            before_record = store.get(_tenant(CASES_DATA, control["path_tenant"]), target_id)
            resp = _serve_checked(
                store,
                CASES_DATA,
                method="PATCH",
                path=_path(CASES_DATA, control["path_tenant"], "patch", target_id),
                context=_context(CASES_DATA, control["context_tenant"]),
                principal=_principal(CASES_DATA, attempt["principal"]),
                body=attempt["body"],
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            assert store.get(_tenant(CASES_DATA, control["path_tenant"]), target_id) == before_record
        assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "last_owner_and_self_promotion_guard":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        audit_before = len(store.audit_events)
        owner_id = CASES_DATA["principals"][control["principal"]]["principal_id"]
        demote = _serve_checked(
            store,
            CASES_DATA,
            method="PATCH",
            path=_path(CASES_DATA, control["path_tenant"], "patch", owner_id),
            context=_context(CASES_DATA, control["context_tenant"]),
            principal=_principal(CASES_DATA, control["principal"]),
            body=control["demote_body"],
        )
        assert demote.http_status == expected["demote_http_status"]
        assert demote.document["code"] == expected["demote_code"]
        assert demote.document["details"]["reason"] == expected["demote_reason"]

        self_owner = _serve_checked(
            store,
            CASES_DATA,
            method="PATCH",
            path=_path(CASES_DATA, control["path_tenant"], "patch", owner_id),
            context=_context(CASES_DATA, control["context_tenant"]),
            principal=_principal(CASES_DATA, control["principal"]),
            body=control["self_owner_body"],
        )
        assert self_owner.http_status == expected["self_owner_http_status"]
        assert self_owner.document["code"] == expected["self_owner_code"]
        assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "auth_boundary_matrix":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        ctx = _context(CASES_DATA, control["context_tenant"])
        list_path = _path(CASES_DATA, control["path_tenant"], "list")
        for bad_principal in (None, object()):
            resp = _serve_checked(
                store, CASES_DATA, method="GET", path=list_path, context=ctx, principal=bad_principal
            )
            assert resp.http_status == expected["unauthenticated_status"]
            assert resp.document["code"] == expected["unauthenticated_code"]
            assert "items" not in resp.document

        collector_resp = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=list_path,
            context=ctx,
            principal=_principal(CASES_DATA, "collector"),
        )
        assert collector_resp.http_status == expected["collector_status"]
        assert collector_resp.document["code"] == expected["collector_code"]
        assert "items" not in collector_resp.document

    elif operation == "tenant_isolation_matrix":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        principal = _principal(CASES_DATA, control["principal"])
        home = control["home_tenant"]
        other = control["other_tenant"]
        cross_target_id = CASES_DATA["principals"][control["cross_tenant_target"]]["principal_id"]

        for resp in (
            _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, other, "list"),
                context=_context(CASES_DATA, home),
                principal=principal,
            ),
            _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, home, "list"),
                context=_context(CASES_DATA, other),
                principal=principal,
            ),
            _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, home, "list"),
                context=_context(CASES_DATA, None, plane=request_context.Plane.SHARED_CATALOG),
                principal=principal,
            ),
            *(
                _serve_checked(
                    store,
                    CASES_DATA,
                    method="GET",
                    path=_path(CASES_DATA, home, "list"),
                    context=_context(CASES_DATA, home),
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
            cross_resp = _serve_checked(
                store,
                CASES_DATA,
                method=method,
                path=_path(CASES_DATA, home, "get", cross_target_id),
                context=_context(CASES_DATA, home),
                principal=principal,
                body=body,
            )
            assert cross_resp.http_status == expected["cross_target_http_status"]
            assert cross_resp.document["code"] == expected["cross_target_code"]

    elif operation == "validation_and_method_matrix":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        audit_before = len(store.audit_events)
        principal = _principal(CASES_DATA, control["principal"])
        ctx = _context(CASES_DATA, control["context_tenant"])
        target_id = CASES_DATA["principals"][control["target"]]["principal_id"]

        stale_resp = _serve_checked(
            store,
            CASES_DATA,
            method="PATCH",
            path=_path(CASES_DATA, control["path_tenant"], "patch", target_id),
            context=ctx,
            principal=principal,
            body=control["stale_body"],
        )
        assert stale_resp.http_status == expected["stale_http_status"]
        assert stale_resp.document["code"] == expected["stale_code"]
        assert stale_resp.document["details"]["current_version"] == expected["stale_current_version"]

        for bad_body in control["invalid_bodies"]:
            resp = _serve_checked(
                store,
                CASES_DATA,
                method="PATCH",
                path=_path(CASES_DATA, control["path_tenant"], "patch", target_id),
                context=ctx,
                principal=principal,
                body=bad_body,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for bad_query in control["forbidden_queries"]:
            resp = _serve_checked(
                store,
                CASES_DATA,
                method="GET",
                path=_path(CASES_DATA, control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
                query=bad_query,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for method in control["disallowed_methods"]:
            resp = _serve_checked(
                store,
                CASES_DATA,
                method=method,
                path=_path(CASES_DATA, control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
            )
            assert resp.http_status == expected["method_http_status"]
            assert resp.document["code"] == expected["method_code"]

        assert len(store.audit_events) == audit_before + expected["audit_events_added"]

    elif operation == "cursor_binding_matrix":
        store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
        ctx = _context(CASES_DATA, control["context_tenant"])
        list_path = _path(CASES_DATA, control["path_tenant"], "list")
        owner_principal = _principal(CASES_DATA, control["owner_principal"])
        first_page = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner_principal,
            query="limit=1",
        )
        cursor = first_page.document["next_cursor"]
        assert isinstance(cursor, str) and cursor

        bad_resp = _serve_checked(
            store,
            CASES_DATA,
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
        home_tenant = _tenant(CASES_DATA, control["path_tenant"])
        other_tenant = _tenant(CASES_DATA, control["other_tenant"])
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
            extra_path.write_text(json.dumps({**CASES_DATA, "unexpected": True}), encoding="utf-8")
            with pytest.raises(service.MembershipContractError):
                service.load_fixture(extra_path)
    else:
        raise AssertionError(f"Unsupported control operation {operation!r}")


def build_contract_verification_report() -> dict[str, Any]:
    """Run all ST01/T01 contract checks offline and return a scoped report."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline contract suite: no sockets")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no HTTP")
        ),
    ):
        for case in CASES:
            _verify_st01_case(case)
        for control in CONTROLS:
            _verify_st01_control(control)

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": "uad.e13.organizations.membership",
        "api_version": service.API_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "live_database_verified": False,
        "live_network_verified": False,
        "passed": True,
        "assertions": {
            "st01_positive_cases_verified": len(CASES),
            "st01_negative_controls_verified": len(CONTROLS),
            "parent_t01_cases_verified": len(PARENT_FIXTURE["cases"]),
            "roles_verified": list(models.ROLES),
            "membership_statuses_verified": list(models.MEMBERSHIP_STATUSES),
        },
        "exercised_capabilities": [
            "org_collection_never_returns_nonmember_org",
            "leader_vs_member_scoped_visibility_and_filtering",
            "indistinguishable_404_peer_anti_enumeration",
            "mocked_membership_removal_fail_closed_no_cache",
            "immutable_frozen_audit_event_append_only_context",
            "last_owner_protection_with_revoked_and_coowner",
            "optimistic_locking_expected_version_409_conflict",
            "cross_tenant_isolation_and_zero_tenant_id_leak",
            "opaque_signed_cursor_viewer_role_filter_tenant_binding",
        ],
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Deliverables, doc sync, stdlib purity & synthetic hygiene -----------


def test_st02_contract_deliverables_doc_sync_and_synthetic_hygiene() -> None:
    required_paths = (
        MODELS_PATH,
        SERVICE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        T01_PROMPT_PATH,
        SIBLING_ST01_TEST_PATH,
    )
    for path in required_paths:
        assert path.exists(), f"Missing required deliverable/reference: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    st02_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_text
    assert "issues/982" in st02_text
    assert "issues/916" in st02_text

    assert "#916" in CONTRACT_DOC
    assert "#981" in CONTRACT_DOC and "#982" in CONTRACT_DOC
    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "tenant_membership" in CONTRACT_DOC
    assert _extract_doc_block(CONTRACT_DOC, "ROLE TABLE") == service.render_role_table()
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == service.render_case_table(PARENT_FIXTURE)

    for fn_name in (
        "test_fixture_cases",
        "test_member_peer_fetches_are_indistinguishable",
        "test_leader_and_member_difference",
        "test_cross_tenant_isolation",
        "test_immutable_audit_context",
        "test_last_owner_protection_with_coowner",
        "test_membership_removal_fails_closed_without_cached_data",
        "test_document_matches_contract",
    ):
        assert f"def {fn_name}" in PARENT_TESTS_SRC

    assert CASES_DATA["synthetic"] is True
    assert PARENT_FIXTURE["synthetic"] is True
    assert CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert CONTROLS_DATA["work_item"] == SIBLING_WORK_ITEM_ID
    assert CONTROLS_DATA["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert CONTROLS_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert {"leader_member_difference", "mocked_membership_removal"} <= {
        case["category"] for case in CASES
    }
    assert {"leader_member_difference", "mocked_membership_removal"} <= {
        ctrl["category"] for ctrl in CONTROLS
    }

    for fixture_file in (CASES_PATH, CONTROLS_PATH, FIXTURE_README_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"{fixture_file.name}: matched {rx.pattern}"


def test_membership_package_is_stdlib_only_and_network_db_free() -> None:
    forbidden_top_modules = {
        "socket",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
    }
    forbidden_full_modules = {"urllib.request", "urllib.error"}
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    for filename in ("__init__.py", "membership_models.py", "membership_service.py"):
        tree = ast.parse((MEMBERSHIP_DIR / filename).read_text(encoding="utf-8"), filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_top_modules, f"{filename}: {alias.name}"
                    assert alias.name not in forbidden_full_modules, f"{filename}: {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_top_modules, f"{filename}: {node.module}"
                assert node.module not in forbidden_full_modules, f"{filename}: {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{filename}: {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"{filename}: .{node.func.attr}"


# --- 2. Sibling ST01 & Parent T01 fixture execution -----------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_positive_fixtures_against_parent_service(case: dict[str, Any]) -> None:
    _verify_st01_case(case)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_against_parent_service(control: dict[str, Any]) -> None:
    _verify_st01_control(control)


def test_parent_t01_fixture_cases_against_parent_service() -> None:
    for case in PARENT_FIXTURE["cases"]:
        store = service.MembershipStore(copy.deepcopy(PARENT_FIXTURE["memberships"]))
        if case.get("revoke_caller"):
            caller_id = PARENT_FIXTURE["principals"][case["principal"]]["principal_id"]
            existing = store.get(_tenant(PARENT_FIXTURE, case["path_tenant"]), caller_id)
            assert existing is not None
            store.put(replace(existing, status="revoked"))

        op = case["op"]
        target_id = _target_id(PARENT_FIXTURE, case) if op in {"get", "patch"} else None
        resp = _serve_checked(
            store,
            PARENT_FIXTURE,
            method="PATCH" if op == "patch" else "GET",
            path=_path(PARENT_FIXTURE, case["path_tenant"], op, target_id),
            context=_context(PARENT_FIXTURE, case["context_tenant"]),
            principal=_principal(PARENT_FIXTURE, case.get("principal")),
            query=case.get("query"),
            body=case.get("body"),
        )
        expected = case["expected"]
        doc = resp.document
        assert resp.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert doc.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(doc["items"]) == expected["items"], case["id"]
        if "next_cursor" in expected:
            assert bool(doc["next_cursor"]) is expected["next_cursor"], case["id"]
        if "visibility" in expected:
            assert doc["visibility"] == expected["visibility"], case["id"]
        if "role" in expected:
            assert doc["membership"]["role"] == expected["role"], case["id"]
        if "version" in expected:
            assert doc["membership"]["version"] == expected["version"], case["id"]
        if "audit" in expected:
            assert (doc.get("audit_event") is not None) is expected["audit"], case["id"]
        if "reason" in expected:
            assert doc["details"]["reason"] == expected["reason"], case["id"]
        if "current_version" in expected:
            assert doc["details"]["current_version"] == expected["current_version"], case["id"]


# --- 3. Package-specific invariant verification ---------------------------


def test_invariant_org_collection_never_returns_nonmember_org() -> None:
    """Verify org collection never leaks nonmember organizations, cross-tenant orgs, or peers."""
    store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
    org_1 = "0f000000-0000-4000-8000-000000000001"
    org_2 = "0f000000-0000-4000-8000-000000000002"
    org_beta = "0f000000-0000-4000-8000-000000000003"

    # 1) Ordinary member Carol (org_1) only ever receives her own org_1 record.
    carol = _principal(CASES_DATA, "carol_member")
    ctx_alpha = _context(CASES_DATA, "tenant_alpha")
    carol_list = _serve_checked(
        store,
        CASES_DATA,
        method="GET",
        path=_path(CASES_DATA, "tenant_alpha", "list"),
        context=ctx_alpha,
        principal=carol,
    )
    assert carol_list.http_status == 200
    assert len(carol_list.document["items"]) == 1
    assert carol_list.document["items"][0]["membership"]["member_id"] == carol.principal_id
    assert carol_list.document["items"][0]["membership"]["organization_id"] == org_1
    assert carol_list.document["items"][0]["visibility"] == "self"

    # Carol cannot filter by any organization_id (own, peer org_2, or tenant_beta org_beta).
    for org_filter in (org_1, org_2, org_beta):
        forbidden = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=_path(CASES_DATA, "tenant_alpha", "list"),
            context=ctx_alpha,
            principal=carol,
            query=f"organization_id={org_filter}",
        )
        assert forbidden.http_status == 403
        assert forbidden.document["code"] == "UAD_AUTH_FORBIDDEN"
        assert "items" not in forbidden.document

    # 2) Tenant_alpha owner filtering by tenant_beta's organization_id gets empty items, never tenant_beta records.
    alice = _principal(CASES_DATA, "alice_owner")
    cross_org_filter = _serve_checked(
        store,
        CASES_DATA,
        method="GET",
        path=_path(CASES_DATA, "tenant_alpha", "list"),
        context=ctx_alpha,
        principal=alice,
        query=f"organization_id={org_beta}",
    )
    assert cross_org_filter.http_status == 200
    assert cross_org_filter.document["items"] == []
    assert cross_org_filter.document["next_cursor"] is None

    # 3) Tenant_beta leaders see only tenant_beta memberships (including null org_id), never tenant_alpha orgs.
    erin_b = _principal(CASES_DATA, "erin_owner_b")
    ctx_beta = _context(CASES_DATA, "tenant_beta")
    beta_list = _serve_checked(
        store,
        CASES_DATA,
        method="GET",
        path=_path(CASES_DATA, "tenant_beta", "list"),
        context=ctx_beta,
        principal=erin_b,
    )
    assert beta_list.http_status == 200
    assert [item["membership"]["member_id"] for item in beta_list.document["items"]] == [
        CASES_DATA["principals"]["erin_owner_b"]["principal_id"],
        CASES_DATA["principals"]["ivan_admin_b"]["principal_id"],
    ]
    assert {item["membership"]["organization_id"] for item in beta_list.document["items"]} == {None, org_beta}

    beta_org_filtered = _serve_checked(
        store,
        CASES_DATA,
        method="GET",
        path=_path(CASES_DATA, "tenant_beta", "list"),
        context=ctx_beta,
        principal=_principal(CASES_DATA, "ivan_admin_b"),
        query=f"organization_id={org_1}",
    )
    assert beta_org_filtered.http_status == 200
    assert beta_org_filtered.document["items"] == []

    # 4) Nonmember callers (no record, revoked, expired, collector, unauthenticated, cross-tenant) receive zero items.
    for principal, expected_status, expected_code in (
        (_principal(CASES_DATA, "frank_none"), 403, "UAD_AUTH_FORBIDDEN"),
        (_principal(CASES_DATA, "grace_revoked"), 403, "UAD_AUTH_FORBIDDEN"),
        (_principal(CASES_DATA, "henry_expired"), 403, "UAD_AUTH_FORBIDDEN"),
        (_principal(CASES_DATA, "collector"), 403, "UAD_AUTH_FORBIDDEN"),
        (_principal(CASES_DATA, "erin_owner_b"), 403, "UAD_AUTH_TENANT_MISMATCH"),
        (None, 401, "UAD_AUTH_UNAUTHENTICATED"),
    ):
        denied = _serve_checked(
            store,
            CASES_DATA,
            method="GET",
            path=_path(CASES_DATA, "tenant_alpha", "list"),
            context=ctx_alpha,
            principal=principal,
        )
        assert denied.http_status == expected_status
        assert denied.document["code"] == expected_code
        assert "items" not in denied.document


def test_invariant_leader_member_difference_and_mocked_removal_with_cursor_invalidation() -> None:
    """Verify leader/member divergence, mocked removal across roles, and post-removal cursor denial."""
    store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
    ctx_alpha = _context(CASES_DATA, "tenant_alpha")
    list_path = _path(CASES_DATA, "tenant_alpha", "list")
    alice = _principal(CASES_DATA, "alice_owner")
    bob = _principal(CASES_DATA, "bob_admin")
    carol = _principal(CASES_DATA, "carol_member")

    # Leader (owner/admin) vs member visibility and pagination cursor minting.
    owner_page1 = _serve_checked(
        store, CASES_DATA, method="GET", path=list_path, context=ctx_alpha, principal=alice, query="limit=2"
    )
    admin_full = _serve_checked(
        store, CASES_DATA, method="GET", path=list_path, context=ctx_alpha, principal=bob
    )
    member_full = _serve_checked(
        store, CASES_DATA, method="GET", path=list_path, context=ctx_alpha, principal=carol
    )
    assert len(owner_page1.document["items"]) == 2
    assert len(admin_full.document["items"]) == 6
    assert len(member_full.document["items"]) == 1
    owner_cursor = owner_page1.document["next_cursor"]
    assert isinstance(owner_cursor, str) and owner_cursor

    # Promote Bob to co-owner so Alice can test cursor invalidation after role demotion,
    # and Carol can test immediate fail-closed removal.
    promote_bob = _serve_checked(
        store,
        CASES_DATA,
        method="PATCH",
        path=_path(CASES_DATA, "tenant_alpha", "patch", bob.principal_id),
        context=ctx_alpha,
        principal=alice,
        body={"expected_version": 1, "role": "owner", "reason": "Synthetic co-owner elevation"},
    )
    assert promote_bob.http_status == 200

    # Alice self-demotes to admin; her previously minted owner cursor MUST fail role-binding decode.
    demote_alice = _serve_checked(
        store,
        CASES_DATA,
        method="PATCH",
        path=_path(CASES_DATA, "tenant_alpha", "patch", alice.principal_id),
        context=ctx_alpha,
        principal=alice,
        body={"expected_version": 2, "role": "admin", "reason": "Synthetic voluntary demotion"},
    )
    assert demote_alice.http_status == 200
    tenant_alpha = _tenant(CASES_DATA, "tenant_alpha")
    with pytest.raises(api_errors.ContractValidationError) as exc_demoted:
        pagination.decode_cursor(
            owner_cursor,
            SECRET,
            resource=f"memberships:viewer={alice.principal_id}:role=admin",
            tenant_id=tenant_alpha,
            now=CASES_DATA["now"],
        )
    assert exc_demoted.value.code == "UAD_REQ_INVALID_CURSOR"

    # Passing a >200-char cursor through query= is rejected at query validation (MAX_FILTER_LENGTH=200).
    replayed_query = _serve_checked(
        store,
        CASES_DATA,
        method="GET",
        path=list_path,
        context=ctx_alpha,
        principal=alice,
        query=f"limit=2&cursor={owner_cursor}",
    )
    assert replayed_query.http_status == 400
    assert replayed_query.document["code"] == "UAD_REQ_INVALID_FORMAT"
    assert "items" not in replayed_query.document

    # Mocked removal of Carol (expired) and Alice (revoked): immediate 403 with zero cached items.
    store.put(replace(store.get(tenant_alpha, carol.principal_id), status="expired"))
    store.put(replace(store.get(tenant_alpha, alice.principal_id), status="revoked"))
    for removed_principal in (carol, alice):
        for method, path, query, body in (
            ("GET", list_path, "limit=2&cursor=short-synthetic-cursor", None),
            ("GET", _path(CASES_DATA, "tenant_alpha", "get", removed_principal.principal_id), None, None),
            (
                "PATCH",
                _path(CASES_DATA, "tenant_alpha", "patch", bob.principal_id),
                None,
                {"expected_version": 2, "role": "member", "reason": "Synthetic post-removal patch"},
            ),
        ):
            denied = _serve_checked(
                store,
                CASES_DATA,
                method=method,
                path=path,
                context=ctx_alpha,
                principal=removed_principal,
                query=query,
                body=body,
            )
            assert denied.http_status == 403
            assert denied.document["code"] == "UAD_AUTH_FORBIDDEN"
            assert "items" not in denied.document
            assert "membership" not in denied.document


def test_invariant_role_changes_use_immutable_audit_context() -> None:
    """Verify frozen AuditEvent immutability, deterministic IDs, append-only log, and zero audit on failures."""
    store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
    tenant_alpha = _tenant(CASES_DATA, "tenant_alpha")
    ctx_alpha = _context(CASES_DATA, "tenant_alpha")
    alice = _principal(CASES_DATA, "alice_owner")
    carol = _principal(CASES_DATA, "carol_member")
    dave = _principal(CASES_DATA, "dave_member")

    assert isinstance(store.audit_events, tuple)
    assert store.audit_events == ()

    # Mutation 1: promote Carol member -> admin (expected_version 1 -> 2), exact 3-char reason boundary.
    carol_patch_path = _path(CASES_DATA, "tenant_alpha", "patch", carol.principal_id)
    r1 = _serve_checked(
        store,
        CASES_DATA,
        method="PATCH",
        path=carol_patch_path,
        context=ctx_alpha,
        principal=alice,
        body={"expected_version": 1, "role": "admin", "reason": "ok1"},
        now=1_767_225_700,
    )
    assert r1.http_status == 200
    assert r1.document["membership"]["version"] == 2
    assert r1.document["membership"]["updated_at"] == "2026-01-01T00:01:40Z"
    assert len(store.audit_events) == 1

    ev1 = store.audit_events[0]
    assert isinstance(ev1, models.AuditEvent)
    expected_ev1_id = str(
        uuid.uuid5(service.AUDIT_NAMESPACE, f"{ctx_alpha.request_id}:{carol.principal_id}:2")
    )
    assert ev1.event_id == expected_ev1_id
    assert ev1.request_id == ctx_alpha.request_id
    assert ev1.tenant_id == tenant_alpha
    assert ev1.actor_member_id == alice.principal_id
    assert ev1.actor_role == "owner"
    assert ev1.target_member_id == carol.principal_id
    assert (ev1.before_role, ev1.after_role) == ("member", "admin")
    assert ev1.reason == "ok1"
    assert ev1.occurred_at == "2026-01-01T00:01:40Z"

    # Both AuditEvent and MembershipRecord are frozen dataclasses.
    with pytest.raises(FrozenInstanceError):
        ev1.reason = "tampered"  # type: ignore[misc]
    carol_rec = store.get(tenant_alpha, carol.principal_id)
    assert carol_rec is not None
    with pytest.raises(FrozenInstanceError):
        carol_rec.role = "owner"  # type: ignore[misc]

    # Response audit_event omits tenant_id and matches ev1 fields.
    assert r1.document["audit_event"] == {
        "event_id": expected_ev1_id,
        "request_id": ctx_alpha.request_id,
        "actor": {"member_id": alice.principal_id, "role": "owner"},
        "target": {
            "member_id": carol.principal_id,
            "before_role": "member",
            "after_role": "admin",
        },
        "reason": "ok1",
        "occurred_at": "2026-01-01T00:01:40Z",
    }

    # No-op role change leaves version/updated_at unchanged, returns audit_event=None, appends 0 events.
    noop = _serve_checked(
        store,
        CASES_DATA,
        method="PATCH",
        path=carol_patch_path,
        context=ctx_alpha,
        principal=alice,
        body={"expected_version": 2, "role": "admin", "reason": "x" * 200},
        now=1_767_225_800,
    )
    assert noop.http_status == 200
    assert noop.document["membership"]["version"] == 2
    assert noop.document["membership"]["updated_at"] == "2026-01-01T00:01:40Z"
    assert noop.document["audit_event"] is None
    assert len(store.audit_events) == 1

    # Mutation 2: promote Dave member -> owner (expected_version 3 -> 4), exact 200-char reason boundary.
    long_reason = "r" * 200
    r2 = _serve_checked(
        store,
        CASES_DATA,
        method="PATCH",
        path=_path(CASES_DATA, "tenant_alpha", "patch", dave.principal_id),
        context=ctx_alpha,
        principal=alice,
        body={"expected_version": 3, "role": "owner", "reason": long_reason},
        now=1_767_225_900,
    )
    assert r2.http_status == 200
    assert len(store.audit_events) == 2
    # Append-only invariant: first event remains completely untouched.
    assert store.audit_events[0] == ev1
    assert store.audit_events[0] is ev1
    assert store.audit_events[1].before_role == "member"
    assert store.audit_events[1].after_role == "owner"
    assert store.audit_events[1].reason == long_reason

    # Negative controls: failing PATCHes (invalid body, unauthorized, stale version, last owner) append 0 events.
    alice_rec_before = store.get(tenant_alpha, alice.principal_id)
    assert alice_rec_before is not None
    # First demote Dave back to member, so Alice is again sole active owner.
    r3 = _serve_checked(
        store,
        CASES_DATA,
        method="PATCH",
        path=_path(CASES_DATA, "tenant_alpha", "patch", dave.principal_id),
        context=ctx_alpha,
        principal=alice,
        body={"expected_version": 4, "role": "member", "reason": "Synthetic demote Dave"},
        now=1_767_226_000,
    )
    assert r3.http_status == 200
    assert len(store.audit_events) == 3

    for actor, target_id, bad_body, expected_status in (
        (alice, carol.principal_id, {"expected_version": 2, "role": "owner", "reason": "ab"}, 400),
        (alice, carol.principal_id, {"expected_version": 2, "role": "owner", "reason": "x" * 201}, 400),
        (alice, carol.principal_id, "not-a-mapping", 400),
        (alice, carol.principal_id, {"expected_version": 1, "role": "member", "reason": "stale"}, 409),
        (alice, alice.principal_id, {"expected_version": 2, "role": "admin", "reason": "last owner"}, 409),
        (carol, dave.principal_id, {"expected_version": 5, "role": "admin", "reason": "admin cannot edit"}, 403),
    ):
        fail_resp = _serve_checked(
            store,
            CASES_DATA,
            method="PATCH",
            path=_path(CASES_DATA, "tenant_alpha", "patch", target_id),
            context=ctx_alpha,
            principal=actor,
            body=bad_body,
            now=1_767_226_100,
        )
        assert fail_resp.http_status == expected_status
        assert len(store.audit_events) == 3
    assert store.get(tenant_alpha, alice.principal_id) == alice_rec_before


def test_full_pagination_walk_and_input_validation_boundaries() -> None:
    """Verify full cursor walk, deleted-key cursor failure, and strict route/query validation."""
    store = service.MembershipStore(copy.deepcopy(CASES_DATA["memberships"]))
    ctx_alpha = _context(CASES_DATA, "tenant_alpha")
    alice = _principal(CASES_DATA, "alice_owner")
    tenant_alpha = _tenant(CASES_DATA, "tenant_alpha")
    list_path = _path(CASES_DATA, "tenant_alpha", "list")

    # Full multi-page walk over the 6 tenant_alpha memberships via service._collection.
    all_items = [
        service._membership_view(
            rec,
            visibility="self" if rec.member_id == alice.principal_id else "tenant_admin",
        )
        for rec in store.list(tenant_alpha)
    ]
    binding = f"memberships:viewer={alice.principal_id}:role=owner"
    collected_ids: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        page_doc = service._collection(
            all_items,
            binding=binding,
            cursor=cursor,
            limit=2,
            secret=SECRET,
            tenant_id=tenant_alpha,
            now=CASES_DATA["now"],
        )
        collected_ids.extend(item["membership"]["member_id"] for item in page_doc["items"])
        cursor = page_doc["next_cursor"]
        pages += 1
        if cursor is None:
            break
    assert pages == 3
    assert collected_ids == [rec.member_id for rec in store.list(tenant_alpha)]

    # Deleting the last_key record after minting page-1 cursor causes UAD_REQ_INVALID_CURSOR.
    p1 = _serve_checked(
        store, CASES_DATA, method="GET", path=list_path, context=ctx_alpha, principal=alice, query="limit=2"
    )
    p1_cursor = p1.document["next_cursor"]
    last_key = p1.document["items"][-1]["membership"]["member_id"]
    remaining_items = [item for item in all_items if item["membership"]["member_id"] != last_key]
    with pytest.raises(api_errors.ContractValidationError) as exc_missing:
        service._collection(
            remaining_items,
            binding=binding,
            cursor=p1_cursor,
            limit=2,
            secret=SECRET,
            tenant_id=tenant_alpha,
            now=CASES_DATA["now"],
        )
    assert exc_missing.value.code == "UAD_REQ_INVALID_CURSOR"

    # Strict query/path/method boundaries.
    for bad_query in ("offset=1", "role=owner&role=admin", "limit=0", "limit=201", "limit=abc", "unknown=1"):
        resp = _serve_checked(
            store, CASES_DATA, method="GET", path=list_path, context=ctx_alpha, principal=alice, query=bad_query
        )
        assert resp.http_status == 400, bad_query
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT", bad_query

    for bad_path, expected_status, expected_code in (
        (f"/api/v1/tenants/{_tenant(CASES_DATA, 'tenant_alpha').upper()}/memberships", 400, "UAD_REQ_INVALID_FORMAT"),
        (f"/api/v1/tenants/{_tenant(CASES_DATA, 'tenant_alpha')}/../memberships", 400, "UAD_REQ_INVALID_FORMAT"),
        (f"/api/v1/tenants/{_tenant(CASES_DATA, 'tenant_alpha')}/memberships/extra/segment", 404, "UAD_RESOURCE_NOT_FOUND"),
    ):
        resp = _serve_checked(
            store, CASES_DATA, method="GET", path=bad_path, context=ctx_alpha, principal=alice
        )
        assert resp.http_status == expected_status, bad_path
        assert resp.document["code"] == expected_code, bad_path

    for method in ("POST", "PUT", "DELETE"):
        item_resp = _serve_checked(
            store,
            CASES_DATA,
            method=method,
            path=_path(CASES_DATA, "tenant_alpha", "get", CASES_DATA["principals"]["carol_member"]["principal_id"]),
            context=ctx_alpha,
            principal=alice,
        )
        assert item_resp.http_status == 403
        assert item_resp.document["code"] == "UAD_AUTH_FORBIDDEN"


# --- 4. Scoped verification report & explicit unexercised capabilities ----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_database_verified"] is False
    assert report["live_network_verified"] is False
    assert report["passed"] is True

    assert report["assertions"] == {
        "st01_positive_cases_verified": len(CASES),
        "st01_negative_controls_verified": len(CONTROLS),
        "parent_t01_cases_verified": len(PARENT_FIXTURE["cases"]),
        "roles_verified": ["owner", "admin", "member"],
        "membership_statuses_verified": ["active", "revoked", "expired"],
    }

    deferred_section = _extract_section(CONTRACT_DOC, "9. Deferred").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    for item in unexercised:
        assert item["id"].strip()
        assert item["capability"].strip()
        assert item["owner_or_boundary"].strip()
        assert item["reason"].strip()
        assert item["contract_deferred_keyword"] in deferred_section
