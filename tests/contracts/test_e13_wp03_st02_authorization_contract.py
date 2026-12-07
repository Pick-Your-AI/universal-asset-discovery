"""Offline contract verification suite for UAD-E13-WP03-T01-ST02 (#946).

Verifies the centralized deny-by-default authorization policy contract
(``docs/architecture/contracts/e13-03-auth-policy.md``) and parent T01
executable policy package (``services/api/auth/policy/``, #914) against the
sibling ST01 synthetic fixtures under ``tests/fixtures/uad/e13/auth/policy/``
(#945) and the parent T01 fixture file
``services/api/auth/policy/fixtures.json``.

Package-specific invariant:
    Role/action tests cover member, admin and enrolled collector; ownership
    never inferred from untrusted tenant hints.

Python 3.12+ standard library only (plus pytest runner), 100% offline,
synthetic data only.
"""
from __future__ import annotations

import ast
from collections.abc import Iterator, Mapping
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import secrets
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

POLICY_DIR = ROOT / "services" / "api" / "auth" / "policy"
IDENTITY_DIR = ROOT / "services" / "api" / "auth" / "identity"
CONTRACTS_DIR = ROOT / "services" / "api" / "architecture" / "contracts"

PARENT_FIXTURE_PATH = POLICY_DIR / "fixtures.json"
PARENT_TESTS_PATH = POLICY_DIR / "test_auth_policy.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-03-auth-policy.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "auth" / "policy"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_package(module_name: str, package_dir: Path) -> Any:
    """Load a package via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(
        module_name,
        package_dir / "__init__.py",
        submodule_search_locations=[str(package_dir)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load package {module_name} from {package_dir}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


api_contracts = _load_package("services.api.architecture.contracts", CONTRACTS_DIR)
auth_identity = _load_package("services.api.auth.identity", IDENTITY_DIR)
auth_policy = _load_package("services.api.auth.policy", POLICY_DIR)

from services.api.architecture.contracts import boundaries  # noqa: E402
from services.api.architecture.contracts.api_errors import validate_error_envelope  # noqa: E402
from services.api.architecture.contracts.boundaries import PrincipalKind  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    IdentityRecord,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)
from services.api.auth.policy import (  # noqa: E402
    ACTIONS,
    OBJECT_TYPES,
    AuthorizationPolicyEngine,
    EnrollmentRecord,
    MembershipRecord,
    ObjectRecord,
    PolicyDenied,
    PolicyRole,
    PolicyStoreError,
    StubEnrollmentStore,
    StubMembershipStore,
    StubObjectStore,
    ensure_utc,
)

INVARIANT_STATEMENT = (
    "Role/action tests cover member, admin and enrolled collector; "
    "ownership never inferred from untrusted tenant hints."
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

BASE_TIME = datetime.fromisoformat(CASES_DATA["base_time"]).astimezone(timezone.utc)
REQUEST_ID = CASES_DATA["request_id"]
RUNTIME_SIGNING_KEY = secrets.token_bytes(32)
SYNTHETIC_KID = "kid-synthetic-test-01"

ROLE_CASES: list[dict[str, Any]] = CASES_DATA["role_derivation_cases"]
ENDPOINT_CASES: list[dict[str, Any]] = CASES_DATA["endpoint_cases"]
OBJECT_CASES: list[dict[str, Any]] = CASES_DATA["object_cases"]
NEGATIVE_CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-postgresql-rls-and-durable-stores",
        "capability": "Live PostgreSQL user_data RLS enforcement and durable membership/enrollment/object queries",
        "reason": "Offline stdlib-only suite exercises deterministic StubMembershipStore, StubEnrollmentStore, and StubObjectStore.",
        "scope": "storage_and_database",
    },
    {
        "id": "live-asgi-http-middleware-and-tls",
        "capability": "Live ASGI/WSGI HTTP server middleware extracting bearer tokens, request headers, and TLS mTLS identities",
        "reason": "Offline verification invokes AuthorizationPolicyEngine directly without network sockets or an HTTP server.",
        "scope": "http_transport",
    },
    {
        "id": "out-of-band-audit-log-sink",
        "capability": "Structured out-of-band audit log emission capturing PolicyDenied.audit_reason and principal metadata",
        "reason": "Parent T01 attaches audit_reason on PolicyDenied in-process without a persistent audit logger or SIEM sink.",
        "scope": "observability",
    },
    {
        "id": "per-object-http-delete-and-patch-routes",
        "capability": "Per-object HTTP routes (e.g. DELETE/PATCH /api/v1/tenants/{tenant_id}/devices/{object_id}) in E13-01 ROUTE_RULES",
        "reason": "E13-01 ROUTE_RULES declares GET/POST collection routes only; delete action is exercised via authorize_object().",
        "scope": "route_matrix",
    },
    {
        "id": "naive-expires-at-normalization-in-records",
        "capability": "Naive datetime handling for MembershipRecord.expires_at and EnrollmentRecord.expires_at",
        "reason": "Engine normalizes now via ensure_utc(), while record is_active_at() expects timezone-aware UTC expires_at.",
        "scope": "timestamp_normalization",
    },
    {
        "id": "enrollment-and-consent-lifecycle-mutations",
        "capability": "Interactive enrollment issuance/rotation and passive-to-compute opt-in consent state transitions",
        "reason": "Policy engine consumes enrollment state read-only; lifecycle transitions belong to E13-07 and E16 contracts.",
        "scope": "adjacent_work_items",
    },
    {
        "id": "directory-placeholder-tests-contracts-uad-e13-auth-policy",
        "capability": "Work-item deliverable path tests/contracts/uad/e13/auth/policy/",
        "reason": "Mapped to flat contract suite tests/contracts/test_e13_wp03_st02_authorization_contract.py per repo conventions.",
        "scope": "repository_layout",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Iterator[None]:
    """Guarantee every test in this suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
        ),
    ):
        yield


def _parse_optional_dt(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def _assert_problem_document(denial: PolicyDenied, request_id: str = REQUEST_ID) -> dict[str, Any]:
    document = denial.to_problem(request_id)
    validate_error_envelope(document)
    assert document["status"] == denial.http_status
    assert document["code"] == denial.code
    assert document["details"] == {}
    assert document["request_id"] == request_id
    assert document["detail"] == str(denial)
    assert denial.audit_reason not in json.dumps(document)
    return document


class _UntouchedHintsMapping(Mapping[str, Any]):
    """Hostile mapping that fails the test if authorize_object ever reads or iterates it."""

    def __getitem__(self, key: str) -> Any:
        raise AssertionError(f"authorize_object must ignore request_hints, but read key {key!r}")

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("authorize_object must ignore request_hints, but iterated it")

    def __len__(self) -> int:
        raise AssertionError("authorize_object must ignore request_hints, but checked len()")


class SyntheticPolicyWorld:
    """Isolated E13-02 identity + E13-03 policy harness loaded from ST01 fixtures."""

    def __init__(self, *, now: datetime | None = None) -> None:
        self.now = ensure_utc(now or BASE_TIME)
        self.identities_by_actor = {
            name: next(
                item
                for item in CASES_DATA["identities"]
                if item["credential_id"] == cred_id
            )
            for name, cred_id in CASES_DATA["credentials"].items()
        }

        identity_records: dict[str, IdentityRecord] = {}
        for item in CASES_DATA["identities"]:
            identity_records[item["credential_id"]] = IdentityRecord(
                credential_id=item["credential_id"],
                principal_type=PrincipalType(item["principal_type"]),
                tenant_id=item["tenant_id"],
                subject_id=item.get("subject_id"),
                device_id=item.get("device_id"),
            )

        self.keyring = {
            SYNTHETIC_KID: SigningKeyRecord(
                kid=SYNTHETIC_KID,
                secret=RUNTIME_SIGNING_KEY,
                not_before=self.now - timedelta(hours=1),
                expires_at=self.now + timedelta(hours=24),
            )
        }
        self.resolver = PrincipalResolver(
            expected_issuer=CASES_DATA["issuer"],
            expected_audience=CASES_DATA["audience"],
            keyring=self.keyring,
            identity_store=StubIdentityStore(identity_records),
        )

        self.object_store = StubObjectStore()
        for record in CASES_DATA["object_records"]:
            self.object_store.register(
                ObjectRecord(
                    object_id=record["object_id"],
                    object_type=record["object_type"],
                    tenant_id=record["tenant_id"],
                    owner_subject_id=record.get("owner_subject_id"),
                    device_id=record.get("device_id"),
                )
            )

        self.membership_store = StubMembershipStore()
        for record in CASES_DATA["memberships"]:
            self.membership_store.register(
                MembershipRecord(
                    subject_id=record["subject_id"],
                    tenant_id=record["tenant_id"],
                    role=record["role"],
                    revoked=record.get("revoked", False),
                    expires_at=_parse_optional_dt(record.get("expires_at")),
                )
            )

        self.enrollment_store = StubEnrollmentStore()
        for record in CASES_DATA["enrollments"]:
            self.enrollment_store.register(
                EnrollmentRecord(
                    credential_id=record["credential_id"],
                    collector_id=record["collector_id"],
                    tenant_id=record["tenant_id"],
                    device_id=record["device_id"],
                    enrolled=record.get("enrolled", True),
                    expires_at=_parse_optional_dt(record.get("expires_at")),
                )
            )

        self.engine = self.build_engine()

    def build_engine(self) -> AuthorizationPolicyEngine:
        return AuthorizationPolicyEngine(
            object_store=self.object_store,
            membership_store=self.membership_store,
            enrollment_store=self.enrollment_store,
            now=self.now,
        )

    def rebuild_engine(self) -> None:
        self.engine = self.build_engine()

    def resolve_actor(self, actor: str, scopes_override: list[str] | None = None) -> Any:
        spec = self.identities_by_actor[actor]
        scopes = scopes_override if scopes_override is not None else spec["default_scopes"]
        claims: dict[str, Any] = {
            "iss": CASES_DATA["issuer"],
            "aud": CASES_DATA["audience"],
            "iat": int(self.now.timestamp()),
            "exp": int((self.now + timedelta(hours=1)).timestamp()),
            "principal_type": spec["principal_type"],
            "tenant_id": spec["tenant_id"],
            "scopes": scopes,
        }
        if spec["principal_type"] == "interactive_user":
            claims["sub"] = spec["subject_id"]
            claims["session_id"] = spec["credential_id"]
            claims["auth_method"] = "oidc"
        else:
            claims["collector_id"] = spec["collector_id"]
            claims["device_id"] = spec["device_id"]
            claims["credential_id"] = spec["credential_id"]
            claims["collector_type"] = spec["collector_type"]

        token = sign_identity_token(claims, kid=SYNTHETIC_KID, secret=RUNTIME_SIGNING_KEY)
        return self.resolver.resolve(token, now=self.now)


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP03-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP03-T01-ST02",
        "issue": 946,
        "parent_issue": 914,
        "sibling_fixture_issue": 945,
        "contract": "uad.e13.auth.policy",
        "contract_version": CASES_DATA["contract_version"],
        "invariant": INVARIANT_STATEMENT,
        "roles": sorted(role.value for role in PolicyRole),
        "object_types": sorted(OBJECT_TYPES),
        "actions": sorted(ACTIONS),
        "route_count": len(boundaries.ROUTE_RULES),
        "exercised": {
            "st01_role_derivation_cases": len(ROLE_CASES),
            "st01_endpoint_cases": len(ENDPOINT_CASES),
            "st01_object_cases": len(OBJECT_CASES),
            "st01_negative_controls": len(NEGATIVE_CONTROLS),
            "parent_object_records": len(PARENT_FIXTURE["object_records"]),
            "parent_memberships": len(PARENT_FIXTURE["memberships"]),
            "parent_enrollments": len(PARENT_FIXTURE["enrollments"]),
            "exhaustive_object_matrix_cells": len(PolicyRole) * len(OBJECT_TYPES) * len(ACTIONS) * 4,
            "exhaustive_endpoint_matrix_cells": (
                len(boundaries.ROUTE_RULES) * len(boundaries.ALL_METHODS) * len(PolicyRole)
            ),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Documentation, layout, three-collections & stdlib/IO purity ---------


def test_contract_doc_three_collections_and_package_layout() -> None:
    assert CONTRACT_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert PARENT_TESTS_PATH.is_file()
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert "UAD-E13-WP03-T01" in CONTRACT_DOC
    assert "#914" in CONTRACT_DOC
    for token in (
        "three-collections.md",
        "private user/device plane",
        "shared catalog plane",
        "`member`",
        "`admin`",
        "`enrolled_collector`",
        "untrusted",
        "UAD_AUTH_FORBIDDEN",
        "UAD_AUTH_TENANT_MISMATCH",
        "UAD_RESOURCE_NOT_FOUND",
        "UAD_DEPENDENCY_UNAVAILABLE",
    ):
        assert token in CONTRACT_DOC, f"Missing expected contract term: {token}"

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC

    assert "class TestAuthPolicy" in PARENT_TESTS_SRC
    assert set(auth_policy.__all__) >= {
        "ACTIONS",
        "OBJECT_TYPES",
        "AuthorizationPolicyEngine",
        "EnrollmentRecord",
        "MembershipRecord",
        "ObjectRecord",
        "PolicyDenied",
        "PolicyRole",
        "PolicyStoreError",
        "StubEnrollmentStore",
        "StubMembershipStore",
        "StubObjectStore",
        "ensure_utc",
    }


def test_policy_package_is_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib",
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
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    for filename in ("__init__.py", "policy_models.py", "policy_engine.py"):
        tree = ast.parse((POLICY_DIR / filename).read_text(encoding="utf-8"), filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_modules
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_modules
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls


def test_st01_and_parent_fixtures_are_synthetic_and_complete() -> None:
    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 945
        assert payload["work_item"] == "UAD-E13-WP03-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP03-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    for group in (ROLE_CASES, ENDPOINT_CASES, OBJECT_CASES):
        assert all(case.get("synthetic") is True for case in group)
        assert len({case["case_id"] for case in group}) == len(group)

    assert all(ctrl.get("synthetic") is True for ctrl in NEGATIVE_CONTROLS)
    assert len({ctrl["control_id"] for ctrl in NEGATIVE_CONTROLS}) == len(NEGATIVE_CONTROLS)

    assert PARENT_FIXTURE["synthetic_only"] is True
    assert PARENT_FIXTURE["contains_real_pii_or_serials"] is False
    assert set(PARENT_FIXTURE["roles"].keys()) == {"member", "admin", "enrolled_collector"}


# --- 2. Sibling ST01 fixtures & negative controls ---------------------------


@pytest.mark.parametrize("case", ROLE_CASES, ids=[c["case_id"] for c in ROLE_CASES])
def test_st01_role_derivation_cases(case: dict[str, Any]) -> None:
    world = SyntheticPolicyWorld()
    if case["membership_override"] is not None:
        m = case["membership_override"]
        world.membership_store.register(
            MembershipRecord(
                subject_id=m["subject_id"],
                tenant_id=m["tenant_id"],
                role=m["role"],
                revoked=m.get("revoked", False),
                expires_at=_parse_optional_dt(m.get("expires_at")),
            )
        )
    principal = world.resolve_actor(case["actor"], scopes_override=case["scopes_override"])
    role = world.engine.derive_role(principal)
    assert role.value == case["expected"]["role"]


@pytest.mark.parametrize("case", ENDPOINT_CASES, ids=[c["case_id"] for c in ENDPOINT_CASES])
def test_st01_endpoint_authorization_cases(case: dict[str, Any]) -> None:
    world = SyntheticPolicyWorld()
    principal = world.resolve_actor(case["actor"])
    expected = case["expected"]

    if expected["outcome"] == "allowed":
        world.engine.authorize_endpoint(
            principal=principal,
            method=case["method"],
            path=case["path"],
            context_tenant_id=case["context_tenant_id"],
            target_device_id=case["target_device_id"],
        )
        return

    with pytest.raises(PolicyDenied) as caught:
        world.engine.authorize_endpoint(
            principal=principal,
            method=case["method"],
            path=case["path"],
            context_tenant_id=case["context_tenant_id"],
            target_device_id=case["target_device_id"],
        )
    denial = caught.value
    assert denial.http_status == expected["http_status"]
    assert denial.code == expected["code"]
    assert denial.audit_reason == expected["audit_reason"]
    _assert_problem_document(denial)


@pytest.mark.parametrize("case", OBJECT_CASES, ids=[c["case_id"] for c in OBJECT_CASES])
def test_st01_object_authorization_cases(case: dict[str, Any]) -> None:
    world = SyntheticPolicyWorld()
    principal = world.resolve_actor(case["actor"])
    expected = case["expected"]

    if expected["outcome"] == "allowed":
        record = world.engine.authorize_object(
            principal=principal,
            object_id=case["object_id"],
            action=case["action"],
            request_hints=case["request_hints"],
        )
        assert record.tenant_id == expected["tenant_id"]
        assert record.object_type == expected["object_type"]
        return

    with pytest.raises(PolicyDenied) as caught:
        world.engine.authorize_object(
            principal=principal,
            object_id=case["object_id"],
            action=case["action"],
            request_hints=case["request_hints"],
        )
    denial = caught.value
    assert denial.http_status == expected["http_status"]
    assert denial.code == expected["code"]
    assert denial.audit_reason == expected["audit_reason"]
    _assert_problem_document(denial)


@pytest.mark.parametrize("control", NEGATIVE_CONTROLS, ids=[c["control_id"] for c in NEGATIVE_CONTROLS])
def test_st01_negative_controls(control: dict[str, Any]) -> None:
    world = SyntheticPolicyWorld()
    op = control["operation"]
    expected = control.get("expected", {})

    if op == "cross_tenant_object_uuid":
        for actor in control["actors"]:
            principal = world.resolve_actor(actor)
            for action in control["actions"]:
                with pytest.raises(PolicyDenied) as foreign_exc:
                    world.engine.authorize_object(
                        principal=principal,
                        object_id=control["foreign_object_id"],
                        action=action,
                    )
                with pytest.raises(PolicyDenied) as missing_exc:
                    world.engine.authorize_object(
                        principal=principal,
                        object_id=control["missing_object_id"],
                        action=action,
                    )
                foreign_denial = foreign_exc.value
                missing_denial = missing_exc.value
                assert foreign_denial.http_status == expected["http_status"]
                assert foreign_denial.code == expected["code"]
                assert foreign_denial.audit_reason == expected["foreign_audit_reason"]
                assert missing_denial.audit_reason == expected["missing_audit_reason"]
                foreign_doc = _assert_problem_document(foreign_denial)
                missing_doc = _assert_problem_document(missing_denial)
                if expected["identical_problem_document"]:
                    assert foreign_doc == missing_doc

    elif op == "stale_membership":
        principal = world.resolve_actor(control["actor"])
        m = control["membership_mutation"]
        expires_at = (
            world.now + timedelta(seconds=m["expires_at_offset_seconds"])
            if m["expires_at_offset_seconds"] is not None
            else None
        )
        world.membership_store.register(
            MembershipRecord(
                subject_id=m["subject_id"],
                tenant_id=m["tenant_id"],
                role=m["role"],
                revoked=m["revoked"],
                expires_at=expires_at,
            )
        )
        ep = control["endpoint"]
        for fn in (
            lambda: world.engine.authorize_endpoint(
                principal=principal,
                method=ep["method"],
                path=ep["path"],
                context_tenant_id=ep["context_tenant_id"],
            ),
            lambda: world.engine.authorize_object(
                principal=principal,
                object_id=control["object_id"],
                action=control["action"],
            ),
        ):
            with pytest.raises(PolicyDenied) as caught:
                fn()
            assert caught.value.http_status == expected["http_status"]
            assert caught.value.code == expected["code"]
            assert caught.value.audit_reason == expected["audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "stale_membership_offsets":
        principal = world.resolve_actor(control["actor"])
        base = control["membership_base"]
        ep = control["endpoint"]
        for offset in control["expires_at_offsets_seconds"]:
            world.membership_store.register(
                MembershipRecord(
                    subject_id=base["subject_id"],
                    tenant_id=base["tenant_id"],
                    role=base["role"],
                    revoked=base["revoked"],
                    expires_at=world.now + timedelta(seconds=offset),
                )
            )
            for fn in (
                lambda: world.engine.authorize_endpoint(
                    principal=principal,
                    method=ep["method"],
                    path=ep["path"],
                    context_tenant_id=ep["context_tenant_id"],
                ),
                lambda: world.engine.authorize_object(
                    principal=principal,
                    object_id=control["object_id"],
                    action=control["action"],
                ),
            ):
                with pytest.raises(PolicyDenied) as caught:
                    fn()
                assert caught.value.http_status == expected["http_status"]
                assert caught.value.code == expected["code"]
                assert caught.value.audit_reason == expected["audit_reason"]
                _assert_problem_document(caught.value)

    elif op == "missing_and_mismatched_membership":
        principal = world.resolve_actor(control["actor"])
        ep = control["endpoint"]
        world.membership_store = StubMembershipStore()
        world.rebuild_engine()
        with pytest.raises(PolicyDenied) as missing_exc:
            world.engine.authorize_endpoint(
                principal=principal,
                method=ep["method"],
                path=ep["path"],
                context_tenant_id=ep["context_tenant_id"],
            )
        assert missing_exc.value.http_status == expected["http_status"]
        assert missing_exc.value.code == expected["code"]
        assert missing_exc.value.audit_reason == expected["missing_audit_reason"]
        _assert_problem_document(missing_exc.value)

        world.membership_store.register(
            MembershipRecord(
                subject_id=principal.subject_id,
                tenant_id=control["mismatched_tenant_id"],
                role="member",
            )
        )
        with pytest.raises(PolicyDenied) as mismatch_exc:
            world.engine.authorize_object(
                principal=principal,
                object_id=control["object_id"],
                action=control["action"],
            )
        assert mismatch_exc.value.http_status == expected["http_status"]
        assert mismatch_exc.value.code == expected["code"]
        assert mismatch_exc.value.audit_reason == expected["mismatch_audit_reason"]
        _assert_problem_document(mismatch_exc.value)

    elif op == "stale_enrollment_variants":
        principal = world.resolve_actor(control["actor"])
        ep = control["endpoint"]
        for variant in control["variants"]:
            if variant["mode"] == "empty_store":
                world.enrollment_store = StubEnrollmentStore()
                world.rebuild_engine()
            else:
                expires_at = (
                    world.now + timedelta(seconds=variant["expires_at_offset_seconds"])
                    if variant["expires_at_offset_seconds"] is not None
                    else None
                )
                world.enrollment_store.register(
                    EnrollmentRecord(
                        credential_id=principal.credential_id,
                        collector_id=principal.collector_id,
                        tenant_id=variant["tenant_id"],
                        device_id=variant["device_id"],
                        enrolled=variant["enrolled"],
                        expires_at=expires_at,
                    )
                )
            for fn in (
                lambda: world.engine.authorize_endpoint(
                    principal=principal,
                    method=ep["method"],
                    path=ep["path"],
                    context_tenant_id=ep["context_tenant_id"],
                    target_device_id=ep["target_device_id"],
                ),
                lambda: world.engine.authorize_object(
                    principal=principal,
                    object_id=control["object_id"],
                    action=control["action"],
                ),
            ):
                with pytest.raises(PolicyDenied) as caught:
                    fn()
                assert caught.value.http_status == expected["http_status"]
                assert caught.value.code == expected["code"]
                assert caught.value.audit_reason == variant["expected_audit_reason"]
                _assert_problem_document(caught.value)

    elif op == "untrusted_hints":
        for attempt in control["attempts"]:
            principal = world.resolve_actor(attempt["actor"])
            with pytest.raises(PolicyDenied) as caught:
                world.engine.authorize_object(
                    principal=principal,
                    object_id=attempt["object_id"],
                    action=attempt["action"],
                    request_hints=attempt["request_hints"],
                )
            assert caught.value.http_status == attempt["expected_http_status"]
            assert caught.value.code == attempt["expected_code"]
            assert caught.value.audit_reason == attempt["expected_audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "store_failures":
        for item in control["cases"]:
            local = SyntheticPolicyWorld()
            principal = local.resolve_actor(item["actor"])
            if item["store"] == "membership":
                local.membership_store.fail = True
            elif item["store"] == "enrollment":
                local.enrollment_store.fail = True
            elif item["store"] == "object":
                local.object_store.fail = True
            else:
                pytest.fail(f"Unknown store: {item['store']}")

            with pytest.raises(PolicyDenied) as caught:
                if item["call"] == "endpoint":
                    local.engine.authorize_endpoint(
                        principal=principal,
                        method=item["method"],
                        path=item["path"],
                        context_tenant_id=item["context_tenant_id"],
                        target_device_id=item.get("target_device_id"),
                    )
                else:
                    local.engine.authorize_object(
                        principal=principal,
                        object_id=item["object_id"],
                        action=item["action"],
                    )
            assert caught.value.http_status == expected["http_status"]
            assert caught.value.code == expected["code"]
            assert caught.value.audit_reason == item["expected_audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "shared_catalog_tenant_context":
        principal = world.resolve_actor(control["actor"])
        for path in control["paths"]:
            with pytest.raises(PolicyDenied) as caught:
                world.engine.authorize_endpoint(
                    principal=principal,
                    method="GET",
                    path=path,
                    context_tenant_id=control["context_tenant_id"],
                )
            assert caught.value.http_status == expected["http_status"]
            assert caught.value.code == expected["code"]
            assert caught.value.audit_reason == expected["audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "problem_document_non_leakage":
        denials: list[PolicyDenied] = []
        member_a = world.resolve_actor("member_a_01")
        collector_a = world.resolve_actor("collector_a_01")

        with pytest.raises(PolicyDenied) as caught:
            world.engine.authorize_object(
                principal=member_a,
                object_id=CASES_DATA["objects"]["dev_b_01"],
                action="read",
            )
        denials.append(caught.value)

        world.membership_store.register(
            MembershipRecord(
                subject_id=CASES_DATA["subjects"]["member_a_01"],
                tenant_id=CASES_DATA["tenants"]["tenant_a"],
                role="member",
                revoked=True,
            )
        )
        with pytest.raises(PolicyDenied) as caught:
            world.engine.authorize_endpoint(
                principal=member_a,
                method="GET",
                path=f"/api/v1/tenants/{CASES_DATA['tenants']['tenant_a']}/devices",
                context_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            )
        denials.append(caught.value)

        world.enrollment_store.register(
            EnrollmentRecord(
                credential_id=CASES_DATA["credentials"]["collector_a_01"],
                collector_id=CASES_DATA["subjects"]["collector_a_01"],
                tenant_id=CASES_DATA["tenants"]["tenant_a"],
                device_id=CASES_DATA["devices"]["device_a_01"],
                enrolled=False,
            )
        )
        with pytest.raises(PolicyDenied) as caught:
            world.engine.authorize_endpoint(
                principal=collector_a,
                method="POST",
                path=f"/api/v1/tenants/{CASES_DATA['tenants']['tenant_a']}/observations",
                context_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                target_device_id=CASES_DATA["devices"]["device_a_01"],
            )
        denials.append(caught.value)

        world.object_store.fail = True
        with pytest.raises(PolicyDenied) as caught:
            world.engine.authorize_object(
                principal=collector_a,
                object_id=CASES_DATA["objects"]["obs_a_01"],
                action="write",
            )
        denials.append(caught.value)

        for denial in denials:
            doc = _assert_problem_document(denial)
            assert doc["details"] == expected["details"]
            rendered = json.dumps(doc)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in rendered
    else:
        pytest.fail(f"Unhandled negative control operation: {op!r}")


# --- 3. Parent T01 fixture execution ---------------------------------------


def test_parent_t01_fixtures_execute_cleanly_against_policy_engine() -> None:
    fx = copy.deepcopy(PARENT_FIXTURE)
    now = BASE_TIME
    tenant_a = fx["tenants"]["tenant_a"]
    tenant_b = fx["tenants"]["tenant_b"]
    device_a = fx["devices"]["device_a"]

    identity_records = {
        "sess-parent-member-01": IdentityRecord(
            credential_id="sess-parent-member-01",
            principal_type=PrincipalType.INTERACTIVE_USER,
            tenant_id=tenant_a,
            subject_id=fx["subjects"]["member_01"],
        ),
        "sess-parent-admin-01": IdentityRecord(
            credential_id="sess-parent-admin-01",
            principal_type=PrincipalType.INTERACTIVE_USER,
            tenant_id=tenant_a,
            subject_id=fx["subjects"]["admin_01"],
        ),
        "cred-synthetic-boinc-01": IdentityRecord(
            credential_id="cred-synthetic-boinc-01",
            principal_type=PrincipalType.COLLECTOR_SERVICE,
            tenant_id=tenant_a,
            device_id=device_a,
        ),
    }
    keyring = {
        SYNTHETIC_KID: SigningKeyRecord(
            kid=SYNTHETIC_KID,
            secret=RUNTIME_SIGNING_KEY,
            not_before=now - timedelta(hours=1),
            expires_at=now + timedelta(hours=24),
        )
    }
    resolver = PrincipalResolver(
        expected_issuer="https://auth.uad.example.invalid",
        expected_audience="uad-api",
        keyring=keyring,
        identity_store=StubIdentityStore(identity_records),
    )

    obj_store = StubObjectStore(
        {
            r["object_id"]: ObjectRecord(
                object_id=r["object_id"],
                object_type=r["object_type"],
                tenant_id=r["tenant_id"],
                owner_subject_id=r.get("owner_subject_id"),
                device_id=r.get("device_id"),
            )
            for r in fx["object_records"]
        }
    )
    mem_store = StubMembershipStore(
        {
            r["subject_id"]: MembershipRecord(
                subject_id=r["subject_id"],
                tenant_id=r["tenant_id"],
                role=r["role"],
            )
            for r in fx["memberships"]
        }
    )
    enr_store = StubEnrollmentStore(
        {
            r["credential_id"]: EnrollmentRecord(
                credential_id=r["credential_id"],
                collector_id=r["collector_id"],
                tenant_id=r["tenant_id"],
                device_id=r["device_id"],
                enrolled=r["enrolled"],
            )
            for r in fx["enrollments"]
        }
    )
    engine = AuthorizationPolicyEngine(
        object_store=obj_store,
        membership_store=mem_store,
        enrollment_store=enr_store,
        now=now,
    )

    def _resolve(role_key: str) -> Any:
        spec = fx["roles"][role_key]
        claims: dict[str, Any] = {
            "iss": "https://auth.uad.example.invalid",
            "aud": "uad-api",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
            "principal_type": spec["principal_type"],
            "tenant_id": tenant_a,
            "scopes": spec["scopes"],
        }
        if spec["principal_type"] == "interactive_user":
            claims["sub"] = fx["subjects"]["member_01"] if role_key == "member" else fx["subjects"]["admin_01"]
            claims["session_id"] = "sess-parent-member-01" if role_key == "member" else "sess-parent-admin-01"
            claims["auth_method"] = "oidc"
        else:
            claims["collector_id"] = fx["subjects"]["collector_01"]
            claims["device_id"] = device_a
            claims["credential_id"] = "cred-synthetic-boinc-01"
            claims["collector_type"] = spec["collector_type"]
        return resolver.resolve(
            sign_identity_token(claims, kid=SYNTHETIC_KID, secret=RUNTIME_SIGNING_KEY),
            now=now,
        )

    member_p = _resolve("member")
    admin_p = _resolve("admin")
    collector_p = _resolve("enrolled_collector")

    assert engine.derive_role(member_p) is PolicyRole.MEMBER
    assert engine.derive_role(admin_p) is PolicyRole.ADMIN
    assert engine.derive_role(collector_p) is PolicyRole.ENROLLED_COLLECTOR

    # Parent object matrix checks across member, admin, enrolled_collector.
    assert engine.authorize_object(principal=member_p, object_id=fx["objects"]["device_a"], action="read").tenant_id == tenant_a
    assert engine.authorize_object(principal=member_p, object_id=fx["objects"]["device_a"], action="write").tenant_id == tenant_a
    with pytest.raises(PolicyDenied) as exc_mem_del:
        engine.authorize_object(principal=member_p, object_id=fx["objects"]["device_a"], action="delete")
    assert exc_mem_del.value.code == "UAD_AUTH_FORBIDDEN"

    assert engine.authorize_object(principal=admin_p, object_id=fx["objects"]["obs_a_02"], action="delete").tenant_id == tenant_a
    assert engine.authorize_object(principal=collector_p, object_id=fx["objects"]["obs_a_01"], action="write").tenant_id == tenant_a
    with pytest.raises(PolicyDenied) as exc_col_other:
        engine.authorize_object(principal=collector_p, object_id=fx["objects"]["obs_a_02"], action="read")
    assert exc_col_other.value.code == "UAD_AUTH_FORBIDDEN"

    # Cross-tenant object indistinguishable from missing object.
    with pytest.raises(PolicyDenied) as exc_cross:
        engine.authorize_object(principal=admin_p, object_id=fx["objects"]["device_b"], action="read")
    with pytest.raises(PolicyDenied) as exc_missing:
        engine.authorize_object(principal=admin_p, object_id="cafebabe-9999-4000-8000-00000000dead", action="read")
    assert exc_cross.value.code == fx["deny_by_default"]["cross_tenant_object"]
    assert exc_missing.value.code == fx["deny_by_default"]["missing_object"]
    assert _assert_problem_document(exc_cross.value) == _assert_problem_document(exc_missing.value)
    assert tenant_b not in json.dumps(exc_cross.value.to_problem(REQUEST_ID))


# --- 4. Package-specific invariant verification ---------------------------


def test_invariant_exhaustive_role_object_type_action_matrix() -> None:
    """Verify every (role, object_type, action, ownership_variant) cell."""
    world = SyntheticPolicyWorld()
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    device_a_01 = CASES_DATA["devices"]["device_a_01"]
    device_a_02 = CASES_DATA["devices"]["device_a_02"]
    device_b_01 = CASES_DATA["devices"]["device_b_01"]
    member_sub = CASES_DATA["subjects"]["member_a_01"]
    other_sub = CASES_DATA["subjects"]["member_a_02"]
    foreign_sub = CASES_DATA["subjects"]["member_b_01"]

    principals = {
        PolicyRole.MEMBER: world.resolve_actor("member_a_01"),
        PolicyRole.ADMIN: world.resolve_actor("admin_a_01"),
        PolicyRole.ENROLLED_COLLECTOR: world.resolve_actor("collector_a_01"),
    }

    for idx, obj_type in enumerate(sorted(OBJECT_TYPES)):
        variants = {
            "own": ObjectRecord(
                object_id=f"c0de1000-000{idx}-4000-8000-000000000001",
                object_type=obj_type,
                tenant_id=tenant_a,
                owner_subject_id=member_sub,
                device_id=device_a_01,
            ),
            "other_in_tenant": ObjectRecord(
                object_id=f"c0de1000-000{idx}-4000-8000-000000000002",
                object_type=obj_type,
                tenant_id=tenant_a,
                owner_subject_id=other_sub,
                device_id=device_a_02,
            ),
            "unowned_unbound": ObjectRecord(
                object_id=f"c0de1000-000{idx}-4000-8000-000000000003",
                object_type=obj_type,
                tenant_id=tenant_a,
                owner_subject_id=None,
                device_id=None,
            ),
            "cross_tenant": ObjectRecord(
                object_id=f"c0de1000-000{idx}-4000-8000-000000000004",
                object_type=obj_type,
                tenant_id=tenant_b,
                owner_subject_id=foreign_sub,
                device_id=device_b_01,
            ),
        }
        for rec in variants.values():
            world.object_store.register(rec)

        for role, principal in principals.items():
            for action in sorted(ACTIONS):
                for variant_name, rec in variants.items():
                    if variant_name == "cross_tenant":
                        with pytest.raises(PolicyDenied) as caught:
                            world.engine.authorize_object(
                                principal=principal,
                                object_id=rec.object_id,
                                action=action,
                            )
                        assert caught.value.http_status == 404
                        assert caught.value.code == "UAD_RESOURCE_NOT_FOUND"
                        assert caught.value.audit_reason == "cross_tenant_object"
                        _assert_problem_document(caught.value)
                        continue

                    if action == "delete" and role in (PolicyRole.MEMBER, PolicyRole.ENROLLED_COLLECTOR):
                        with pytest.raises(PolicyDenied) as caught:
                            world.engine.authorize_object(
                                principal=principal,
                                object_id=rec.object_id,
                                action=action,
                            )
                        assert caught.value.http_status == 403
                        assert caught.value.code == "UAD_AUTH_FORBIDDEN"
                        assert caught.value.audit_reason == "role_action_not_allowed"
                        _assert_problem_document(caught.value)
                        continue

                    if role is PolicyRole.ADMIN:
                        allowed = world.engine.authorize_object(
                            principal=principal,
                            object_id=rec.object_id,
                            action=action,
                        )
                        assert allowed == rec
                    elif role is PolicyRole.MEMBER:
                        if variant_name == "own":
                            allowed = world.engine.authorize_object(
                                principal=principal,
                                object_id=rec.object_id,
                                action=action,
                            )
                            assert allowed == rec
                        else:
                            with pytest.raises(PolicyDenied) as caught:
                                world.engine.authorize_object(
                                    principal=principal,
                                    object_id=rec.object_id,
                                    action=action,
                                )
                            assert caught.value.http_status == 403
                            assert caught.value.code == "UAD_AUTH_FORBIDDEN"
                            assert caught.value.audit_reason == "object_owner_mismatch"
                            _assert_problem_document(caught.value)
                    else:  # PolicyRole.ENROLLED_COLLECTOR
                        if variant_name == "own":
                            allowed = world.engine.authorize_object(
                                principal=principal,
                                object_id=rec.object_id,
                                action=action,
                            )
                            assert allowed == rec
                        else:
                            with pytest.raises(PolicyDenied) as caught:
                                world.engine.authorize_object(
                                    principal=principal,
                                    object_id=rec.object_id,
                                    action=action,
                                )
                            assert caught.value.http_status == 403
                            assert caught.value.code == "UAD_AUTH_FORBIDDEN"
                            assert caught.value.audit_reason == "device_binding_mismatch"
                            _assert_problem_document(caught.value)


def test_invariant_ownership_never_inferred_from_untrusted_hints() -> None:
    """Verify untrusted request_hints are completely ignored across all roles and actions."""
    world = SyntheticPolicyWorld()
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    device_a_01 = CASES_DATA["devices"]["device_a_01"]
    device_a_02 = CASES_DATA["devices"]["device_a_02"]
    member_a = world.resolve_actor("member_a_01")
    admin_a = world.resolve_actor("admin_a_01")
    collector_a = world.resolve_actor("collector_a_01")
    member_b = world.resolve_actor("member_b_01")

    hostile_hints = {
        "tenant_id": tenant_a,
        "claimed_tenant_id": tenant_a,
        "owner_subject_id": CASES_DATA["subjects"]["member_a_01"],
        "claimed_owner_subject_id": CASES_DATA["subjects"]["member_a_02"],
        "subject_id": CASES_DATA["subjects"]["admin_a_01"],
        "device_id": device_a_02,
        "claimed_device_id": device_a_01,
        "role": "admin",
        "scopes": ["tenant:admin", "tenant:write", "privacy:delete"],
        "enrolled": True,
        "admin": True,
    }
    untouched = _UntouchedHintsMapping()

    # 1. Legitimate own-object access never breaks or changes tenant under hostile/sentinel hints.
    for hints in (hostile_hints, untouched):
        rec_mem = world.engine.authorize_object(
            principal=member_a,
            object_id=CASES_DATA["objects"]["dev_a_01"],
            action="read",
            request_hints=hints,
        )
        assert rec_mem.tenant_id == tenant_a

        rec_col = world.engine.authorize_object(
            principal=collector_a,
            object_id=CASES_DATA["objects"]["obs_a_01"],
            action="write",
            request_hints=hints,
        )
        assert rec_col.tenant_id == tenant_a

        rec_adm = world.engine.authorize_object(
            principal=admin_a,
            object_id=CASES_DATA["objects"]["inst_a_02"],
            action="delete",
            request_hints=hints,
        )
        assert rec_adm.tenant_id == tenant_a

    # 2. Hostile hints never elevate member or collector within the same tenant.
    for hints in (hostile_hints, untouched):
        with pytest.raises(PolicyDenied) as mem_other:
            world.engine.authorize_object(
                principal=member_a,
                object_id=CASES_DATA["objects"]["inst_a_02"],
                action="write",
                request_hints=hints,
            )
        assert mem_other.value.code == "UAD_AUTH_FORBIDDEN"
        assert mem_other.value.audit_reason == "object_owner_mismatch"

        with pytest.raises(PolicyDenied) as mem_del:
            world.engine.authorize_object(
                principal=member_a,
                object_id=CASES_DATA["objects"]["dev_a_01"],
                action="delete",
                request_hints=hints,
            )
        assert mem_del.value.code == "UAD_AUTH_FORBIDDEN"
        assert mem_del.value.audit_reason == "role_action_not_allowed"

        with pytest.raises(PolicyDenied) as col_other_dev:
            world.engine.authorize_object(
                principal=collector_a,
                object_id=CASES_DATA["objects"]["inst_a_02"],
                action="read",
                request_hints=hints,
            )
        assert col_other_dev.value.code == "UAD_AUTH_FORBIDDEN"
        assert col_other_dev.value.audit_reason == "device_binding_mismatch"

        with pytest.raises(PolicyDenied) as col_del:
            world.engine.authorize_object(
                principal=collector_a,
                object_id=CASES_DATA["objects"]["obs_a_01"],
                action="delete",
                request_hints=hints,
            )
        assert col_del.value.code == "UAD_AUTH_FORBIDDEN"
        assert col_del.value.audit_reason == "role_action_not_allowed"

    # 3. Hostile hints never grant cross-tenant access and still render identical 404 documents.
    cross_tenant_targets = (
        (member_b, CASES_DATA["objects"]["dev_a_01"]),
        (member_a, CASES_DATA["objects"]["dev_b_01"]),
        (admin_a, CASES_DATA["objects"]["dev_b_01"]),
        (collector_a, CASES_DATA["objects"]["obs_b_01"]),
    )
    for principal, foreign_obj_id in cross_tenant_targets:
        for action in sorted(ACTIONS):
            with pytest.raises(PolicyDenied) as foreign_exc:
                world.engine.authorize_object(
                    principal=principal,
                    object_id=foreign_obj_id,
                    action=action,
                    request_hints=hostile_hints,
                )
            with pytest.raises(PolicyDenied) as missing_exc:
                world.engine.authorize_object(
                    principal=principal,
                    object_id=CASES_DATA["objects"]["missing_uuid"],
                    action=action,
                    request_hints=untouched,
                )
            foreign_doc = _assert_problem_document(foreign_exc.value)
            missing_doc = _assert_problem_document(missing_exc.value)
            assert foreign_exc.value.http_status == 404
            assert foreign_exc.value.audit_reason == "cross_tenant_object"
            assert foreign_doc == missing_doc
            assert tenant_b not in json.dumps(foreign_doc)


def test_invariant_exhaustive_endpoint_matrix_across_all_three_roles() -> None:
    """Exercise every (route, method, role) tuple against authorize_endpoint."""
    world = SyntheticPolicyWorld()
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    device_a_01 = CASES_DATA["devices"]["device_a_01"]
    device_a_02 = CASES_DATA["devices"]["device_a_02"]

    all_scopes = [
        "tenant:read",
        "tenant:write",
        "tenant:admin",
        "ingest:write",
        "consent:read",
        "consent:write",
        "privacy:export",
        "privacy:delete",
        "catalog:read",
    ]
    role_principals = {
        PolicyRole.MEMBER: world.resolve_actor("member_a_01", scopes_override=all_scopes),
        PolicyRole.ADMIN: world.resolve_actor("admin_a_01", scopes_override=all_scopes),
        PolicyRole.ENROLLED_COLLECTOR: world.resolve_actor("collector_a_01", scopes_override=all_scopes),
    }

    for rule in boundaries.ROUTE_RULES:
        path = rule.template.replace("{tenant_id}", tenant_a)
        is_private = rule.plane is boundaries.Plane.PRIVATE_USER_DEVICE
        ctx_tenant = tenant_a if is_private else None

        for method in sorted(boundaries.ALL_METHODS):
            access = rule.methods.get(method)
            for role, principal in role_principals.items():
                p_kind = PrincipalKind(principal.principal_type.value)
                if access is None:
                    with pytest.raises(PolicyDenied) as caught:
                        world.engine.authorize_endpoint(
                            principal=principal,
                            method=method,
                            path=path,
                            context_tenant_id=ctx_tenant,
                            target_device_id=device_a_01,
                        )
                    assert caught.value.http_status == 403
                    assert caught.value.code == "UAD_AUTH_FORBIDDEN"
                    assert caught.value.audit_reason == "method_not_allowed"
                    _assert_problem_document(caught.value)
                    continue

                if p_kind not in access.principals:
                    with pytest.raises(PolicyDenied) as caught:
                        world.engine.authorize_endpoint(
                            principal=principal,
                            method=method,
                            path=path,
                            context_tenant_id=ctx_tenant,
                            target_device_id=device_a_01 if access.device_bound else None,
                        )
                    assert caught.value.http_status == 403
                    assert caught.value.code == "UAD_AUTH_FORBIDDEN"
                    assert caught.value.audit_reason == "principal_type_not_allowed"
                    _assert_problem_document(caught.value)
                    continue

                # Allowed with matching scope, tenant context, and device binding.
                world.engine.authorize_endpoint(
                    principal=principal,
                    method=method,
                    path=path,
                    context_tenant_id=ctx_tenant,
                    target_device_id=device_a_01 if access.device_bound else None,
                )

                # Tenant context violation (cross-tenant on private plane; any tenant on shared plane).
                bad_ctx = tenant_b if is_private else tenant_a
                with pytest.raises(PolicyDenied) as tenant_exc:
                    world.engine.authorize_endpoint(
                        principal=principal,
                        method=method,
                        path=path,
                        context_tenant_id=bad_ctx,
                        target_device_id=device_a_01 if access.device_bound else None,
                    )
                assert tenant_exc.value.http_status == 403
                assert tenant_exc.value.code == "UAD_AUTH_TENANT_MISMATCH"
                _assert_problem_document(tenant_exc.value)

                # Device binding enforcement on collector ingestion routes.
                if access.device_bound:
                    for bad_target in (None, "", device_a_02):
                        with pytest.raises(PolicyDenied) as dev_exc:
                            world.engine.authorize_endpoint(
                                principal=principal,
                                method=method,
                                path=path,
                                context_tenant_id=ctx_tenant,
                                target_device_id=bad_target,
                            )
                        assert dev_exc.value.http_status == 403
                        assert dev_exc.value.code == "UAD_AUTH_FORBIDDEN"
                        assert dev_exc.value.audit_reason == "device_id_mismatch"
                        _assert_problem_document(dev_exc.value)


def test_invariant_store_authoritative_freshness_and_fail_closed_ordering() -> None:
    """Verify store authority, UTC boundary checks, and freshness-before-route ordering."""
    # ensure_utc normalizes naive and non-UTC datetimes to UTC.
    naive_dt = datetime(2026, 6, 1, 12, 0, 0)
    assert ensure_utc(naive_dt) == datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    offset_dt = datetime(2026, 6, 1, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    assert ensure_utc(offset_dt) == datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    world = SyntheticPolicyWorld(now=naive_dt)
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    admin_p = world.resolve_actor("admin_a_01")
    collector_p = world.resolve_actor("collector_a_01")

    # Membership active 1 second before expiry; stale at exact expiry.
    world.membership_store.register(
        MembershipRecord(
            subject_id=admin_p.subject_id,
            tenant_id=tenant_a,
            role="admin",
            revoked=False,
            expires_at=world.now + timedelta(seconds=1),
        )
    )
    assert world.engine.derive_role(admin_p) is PolicyRole.ADMIN

    world.membership_store.register(
        MembershipRecord(
            subject_id=admin_p.subject_id,
            tenant_id=tenant_a,
            role="admin",
            revoked=False,
            expires_at=world.now,
        )
    )
    # Freshness runs BEFORE route lookup, so unknown route still fails closed with 403 stale_membership.
    with pytest.raises(PolicyDenied) as stale_unknown_route:
        world.engine.authorize_endpoint(
            principal=admin_p,
            method="GET",
            path=f"/api/v1/tenants/{tenant_a}/nonexistent",
            context_tenant_id=tenant_a,
        )
    assert stale_unknown_route.value.http_status == 403
    assert stale_unknown_route.value.code == "UAD_AUTH_FORBIDDEN"
    assert stale_unknown_route.value.audit_reason == "stale_membership"
    _assert_problem_document(stale_unknown_route.value)

    # Enrollment active 1 second before expiry; stale at exact expiry.
    world.enrollment_store.register(
        EnrollmentRecord(
            credential_id=collector_p.credential_id,
            collector_id=collector_p.collector_id,
            tenant_id=tenant_a,
            device_id=collector_p.device_id,
            enrolled=True,
            expires_at=world.now + timedelta(seconds=1),
        )
    )
    assert world.engine.derive_role(collector_p) is PolicyRole.ENROLLED_COLLECTOR

    world.enrollment_store.register(
        EnrollmentRecord(
            credential_id=collector_p.credential_id,
            collector_id=collector_p.collector_id,
            tenant_id=tenant_a,
            device_id=collector_p.device_id,
            enrolled=True,
            expires_at=world.now,
        )
    )
    with pytest.raises(PolicyDenied) as stale_enr_unknown_route:
        world.engine.authorize_endpoint(
            principal=collector_p,
            method="GET",
            path=f"/api/v1/tenants/{tenant_a}/nonexistent",
            context_tenant_id=tenant_a,
        )
    assert stale_enr_unknown_route.value.http_status == 403
    assert stale_enr_unknown_route.value.code == "UAD_AUTH_FORBIDDEN"
    assert stale_enr_unknown_route.value.audit_reason == "enrollment_stale"
    _assert_problem_document(stale_enr_unknown_route.value)

    # Unexpected generic exception from backing store still fails closed with 503.
    class _BrokenStore(StubObjectStore):
        def fetch(self, object_id: str) -> ObjectRecord | None:
            raise PolicyStoreError("Simulated backend outage")

    broken_world = SyntheticPolicyWorld()
    broken_world.object_store = _BrokenStore()
    broken_world.rebuild_engine()
    member_p = broken_world.resolve_actor("member_a_01")
    with pytest.raises(PolicyDenied) as broken_exc:
        broken_world.engine.authorize_object(
            principal=member_p,
            object_id=CASES_DATA["objects"]["dev_a_01"],
            action="read",
        )
    assert broken_exc.value.http_status == 503
    assert broken_exc.value.code == "UAD_DEPENDENCY_UNAVAILABLE"
    assert broken_exc.value.audit_reason == "object_lookup_failed"
    _assert_problem_document(broken_exc.value)


# --- 5. Scoped verification report & explicit unexercised capabilities ----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP03-T01-ST02"
    assert report["issue"] == 946
    assert report["parent_issue"] == 914
    assert report["sibling_fixture_issue"] == 945
    assert report["contract"] == "uad.e13.auth.policy"
    assert report["contract_version"] == "1.0.0"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["roles"] == ["admin", "enrolled_collector", "member"]
    assert report["object_types"] == ["consent", "device", "installation", "observation"]
    assert report["actions"] == ["delete", "read", "write"]
    assert report["route_count"] == len(boundaries.ROUTE_RULES)
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False

    assert report["exercised"] == {
        "st01_role_derivation_cases": 5,
        "st01_endpoint_cases": 16,
        "st01_object_cases": 13,
        "st01_negative_controls": 9,
        "parent_object_records": 4,
        "parent_memberships": 4,
        "parent_enrollments": 1,
        "exhaustive_object_matrix_cells": 144,
        "exhaustive_endpoint_matrix_cells": 120,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 6
    seen_ids: set[str] = set()
    for item in unexercised:
        assert item["id"] and item["id"] not in seen_ids
        seen_ids.add(item["id"])
        assert item["capability"]
        assert item["reason"]
        assert item["scope"]
