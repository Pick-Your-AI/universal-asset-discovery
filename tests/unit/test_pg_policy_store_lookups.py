"""Unit tests for the PostgreSQL policy stores in services/runtime/pg_backend.py.

PgEnrollmentStore must give a redeemed collector the lifetime of its
credential (collector_credentials.expires_at / retire_at), not the
enrollment's single-use redemption deadline (enrollments.expires_at, minutes
after issue). PgMembershipStore must honour effective_from and return the
membership in the principal's tenant when a subject belongs to several.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.policy.policy_engine import AuthorizationPolicyEngine  # noqa: E402
from services.api.auth.policy.policy_models import StubObjectStore  # noqa: E402
from services.api.auth.identity.models import InteractiveUserPrincipal  # noqa: E402
from services.runtime.pg_backend import (  # noqa: E402
    DEFAULT_TENANT_A,
    DEFAULT_TENANT_B,
    PgEnrollmentStore,
    PgMembershipStore,
)

NOW = datetime.now(timezone.utc).replace(microsecond=0)
MEMBER = "33333333-3333-4333-8333-333333333333"
DEVICE = "55555555-5555-4555-8555-555555555555"


class _Col:
    def __init__(self, name: str) -> None:
        self.name = name


def _split_top_level(select: str) -> list[str]:
    items, depth, cur = [], 0, ""
    for ch in select:
        if ch == "," and depth == 0:
            items.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    return items + [cur]


class _JoinCursor:
    """Projects one joined credential/enrollment row through the SELECT list.

    Row keys are qualified (``c.expires_at``, ``e.expires_at``), so the test
    sees exactly which table each selected column comes from.
    """

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._source = rows
        self.description: list[_Col] | None = None
        self._rows: list[tuple[Any, ...]] = []

    def __enter__(self) -> "_JoinCursor":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        select = re.search(r"select(.*?)\bfrom\b", sql, re.S | re.I).group(1)
        exprs: list[tuple[str, str]] = []
        for item in _split_top_level(select):
            item = " ".join(item.split())
            m = re.fullmatch(r"(.+?)(?: AS (\w+))?", item, re.I)
            expr, alias = m.group(1), m.group(2)
            if alias is None:
                alias = expr.split(".")[-1]
            exprs.append((expr, alias))
        tenant_id, credential_id = params
        self.description = [_Col(alias) for _, alias in exprs]
        self._rows = [
            tuple(row[expr] for expr, _ in exprs)
            for row in self._source
            if row["c.tenant_id::text"] == tenant_id and row["c.credential_id"] == credential_id
        ]

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _JoinTx:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    @contextmanager
    def transaction(self, role: Any, *, tenant_id: str):
        class _Conn:
            def cursor(inner) -> _JoinCursor:
                return _JoinCursor(self.rows)

        yield _Conn()


def _joined_row(*, enrollment_expires: datetime, credential_expires: datetime, retire_at=None) -> dict[str, Any]:
    return {
        "c.credential_id": "cred-1",
        "c.tenant_id::text": DEFAULT_TENANT_A,
        "COALESCE(e.redeemed_device_id, e.device_id)::text": DEVICE,
        "e.collector_type": "boinc",
        "e.status": "redeemed",
        "e.expires_at": enrollment_expires,
        "c.expires_at": credential_expires,
        "c.not_before": NOW - timedelta(days=2),
        "c.retire_at": retire_at,
        "c.revoked_at": None,
        "c.scopes": ["ingest:write"],
    }


def test_redeemed_enrollment_uses_credential_lifetime_not_redemption_deadline() -> None:
    issued = NOW - timedelta(days=2)
    row = _joined_row(
        enrollment_expires=issued + timedelta(minutes=15),
        credential_expires=NOW + timedelta(days=28),
    )
    store = PgEnrollmentStore(_JoinTx([row]), tenant_ids=(DEFAULT_TENANT_A,), static_enrollments={})
    rec = store.lookup("cred-1")
    assert rec is not None and rec.enrolled
    assert rec.expires_at == NOW + timedelta(days=28)
    assert rec.is_active_at(NOW)


def test_enrollment_retire_at_shortens_lifetime() -> None:
    row = _joined_row(
        enrollment_expires=NOW - timedelta(days=1),
        credential_expires=NOW + timedelta(days=28),
        retire_at=NOW - timedelta(minutes=1),
    )
    store = PgEnrollmentStore(_JoinTx([row]), tenant_ids=(DEFAULT_TENANT_A,), static_enrollments={})
    rec = store.lookup("cred-1")
    assert rec is not None
    assert rec.expires_at == NOW - timedelta(minutes=1)
    assert not rec.is_active_at(NOW)


class _TenantRepo:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def list_memberships(self, tenant_id: str, *, member_id: str | None = None, limit: int = 100):
        return [
            r for r in self.rows if r["tenant_id"] == tenant_id and (member_id is None or r["member_id"] == member_id)
        ][:limit]


def _member_row(tenant_id: str, *, effective_from: datetime, effective_to: datetime | None) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "member_id": MEMBER,
        "role": "member",
        "effective_from": effective_from,
        "effective_to": effective_to,
    }


def test_membership_not_yet_effective_is_not_active() -> None:
    repo = _TenantRepo([_member_row(DEFAULT_TENANT_B, effective_from=NOW + timedelta(days=30), effective_to=None)])
    store = PgMembershipStore(repo, subject_uuid_map={})
    rec = store.lookup(MEMBER)
    assert rec is not None
    assert not rec.is_active_at(NOW)


def test_membership_lookup_returns_the_principals_tenant() -> None:
    repo = _TenantRepo(
        [
            _member_row(DEFAULT_TENANT_A, effective_from=NOW - timedelta(days=900), effective_to=NOW - timedelta(days=700)),
            _member_row(DEFAULT_TENANT_B, effective_from=NOW - timedelta(days=10), effective_to=None),
        ]
    )
    store = PgMembershipStore(repo, subject_uuid_map={})
    rec = store.lookup(MEMBER, tenant_id=DEFAULT_TENANT_B)
    assert rec is not None and rec.tenant_id == DEFAULT_TENANT_B and rec.is_active_at(NOW)
    assert store.lookup(MEMBER, tenant_id="99999999-9999-4999-8999-999999999999") is None

    engine = AuthorizationPolicyEngine(
        object_store=StubObjectStore(),
        membership_store=store,
        enrollment_store=PgEnrollmentStore(_JoinTx([]), tenant_ids=(DEFAULT_TENANT_A,), static_enrollments={}),
        now=NOW,
    )
    principal = InteractiveUserPrincipal(
        principal_id=MEMBER,
        subject_id=MEMBER,
        tenant_id=DEFAULT_TENANT_B,
        session_id="sess-1",
        auth_method="oidc",
        scopes=frozenset({"devices:read"}),
        issuer="https://issuer.invalid",
        audience="uad-api",
        issued_at=NOW - timedelta(minutes=5),
        expires_at=NOW + timedelta(minutes=55),
    )
    assert engine.derive_role(principal).value == "member"
