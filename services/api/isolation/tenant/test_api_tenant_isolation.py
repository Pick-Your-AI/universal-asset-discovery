"""Tests for trusted tenant scope propagation (E13-20 isolation contract).

Covers the two-tenant same-UUID fixture, fail-closed queries and
transactions without scope, client tenant override rejection, pooled
connection context reset, background job scope capture, bounded exports,
and non-leaking problem documents. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts.api_errors import validate_error_envelope  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    InteractiveUserPrincipal,
)
from services.api.isolation.tenant import (  # noqa: E402
    ExportSpec,
    PooledConnectionContext,
    ScopeError,
    StubExportStore,
    StubQueryExecutor,
    TenantBoundJob,
    TenantBoundQuery,
    TenantScope,
    TenantTransaction,
    assert_client_tenant_matches,
    build_bounded_export,
    enqueue_bound_job,
    run_job,
)

FIXTURES_PATH = Path(__file__).resolve().with_name("fixtures.json")
REQ_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff"


def _fixtures() -> dict:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _principal(tenant_id: str) -> InteractiveUserPrincipal:
    from datetime import datetime, timezone

    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    return InteractiveUserPrincipal(
        principal_id=f"user:synthetic-{tenant_id[:8]}",
        subject_id=f"synthetic-subject-{tenant_id[:8]}",
        tenant_id=tenant_id,
        session_id=f"sess-{tenant_id[:8]}",
        auth_method="oidc",
        scopes=frozenset({"tenant:read"}),
        issuer="https://auth.uad.invalid",
        audience="uad-api",
        issued_at=now,
        expires_at=now,
    )


def _denied(func, expected_reason: str) -> ScopeError:
    try:
        func()
    except ScopeError as error:
        assert error.reason == expected_reason, error.reason
        return error
    raise AssertionError(f"expected ScopeError {expected_reason!r}")


def _executor() -> StubQueryExecutor:
    return StubQueryExecutor(_fixtures()["rows"])


# ------------------------------------------------------------------ fixture

def test_fixture_metadata_is_synthetic_and_bounds_pinned() -> None:
    fixture = _fixtures()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["export_bounds"]["hard_row_cap"] == 10000
    # The same object UUID exists in BOTH tenants: the isolation probe.
    rows = fixture["rows"]
    shared = [r for r in rows if r["object_id"] == fixture["shared_object_id"]]
    assert {r["tenant_id"] for r in shared} == set(fixture["tenants"].values())


# --------------------------------------------------------------------- scope

def test_scope_is_only_created_from_verified_principal() -> None:
    tenant_a = _fixtures()["tenants"]["tenant_a"]
    scope = TenantScope.from_principal(_principal(tenant_a))
    assert scope.tenant_id == tenant_a
    assert scope.source == "verified_principal"
    # Client-side values can never fabricate a scope.
    for bad_principal in (None, {"tenant_id": tenant_a}, "tenant", object()):
        _denied(lambda p=bad_principal: TenantScope.from_principal(p), "invalid_tenant_scope")
    for bad_tenant in ("not-a-uuid", "", 123, "zzzzzzzz-zzzz-4zzz-8zzz-zzzzzzzzzzzz"):
        _denied(
            lambda t=bad_tenant: TenantScope.from_principal(_principal(str(t))),
            "invalid_tenant_scope",
        )


def test_scope_is_immutable() -> None:
    tenant_a = _fixtures()["tenants"]["tenant_a"]
    scope = TenantScope.from_principal(_principal(tenant_a))
    try:
        scope.tenant_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"  # type: ignore[misc]
    except Exception:
        pass
    else:
        raise AssertionError("TenantScope must be immutable")
    assert scope.tenant_id == tenant_a


def test_client_tenant_override_rejected() -> None:
    tenants = _fixtures()["tenants"]
    scope = TenantScope.from_principal(_principal(tenants["tenant_a"]))
    assert_client_tenant_matches(scope, None)  # absent client value tolerated
    assert_client_tenant_matches(scope, tenants["tenant_a"])  # equal tolerated
    _denied(
        lambda: assert_client_tenant_matches(scope, tenants["tenant_b"]),
        "tenant_override_rejected",
    )
    _denied(lambda: assert_client_tenant_matches(scope, "garbage"), "tenant_override_rejected")


# ------------------------------------------------------------------- queries

def test_query_fails_closed_without_scope() -> None:
    query = TenantBoundQuery(executor=_executor(), scope=None)
    _denied(
        lambda: query.execute({"object_id": _fixtures()["shared_object_id"]}),
        "tenant_scope_missing",
    )


def test_two_tenant_same_uuid_isolated() -> None:
    fixture = _fixtures()
    tenants = fixture["tenants"]
    object_id = fixture["shared_object_id"]

    rows_a = TenantBoundQuery(
        executor=_executor(), scope=TenantScope.from_principal(_principal(tenants["tenant_a"]))
    ).execute({"object_id": object_id})
    rows_b = TenantBoundQuery(
        executor=_executor(), scope=TenantScope.from_principal(_principal(tenants["tenant_b"]))
    ).execute({"object_id": object_id})

    assert len(rows_a) == 1 and rows_a[0]["label"] == "synthetic-row-tenant-a"
    assert len(rows_b) == 1 and rows_b[0]["label"] == "synthetic-row-tenant-b"
    assert rows_a[0]["label"] != rows_b[0]["label"]


def test_query_plan_tenant_override_rejected() -> None:
    tenants = _fixtures()["tenants"]
    object_id = _fixtures()["shared_object_id"]
    query = TenantBoundQuery(
        executor=_executor(),
        scope=TenantScope.from_principal(_principal(tenants["tenant_a"])),
    )
    _denied(
        lambda: query.execute({"object_id": object_id, "tenant_id": tenants["tenant_b"]}),
        "tenant_override_rejected",
    )
    # Equal client value tolerated but the scope's tenant is enforced.
    rows = query.execute({"object_id": object_id, "tenant_id": tenants["tenant_a"]})
    assert rows[0]["label"] == "synthetic-row-tenant-a"


# -------------------------------------------------------------- transactions

def test_transaction_fails_closed_without_scope() -> None:
    transaction = TenantTransaction()
    _denied(lambda: transaction.statement("SELECT 1"), "tenant_scope_missing")
    _denied(transaction.commit, "tenant_scope_missing")


def test_transaction_scope_lifecycle_and_reset() -> None:
    tenants = _fixtures()["tenants"]
    transaction = TenantTransaction()
    scope_a = TenantScope.from_principal(_principal(tenants["tenant_a"]))
    transaction.begin(scope_a)
    assert transaction.statement("SELECT 1").endswith(f"tenant={tenants['tenant_a']} */")
    transaction.commit()
    # After commit the scope is reset: statements fail closed again.
    _denied(lambda: transaction.statement("SELECT 2"), "tenant_scope_missing")
    transaction.begin(TenantScope.from_principal(_principal(tenants["tenant_b"])))
    transaction.rollback()
    _denied(lambda: transaction.statement("SELECT 3"), "tenant_scope_missing")


# ----------------------------------------------------- pooled context reset

def test_pooled_connection_context_reset() -> None:
    fixture = _fixtures()
    tenants = fixture["tenants"]
    object_id = fixture["shared_object_id"]
    pool = PooledConnectionContext()
    executor = _executor()

    scope_a = TenantScope.from_principal(_principal(tenants["tenant_a"]))
    pool.lease(scope_a)
    rows = pool.execute({"object_id": object_id}, executor)
    assert rows[0]["label"] == "synthetic-row-tenant-a"

    # Leasing again without release is a pooled-context leak: fail closed.
    _denied(
        lambda: pool.lease(TenantScope.from_principal(_principal(tenants["tenant_b"]))),
        "pooled_context_leak",
    )

    # The release proves the reset; the next tenant can then lease.
    pool.release()
    assert pool.scope is None
    _denied(lambda: pool.execute({"object_id": object_id}, executor), "tenant_scope_missing")

    scope_b = TenantScope.from_principal(_principal(tenants["tenant_b"]))
    pool.lease(scope_b)
    rows_b = pool.execute({"object_id": object_id}, executor)
    assert rows_b[0]["label"] == "synthetic-row-tenant-b"
    pool.release()


# ------------------------------------------------------------ background jobs

def test_job_captures_scope_and_rejects_client_tenant() -> None:
    fixture = _fixtures()
    tenants = fixture["tenants"]
    principal = _principal(tenants["tenant_a"])
    job = enqueue_bound_job(
        principal=principal,
        job_id="job-synthetic-01",
        job_spec={"query_plan": {"object_id": fixture["shared_object_id"]}},
    )
    assert isinstance(job, TenantBoundJob)
    assert job.scope.tenant_id == tenants["tenant_a"]

    _denied(
        lambda: enqueue_bound_job(
            principal=principal,
            job_id="job-synthetic-02",
            job_spec={"tenant_id": tenants["tenant_b"]},
        ),
        "tenant_override_rejected",
    )
    _denied(
        lambda: enqueue_bound_job(
            principal=principal,
            job_id="job-synthetic-03",
            job_spec={"query_plan": {"tenant_id": tenants["tenant_b"]}},
        ),
        "tenant_override_rejected",
    )


def test_job_queries_inherit_captured_scope() -> None:
    fixture = _fixtures()
    tenants = fixture["tenants"]
    principal = _principal(tenants["tenant_a"])
    job = enqueue_bound_job(
        principal=principal,
        job_id="job-synthetic-04",
        job_spec={"query_plan": {"object_id": fixture["shared_object_id"]}},
    )
    rows = run_job(job, _executor())
    assert len(rows) == 1 and rows[0]["label"] == "synthetic-row-tenant-a"

    # A job handed to the worker without a scope fails closed.
    _denied(lambda: run_job({"job_id": "scope-less"}, _executor()), "tenant_scope_missing")
    _denied(lambda: run_job(None, _executor()), "tenant_scope_missing")


# ------------------------------------------------------------------- exports

def test_export_requires_scope_and_bounds() -> None:
    tenants = _fixtures()["tenants"]
    scope = TenantScope.from_principal(_principal(tenants["tenant_a"]))

    _denied(
        lambda: build_bounded_export(scope=None, spec=ExportSpec(page_size=100), request_id=REQ_ID),
        "tenant_scope_missing",
    )
    _denied(
        lambda: build_bounded_export(
            scope=scope, spec=ExportSpec(page_size=None), request_id=REQ_ID
        ),
        "export_bound_exceeded",
    )
    _denied(
        lambda: build_bounded_export(
            scope=scope, spec=ExportSpec(page_size=10001), request_id=REQ_ID
        ),
        "export_bound_exceeded",
    )
    _denied(
        lambda: build_bounded_export(
            scope=scope,
            spec=ExportSpec(page_size=100, tenant_id=tenants["tenant_b"]),
            request_id=REQ_ID,
        ),
        "tenant_override_rejected",
    )
    _denied(
        lambda: build_bounded_export(
            scope=scope, spec=ExportSpec(page_size=100, cursor=""), request_id=REQ_ID
        ),
        "export_bound_exceeded",
    )


def test_bounded_export_stays_in_tenant_and_respects_pages() -> None:
    fixture = _fixtures()
    tenants = fixture["tenants"]
    scope = TenantScope.from_principal(_principal(tenants["tenant_a"]))
    store = StubExportStore(fixture["rows"])

    plan = build_bounded_export(scope=scope, spec=ExportSpec(page_size=1), request_id=REQ_ID)
    assert plan["bounded"] is True and plan["tenant_id"] == tenants["tenant_a"]

    first = store.export(plan)
    assert len(first["rows"]) == 1
    assert first["rows"][0]["label"] == "synthetic-row-tenant-a"
    assert first["next_cursor"] is not None

    second = store.export({**plan, "cursor": first["next_cursor"]})
    assert len(second["rows"]) == 1
    assert second["rows"][0]["label"] == "synthetic-row-tenant-a-2"
    assert second["next_cursor"] is None

    # Every exported row belongs to the scoped tenant: zero cross-tenant leak.
    labels = {row["label"] for row in first["rows"] + second["rows"]}
    assert labels <= {"synthetic-row-tenant-a", "synthetic-row-tenant-a-2"}


# --------------------------------------------------------------- envelopes

def test_errors_render_non_leaking_problem_documents() -> None:
    tenants = _fixtures()["tenants"]
    object_id = _fixtures()["shared_object_id"]
    query = TenantBoundQuery(
        executor=_executor(),
        scope=TenantScope.from_principal(_principal(tenants["tenant_a"])),
    )
    error = _denied(
        lambda: query.execute({"object_id": object_id, "tenant_id": tenants["tenant_b"]}),
        "tenant_override_rejected",
    )
    document = error.to_problem(REQ_ID)
    validate_error_envelope(document)
    assert document["code"] == "UAD_AUTH_TENANT_MISMATCH"
    assert document["details"] == {}
    rendered = json.dumps(document)
    assert error.audit_reason not in rendered
    assert tenants["tenant_b"] not in rendered
    assert object_id not in rendered
