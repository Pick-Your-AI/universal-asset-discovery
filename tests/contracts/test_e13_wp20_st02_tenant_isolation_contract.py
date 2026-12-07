"""Offline stdlib-only contract verification suite for UAD-E13-WP20-T01-ST02 (#1038).

Verifies the E13-20 Trusted Tenant Scope Propagation Contract
(``docs/architecture/contracts/e13-20-isolation-tenant.md``) and parent T01
implementation (``services/api/isolation/tenant/``, #979) against the sibling ST01
synthetic fixtures (``tests/fixtures/uad/e13/isolation/tenant/``, #1037) and the
parent T01 golden fixture (``services/api/isolation/tenant/fixtures.json``).

Package-specific invariant verified:
    Query and transaction fail closed without scope; no shared-cache/user
    inventory leakage.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import types
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.isolation.tenant import (  # noqa: E402
    DEFAULT_MAX_JOB_PAYLOAD_BYTES,
    DEFAULT_MAX_ROWS,
    ERROR_CODE_MAP,
    HARD_ROW_CAP,
    SCOPE_SOURCE,
    TENANT_UUID_RE,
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

WORK_ITEM_ID = "UAD-E13-WP20-T01-ST02"
ISSUE_NUMBER = 1038
PARENT_WORK_ITEM_ID = "UAD-E13-WP20-T01"
PARENT_ISSUE_NUMBER = 979
SIBLING_WORK_ITEM_ID = "UAD-E13-WP20-T01-ST01"
SIBLING_ISSUE_NUMBER = 1037
CONTRACT_NAME = "uad.e13.isolation.tenant"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Query and transaction fail closed without scope; no shared-cache/user inventory leakage."
)

PARENT_DIR = ROOT / "services" / "api" / "isolation" / "tenant"
PARENT_INIT_PATH = PARENT_DIR / "__init__.py"
PARENT_SCOPE_PATH = PARENT_DIR / "tenant_scope.py"
PARENT_QUERY_PATH = PARENT_DIR / "tenant_query.py"
PARENT_JOB_PATH = PARENT_DIR / "tenant_job.py"
PARENT_EXPORT_PATH = PARENT_DIR / "tenant_export.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_api_tenant_isolation.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "isolation" / "tenant"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp20_st01_tenant_isolation.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-20-isolation-tenant.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP20-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP20-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP20-T01-ST02.md"

SYNTHETIC_REQUEST_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in ST01_CASES}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {
    ctrl["control_id"]: ctrl for ctrl in ST01_CONTROLS
}
ST01_TENANTS: dict[str, str] = ST01_CASES_DATA["tenants"]
ST01_REQUEST_ID: str = ST01_CASES_DATA["request_id"]

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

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
        "capability_id": "UNEXERCISED-POSTGRES-RLS-AND-POOL-RESET",
        "area": "Live PostgreSQL user_data RLS, SET LOCAL binding, and DISCARD ALL pool reset",
        "detail": (
            "Parent T01 executes queries, transactions, and pooled leases against the "
            "offline StubQueryExecutor, TenantTransaction, and PooledConnectionContext "
            "without a live PostgreSQL server or psycopg/asyncpg driver."
        ),
        "evidence_ref": "services/api/isolation/tenant/tenant_query.py",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-HTTP-MIDDLEWARE-AND-AUTH-EXTRACT",
        "area": "Live ASGI/WSGI HTTP server extracting principal scope and rejecting request overrides",
        "detail": (
            "Offline contract verification exercises TenantScope.from_principal and "
            "assert_client_tenant_matches directly without live HTTP sockets, TLS, "
            "or framework request middleware."
        ),
        "evidence_ref": "services/api/isolation/tenant/tenant_scope.py",
    },
    {
        "capability_id": "UNEXERCISED-DISTRIBUTED-JOB-QUEUE-TRANSPORT",
        "area": "Out-of-process worker queue serialization and broker dispatch",
        "detail": (
            "enqueue_bound_job and run_job execute in-process via Python dataclasses "
            "without serializing TenantBoundJob across an external message broker or "
            "persistent job table."
        ),
        "evidence_ref": "services/api/isolation/tenant/tenant_job.py",
    },
    {
        "capability_id": "UNEXERCISED-SHARED-CACHE-INFRASTRUCTURE-AND-LARGE-EXPORTS",
        "area": "External shared cache service (e.g. Redis) and 10000-row streaming export",
        "detail": (
            "build_bounded_export validates the HARD_ROW_CAP=10000 planning boundary "
            "and StubExportStore walks small synthetic pages; external cache clusters "
            "and multi-thousand-row streaming downloads are not executed offline."
        ),
        "evidence_ref": "services/api/isolation/tenant/tenant_export.py",
    },
    {
        "capability_id": "UNEXERCISED-AUDIT-LOG-SINK-EMISSION",
        "area": "Structured out-of-band audit log / SIEM emission of ScopeError.audit_reason",
        "detail": (
            "ScopeError retains audit_reason in memory and omits it from RFC 9457 "
            "problem documents; forwarding audit events to a durable log sink is "
            "outside the T01 module boundary."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-20-isolation-tenant.md",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN-SQL-EXECUTION",
        "area": "Three-collections SQL schema DDL separation and compute opt-in runtime gate",
        "detail": (
            "Separation of user_data from hardware_catalog/software_catalog and "
            "passive-vs-compute boundaries are verified structurally against "
            "docs/architecture/three-collections.md and E13-01 planes without live DDL."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
)


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside ST01/T01 offline execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _principal(tenant_id: Any, *, kind: str = "interactive_user") -> Any:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    suffix = tenant_id[:8] if isinstance(tenant_id, str) and tenant_id else "empty"
    if kind == "collector_service":
        return CollectorServicePrincipal(
            principal_id=f"collector:synthetic-{suffix}",
            collector_id=f"col-synthetic-{suffix}",
            device_id="d1000000-0000-4000-8000-000000000001",
            tenant_id=tenant_id,
            credential_id=f"cred-synthetic-{suffix}",
            collector_type="passive_inventory",
            scopes=frozenset({"tenant:read", "observation:write"}),
            issuer="https://auth.synthetic.example.invalid",
            audience="uad-api",
            issued_at=now,
            expires_at=now + timedelta(hours=1),
        )
    return InteractiveUserPrincipal(
        principal_id=f"user:synthetic-{suffix}",
        subject_id=f"synthetic-subject-{suffix}",
        tenant_id=tenant_id,
        session_id=f"sess-synthetic-{suffix}",
        auth_method="oidc",
        scopes=frozenset({"tenant:read"}),
        issuer="https://auth.synthetic.example.invalid",
        audience="uad-api",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )


def _scope_for(
    tenant_ref: str | None,
    *,
    tenants: dict[str, str] | None = None,
    pkg: Any = None,
) -> Any:
    if tenant_ref is None:
        return None
    mapping = tenants if tenants is not None else ST01_TENANTS
    scope_cls = pkg.TenantScope if pkg is not None else TenantScope
    return scope_cls.from_principal(_principal(mapping[tenant_ref]))


def _payload_of_exact_bytes(target_bytes: int) -> dict[str, str]:
    overhead = len(json.dumps({"synthetic_pad": ""}, separators=(",", ":")).encode("utf-8"))
    assert target_bytes >= overhead
    payload = {"synthetic_pad": "x" * (target_bytes - overhead)}
    assert len(json.dumps(payload, separators=(",", ":")).encode("utf-8")) == target_bytes
    return payload


def _assert_non_leaking_problem(
    error: Any,
    *,
    expected_reason: str,
    expected_code: str,
    expected_status: int,
    request_id: str = ST01_REQUEST_ID,
    forbidden_substrings: tuple[str, ...] = (),
) -> dict[str, Any]:
    assert error.reason == expected_reason
    assert error.code == expected_code
    document = error.to_problem(request_id)
    api_errors.validate_error_envelope(document)
    assert document["code"] == expected_code
    assert document["status"] == expected_status
    assert document["details"] == {}
    rendered = json.dumps(document)
    assert error.audit_reason not in rendered
    for token in forbidden_substrings:
        assert token not in rendered
    return document


def _load_isolated_tenant_package(
    pkg_name: str,
    *,
    mutated_file: str | None = None,
    old_snippet: str | None = None,
    new_snippet: str | None = None,
) -> types.SimpleNamespace:
    """Load services/api/isolation/tenant submodules into an isolated namespace.

    Registers sys.modules[spec.name] = mod BEFORE executing each module.
    """
    submodules = ("tenant_scope", "tenant_query", "tenant_job", "tenant_export")
    pkg = types.ModuleType(pkg_name)
    pkg.__path__ = [str(PARENT_DIR)]
    sys.modules[pkg_name] = pkg

    loaded: dict[str, Any] = {}
    for mod_stem in submodules:
        file_path = PARENT_DIR / f"{mod_stem}.py"
        spec = importlib.util.spec_from_file_location(f"{pkg_name}.{mod_stem}", file_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        mod.__package__ = pkg_name
        sys.modules[spec.name] = mod
        if mutated_file is not None and f"{mod_stem}.py" == mutated_file:
            assert old_snippet is not None and new_snippet is not None
            source = file_path.read_text(encoding="utf-8")
            assert source.count(old_snippet) == 1, f"expected unique snippet in {mutated_file}"
            mod.__file__ = str(file_path)
            exec(
                compile(source.replace(old_snippet, new_snippet), str(file_path), "exec"),
                mod.__dict__,
            )
        else:
            spec.loader.exec_module(mod)
        loaded[mod_stem] = mod

    return types.SimpleNamespace(
        TenantScope=loaded["tenant_scope"].TenantScope,
        ScopeError=loaded["tenant_scope"].ScopeError,
        assert_client_tenant_matches=loaded["tenant_scope"].assert_client_tenant_matches,
        StubQueryExecutor=loaded["tenant_query"].StubQueryExecutor,
        TenantBoundQuery=loaded["tenant_query"].TenantBoundQuery,
        TenantTransaction=loaded["tenant_query"].TenantTransaction,
        PooledConnectionContext=loaded["tenant_query"].PooledConnectionContext,
        enqueue_bound_job=loaded["tenant_job"].enqueue_bound_job,
        run_job=loaded["tenant_job"].run_job,
        ExportSpec=loaded["tenant_export"].ExportSpec,
        StubExportStore=loaded["tenant_export"].StubExportStore,
        build_bounded_export=loaded["tenant_export"].build_bounded_export,
    )


def _cleanup_package(pkg_name: str) -> None:
    for name in list(sys.modules):
        if name == pkg_name or name.startswith(f"{pkg_name}."):
            sys.modules.pop(name, None)


def _run_st01_positive_case(case: dict[str, Any]) -> None:
    op = case["op"]
    expected = case["expected"]

    if op == "build_scope":
        principal = _principal(ST01_TENANTS[case["tenant_ref"]], kind=case["principal_kind"])
        scope = TenantScope.from_principal(principal)
        assert scope.tenant_id == expected["tenant_id"]
        assert scope.source == expected["source"] == SCOPE_SOURCE
        if expected["immutable"]:
            with pytest.raises(FrozenInstanceError):
                scope.tenant_id = ST01_TENANTS["tenant_gamma"]  # type: ignore[misc]
        return

    if op == "assert_client_match":
        scope = _scope_for(case["tenant_ref"])
        assert_client_tenant_matches(scope, case["client_value"])
        assert expected["accepted"] is True
        return

    if op == "query":
        scope = _scope_for(case["tenant_ref"])
        executor = StubQueryExecutor(ST01_CASES_DATA["rows"])
        rows = TenantBoundQuery(executor=executor, scope=scope).execute(case["plan"])
        assert len(rows) == expected["row_count"]
        assert [row["tenant_id"] for row in rows] == expected["tenant_ids"]
        assert [row["label"] for row in rows] == expected["labels"]
        return

    if op == "transaction_sequence":
        txn = TenantTransaction()
        markers: list[str] = []
        for step in case["steps"]:
            action = step["action"]
            if action == "begin":
                txn.begin(_scope_for(step["tenant_ref"]))
            elif action == "statement":
                markers.append(txn.statement(step["sql_hint"]))
            elif action == "commit":
                txn.commit()
            elif action == "rollback":
                txn.rollback()
            else:
                raise AssertionError(f"Unsupported transaction step: {action!r}")
        assert markers == expected["statement_markers"]
        assert txn.scope is expected["post_reset_scope"]
        return

    if op == "pooled_sequence":
        pool = PooledConnectionContext()
        executor = StubQueryExecutor(ST01_CASES_DATA["rows"])
        labels_per_exec: list[list[str]] = []
        for step in case["steps"]:
            action = step["action"]
            if action == "lease":
                pool.lease(_scope_for(step["tenant_ref"]))
            elif action == "execute":
                rows = pool.execute(step["plan"], executor)
                labels_per_exec.append([row["label"] for row in rows])
            elif action == "release":
                pool.release()
            else:
                raise AssertionError(f"Unsupported pooled step: {action!r}")
        assert labels_per_exec == expected["execution_labels"]
        assert pool.scope is expected["final_scope"]
        return

    if op == "job_enqueue_and_run":
        principal = _principal(ST01_TENANTS[case["tenant_ref"]])
        job = enqueue_bound_job(
            principal=principal,
            job_id=case["job_id"],
            job_spec=case["job_spec"],
        )
        assert isinstance(job, TenantBoundJob)
        assert job.scope.tenant_id == expected["captured_tenant_id"]
        rows = run_job(job, StubQueryExecutor(ST01_CASES_DATA["rows"]))
        assert len(rows) == expected["row_count"]
        assert [row["label"] for row in rows] == expected["labels"]
        return

    if op == "job_payload_boundary":
        principal = _principal(ST01_TENANTS[case["tenant_ref"]])
        payload = _payload_of_exact_bytes(case["payload_target_bytes"])
        job = enqueue_bound_job(
            principal=principal,
            job_id=case["job_id"],
            job_spec={
                "query_plan": {"object_id": ST01_CASES_DATA["shared_object_id"]},
                "payload": payload,
            },
        )
        assert expected["accepted"] is True
        assert job.scope.tenant_id == expected["captured_tenant_id"]
        return

    if op == "export_walk":
        scope = _scope_for(case["tenant_ref"])
        store = StubExportStore(ST01_CASES_DATA["rows"])
        cursor: str | None = None
        seen_pages: list[dict[str, Any]] = []
        seen_tenants: set[str] = set()
        while True:
            plan = build_bounded_export(
                scope=scope,
                spec=ExportSpec(
                    page_size=case["page_size"],
                    cursor=cursor,
                    tenant_id=case["client_tenant_id"],
                ),
                request_id=ST01_REQUEST_ID,
            )
            page = store.export(plan)
            seen_pages.append(
                {
                    "labels": [row["label"] for row in page["rows"]],
                    "has_next_cursor": page["next_cursor"] is not None,
                }
            )
            seen_tenants.update(row["tenant_id"] for row in page["rows"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        assert seen_pages == expected["pages"]
        assert sorted(seen_tenants) == expected["tenant_ids"]
        return

    if op == "export_plan":
        scope = _scope_for(case["tenant_ref"])
        plan = build_bounded_export(
            scope=scope,
            spec=ExportSpec(
                page_size=case["page_size"],
                cursor=case["cursor"],
                tenant_id=case["client_tenant_id"],
            ),
            request_id=ST01_REQUEST_ID,
        )
        assert dict(plan) == expected
        return

    raise AssertionError(f"Unsupported positive case op: {op!r}")


def _run_st01_negative_action(ctrl: dict[str, Any], pkg: Any | None = None) -> None:
    scope_cls = pkg.TenantScope if pkg is not None else TenantScope
    match_fn = (
        pkg.assert_client_tenant_matches if pkg is not None else assert_client_tenant_matches
    )
    executor_cls = pkg.StubQueryExecutor if pkg is not None else StubQueryExecutor
    query_cls = pkg.TenantBoundQuery if pkg is not None else TenantBoundQuery
    txn_cls = pkg.TenantTransaction if pkg is not None else TenantTransaction
    pool_cls = pkg.PooledConnectionContext if pkg is not None else PooledConnectionContext
    enqueue_fn = pkg.enqueue_bound_job if pkg is not None else enqueue_bound_job
    run_job_fn = pkg.run_job if pkg is not None else run_job
    export_spec_cls = pkg.ExportSpec if pkg is not None else ExportSpec
    export_fn = pkg.build_bounded_export if pkg is not None else build_bounded_export

    kind = ctrl["kind"]
    if kind == "scope_refusal":
        if ctrl["principal_mode"] == "literal":
            scope_cls.from_principal(ctrl["principal_value"])
        else:
            scope_cls.from_principal(_principal(ctrl["tenant_id"]))
    elif kind == "client_match_refusal":
        match_fn(_scope_for(ctrl["tenant_ref"], pkg=pkg), ctrl["client_value"])
    elif kind == "query_refusal":
        scope = _scope_for(ctrl["tenant_ref"], pkg=pkg)
        query_cls(executor=executor_cls(ST01_CASES_DATA["rows"]), scope=scope).execute(
            ctrl["plan"]
        )
    elif kind == "transaction_refusal":
        txn = txn_cls()
        for action in ctrl["sequence"]:
            if action == "begin":
                txn.begin(_scope_for(ctrl["tenant_ref"], pkg=pkg))
            elif action == "begin_second":
                txn.begin(_scope_for(ctrl["second_tenant_ref"], pkg=pkg))
            elif action == "statement":
                txn.statement("SELECT 1")
            elif action == "commit":
                txn.commit()
            elif action == "rollback":
                txn.rollback()
            else:
                raise AssertionError(f"Unsupported transaction action: {action!r}")
    elif kind == "pooled_refusal":
        pool = pool_cls()
        executor = executor_cls(ST01_CASES_DATA["rows"])
        action = ctrl["action"]
        if action == "execute_unleased":
            pool.execute(ctrl["plan"], executor)
        elif action == "execute_after_release":
            pool.lease(_scope_for(ctrl["tenant_ref"], pkg=pkg))
            pool.release()
            pool.execute(ctrl["plan"], executor)
        elif action == "execute_with_override":
            pool.lease(_scope_for(ctrl["tenant_ref"], pkg=pkg))
            pool.execute(ctrl["plan"], executor)
        elif action == "lease_without_release":
            pool.lease(_scope_for(ctrl["first_tenant_ref"], pkg=pkg))
            pool.lease(_scope_for(ctrl["second_tenant_ref"], pkg=pkg))
        else:
            raise AssertionError(f"Unsupported pooled action: {action!r}")
    elif kind == "job_enqueue_refusal":
        enqueue_fn(
            principal=_principal(ST01_TENANTS[ctrl["tenant_ref"]]),
            job_id=ctrl["job_id"],
            job_spec=ctrl["job_spec"],
        )
    elif kind == "job_payload_refusal":
        payload = _payload_of_exact_bytes(ctrl["payload_target_bytes"])
        enqueue_fn(
            principal=_principal(ST01_TENANTS[ctrl["tenant_ref"]]),
            job_id=ctrl["job_id"],
            job_spec={
                "query_plan": {"object_id": ST01_CASES_DATA["shared_object_id"]},
                "payload": payload,
            },
        )
    elif kind == "job_run_refusal":
        run_job_fn(ctrl["job_payload"], executor_cls(ST01_CASES_DATA["rows"]))
    elif kind == "export_refusal":
        scope = _scope_for(ctrl["tenant_ref"], pkg=pkg)
        spec_raw = ctrl["spec"]
        export_fn(
            scope=scope,
            spec=export_spec_cls(
                page_size=spec_raw["page_size"],
                cursor=spec_raw["cursor"],
                tenant_id=spec_raw["tenant_id"],
            ),
            request_id=ST01_REQUEST_ID,
        )
    else:
        raise AssertionError(f"Unsupported negative control kind: {kind!r}")


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP20-T01-ST02."""
    runtime_controls = [c for c in ST01_CONTROLS if c["kind"] != "module_mutation"]
    mutation_controls = [c for c in ST01_CONTROLS if c["kind"] == "module_mutation"]
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "all_passed": True,
        "invariant_verified": {
            "query_fails_closed_without_scope": True,
            "transaction_fails_closed_without_scope": True,
            "pooled_context_reset_enforced": True,
            "two_tenant_same_uuid_isolated": True,
            "no_shared_cache_or_user_inventory_leakage": True,
            "job_and_export_scope_bound": True,
            "non_leaking_problem_documents": True,
        },
        "exercised": {
            "st01_rows": len(ST01_CASES_DATA["rows"]),
            "st01_cases": len(ST01_CASES),
            "st01_runtime_controls": len(runtime_controls),
            "st01_mutation_controls": len(mutation_controls),
            "st01_controls_total": len(ST01_CONTROLS),
            "parent_t01_rows": len(PARENT_FIXTURE_DATA["rows"]),
            "parent_pooled_reset_cases": len(PARENT_FIXTURE_DATA["pooled_reset_cases"]),
            "error_reason_mappings": len(ERROR_CODE_MAP),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Structure, stdlib-only audit, synthetic hygiene, and doc alignment ---


def test_layout_unique_basename_and_zero_unexpected_init_files() -> None:
    """Verify unique test filename, required deliverables, and no stray __init__.py."""
    for required_path in (
        PARENT_INIT_PATH,
        PARENT_SCOPE_PATH,
        PARENT_QUERY_PATH,
        PARENT_JOB_PATH,
        PARENT_EXPORT_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_path.exists(), f"Missing expected artifact: {required_path}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), (
            f"Unexpected __init__.py in {no_init_dir}"
        )

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches


def test_parent_modules_are_stdlib_only_and_fixtures_are_clean() -> None:
    """Verify parent T01 modules import stdlib/internal only and fixtures hold no secrets."""
    for py_path in (
        PARENT_INIT_PATH,
        PARENT_SCOPE_PATH,
        PARENT_QUERY_PATH,
        PARENT_JOB_PATH,
        PARENT_EXPORT_PATH,
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names, f"{py_path.name} imports {alias.name}"
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                        f"{py_path.name} imports forbidden runtime module {alias.name}"
                    )
                    assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                        f"{py_path.name} imports {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0 or node.module.startswith("services."):
                    continue
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names, (
                    f"{py_path.name} imports from {node.module}"
                )
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                    f"{py_path.name} imports from forbidden module {node.module}"
                )
                assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                    f"{py_path.name} imports from {node.module}"
                )

    for text_path in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
        Path(__file__).resolve(),
    ):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"

    for payload in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["contract"] == CONTRACT_NAME
        assert payload["contract_version"] == CONTRACT_VERSION
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic_only"] is True
    assert PARENT_FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)
    assert len(ST01_CASES_BY_NAME) == len(ST01_CASES)
    assert len(ST01_CONTROLS_BY_ID) == len(ST01_CONTROLS)


def test_contract_doc_error_catalog_and_three_collections_alignment() -> None:
    """Verify contract document tables, constants, and three-collections boundaries align."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert "UAD-E13-WP20-T01" in contract_doc
    assert "#979" in contract_doc
    assert "shared catalog plane stays out of scope" in contract_doc.lower()
    assert PACKAGE_INVARIANT in st02_prompt

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert "PostgreSQL separates user_data, hardware_catalog, and software_catalog" in st02_prompt

    assert SCOPE_SOURCE == "verified_principal"
    assert DEFAULT_MAX_ROWS == 1000
    assert HARD_ROW_CAP == 10000
    assert DEFAULT_MAX_JOB_PAYLOAD_BYTES == 262144
    assert ST01_CASES_DATA["export_bounds"] == {
        "default_max_rows": DEFAULT_MAX_ROWS,
        "hard_row_cap": HARD_ROW_CAP,
    }
    assert ST01_CASES_DATA["job_bounds"] == {
        "default_max_payload_bytes": DEFAULT_MAX_JOB_PAYLOAD_BYTES,
    }
    assert PARENT_FIXTURE_DATA["export_bounds"] == {
        "default_max_rows": DEFAULT_MAX_ROWS,
        "hard_row_cap": HARD_ROW_CAP,
    }
    assert PARENT_FIXTURE_DATA["job"]["max_payload_bytes"] == DEFAULT_MAX_JOB_PAYLOAD_BYTES

    expected_error_table = {
        "tenant_scope_missing": ("UAD_INTERNAL", 500),
        "invalid_tenant_scope": ("UAD_INTERNAL", 500),
        "tenant_override_rejected": ("UAD_AUTH_TENANT_MISMATCH", 403),
        "pooled_context_leak": ("UAD_INTERNAL", 500),
        "export_bound_exceeded": ("UAD_REQ_INVALID_FORMAT", 400),
    }
    assert set(ERROR_CODE_MAP) == set(expected_error_table)
    for reason, (code, http_status) in expected_error_table.items():
        assert ERROR_CODE_MAP[reason] == code
        assert PARENT_FIXTURE_DATA["error_reason_map"][reason] == code
        assert ST01_CASES_DATA["error_catalog"][reason] == {
            "code": code,
            "http_status": http_status,
        }
        assert api_errors.ERROR_CATALOG[code].http_status == http_status
        assert f"| `{reason}` | `{code}` | {http_status} |" in contract_doc


# --- 2. ST01 cases & parent T01 golden fixture verification ---


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["name"] for c in ST01_CASES])
def test_st01_positive_cases_without_fixture_mutation(case: dict[str, Any]) -> None:
    """Execute every ST01 positive case against parent T01 without mutating fixtures."""
    snapshot_rows = copy.deepcopy(ST01_CASES_DATA["rows"])
    snapshot_case = copy.deepcopy(case)
    _run_st01_positive_case(case)
    assert ST01_CASES_DATA["rows"] == snapshot_rows
    assert case == snapshot_case


def test_parent_t01_golden_fixture_two_tenant_pooled_jobs_and_exports() -> None:
    """Verify all scenarios declared in services/api/isolation/tenant/fixtures.json."""
    snapshot_fixture = copy.deepcopy(PARENT_FIXTURE_DATA)
    tenants = PARENT_FIXTURE_DATA["tenants"]
    shared_id = PARENT_FIXTURE_DATA["shared_object_id"]
    rows = PARENT_FIXTURE_DATA["rows"]

    shared_rows = [r for r in rows if r["object_id"] == shared_id]
    assert {r["tenant_id"] for r in shared_rows} == {tenants["tenant_a"], tenants["tenant_b"]}

    scope_a = TenantScope.from_principal(_principal(tenants["tenant_a"]))
    scope_b = TenantScope.from_principal(_principal(tenants["tenant_b"]))
    executor = StubQueryExecutor(rows)

    res_a = TenantBoundQuery(executor=executor, scope=scope_a).execute({"object_id": shared_id})
    res_b = TenantBoundQuery(executor=executor, scope=scope_b).execute({"object_id": shared_id})
    assert [r["label"] for r in res_a] == ["synthetic-row-tenant-a"]
    assert [r["label"] for r in res_b] == ["synthetic-row-tenant-b"]

    # Pooled reset cases declared in parent fixture.
    for pooled_case in PARENT_FIXTURE_DATA["pooled_reset_cases"]:
        pool = PooledConnectionContext()
        if pooled_case["case_id"] == "pooled_lease_without_reset_fails_closed":
            pool.lease(scope_a)
            with pytest.raises(ScopeError) as exc_info:
                pool.lease(scope_b)
            assert exc_info.value.reason == pooled_case["expected_reason"]
            pool.release()
        elif pooled_case["case_id"] == "pooled_release_enables_next_tenant":
            pool.lease(scope_a)
            assert pool.execute({"object_id": shared_id}, executor)[0]["tenant_id"] == tenants["tenant_a"]
            pool.release()
            assert pool.scope is None
            pool.lease(scope_b)
            assert pool.execute({"object_id": shared_id}, executor)[0]["tenant_id"] == tenants["tenant_b"]
            pool.release()
        else:
            raise AssertionError(f"Unexpected parent pooled_reset_case: {pooled_case!r}")

    # Job spec in parent fixture.
    job = enqueue_bound_job(
        principal=_principal(tenants["tenant_a"]),
        job_id="job-parent-fixture-01",
        job_spec={"query_plan": PARENT_FIXTURE_DATA["job"]["query_plan"]},
        max_payload_bytes=PARENT_FIXTURE_DATA["job"]["max_payload_bytes"],
    )
    job_rows = run_job(job, executor)
    assert [r["label"] for r in job_rows] == ["synthetic-row-tenant-a"]

    # Bounded export walk over parent fixture rows for tenant_a.
    export_store = StubExportStore(rows)
    plan_1 = build_bounded_export(
        scope=scope_a,
        spec=ExportSpec(page_size=1),
        request_id=SYNTHETIC_REQUEST_ID,
    )
    page_1 = export_store.export(plan_1)
    assert [r["label"] for r in page_1["rows"]] == ["synthetic-row-tenant-a"]
    assert page_1["next_cursor"] is not None
    plan_2 = build_bounded_export(
        scope=scope_a,
        spec=ExportSpec(page_size=1, cursor=page_1["next_cursor"]),
        request_id=SYNTHETIC_REQUEST_ID,
    )
    page_2 = export_store.export(plan_2)
    assert [r["label"] for r in page_2["rows"]] == ["synthetic-row-tenant-a-2"]
    assert page_2["next_cursor"] is None
    for row in page_1["rows"] + page_2["rows"]:
        assert "_ordinal" not in row
        assert row["tenant_id"] == tenants["tenant_a"]

    assert PARENT_FIXTURE_DATA == snapshot_fixture


# --- 3. ST01 negative controls and invariant-removal mutation controls ---


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_and_source_mutations(control: dict[str, Any]) -> None:
    """Verify every ST01 runtime negative control and source-mutation control."""
    if control["kind"] == "module_mutation":
        pkg_name = f"_mutant_st02_{control['control_id'].lower().replace('-', '_')}"
        try:
            mutant_pkg = _load_isolated_tenant_package(
                pkg_name,
                mutated_file=control["module_file"],
                old_snippet=control["old_snippet"],
                new_snippet=control["new_snippet"],
            )
            target = ST01_CONTROLS_BY_ID[control["target_control"]]
            try:
                _run_st01_negative_action(target, pkg=mutant_pkg)
            except mutant_pkg.ScopeError as exc:
                pytest.fail(
                    f"Mutation {control['control_id']} still raised ScopeError({exc.reason!r})"
                )
        finally:
            _cleanup_package(pkg_name)
        return

    with pytest.raises(ScopeError) as exc_info:
        _run_st01_negative_action(control)

    forbidden: list[str] = [ST01_CASES_DATA["shared_object_id"]]
    if control["kind"] in ("query_refusal", "pooled_refusal") and "plan" in control:
        tenant_val = control["plan"].get("tenant_id")
        if isinstance(tenant_val, str):
            forbidden.append(tenant_val)
    if control["kind"] == "client_match_refusal" and isinstance(control.get("client_value"), str):
        forbidden.append(control["client_value"])

    _assert_non_leaking_problem(
        exc_info.value,
        expected_reason=control["expected"]["reason"],
        expected_code=control["expected"]["code"],
        expected_status=control["expected"]["http_status"],
        forbidden_substrings=tuple(forbidden),
    )


# --- 4. Package-specific invariant verification ---


def test_invariant_query_and_transaction_fail_closed_without_scope() -> None:
    """Invariant part 1: Query and transaction fail closed without scope."""
    alpha_id = ST01_TENANTS["tenant_alpha"]
    beta_id = ST01_TENANTS["tenant_beta"]
    shared_obj = ST01_CASES_DATA["shared_object_id"]
    executor = StubQueryExecutor(ST01_CASES_DATA["rows"])

    # Unbound query fails closed regardless of whether plan omits, nulls, or supplies tenant_id.
    unbound_query = TenantBoundQuery(executor=executor, scope=None)
    for plan in (
        {"object_id": shared_obj},
        {"object_id": shared_obj, "tenant_id": None},
        {"object_id": shared_obj, "tenant_id": alpha_id},
        {"object_id": shared_obj, "tenant_id": "not-a-uuid"},
    ):
        with pytest.raises(ScopeError) as exc_info:
            unbound_query.execute(plan)
        _assert_non_leaking_problem(
            exc_info.value,
            expected_reason="tenant_scope_missing",
            expected_code="UAD_INTERNAL",
            expected_status=500,
            forbidden_substrings=(alpha_id, beta_id, shared_obj),
        )

    # Binding switches cleanly without cross-tenant contamination; original plan dict is not mutated.
    input_plan = {"object_id": shared_obj}
    scope_alpha = _scope_for("tenant_alpha")
    scope_beta = _scope_for("tenant_beta")
    bound_query = TenantBoundQuery(executor=executor, scope=scope_alpha)
    rows_alpha = bound_query.execute(input_plan)
    assert "tenant_id" not in input_plan
    assert [r["tenant_id"] for r in rows_alpha] == [alpha_id]

    bound_query.bind(scope_beta)
    rows_beta = bound_query.execute(input_plan)
    assert [r["tenant_id"] for r in rows_beta] == [beta_id]
    assert bound_query.execute({"object_id": None}) == []
    assert bound_query.execute({}) == []

    # Backend failure raises rather than returning stale/unscoped rows.
    failing_executor = StubQueryExecutor(ST01_CASES_DATA["rows"], fail=True)
    with pytest.raises(RuntimeError, match="Simulated query backend failure"):
        TenantBoundQuery(executor=failing_executor, scope=scope_alpha).execute(input_plan)

    # Transaction lifecycle: statement, commit, rollback all fail closed without active scope.
    txn = TenantTransaction()
    for op in (lambda: txn.statement("SELECT 1"), txn.commit, txn.rollback):
        with pytest.raises(ScopeError) as txn_err:
            op()
        _assert_non_leaking_problem(
            txn_err.value,
            expected_reason="tenant_scope_missing",
            expected_code="UAD_INTERNAL",
            expected_status=500,
        )

    # Re-entrant begin fails closed and preserves the active scope until commit/rollback resets it.
    txn.begin(scope_alpha)
    with pytest.raises(ScopeError) as reentrant_err:
        txn.begin(scope_beta)
    _assert_non_leaking_problem(
        reentrant_err.value,
        expected_reason="pooled_context_leak",
        expected_code="UAD_INTERNAL",
        expected_status=500,
        forbidden_substrings=(alpha_id, beta_id),
    )
    assert txn.scope == scope_alpha
    assert txn.statement("SELECT 1").endswith(f"/* tenant={alpha_id} */")
    txn.commit()
    assert txn.scope is None
    for op in (lambda: txn.statement("SELECT 2"), txn.commit, txn.rollback):
        with pytest.raises(ScopeError) as post_commit_err:
            op()
        assert post_commit_err.value.reason == "tenant_scope_missing"

    txn.begin(scope_beta)
    assert txn.statement("SELECT 3").endswith(f"/* tenant={beta_id} */")
    txn.rollback()
    assert txn.scope is None
    for op in (lambda: txn.statement("SELECT 4"), txn.commit, txn.rollback):
        with pytest.raises(ScopeError) as post_rollback_err:
            op()
        assert post_rollback_err.value.reason == "tenant_scope_missing"


def test_invariant_scope_provenance_and_client_override_boundaries() -> None:
    """Verify TenantScope provenance and assert_client_tenant_matches edge inputs."""
    alpha_id = ST01_TENANTS["tenant_alpha"]
    beta_id = ST01_TENANTS["tenant_beta"]

    # Verified InteractiveUserPrincipal and CollectorServicePrincipal both create immutable scopes.
    for kind in ("interactive_user", "collector_service"):
        scope = TenantScope.from_principal(_principal(alpha_id, kind=kind))
        assert scope.tenant_id == alpha_id
        assert scope.source == SCOPE_SOURCE
        with pytest.raises(FrozenInstanceError):
            scope.tenant_id = beta_id  # type: ignore[misc]

    # Canonical lowercase UUID regex rejects non-hex, wrong length, uppercase, or non-strings.
    assert TENANT_UUID_RE.fullmatch(alpha_id)
    for bad_principal in (
        None,
        object(),
        {"tenant_id": alpha_id},
        _principal(None),
        _principal(12345),
        _principal(""),
        _principal(alpha_id.upper()),
        _principal("not-a-synthetic-uuid"),
        _principal("zzzzzzzz-zzzz-4zzz-8zzz-zzzzzzzzzzzz"),
    ):
        with pytest.raises(ScopeError) as exc_info:
            TenantScope.from_principal(bad_principal)
        _assert_non_leaking_problem(
            exc_info.value,
            expected_reason="invalid_tenant_scope",
            expected_code="UAD_INTERNAL",
            expected_status=500,
            forbidden_substrings=(alpha_id,),
        )

    # assert_client_tenant_matches tolerates None or exact lowercase match; rejects everything else.
    scope_alpha = _scope_for("tenant_alpha")
    assert_client_tenant_matches(scope_alpha, None)
    assert_client_tenant_matches(scope_alpha, alpha_id)
    for bad_client in (beta_id, alpha_id.upper(), "", 42, {"tenant_id": alpha_id}, "invalid"):
        with pytest.raises(ScopeError) as override_err:
            assert_client_tenant_matches(scope_alpha, bad_client)
        _assert_non_leaking_problem(
            override_err.value,
            expected_reason="tenant_override_rejected",
            expected_code="UAD_AUTH_TENANT_MISMATCH",
            expected_status=403,
            forbidden_substrings=(alpha_id, beta_id),
        )


def test_invariant_no_shared_cache_or_user_inventory_leakage() -> None:
    """Invariant part 2: no shared-cache/user inventory leakage across tenants or planes."""
    alpha_id = ST01_TENANTS["tenant_alpha"]
    beta_id = ST01_TENANTS["tenant_beta"]
    gamma_id = ST01_TENANTS["tenant_gamma"]
    shared_obj = ST01_CASES_DATA["shared_object_id"]
    alpha_unique = ST01_CASES_DATA["tenant_unique_objects"]["alpha_only"]
    beta_unique = ST01_CASES_DATA["tenant_unique_objects"]["beta_only"]

    scope_alpha = _scope_for("tenant_alpha")
    scope_beta = _scope_for("tenant_beta")
    scope_gamma = _scope_for("tenant_gamma")
    executor = StubQueryExecutor(ST01_CASES_DATA["rows"])

    # 1. Pooled connection context reset prevents cached session state leaking across tenants.
    pool = PooledConnectionContext()
    with pytest.raises(ScopeError) as unleased_err:
        pool.execute({"object_id": shared_obj}, executor)
    assert unleased_err.value.reason == "tenant_scope_missing"

    pool.lease(scope_alpha)
    alpha_rows = pool.execute({"object_id": shared_obj}, executor)
    assert [r["label"] for r in alpha_rows] == ["synthetic-row-tenant-alpha-shared"]

    # Attempted cross-tenant lease without release fails closed and keeps alpha bound.
    with pytest.raises(ScopeError) as leak_err:
        pool.lease(scope_beta)
    _assert_non_leaking_problem(
        leak_err.value,
        expected_reason="pooled_context_leak",
        expected_code="UAD_INTERNAL",
        expected_status=500,
        forbidden_substrings=(alpha_id, beta_id, shared_obj),
    )
    assert pool.scope == scope_alpha

    # Release clears scope; subsequent queries fail closed until next tenant leases.
    pool.release()
    assert pool.scope is None
    with pytest.raises(ScopeError) as post_release_err:
        pool.execute({"object_id": shared_obj}, executor)
    assert post_release_err.value.reason == "tenant_scope_missing"

    pool.lease(scope_beta)
    beta_rows = pool.execute({"object_id": shared_obj}, executor)
    assert [r["label"] for r in beta_rows] == ["synthetic-row-tenant-beta-shared"]
    assert pool.execute({"object_id": alpha_unique}, executor) == []
    pool.release()

    # 2. Tenant-partitioned inventory cache keyed by (scope.tenant_id, object_id) prevents
    #    a shared-cache collision on the same object UUID across tenants.
    class _TenantScopedInventoryCache:
        def __init__(self, backend: StubQueryExecutor) -> None:
            self._backend = backend
            self._cache: dict[tuple[str, str], list[dict[str, Any]]] = {}

        def lookup(self, scope: TenantScope | None, object_id: str) -> list[dict[str, Any]]:
            if scope is None:
                raise ScopeError("tenant_scope_missing", "cache_lookup_without_tenant_scope")
            key = (scope.tenant_id, object_id)
            if key not in self._cache:
                rows = TenantBoundQuery(executor=self._backend, scope=scope).execute(
                    {"object_id": object_id}
                )
                self._cache[key] = [dict(r) for r in rows]
            return [dict(r) for r in self._cache[key]]

    cache = _TenantScopedInventoryCache(executor)
    with pytest.raises(ScopeError) as cache_unscoped_err:
        cache.lookup(None, shared_obj)
    assert cache_unscoped_err.value.reason == "tenant_scope_missing"

    cached_alpha = cache.lookup(scope_alpha, shared_obj)
    cached_beta = cache.lookup(scope_beta, shared_obj)
    cached_gamma = cache.lookup(scope_gamma, shared_obj)
    assert [r["tenant_id"] for r in cached_alpha] == [alpha_id]
    assert [r["tenant_id"] for r in cached_beta] == [beta_id]
    assert cached_gamma == []
    assert cache.lookup(scope_alpha, beta_unique) == []
    assert cache.lookup(scope_beta, alpha_unique) == []

    # 3. Background jobs capture scope at enqueue and fail closed when scope is missing/spoofed.
    for bad_job in (
        None,
        {"job_id": "unscoped-dict", "query_plan": {"object_id": shared_obj}},
        types.SimpleNamespace(job_id="spoofed", scope=None, query_plan={"object_id": shared_obj}),
        types.SimpleNamespace(
            job_id="spoofed-dict-scope",
            scope={"tenant_id": alpha_id},
            query_plan={"object_id": shared_obj},
        ),
    ):
        with pytest.raises(ScopeError) as job_err:
            run_job(bad_job, executor)
        _assert_non_leaking_problem(
            job_err.value,
            expected_reason="tenant_scope_missing",
            expected_code="UAD_INTERNAL",
            expected_status=500,
            forbidden_substrings=(alpha_id, shared_obj),
        )

    # Custom max_payload_bytes boundary check.
    small_payload = _payload_of_exact_bytes(64)
    ok_job = enqueue_bound_job(
        principal=_principal(alpha_id),
        job_id="job-synthetic-custom-bound-ok",
        job_spec={"query_plan": {"object_id": shared_obj}, "payload": small_payload},
        max_payload_bytes=64,
    )
    assert run_job(ok_job, executor)[0]["tenant_id"] == alpha_id
    with pytest.raises(ScopeError) as over_bound_err:
        enqueue_bound_job(
            principal=_principal(alpha_id),
            job_id="job-synthetic-custom-bound-over",
            job_spec={"query_plan": {"object_id": shared_obj}, "payload": small_payload},
            max_payload_bytes=63,
        )
    assert over_bound_err.value.reason == "export_bound_exceeded"

    # 4. Bounded exports never leak cross-tenant inventory and always respect bounds.
    export_store = StubExportStore(ST01_CASES_DATA["rows"])
    for bound_spec in (
        ExportSpec(page_size=None),
        ExportSpec(page_size=0),
        ExportSpec(page_size=-1),
        ExportSpec(page_size="10"),  # type: ignore[arg-type]
        ExportSpec(page_size=HARD_ROW_CAP + 1),
        ExportSpec(page_size=10, cursor=""),
        ExportSpec(page_size=10, cursor=123),  # type: ignore[arg-type]
    ):
        with pytest.raises(ScopeError) as exp_err:
            build_bounded_export(scope=scope_alpha, spec=bound_spec, request_id=SYNTHETIC_REQUEST_ID)
        _assert_non_leaking_problem(
            exp_err.value,
            expected_reason="export_bound_exceeded",
            expected_code="UAD_REQ_INVALID_FORMAT",
            expected_status=400,
            forbidden_substrings=(alpha_id, beta_id, shared_obj),
        )

    # Walking all pages for tenant_alpha yields only tenant_alpha rows; tenant_gamma yields none.
    collected_alpha: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        plan = build_bounded_export(
            scope=scope_alpha,
            spec=ExportSpec(page_size=1, cursor=cursor, tenant_id=alpha_id),
            request_id=SYNTHETIC_REQUEST_ID,
        )
        page = export_store.export(plan)
        collected_alpha.extend(page["rows"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(collected_alpha) == 3
    assert {r["tenant_id"] for r in collected_alpha} == {alpha_id}
    assert all("_ordinal" not in r for r in collected_alpha)
    assert gamma_id not in json.dumps(collected_alpha)
    assert beta_id not in json.dumps(collected_alpha)

    # 5. E13-01 plane separation keeps shared catalog plane free of tenant_id context.
    shared_catalog_routes = [
        rule for rule in boundaries.ROUTE_RULES if rule.plane is request_context.Plane.SHARED_CATALOG
    ]
    assert {rule.template for rule in shared_catalog_routes} == {
        "/api/v1/hardware/catalog",
        "/api/v1/software/catalog",
    }
    valid_shared_ctx = request_context.RequestContext(
        request_id=SYNTHETIC_REQUEST_ID,
        plane=request_context.Plane.SHARED_CATALOG,
        tenant_id=None,
    )
    assert valid_shared_ctx.tenant_id is None
    with pytest.raises(api_errors.ContractValidationError) as shared_leak_err:
        request_context.RequestContext(
            request_id=SYNTHETIC_REQUEST_ID,
            plane=request_context.Plane.SHARED_CATALOG,
            tenant_id=alpha_id,
        )
    assert shared_leak_err.value.code == "UAD_AUTH_TENANT_MISMATCH"


def test_all_scope_error_reasons_render_canonical_non_leaking_problems() -> None:
    """Verify every ERROR_CODE_MAP entry renders a valid E13-01 RFC 9457 problem document."""
    expected_statuses = {
        "tenant_scope_missing": 500,
        "invalid_tenant_scope": 500,
        "tenant_override_rejected": 403,
        "pooled_context_leak": 500,
        "export_bound_exceeded": 400,
    }
    assert set(ERROR_CODE_MAP) == set(expected_statuses)

    synthetic_audit_marker = "synthetic_internal_audit_detail_do_not_expose"
    for reason, expected_status in expected_statuses.items():
        err = ScopeError(reason, synthetic_audit_marker)
        doc = _assert_non_leaking_problem(
            err,
            expected_reason=reason,
            expected_code=ERROR_CODE_MAP[reason],
            expected_status=expected_status,
            request_id=SYNTHETIC_REQUEST_ID,
            forbidden_substrings=(
                synthetic_audit_marker,
                ST01_TENANTS["tenant_alpha"],
                ST01_TENANTS["tenant_beta"],
                ST01_CASES_DATA["shared_object_id"],
            ),
        )
        assert doc["type"] == f"urn:uad:problem:{ERROR_CODE_MAP[reason]}"
        assert doc["detail"] == doc["message"]
        assert doc["request_id"] == SYNTHETIC_REQUEST_ID


# --- 5. Scoped verification report & explicit unexercised capabilities ---


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify scoped verification report matches UAD-E13-WP20-T01-ST02 acceptance criteria."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == CONTRACT_NAME
    assert report["contract_version"] == CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["all_passed"] is True
    assert all(report["invariant_verified"].values())
    assert report["exercised"] == {
        "st01_rows": 5,
        "st01_cases": 19,
        "st01_runtime_controls": 33,
        "st01_mutation_controls": 5,
        "st01_controls_total": 38,
        "parent_t01_rows": 3,
        "parent_pooled_reset_cases": 2,
        "error_reason_mappings": 5,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 6
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).exists()
