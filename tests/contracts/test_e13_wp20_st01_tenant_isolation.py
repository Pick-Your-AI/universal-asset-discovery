"""Offline stdlib-only contract tests for UAD-E13-WP20-T01-ST01 (#1037).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/isolation/tenant/`` against the parent T01 package
(``services/api/isolation/tenant/``, #979) and the E13-20 contract
(``docs/architecture/contracts/e13-20-isolation-tenant.md``).

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import sys
import types
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts.api_errors import validate_error_envelope  # noqa: E402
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

ISOLATION_DIR = ROOT / "services" / "api" / "isolation" / "tenant"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "isolation" / "tenant"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-20-isolation-tenant.md"
PARENT_FIXTURE_PATH = ISOLATION_DIR / "fixtures.json"

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {ctrl["control_id"]: ctrl for ctrl in CONTROLS}
TENANTS: dict[str, str] = CASES_DATA["tenants"]
REQUEST_ID: str = CASES_DATA["request_id"]

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _principal(tenant_id: str, kind: str = "interactive_user") -> Any:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    suffix = tenant_id[:8] or "empty"
    if kind == "collector_service":
        return CollectorServicePrincipal(
            principal_id=f"collector:synthetic-{suffix}",
            collector_id=f"col-synthetic-{suffix}",
            device_id="d1000000-0000-4000-8000-000000000001",
            tenant_id=tenant_id,
            credential_id=f"cred-synthetic-{suffix}",
            collector_type="passive_inventory",
            scopes=frozenset({"tenant:read", "observation:write"}),
            issuer="https://auth.uad.invalid",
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
        issuer="https://auth.uad.invalid",
        audience="uad-api",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )


def _scope_for(tenant_ref: str | None, pkg: Any = None) -> Any:
    if tenant_ref is None:
        return None
    scope_cls = pkg.TenantScope if pkg is not None else TenantScope
    return scope_cls.from_principal(_principal(TENANTS[tenant_ref]))


def _payload_of_exact_bytes(target_bytes: int) -> dict[str, str]:
    overhead = len(json.dumps({"synthetic_pad": ""}, separators=(",", ":")).encode("utf-8"))
    assert target_bytes >= overhead
    payload = {"synthetic_pad": "x" * (target_bytes - overhead)}
    assert len(json.dumps(payload, separators=(",", ":")).encode("utf-8")) == target_bytes
    return payload


def _load_isolation_package_with_mutation(
    pkg_name: str,
    target_file: str,
    old_snippet: str,
    new_snippet: str,
) -> types.SimpleNamespace:
    """Load services/api/isolation/tenant submodules into an isolated namespace with one source mutation."""
    submodules = ("tenant_scope", "tenant_query", "tenant_job", "tenant_export")
    pkg = types.ModuleType(pkg_name)
    pkg.__path__ = [str(ISOLATION_DIR)]
    sys.modules[pkg_name] = pkg

    loaded: dict[str, Any] = {}
    for mod_stem in submodules:
        file_path = ISOLATION_DIR / f"{mod_stem}.py"
        spec = importlib.util.spec_from_file_location(f"{pkg_name}.{mod_stem}", file_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        mod.__package__ = pkg_name
        sys.modules[spec.name] = mod  # register before exec_module
        if f"{mod_stem}.py" == target_file:
            source = file_path.read_text(encoding="utf-8")
            assert source.count(old_snippet) == 1, f"expected unique snippet in {target_file}"
            mod.__file__ = str(file_path)
            exec(compile(source.replace(old_snippet, new_snippet), str(file_path), "exec"), mod.__dict__)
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


def _assert_non_leaking_problem(
    error: Exception,
    expected: dict[str, Any],
    *,
    forbidden_substrings: tuple[str, ...] = (),
) -> None:
    assert error.reason == expected["reason"]
    assert error.code == expected["code"]
    document = error.to_problem(REQUEST_ID)
    validate_error_envelope(document)
    assert document["code"] == expected["code"]
    assert document["status"] == expected["http_status"]
    assert document["details"] == {}
    rendered = json.dumps(document)
    assert error.audit_reason not in rendered
    for token in forbidden_substrings:
        assert token not in rendered


def _run_positive_case(case: dict[str, Any]) -> None:
    op = case["op"]
    expected = case["expected"]

    if op == "build_scope":
        principal = _principal(TENANTS[case["tenant_ref"]], kind=case["principal_kind"])
        scope = TenantScope.from_principal(principal)
        assert scope.tenant_id == expected["tenant_id"]
        assert scope.source == expected["source"] == SCOPE_SOURCE
        if expected["immutable"]:
            with pytest.raises(FrozenInstanceError):
                scope.tenant_id = TENANTS["tenant_gamma"]  # type: ignore[misc]
        return

    if op == "assert_client_match":
        scope = _scope_for(case["tenant_ref"])
        assert_client_tenant_matches(scope, case["client_value"])
        assert expected["accepted"] is True
        return

    if op == "query":
        scope = _scope_for(case["tenant_ref"])
        executor = StubQueryExecutor(CASES_DATA["rows"])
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
        executor = StubQueryExecutor(CASES_DATA["rows"])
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
        principal = _principal(TENANTS[case["tenant_ref"]])
        job = enqueue_bound_job(
            principal=principal,
            job_id=case["job_id"],
            job_spec=case["job_spec"],
        )
        assert isinstance(job, TenantBoundJob)
        assert job.scope.tenant_id == expected["captured_tenant_id"]
        rows = run_job(job, StubQueryExecutor(CASES_DATA["rows"]))
        assert len(rows) == expected["row_count"]
        assert [row["label"] for row in rows] == expected["labels"]
        return

    if op == "job_payload_boundary":
        principal = _principal(TENANTS[case["tenant_ref"]])
        payload = _payload_of_exact_bytes(case["payload_target_bytes"])
        job = enqueue_bound_job(
            principal=principal,
            job_id=case["job_id"],
            job_spec={"query_plan": {"object_id": CASES_DATA["shared_object_id"]}, "payload": payload},
        )
        assert expected["accepted"] is True
        assert job.scope.tenant_id == expected["captured_tenant_id"]
        return

    if op == "export_walk":
        scope = _scope_for(case["tenant_ref"])
        store = StubExportStore(CASES_DATA["rows"])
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
                request_id=REQUEST_ID,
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
            request_id=REQUEST_ID,
        )
        assert dict(plan) == expected
        return

    raise AssertionError(f"Unsupported positive case op: {op!r}")


def _run_negative_action(ctrl: dict[str, Any], pkg: Any | None = None) -> None:
    scope_cls = pkg.TenantScope if pkg is not None else TenantScope
    match_fn = pkg.assert_client_tenant_matches if pkg is not None else assert_client_tenant_matches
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
        query_cls(executor=executor_cls(CASES_DATA["rows"]), scope=scope).execute(ctrl["plan"])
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
        executor = executor_cls(CASES_DATA["rows"])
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
            principal=_principal(TENANTS[ctrl["tenant_ref"]]),
            job_id=ctrl["job_id"],
            job_spec=ctrl["job_spec"],
        )
    elif kind == "job_payload_refusal":
        payload = _payload_of_exact_bytes(ctrl["payload_target_bytes"])
        enqueue_fn(
            principal=_principal(TENANTS[ctrl["tenant_ref"]]),
            job_id=ctrl["job_id"],
            job_spec={
                "query_plan": {"object_id": CASES_DATA["shared_object_id"]},
                "payload": payload,
            },
        )
    elif kind == "job_run_refusal":
        run_job_fn(ctrl["job_payload"], executor_cls(CASES_DATA["rows"]))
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
            request_id=REQUEST_ID,
        )
    else:
        raise AssertionError(f"Unsupported negative control kind: {kind!r}")


def _execute_negative_control(ctrl: dict[str, Any], pkg: Any | None = None) -> Exception:
    scope_err_cls = pkg.ScopeError if pkg is not None else ScopeError
    with pytest.raises(scope_err_cls) as exc_info:
        _run_negative_action(ctrl, pkg=pkg)
    return exc_info.value


def test_fixture_layout_synthetic_markers_and_catalog_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for path in (CASES_PATH, CONTROLS_PATH, README_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in SECRET_PATTERNS:
            assert not pattern.search(text), f"{path.name} matched forbidden pattern"

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1037
        assert payload["work_item"] == "UAD-E13-WP20-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP20-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len(CASES_BY_NAME) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    assert CASES_DATA["export_bounds"]["default_max_rows"] == DEFAULT_MAX_ROWS
    assert CASES_DATA["export_bounds"]["hard_row_cap"] == HARD_ROW_CAP
    assert CASES_DATA["job_bounds"]["default_max_payload_bytes"] == DEFAULT_MAX_JOB_PAYLOAD_BYTES

    for reason, spec in CASES_DATA["error_catalog"].items():
        assert ERROR_CODE_MAP[reason] == spec["code"]

    shared_id = CASES_DATA["shared_object_id"]
    shared_rows = [r for r in CASES_DATA["rows"] if r["object_id"] == shared_id]
    assert {r["tenant_id"] for r in shared_rows} == {
        TENANTS["tenant_alpha"],
        TENANTS["tenant_beta"],
    }

    required_case_categories = {
        "scope_provenance",
        "two_tenant_same_uuid",
        "transaction_lifecycle",
        "pooled_connection_reset",
        "background_jobs",
        "bounded_exports",
    }
    assert required_case_categories <= {case["category"] for case in CASES}

    required_control_categories = {
        "scope_provenance",
        "client_override",
        "missing_scope",
        "pooled_context_leak",
        "bounded_limits",
        "source_mutation",
    }
    assert required_control_categories <= {ctrl["category"] for ctrl in CONTROLS}


def test_query_rebind_switches_isolated_tenant_cleanly() -> None:
    executor = StubQueryExecutor(CASES_DATA["rows"])
    shared_id = CASES_DATA["shared_object_id"]
    query = TenantBoundQuery(executor=executor, scope=_scope_for("tenant_alpha"))
    rows_alpha = query.execute({"object_id": shared_id})
    assert [r["label"] for r in rows_alpha] == ["synthetic-row-tenant-alpha-shared"]

    query.bind(_scope_for("tenant_beta"))
    rows_beta = query.execute({"object_id": shared_id})
    assert [r["label"] for r in rows_beta] == ["synthetic-row-tenant-beta-shared"]
    assert query.execute({"object_id": CASES_DATA["tenant_unique_objects"]["alpha_only"]}) == []


def test_pooled_lease_failure_preserves_existing_tenant_scope() -> None:
    pool = PooledConnectionContext()
    scope_alpha = _scope_for("tenant_alpha")
    scope_beta = _scope_for("tenant_beta")
    pool.lease(scope_alpha)
    with pytest.raises(ScopeError) as exc_info:
        pool.lease(scope_beta)
    assert exc_info.value.reason == "pooled_context_leak"
    assert pool.scope == scope_alpha
    rows = pool.execute({"object_id": CASES_DATA["shared_object_id"]}, StubQueryExecutor(CASES_DATA["rows"]))
    assert [r["label"] for r in rows] == ["synthetic-row-tenant-alpha-shared"]
    pool.release()
    assert pool.scope is None


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_tenant_isolation_fixture_cases(case: dict[str, Any]) -> None:
    _run_positive_case(case)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_tenant_isolation_negative_controls(control: dict[str, Any]) -> None:
    if control["kind"] == "module_mutation":
        pkg_name = f"_mutant_iso_{control['control_id'].lower().replace('-', '_')}"
        try:
            mutant_pkg = _load_isolation_package_with_mutation(
                pkg_name=pkg_name,
                target_file=control["module_file"],
                old_snippet=control["old_snippet"],
                new_snippet=control["new_snippet"],
            )
            target = CONTROLS_BY_ID[control["target_control"]]
            try:
                _run_negative_action(target, pkg=mutant_pkg)
            except mutant_pkg.ScopeError as exc:
                pytest.fail(
                    f"Mutation {control['control_id']} still raised ScopeError({exc.reason!r})"
                )
        finally:
            _cleanup_package(pkg_name)
        return

    error = _execute_negative_control(control)
    forbidden: list[str] = [CASES_DATA["shared_object_id"]]
    if control["kind"] in ("query_refusal", "pooled_refusal") and "plan" in control:
        tenant_val = control["plan"].get("tenant_id")
        if isinstance(tenant_val, str):
            forbidden.append(tenant_val)
    if control["kind"] == "client_match_refusal" and isinstance(control.get("client_value"), str):
        forbidden.append(control["client_value"])
    _assert_non_leaking_problem(
        error,
        control["expected"],
        forbidden_substrings=tuple(forbidden),
    )
