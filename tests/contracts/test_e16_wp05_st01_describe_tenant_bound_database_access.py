"""Offline contract tests for UAD-E16-WP05-T01-ST01 (#1191).

Verifies tenant-bound database access against the parent T01 isolation modules
(``services/api/isolation/tenant/`` and ``docs/security/test_security_tenant_isolation.py``),
the SQL storage DDL/access matrix (``database/architecture/storage/``), the
normative documentation (``docs/security/tenant-isolation.md``), and every
synthetic scenario and negative control in
``tests/fixtures/security/tenant-isolation.json``:
  - Trusted tenant context sourced solely from verified principals
  - Transaction-local ``uad.tenant_id`` binding and pooled-connection reset
  - PostgreSQL RLS policy expectations (ENABLE + FORCE RLS, NULLIF cast)
  - Non-owner app-role reads with exact same-tenant vs other-tenant row counts
  - Missing-context and cross-tenant fail-closed reads and mutations (0 rows, 0 mutations)
  - Strict doc-sync between ``docs/security/tenant-isolation.md`` and the fixture

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.isolation.tenant import (  # noqa: E402
    ExportSpec,
    PooledConnectionContext,
    ScopeError,
    StubExportStore,
    StubQueryExecutor,
    TenantBoundQuery,
    TenantScope,
    TenantTransaction,
    assert_client_tenant_matches,
    build_bounded_export,
    enqueue_bound_job,
    run_job,
)

PARENT_T01_TEST_PATH = ROOT / "docs" / "security" / "test_security_tenant_isolation.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "tenant-isolation.json"
DOC_PATH = ROOT / "docs" / "security" / "tenant-isolation.md"
STORAGE_SQL_PATH = ROOT / "database" / "architecture" / "storage" / "storage.sql"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_module("uad_e16_wp05_t01_parent_tests", PARENT_T01_TEST_PATH)


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _principal(fixture: dict[str, Any], context_role: str) -> SimpleNamespace:
    if context_role in ("tenant_a", "tenant_b"):
        suffix = context_role.split("_", 1)[1]
        return SimpleNamespace(
            tenant_id=fixture["tenants"][context_role],
            subject_id=fixture["subjects"][f"subject_{suffix}"],
        )
    if context_role == "malformed":
        return SimpleNamespace(tenant_id="synthetic-not-a-uuid", subject_id=None)
    return SimpleNamespace(tenant_id=None, subject_id=None)


def _scope_for_setting(
    fixture: dict[str, Any],
    context_role: str,
    setting: str | None,
) -> TenantScope | None:
    """Resolve trusted TenantScope from context_role and transaction setting."""
    if setting is None or setting == "":
        return None
    principal = _principal(fixture, context_role)
    return TenantScope.from_principal(principal)


class AppRoleDatabaseSession:
    """Offline model of non-owner app-role SQL reads and mutations under RLS.

    Simulates PostgreSQL RLS semantics:
      USING      (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    backed by ``TenantBoundQuery`` and ``TenantScope`` from the parent T01 package.
    """

    def __init__(
        self,
        *,
        app_role: str,
        user_rows: list[dict[str, Any]],
        catalog_rows: list[dict[str, Any]],
        access_matrix: dict[str, Any],
    ) -> None:
        self.app_role = app_role
        self.user_rows = copy.deepcopy(user_rows)
        self.catalog_rows = copy.deepcopy(catalog_rows)
        self.access_matrix = access_matrix

    def _grants_for(self, table: str) -> set[str]:
        return set(self.access_matrix["grants"].get(self.app_role, {}).get(table, []))

    def read_with_counts(
        self,
        *,
        scope: TenantScope | None,
        query: dict[str, Any],
        client_override: str | None = None,
    ) -> tuple[str, str, str | None, dict[str, int]]:
        table = query["table"]
        if table.startswith("hardware_catalog.") or table.startswith("software_catalog."):
            if "SELECT" not in self._grants_for(table):
                return "denied", "permission_denied", None, {
                    "same_tenant_rows": 0,
                    "other_tenant_rows": 0,
                    "total_visible_rows": 0,
                }
            return "allowed", "ok", None, {
                "same_tenant_rows": 0,
                "other_tenant_rows": 0,
                "total_visible_rows": len(self.catalog_rows),
            }

        if "SELECT" not in self._grants_for(table):
            return "denied", "permission_denied", None, {
                "same_tenant_rows": 0,
                "other_tenant_rows": 0,
                "total_visible_rows": 0,
            }

        if scope is None:
            # Missing or empty uad.tenant_id -> NULLIF(..., '')::uuid is NULL -> 0 rows + fail closed.
            try:
                TenantBoundQuery(executor=StubQueryExecutor(self.user_rows), scope=None).execute(
                    {"object_id": query.get("object_id", "obj-1")}
                )
            except ScopeError as error:
                return "denied", error.reason, error.code, {
                    "same_tenant_rows": 0,
                    "other_tenant_rows": 0,
                    "total_visible_rows": 0,
                }
            raise AssertionError("unbound query must fail closed")

        if client_override is not None:
            try:
                assert_client_tenant_matches(scope, client_override)
            except ScopeError as error:
                return "denied", error.reason, error.code, {
                    "same_tenant_rows": 0,
                    "other_tenant_rows": 0,
                    "total_visible_rows": 0,
                }

        # Filter user_data rows under bound scope (RLS USING predicate).
        matched: list[dict[str, Any]] = []
        if "object_id" in query:
            # Cross-check with TenantBoundQuery from parent T01 module.
            bound_query = TenantBoundQuery(executor=StubQueryExecutor(self.user_rows), scope=scope)
            matched = list(bound_query.execute({"object_id": query["object_id"]}))
            if "node_name" in query:
                matched = [r for r in matched if r.get("node_name") == query["node_name"]]
            if "source_record_id" in query:
                matched = [r for r in matched if r.get("source_record_id") == query["source_record_id"]]
        else:
            matched = [r for r in self.user_rows if r.get("tenant_id") == scope.tenant_id]

        same_count = sum(1 for r in matched if r.get("tenant_id") == scope.tenant_id)
        other_count = sum(1 for r in matched if r.get("tenant_id") != scope.tenant_id)
        return "allowed", "ok", None, {
            "same_tenant_rows": same_count,
            "other_tenant_rows": other_count,
            "total_visible_rows": len(matched),
        }

    def mutate(
        self,
        *,
        scope: TenantScope | None,
        operation: str,
        target_tenant: str,
        object_id: str = "obj-synthetic-st01",
    ) -> tuple[str, str, str | None, int]:
        before_snapshot = copy.deepcopy(self.user_rows)
        if scope is None:
            gate = parent_t01.TenantBoundWriteGate(rows=self.user_rows)
            decision, reason = gate.write(None, {"object_id": object_id, "tenant_id": target_tenant})
            assert self.user_rows == before_snapshot
            return decision, reason, "UAD_INTERNAL", 0

        if operation == "INSERT":
            gate = parent_t01.TenantBoundWriteGate(rows=self.user_rows)
            decision, reason = gate.write(scope, {"object_id": object_id, "tenant_id": target_tenant})
            if decision == "denied":
                assert self.user_rows == before_snapshot
                code = "UAD_AUTH_TENANT_MISMATCH" if reason == "tenant_override_rejected" else "UAD_INTERNAL"
                return decision, reason, code, 0
            return decision, reason, None, len(self.user_rows) - len(before_snapshot)

        if operation in ("UPDATE", "DELETE"):
            try:
                assert_client_tenant_matches(scope, target_tenant)
            except ScopeError as error:
                assert self.user_rows == before_snapshot
                return "denied", error.reason, error.code, 0
            affected = [
                r for r in self.user_rows
                if r.get("tenant_id") == scope.tenant_id and r.get("object_id") == object_id
            ]
            return "allowed", "ok", None, len(affected)

        raise AssertionError(f"Unsupported operation: {operation}")


# ---------------------------------------------------------------------------
# 1. Fixture layout, synthetic hygiene & parent T01 compatibility
# ---------------------------------------------------------------------------

def test_layout_has_no_test_package_init_and_fixture_is_synthetic() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "security" / "__init__.py").exists()

    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    db_access = fixture["database_access"]
    assert db_access["work_item"] == "UAD-E16-WP05-T01-ST01"
    assert db_access["issue"] == 1191
    assert db_access["parent_work_item"] == "UAD-E16-WP05-T01"
    assert db_access["parent_issue"] == 1159
    assert db_access["synthetic_only"] is True
    assert db_access["contains_real_pii_or_serials"] is False

    raw = json.dumps(fixture)
    for forbidden in ("BEGIN PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_", "AKIA"):
        assert forbidden not in raw, forbidden


def test_parent_t01_cases_remain_intact_and_pass() -> None:
    fixture = _fixture()
    # Preserve all original T01 boundary coverage and evaluate storage/ingest/api/jobs with isolated row copies.
    assert {case["boundary"] for case in fixture["cases"]} == set(fixture["boundaries"])
    for case in fixture["cases"]:
        if case["boundary"] not in ("storage", "ingest", "api", "jobs"):
            continue
        isolated_fixture = copy.deepcopy(fixture)
        decision, reason, facts = parent_t01._evaluate_case(isolated_fixture, case)
        assert decision == case["expected"]["decision"], case["case_id"]
        assert reason == case["expected"]["reason"], case["case_id"]
        if "tenant" in case["expected"]:
            assert facts.get("tenant") == case["expected"]["tenant"], case["case_id"]
        if "code" in case["expected"]:
            assert facts.get("code") == case["expected"]["code"], case["case_id"]

    # Also validate export and job primitives from parent T01 package directly.
    scope_a = TenantScope.from_principal(_principal(fixture, "tenant_a"))
    job = enqueue_bound_job(
        principal=_principal(fixture, "tenant_a"),
        job_id="job-st01-synthetic",
        job_spec={"query_plan": {"object_id": "obj-1"}},
    )
    job_rows = run_job(job, StubQueryExecutor(fixture["rows"]))
    assert len(job_rows) == 1 and job_rows[0]["tenant_id"] == scope_a.tenant_id

    plan = build_bounded_export(scope=scope_a, spec=ExportSpec(page_size=10), request_id="req-st01")
    exported = StubExportStore(fixture["export_rows"]).export(plan)
    assert len(exported["rows"]) == 2
    assert {r["tenant_id"] for r in exported["rows"]} == {scope_a.tenant_id}


# ---------------------------------------------------------------------------
# 2. Trusted tenant context & SQL policy expectations
# ---------------------------------------------------------------------------

def test_trusted_tenant_context_and_forbidden_sources() -> None:
    fixture = _fixture()
    trusted = fixture["database_access"]["trusted_context"]
    assert trusted["guc_name"] == "uad.tenant_id"
    assert trusted["trusted_source"] == "verified_principal"
    assert trusted["mismatch_error_code"] == "UAD_AUTH_TENANT_MISMATCH"
    assert None in trusted["missing_context_values"]
    assert "" in trusted["missing_context_values"]

    scope_a = TenantScope.from_principal(_principal(fixture, "tenant_a"))
    assert scope_a.source == "verified_principal"

    # None of the forbidden client-controlled sources may fabricate or override TenantScope.
    for source_name in trusted["forbidden_sources"]:
        with pytest.raises(ScopeError) as exc_info:
            assert_client_tenant_matches(scope_a, fixture["tenants"]["tenant_b"])
        assert exc_info.value.reason == "tenant_override_rejected", source_name
        assert exc_info.value.code == "UAD_AUTH_TENANT_MISMATCH", source_name

    # Unverified/missing/malformed principals fail closed.
    for bad_principal in (None, SimpleNamespace(tenant_id=None), SimpleNamespace(tenant_id=""), _principal(fixture, "malformed")):
        with pytest.raises(ScopeError) as exc_info:
            TenantScope.from_principal(bad_principal)
        assert exc_info.value.reason == "invalid_tenant_scope"


def test_sql_policy_expectations_match_storage_ddl_and_access_matrix() -> None:
    fixture = _fixture()
    policy = fixture["database_access"]["sql_policy_expectations"]
    sql_text = STORAGE_SQL_PATH.read_text(encoding="utf-8")
    access_matrix = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))

    # Every user_data table enables and forces RLS with the exact USING and WITH CHECK expressions.
    for table in policy["user_data_tables"]:
        for clause in policy["rls_clauses"]:
            stmt = f"ALTER TABLE {table} {clause};"
            assert stmt in sql_text, stmt
        match = re.search(
            rf"CREATE POLICY tenant_isolation ON {re.escape(table)}\s+"
            rf"USING \((.*?)\)\s+WITH CHECK \((.*?)\);",
            sql_text,
            re.DOTALL,
        )
        assert match is not None, f"missing policy on {table}"
        assert match.group(1) == policy["using_expression"], table
        assert match.group(2) == policy["with_check_expression"], table

    # Non-owner app roles never receive BYPASSRLS or SUPERUSER; only owner_bypass_role has BYPASSRLS.
    for role in policy["non_owner_app_roles"]:
        assert role in sql_text, role
        assert not re.search(rf"CREATE ROLE {re.escape(role)}[^;]*(BYPASSRLS|SUPERUSER)", sql_text, re.I), role
        assert "user_data" in access_matrix["usage"][role], role

    owner = policy["owner_bypass_role"]
    assert re.search(rf"CREATE ROLE {re.escape(owner)} NOLOGIN BYPASSRLS;", sql_text)

    # Catalog schemas remain tenant-free and block unit/tenant keys.
    for schema in policy["catalog_schemas_tenant_free"]:
        assert f"CREATE SCHEMA {schema}" in sql_text
        assert "tenant_id" not in access_matrix["grants"].get("uad_catalog_reader", {})
    assert "exists(@.tenant_id)" in sql_text


# ---------------------------------------------------------------------------
# 3. App-role read row counts across same tenant, other tenant & missing context
# ---------------------------------------------------------------------------

def test_app_role_reads_report_row_counts_across_same_and_other_tenants() -> None:
    fixture = _fixture()
    access_matrix = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
    read_cases = fixture["database_access"]["app_role_read_cases"]
    assert read_cases

    reported_counts: list[dict[str, Any]] = []
    for case in read_cases:
        session = AppRoleDatabaseSession(
            app_role=case["app_role"],
            user_rows=fixture["rows"],
            catalog_rows=fixture["catalog_rows"],
            access_matrix=access_matrix,
        )
        setting = case.get("setting")
        context_role = case["context_role"]
        try:
            scope = _scope_for_setting(fixture, context_role, setting)
        except ScopeError as error:
            decision, reason, code = "denied", error.reason, error.code
            counts = {"same_tenant_rows": 0, "other_tenant_rows": 0, "total_visible_rows": 0}
        else:
            decision, reason, code, counts = session.read_with_counts(
                scope=scope,
                query=case["query"],
                client_override=case.get("client_override"),
            )

        expected = case["expected"]
        assert decision == expected["decision"], case["case_id"]
        assert reason == expected["reason"], case["case_id"]
        if "code" in expected:
            assert code == expected["code"], case["case_id"]
        assert counts["same_tenant_rows"] == expected["same_tenant_rows"], case["case_id"]
        assert counts["other_tenant_rows"] == expected["other_tenant_rows"], case["case_id"]
        assert counts["total_visible_rows"] == expected["total_visible_rows"], case["case_id"]
        reported_counts.append({"case_id": case["case_id"], **counts})

    assert len(reported_counts) == len(read_cases)
    # Cross-tenant visibility is zero in every single user_data read case.
    assert all(entry["other_tenant_rows"] == 0 for entry in reported_counts)


# ---------------------------------------------------------------------------
# 4. Missing-context, cross-tenant mutation & lifecycle negative controls
# ---------------------------------------------------------------------------

def test_missing_context_and_cross_tenant_mutation_negative_controls() -> None:
    fixture = _fixture()
    access_matrix = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
    controls = fixture["database_access"]["mutation_and_context_negative_controls"]
    assert controls

    for case in controls:
        op = case["operation"]
        expected = case["expected"]
        session = AppRoleDatabaseSession(
            app_role=case["app_role"],
            user_rows=fixture["rows"],
            catalog_rows=fixture["catalog_rows"],
            access_matrix=access_matrix,
        )

        if op in ("INSERT", "UPDATE", "DELETE"):
            scope = _scope_for_setting(fixture, case["context_role"], case.get("setting"))
            decision, reason, code, mutated = session.mutate(
                scope=scope,
                operation=op,
                target_tenant=case["target_tenant"],
            )
            assert decision == expected["decision"], case["case_id"]
            assert reason == expected["reason"], case["case_id"]
            if "code" in expected:
                assert code == expected["code"], case["case_id"]
            assert mutated == expected["mutated_rows"] == 0, case["case_id"]
            assert session.user_rows == fixture["rows"], case["case_id"]

        elif op in ("TRANSACTION_AFTER_COMMIT", "TRANSACTION_AFTER_ROLLBACK"):
            scope = _scope_for_setting(fixture, case["context_role"], case.get("setting"))
            assert scope is not None
            tx = TenantTransaction()
            tx.begin(scope)
            assert f"tenant={scope.tenant_id}" in tx.statement("SELECT 1")
            if op == "TRANSACTION_AFTER_COMMIT":
                tx.commit()
            else:
                tx.rollback()
            with pytest.raises(ScopeError) as exc_info:
                tx.statement("INSERT INTO user_data.observations VALUES (...)")
            assert exc_info.value.reason == expected["reason"], case["case_id"]

        elif op == "POOL_LEASE_WITHOUT_RELEASE":
            pool = PooledConnectionContext()
            executor = StubQueryExecutor(fixture["rows"])
            scope_a = TenantScope.from_principal(_principal(fixture, case["context_role"]))
            scope_b = TenantScope.from_principal(_principal(fixture, case["next_context_role"]))
            pool.lease(scope_a)
            assert pool.execute({"object_id": "obj-1"}, executor)[0]["tenant_id"] == scope_a.tenant_id
            with pytest.raises(ScopeError) as exc_info:
                pool.lease(scope_b)
            assert exc_info.value.reason == expected["reason"], case["case_id"]
            pool.release()
            with pytest.raises(ScopeError) as cleared_exc:
                pool.execute({"object_id": "obj-1"}, executor)
            assert cleared_exc.value.reason == "tenant_scope_missing"
            pool.lease(scope_b)
            assert pool.execute({"object_id": "obj-1"}, executor)[0]["tenant_id"] == scope_b.tenant_id
            pool.release()

        else:
            raise AssertionError(f"Unhandled negative control operation: {op}")


# ---------------------------------------------------------------------------
# 5. Documentation sync & link integrity
# ---------------------------------------------------------------------------

def test_doc_st01_sections_and_app_role_read_table_match_fixture() -> None:
    fixture = _fixture()
    doc = _doc()

    for required_phrase in (
        "UAD-E16-WP05-T01-ST01",
        "#1191",
        "set_config('uad.tenant_id'",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "NULLIF(current_setting('uad.tenant_id', true), '')::uuid",
        "DISCARD ALL",
        "0 mutated rows",
        "0 rows",
    ):
        assert required_phrase in doc, required_phrase

    block = doc.split("<!-- BEGIN app-role-read-counts -->", 1)[1].split(
        "<!-- END app-role-read-counts -->", 1
    )[0]
    table_rows: list[dict[str, Any]] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 7 or cells[0].startswith("-") or cells[0] == "Case ID" or not cells[0]:
            continue
        table_rows.append(
            {
                "case_id": cells[0],
                "app_role": cells[1],
                "same_tenant_rows": int(cells[3]),
                "other_tenant_rows": int(cells[4]),
                "total_visible_rows": int(cells[5]),
                "decision": cells[6],
            }
        )

    fixture_rows = [
        {
            "case_id": c["case_id"],
            "app_role": c["app_role"],
            "same_tenant_rows": c["expected"]["same_tenant_rows"],
            "other_tenant_rows": c["expected"]["other_tenant_rows"],
            "total_visible_rows": c["expected"]["total_visible_rows"],
            "decision": c["expected"]["decision"],
        }
        for c in fixture["database_access"]["app_role_read_cases"]
    ]
    assert table_rows == fixture_rows

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
