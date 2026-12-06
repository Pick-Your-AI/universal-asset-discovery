"""Tenant isolation acceptance tests for storage and processing (#1159).

Replays the two-tenant shared-keys fixture across storage reads, ingest
writes, API scope, background jobs, bounded exports, and tenant-partitioned
cache/dashboard boundaries, reusing the merged E13-20 isolation package
(queries, transactions, jobs, exports, scope) plus self-contained write and
cache gates. Standard library only (Python 3.12+); zero secrets, no network.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]  # docs/security -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.isolation.tenant.tenant_export import (  # noqa: E402
    ExportSpec,
    StubExportStore,
    build_bounded_export,
)
from services.api.isolation.tenant.tenant_job import enqueue_bound_job, run_job  # noqa: E402
from services.api.isolation.tenant.tenant_query import StubQueryExecutor, TenantBoundQuery  # noqa: E402
from services.api.isolation.tenant.tenant_scope import (  # noqa: E402
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "tenant-isolation.json"
TENANT_ISOLATION_DOC = ROOT / "docs" / "security" / "tenant-isolation.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _principal(fixture: dict, role: str) -> SimpleNamespace | None:
    tenants = fixture["tenants"]
    subjects = fixture["subjects"]
    if role == "tenant_a":
        return SimpleNamespace(tenant_id=tenants["tenant_a"], subject_id=subjects["subject_a"])
    if role == "tenant_b":
        return SimpleNamespace(tenant_id=tenants["tenant_b"], subject_id=subjects["subject_b"])
    return SimpleNamespace(tenant_id=None, subject_id=None)


def _scope_for(fixture: dict, role: str) -> TenantScope | None:
    principal = _principal(fixture, role)
    if principal is None or not isinstance(principal.tenant_id, str):
        return None
    return TenantScope.from_principal(principal)


# --------------------------------------------------------- write gate (ingest)

class TenantBoundWriteGate:
    """Self-contained ingest gate: INSERT only under the bound scope."""

    def __init__(self, rows: list[dict]) -> None:
        self._rows = rows

    def write(self, scope: TenantScope | None, plan: dict) -> tuple[str, str]:
        if scope is None:
            return "denied", "tenant_scope_missing"
        plan = dict(plan)
        if "tenant_id" in plan:
            try:
                assert_client_tenant_matches(scope, plan["tenant_id"])
            except ScopeError as error:
                return "denied", error.reason
        self._rows.append({**plan, "tenant_id": scope.tenant_id})
        return "allowed", "ok"


# --------------------------------------------------------- cache gate (cache)

class TenantPartitionedCache:
    """Self-contained cache: user-data keys must be tenant-partitioned."""

    def __init__(self) -> None:
        self._entries: dict[str, str] = {}
        self._current_tenant: str | None = None

    def _marker(self, key: str) -> str | None:
        match = re.search(r"tenant:([0-9a-f-]{36}):", key)
        return match.group(1) if match else None

    def put(self, key: str, value: str, tenant_id: str) -> tuple[str, str]:
        if self._marker(key) != tenant_id:
            return "denied", "tenant_scope_missing"
        self._entries[key] = value
        self._current_tenant = tenant_id
        return "allowed", "ok"

    def get(self, key: str, tenant_id: str) -> str | None:
        if self._marker(key) != tenant_id:
            return None
        return self._entries.get(key)

    def swap(self, tenant_id: str) -> None:
        if self._current_tenant is not None and self._current_tenant != tenant_id:
            self._entries = {
                key: value for key, value in self._entries.items() if self._marker(key) == tenant_id
            }
        self._current_tenant = tenant_id


# ------------------------------------------------------------ case dispatcher

def _evaluate_case(fixture: dict, case: dict):
    """Storage / ingest / api / jobs gate cases; returns (decision, reason, facts)."""
    boundary = case["boundary"]
    role = case["role"]
    target = case["target"]
    override = case.get("override")
    tenants = fixture["tenants"]
    rows = fixture["rows"]

    if boundary == "storage":
        scope = _scope_for(fixture, role)
        executor = StubQueryExecutor(rows=rows)
        query = TenantBoundQuery(executor=executor)
        if scope is not None:
            query.bind(scope)
        plan: dict = {"object_id": target}
        if override:
            plan["tenant_id"] = override
        try:
            result = query.execute(plan)
        except ScopeError as error:
            return "denied", error.reason, {}
        assert result, case["case_id"]
        return "allowed", "ok", {"tenant": result[0]["tenant_id"]}

    if boundary == "ingest":
        scope = _scope_for(fixture, role)
        gate = TenantBoundWriteGate(rows=rows)
        plan: dict = {"object_id": target}
        if override:
            plan["tenant_id"] = override
        decision, reason = gate.write(scope, plan)
        return decision, reason, {}

    if boundary == "api":
        scope = _scope_for(fixture, role)
        assert scope is not None
        try:
            assert_client_tenant_matches(scope, tenants.get(target))
        except ScopeError as error:
            return "denied", error.reason, {"code": error.code}
        return "allowed", "ok", {}

    if boundary == "jobs":
        principal = _principal(fixture, role)
        executor = StubQueryExecutor(rows=rows)
        if role == "no_scope":
            try:
                run_job(SimpleNamespace(job_id="j-raw", query_plan={}), executor)
            except ScopeError as error:
                return "denied", error.reason, {}
            raise AssertionError(case["case_id"])
        spec: dict = {"query_plan": {"object_id": target}}
        if override:
            spec["query_plan"]["tenant_id"] = override
        try:
            job = enqueue_bound_job(principal=principal, job_id="j-1", job_spec=spec)
        except ScopeError as error:
            return "denied", error.reason, {}
        result = run_job(job, executor)
        assert result, case["case_id"]
        return "allowed", "ok", {"tenant": result[0]["tenant_id"]}

    raise AssertionError(f"unhandled boundary {boundary}")


# ------------------------------------------------------------- storage etc.

def test_fixture_metadata_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    rendered = json.dumps(fixture)
    for marker in ("BEGIN PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_"):
        assert marker not in rendered, marker


def test_two_tenants_share_node_names_and_source_record_ids() -> None:
    fixture = _fixture()
    shared = fixture["shared_keys"]
    by_tenant: dict[str, list[dict]] = {}
    for row in fixture["rows"]:
        by_tenant.setdefault(row["tenant_id"], []).append(row)
    for tenant_rows in by_tenant.values():
        assert any(
            row["node_name"] == shared["node_name"]
            and row["source_record_id"] == shared["source_record_id"]
            for row in tenant_rows
        )


def test_gate_cases() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["boundary"] not in ("storage", "ingest", "api", "jobs"):
            continue
        decision, reason, facts = _evaluate_case(fixture, case)
        assert decision == case["expected"]["decision"], case["case_id"]
        assert reason == case["expected"]["reason"], case["case_id"]
        if "tenant" in case["expected"]:
            assert facts.get("tenant") == case["expected"]["tenant"], case["case_id"]
        if "code" in case["expected"]:
            assert facts.get("code") == case["expected"]["code"], case["case_id"]


def test_storage_two_tenant_same_object_isolation() -> None:
    fixture = _fixture()
    executor = StubQueryExecutor(rows=fixture["rows"])
    for role, tenant_id in (("tenant_a", fixture["tenants"]["tenant_a"]), ("tenant_b", fixture["tenants"]["tenant_b"])):
        scope = _scope_for(fixture, role)
        assert scope is not None
        query = TenantBoundQuery(executor=executor)
        query.bind(scope)
        rows = query.execute({"object_id": "obj-1"})
        assert rows, role
        assert rows[0]["tenant_id"] == tenant_id, role
        assert rows[0]["node_name"] == fixture["shared_keys"]["node_name"]


def _dual_authorized_export(scope: TenantScope, spec_subject: str, subject_from_principal: str) -> tuple[str, str]:
    """Dual authorization layered on the bounded export: the export subject
    must equal the verified principal's subject."""
    del scope  # scope itself is enforced inside build_bounded_export
    if spec_subject != subject_from_principal:
        return "denied", "subject_mismatch"
    return "allowed", "ok"


def test_export_cases() -> None:
    fixture = _fixture()
    store = StubExportStore(rows=fixture["export_rows"])
    for case in fixture["cases"]:
        if case["boundary"] != "exports":
            continue
        expected = case["expected"]
        if case["role"] == "no_scope":
            try:
                build_bounded_export(scope=None, spec=ExportSpec(page_size=10), request_id="r")
            except ScopeError as error:
                assert error.reason == expected["reason"], case["case_id"]
                continue
            raise AssertionError(case["case_id"])
        scope = _scope_for(fixture, case["role"])
        assert scope is not None
        page_size = 10
        subject = None
        if case.get("override") and case["override"].startswith("page_size="):
            page_size = int(case["override"].split("=", 1)[1])
        if case.get("override") and case["override"].startswith("subject="):
            subject = case["override"].split("=", 1)[1]
        if subject is not None:
            decision, reason = _dual_authorized_export(
                scope, spec_subject=subject, subject_from_principal=fixture["subjects"]["subject_a"]
            )
            assert decision == expected["decision"], case["case_id"]
            assert reason == expected["reason"], case["case_id"]
            continue
        try:
            plan = build_bounded_export(scope=scope, spec=ExportSpec(page_size=page_size), request_id="r")
        except ScopeError as error:
            assert error.reason == expected["reason"], case["case_id"]
            continue
        result = store.export(plan)
        tenant_rows = result["rows"]
        assert tenant_rows, case["case_id"]
        assert len(tenant_rows) == expected["row_count"], case["case_id"]
        assert {row["tenant_id"] for row in tenant_rows} == set(expected["tenants_in_result"]), case["case_id"]


def test_export_dual_authorization_subject_mismatch() -> None:
    fixture = _fixture()
    scope = _scope_for(fixture, "tenant_a")
    assert scope is not None
    plan = build_bounded_export(scope=scope, spec=ExportSpec(page_size=10), request_id="r")
    assert plan["tenant_id"] == fixture["tenants"]["tenant_a"]
    assert plan["bounded"] is True
    assert _dual_authorized_export(
        scope, spec_subject=fixture["subjects"]["subject_a"], subject_from_principal=fixture["subjects"]["subject_a"]
    ) == ("allowed", "ok")
    assert _dual_authorized_export(
        scope, spec_subject=fixture["subjects"]["subject_b"], subject_from_principal=fixture["subjects"]["subject_a"]
    ) == ("denied", "subject_mismatch")


def test_cache_and_dashboard_cases() -> None:
    fixture = _fixture()
    cache = TenantPartitionedCache()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    key = f"tenant:{tenant_a}:search:node"
    decision, reason = cache.put(key, "synthetic-hit", tenant_a)
    assert (decision, reason) == ("allowed", "ok")
    assert cache.get(key, tenant_a) == "synthetic-hit"
    assert cache.get(key, tenant_b) is None  # other tenant never sees the entry
    decision, reason = cache.put("search:unpartitioned", "synthetic-hit", tenant_a)
    assert (decision, reason) == ("denied", "tenant_scope_missing")
    cache.swap(tenant_b)
    assert cache.get(key, tenant_a) is None  # purged on tenant swap


def test_dashboard_catalog_is_tenant_free_and_user_data_is_scoped() -> None:
    fixture = _fixture()
    catalog_rows = fixture["catalog_rows"]
    assert all("tenant_id" not in row for row in catalog_rows)
    assert len(catalog_rows) == 2
    cache = TenantPartitionedCache()
    tenant_a = fixture["tenants"]["tenant_a"]
    key = f"tenant:{tenant_a}:search:node"
    assert cache.put(key, "synthetic-hit", tenant_a) == ("allowed", "ok")


def test_every_boundary_is_exercised() -> None:
    fixture = _fixture()
    covered = {case["boundary"] for case in fixture["cases"]}
    assert covered == set(fixture["boundaries"]), covered


# ------------------------------------------------------------ doc-sync

def _doc() -> str:
    return TENANT_ISOLATION_DOC.read_text(encoding="utf-8")


def test_doc_boundary_table_matches_fixture_boundaries() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN boundary-table -->", 1)[1].split("<!-- END boundary-table -->", 1)[0]
    names: list[str] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0].startswith("-") or cells[0] == "Boundary" or not cells[0]:
            continue
        names.append(cells[0])
    assert names == fixture["boundaries"], (names, fixture["boundaries"])


def test_doc_records_principles() -> None:
    doc = _doc()
    for phrase in (
        "verified principal",
        "tenant-free",
        "tenant-partitioned",
        "dual-authorized",
        "purged on tenant swap",
        "fails closed",
        "UAD_AUTH_TENANT_MISMATCH",
    ):
        assert phrase in doc, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (TENANT_ISOLATION_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "password"):
        assert marker not in doc, marker
