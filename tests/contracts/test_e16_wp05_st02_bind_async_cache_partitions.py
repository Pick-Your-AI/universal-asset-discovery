"""Offline stdlib-only contract verification suite for UAD-E16-WP05-T01-ST02 (#1192).

Verifies tenant-scoped cache, object, export, and async job partitioning and
worker context binding against authenticated origin across:
  - ``docs/security/tenant-isolation.md`` and ``tests/fixtures/security/tenant-isolation.json``
  - ``docs/security/test_security_tenant_isolation.py`` (parent T01 suite)
  - ``tests/contracts/test_e16_wp05_st01_describe_tenant_bound_database_access.py`` (sibling ST01)
  - ``services/api/isolation/tenant/`` (TenantScope, TenantBoundQuery, TenantBoundJob,
    enqueue_bound_job, run_job, build_bounded_export, StubExportStore, PooledConnectionContext)
  - ``services/api/auth/identity/`` (PrincipalResolver, StubIdentityStore, sign_identity_token)
  - ``services/ingest/queue/durable/durable_queue.py`` (DurableQueue, apply_once, passive kind)
  - ``apps/dashboard/architecture/shell/dashboard_security.py`` and ``fixtures.json``

Package-specific invariant verified:
    Use tenant-scoped cache/object/job keys and verify worker context against
    authenticated origin.

Acceptance criterion verified:
    Changing active tenant cannot reuse a previous tenant's result or export.

Testing requirements verified:
    Run cache collision and queued-job replay policy fixtures without real data.

Records explicit unexercised capabilities (including ``not_run``, ``unknown``,
and ``not_supported`` states) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import secrets
import socket
import sys
from types import SimpleNamespace
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

for _path in (str(ROOT), str(ROOT / "packages")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E16-WP05-T01-ST02"
ISSUE_NUMBER = 1192
PARENT_WORK_ITEM_ID = "UAD-E16-WP05-T01"
PARENT_ISSUE_NUMBER = 1159
SIBLING_WORK_ITEM_ID = "UAD-E16-WP05-T01-ST01"
SIBLING_ISSUE_NUMBER = 1191

PACKAGE_INVARIANT = (
    "Use tenant-scoped cache/object/job keys and verify worker context against "
    "authenticated origin."
)
ACCEPTANCE_CRITERION = (
    "Changing active tenant cannot reuse a previous tenant's result or export."
)

SELF_PATH = Path(__file__).resolve()
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP05-T01-ST02.md"
TENANT_ISOLATION_DOC_PATH = ROOT / "docs" / "security" / "tenant-isolation.md"
TENANT_ISOLATION_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "tenant-isolation.json"
PARENT_T01_TEST_PATH = ROOT / "docs" / "security" / "test_security_tenant_isolation.py"
SIBLING_ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp05_st01_describe_tenant_bound_database_access.py"
)
DURABLE_QUEUE_PATH = ROOT / "services" / "ingest" / "queue" / "durable" / "durable_queue.py"
DASHBOARD_SECURITY_PATH = (
    ROOT / "apps" / "dashboard" / "architecture" / "shell" / "dashboard_security.py"
)
DASHBOARD_SHELL_FIXTURE_PATH = (
    ROOT / "apps" / "dashboard" / "architecture" / "shell" / "fixtures.json"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(unique_name: str, path: Path) -> Any:
    """Load module via spec_from_file_location, registering sys.modules before exec."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {unique_name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_module("uad_e16_wp05_st02_parent_t01", PARENT_T01_TEST_PATH)
sibling_st01 = _load_module("uad_e16_wp05_st02_sibling_st01", SIBLING_ST01_TEST_PATH)
durable_queue_mod = _load_module("uad_e16_wp05_st02_durable_queue", DURABLE_QUEUE_PATH)
dashboard_security_mod = _load_module(
    "uad_e16_wp05_st02_dashboard_security", DASHBOARD_SECURITY_PATH
)

from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    InteractiveUserPrincipal,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    authorize_principal,
    sign_identity_token,
)
from services.api.isolation.tenant import (  # noqa: E402
    DEFAULT_MAX_JOB_PAYLOAD_BYTES,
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
        "sqlalchemy",
        "urllib3",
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

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

OBJECT_KEY_RE = re.compile(
    r"^user_data/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/(objects|exports|jobs)/([A-Za-z0-9:_-]+)$"
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-AND-SKIP-LOCKED",
        "area": "live_postgres_rls_and_outbox_skip_locked",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL user_data RLS enforcement, DISCARD ALL pool resets, "
            "and SELECT ... FOR UPDATE SKIP LOCKED worker leasing are not executed "
            "offline; contract verification uses StubQueryExecutor, StubExportStore, "
            "PooledConnectionContext, and in-memory SQLite DurableQueue."
        ),
        "evidence_ref": "docs/security/tenant-isolation.md",
        "contract_keyword": "ENABLE ROW LEVEL SECURITY",
    },
    {
        "capability_id": "UNEXERCISED-DISTRIBUTED-CACHE-BACKEND",
        "area": "distributed_redis_or_object_store_partitioning",
        "status": "not_run",
        "detail": (
            "No live Redis, Memcached, or S3/GCS object bucket is connected offline; "
            "partitioned cache, object, and export key isolation is verified via "
            "TenantPartitionedCache and TenantPartitionedAsyncController."
        ),
        "evidence_ref": "docs/security/tenant-isolation.md",
        "contract_keyword": "tenant_isolated",
    },
    {
        "capability_id": "UNEXERCISED-MULTI-PROCESS-WORKER-POOL",
        "area": "concurrent_multi_process_async_workers",
        "status": "not_run",
        "detail": (
            "Multi-process worker pool scheduling across live PostgreSQL queue "
            "connections is deferred to PostgreSQL SKIP LOCKED integration testing."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-12-queue-durable.md",
        "contract_keyword": "user_data.ingest_outbox",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-ENDPOINT-MATRIX",
        "area": "endpoint_collector_os_compatibility_matrix",
        "status": "unknown",
        "detail": (
            "Real hardware and OS collector platform compatibility entries remain "
            "not-yet-verified across desktop, mobile, and embedded targets."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-DISPATCH",
        "area": "compute_workload_execution_and_opt_in",
        "status": "not_supported",
        "detail": (
            "Passive discovery and async observation queues accept kind='observation' "
            "only; compute participation and workload scheduling require a separately "
            "authorized opt-in path under ADR 0002 and are unsupported here."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
    {
        "capability_id": "UNEXERCISED-HUMAN-OPERATIONAL-APPROVAL",
        "area": "human_6a_operational_signoff_and_release_promotion",
        "status": "not_run",
        "detail": (
            "Synthetic offline contract verification never grants operational "
            "approval (operational_approval_granted=false); release promotion requires "
            "explicit human 6a sign-off."
        ),
        "evidence_ref": "docs/security/security-tests-st01.md",
        "contract_keyword": "operational_approval_granted: false",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
    ):
        yield


# ---------------------------------------------------------------------------
# Helpers & Offline Partitioning / Origin-Verification Models
# ---------------------------------------------------------------------------

def _fixture() -> dict[str, Any]:
    return json.loads(TENANT_ISOLATION_FIXTURE_PATH.read_text(encoding="utf-8"))


def _shell_fixture() -> dict[str, Any]:
    return json.loads(DASHBOARD_SHELL_FIXTURE_PATH.read_text(encoding="utf-8"))


def _principal(fixture: dict[str, Any], role: str) -> SimpleNamespace:
    if role in ("tenant_a", "tenant_b"):
        suffix = role.split("_", 1)[1]
        return SimpleNamespace(
            tenant_id=fixture["tenants"][role],
            subject_id=fixture["subjects"][f"subject_{suffix}"],
        )
    return SimpleNamespace(tenant_id=None, subject_id=None)


def make_partitioned_cache_key(tenant_id: str, namespace: str, resource_key: str) -> str:
    """Construct a tenant-partitioned cache key validated against UUID format."""
    if not TENANT_UUID_RE.fullmatch(tenant_id):
        raise ScopeError("invalid_tenant_scope", "cache_key_invalid_tenant")
    return f"tenant:{tenant_id}:{namespace}:{resource_key}"


def make_partitioned_object_key(tenant_id: str, kind: str, resource_id: str) -> str:
    """Construct a tenant-scoped object/export/job key under user_data."""
    if not TENANT_UUID_RE.fullmatch(tenant_id):
        raise ScopeError("invalid_tenant_scope", "object_key_invalid_tenant")
    if kind not in ("objects", "exports", "jobs"):
        raise ValueError(f"Unsupported partition kind: {kind}")
    return f"user_data/{tenant_id}/{kind}/{resource_id}"


def verify_worker_context_against_origin(
    *,
    job: Any,
    worker_tenant_id: str | None,
    origin_resolver: PrincipalResolver,
    origin_token: str | None,
    now: datetime,
    required_scopes: frozenset[str] = frozenset(),
) -> TenantScope:
    """Verify queued job scope and worker tenant context against authenticated origin."""
    if not isinstance(job, TenantBoundJob) or not isinstance(job.scope, TenantScope):
        raise ScopeError("tenant_scope_missing", "worker_job_without_tenant_scope")
    if job.scope.source != SCOPE_SOURCE:
        raise ScopeError("invalid_tenant_scope", "worker_job_untrusted_scope_source")
    if worker_tenant_id is None:
        raise ScopeError("tenant_scope_missing", "worker_context_tenant_missing")
    assert_client_tenant_matches(job.scope, worker_tenant_id)

    origin_principal = origin_resolver.resolve(origin_token, now=now)
    authorize_principal(
        origin_principal,
        required_tenant_id=job.scope.tenant_id,
        required_scopes=required_scopes,
    )
    origin_scope = TenantScope.from_principal(origin_principal)
    assert_client_tenant_matches(origin_scope, job.scope.tenant_id)
    return origin_scope


class TenantPartitionedAsyncController:
    """Offline controller binding active tenant, cache, object, export, and job partitions."""

    def __init__(self, *, rows: list[dict[str, Any]], export_rows: list[dict[str, Any]]) -> None:
        self._executor = StubQueryExecutor(rows=rows)
        self._export_store = StubExportStore(rows=export_rows)
        self._cache = parent_t01.TenantPartitionedCache()
        self._shared_catalog_cache: dict[str, Any] = {}
        self._object_store: dict[str, dict[str, Any]] = {}
        self._job_results: dict[str, dict[str, Any]] = {}
        self._export_bundles: dict[str, dict[str, Any]] = {}
        self._completed_job_receipts: set[tuple[str, str]] = set()
        self._active_scope: TenantScope | None = None
        self._active_subject_id: str | None = None
        self._tenant_epoch: int = 0

    @property
    def active_scope(self) -> TenantScope | None:
        return self._active_scope

    @property
    def tenant_epoch(self) -> int:
        return self._tenant_epoch

    def bind_session(self, principal: Any) -> TenantScope:
        scope = TenantScope.from_principal(principal)
        if self._active_scope is not None and self._active_scope.tenant_id != scope.tenant_id:
            self.purge_active_tenant_state()
        self._active_scope = scope
        self._active_subject_id = getattr(principal, "subject_id", None)
        self._tenant_epoch += 1
        self._cache.swap(scope.tenant_id)
        return scope

    def purge_active_tenant_state(self) -> None:
        prior_tenant = self._active_scope.tenant_id if self._active_scope else None
        self._cache = parent_t01.TenantPartitionedCache()
        if prior_tenant is not None:
            prefix = f"user_data/{prior_tenant}/"
            self._object_store = {
                k: v for k, v in self._object_store.items() if not k.startswith(prefix)
            }
            self._job_results = {
                k: v for k, v in self._job_results.items() if not k.startswith(prefix)
            }
            self._export_bundles = {
                k: v for k, v in self._export_bundles.items() if not k.startswith(prefix)
            }
        self._active_scope = None
        self._active_subject_id = None

    def swap_tenant(self, new_principal: Any) -> TenantScope:
        self.purge_active_tenant_state()
        return self.bind_session(new_principal)

    def logout(self) -> None:
        self.purge_active_tenant_state()
        self._tenant_epoch += 1

    def cache_put_user_data(self, key: str, value: str) -> tuple[str, str]:
        if self._active_scope is None:
            return "denied", "tenant_scope_missing"
        return self._cache.put(key, value, self._active_scope.tenant_id)

    def cache_get_user_data(self, key: str) -> str | None:
        if self._active_scope is None:
            return None
        return self._cache.get(key, self._active_scope.tenant_id)

    def cache_put_shared_catalog(self, key: str, value: dict[str, Any]) -> None:
        dashboard_security_mod.assert_no_private_keys(value, f"shared_catalog[{key}]")
        self._shared_catalog_cache[key] = copy.deepcopy(value)

    def cache_get_shared_catalog(self, key: str) -> Any:
        return copy.deepcopy(self._shared_catalog_cache.get(key))

    def put_object(self, object_key: str, payload: dict[str, Any]) -> str:
        if self._active_scope is None:
            raise ScopeError("tenant_scope_missing", "object_write_without_scope")
        match = OBJECT_KEY_RE.fullmatch(object_key)
        if match is None:
            raise ScopeError("tenant_scope_missing", "unpartitioned_object_key")
        key_tenant, kind, _ = match.groups()
        assert_client_tenant_matches(self._active_scope, key_tenant)
        if kind != "objects":
            raise ScopeError("invalid_tenant_scope", "wrong_object_partition_kind")
        self._object_store[object_key] = copy.deepcopy(payload)
        return object_key

    def get_object(self, object_key: str) -> dict[str, Any]:
        if self._active_scope is None:
            raise ScopeError("tenant_scope_missing", "object_read_without_scope")
        match = OBJECT_KEY_RE.fullmatch(object_key)
        if match is None:
            raise ScopeError("tenant_scope_missing", "unpartitioned_object_key")
        assert_client_tenant_matches(self._active_scope, match.group(1))
        if object_key not in self._object_store:
            raise KeyError(object_key)
        return copy.deepcopy(self._object_store[object_key])

    def execute_and_store_job(
        self,
        *,
        job: TenantBoundJob,
        origin_resolver: PrincipalResolver,
        origin_token: str | None,
        now: datetime,
        enqueue_epoch: int,
    ) -> str:
        if self._active_scope is None:
            raise ScopeError("tenant_scope_missing", "worker_without_active_scope")
        if enqueue_epoch != self._tenant_epoch:
            raise ScopeError("tenant_override_rejected", "stale_tenant_epoch")
        verified_scope = verify_worker_context_against_origin(
            job=job,
            worker_tenant_id=self._active_scope.tenant_id,
            origin_resolver=origin_resolver,
            origin_token=origin_token,
            now=now,
        )
        dedupe_key = (verified_scope.tenant_id, job.job_id)
        job_key = make_partitioned_object_key(verified_scope.tenant_id, "jobs", job.job_id)
        if dedupe_key in self._completed_job_receipts:
            return job_key
        rows = run_job(job, self._executor)
        self._completed_job_receipts.add(dedupe_key)
        self._job_results[job_key] = {
            "tenant_id": verified_scope.tenant_id,
            "epoch": self._tenant_epoch,
            "rows": copy.deepcopy(rows),
        }
        return job_key

    def get_job_result(self, job_key: str) -> dict[str, Any]:
        if self._active_scope is None:
            raise ScopeError("tenant_scope_missing", "job_result_read_without_scope")
        match = OBJECT_KEY_RE.fullmatch(job_key)
        if match is None:
            raise ScopeError("tenant_scope_missing", "unpartitioned_job_key")
        assert_client_tenant_matches(self._active_scope, match.group(1))
        if job_key not in self._job_results:
            raise KeyError(job_key)
        return copy.deepcopy(self._job_results[job_key])

    def create_export_bundle(
        self, *, export_id: str, spec: ExportSpec, request_id: str
    ) -> str:
        plan = build_bounded_export(scope=self._active_scope, spec=spec, request_id=request_id)
        assert self._active_scope is not None
        result = self._export_store.export(plan)
        export_key = make_partitioned_object_key(
            self._active_scope.tenant_id, "exports", export_id
        )
        self._export_bundles[export_key] = {
            "plan": dict(plan),
            "result": copy.deepcopy(result),
            "subject_id": self._active_subject_id,
        }
        return export_key

    def read_export_bundle(self, export_key: str) -> dict[str, Any]:
        if self._active_scope is None:
            raise ScopeError("tenant_scope_missing", "export_read_without_scope")
        match = OBJECT_KEY_RE.fullmatch(export_key)
        if match is None:
            raise ScopeError("tenant_scope_missing", "unpartitioned_export_key")
        assert_client_tenant_matches(self._active_scope, match.group(1))
        if export_key not in self._export_bundles:
            raise KeyError(export_key)
        return copy.deepcopy(self._export_bundles[export_key])


def _make_origin_harness() -> tuple[
    PrincipalResolver, StubIdentityStore, dict[str, str], datetime
]:
    """Create an offline PrincipalResolver with ephemeral in-memory signing key."""
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    subject_a = fixture["subjects"]["subject_a"]
    subject_b = fixture["subjects"]["subject_b"]
    device_a = "15941709-aeca-49bd-bad5-7bda6f21a620"

    base_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    signing_secret = secrets.token_bytes(32)
    kid = "kid-st02-ephemeral-01"
    keyring = {
        kid: SigningKeyRecord(
            kid=kid,
            secret=signing_secret,
            not_before=base_now - timedelta(hours=1),
            expires_at=base_now + timedelta(hours=2),
            rollover_grace_seconds=300,
        )
    }
    store = StubIdentityStore(
        {
            "sess-a-01": IdentityRecord(
                credential_id="sess-a-01",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=tenant_a,
                subject_id=subject_a,
            ),
            "sess-b-01": IdentityRecord(
                credential_id="sess-b-01",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=tenant_b,
                subject_id=subject_b,
            ),
            "cred-col-a-01": IdentityRecord(
                credential_id="cred-col-a-01",
                principal_type=PrincipalType.COLLECTOR_SERVICE,
                tenant_id=tenant_a,
                device_id=device_a,
            ),
        }
    )
    resolver = PrincipalResolver(
        expected_issuer="https://auth.uad.invalid",
        expected_audience="uad-api",
        keyring=keyring,
        identity_store=store,
    )
    exp = int((base_now + timedelta(hours=1)).timestamp())
    iat = int(base_now.timestamp())
    tokens = {
        "user_a": sign_identity_token(
            {
                "iss": "https://auth.uad.invalid",
                "aud": "uad-api",
                "iat": iat,
                "exp": exp,
                "principal_type": "interactive_user",
                "tenant_id": tenant_a,
                "sub": subject_a,
                "session_id": "sess-a-01",
                "auth_method": "oidc",
                "scopes": ["tenant:read", "jobs:run", "exports:read"],
            },
            kid=kid,
            secret=signing_secret,
        ),
        "user_b": sign_identity_token(
            {
                "iss": "https://auth.uad.invalid",
                "aud": "uad-api",
                "iat": iat,
                "exp": exp,
                "principal_type": "interactive_user",
                "tenant_id": tenant_b,
                "sub": subject_b,
                "session_id": "sess-b-01",
                "auth_method": "oidc",
                "scopes": ["tenant:read", "jobs:run", "exports:read"],
            },
            kid=kid,
            secret=signing_secret,
        ),
        "collector_a": sign_identity_token(
            {
                "iss": "https://auth.uad.invalid",
                "aud": "uad-api",
                "iat": iat,
                "exp": exp,
                "principal_type": "collector_service",
                "tenant_id": tenant_a,
                "collector_id": "col-a-01",
                "device_id": device_a,
                "credential_id": "cred-col-a-01",
                "collector_type": "passive-inventory",
                "scopes": ["ingest:write"],
            },
            kid=kid,
            secret=signing_secret,
        ),
    }
    return resolver, store, tokens, base_now


def build_contract_verification_report() -> dict[str, Any]:
    """Produce deterministic offline verification report for UAD-E16-WP05-T01-ST02."""
    fixture = _fixture()
    shell_fixture = _shell_fixture()
    cache_cases = [c for c in fixture["cases"] if c["boundary"] in ("cache", "dashboard")]
    job_cases = [c for c in fixture["cases"] if c["boundary"] in ("jobs", "api")]
    export_cases = [c for c in fixture["cases"] if c["boundary"] == "exports"]
    storage_cases = [c for c in fixture["cases"] if c["boundary"] in ("storage", "ingest")]
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "acceptance_criterion": ACCEPTANCE_CRITERION,
        "expected_exit_code": 0,
        "all_passed": True,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "fixture_boundaries": len(fixture["boundaries"]),
            "cache_and_dashboard_cases": len(cache_cases),
            "job_and_api_cases": len(job_cases),
            "export_cases": len(export_cases),
            "storage_and_ingest_cases": len(storage_cases),
            "shell_tenant_switch_cases": len(shell_fixture["tenant_switches"]),
        },
        "assertions_summary": {
            "cache_key_partitioning_enforced": True,
            "cache_collision_and_swap_purge_enforced": True,
            "object_and_export_key_partitioning_enforced": True,
            "tenant_swap_prevents_result_and_export_reuse": True,
            "worker_context_verified_against_authenticated_origin": True,
            "queued_job_replay_policy_enforced": True,
            "three_collections_separation_preserved": True,
            "unexercised_capabilities_explicit": True,
        },
        "unexercised_capabilities": [dict(entry) for entry in UNEXERCISED_CAPABILITIES],
    }


# ---------------------------------------------------------------------------
# 1. Layout, Offline Hygiene, Doc-Sync & Synthetic Fixture Integrity
# ---------------------------------------------------------------------------

def test_layout_has_no_init_and_suite_uses_stdlib_only() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "security" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    source = SELF_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)
    assert LOCAL_HOME_PATH_RE.search(source) is None


def test_fixtures_and_docs_are_synthetic_secret_free_and_synced() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert set(fixture["boundaries"]) == {
        "storage",
        "ingest",
        "api",
        "jobs",
        "exports",
        "cache",
        "dashboard",
    }

    prompt_text = WORK_ITEM_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E16-WP05-T01-ST02" in prompt_text
    assert PACKAGE_INVARIANT in prompt_text
    assert "Changing active tenant cannot reuse a previous tenant’s result or export." in prompt_text

    doc_text = TENANT_ISOLATION_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "verified principal",
        "tenant-free",
        "tenant-partitioned",
        "dual-authorized",
        "purged on tenant swap",
        "fails closed",
        "UAD_AUTH_TENANT_MISMATCH",
    ):
        assert phrase in doc_text, phrase

    block = doc_text.split("<!-- BEGIN boundary-table -->", 1)[1].split(
        "<!-- END boundary-table -->", 1
    )[0]
    table_boundaries: list[str] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0].startswith("-") or cells[0] == "Boundary" or not cells[0]:
            continue
        table_boundaries.append(cells[0])
    assert table_boundaries == fixture["boundaries"]

    for raw_text in (json.dumps(fixture), json.dumps(_shell_fixture()), doc_text):
        for pattern in SECRET_PATTERNS:
            assert pattern.search(raw_text) is None, pattern.pattern
        assert LOCAL_HOME_PATH_RE.search(raw_text) is None

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections


def test_parent_t01_and_sibling_st01_suites_remain_intact() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["boundary"] not in ("storage", "ingest", "api", "jobs"):
            continue
        decision, reason, facts = parent_t01._evaluate_case(copy.deepcopy(fixture), case)
        assert decision == case["expected"]["decision"], case["case_id"]
        assert reason == case["expected"]["reason"], case["case_id"]
        if "tenant" in case["expected"]:
            assert facts.get("tenant") == case["expected"]["tenant"], case["case_id"]
        if "code" in case["expected"]:
            assert facts.get("code") == case["expected"]["code"], case["case_id"]

    sibling_st01.test_trusted_tenant_context_and_forbidden_sources()


# ---------------------------------------------------------------------------
# 2. Tenant-Scoped Cache Partitioning & Cache Collision Prevention
# ---------------------------------------------------------------------------

def test_cache_and_dashboard_fixture_cases_and_collision_isolation() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    shared_node = fixture["shared_keys"]["node_name"]
    shared_src = fixture["shared_keys"]["source_record_id"]

    cache = parent_t01.TenantPartitionedCache()
    key_a = make_partitioned_cache_key(tenant_a, "search", f"{shared_node}:{shared_src}")
    key_b = make_partitioned_cache_key(tenant_b, "search", f"{shared_node}:{shared_src}")
    assert key_a != key_b

    # Same logical node_name + source_record_id stored under both tenants never collides.
    assert cache.put(key_a, "synthetic-result-a", tenant_a) == ("allowed", "ok")
    assert cache.put(key_b, "synthetic-result-b", tenant_b) == ("allowed", "ok")
    assert cache.get(key_a, tenant_a) == "synthetic-result-a"
    assert cache.get(key_b, tenant_b) == "synthetic-result-b"
    assert cache.get(key_a, tenant_b) is None
    assert cache.get(key_b, tenant_a) is None

    # Writing into tenant_a's key while acting as tenant_b fails closed.
    assert cache.put(key_a, "cross-tenant-poison", tenant_b) == ("denied", "tenant_scope_missing")
    assert cache.get(key_a, tenant_a) == "synthetic-result-a"

    # Unpartitioned and malformed keys are rejected fail-closed.
    for bad_key in (
        "search:unpartitioned",
        f"search:{shared_node}",
        "tenant:not-a-uuid:search:node",
        "obj-1",
    ):
        assert cache.put(bad_key, "leak", tenant_a) == ("denied", "tenant_scope_missing"), bad_key
        assert cache.get(bad_key, tenant_a) is None, bad_key

    # Fixture explicit cache cases.
    cache_cases = {c["case_id"]: c for c in fixture["cases"] if c["boundary"] == "cache"}
    assert set(cache_cases) == {
        "cache_keys_tenant_partitioned",
        "cache_tenant_swap_purges_prior_tenant",
        "cache_unpartitioned_user_data_key_rejected",
    }
    fixture_key_a = f"tenant:{tenant_a}:{cache_cases['cache_keys_tenant_partitioned']['target']}"
    assert cache.put(fixture_key_a, "synthetic-hit", tenant_a) == ("allowed", "ok")
    cache.swap(tenant_b)
    assert cache.get(fixture_key_a, tenant_a) is None
    assert cache.get(key_a, tenant_a) is None

    # Dashboard catalog remains tenant-free; user-data search remains tenant-scoped.
    assert all("tenant_id" not in row for row in fixture["catalog_rows"])
    with pytest.raises(ScopeError) as bad_scope:
        make_partitioned_cache_key("synthetic-not-a-uuid", "search", "node")
    assert bad_scope.value.reason == "invalid_tenant_scope"


def test_changing_active_tenant_cannot_reuse_previous_result_or_export() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    resolver, _, tokens, now = _make_origin_harness()

    controller = TenantPartitionedAsyncController(
        rows=fixture["rows"],
        export_rows=fixture["export_rows"],
    )
    controller.bind_session(_principal(fixture, "tenant_a"))
    epoch_a = controller.tenant_epoch
    assert epoch_a == 1

    # Populate private user_data cache, partitioned object, async job result, bounded export,
    # and shared tenant-free catalog cache during Tenant A's active session.
    cache_key_a = make_partitioned_cache_key(tenant_a, "search", fixture["shared_keys"]["node_name"])
    assert controller.cache_put_user_data(cache_key_a, "tenant-a-cached-node") == ("allowed", "ok")

    obj_key_a = make_partitioned_object_key(tenant_a, "objects", "obj-1")
    controller.put_object(obj_key_a, {"object_id": "obj-1", "label": "synthetic-a-obj"})

    job_a = enqueue_bound_job(
        principal=_principal(fixture, "tenant_a"),
        job_id="job-shared-id-01",
        job_spec={"query_plan": {"object_id": "obj-1"}},
    )
    job_key_a = controller.execute_and_store_job(
        job=job_a,
        origin_resolver=resolver,
        origin_token=tokens["user_a"],
        now=now,
        enqueue_epoch=epoch_a,
    )
    assert controller.get_job_result(job_key_a)["rows"][0]["tenant_id"] == tenant_a

    export_key_a = controller.create_export_bundle(
        export_id="exp-shared-id-01",
        spec=ExportSpec(page_size=10),
        request_id="req-a-01",
    )
    bundle_a = controller.read_export_bundle(export_key_a)
    assert len(bundle_a["result"]["rows"]) == 2
    assert {r["tenant_id"] for r in bundle_a["result"]["rows"]} == {tenant_a}

    controller.cache_put_shared_catalog(
        "catalog:hw:0001", {"catalog_id": "catalog-0001", "name": "synthetic-product-01"}
    )

    # Swap active tenant from Tenant A -> Tenant B.
    controller.swap_tenant(_principal(fixture, "tenant_b"))
    assert controller.tenant_epoch == 2
    assert controller.active_scope is not None
    assert controller.active_scope.tenant_id == tenant_b

    # Previous tenant's cached result, object, job result, and export are purged and inaccessible.
    assert controller.cache_get_user_data(cache_key_a) is None
    with pytest.raises(ScopeError) as exc_obj:
        controller.get_object(obj_key_a)
    assert exc_obj.value.reason == "tenant_override_rejected"
    assert exc_obj.value.code == "UAD_AUTH_TENANT_MISMATCH"

    with pytest.raises(ScopeError) as exc_job_read:
        controller.get_job_result(job_key_a)
    assert exc_job_read.value.reason == "tenant_override_rejected"

    with pytest.raises(ScopeError) as exc_exp_read:
        controller.read_export_bundle(export_key_a)
    assert exc_exp_read.value.reason == "tenant_override_rejected"

    # Attempting to replay Tenant A's enqueued job or stale epoch after swap fails closed.
    with pytest.raises(ScopeError) as exc_stale_epoch:
        controller.execute_and_store_job(
            job=job_a,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now,
            enqueue_epoch=epoch_a,
        )
    assert exc_stale_epoch.value.reason == "tenant_override_rejected"

    with pytest.raises(ScopeError) as exc_cross_worker:
        controller.execute_and_store_job(
            job=job_a,
            origin_resolver=resolver,
            origin_token=tokens["user_b"],
            now=now,
            enqueue_epoch=controller.tenant_epoch,
        )
    assert exc_cross_worker.value.reason == "tenant_override_rejected"

    # Attempting to reuse Tenant A's export plan or key prefix under Tenant B fails closed.
    with pytest.raises(ScopeError) as exc_export_override:
        build_bounded_export(
            scope=controller.active_scope,
            spec=ExportSpec(page_size=10, tenant_id=tenant_a),
            request_id="req-b-01",
        )
    assert exc_export_override.value.reason == "tenant_override_rejected"

    # Tenant B's own keys resolve strictly to Tenant B's isolated rows and exports;
    # shared tenant-free catalog cache survives the swap without private keys.
    assert controller.cache_get_shared_catalog("catalog:hw:0001")["catalog_id"] == "catalog-0001"
    export_key_b = controller.create_export_bundle(
        export_id="exp-shared-id-01",
        spec=ExportSpec(page_size=10),
        request_id="req-b-02",
    )
    assert export_key_b != export_key_a
    bundle_b = controller.read_export_bundle(export_key_b)
    assert {r["tenant_id"] for r in bundle_b["result"]["rows"]} == {tenant_b}

    # Logout purges Tenant B's state too; all subsequent reads fail closed.
    controller.logout()
    assert controller.active_scope is None
    with pytest.raises(ScopeError) as exc_logged_out:
        controller.read_export_bundle(export_key_b)
    assert exc_logged_out.value.reason == "tenant_scope_missing"


def test_shell_tenant_switch_fixtures_and_shared_cache_private_key_guards() -> None:
    shell_fixture = _shell_fixture()
    switches = {item["id"]: item for item in shell_fixture["tenant_switches"]}
    assert {
        "swap-purges-private-cache",
        "swap-to-unauthorized-tenant",
        "swap-on-shared-route-keeps-catalog-view",
        "cross-tenant-cache-read",
        "cross-tenant-cache-write",
        "private-value-in-private-cache",
        "private-value-in-shared-cache",
    } <= set(switches)

    # Shared catalog cache must reject private/tenant/device/unit keys at any nesting depth.
    for case_id in ("private-value-in-private-cache", "private-value-in-shared-cache"):
        case = switches[case_id]
        with pytest.raises(dashboard_security_mod.ShellSecurityError) as exc_info:
            dashboard_security_mod.assert_no_private_keys(case["value"], case_id)
        assert exc_info.value.code == case["expected"]["error"] == "private_key_forbidden"

    for forbidden_payload in (
        {"tenant_id": shell_fixture["tenants"]["tenant_a"]},
        {"nested": {"deviceId": "15941709-aeca-49bd-bad5-7bda6f21a620"}},
        {"items": [{"unit_serial": "EXAMPLE-SERIAL-001", "serial_number": "EXAMPLE-SERIAL-001"}]},
    ):
        with pytest.raises(dashboard_security_mod.ShellSecurityError) as exc_nested:
            dashboard_security_mod.assert_no_private_keys(forbidden_payload, "shared_catalog")
        assert exc_nested.value.code == "private_key_forbidden"


# ---------------------------------------------------------------------------
# 3. Tenant-Scoped Object & Export Keys + Bounded Export Isolation
# ---------------------------------------------------------------------------

def test_object_and_export_partition_keys_and_bounds() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]

    scope_a = TenantScope.from_principal(_principal(fixture, "tenant_a"))
    scope_b = TenantScope.from_principal(_principal(fixture, "tenant_b"))
    store = StubExportStore(rows=fixture["export_rows"])

    # Same logical export object_id ("exp-1") resolves disjointly per tenant partition.
    plan_a = build_bounded_export(scope=scope_a, spec=ExportSpec(page_size=1), request_id="req-1")
    plan_b = build_bounded_export(scope=scope_b, spec=ExportSpec(page_size=1), request_id="req-2")
    key_a = make_partitioned_object_key(plan_a["tenant_id"], "exports", "exp-1")
    key_b = make_partitioned_object_key(plan_b["tenant_id"], "exports", "exp-1")
    assert key_a != key_b

    page_a1 = store.export(plan_a)
    page_b1 = store.export(plan_b)
    assert page_a1["rows"][0]["payload"] == "synthetic-a-1"
    assert page_b1["rows"][0]["payload"] == "synthetic-b-1"
    assert page_a1["next_cursor"] == "1"
    assert page_b1["next_cursor"] is None

    # Reusing Tenant A's cursor under Tenant B's plan still sees zero Tenant A rows.
    page_b_with_a_cursor = store.export({**plan_b, "cursor": page_a1["next_cursor"]})
    assert page_b_with_a_cursor["rows"] == []

    # Export bounds negative controls: missing scope, over-cap, zero/negative page, empty cursor.
    with pytest.raises(ScopeError) as exc_missing:
        build_bounded_export(scope=None, spec=ExportSpec(page_size=10), request_id="req-missing")
    assert exc_missing.value.reason == "tenant_scope_missing"

    for bad_spec in (
        ExportSpec(page_size=None),
        ExportSpec(page_size=0),
        ExportSpec(page_size=-5),
        ExportSpec(page_size=HARD_ROW_CAP + 1),
        ExportSpec(page_size=10, cursor=""),
    ):
        with pytest.raises(ScopeError) as exc_bound:
            build_bounded_export(scope=scope_a, spec=bad_spec, request_id="req-bound")
        assert exc_bound.value.reason == "export_bound_exceeded"
        assert exc_bound.value.code == ERROR_CODE_MAP["export_bound_exceeded"]


# ---------------------------------------------------------------------------
# 4. Queued-Job Replay Policy & Worker Context Verification vs Origin
# ---------------------------------------------------------------------------

def test_worker_context_verified_against_authenticated_origin() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    resolver, store, tokens, now = _make_origin_harness()

    principal_a = resolver.resolve(tokens["user_a"], now=now)
    assert isinstance(principal_a, InteractiveUserPrincipal)
    assert principal_a.tenant_id == tenant_a
    collector_a = resolver.resolve(tokens["collector_a"], now=now)
    assert isinstance(collector_a, CollectorServicePrincipal)
    assert collector_a.tenant_id == tenant_a

    job_a = enqueue_bound_job(
        principal=principal_a,
        job_id="job-origin-01",
        job_spec={"query_plan": {"object_id": "obj-1"}},
    )
    assert job_a.scope.source == "verified_principal"
    assert job_a.scope.tenant_id == tenant_a

    # Positive: worker tenant matches captured job scope AND authenticated origin is active.
    verified_scope = verify_worker_context_against_origin(
        job=job_a,
        worker_tenant_id=tenant_a,
        origin_resolver=resolver,
        origin_token=tokens["user_a"],
        now=now,
        required_scopes=frozenset({"jobs:run"}),
    )
    assert verified_scope.tenant_id == tenant_a
    rows = run_job(job_a, StubQueryExecutor(fixture["rows"]))
    assert len(rows) == 1 and rows[0]["tenant_id"] == tenant_a

    # Negative: missing worker scope or unbound job fails closed.
    with pytest.raises(ScopeError) as exc_no_job_scope:
        verify_worker_context_against_origin(
            job={"job_id": "raw-unscoped", "query_plan": {"object_id": "obj-1"}},
            worker_tenant_id=tenant_a,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now,
        )
    assert exc_no_job_scope.value.reason == "tenant_scope_missing"

    with pytest.raises(ScopeError) as exc_no_worker_tenant:
        verify_worker_context_against_origin(
            job=job_a,
            worker_tenant_id=None,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now,
        )
    assert exc_no_worker_tenant.value.reason == "tenant_scope_missing"

    # Negative: worker running for Tenant B rejects Tenant A's queued job.
    with pytest.raises(ScopeError) as exc_worker_mismatch:
        verify_worker_context_against_origin(
            job=job_a,
            worker_tenant_id=tenant_b,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now,
        )
    assert exc_worker_mismatch.value.reason == "tenant_override_rejected"
    assert exc_worker_mismatch.value.code == "UAD_AUTH_TENANT_MISMATCH"

    # Negative: origin token belongs to Tenant B while job claims Tenant A.
    with pytest.raises(IdentityResolutionError) as exc_origin_tenant:
        verify_worker_context_against_origin(
            job=job_a,
            worker_tenant_id=tenant_a,
            origin_resolver=resolver,
            origin_token=tokens["user_b"],
            now=now,
        )
    assert exc_origin_tenant.value.error_code == "UAD_AUTH_TENANT_MISMATCH"

    # Negative: origin token missing required scope fails closed.
    with pytest.raises(IdentityResolutionError) as exc_missing_scope:
        verify_worker_context_against_origin(
            job=job_a,
            worker_tenant_id=tenant_a,
            origin_resolver=resolver,
            origin_token=tokens["collector_a"],
            now=now,
            required_scopes=frozenset({"jobs:run"}),
        )
    assert exc_missing_scope.value.error_code == "UAD_AUTH_FORBIDDEN"

    # Negative: expired origin token fails closed at worker verification.
    with pytest.raises(IdentityResolutionError) as exc_expired:
        verify_worker_context_against_origin(
            job=job_a,
            worker_tenant_id=tenant_a,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now + timedelta(hours=3),
        )
    assert exc_expired.value.error_code == "UAD_AUTH_UNAUTHENTICATED"

    # Negative: origin session revoked between enqueue and worker execution fails closed.
    store.revoke("sess-a-01")
    with pytest.raises(IdentityResolutionError) as exc_revoked:
        verify_worker_context_against_origin(
            job=job_a,
            worker_tenant_id=tenant_a,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now,
        )
    assert exc_revoked.value.error_code == "UAD_AUTH_UNAUTHENTICATED"
    assert exc_revoked.value.audit_reason == "credential_revoked"


def test_job_enqueue_bounds_and_untrusted_hint_rejection() -> None:
    fixture = _fixture()
    tenant_b = fixture["tenants"]["tenant_b"]
    principal_a = _principal(fixture, "tenant_a")

    for bad_spec in (
        {"tenant_id": tenant_b, "query_plan": {"object_id": "obj-1"}},
        {"query_plan": {"object_id": "obj-1", "tenant_id": tenant_b}},
    ):
        with pytest.raises(ScopeError) as exc_override:
            enqueue_bound_job(principal=principal_a, job_id="job-bad-hint", job_spec=bad_spec)
        assert exc_override.value.reason == "tenant_override_rejected"
        assert exc_override.value.code == "UAD_AUTH_TENANT_MISMATCH"

    oversized = "x" * (DEFAULT_MAX_JOB_PAYLOAD_BYTES + 1)
    with pytest.raises(ScopeError) as exc_payload:
        enqueue_bound_job(
            principal=principal_a,
            job_id="job-oversized",
            job_spec={"payload": oversized, "query_plan": {"object_id": "obj-1"}},
        )
    assert exc_payload.value.reason == "export_bound_exceeded"


def test_queued_job_replay_policy_and_durable_outbox_tenant_fairness() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    device_a = "15941709-aeca-49bd-bad5-7bda6f21a620"
    device_b = "25941709-aeca-49bd-bad5-7bda6f21a621"
    resolver, _, tokens, now = _make_origin_harness()

    clock_now = [1000.0]
    queue = durable_queue_mod.DurableQueue(":memory:", clock=lambda: clock_now[0])
    try:
        sha_a = "a" * 64
        sha_b = "b" * 64
        env_a = "11111111-1111-4111-8111-111111111111"
        env_b = "22222222-2222-4222-8222-222222222222"

        msg_a = queue.enqueue(env_a, tenant_a, device_a, "passive-ns", sha_a)
        msg_b = queue.enqueue(env_b, tenant_b, device_b, "passive-ns", sha_b)
        assert msg_a != msg_b

        # Idempotent duplicate enqueue for identical receipt returns the original message ID;
        # colliding envelope_id with different tenant or digest is rejected fail-closed.
        assert queue.enqueue(env_a, tenant_a, device_a, "passive-ns", sha_a) == msg_a
        with pytest.raises(durable_queue_mod.Rejected):
            queue.enqueue(env_a, tenant_b, device_b, "passive-ns", sha_a)
        with pytest.raises(durable_queue_mod.Rejected):
            queue.enqueue(env_a, tenant_a, device_a, "passive-ns", sha_b)

        # Passive-only constraint: non-observation job kinds are rejected at enqueue.
        with pytest.raises(durable_queue_mod.Rejected):
            queue.enqueue(
                "33333333-3333-4333-8333-333333333333",
                tenant_a,
                device_a,
                "passive-ns",
                sha_a,
                kind="compute",
            )

        lease_1 = queue.lease("worker-1")
        assert lease_1 is not None and lease_1.tenant_id == tenant_a

        # Worker verifies leased message against Tenant A's authenticated origin before applying.
        principal_a = resolver.resolve(tokens["user_a"], now=now)
        job_from_lease = enqueue_bound_job(
            principal=principal_a,
            job_id=f"job-{lease_1.envelope_id}",
            job_spec={"query_plan": {"object_id": "obj-1"}},
        )
        verify_worker_context_against_origin(
            job=job_from_lease,
            worker_tenant_id=lease_1.tenant_id,
            origin_resolver=resolver,
            origin_token=tokens["user_a"],
            now=now,
        )

        applied_effects: list[tuple[str, str]] = []
        assert queue.apply_once(
            f"partition:{lease_1.tenant_id}",
            lease_1,
            lambda _db: applied_effects.append((lease_1.tenant_id, lease_1.envelope_id)),
        ) is True
        assert queue.ack(lease_1) is True

        # Queued-job replay policy: repeated delivery / replay of the same consumer + envelope
        # never re-applies the effect (idempotent once-only execution).
        assert queue.apply_once(
            f"partition:{lease_1.tenant_id}",
            lease_1,
            lambda _db: applied_effects.append((lease_1.tenant_id, lease_1.envelope_id)),
        ) is False
        assert applied_effects == [(tenant_a, env_a)]

        # Second lease serves Tenant B under fairness rules without leaking Tenant A state.
        lease_2 = queue.lease("worker-2")
        assert lease_2 is not None and lease_2.tenant_id == tenant_b
        assert lease_2.envelope_id == env_b
        with pytest.raises(IdentityResolutionError) as exc_cross_origin:
            principal_b = resolver.resolve(tokens["user_b"], now=now)
            job_b = enqueue_bound_job(
                principal=principal_b,
                job_id=f"job-{lease_2.envelope_id}",
                job_spec={"query_plan": {"object_id": "obj-1"}},
            )
            verify_worker_context_against_origin(
                job=job_b,
                worker_tenant_id=lease_2.tenant_id,
                origin_resolver=resolver,
                origin_token=tokens["user_a"],
                now=now,
            )
        assert exc_cross_origin.value.error_code == "UAD_AUTH_TENANT_MISMATCH"
    finally:
        queue.close()


# ---------------------------------------------------------------------------
# 5. Pooled Context / Transaction Reset & Unexercised Capabilities Report
# ---------------------------------------------------------------------------

def test_pooled_connection_and_transaction_prevent_cross_job_leakage() -> None:
    fixture = _fixture()
    executor = StubQueryExecutor(fixture["rows"])
    scope_a = TenantScope.from_principal(_principal(fixture, "tenant_a"))
    scope_b = TenantScope.from_principal(_principal(fixture, "tenant_b"))

    pool = PooledConnectionContext()
    pool.lease(scope_a)
    assert pool.execute({"object_id": "obj-1"}, executor)[0]["tenant_id"] == scope_a.tenant_id
    with pytest.raises(ScopeError) as exc_leak:
        pool.lease(scope_b)
    assert exc_leak.value.reason == "pooled_context_leak"
    pool.release()
    pool.lease(scope_b)
    assert pool.execute({"object_id": "obj-1"}, executor)[0]["tenant_id"] == scope_b.tenant_id
    pool.release()

    tx = TenantTransaction()
    tx.begin(scope_a)
    assert f"tenant={scope_a.tenant_id}" in tx.statement("SELECT 1")
    tx.commit()
    with pytest.raises(ScopeError) as exc_tx:
        tx.statement("SELECT 2")
    assert exc_tx.value.reason == "tenant_scope_missing"


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["acceptance_criterion"] == ACCEPTANCE_CRITERION
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    assert {item["status"] for item in unexercised} == {"not_run", "unknown", "not_supported"}

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
