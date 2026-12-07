"""Fleet synchronization engine and recorded contract replay harness (UAD-E09-WP18-T01).

Stdlib only (Python 3.12+). Executes zero live network, socket, host-scan,
privilege-elevation, or subprocess operations. Every interaction uses an
injected mock REST transport and recorded osquery evidence:

1. Enforce Phase 1 passive-inventory gate, tenant approval, HTTPS/TLS, operator
   DNS, read-only Observer identity, and version/edition/OS/permission gates.
2. Execute tenant-scoped checkpointed pagination in ``snapshot``,
   ``incremental``, and ``recorded-osquery`` modes.
3. Stage and sanitize observed records BEFORE advancing any checkpoint; protect
   active reads during partial, crashed, or aborted syncs; apply explicit
   removals only (lost access or implicit absence never prunes inventory).
4. Emit valid ``schemas/observations/observation-envelope/envelope.schema.json``
   (``2.0.0``) envelopes inside ``user_data`` with tenant-isolated sanitized
   ``raw_ref`` pointers while keeping ``software_catalog`` and
   ``hardware_catalog`` separated.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Protocol
from urllib.parse import urlencode
import uuid


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[2]

policy = _load_sibling(
    "e09_wp18_fleet_synchronization_policy",
    _HERE / "e09_wp18_fleet_synchronization_policy.py",
)
wp03_policy = policy.wp03_policy
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    _ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

SCHEMA_VERSION = policy.SCHEMA_VERSION
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

REQUIRED_TAGS = frozenset(
    {
        "snapshot-sync",
        "incremental-sync",
        "crash-after-staged-page",
        "reordered-pages",
        "scope-revoked-mid-snapshot",
        "explicit-removals-only",
        "partial-sync-read-protection",
        "tenant-isolation",
        "phase1-gate",
        "capability-gates",
        "duplicate-cursor",
        "recorded-osquery",
        "redacted-tokens",
    }
)

ALLOWED_TAGS = REQUIRED_TAGS | frozenset(
    {
        "stage-before-checkpoint",
        "edition-gate",
        "os-gate",
        "version-gate",
        "prohibited-write",
        "redirect-rejected",
        "software-catalog",
        "empty-snapshot",
        "missing-observed-at",
    }
)

TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "synthetic",
        "description",
        "fleet",
        "license",
        "sync_boundary",
        "capabilities",
        "cases",
    }
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "config", "credentials", "runs", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"initial_state", "notes"})
RUN_REQUIRED_FIELDS = frozenset(
    {"run_id", "mode", "operations", "responses", "expected_run"}
)
RUN_OPTIONAL_FIELDS = frozenset(
    {
        "resume",
        "allow_page_replay",
        "crash_point",
        "crash_after_page_index",
        "page_delivery_order",
        "recorded_osquery",
        "explicit_removals",
        "caller_tenant_id",
        "initial_checkpoint_cursor",
        "notes",
    }
)
EXPECTED_RUN_FIELDS = frozenset(
    {
        "disposition",
        "error_type",
        "active_generation",
        "active_record_ids",
        "staged_record_count",
        "committed_checkpoint_cursor",
        "resume_checkpoint_cursor",
        "pages_consumed",
        "pruned_count",
        "duplicate_count",
        "existing_inventory_preserved",
        "read_protected",
    }
)
EXPECTED_CASE_FIELDS = frozenset(
    {
        "final_disposition",
        "final_active_generation",
        "final_active_record_ids",
        "final_software_record_ids",
        "final_committed_checkpoint_cursor",
        "total_pruned_count",
        "duplicate_count",
        "existing_inventory_preserved",
        "read_protected_during_partial_sync",
        "envelope_count",
        "creates_catalog_writes",
    }
)


class SyncFixtureError(ValueError):
    """Raised when fleet-synchronization.json or the sync contract fails validation."""


class RestTransport(Protocol):
    """Injected mock REST transport; never performs socket or live network I/O."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        ...


class MockRestTransport:
    """Deterministic FIFO mock REST transport backed by scripted fixture queues."""

    def __init__(self, responses: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        self._queues: dict[str, list[dict[str, Any]]] = {
            str(key): [copy.deepcopy(dict(item)) for item in items]
            for key, items in responses.items()
        }
        self.requests: list[str] = []

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        del headers, timeout
        key = f"{method.upper()} {url}"
        self.requests.append(key)
        queue = self._queues.get(key)
        if not queue:
            return {"status": 404, "body": {"message": f"no mock response for {key}"}}
        return queue.pop(0)


class SanitizedPayloadStore:
    """Tenant-isolated in-memory store holding sanitized ``raw_ref`` payload bytes."""

    def __init__(self) -> None:
        self._artifacts: dict[tuple[str, str], bytes] = {}

    def put(
        self,
        *,
        tenant_id: str,
        source_id: str,
        payload: Mapping[str, Any],
        secrets: Sequence[str] = (),
    ) -> dict[str, Any]:
        redacted: set[str] = set()
        cleaned = policy.sanitize_value(dict(payload), secrets=secrets, redacted_out=redacted)
        raw_bytes = json.dumps(
            cleaned,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        digest_hex = hashlib.sha256(raw_bytes).hexdigest()
        digest = f"sha256:{digest_hex}"
        self._artifacts[(tenant_id, digest)] = raw_bytes
        return {
            "digest": digest,
            "size_bytes": len(raw_bytes),
            "media_type": "application/json",
            "location": f"raw-store://user-data/fleet/{tenant_id}/{source_id}/{digest_hex}.json",
        }

    def get(self, *, tenant_id: str, digest: str) -> bytes:
        key = (tenant_id, digest)
        if key not in self._artifacts:
            raise policy.TenantIsolationError(
                f"sanitized payload {digest} not accessible for tenant {tenant_id}",
                disposition=policy.REJECTED_TENANT_MISMATCH,
            )
        return self._artifacts[key]


@dataclass
class StagedSyncRun:
    """Uncommitted staging buffer held separately from active inventory reads."""

    run_id: str
    mode: str
    base_generation: int
    staged_pages: dict[str, int] = field(default_factory=dict)
    staged_user_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    staged_software_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    staged_removals: dict[str, dict[str, Any]] = field(default_factory=dict)
    resume_checkpoint: dict[str, Any] | None = None
    status: str = "staging"
    deduped_replay_count: int = 0
    highest_sequence: int = -1
    highest_sequence_cursor: str | None = None


@dataclass
class TenantScopeState:
    """Isolated synchronization state for a single (tenant_id, fleet_instance_id, sync_scope)."""

    tenant_id: str
    fleet_instance_id: str
    sync_scope: str
    active_generation: int = 0
    active_user_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    active_software_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    committed_checkpoint: dict[str, Any] | None = None
    staged_run: StagedSyncRun | None = None
    audit_log: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class ActiveInventoryView:
    """Read-only snapshot returned by ``read_active_inventory`` (never sees staging)."""

    tenant_id: str
    fleet_instance_id: str
    sync_scope: str
    active_generation: int
    committed_checkpoint: dict[str, Any] | None
    user_records: tuple[dict[str, Any], ...]
    software_records: tuple[dict[str, Any], ...]
    has_uncommitted_staging: bool


@dataclass(frozen=True)
class SyncRunResult:
    """Outcome of a single Fleet synchronization run."""

    run_id: str
    mode: str
    disposition: str
    error_type: str
    retryable: bool
    server_version: str | None
    edition: str | None
    active_generation: int
    active_record_ids: tuple[str, ...]
    active_software_ids: tuple[str, ...]
    staged_record_count: int
    committed_checkpoint: dict[str, Any] | None
    resume_checkpoint: dict[str, Any] | None
    pages_consumed: tuple[str, ...]
    requests_made: tuple[str, ...]
    pruned_count: int
    duplicate_count: int
    deduped_replay_count: int
    existing_inventory_preserved: bool
    read_protected: bool
    redacted_fields: tuple[str, ...]
    envelopes: tuple[dict[str, Any], ...]
    hardware_catalog_writes: tuple[dict[str, Any], ...]
    software_catalog_writes: tuple[dict[str, Any], ...]
    creates_catalog_writes: bool
    health_event: dict[str, Any]
    detail: str


@dataclass(frozen=True)
class SyncCaseResult:
    """Aggregated outcome across all runs of a fixture case."""

    case_id: str
    final_disposition: str
    final_active_generation: int
    final_active_record_ids: tuple[str, ...]
    final_software_record_ids: tuple[str, ...]
    final_committed_checkpoint_cursor: str | None
    total_pruned_count: int
    duplicate_count: int
    existing_inventory_preserved: bool
    read_protected_during_partial_sync: bool
    envelopes: tuple[dict[str, Any], ...]
    creates_catalog_writes: bool
    run_results: tuple[SyncRunResult, ...]


class FleetSyncStore:
    """Tenant-isolated store managing active views, staging buffers, and checkpoints."""

    def __init__(self) -> None:
        self._states: dict[tuple[str, str, str], TenantScopeState] = {}

    def seed_state(
        self,
        *,
        tenant_id: str,
        fleet_instance_id: str,
        sync_scope: str,
        active_generation: int,
        active_records: Sequence[Mapping[str, Any]],
        committed_checkpoint: Mapping[str, Any] | None,
    ) -> TenantScopeState:
        state = TenantScopeState(
            tenant_id=tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
            active_generation=active_generation,
            committed_checkpoint=copy.deepcopy(dict(committed_checkpoint))
            if committed_checkpoint is not None
            else None,
        )
        for rec in active_records:
            clean = policy.sanitize_value(dict(rec))
            rid = str(clean["source_record_id"])
            target = clean.get("collection_target", policy.USER_DATA_COLLECTION)
            if target == policy.SOFTWARE_CATALOG_COLLECTION:
                state.active_software_records[rid] = clean
            else:
                state.active_user_records[rid] = clean
        self._states[(tenant_id, fleet_instance_id, sync_scope)] = state
        return state

    def get_or_create(
        self,
        *,
        tenant_id: str,
        fleet_instance_id: str,
        sync_scope: str,
    ) -> TenantScopeState:
        key = (tenant_id, fleet_instance_id, sync_scope)
        if key not in self._states:
            self._states[key] = TenantScopeState(
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                sync_scope=sync_scope,
            )
        return self._states[key]

    def read_active_inventory(
        self,
        tenant_id: str,
        *,
        fleet_instance_id: str = "fleet-primary",
        sync_scope: str = "default",
        caller_tenant_id: str | None = None,
    ) -> ActiveInventoryView:
        """Return only committed active records, isolated from partial staging buffers."""
        if caller_tenant_id is not None and caller_tenant_id != tenant_id:
            raise policy.TenantIsolationError(
                "cross-tenant read_active_inventory denied",
                disposition=policy.REJECTED_TENANT_MISMATCH,
            )
        state = self.get_or_create(
            tenant_id=tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
        )
        user_recs = tuple(
            copy.deepcopy(state.active_user_records[k])
            for k in sorted(state.active_user_records)
        )
        sw_recs = tuple(
            copy.deepcopy(state.active_software_records[k])
            for k in sorted(state.active_software_records)
        )
        return ActiveInventoryView(
            tenant_id=tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
            active_generation=state.active_generation,
            committed_checkpoint=copy.deepcopy(state.committed_checkpoint),
            user_records=user_recs,
            software_records=sw_recs,
            has_uncommitted_staging=state.staged_run is not None,
        )


def _deterministic_uuid(seed: str) -> str:
    return str(uuid.UUID(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]))


def _canonical_url(path: str, query: Mapping[str, Any] | None) -> str:
    if not query:
        return path
    items = [(str(k), str(v)) for k, v in sorted(query.items()) if v is not None]
    if not items:
        return path
    return f"{path}?{urlencode(items)}"


def _record_freshness(record: Mapping[str, Any]) -> tuple[str, int, int]:
    """Ordering tuple (observed_at_or_empty, revision, page_sequence) for deterministic dedup."""
    observed = record.get("observed_at") or ""
    revision = record.get("source_revision")
    rev_int = revision if isinstance(revision, int) and not isinstance(revision, bool) else 0
    seq = record.get("page_sequence")
    seq_int = seq if isinstance(seq, int) and not isinstance(seq, bool) else 0
    return (str(observed), rev_int, seq_int)


def _merge_staged_record(
    bucket: dict[str, dict[str, Any]],
    record: dict[str, Any],
) -> bool:
    """Merge record into staging bucket by source_record_id; return True if deduplicated."""
    rid = str(record["source_record_id"])
    existing = bucket.get(rid)
    if existing is None:
        bucket[rid] = record
        return False
    if _record_freshness(record) >= _record_freshness(existing):
        bucket[rid] = record
    return True


def _build_user_envelope(
    *,
    config: Mapping[str, Any],
    record: Mapping[str, Any],
    payload_store: SanitizedPayloadStore,
    secrets: Sequence[str],
) -> dict[str, Any]:
    tenant_id = str(config["tenant_id"])
    source_id = str(config["source_id"])
    source_record_id = str(record["source_record_id"])
    device_id = str(
        record.get("device_id")
        or _deterministic_uuid(f"device:{tenant_id}:{source_record_id}")
    )
    observed_at = record.get("observed_at")
    if observed_at is not None:
        normalized_obs = policy.normalize_rfc3339_utc(observed_at)
        observed_at = normalized_obs
        clock = {"origin": "source_record", "quality": "synchronized", "skew_ms": 0}
        quality_reasons = list(record.get("quality_reasons", []))
        quality_state = "observed"
    else:
        clock = {"origin": "none", "quality": "missing", "skew_ms": None}
        quality_reasons = sorted(set(record.get("quality_reasons", [])) | {"missing_observed_at"})
        quality_state = "partial"

    raw_ref = payload_store.put(
        tenant_id=tenant_id,
        source_id=source_id,
        payload=record,
        secrets=secrets,
    )
    obs_seed = f"{tenant_id}:{source_id}:{source_record_id}:{observed_at}:{record.get('sync_generation', 0)}"
    env: dict[str, Any] = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "observation_id": _deterministic_uuid(obs_seed),
        "idempotency_key": envelope_contract.idempotency_key(
            tenant_id, source_id, source_record_id
        ),
        "source_id": source_id,
        "source_record_id": source_record_id,
        "observed_at": observed_at,
        "ingested_at": policy.normalize_rfc3339_utc(config["ingested_at"]),
        "clock": clock,
        "collector_version": policy.COLLECTOR_VERSION,
        "schema_version": policy.ENVELOPE_SCHEMA_VERSION,
        "consent": {
            "purpose": str(config["consent_purpose"]),
            "consent_event_id": str(config["consent_event_id"]),
        },
        "payload_schema": {
            "id": str(record.get("payload_schema_id", "uad.payload.fleet_host_sync")),
            "version": "1.0.0",
        },
        "raw_ref": raw_ref,
        "normalized_value": copy.deepcopy(dict(record.get("normalized_value", record))),
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": quality_reasons,
        },
    }
    schema_errs = envelope_contract.schema_errors(env)
    semantic_errs = envelope_contract.semantic_errors(env)
    if schema_errs or semantic_errs:
        raise SyncFixtureError(
            f"generated invalid observation envelope for {source_record_id}: {schema_errs + semantic_errs}"
        )
    return env


def _normalize_host_record(
    raw_host: Mapping[str, Any],
    *,
    tenant_id: str,
    fleet_instance_id: str,
    page_sequence: int,
    secrets: Sequence[str],
    redacted_out: set[str],
) -> dict[str, Any]:
    cleaned = policy.sanitize_value(dict(raw_host), secrets=secrets, redacted_out=redacted_out)
    host_id = cleaned.get("id")
    if not isinstance(host_id, int) or isinstance(host_id, bool):
        raise wp03_policy.UpstreamCompatibilityError(
            "host record missing integer id",
            disposition=policy.REJECTED_INCOMPATIBLE_FIELD,
        )
    source_record_id = f"fleet:host:{host_id}"
    raw_obs = cleaned.get("seen_time") or cleaned.get("detail_updated_at")
    observed_at = policy.normalize_rfc3339_utc(raw_obs) if raw_obs is not None else None
    source_revision = cleaned.get("revision")
    if not isinstance(source_revision, int) or isinstance(source_revision, bool):
        source_revision = 0
    return {
        "collection_target": policy.USER_DATA_COLLECTION,
        "tenant_id": tenant_id,
        "fleet_instance_id": fleet_instance_id,
        "source_record_id": source_record_id,
        "host_id": host_id,
        "host_uuid": cleaned.get("uuid"),
        "platform": cleaned.get("platform"),
        "os_version": cleaned.get("os_version"),
        "osquery_version": cleaned.get("osquery_version"),
        "status": cleaned.get("status"),
        "team_id": cleaned.get("team_id"),
        "observed_at": observed_at,
        "observed_at_known": observed_at is not None,
        "source_revision": source_revision,
        "page_sequence": page_sequence,
        "normalized_value": {
            "host_id": host_id,
            "platform": cleaned.get("platform"),
            "os_version": cleaned.get("os_version"),
            "osquery_version": cleaned.get("osquery_version"),
            "status": cleaned.get("status"),
            "team_id": cleaned.get("team_id"),
            "fleet_instance_id": fleet_instance_id,
        },
        "payload_schema_id": "uad.payload.fleet_host_sync",
    }


def _normalize_software_record(
    raw_sw: Mapping[str, Any],
    *,
    tenant_id: str,
    fleet_instance_id: str,
    page_sequence: int,
    secrets: Sequence[str],
    redacted_out: set[str],
) -> dict[str, Any]:
    cleaned = policy.sanitize_value(dict(raw_sw), secrets=secrets, redacted_out=redacted_out)
    sw_id = cleaned.get("id")
    name = cleaned.get("name")
    version = cleaned.get("version")
    if not isinstance(name, str) or not name or not isinstance(version, str):
        raise wp03_policy.UpstreamCompatibilityError(
            "software record missing required name/version",
            disposition=policy.REJECTED_INCOMPATIBLE_FIELD,
        )
    ident = sw_id if sw_id is not None else f"{name}:{version}"
    source_record_id = f"fleet:software:{ident}"
    return {
        "collection_target": policy.SOFTWARE_CATALOG_COLLECTION,
        "tenant_id": tenant_id,
        "fleet_instance_id": fleet_instance_id,
        "source_record_id": source_record_id,
        "name": name,
        "version": version,
        "source": cleaned.get("source"),
        "generated_cpe": cleaned.get("generated_cpe"),
        "hosts_count": cleaned.get("hosts_count"),
        "observed_at": None,
        "source_revision": 0,
        "page_sequence": page_sequence,
    }


def _check_response_or_raise(
    resp: Mapping[str, Any],
    *,
    url: str,
    config: Mapping[str, Any],
    had_staged_data: bool,
    secrets: Sequence[str],
) -> tuple[bool, int | None]:
    """Return (should_retry, retry_after) or raise typed error on fatal/revoked response."""
    fault = resp.get("fault")
    if fault == "tls_error":
        raise wp03_policy.TlsVerificationError("TLS verification failed", operation=f"GET {url}")
    if fault == "redirect" or resp.get("status") in policy.REDIRECT_STATUS_CODES:
        raise wp03_policy.RedirectProhibitedError(
            f"redirect prohibited for {url}",
            status_code=resp.get("status") if isinstance(resp.get("status"), int) else None,
            operation=f"GET {url}",
        )
    if fault == "timeout":
        return (True, 1)

    status = resp.get("status")
    if status == 429:
        headers = resp.get("headers") if isinstance(resp.get("headers"), Mapping) else {}
        retry_after = headers.get("retry-after", 1)
        if not isinstance(retry_after, int) or retry_after > policy.DEFAULT_RETRY_AFTER_CAP_SECONDS:
            raise wp03_policy.RateLimitError("retry-after exceeded cap", status_code=429, operation=f"GET {url}")
        return (True, retry_after)
    if isinstance(status, int) and 500 <= status <= 599:
        return (True, 1)
    if status == 401:
        if had_staged_data:
            raise policy.ScopeRevokedError(
                "access revoked mid-sync (HTTP 401)",
                status_code=401,
                operation=f"GET {url}",
            )
        raise wp03_policy.AuthError("HTTP 401 unauthorized", status_code=401, operation=f"GET {url}")
    if status == 403:
        if had_staged_data:
            raise policy.ScopeRevokedError(
                "permission/scope revoked mid-sync (HTTP 403)",
                status_code=403,
                operation=f"GET {url}",
            )
        raise wp03_policy.ForbiddenError("HTTP 403 forbidden", status_code=403, operation=f"GET {url}")
    if status == 402:
        raise wp03_policy.EditionGatedError("Fleet Premium required (HTTP 402)", status_code=402, operation=f"GET {url}")
    if status != 200 or not isinstance(resp.get("body"), Mapping):
        raise wp03_policy.FleetApiError(
            f"unexpected HTTP status {status!r} on {url}",
            disposition=policy.REJECTED_UNEXPECTED_RESULT,
            status_code=status if isinstance(status, int) else None,
            operation=f"GET {url}",
        )

    body = resp["body"]
    meta = body.get("meta") if isinstance(body.get("meta"), Mapping) else {}
    if meta.get("scope_revoked") is True:
        raise policy.ScopeRevokedError(
            "upstream signaled scope revocation mid-sync",
            operation=f"GET {url}",
        )
    resp_tenant = meta.get("tenant_id")
    if resp_tenant is not None and resp_tenant != config.get("tenant_id"):
        if had_staged_data:
            raise policy.ScopeRevokedError(
                "tenant scope changed/revoked mid-sync",
                operation=f"GET {url}",
            )
        raise policy.TenantIsolationError(
            "tenant_id mismatch in response metadata",
            operation=f"GET {url}",
        )
    resp_org = meta.get("org_id")
    if resp_org is not None and resp_org != config.get("org_id"):
        if had_staged_data:
            raise policy.ScopeRevokedError(
                "org scope changed/revoked mid-sync",
                operation=f"GET {url}",
            )
        raise wp03_policy.ScopeMismatchError(
            "org_id mismatch in response metadata",
            operation=f"GET {url}",
        )
    del secrets
    return (False, None)


def _execute_rest_operation(
    *,
    transport: RestTransport,
    method: str,
    path: str,
    base_query: Mapping[str, Any],
    paginate: bool,
    config: Mapping[str, Any],
    headers: Mapping[str, str],
    edition: str,
    staged_run: StagedSyncRun,
    run_spec: Mapping[str, Any],
    secrets: Sequence[str],
    requests_made: list[str],
    pages_consumed: list[str],
    redacted_out: set[str],
    default_incremental_cursor: str | None = None,
) -> None:
    tenant_id = str(config["tenant_id"])
    fleet_instance_id = str(config.get("fleet_instance_id", "fleet-primary"))
    host_os = str(config.get("host_os", "linux"))
    max_pages = int(config.get("max_pages", policy.DEFAULT_MAX_PAGES))
    max_retries = int(config.get("max_retries", policy.DEFAULT_MAX_RETRIES))
    max_records = int(config.get("max_records", policy.DEFAULT_MAX_RECORDS))
    allowed_teams = config.get("allowed_team_ids")

    spec = policy.validate_operation_capability(
        method=method,
        path=path,
        query=base_query,
        edition=edition,
        host_os=host_os,
    )
    if allowed_teams is not None and "team_id" in base_query and base_query["team_id"] is not None:
        if base_query["team_id"] not in allowed_teams:
            raise wp03_policy.ScopeMismatchError(
                "requested team_id is outside allowed_team_ids",
                operation=f"{method.upper()} {path}",
            )

    query = dict(base_query)
    if staged_run.resume_checkpoint and paginate:
        resume_cursor = staged_run.resume_checkpoint.get("cursor")
        resume_page = staged_run.resume_checkpoint.get("page")
        if resume_cursor is not None:
            query["after"] = resume_cursor
            query.pop("page", None)
        elif resume_page is not None:
            query["page"] = resume_page
    elif (
        staged_run.mode == "incremental"
        and paginate
        and "after" not in query
        and "page" not in query
        and (run_spec.get("initial_checkpoint_cursor") or default_incremental_cursor)
    ):
        query["after"] = run_spec.get("initial_checkpoint_cursor") or default_incremental_cursor

    seen_cursors: set[str] = set()
    if staged_run.resume_checkpoint and staged_run.resume_checkpoint.get("seen_cursors"):
        seen_cursors.update(staged_run.resume_checkpoint["seen_cursors"])

    allow_replay = bool(run_spec.get("allow_page_replay", False))
    crash_point = run_spec.get("crash_point")
    crash_after_page_index = run_spec.get("crash_after_page_index")
    delivery_order = run_spec.get("page_delivery_order")

    fetched_pages: list[tuple[str, int, dict[str, Any]]] = []
    page_counter = len(staged_run.staged_pages)

    while True:
        if len(pages_consumed) >= max_pages:
            raise wp03_policy.PrewireBoundaryError(
                f"pagination exceeded max_pages={max_pages}",
                disposition=policy.REJECTED_INVALID_REQUEST,
            )
        url = _canonical_url(path, query)
        if url in staged_run.staged_pages and not allow_replay:
            raise wp03_policy.CursorLoopError(
                f"duplicate page fetch prevented for {url}",
                operation=f"GET {url}",
            )

        attempt = 0
        while True:
            requests_made.append(f"GET {url}")
            resp = transport.request("GET", url, headers, policy.DEFAULT_TIMEOUT_SECONDS)
            had_staged = bool(
                staged_run.staged_user_records
                or staged_run.staged_software_records
                or staged_run.staged_pages
            )
            should_retry, _ = _check_response_or_raise(
                resp,
                url=url,
                config=config,
                had_staged_data=had_staged,
                secrets=secrets,
            )
            if not should_retry:
                break
            attempt += 1
            if attempt > max_retries:
                if resp.get("status") == 429:
                    raise wp03_policy.RateLimitError(
                        "rate limit retries exhausted",
                        status_code=429,
                        operation=f"GET {url}",
                    )
                raise wp03_policy.UpstreamTransientError(
                    "upstream transient retries exhausted",
                    status_code=resp.get("status") if isinstance(resp.get("status"), int) else None,
                    operation=f"GET {url}",
                )

        body = dict(resp["body"])
        pages_consumed.append(f"GET {url}")
        meta = body.get("meta") if isinstance(body.get("meta"), Mapping) else {}
        raw_seq = meta.get("page_sequence")
        seq = raw_seq if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else page_counter
        page_counter += 1
        fetched_pages.append((f"GET {url}", seq, body))

        if not paginate:
            break

        next_cursor = meta.get("next_cursor")
        has_next = bool(meta.get("has_next_results"))
        if next_cursor is not None:
            cursor_str = str(next_cursor)
            if cursor_str == query.get("after") or cursor_str in seen_cursors:
                raise wp03_policy.CursorLoopError(
                    f"duplicate or non-advancing cursor {cursor_str!r}",
                    operation=f"GET {url}",
                )
            seen_cursors.add(cursor_str)
            query["after"] = cursor_str
            query.pop("page", None)
        elif has_next:
            current_page = int(query.get("page", 0))
            query["page"] = current_page + 1
        else:
            break

        # When not reordering in-memory batches, stage immediately per page so mid-sync
        # crash/revocation happens right after staging that page.
        if delivery_order is None:
            _stage_single_page(
                page_key=fetched_pages[-1][0],
                page_sequence=fetched_pages[-1][1],
                body=fetched_pages[-1][2],
                spec=spec,
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                allowed_teams=allowed_teams,
                max_records=max_records,
                staged_run=staged_run,
                seen_cursors=seen_cursors,
                next_cursor=query.get("after"),
                next_page=query.get("page"),
                secrets=secrets,
                redacted_out=redacted_out,
                crash_point=crash_point,
                crash_after_page_index=crash_after_page_index,
                allow_replay=allow_replay,
            )

    if delivery_order is None:
        # Stage the final page if not already staged inside the loop (e.g. non-paginate or last page).
        last_key, last_seq, last_body = fetched_pages[-1]
        if last_key not in staged_run.staged_pages or allow_replay:
            last_meta = last_body.get("meta") if isinstance(last_body.get("meta"), Mapping) else {}
            _stage_single_page(
                page_key=last_key,
                page_sequence=last_seq,
                body=last_body,
                spec=spec,
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                allowed_teams=allowed_teams,
                max_records=max_records,
                staged_run=staged_run,
                seen_cursors=seen_cursors,
                next_cursor=last_meta.get("next_cursor") or last_meta.get("watermark_cursor"),
                next_page=None,
                secrets=secrets,
                redacted_out=redacted_out,
                crash_point=crash_point,
                crash_after_page_index=crash_after_page_index,
                allow_replay=allow_replay,
            )
    else:
        if len(delivery_order) != len(fetched_pages) and set(delivery_order) != set(range(len(fetched_pages))):
            raise SyncFixtureError("page_delivery_order indices must cover fetched pages")
        for idx in delivery_order:
            pkey, pseq, pbody = fetched_pages[idx]
            pmeta = pbody.get("meta") if isinstance(pbody.get("meta"), Mapping) else {}
            _stage_single_page(
                page_key=pkey,
                page_sequence=pseq,
                body=pbody,
                spec=spec,
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                allowed_teams=allowed_teams,
                max_records=max_records,
                staged_run=staged_run,
                seen_cursors=seen_cursors,
                next_cursor=pmeta.get("watermark_cursor") or pmeta.get("next_cursor"),
                next_page=None,
                secrets=secrets,
                redacted_out=redacted_out,
                crash_point=crash_point,
                crash_after_page_index=crash_after_page_index,
                allow_replay=allow_replay,
            )


def _stage_single_page(
    *,
    page_key: str,
    page_sequence: int,
    body: Mapping[str, Any],
    spec: policy.SyncCapabilitySpec,
    tenant_id: str,
    fleet_instance_id: str,
    allowed_teams: Sequence[int] | None,
    max_records: int,
    staged_run: StagedSyncRun,
    seen_cursors: set[str],
    next_cursor: Any,
    next_page: Any,
    secrets: Sequence[str],
    redacted_out: set[str],
    crash_point: str | None,
    crash_after_page_index: int | None,
    allow_replay: bool,
) -> None:
    if page_key in staged_run.staged_pages and not allow_replay:
        raise wp03_policy.CursorLoopError(
            f"page {page_key!r} already staged",
            operation=page_key,
        )

    if spec.collection_target == policy.SOFTWARE_CATALOG_COLLECTION:
        raw_items = body.get("software", [])
        if not isinstance(raw_items, list):
            raise wp03_policy.UpstreamCompatibilityError("software field must be a list")
        for item in raw_items:
            norm = _normalize_software_record(
                item,
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                page_sequence=page_sequence,
                secrets=secrets,
                redacted_out=redacted_out,
            )
            if _merge_staged_record(staged_run.staged_software_records, norm):
                staged_run.deduped_replay_count += 1
    else:
        raw_hosts = body.get("hosts", [])
        if not isinstance(raw_hosts, list):
            raise wp03_policy.UpstreamCompatibilityError("hosts field must be a list")
        for host in raw_hosts:
            if not isinstance(host, Mapping):
                raise wp03_policy.UpstreamCompatibilityError("host entry must be an object")
            host_team = host.get("team_id")
            if allowed_teams is not None and host_team is not None and host_team not in allowed_teams:
                raise wp03_policy.ScopeMismatchError(
                    "returned host team_id outside allowed_team_ids",
                    operation=page_key,
                )
            if host.get("explicit_removal") is True and host.get("status") == "removed":
                rid = f"fleet:host:{host['id']}"
                staged_run.staged_removals[rid] = {
                    "source_record_id": rid,
                    "reason": str(host.get("removal_reason", "explicit_tombstone")),
                    "removed_at": policy.normalize_rfc3339_utc(host.get("removed_at")),
                }
                continue
            norm = _normalize_host_record(
                host,
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                page_sequence=page_sequence,
                secrets=secrets,
                redacted_out=redacted_out,
            )
            if _merge_staged_record(staged_run.staged_user_records, norm):
                staged_run.deduped_replay_count += 1

    for removal in body.get("explicit_removals", []) or []:
        if isinstance(removal, Mapping) and removal.get("source_record_id"):
            rid = str(removal["source_record_id"])
            staged_run.staged_removals[rid] = {
                "source_record_id": rid,
                "reason": str(removal.get("reason", "explicit_removal")),
                "removed_at": policy.normalize_rfc3339_utc(removal.get("removed_at")),
            }

    total_staged = len(staged_run.staged_user_records) + len(staged_run.staged_software_records)
    if total_staged > max_records:
        raise wp03_policy.PrewireBoundaryError(
            f"staged records exceeded max_records={max_records}",
            disposition=policy.REJECTED_INVALID_REQUEST,
        )

    staged_index = len(staged_run.staged_pages)
    staged_run.staged_pages[page_key] = page_sequence
    watermark = body.get("meta", {}).get("watermark_cursor") if isinstance(body.get("meta"), Mapping) else None
    effective_cursor = watermark if watermark is not None else next_cursor
    if page_sequence >= staged_run.highest_sequence:
        staged_run.highest_sequence = page_sequence
        if effective_cursor is not None:
            staged_run.highest_sequence_cursor = str(effective_cursor)

    # Simulated crash BEFORE advancing resume checkpoint (tests idempotent replay).
    if crash_point == "before_checkpoint_advance" and crash_after_page_index == staged_index:
        staged_run.status = "interrupted"
        raise policy.SyncInterruptedError(
            f"synthetic adapter crashed after staging page {staged_index} before checkpoint advance",
            operation=page_key,
        )

    # Advance resume checkpoint ONLY after staging has succeeded.
    staged_run.resume_checkpoint = {
        "mode": staged_run.mode,
        "cursor": str(next_cursor) if next_cursor is not None else staged_run.highest_sequence_cursor,
        "page": next_page,
        "highest_sequence": staged_run.highest_sequence,
        "staged_pages": len(staged_run.staged_pages),
        "seen_cursors": sorted(seen_cursors),
    }

    # Simulated crash AFTER staging page and saving resume checkpoint.
    if crash_point == "after_staged_page" and crash_after_page_index == staged_index:
        staged_run.status = "interrupted"
        raise policy.SyncInterruptedError(
            f"synthetic adapter crashed after staging page {staged_index}",
            operation=page_key,
        )


def _execute_recorded_osquery(
    *,
    config: Mapping[str, Any],
    recorded: Mapping[str, Any],
    staged_run: StagedSyncRun,
    secrets: Sequence[str],
    redacted_out: set[str],
    pages_consumed: list[str],
) -> None:
    osquery_ver = config.get("osquery_version", policy.OSQUERY_PIN)
    if osquery_ver != policy.OSQUERY_PIN:
        raise policy.VersionGateError(
            f"osquery_version {osquery_ver!r} outside verified pin {policy.OSQUERY_PIN!r}",
        )
    table = str(recorded.get("table", ""))
    if table not in policy.ALLOWED_OSQUERY_SNAPSHOT_TABLES:
        raise wp03_policy.PrewireBoundaryError(
            f"disallowed osquery table {table!r}",
            disposition=policy.REJECTED_INVALID_REQUEST,
        )
    host_os = str(config.get("host_os", "linux"))
    if host_os not in policy.ALLOWED_OSQUERY_OS_TABLES.get(table, frozenset()):
        raise policy.UnsupportedOsError(
            f"osquery table {table!r} is unsupported on host_os {host_os!r}",
        )
    rows = recorded.get("rows", [])
    if not isinstance(rows, list):
        raise wp03_policy.UpstreamCompatibilityError("recorded_osquery.rows must be a list")

    tenant_id = str(config["tenant_id"])
    fleet_instance_id = str(config.get("fleet_instance_id", "fleet-primary"))
    query_name = str(recorded.get("query_name", f"{table}_snapshot"))
    pages_consumed.append(f"osquery://snapshot/{table}")

    for idx, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise wp03_policy.UpstreamCompatibilityError("osquery row must be an object")
        cleaned = policy.sanitize_value(dict(row), secrets=secrets, redacted_out=redacted_out)
        rid = str(cleaned.get("source_record_id") or f"osquery:{table}:{idx}")
        raw_obs = cleaned.get("observed_at")
        observed_at = policy.normalize_rfc3339_utc(raw_obs) if raw_obs is not None else None
        norm = {
            "collection_target": policy.USER_DATA_COLLECTION,
            "tenant_id": tenant_id,
            "fleet_instance_id": fleet_instance_id,
            "source_record_id": rid,
            "table": table,
            "query_name": query_name,
            "osquery_version": osquery_ver,
            "observed_at": observed_at,
            "observed_at_known": observed_at is not None,
            "source_revision": 0,
            "page_sequence": 0,
            "normalized_value": {
                "table": table,
                "query_name": query_name,
                "columns": {k: v for k, v in cleaned.items() if k not in {"observed_at", "source_record_id"}},
            },
            "payload_schema_id": f"uad.payload.osquery_{table}",
        }
        if _merge_staged_record(staged_run.staged_user_records, norm):
            staged_run.deduped_replay_count += 1

    staged_run.staged_pages[f"osquery://snapshot/{table}"] = 0
    staged_run.highest_sequence = 0
    staged_run.resume_checkpoint = {
        "mode": "recorded-osquery",
        "cursor": f"osquery:{table}:{query_name}",
        "page": None,
        "highest_sequence": 0,
        "staged_pages": 1,
        "seen_cursors": [],
    }


def execute_sync_run(
    *,
    store: FleetSyncStore,
    payload_store: SanitizedPayloadStore,
    config: Mapping[str, Any],
    credentials: Mapping[str, Any],
    run_spec: Mapping[str, Any],
    transport: RestTransport | None = None,
) -> SyncRunResult:
    """Execute one Fleet synchronization run against a tenant-isolated ``FleetSyncStore``."""
    run_id = str(run_spec["run_id"])
    mode = str(run_spec["mode"])
    tenant_id = str(config.get("tenant_id", ""))
    fleet_instance_id = str(config.get("fleet_instance_id", "fleet-primary"))
    sync_scope = str(config.get("sync_scope", "default"))
    caller_tenant_id = run_spec.get("caller_tenant_id")
    token = credentials.get("token")
    secrets = [token] if isinstance(token, str) and token else []

    pre_view = (
        store.read_active_inventory(
            tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
            caller_tenant_id=caller_tenant_id,
        )
        if policy.is_valid_uuid(tenant_id) and (caller_tenant_id is None or caller_tenant_id == tenant_id)
        else None
    )
    pre_user_ids = tuple(r["source_record_id"] for r in pre_view.user_records) if pre_view else ()
    pre_sw_ids = tuple(r["source_record_id"] for r in pre_view.software_records) if pre_view else ()
    pre_gen = pre_view.active_generation if pre_view else 0
    pre_ckpt = copy.deepcopy(pre_view.committed_checkpoint) if pre_view else None

    requests_made: list[str] = []
    pages_consumed: list[str] = []
    redacted_out: set[str] = set()
    server_version: str | None = None
    edition: str | None = None
    staged_run: StagedSyncRun | None = None

    try:
        if caller_tenant_id is not None and caller_tenant_id != tenant_id:
            raise policy.TenantIsolationError(
                "cross-tenant sync run rejected",
                disposition=policy.REJECTED_TENANT_MISMATCH,
            )
        policy.validate_prewire_config(config, credentials, sync_mode=mode)

        state = store.get_or_create(
            tenant_id=tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
        )
        headers = {"Authorization": f"Bearer {token}"} if token else {}

        if mode == "recorded-osquery":
            server_version = policy.FLEET_VERSION
            edition = str(config.get("expected_edition", "free"))
        else:
            if transport is None:
                transport = MockRestTransport(run_spec.get("responses", {}))
            requests_made.append("GET /api/v1/fleet/version")
            version_resp = transport.request("GET", "/api/v1/fleet/version", headers, policy.DEFAULT_TIMEOUT_SECONDS)
            requests_made.append("GET /api/v1/fleet/me")
            me_resp = transport.request("GET", "/api/v1/fleet/me", headers, policy.DEFAULT_TIMEOUT_SECONDS)
            server_version, edition = policy.validate_handshake_responses(
                config=config,
                version_resp=version_resp,
                me_resp=me_resp,
                secrets=secrets,
            )

        resume = bool(run_spec.get("resume", False))
        if resume and state.staged_run is not None and state.staged_run.status == "interrupted":
            if state.staged_run.mode != mode:
                raise wp03_policy.PrewireBoundaryError(
                    f"cannot resume {state.staged_run.mode!r} staged run in {mode!r} mode",
                    disposition=policy.REJECTED_INVALID_REQUEST,
                )
            staged_run = state.staged_run
            staged_run.status = "staging"
        else:
            staged_run = StagedSyncRun(
                run_id=run_id,
                mode=mode,
                base_generation=state.active_generation,
            )
            state.staged_run = staged_run

        if mode == "recorded-osquery":
            _execute_recorded_osquery(
                config=config,
                recorded=run_spec.get("recorded_osquery") or {},
                staged_run=staged_run,
                secrets=secrets,
                redacted_out=redacted_out,
                pages_consumed=pages_consumed,
            )
        else:
            assert transport is not None
            for op in run_spec["operations"]:
                _execute_rest_operation(
                    transport=transport,
                    method=str(op.get("method", "GET")),
                    path=str(op.get("path", "")),
                    base_query=op.get("query") or {},
                    paginate=bool(op.get("paginate", False)),
                    config=config,
                    headers=headers,
                    edition=edition or "free",
                    staged_run=staged_run,
                    run_spec=run_spec,
                    secrets=secrets,
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                    redacted_out=redacted_out,
                    default_incremental_cursor=(
                        state.committed_checkpoint.get("cursor")
                        if isinstance(state.committed_checkpoint, Mapping)
                        else None
                    ),
                )

        # Apply explicit run-level removals ONLY to staging before atomic commit.
        for removal in run_spec.get("explicit_removals", []) or []:
            if not isinstance(removal, Mapping) or removal.get("explicit_removal") is False:
                raise wp03_policy.PrewireBoundaryError(
                    "removal entry must be explicit",
                    disposition=policy.REJECTED_INVALID_REQUEST,
                )
            rid = str(removal["source_record_id"])
            staged_run.staged_removals[rid] = {
                "source_record_id": rid,
                "reason": str(removal.get("reason", "explicit_removal")),
                "removed_at": policy.normalize_rfc3339_utc(removal.get("removed_at")),
            }

        # Atomic commit: promote staged records + explicit removals ONLY now.
        next_user = copy.deepcopy(state.active_user_records)
        next_sw = copy.deepcopy(state.active_software_records)

        for rid, rec in staged_run.staged_user_records.items():
            rec_copy = copy.deepcopy(rec)
            rec_copy["sync_generation"] = state.active_generation + 1
            next_user[rid] = rec_copy

        for rid, rec in staged_run.staged_software_records.items():
            rec_copy = copy.deepcopy(rec)
            rec_copy["sync_generation"] = state.active_generation + 1
            next_sw[rid] = rec_copy

        pruned_count = 0
        for rid in sorted(staged_run.staged_removals):
            if rid in next_user:
                del next_user[rid]
                pruned_count += 1
            elif rid in next_sw:
                del next_sw[rid]
                pruned_count += 1

        envelopes: list[dict[str, Any]] = []
        for rid in sorted(staged_run.staged_user_records):
            env = _build_user_envelope(
                config=config,
                record=next_user[rid],
                payload_store=payload_store,
                secrets=secrets,
            )
            envelopes.append(env)

        state.active_user_records = next_user
        state.active_software_records = next_sw
        state.active_generation += 1
        committed_cursor = staged_run.highest_sequence_cursor or (
            staged_run.resume_checkpoint.get("cursor")
            if staged_run.resume_checkpoint
            else None
        )
        state.committed_checkpoint = {
            "mode": mode,
            "generation": state.active_generation,
            "cursor": committed_cursor,
            "highest_sequence": staged_run.highest_sequence,
            "committed_at": policy.normalize_rfc3339_utc(config["ingested_at"]),
        }
        staged_count = len(staged_run.staged_user_records) + len(staged_run.staged_software_records)
        deduped_replay_count = staged_run.deduped_replay_count
        staged_run.status = "committed"
        state.staged_run = None
        state.audit_log.append(
            {
                "event": "sync_committed",
                "run_id": run_id,
                "mode": mode,
                "generation": state.active_generation,
                "pruned_count": pruned_count,
            }
        )

        is_empty_initial = (
            staged_count == 0
            and state.active_generation == 1
            and len(next_user) == 0
            and len(next_sw) == 0
            and pruned_count == 0
        )
        disposition = policy.ACCEPTED_EMPTY if is_empty_initial else policy.ACCEPTED
        post_view = store.read_active_inventory(
            tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
        )
        return SyncRunResult(
            run_id=run_id,
            mode=mode,
            disposition=disposition,
            error_type="none",
            retryable=False,
            server_version=server_version,
            edition=edition,
            active_generation=post_view.active_generation,
            active_record_ids=tuple(r["source_record_id"] for r in post_view.user_records),
            active_software_ids=tuple(r["source_record_id"] for r in post_view.software_records),
            staged_record_count=staged_count,
            committed_checkpoint=post_view.committed_checkpoint,
            resume_checkpoint=None,
            pages_consumed=tuple(pages_consumed),
            requests_made=tuple(requests_made),
            pruned_count=pruned_count,
            duplicate_count=0,
            deduped_replay_count=deduped_replay_count,
            existing_inventory_preserved=set(pre_user_ids).issubset(
                {r["source_record_id"] for r in post_view.user_records}
            ),
            read_protected=True,
            redacted_fields=tuple(sorted(redacted_out)),
            envelopes=tuple(envelopes),
            hardware_catalog_writes=(),
            software_catalog_writes=tuple(
                copy.deepcopy(r) for r in post_view.software_records
            )
            if staged_run.staged_software_records
            else (),
            creates_catalog_writes=bool(staged_run.staged_software_records),
            health_event={
                "status": "healthy",
                "disposition": disposition,
                "redacted": True,
                "tenant_id": tenant_id,
                "generation": post_view.active_generation,
            },
            detail=policy.redact_text(f"sync {run_id} committed generation {post_view.active_generation}", secrets),
        )

    except policy.SyncInterruptedError as exc:
        # Preserve staged_run and resume_checkpoint; protect active reads completely.
        post_view = store.read_active_inventory(
            tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
        )
        assert staged_run is not None
        read_protected = (
            post_view.active_generation == pre_gen
            and tuple(r["source_record_id"] for r in post_view.user_records) == pre_user_ids
            and tuple(r["source_record_id"] for r in post_view.software_records) == pre_sw_ids
            and post_view.committed_checkpoint == pre_ckpt
        )
        staged_count = len(staged_run.staged_user_records) + len(staged_run.staged_software_records)
        return SyncRunResult(
            run_id=run_id,
            mode=mode,
            disposition=policy.INTERRUPTED_STAGED,
            error_type=type(exc).__name__,
            retryable=True,
            server_version=server_version,
            edition=edition,
            active_generation=post_view.active_generation,
            active_record_ids=tuple(r["source_record_id"] for r in post_view.user_records),
            active_software_ids=tuple(r["source_record_id"] for r in post_view.software_records),
            staged_record_count=staged_count,
            committed_checkpoint=post_view.committed_checkpoint,
            resume_checkpoint=copy.deepcopy(staged_run.resume_checkpoint),
            pages_consumed=tuple(pages_consumed),
            requests_made=tuple(requests_made),
            pruned_count=0,
            duplicate_count=0,
            deduped_replay_count=staged_run.deduped_replay_count,
            existing_inventory_preserved=read_protected,
            read_protected=read_protected,
            redacted_fields=tuple(sorted(redacted_out)),
            envelopes=(),
            hardware_catalog_writes=(),
            software_catalog_writes=(),
            creates_catalog_writes=False,
            health_event={
                "status": "degraded",
                "disposition": policy.INTERRUPTED_STAGED,
                "redacted": True,
                "tenant_id": tenant_id,
                "staged_record_count": staged_count,
            },
            detail=policy.redact_text(str(exc), secrets),
        )

    except wp03_policy.FleetApiError as exc:
        # Abort staging cleanly; NEVER prune or expose partial data.
        if policy.is_valid_uuid(tenant_id) and (caller_tenant_id is None or caller_tenant_id == tenant_id):
            state = store.get_or_create(
                tenant_id=tenant_id,
                fleet_instance_id=fleet_instance_id,
                sync_scope=sync_scope,
            )
            if state.staged_run is not None:
                state.staged_run.status = "aborted"
                state.staged_run = None
            state.audit_log.append(
                {
                    "event": "sync_rejected",
                    "run_id": run_id,
                    "disposition": exc.disposition,
                    "pruned_count": 0,
                }
            )
            post_view = store.read_active_inventory(
                tenant_id,
                fleet_instance_id=fleet_instance_id,
                sync_scope=sync_scope,
            )
            post_user_ids = tuple(r["source_record_id"] for r in post_view.user_records)
            post_sw_ids = tuple(r["source_record_id"] for r in post_view.software_records)
            read_protected = (
                post_view.active_generation == pre_gen
                and post_user_ids == pre_user_ids
                and post_sw_ids == pre_sw_ids
                and post_view.committed_checkpoint == pre_ckpt
            )
            post_gen = post_view.active_generation
            post_ckpt = post_view.committed_checkpoint
        else:
            post_user_ids = pre_user_ids
            post_sw_ids = pre_sw_ids
            post_gen = pre_gen
            post_ckpt = pre_ckpt
            read_protected = True

        health_status = "denied" if exc.disposition in {
            policy.REJECTED_AUTH,
            policy.REJECTED_PERMISSION,
            policy.REJECTED_ORG_SCOPE,
            policy.REJECTED_SCOPE_REVOKED,
            policy.REJECTED_TENANT_MISMATCH,
            policy.REJECTED_GATE_NOT_MET,
            policy.REJECTED_NOT_APPROVED,
            policy.REJECTED_NON_READONLY_IDENTITY,
            policy.REJECTED_EDITION_GATED,
            policy.PROHIBITED_WRITE,
        } else "error"
        return SyncRunResult(
            run_id=run_id,
            mode=mode,
            disposition=exc.disposition,
            error_type=type(exc).__name__,
            retryable=exc.retryable,
            server_version=server_version,
            edition=edition,
            active_generation=post_gen,
            active_record_ids=post_user_ids,
            active_software_ids=post_sw_ids,
            staged_record_count=0,
            committed_checkpoint=post_ckpt,
            resume_checkpoint=None,
            pages_consumed=tuple(pages_consumed),
            requests_made=tuple(requests_made),
            pruned_count=0,
            duplicate_count=0,
            deduped_replay_count=0,
            existing_inventory_preserved=read_protected,
            read_protected=read_protected,
            redacted_fields=tuple(sorted(redacted_out)),
            envelopes=(),
            hardware_catalog_writes=(),
            software_catalog_writes=(),
            creates_catalog_writes=False,
            health_event={
                "status": health_status,
                "disposition": exc.disposition,
                "redacted": True,
                "existing_inventory_preserved": read_protected,
            },
            detail=policy.redact_text(str(exc), secrets),
        )


def run_case(case: Mapping[str, Any]) -> SyncCaseResult:
    """Execute all sequential runs in a synthetic fixture case against a fresh store."""
    store = FleetSyncStore()
    payload_store = SanitizedPayloadStore()
    config = case["config"]
    credentials = case["credentials"]
    tenant_id = str(config["tenant_id"])
    fleet_instance_id = str(config.get("fleet_instance_id", "fleet-primary"))
    sync_scope = str(config.get("sync_scope", "default"))

    initial = case.get("initial_state")
    if isinstance(initial, Mapping):
        store.seed_state(
            tenant_id=tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
            active_generation=int(initial.get("active_generation", 0)),
            active_records=initial.get("active_records", []),
            committed_checkpoint=initial.get("committed_checkpoint"),
        )

    run_results: list[SyncRunResult] = []
    all_envelopes: list[dict[str, Any]] = []
    read_protected_all = True
    creates_catalog_writes = False
    total_pruned = 0

    for run_spec in case["runs"]:
        res = execute_sync_run(
            store=store,
            payload_store=payload_store,
            config=config,
            credentials=credentials,
            run_spec=run_spec,
        )
        run_results.append(res)
        all_envelopes.extend(res.envelopes)
        read_protected_all = read_protected_all and res.read_protected
        creates_catalog_writes = creates_catalog_writes or res.creates_catalog_writes
        total_pruned += res.pruned_count

    last = run_results[-1]
    final_cursor = (
        last.committed_checkpoint.get("cursor")
        if isinstance(last.committed_checkpoint, Mapping)
        else None
    )
    return SyncCaseResult(
        case_id=str(case["id"]),
        final_disposition=last.disposition,
        final_active_generation=last.active_generation,
        final_active_record_ids=last.active_record_ids,
        final_software_record_ids=last.active_software_ids,
        final_committed_checkpoint_cursor=final_cursor,
        total_pruned_count=total_pruned,
        duplicate_count=sum(r.duplicate_count for r in run_results),
        existing_inventory_preserved=all(r.existing_inventory_preserved for r in run_results),
        read_protected_during_partial_sync=read_protected_all,
        envelopes=tuple(all_envelopes),
        creates_catalog_writes=creates_catalog_writes,
        run_results=tuple(run_results),
    )


def validate_fixture(document: Any) -> dict[str, Any]:
    """Fail-closed validation of ``fleet-synchronization.json``."""
    if not isinstance(document, Mapping):
        raise SyncFixtureError("fixture root must be a JSON object")
    unknown_top = set(document.keys()) - TOP_LEVEL_FIELDS
    if unknown_top:
        raise SyncFixtureError(f"unexpected top-level keys: {sorted(unknown_top)}")
    missing_top = TOP_LEVEL_FIELDS - set(document.keys())
    if missing_top:
        raise SyncFixtureError(f"missing top-level keys: {sorted(missing_top)}")
    if document["schema_version"] != SCHEMA_VERSION:
        raise SyncFixtureError(f"unsupported schema_version {document['schema_version']!r}")
    if document["synthetic"] is not True:
        raise SyncFixtureError("fixture must declare synthetic: true")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise SyncFixtureError("fixture description must be a non-empty string")

    fleet = document["fleet"]
    if not isinstance(fleet, Mapping):
        raise SyncFixtureError("fleet metadata must be an object")
    if fleet.get("pin") != policy.FLEET_PIN or fleet.get("commit") != policy.FLEET_COMMIT:
        raise SyncFixtureError("fleet pin/commit mismatch")
    if fleet.get("osquery_pin") != policy.OSQUERY_PIN:
        raise SyncFixtureError("osquery_pin mismatch")

    lic = document["license"]
    if not isinstance(lic, Mapping):
        raise SyncFixtureError("license metadata must be an object")
    if lic.get("selected_route") is not None or lic.get("vendored_upstream_source") is not False:
        raise SyncFixtureError("vendored upstream source is prohibited")

    boundary = document["sync_boundary"]
    if not isinstance(boundary, Mapping):
        raise SyncFixtureError("sync_boundary must be an object")
    if (
        boundary.get("stage_before_checkpoint_advance") is not True
        or boundary.get("removal_policy") != policy.REMOVAL_POLICY
        or boundary.get("allow_implicit_pruning") is not False
        or boundary.get("protect_current_reads_during_partial_sync") is not True
        or boundary.get("read_only") is not True
        or boundary.get("allow_writes") is not False
    ):
        raise SyncFixtureError("sync_boundary violates mandatory synchronization guarantees")

    if document["capabilities"] != policy.capabilities():
        raise SyncFixtureError("capabilities block drifted from policy.capabilities()")

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise SyncFixtureError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for case in cases:
        if not isinstance(case, Mapping):
            raise SyncFixtureError("case entry must be an object")
        missing = CASE_REQUIRED_FIELDS - set(case.keys())
        unknown = set(case.keys()) - (CASE_REQUIRED_FIELDS | CASE_OPTIONAL_FIELDS)
        if missing or unknown:
            raise SyncFixtureError(f"invalid case keys in {case.get('id')!r}: missing={sorted(missing)} unknown={sorted(unknown)}")
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            raise SyncFixtureError(f"invalid case id {cid!r}")
        if cid in seen_ids:
            raise SyncFixtureError(f"duplicate case id {cid!r}")
        seen_ids.add(cid)

        runs = case["runs"]
        if not isinstance(runs, list) or not runs:
            raise SyncFixtureError(f"case {cid} must define non-empty runs")
        for run in runs:
            if not isinstance(run, Mapping):
                raise SyncFixtureError(f"run in {cid} must be an object")
            rm = RUN_REQUIRED_FIELDS - set(run.keys())
            ru = set(run.keys()) - (RUN_REQUIRED_FIELDS | RUN_OPTIONAL_FIELDS)
            if rm or ru:
                raise SyncFixtureError(f"invalid run keys in {cid}: missing={sorted(rm)} unknown={sorted(ru)}")
            er = run["expected_run"]
            if not isinstance(er, Mapping) or set(er.keys()) != EXPECTED_RUN_FIELDS:
                raise SyncFixtureError(f"invalid expected_run keys in {cid}/{run.get('run_id')}")
            if er["disposition"] not in policy.DISPOSITIONS:
                raise SyncFixtureError(f"unknown expected disposition {er['disposition']!r}")

        exp = case["expected"]
        if not isinstance(exp, Mapping) or set(exp.keys()) != EXPECTED_CASE_FIELDS:
            raise SyncFixtureError(f"invalid expected keys in {cid}")
        if exp["final_disposition"] not in policy.DISPOSITIONS:
            raise SyncFixtureError(f"unknown final_disposition {exp['final_disposition']!r}")

        tags = case["tags"]
        if not isinstance(tags, list) or not tags:
            raise SyncFixtureError(f"case {cid} must specify non-empty tags")
        for tag in tags:
            if tag not in ALLOWED_TAGS:
                raise SyncFixtureError(f"unknown tag {tag!r} in {cid}")
            seen_tags.add(tag)

    missing_tags = REQUIRED_TAGS - seen_tags
    if missing_tags:
        raise SyncFixtureError(f"fixture missing required coverage tags: {sorted(missing_tags)}")

    return copy.deepcopy(dict(document))


def load_fixture(path: Path | str) -> dict[str, Any]:
    """Load, parse, and validate ``fleet-synchronization.json``."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate_fixture(raw)


def replay(document: Mapping[str, Any]) -> list[SyncCaseResult]:
    """Validate and replay all synthetic synchronization cases."""
    validated = validate_fixture(document)
    return [run_case(case) for case in validated["cases"]]


def render_case_table(document: Mapping[str, Any]) -> str:
    """Render the deterministic Markdown table of replay cases."""
    validated = validate_fixture(document)
    lines = [
        "| case | runs | mode(s) | expected final disposition | generation | pruned | preserved |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in validated["cases"]:
        modes = ", ".join(sorted({str(r["mode"]) for r in case["runs"]}))
        exp = case["expected"]
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{case['id']}`",
                    str(len(case["runs"])),
                    modes,
                    f"`{exp['final_disposition']}`",
                    str(exp["final_active_generation"]),
                    str(exp["total_pruned_count"]),
                    str(exp["existing_inventory_preserved"]).lower(),
                ]
            )
            + " |"
        )
    return "\n".join(lines)
