"""Bounded read-only Fleet API client and recorded contract replay harness.

Stdlib only (Python 3.12+). Executes zero real network, socket, process, or
host-enrollment operations. Every HTTP exchange uses an injected mock REST
transport and optional recorded osquery evidence:

1. Enforce Phase 1 passive-inventory gate, tenant approval, tenant/org/team
   scope, HTTPS/TLS verification, operator DNS, and read-only credentials.
2. Perform a synthetic handshake (``GET /api/v1/fleet/version`` and
   ``GET /api/v1/fleet/me``) to verify pinned Fleet ``4.62.0``, read-only
   API-only Observer identity, scope, and edition/OS/permission capabilities.
3. Execute bounded paginated read-only ``GET /api/v1/fleet/*`` host and
   software inventory calls so each recorded page/cursor is consumed at most
   once, duplicate cursors fail closed, redirects and writes are never used,
   typed error/retry semantics are enforced, and partial failures/incompatible
   fields are explicitly reported.
4. Separate unit-specific records (``user_data``) from software catalog
   metadata (``software_catalog``), scrub sensitive fields and tokens from all
   results and health events, and build ``schemas/observations/v1.json``
   envelopes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Protocol


def _load_policy():
    module_name = "e09_wp03_fleet_api_integration_policy"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name(f"{module_name}.py")
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


policy = _load_policy()

SCHEMA_VERSION = policy.SCHEMA_VERSION
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

REQUIRED_TAGS = frozenset(
    {
        "paginated-read",
        "empty-pages",
        "duplicate-cursor",
        "scope-mismatch",
        "auth-401",
        "permission-403",
        "rate-limit-429",
        "incompatible-field",
        "redirect-rejected",
        "prohibited-write",
        "partial-failure",
        "redacted-tokens",
    }
)
ALLOWED_TAGS = REQUIRED_TAGS | frozenset(
    {
        "handshake",
        "cursor-pagination",
        "recorded-osquery",
        "insecure-transport",
        "credentials-missing",
        "non-readonly",
        "edition-gate",
        "os-gate",
        "version-gate",
        "phase1-gate",
        "bounded-retry",
        "software-catalog",
    }
)

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "fleet", "license", "client_boundary", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "config", "credentials", "operations", "responses", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"recorded_osquery", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "handshake_disposition",
        "error_type",
        "retryable",
        "server_version",
        "edition",
        "requests_made",
        "pages_consumed",
        "attempts",
        "health_status",
        "record_count",
        "partial_failure_count",
        "incompatible_field_count",
        "dropped_fields",
    }
)


class IntegrationError(ValueError):
    """Raised when the Fleet API integration fixture or contract violates its schema."""


class RestTransport(Protocol):
    """Injected offline mock REST transport; never opens sockets."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        ...


class MockRestTransport:
    """Deterministic FIFO mock REST transport backed by synthetic fixture queues."""

    def __init__(self, responses: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        self._queues: dict[str, list[dict[str, Any]]] = {
            key: [dict(item) for item in items] for key, items in responses.items()
        }
        self.requests: list[str] = []
        self.seen_headers: list[dict[str, str]] = []
        self.consumed_counts: dict[str, int] = {}

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        del timeout
        path_and_query = url
        if "://" in url:
            path_and_query = "/" + url.split("://", 1)[1].split("/", 1)[1]
        key = f"{method.upper()} {path_and_query}"
        self.requests.append(key)
        self.seen_headers.append(dict(headers))
        self.consumed_counts[key] = self.consumed_counts.get(key, 0) + 1
        queue = self._queues.get(key)
        if not queue:
            return {
                "status": 599,
                "body": {"message": f"mock transport has no scripted response for {key}"},
            }
        return queue.pop(0)


@dataclass(frozen=True)
class ConnectorResult:
    """Result of executing one bounded Fleet API client case."""

    case_id: str
    disposition: str
    handshake_disposition: str | None
    error_type: str | None
    retryable: bool
    server_version: str | None
    edition: str | None
    capabilities: dict[str, Any]
    requests_made: tuple[str, ...]
    pages_consumed: tuple[str, ...]
    attempts: int
    retry_waits_seconds: tuple[float, ...]
    records: tuple[dict[str, Any], ...]
    partial_failures: tuple[dict[str, Any], ...]
    incompatible_fields: tuple[dict[str, Any], ...]
    dropped_fields: tuple[str, ...]
    health_event: dict[str, Any]
    detail: str


def _fail(where: str, message: str) -> None:
    raise IntegrationError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _string_list(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(where, "expected a list of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            _fail(where, "expected non-empty strings")
        items.append(item)
    if len(set(items)) != len(items):
        _fail(where, "duplicate values")
    return tuple(items)


def _format_request_path(path: str, query: Mapping[str, Any] | None = None) -> str:
    if not query:
        return path
    encoded = "&".join(f"{k}={query[k]}" for k in sorted(query))
    return f"{path}?{encoded}"


def _build_operator_config(raw: Mapping[str, Any]) -> policy.OperatorConfig:
    team_ids_raw = raw.get("allowed_team_ids", ())
    team_ids = (
        tuple(int(item) for item in team_ids_raw)
        if isinstance(team_ids_raw, list)
        else ()
    )
    return policy.OperatorConfig(
        tenant_id=str(raw.get("tenant_id", "")),
        org_id=str(raw.get("org_id", "")),
        base_url=str(raw.get("base_url", "")),
        tenant_approved=bool(raw.get("tenant_approved", True)),
        passive_inventory_gate_passed=bool(raw.get("passive_inventory_gate_passed", True)),
        operator_dns_resolved=bool(raw.get("operator_dns_resolved", True)),
        tls_verify=bool(raw.get("tls_verify", True)),
        expected_edition=raw.get("expected_edition"),
        allowed_team_ids=team_ids,
        team_scope_required=bool(raw.get("team_scope_required", False)),
        max_retries=int(raw.get("max_retries", policy.DEFAULT_MAX_RETRIES)),
        retry_after_cap_seconds=int(
            raw.get("retry_after_cap_seconds", policy.DEFAULT_RETRY_AFTER_CAP_SECONDS)
        ),
        timeout_seconds=float(raw.get("timeout_seconds", policy.DEFAULT_TIMEOUT_SECONDS)),
        per_page=int(raw.get("per_page", policy.DEFAULT_PER_PAGE)),
        max_pages=int(raw.get("max_pages", policy.DEFAULT_MAX_PAGES)),
        max_records=int(raw.get("max_records", policy.DEFAULT_MAX_RECORDS)),
    )


def _matches_expected_type(value: Any, expected_types: tuple[type, ...]) -> bool:
    if int in expected_types and isinstance(value, bool):
        return False
    return isinstance(value, expected_types)


def _project_typed_fields(
    raw: Mapping[str, Any],
    *,
    field_order: Sequence[str],
    field_types: Mapping[str, tuple[type, ...]],
    source_aliases: Mapping[str, str] | None = None,
    record_kind: str,
    source_record_id: str,
) -> tuple[dict[str, Any], dict[str, str], list[dict[str, Any]]]:
    projected: dict[str, Any] = {}
    field_statuses: dict[str, str] = {}
    incompatible: list[dict[str, Any]] = []
    aliases = source_aliases or {}

    for target_field in field_order:
        source_field = aliases.get(target_field, target_field)
        if source_field not in raw:
            field_statuses[target_field] = "omitted"
            continue
        value = raw[source_field]
        if value is None:
            projected[target_field] = None
            field_statuses[target_field] = "null"
            continue
        expected_types = field_types[target_field]
        if not _matches_expected_type(value, expected_types):
            field_statuses[target_field] = "incompatible"
            incompatible.append(
                {
                    "record_kind": record_kind,
                    "source_record_id": source_record_id,
                    "field": target_field,
                    "expected_types": [t.__name__ for t in expected_types],
                    "actual_type": type(value).__name__,
                }
            )
            continue
        if value == "":
            projected[target_field] = ""
            field_statuses[target_field] = "empty"
        else:
            projected[target_field] = value
            field_statuses[target_field] = "present"

    return projected, field_statuses, incompatible


def _collect_sensitive_dropped(raw: Mapping[str, Any]) -> list[str]:
    dropped: list[str] = []
    for key in raw:
        key_str = str(key)
        if key_str.lower() in policy.SENSITIVE_FIELD_NAMES or key_str in {
            "hostname",
            "computer_name",
            "display_name",
        }:
            dropped.append(key_str)
    return dropped


def _project_host_record(
    raw_host: Mapping[str, Any],
    *,
    allowed_team_ids: tuple[int, ...] | None,
) -> tuple[dict[str, Any] | None, tuple[str, ...], list[dict[str, Any]], policy.FleetApiError | None]:
    host_id = raw_host.get("id")
    host_uuid = raw_host.get("uuid")
    if isinstance(host_id, bool) or not isinstance(host_id, int) or host_id < 0:
        return (
            None,
            (),
            [],
            policy.UpstreamCompatibilityError(
                "host entry has incompatible or missing integer 'id'",
                operation="host_record",
            ),
        )
    if not isinstance(host_uuid, str) or not host_uuid.strip():
        return (
            None,
            (),
            [],
            policy.UpstreamCompatibilityError(
                f"host {host_id} has incompatible or missing string 'uuid'",
                operation="host_record",
            ),
        )

    if allowed_team_ids is not None:
        raw_team = raw_host.get("team_id")
        if (
            isinstance(raw_team, bool)
            or not isinstance(raw_team, int)
            or raw_team not in allowed_team_ids
        ):
            return (
                None,
                (),
                [],
                policy.ScopeMismatchError(
                    f"host {host_id} team_id {raw_team!r} is outside allowed_team_ids {list(allowed_team_ids)}",
                    operation="host_record",
                ),
            )

    source_id = str(host_id)
    dropped = _collect_sensitive_dropped(raw_host)
    projected, field_statuses, incompatible = _project_typed_fields(
        raw_host,
        field_order=policy.ALLOWED_HOST_PROJECTION,
        field_types=policy.HOST_FIELD_TYPES,
        source_aliases={"host_uuid": "uuid"},
        record_kind="fleet_host",
        source_record_id=source_id,
    )
    record = {
        "record_kind": "fleet_host",
        "collection_target": "user_data",
        "source_record_id": source_id,
        "fields": projected,
        "field_status": field_statuses,
    }
    return record, tuple(sorted(set(dropped))), incompatible, None


def _project_software_version_record(
    raw_sw: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, tuple[str, ...], list[dict[str, Any]], policy.FleetApiError | None]:
    sw_id = raw_sw.get("id")
    sw_name = raw_sw.get("name")
    if isinstance(sw_id, bool) or not isinstance(sw_id, int) or sw_id < 0:
        return (
            None,
            (),
            [],
            policy.UpstreamCompatibilityError(
                "software version entry has incompatible or missing integer 'id'",
                operation="software_version_record",
            ),
        )
    if not isinstance(sw_name, str) or not sw_name.strip():
        return (
            None,
            (),
            [],
            policy.UpstreamCompatibilityError(
                f"software version {sw_id} has incompatible or missing string 'name'",
                operation="software_version_record",
            ),
        )

    source_id = str(sw_id)
    dropped = _collect_sensitive_dropped(raw_sw)
    projected, field_statuses, incompatible = _project_typed_fields(
        raw_sw,
        field_order=tuple(policy.SOFTWARE_VERSION_FIELD_TYPES),
        field_types=policy.SOFTWARE_VERSION_FIELD_TYPES,
        record_kind="fleet_software_version",
        source_record_id=source_id,
    )
    record = {
        "record_kind": "fleet_software_version",
        "collection_target": "software_catalog",
        "source_record_id": source_id,
        "fields": projected,
        "field_status": field_statuses,
    }
    return record, tuple(sorted(set(dropped))), incompatible, None


def _project_software_title_record(
    raw_title: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, tuple[str, ...], list[dict[str, Any]], policy.FleetApiError | None]:
    title_id = raw_title.get("id")
    title_name = raw_title.get("name")
    if isinstance(title_id, bool) or not isinstance(title_id, int) or title_id < 0:
        return (
            None,
            (),
            [],
            policy.UpstreamCompatibilityError(
                "software title entry has incompatible or missing integer 'id'",
                operation="software_title_record",
            ),
        )
    if not isinstance(title_name, str) or not title_name.strip():
        return (
            None,
            (),
            [],
            policy.UpstreamCompatibilityError(
                f"software title {title_id} has incompatible or missing string 'name'",
                operation="software_title_record",
            ),
        )

    source_id = str(title_id)
    dropped = _collect_sensitive_dropped(raw_title)
    projected, field_statuses, incompatible = _project_typed_fields(
        raw_title,
        field_order=tuple(policy.SOFTWARE_TITLE_FIELD_TYPES),
        field_types=policy.SOFTWARE_TITLE_FIELD_TYPES,
        record_kind="fleet_software_title",
        source_record_id=source_id,
    )
    record = {
        "record_kind": "fleet_software_title",
        "collection_target": "software_catalog",
        "source_record_id": source_id,
        "fields": projected,
        "field_status": field_statuses,
    }
    return record, tuple(sorted(set(dropped))), incompatible, None


def _project_recorded_osquery(
    evidence: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], tuple[str, ...], str | None]:
    table = evidence.get("table")
    rows = evidence.get("rows")
    if not isinstance(table, str) or table not in policy.ALLOWED_OSQUERY_RECORDED_COLUMNS:
        return [], (), f"recorded osquery table {table!r} is not allowlisted"
    if not isinstance(rows, list):
        return [], (), "recorded osquery rows must be a list"
    allowed_cols = policy.ALLOWED_OSQUERY_RECORDED_COLUMNS[table]
    dropped: set[str] = set()
    projected_rows: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            return [], (), "recorded osquery row must be an object"
        projected: dict[str, Any] = {}
        for col in sorted(allowed_cols):
            if col in row:
                projected[col] = row[col]
        for extra_col in set(row) - allowed_cols:
            dropped.add(str(extra_col))
        projected_rows.append(
            {
                "record_kind": f"osquery_{table}",
                "collection_target": "user_data",
                "source_record_id": f"{table}:{hashlib.sha256(json.dumps(projected, sort_keys=True).encode('utf-8')).hexdigest()[:12]}",
                "fields": projected,
                "field_status": {col: "present" for col in projected},
            }
        )
    return projected_rows, tuple(sorted(dropped)), None


class FleetApiClient:
    """Bounded, read-only, paginated Fleet API client over an injected mock transport."""

    def __init__(
        self,
        config: policy.OperatorConfig,
        credential_provider: Callable[[], str | None],
        transport: RestTransport,
    ) -> None:
        self.config = config
        self.credential_provider = credential_provider
        self.transport = transport

    def _call_with_retries(
        self,
        path_with_query: str,
        headers: Mapping[str, str],
        extra_secrets: Sequence[str],
    ) -> tuple[str, Mapping[str, Any] | None, int, list[float], str, int | None]:
        waits: list[float] = []
        attempts = 0
        url = f"{self.config.base_url.rstrip('/')}{path_with_query}"

        while True:
            attempts += 1
            response = self.transport.request(
                policy.READ_ONLY_METHOD,
                url,
                headers,
                self.config.timeout_seconds,
            )
            fault = response.get("fault")
            if fault == "tls_error":
                detail = str(response.get("detail", "TLS verification failed"))
                return policy.REJECTED_TLS_ERROR, None, attempts, waits, detail, None

            if fault == "redirect":
                detail = str(
                    response.get("detail", "redirect responses are prohibited and never followed")
                )
                return policy.REJECTED_REDIRECT, None, attempts, waits, detail, 302

            if fault == "timeout":
                if len(waits) >= self.config.max_retries:
                    return (
                        policy.RETRYABLE_UPSTREAM_ERROR,
                        None,
                        attempts,
                        waits,
                        str(response.get("detail", "upstream request timed out")),
                        None,
                    )
                waits.append(policy.DEFAULT_BACKOFF_SECONDS[len(waits)])
                continue

            status = response.get("status")
            if not isinstance(status, int) or isinstance(status, bool):
                return (
                    policy.REJECTED_UNEXPECTED_RESULT,
                    None,
                    attempts,
                    waits,
                    "mock response missing integer status",
                    None,
                )

            if status in policy.REDIRECT_STATUS_CODES:
                return (
                    policy.REJECTED_REDIRECT,
                    None,
                    attempts,
                    waits,
                    f"HTTP {status} redirect refused; redirects are never followed",
                    status,
                )

            if status == 200:
                body = response.get("body")
                if not isinstance(body, Mapping):
                    return (
                        policy.REJECTED_INCOMPATIBLE_FIELD,
                        None,
                        attempts,
                        waits,
                        "200 response body must be a JSON object",
                        200,
                    )
                return policy.ACCEPTED, body, attempts, waits, "ok", 200

            disposition = policy.classify_http_status(status)
            if disposition == policy.RETRYABLE_RATE_LIMITED:
                raw_headers = response.get("headers") or {}
                retry_after = str(raw_headers.get("retry-after", ""))
                if not retry_after.isdigit():
                    return (
                        policy.RETRYABLE_RATE_LIMITED,
                        None,
                        attempts,
                        waits,
                        "429 missing integer retry-after",
                        429,
                    )
                wait_s = int(retry_after)
                if (
                    wait_s > self.config.retry_after_cap_seconds
                    or len(waits) >= self.config.max_retries
                ):
                    return (
                        policy.RETRYABLE_RATE_LIMITED,
                        None,
                        attempts,
                        waits,
                        f"rate limited after {attempts} attempt(s)",
                        429,
                    )
                waits.append(float(wait_s))
                continue

            if disposition == policy.RETRYABLE_UPSTREAM_ERROR:
                if len(waits) >= self.config.max_retries:
                    raw_msg = (response.get("body") or {}).get("message", f"http_{status}")
                    scrubbed, _ = policy.redact_text(raw_msg, extra_secrets)
                    return (
                        policy.RETRYABLE_UPSTREAM_ERROR,
                        None,
                        attempts,
                        waits,
                        f"upstream {status} after {attempts} attempt(s): {scrubbed}",
                        status,
                    )
                waits.append(policy.DEFAULT_BACKOFF_SECONDS[len(waits)])
                continue

            raw_msg = ""
            if isinstance(response.get("body"), Mapping):
                raw_msg = str(response["body"].get("message", ""))
            return (
                disposition,
                None,
                attempts,
                waits,
                raw_msg or f"HTTP {status}",
                status,
            )

    def _validate_response_scope(self, body: Mapping[str, Any]) -> policy.ScopeMismatchError | None:
        resp_tenant = body.get("tenant_id")
        if resp_tenant is not None and resp_tenant != self.config.tenant_id:
            return policy.ScopeMismatchError(
                f"response tenant_id {resp_tenant!r} mismatches configured {self.config.tenant_id!r}"
            )
        resp_org = body.get("org_id")
        if resp_org is not None and resp_org != self.config.org_id:
            return policy.ScopeMismatchError(
                f"response org_id {resp_org!r} mismatches configured {self.config.org_id!r}"
            )
        return None

    def _process_page_payload(
        self,
        *,
        op_spec: policy.OperationSpec,
        full_path: str,
        body: Mapping[str, Any],
        effective_team_ids: tuple[int, ...] | None,
        extra_secrets: Sequence[str],
    ) -> tuple[
        list[dict[str, Any]],
        set[str],
        list[dict[str, Any]],
        list[dict[str, Any]],
        policy.FleetApiError | None,
    ]:
        scope_err = self._validate_response_scope(body)
        if scope_err is not None:
            return [], set(), [], [], scope_err

        _, payload_redacted = policy.redact_mapping(body, extra_secrets)
        dropped: set[str] = set(payload_redacted)
        page_records: list[dict[str, Any]] = []
        page_incompatible: list[dict[str, Any]] = []
        page_partial: list[dict[str, Any]] = []

        if op_spec.id in {"fleet-hosts-list", "fleet-labels-hosts"}:
            hosts = body.get("hosts")
            if not isinstance(hosts, list):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "hosts payload must contain a 'hosts' array",
                        operation=f"GET {full_path}",
                    ),
                )
            for raw_host in hosts:
                if not isinstance(raw_host, Mapping):
                    return (
                        [],
                        dropped,
                        [],
                        [],
                        policy.UpstreamCompatibilityError(
                            "host entry must be an object",
                            operation=f"GET {full_path}",
                        ),
                    )
                projected, host_dropped, host_incompat, fatal_err = _project_host_record(
                    raw_host, allowed_team_ids=effective_team_ids
                )
                if fatal_err is not None:
                    return [], dropped, [], [], fatal_err
                assert projected is not None
                dropped.update(host_dropped)
                page_incompatible.extend(host_incompat)
                page_records.append(projected)
        elif op_spec.id == "fleet-host-detail":
            raw_host = body.get("host")
            if not isinstance(raw_host, Mapping):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "host detail payload must contain a 'host' object",
                        operation=f"GET {full_path}",
                    ),
                )
            projected, host_dropped, host_incompat, fatal_err = _project_host_record(
                raw_host, allowed_team_ids=effective_team_ids
            )
            if fatal_err is not None:
                return [], dropped, [], [], fatal_err
            assert projected is not None
            dropped.update(host_dropped)
            page_incompatible.extend(host_incompat)
            page_records.append(projected)
        elif op_spec.id == "fleet-hosts-count":
            count = body.get("count")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "hosts/count must return a non-negative integer",
                        operation=f"GET {full_path}",
                    ),
                )
        elif op_spec.id == "fleet-host-mdm":
            mdm = body.get("mdm")
            if not isinstance(mdm, Mapping):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "host mdm payload must contain an 'mdm' object",
                        operation=f"GET {full_path}",
                    ),
                )
            page_records.append(
                {
                    "record_kind": "fleet_host_mdm",
                    "collection_target": "user_data",
                    "source_record_id": full_path.rsplit("/", 2)[-2],
                    "fields": {
                        "enrollment_status": mdm.get("enrollment_status"),
                        "server_url_configured": bool(mdm.get("server_url")),
                    },
                    "field_status": {
                        "enrollment_status": "present" if "enrollment_status" in mdm else "omitted",
                        "server_url_configured": "present",
                    },
                }
            )
        elif op_spec.id == "fleet-software-versions":
            software = body.get("software")
            if not isinstance(software, list):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "software/versions payload must contain a 'software' array",
                        operation=f"GET {full_path}",
                    ),
                )
            for item in software:
                if not isinstance(item, Mapping):
                    return (
                        [],
                        dropped,
                        [],
                        [],
                        policy.UpstreamCompatibilityError(
                            "software version entry must be an object",
                            operation=f"GET {full_path}",
                        ),
                    )
                projected, sw_dropped, sw_incompat, fatal_err = _project_software_version_record(
                    item
                )
                if fatal_err is not None:
                    return [], dropped, [], [], fatal_err
                assert projected is not None
                dropped.update(sw_dropped)
                page_incompatible.extend(sw_incompat)
                page_records.append(projected)
        elif op_spec.id == "fleet-software-titles":
            titles = body.get("software_titles")
            if not isinstance(titles, list):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "software/titles payload must contain a 'software_titles' array",
                        operation=f"GET {full_path}",
                    ),
                )
            for item in titles:
                if not isinstance(item, Mapping):
                    return (
                        [],
                        dropped,
                        [],
                        [],
                        policy.UpstreamCompatibilityError(
                            "software title entry must be an object",
                            operation=f"GET {full_path}",
                        ),
                    )
                projected, title_dropped, title_incompat, fatal_err = _project_software_title_record(
                    item
                )
                if fatal_err is not None:
                    return [], dropped, [], [], fatal_err
                assert projected is not None
                dropped.update(title_dropped)
                page_incompatible.extend(title_incompat)
                page_records.append(projected)
        elif op_spec.id == "fleet-teams-list":
            teams = body.get("teams")
            if not isinstance(teams, list):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "teams payload must contain a 'teams' array",
                        operation=f"GET {full_path}",
                    ),
                )
            for team in teams:
                if isinstance(team, Mapping):
                    t_id = team.get("id")
                    if effective_team_ids is not None and (
                        isinstance(t_id, bool)
                        or not isinstance(t_id, int)
                        or t_id not in effective_team_ids
                    ):
                        return (
                            [],
                            dropped,
                            [],
                            [],
                            policy.ScopeMismatchError(
                                f"team {t_id!r} is outside allowed_team_ids {list(effective_team_ids)}",
                                operation=f"GET {full_path}",
                            ),
                        )
                    page_records.append(
                        {
                            "record_kind": "fleet_team",
                            "collection_target": "user_data",
                            "source_record_id": str(t_id if t_id is not None else "unknown"),
                            "fields": {
                                "team_id": t_id,
                                "name": team.get("name"),
                            },
                            "field_status": {
                                "team_id": "present" if "id" in team else "omitted",
                                "name": "present" if "name" in team else "omitted",
                            },
                        }
                    )
        elif op_spec.id == "fleet-labels-list":
            labels = body.get("labels")
            if not isinstance(labels, list):
                return (
                    [],
                    dropped,
                    [],
                    [],
                    policy.UpstreamCompatibilityError(
                        "labels payload must contain a 'labels' array",
                        operation=f"GET {full_path}",
                    ),
                )
            for lbl in labels:
                if isinstance(lbl, Mapping):
                    page_records.append(
                        {
                            "record_kind": "fleet_label",
                            "collection_target": "user_data",
                            "source_record_id": str(lbl.get("id", "unknown")),
                            "fields": {
                                "label_id": lbl.get("id"),
                                "name": lbl.get("name"),
                            },
                            "field_status": {
                                "label_id": "present" if "id" in lbl else "omitted",
                                "name": "present" if "name" in lbl else "omitted",
                            },
                        }
                    )

        for item in page_incompatible:
            err = policy.UpstreamCompatibilityError(
                f"incompatible field {item['field']!r} on {item['record_kind']}:{item['source_record_id']} "
                f"(expected {item['expected_types']}, got {item['actual_type']})",
                operation=f"GET {full_path}",
            )
            page_partial.append(policy.describe_typed_error(err))

        return page_records, dropped, page_incompatible, page_partial, None

    def execute(
        self,
        case_id: str,
        operations: Sequence[Mapping[str, Any]],
        recorded_osquery: Mapping[str, Any] | None = None,
    ) -> ConnectorResult:
        """Run pre-flight checks, synthetic handshake, and bounded paginated reads."""
        token = self.credential_provider()
        extra_secrets = [token] if isinstance(token, str) and token else []
        pages_consumed: list[str] = []

        def _deny(
            disposition: str,
            phase: str,
            operation: str,
            detail: str,
            *,
            handshake_disposition: str | None = None,
            server_version: str | None = None,
            edition: str | None = None,
            capabilities: dict[str, Any] | None = None,
            attempts: int = 0,
            waits: Sequence[float] = (),
            status_code: int | None = None,
            partial_failures: Sequence[Mapping[str, Any]] = (),
            incompatible_fields: Sequence[Mapping[str, Any]] = (),
        ) -> ConnectorResult:
            typed_err = policy.build_typed_error(
                disposition,
                detail,
                status_code=status_code,
                operation=operation,
                extra_secrets=extra_secrets,
            )
            reqs = tuple(getattr(self.transport, "requests", ()))
            health = policy.build_health_event(
                case_id=case_id,
                config=self.config,
                phase=phase,
                operation=operation,
                disposition=disposition,
                attempts=attempts,
                retry_waits_seconds=waits,
                detail=typed_err.detail,
                edition=edition,
                capabilities_discovered=len((capabilities or {}).get("operations", {})),
                error_type=type(typed_err).__name__,
                extra_secrets=extra_secrets,
            )
            return ConnectorResult(
                case_id=case_id,
                disposition=disposition,
                handshake_disposition=handshake_disposition,
                error_type=type(typed_err).__name__,
                retryable=typed_err.retryable,
                server_version=server_version,
                edition=edition,
                capabilities=capabilities or {},
                requests_made=reqs,
                pages_consumed=tuple(pages_consumed),
                attempts=attempts,
                retry_waits_seconds=tuple(float(w) for w in waits),
                records=(),
                partial_failures=tuple(dict(item) for item in partial_failures),
                incompatible_fields=tuple(dict(item) for item in incompatible_fields),
                dropped_fields=(),
                health_event=health,
                detail=health["detail"],
            )

        # 1. Pre-wire boundary checks (config + credentials + request allowlist).
        cfg_decision = policy.validate_operator_config(self.config)
        if not cfg_decision.allowed:
            return _deny(cfg_decision.disposition, "preflight", "operator_config", cfg_decision.detail)

        cred_decision = policy.validate_credentials(token)
        if not cred_decision.allowed:
            return _deny(cred_decision.disposition, "preflight", "credentials", cred_decision.detail)

        validated_ops: list[tuple[str, dict[str, Any] | None, policy.OperationSpec, bool]] = []
        for op in operations:
            method = str(op.get("method", ""))
            path = str(op.get("path", ""))
            query = dict(op["query"]) if isinstance(op.get("query"), dict) else None
            host_os = str(op["host_os"]) if isinstance(op.get("host_os"), str) else None
            paginate = bool(op.get("paginate", True))
            req_decision = policy.evaluate_request(method, path, query, host_os=host_os)
            if not req_decision.allowed or req_decision.operation is None:
                return _deny(
                    req_decision.disposition,
                    "preflight",
                    f"{method.upper()} {path}",
                    req_decision.detail,
                )
            if query and "team_id" in query and self.config.allowed_team_ids:
                raw_tid = query["team_id"]
                if isinstance(raw_tid, bool) or not isinstance(raw_tid, int):
                    return _deny(
                        policy.REJECTED_INVALID_REQUEST,
                        "preflight",
                        f"GET {path}",
                        "team_id query parameter must be an integer",
                    )
                if raw_tid not in self.config.allowed_team_ids:
                    return _deny(
                        policy.REJECTED_ORG_SCOPE,
                        "preflight",
                        _format_request_path(path, query),
                        f"team_id {raw_tid} is outside operator allowed_team_ids",
                    )
            validated_ops.append((path, query, req_decision.operation, paginate))

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }

        # 2. Synthetic handshake: GET /version -> GET /me.
        total_attempts = 0
        all_waits: list[float] = []

        v_disp, v_body, v_attempts, v_waits, v_detail, v_status = self._call_with_retries(
            "/api/v1/fleet/version", headers, extra_secrets
        )
        total_attempts += v_attempts
        all_waits.extend(v_waits)
        if v_disp != policy.ACCEPTED:
            return _deny(
                v_disp,
                "handshake",
                "GET /api/v1/fleet/version",
                v_detail,
                handshake_disposition=v_disp,
                attempts=total_attempts,
                waits=all_waits,
                status_code=v_status,
            )

        m_disp, m_body, m_attempts, m_waits, m_detail, m_status = self._call_with_retries(
            "/api/v1/fleet/me", headers, extra_secrets
        )
        total_attempts += m_attempts
        all_waits.extend(m_waits)
        if m_disp != policy.ACCEPTED:
            return _deny(
                m_disp,
                "handshake",
                "GET /api/v1/fleet/me",
                m_detail,
                handshake_disposition=m_disp,
                server_version=str((v_body or {}).get("version") or "") or None,
                attempts=total_attempts,
                waits=all_waits,
                status_code=m_status,
            )

        hs = policy.evaluate_handshake(self.config, v_body, m_body)
        if hs.disposition != policy.ACCEPTED:
            return _deny(
                hs.disposition,
                "handshake",
                "synthetic_handshake",
                hs.detail,
                handshake_disposition=hs.disposition,
                server_version=hs.server_version,
                edition=hs.edition,
                attempts=total_attempts,
                waits=all_waits,
            )

        # 3. Bounded paginated read-only operations.
        records: list[dict[str, Any]] = []
        dropped_fields: set[str] = set()
        incompatible_fields: list[dict[str, Any]] = []
        partial_failures: list[dict[str, Any]] = []
        consumed_page_keys: set[str] = set()

        hard_fail_dispositions = {
            policy.REJECTED_AUTH,
            policy.REJECTED_ORG_SCOPE,
            policy.REJECTED_REDIRECT,
            policy.REJECTED_DUPLICATE_CURSOR,
            policy.REJECTED_TLS_ERROR,
            policy.NOT_YET_VERIFIED,
            policy.REJECTED_NON_READONLY_IDENTITY,
        }

        for path, base_query, op_spec, paginate in validated_ops:
            if (
                base_query
                and "team_id" in base_query
                and hs.allowed_team_ids is not None
                and int(base_query["team_id"]) not in hs.allowed_team_ids
            ):
                return _deny(
                    policy.REJECTED_ORG_SCOPE,
                    "inventory",
                    _format_request_path(path, base_query),
                    f"team_id {base_query['team_id']} is outside token scope {hs.allowed_team_ids}",
                    handshake_disposition=hs.disposition,
                    server_version=hs.server_version,
                    edition=hs.edition,
                    capabilities=hs.capabilities,
                    attempts=total_attempts,
                    waits=all_waits,
                )

            if base_query and "team_id" in base_query and hs.edition == "free":
                if records:
                    err = policy.EditionGatedError(
                        "team_id filtering requires Fleet Premium",
                        status_code=402,
                        operation=f"GET {_format_request_path(path, base_query)}",
                    )
                    partial_failures.append(policy.describe_typed_error(err))
                    continue
                return _deny(
                    policy.REJECTED_EDITION_GATED,
                    "inventory",
                    _format_request_path(path, base_query),
                    "team_id filtering requires Fleet Premium",
                    handshake_disposition=hs.disposition,
                    server_version=hs.server_version,
                    edition=hs.edition,
                    capabilities=hs.capabilities,
                    attempts=total_attempts,
                    waits=all_waits,
                    status_code=402,
                )

            current_query = dict(base_query) if base_query is not None else None
            seen_cursors: set[str] = set()
            if current_query and isinstance(current_query.get("after"), str):
                seen_cursors.add(current_query["after"])
            pages_for_op = 0

            while True:
                full_path = _format_request_path(path, current_query)
                page_key = f"GET {full_path}"
                if page_key in consumed_page_keys:
                    return _deny(
                        policy.REJECTED_DUPLICATE_CURSOR,
                        "inventory",
                        page_key,
                        f"recorded page {page_key!r} would be consumed more than once",
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                        partial_failures=partial_failures,
                        incompatible_fields=incompatible_fields,
                    )

                consumed_page_keys.add(page_key)
                pages_consumed.append(page_key)
                pages_for_op += 1

                r_disp, r_body, r_attempts, r_waits, r_detail, r_status = self._call_with_retries(
                    full_path, headers, extra_secrets
                )
                total_attempts += r_attempts
                all_waits.extend(r_waits)

                if r_disp != policy.ACCEPTED:
                    if records and r_disp not in hard_fail_dispositions:
                        typed_partial = policy.build_typed_error(
                            r_disp,
                            r_detail,
                            status_code=r_status,
                            operation=page_key,
                            extra_secrets=extra_secrets,
                        )
                        partial_failures.append(policy.describe_typed_error(typed_partial))
                        break
                    return _deny(
                        r_disp,
                        "inventory",
                        page_key,
                        r_detail,
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                        status_code=r_status,
                        partial_failures=partial_failures,
                        incompatible_fields=incompatible_fields,
                    )

                assert r_body is not None
                (
                    page_records,
                    page_dropped,
                    page_incompat,
                    page_partial,
                    fatal_err,
                ) = self._process_page_payload(
                    op_spec=op_spec,
                    full_path=full_path,
                    body=r_body,
                    effective_team_ids=hs.allowed_team_ids,
                    extra_secrets=extra_secrets,
                )
                dropped_fields.update(page_dropped)
                incompatible_fields.extend(page_incompat)
                partial_failures.extend(page_partial)

                if fatal_err is not None:
                    if records and fatal_err.disposition not in hard_fail_dispositions:
                        partial_failures.append(policy.describe_typed_error(fatal_err))
                        break
                    return _deny(
                        fatal_err.disposition,
                        "inventory",
                        page_key,
                        fatal_err.detail,
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                        partial_failures=partial_failures,
                        incompatible_fields=incompatible_fields,
                    )

                remaining_capacity = self.config.max_records - len(records)
                if len(page_records) > remaining_capacity:
                    records.extend(page_records[:remaining_capacity])
                    trunc_err = policy.PrewireBoundaryError(
                        f"max_records ceiling ({self.config.max_records}) reached during {page_key}",
                        disposition=policy.ACCEPTED_PARTIAL,
                        operation=page_key,
                    )
                    partial_failures.append(policy.describe_typed_error(trunc_err))
                    break

                records.extend(page_records)

                if not paginate or op_spec.pagination_mode == "none":
                    break

                meta = r_body.get("meta")
                if meta is None:
                    break
                if not isinstance(meta, Mapping):
                    err = policy.UpstreamCompatibilityError(
                        "pagination 'meta' field must be an object",
                        operation=page_key,
                    )
                    if records:
                        partial_failures.append(policy.describe_typed_error(err))
                        break
                    return _deny(
                        err.disposition,
                        "inventory",
                        page_key,
                        err.detail,
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                    )

                has_next = meta.get("has_next_results", False)
                if not isinstance(has_next, bool):
                    err = policy.UpstreamCompatibilityError(
                        "pagination 'meta.has_next_results' must be a boolean",
                        operation=page_key,
                    )
                    return _deny(
                        err.disposition,
                        "inventory",
                        page_key,
                        err.detail,
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                    )

                next_cursor = meta.get("next_cursor")
                if next_cursor is not None:
                    if not isinstance(next_cursor, str):
                        err = policy.UpstreamCompatibilityError(
                            "pagination 'meta.next_cursor' must be a string",
                            operation=page_key,
                        )
                        return _deny(
                            err.disposition,
                            "inventory",
                            page_key,
                            err.detail,
                            handshake_disposition=hs.disposition,
                            server_version=hs.server_version,
                            edition=hs.edition,
                            capabilities=hs.capabilities,
                            attempts=total_attempts,
                            waits=all_waits,
                        )
                    if next_cursor and next_cursor in seen_cursors:
                        return _deny(
                            policy.REJECTED_DUPLICATE_CURSOR,
                            "inventory",
                            page_key,
                            f"duplicate pagination cursor {next_cursor!r} detected; aborting loop",
                            handshake_disposition=hs.disposition,
                            server_version=hs.server_version,
                            edition=hs.edition,
                            capabilities=hs.capabilities,
                            attempts=total_attempts,
                            waits=all_waits,
                            partial_failures=partial_failures,
                            incompatible_fields=incompatible_fields,
                        )

                if not has_next:
                    break

                if pages_for_op >= self.config.max_pages:
                    trunc_err = policy.PrewireBoundaryError(
                        f"max_pages ceiling ({self.config.max_pages}) reached for {op_spec.id}",
                        disposition=policy.ACCEPTED_PARTIAL,
                        operation=page_key,
                    )
                    partial_failures.append(policy.describe_typed_error(trunc_err))
                    break

                if isinstance(next_cursor, str) and next_cursor:
                    seen_cursors.add(next_cursor)
                    next_q = dict(current_query or {})
                    next_q.pop("page", None)
                    next_q["after"] = next_cursor
                    current_query = next_q
                else:
                    next_q = dict(current_query or {})
                    cur_page = next_q.get("page", 0)
                    if isinstance(cur_page, bool) or not isinstance(cur_page, int):
                        cur_page = 0
                    next_q["page"] = cur_page + 1
                    current_query = next_q

        # 4. Optional recorded osquery evidence (read-only projection; zero execution).
        if recorded_osquery is not None:
            osq_records, osq_dropped, osq_err = _project_recorded_osquery(recorded_osquery)
            if osq_err is not None:
                return _deny(
                    policy.REJECTED_UNEXPECTED_RESULT,
                    "recorded_osquery",
                    "recorded_osquery",
                    osq_err,
                    handshake_disposition=hs.disposition,
                    server_version=hs.server_version,
                    edition=hs.edition,
                    capabilities=hs.capabilities,
                    attempts=total_attempts,
                    waits=all_waits,
                )
            dropped_fields.update(osq_dropped)
            records.extend(osq_records)

        partial_reasons: list[str] = []
        if dropped_fields:
            partial_reasons.append(
                "dropped_sensitive_fields:" + ",".join(sorted(dropped_fields))
            )
        if incompatible_fields:
            partial_reasons.append(
                f"incompatible_fields:{len(incompatible_fields)}"
            )
        if partial_failures:
            partial_reasons.append(
                f"partial_failures:{len(partial_failures)}"
            )

        if not records and not partial_failures and not incompatible_fields:
            final_disposition = policy.ACCEPTED_EMPTY
            detail = "read succeeded with 0 inventory records"
            err_type: str | None = None
        elif partial_reasons:
            final_disposition = policy.ACCEPTED_PARTIAL
            detail = "; ".join(partial_reasons)
            err_type = (
                partial_failures[0]["error_type"]
                if partial_failures
                else None
            )
        else:
            final_disposition = policy.ACCEPTED
            detail = (
                f"read succeeded with {len(records)} bounded record(s) "
                f"across {len(pages_consumed)} page(s)"
            )
            err_type = None

        health = policy.build_health_event(
            case_id=case_id,
            config=self.config,
            phase="inventory",
            operation=",".join(f"GET {p}" for p, _, _, _ in validated_ops) or "handshake",
            disposition=final_disposition,
            attempts=total_attempts,
            retry_waits_seconds=all_waits,
            detail=detail,
            edition=hs.edition,
            capabilities_discovered=len(hs.capabilities.get("operations", {})),
            error_type=err_type,
            extra_secrets=extra_secrets,
            extra_redacted_fields=sorted(dropped_fields),
        )
        return ConnectorResult(
            case_id=case_id,
            disposition=final_disposition,
            handshake_disposition=hs.disposition,
            error_type=err_type,
            retryable=False,
            server_version=hs.server_version,
            edition=hs.edition,
            capabilities=hs.capabilities,
            requests_made=tuple(getattr(self.transport, "requests", ())),
            pages_consumed=tuple(pages_consumed),
            attempts=total_attempts,
            retry_waits_seconds=tuple(all_waits),
            records=tuple(records),
            partial_failures=tuple(partial_failures),
            incompatible_fields=tuple(incompatible_fields),
            dropped_fields=tuple(sorted(dropped_fields)),
            health_event=health,
            detail=health["detail"],
        )


def build_observations(
    result: ConnectorResult,
    *,
    source_id: str,
    device_id: str,
    observation_id_prefix: str = "30000000-0000-4000-8000-",
    observed_at: str,
    ingested_at: str,
    collector_version: str = "fleet-api-integration-1",
) -> list[dict[str, Any]]:
    """Wrap unit-specific user_data records in ``schemas/observations/v1.json`` envelopes."""
    if result.disposition not in {policy.ACCEPTED, policy.ACCEPTED_PARTIAL}:
        raise IntegrationError(f"case {result.case_id}: no accepted records to observe")
    for name, value in (("source_id", source_id), ("device_id", device_id)):
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise IntegrationError(f"{name} must be a lowercase UUID")

    envelopes: list[dict[str, Any]] = []
    for index, record in enumerate(result.records):
        if record.get("collection_target") != "user_data":
            continue
        obs_id = f"{observation_id_prefix}{index + 1:012x}"
        if not _UUID_RE.fullmatch(obs_id):
            raise IntegrationError(f"generated observation_id {obs_id!r} is not a UUID")
        statuses = (record.get("field_status") or {}).values()
        is_partial = (
            result.disposition == policy.ACCEPTED_PARTIAL
            or "omitted" in statuses
            or "incompatible" in statuses
        )
        quality_state = "partial" if is_partial else "observed"
        reasons = (
            [result.detail]
            if quality_state == "partial" and result.detail
            else []
        )
        envelopes.append(
            {
                "source_id": source_id,
                "source_record_id": f"fleet:{record['record_kind']}:{record['source_record_id']}",
                "device_id": device_id,
                "observation_id": obs_id,
                "observed_at": observed_at,
                "ingested_at": ingested_at,
                "schema_version": "1.0.0",
                "collector_version": collector_version,
                "raw_value": {
                    "record_kind": record["record_kind"],
                    "source_record_id": record["source_record_id"],
                    "field_status": dict(record["field_status"]),
                    "fields": dict(record["fields"]),
                },
                "normalized_value": {
                    "collection_target": "user_data",
                    "server_version": result.server_version,
                    "edition": result.edition,
                    "fields": dict(record["fields"]),
                },
                "catalog_id": None,
                "match_confidence": None,
                "quality": {
                    "state": quality_state,
                    "reasons": reasons,
                },
            }
        )
    return envelopes


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate the Fleet API integration replay fixture; fail closed on errors."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")

    fleet = _mapping(fixture["fleet"], "fleet")
    if set(fleet) != {"pin", "commit", "docs_url", "osquery_pin"}:
        _fail("fleet", "expected exactly pin, commit, docs_url, and osquery_pin")
    if fleet["pin"] != policy.FLEET_PIN:
        _fail("fleet.pin", f"expected {policy.FLEET_PIN!r}")
    if fleet["commit"] != policy.FLEET_COMMIT:
        _fail("fleet.commit", f"expected {policy.FLEET_COMMIT!r}")
    if fleet["docs_url"] != policy.FLEET_DOCS_URL:
        _fail("fleet.docs_url", f"expected {policy.FLEET_DOCS_URL!r}")
    if fleet["osquery_pin"] != policy.OSQUERY_PIN:
        _fail("fleet.osquery_pin", f"expected {policy.OSQUERY_PIN!r}")

    license_entry = _mapping(fixture["license"], "license")
    if set(license_entry) != {"expression", "selected_route", "vendored_upstream_source"}:
        _fail("license", "expected expression, selected_route, and vendored_upstream_source")
    if license_entry["expression"] != policy.UPSTREAM_LICENSE_EXPRESSION:
        _fail("license.expression", f"expected {policy.UPSTREAM_LICENSE_EXPRESSION!r}")
    if license_entry["selected_route"] is not None:
        _fail("license.selected_route", "expected null while no upstream code is vendored")
    if license_entry["vendored_upstream_source"] is not False:
        _fail("license.vendored_upstream_source", "expected false")

    boundary = _mapping(fixture["client_boundary"], "client_boundary")
    if boundary.get("https_only") is not True or boundary.get("tls_verify_required") is not True:
        _fail("client_boundary", "HTTPS and TLS verification must be strictly required")
    if boundary.get("read_only") is not True or boundary.get("allow_writes") is not False:
        _fail("client_boundary", "client must be read-only with writes disallowed")
    if boundary.get("follow_redirects") is not False:
        _fail("client_boundary", "redirects must never be followed")
    if boundary.get("consume_pages_once") is not True:
        _fail("client_boundary", "recorded pages must be consumed once")

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected a non-empty list")

    ids: set[str] = set()
    seen_tags: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        case = _mapping(raw, where)
        c_keys = set(case)
        missing_c = CASE_REQUIRED_FIELDS - c_keys
        if missing_c:
            _fail(where, f"missing required fields: {sorted(missing_c)}")
        extra_c = c_keys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
        if extra_c:
            _fail(where, f"unknown fields: {sorted(extra_c)}")

        case_id = case["id"]
        if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
            _fail(f"{where}.id", "expected kebab-case id")
        if case_id in ids:
            _fail(where, f"duplicate case id {case_id!r}")
        ids.add(case_id)

        _mapping(case["config"], f"{where}.config")
        creds = _mapping(case["credentials"], f"{where}.credentials")
        if "token" not in creds:
            _fail(f"{where}.credentials", "missing 'token' key")
        if not isinstance(case["operations"], list) or not case["operations"]:
            _fail(f"{where}.operations", "expected non-empty operations list")
        _mapping(case["responses"], f"{where}.responses")

        case_tags = _string_list(case["tags"], f"{where}.tags")
        for tag in case_tags:
            if tag not in ALLOWED_TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        seen_tags.update(case_tags)

        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in policy.DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        if (
            expected["handshake_disposition"] is not None
            and expected["handshake_disposition"] not in policy.DISPOSITIONS
        ):
            _fail(f"{where}.expected.handshake_disposition", "unsupported disposition")
        if not isinstance(expected["retryable"], bool):
            _fail(f"{where}.expected.retryable", "expected boolean")
        _string_list(expected["dropped_fields"], f"{where}.expected.dropped_fields")
        if not isinstance(expected["requests_made"], list):
            _fail(f"{where}.expected.requests_made", "expected list")
        if not isinstance(expected["pages_consumed"], list):
            _fail(f"{where}.expected.pages_consumed", "expected list")

    uncovered = REQUIRED_TAGS - seen_tags
    if uncovered:
        _fail("cases", f"missing required replay coverage tags: {sorted(uncovered)}")
    return fixture


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate ``fleet-api-integration.json`` from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise IntegrationError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IntegrationError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 hex digest of the fixture file."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def collect(case: Mapping[str, Any]) -> ConnectorResult:
    """Execute one fixture case through the offline FleetApiClient."""
    config = _build_operator_config(case["config"])
    token = case["credentials"].get("token")
    transport = MockRestTransport(case["responses"])
    client = FleetApiClient(config, lambda: token, transport)
    return client.execute(
        str(case["id"]),
        case["operations"],
        recorded_osquery=case.get("recorded_osquery"),
    )


def replay(fixture: Mapping[str, Any]) -> tuple[ConnectorResult, ...]:
    """Replay every case in a validated Fleet API integration fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def render_boundary_table() -> str:
    """Render the approved Fleet API operation boundary table as Markdown."""
    lines = [
        "| id | method | path | editions | host OS | permission | pagination | phase | gates |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for op in policy.APPROVED_OPERATIONS:
        lines.append(
            f"| `{op.id}` | `{op.method}` | `{op.path_template}` | "
            f"{', '.join(sorted(op.editions))} | {', '.join(sorted(op.host_oses))} | "
            f"{op.permission} | {op.pagination_mode} | {op.phase} | "
            f"{', '.join(op.gates) or 'none'} |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay fixture cases as Markdown."""
    lines = [
        "| case | operations | expected disposition | error type | pages consumed | health status |",
        "|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        ops = ", ".join(f"`{op['method']} {op['path']}`" for op in case["operations"])
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | {ops} | `{exp['disposition']}` | "
            f"`{exp['error_type'] or 'none'}` | {len(exp['pages_consumed'])} | "
            f"`{exp['health_status']}` |"
        )
    return "\n".join(lines)
