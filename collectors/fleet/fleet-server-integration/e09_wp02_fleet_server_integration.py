"""Offline Fleet server connector and recorded contract replay harness.

Stdlib only (Python 3.12+). Executes zero real network, socket, process, or
host-enrollment operations. Every HTTP exchange uses an injected mock REST
transport and optional recorded osquery evidence:

1. Validate Phase 1 passive-inventory gate, tenant approval, operator-supplied
   HTTPS DNS configuration, TLS verification requirement, and credentials.
2. Perform a synthetic handshake (``GET /api/v1/fleet/version`` and
   ``GET /api/v1/fleet/me``) to discover server version, edition, and
   read-only Observer capabilities—or fail closed with an explicit denial.
3. Execute approved read-only ``GET /api/v1/fleet/*`` inventory calls with
   bounded retries, rejecting any enqueue/install/enrollment/write operation
   pre-wire.
4. Scrub tokens, secrets, serials, and raw addresses from all emitted health
   events and projected ``schemas/observations/v1.json`` envelopes.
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
    module_name = "e09_wp02_fleet_server_policy"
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
        "healthy-read",
        "tls-failure",
        "wrong-org-scope",
        "credentials-missing",
        "prohibited-write",
        "bounded-retry",
        "redacted-health",
    }
)
ALLOWED_TAGS = REQUIRED_TAGS | frozenset(
    {
        "handshake",
        "empty",
        "recorded-osquery",
        "insecure-transport",
        "non-readonly",
        "auth-failure",
        "edition-gate",
        "permission-denied",
        "version-gate",
        "phase1-gate",
    }
)

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "fleet", "license", "connector_boundary", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "config", "credentials", "operations", "responses", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"recorded_osquery", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "handshake_disposition",
        "server_version",
        "edition",
        "requests_made",
        "attempts",
        "health_status",
        "record_count",
        "dropped_fields",
    }
)


class IntegrationError(ValueError):
    """Raised when the Fleet server fixture or contract violates its schema."""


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

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        del timeout  # Recorded for contract signature compatibility; offline only.
        path_and_query = url
        if "://" in url:
            path_and_query = "/" + url.split("://", 1)[1].split("/", 1)[1]
        key = f"{method.upper()} {path_and_query}"
        self.requests.append(key)
        self.seen_headers.append(dict(headers))
        queue = self._queues.get(key)
        if not queue:
            return {
                "status": 599,
                "body": {"message": f"mock transport has no scripted response for {key}"},
            }
        return queue.pop(0)


@dataclass(frozen=True)
class ConnectorResult:
    """Result of running one Fleet server connector boundary case."""

    case_id: str
    disposition: str
    handshake_disposition: str | None
    server_version: str | None
    edition: str | None
    capabilities: dict[str, Any]
    requests_made: tuple[str, ...]
    attempts: int
    retry_waits_seconds: tuple[float, ...]
    records: tuple[dict[str, Any], ...]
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
    team_ids = tuple(int(item) for item in team_ids_raw) if isinstance(team_ids_raw, list) else ()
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
        max_retries=int(raw.get("max_retries", policy.DEFAULT_MAX_RETRIES)),
        retry_after_cap_seconds=int(
            raw.get("retry_after_cap_seconds", policy.DEFAULT_RETRY_AFTER_CAP_SECONDS)
        ),
        timeout_seconds=float(raw.get("timeout_seconds", policy.DEFAULT_TIMEOUT_SECONDS)),
        per_page=int(raw.get("per_page", policy.DEFAULT_PER_PAGE)),
        max_pages=int(raw.get("max_pages", policy.DEFAULT_MAX_PAGES)),
    )


def _project_host_record(raw_host: Mapping[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
    projected: dict[str, Any] = {}
    field_statuses: dict[str, str] = {}
    dropped: list[str] = []

    for key in raw_host:
        if key in policy.SENSITIVE_FIELD_NAMES or key in {"hostname", "computer_name", "display_name"}:
            dropped.append(str(key))

    for target_field in policy.ALLOWED_HOST_PROJECTION:
        source_field = "uuid" if target_field == "host_uuid" else target_field
        if source_field not in raw_host:
            field_statuses[target_field] = "omitted"
            continue
        value = raw_host[source_field]
        if value is None:
            projected[target_field] = None
            field_statuses[target_field] = "null"
        elif value == "":
            projected[target_field] = ""
            field_statuses[target_field] = "empty"
        else:
            projected[target_field] = value
            field_statuses[target_field] = "present"

    record = {
        "record_kind": "fleet_host",
        "collection_target": "user_data",
        "source_record_id": str(raw_host.get("id", raw_host.get("uuid", "unknown"))),
        "fields": projected,
        "field_status": field_statuses,
    }
    return record, tuple(sorted(set(dropped)))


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


class FleetServerConnector:
    """Bounded, read-only Fleet server connector over an injected mock REST transport."""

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
    ) -> tuple[str, Mapping[str, Any] | None, int, list[float], str]:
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
                return policy.REJECTED_TLS_ERROR, None, attempts, waits, detail

            if fault == "timeout":
                if len(waits) >= self.config.max_retries:
                    return (
                        policy.RETRYABLE_UPSTREAM_ERROR,
                        None,
                        attempts,
                        waits,
                        str(response.get("detail", "upstream request timed out")),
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
                )

            if status == 200:
                body = response.get("body")
                if not isinstance(body, Mapping):
                    return (
                        policy.REJECTED_UNEXPECTED_RESULT,
                        None,
                        attempts,
                        waits,
                        "200 response body must be a JSON object",
                    )
                return policy.ACCEPTED, body, attempts, waits, "ok"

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
                    )
                wait_s = int(retry_after)
                if wait_s > self.config.retry_after_cap_seconds or len(waits) >= self.config.max_retries:
                    return (
                        policy.RETRYABLE_RATE_LIMITED,
                        None,
                        attempts,
                        waits,
                        f"rate limited after {attempts} attempt(s)",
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
            )

    def execute(
        self,
        case_id: str,
        operations: Sequence[Mapping[str, Any]],
        recorded_osquery: Mapping[str, Any] | None = None,
    ) -> ConnectorResult:
        """Run pre-flight checks, synthetic handshake, and approved reads."""
        token = self.credential_provider()
        extra_secrets = [token] if isinstance(token, str) and token else []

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
        ) -> ConnectorResult:
            reqs = tuple(getattr(self.transport, "requests", ()))
            health = policy.build_health_event(
                case_id=case_id,
                config=self.config,
                phase=phase,
                operation=operation,
                disposition=disposition,
                attempts=attempts,
                retry_waits_seconds=waits,
                detail=detail,
                edition=edition,
                capabilities_discovered=len((capabilities or {}).get("operations", {})),
                extra_secrets=extra_secrets,
            )
            return ConnectorResult(
                case_id=case_id,
                disposition=disposition,
                handshake_disposition=handshake_disposition,
                server_version=server_version,
                edition=edition,
                capabilities=capabilities or {},
                requests_made=reqs,
                attempts=attempts,
                retry_waits_seconds=tuple(float(w) for w in waits),
                records=(),
                dropped_fields=(),
                health_event=health,
                detail=health["detail"],
            )

        # 1. Pre-wire boundary checks (config + credentials + operation allowlist).
        cfg_decision = policy.validate_operator_config(self.config)
        if not cfg_decision.allowed:
            return _deny(cfg_decision.disposition, "preflight", "operator_config", cfg_decision.detail)

        cred_decision = policy.validate_credentials(token)
        if not cred_decision.allowed:
            return _deny(cred_decision.disposition, "preflight", "credentials", cred_decision.detail)

        validated_ops: list[tuple[str, dict[str, Any] | None, policy.OperationSpec]] = []
        for op in operations:
            method = str(op.get("method", ""))
            path = str(op.get("path", ""))
            query = op.get("query") if isinstance(op.get("query"), dict) else None
            req_decision = policy.evaluate_request(method, path, query)
            if not req_decision.allowed or req_decision.operation is None:
                return _deny(
                    req_decision.disposition,
                    "preflight",
                    f"{method.upper()} {path}",
                    req_decision.detail,
                )
            if query and "team_id" in query and self.config.allowed_team_ids:
                try:
                    requested_team = int(query["team_id"])
                except (TypeError, ValueError):
                    return _deny(
                        policy.REJECTED_INVALID_REQUEST,
                        "preflight",
                        f"GET {path}",
                        "team_id query parameter must be an integer",
                    )
                if requested_team not in self.config.allowed_team_ids:
                    return _deny(
                        policy.REJECTED_ORG_SCOPE,
                        "preflight",
                        _format_request_path(path, query),
                        f"team_id {requested_team} is outside operator allowed_team_ids",
                    )
            validated_ops.append((path, query, req_decision.operation))

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }

        # 2. Synthetic handshake: GET /version -> GET /me -> edition/capability discovery.
        total_attempts = 0
        all_waits: list[float] = []

        v_disp, v_body, v_attempts, v_waits, v_detail = self._call_with_retries(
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
            )

        m_disp, m_body, m_attempts, m_waits, m_detail = self._call_with_retries(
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
            )

        teams_probe_status: int | None = None
        hs = policy.evaluate_handshake(self.config, v_body, m_body, teams_probe_status)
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

        # 3. Execute approved read-only operations.
        records: list[dict[str, Any]] = []
        dropped_fields: set[str] = set()
        partial_reasons: list[str] = []

        for path, query, op_spec in validated_ops:
            if (
                query
                and "team_id" in query
                and hs.allowed_team_ids is not None
                and int(query["team_id"]) not in hs.allowed_team_ids
            ):
                return _deny(
                    policy.REJECTED_ORG_SCOPE,
                    "inventory",
                    _format_request_path(path, query),
                    f"team_id {query['team_id']} is outside token scope {hs.allowed_team_ids}",
                    handshake_disposition=hs.disposition,
                    server_version=hs.server_version,
                    edition=hs.edition,
                    capabilities=hs.capabilities,
                    attempts=total_attempts,
                    waits=all_waits,
                )

            if (
                query
                and "team_id" in query
                and hs.edition == "free"
            ):
                return _deny(
                    policy.REJECTED_EDITION_GATED,
                    "inventory",
                    _format_request_path(path, query),
                    "team_id filtering requires Fleet Premium",
                    handshake_disposition=hs.disposition,
                    server_version=hs.server_version,
                    edition=hs.edition,
                    capabilities=hs.capabilities,
                    attempts=total_attempts,
                    waits=all_waits,
                )

            full_path = _format_request_path(path, query)
            r_disp, r_body, r_attempts, r_waits, r_detail = self._call_with_retries(
                full_path, headers, extra_secrets
            )
            total_attempts += r_attempts
            all_waits.extend(r_waits)
            if r_disp != policy.ACCEPTED:
                return _deny(
                    r_disp,
                    "inventory",
                    f"GET {full_path}",
                    r_detail,
                    handshake_disposition=hs.disposition,
                    server_version=hs.server_version,
                    edition=hs.edition,
                    capabilities=hs.capabilities,
                    attempts=total_attempts,
                    waits=all_waits,
                )

            assert r_body is not None
            # Detect sensitive keys anywhere in the raw payload so redaction is audited.
            _, payload_redacted = policy.redact_mapping(r_body, extra_secrets)
            dropped_fields.update(payload_redacted)

            if op_spec.id == "fleet-hosts-list":
                hosts = r_body.get("hosts")
                if not isinstance(hosts, list):
                    return _deny(
                        policy.REJECTED_UNEXPECTED_RESULT,
                        "inventory",
                        f"GET {full_path}",
                        "hosts payload must contain a hosts array",
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                    )
                for raw_host in hosts:
                    if not isinstance(raw_host, Mapping):
                        return _deny(
                            policy.REJECTED_UNEXPECTED_RESULT,
                            "inventory",
                            f"GET {full_path}",
                            "host entry must be an object",
                            handshake_disposition=hs.disposition,
                            server_version=hs.server_version,
                            edition=hs.edition,
                            capabilities=hs.capabilities,
                            attempts=total_attempts,
                            waits=all_waits,
                        )
                    projected, host_dropped = _project_host_record(raw_host)
                    dropped_fields.update(host_dropped)
                    records.append(projected)
            elif op_spec.id == "fleet-hosts-count":
                count = r_body.get("count")
                if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                    return _deny(
                        policy.REJECTED_UNEXPECTED_RESULT,
                        "inventory",
                        f"GET {full_path}",
                        "hosts/count must return a non-negative integer",
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                    )
            elif op_spec.id == "fleet-teams-list":
                teams = r_body.get("teams")
                if not isinstance(teams, list):
                    return _deny(
                        policy.REJECTED_UNEXPECTED_RESULT,
                        "inventory",
                        f"GET {full_path}",
                        "teams payload must contain a teams array",
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                    )
                for team in teams:
                    if isinstance(team, Mapping):
                        records.append(
                            {
                                "record_kind": "fleet_team",
                                "collection_target": "user_data",
                                "source_record_id": str(team.get("id", "unknown")),
                                "fields": {
                                    "team_id": team.get("id"),
                                    "name": team.get("name"),
                                },
                                "field_status": {
                                    "team_id": "present" if "id" in team else "omitted",
                                    "name": "present" if "name" in team else "omitted",
                                },
                            }
                        )
            elif op_spec.id == "fleet-software-versions":
                software = r_body.get("software")
                if not isinstance(software, list):
                    return _deny(
                        policy.REJECTED_UNEXPECTED_RESULT,
                        "inventory",
                        f"GET {full_path}",
                        "software/versions payload must contain a software array",
                        handshake_disposition=hs.disposition,
                        server_version=hs.server_version,
                        edition=hs.edition,
                        capabilities=hs.capabilities,
                        attempts=total_attempts,
                        waits=all_waits,
                    )
                for item in software:
                    if isinstance(item, Mapping):
                        records.append(
                            {
                                "record_kind": "fleet_software_version",
                                "collection_target": "software_catalog",
                                "source_record_id": str(item.get("id", "unknown")),
                                "fields": {
                                    "name": item.get("name"),
                                    "version": item.get("version"),
                                    "source": item.get("source"),
                                },
                                "field_status": {
                                    "name": "present" if "name" in item else "omitted",
                                    "version": "present" if "version" in item else "omitted",
                                    "source": "present" if "source" in item else "omitted",
                                },
                            }
                        )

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

        if dropped_fields:
            partial_reasons.append(
                "dropped_sensitive_fields:" + ",".join(sorted(dropped_fields))
            )

        if not records:
            final_disposition = policy.ACCEPTED_EMPTY
            detail = "read succeeded with 0 inventory records"
        elif partial_reasons:
            final_disposition = policy.ACCEPTED_PARTIAL
            detail = "; ".join(partial_reasons)
        else:
            final_disposition = policy.ACCEPTED
            detail = f"read succeeded with {len(records)} bounded record(s)"

        health = policy.build_health_event(
            case_id=case_id,
            config=self.config,
            phase="inventory",
            operation=",".join(f"GET {p}" for p, _, _ in validated_ops) or "handshake",
            disposition=final_disposition,
            attempts=total_attempts,
            retry_waits_seconds=all_waits,
            detail=detail,
            edition=hs.edition,
            capabilities_discovered=len(hs.capabilities.get("operations", {})),
            extra_secrets=extra_secrets,
            extra_redacted_fields=sorted(dropped_fields),
        )
        return ConnectorResult(
            case_id=case_id,
            disposition=final_disposition,
            handshake_disposition=hs.disposition,
            server_version=hs.server_version,
            edition=hs.edition,
            capabilities=hs.capabilities,
            requests_made=tuple(getattr(self.transport, "requests", ())),
            attempts=total_attempts,
            retry_waits_seconds=tuple(all_waits),
            records=tuple(records),
            dropped_fields=tuple(sorted(dropped_fields)),
            health_event=health,
            detail=detail,
        )


def build_observations(
    result: ConnectorResult,
    *,
    source_id: str,
    device_id: str,
    observation_id_prefix: str = "20000000-0000-4000-8000-",
    observed_at: str,
    ingested_at: str,
    collector_version: str = "fleet-server-integration-1",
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
        quality_state = (
            "partial"
            if result.disposition == policy.ACCEPTED_PARTIAL
            or "omitted" in (record.get("field_status") or {}).values()
            else "observed"
        )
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
    """Validate the Fleet server integration replay fixture; fail closed on errors."""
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

    boundary = _mapping(fixture["connector_boundary"], "connector_boundary")
    if boundary.get("https_only") is not True or boundary.get("tls_verify_required") is not True:
        _fail("connector_boundary", "HTTPS and TLS verification must be strictly required")
    if boundary.get("read_only") is not True or boundary.get("allow_enrollment_or_writes") is not False:
        _fail("connector_boundary", "connector must be read-only with writes disallowed")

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
        _string_list(expected["dropped_fields"], f"{where}.expected.dropped_fields")
        if not isinstance(expected["requests_made"], list):
            _fail(f"{where}.expected.requests_made", "expected list")

    uncovered = REQUIRED_TAGS - seen_tags
    if uncovered:
        _fail("cases", f"missing required replay coverage tags: {sorted(uncovered)}")
    return fixture


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate ``fleet-server-integration.json`` from disk."""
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
    """Execute one fixture case through the offline FleetServerConnector."""
    config = _build_operator_config(case["config"])
    token = case["credentials"].get("token")
    transport = MockRestTransport(case["responses"])
    connector = FleetServerConnector(config, lambda: token, transport)
    return connector.execute(
        str(case["id"]),
        case["operations"],
        recorded_osquery=case.get("recorded_osquery"),
    )


def replay(fixture: Mapping[str, Any]) -> tuple[ConnectorResult, ...]:
    """Replay every case in a validated Fleet server fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def render_boundary_table() -> str:
    """Render the approved Fleet REST operation boundary table as Markdown."""
    lines = [
        "| id | method | path | editions | host OS | permission | phase | gates |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for op in policy.APPROVED_OPERATIONS:
        lines.append(
            f"| `{op.id}` | `{op.method}` | `{op.path_template}` | "
            f"{', '.join(sorted(op.editions))} | {', '.join(sorted(op.host_oses))} | "
            f"{op.permission} | {op.phase} | {', '.join(op.gates) or 'none'} |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay fixture cases as Markdown."""
    lines = [
        "| case | operations | expected disposition | handshake | attempts | health status |",
        "|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        ops = ", ".join(f"`{op['method']} {op['path']}`" for op in case["operations"])
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | {ops} | `{exp['disposition']}` | "
            f"`{exp['handshake_disposition'] or 'none'}` | {exp['attempts']} | "
            f"`{exp['health_status']}` |"
        )
    return "\n".join(lines)
