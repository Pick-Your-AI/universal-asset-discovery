"""Authorized managed-device loopback adapter & verifier (UAD-E18-WP17-T01 #1359, ST01 #1381).

Exercises allowlisted synthetic management endpoint responses in both an
in-memory authorized fixture endpoint and a real loopback (127.0.0.1) HTTP
fixture server without credentials, probing, scanning, or fallback enumeration.

Integrates directly with the repository's existing contracts:
  - ``collectors/network/import/inventory_import.py`` (RFC OID allowlist & secret/scan keys)
  - ``collectors/apple/mdm/apple_mdm.py`` & ``apple_mdm_policy.py`` (read-only Apple MDM parser)
  - ``schemas/observations/observation-envelope/observation_envelope.py`` (v2 envelope validation)
  - ``packages/uad_provenance/source_provenance.py`` (SHA-256 digests & canonical serialization)

100% offline, Python 3.12+ stdlib only, synthetic fixtures only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import http.client
import http.server
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import threading
from typing import Any, Protocol
from urllib.parse import urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "sources" / "e18-wp17-managed-device-fixtures.json"
)


def _load_repo_module(mod_name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {relative_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


inventory_import = _load_repo_module(
    "e18_wp17_dep_inventory_import",
    "collectors/network/import/inventory_import.py",
)
apple_mdm_policy = _load_repo_module(
    "apple_mdm_policy",
    "collectors/apple/mdm/apple_mdm_policy.py",
)
apple_mdm = _load_repo_module(
    "e18_wp17_dep_apple_mdm",
    "collectors/apple/mdm/apple_mdm.py",
)
observation_envelope = _load_repo_module(
    "e18_wp17_dep_observation_envelope",
    "schemas/observations/observation-envelope/observation_envelope.py",
)

ADAPTER_VERSION = "managed-inventory-adapter-1a"
SCHEMA_VERSION = "1.0.0"

ALLOWED_EXECUTION_GRADES = frozenset(
    {"F0-synthetic-offline", "F1-replay-golden", "approved-isolated-runner"}
)

EXTRA_SECRET_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "bearer",
        "token",
        "secret",
        "client_secret",
        "authorization",
    }
)
FORBIDDEN_SECRET_KEYS = inventory_import.SECRET_KEYS | EXTRA_SECRET_KEYS

EXTRA_SCAN_KEYS = frozenset(
    {
        "cidr",
        "subnet_sweep",
        "port_scan",
        "fallback_enumerate",
        "enumerate_all",
        "scan_subnet",
    }
)
FORBIDDEN_SCAN_KEYS = inventory_import.SCAN_KEYS | EXTRA_SCAN_KEYS

SENSITIVE_REST_HARDWARE_FIELDS = frozenset(
    {"serial_number", "primary_mac", "hostname", "udid", "imei", "meid", "ip_address"}
)
ALLOWED_REST_HARDWARE_FIELDS = frozenset(
    {
        "manufacturer",
        "product_family",
        "model",
        "hardware_revision",
        "architecture",
        "serial_number",
        "primary_mac",
        "hostname",
    }
)
ALLOWED_REST_SOFTWARE_FIELDS = frozenset({"os_name", "os_version"})
ALLOWED_REST_TOP_KEYS = frozenset(
    {
        "schema_version",
        "device_id",
        "source_record_id",
        "protocol",
        "observed_at",
        "management_state",
        "hardware",
        "software",
    }
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class OutcomeState(str, Enum):
    """Mutually exclusive adapter outcomes for managed-device queries."""

    HEALTHY = "healthy"
    STALE = "stale"
    UNAVAILABLE = "unavailable"
    DENIED = "denied"
    UNSUPPORTED = "unsupported"
    INCOMPATIBLE_DATA = "incompatible_data"


@dataclass(frozen=True)
class SyntheticClock:
    """Deterministic UTC clock for staleness and ingested_at evaluation."""

    now: str
    staleness_threshold_seconds: int = 900

    def __post_init__(self) -> None:
        if parse_utc_iso(self.now) is None:
            raise ValueError(f"SyntheticClock.now must be ISO-8601 UTC: {self.now!r}")
        if self.staleness_threshold_seconds <= 0:
            raise ValueError("staleness_threshold_seconds must be > 0")

    def now_dt(self) -> datetime:
        parsed = parse_utc_iso(self.now)
        assert parsed is not None
        return parsed

    def now_iso(self) -> str:
        return self.now


def parse_utc_iso(value: Any) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string; return None if invalid or non-UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    if not (value.endswith("Z") or value.endswith("+00:00")):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    offset = parsed.utcoffset()
    if offset is None or offset.total_seconds() != 0:
        return None
    return parsed


def load_fixture(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    """Load the synthetic managed-device fixture JSON from disk."""
    return json.loads(path.read_text(encoding="utf-8"))


def _is_loopback_host(host: str) -> bool:
    if host in _LOOPBACK_HOSTS or host.endswith(".synthetic.invalid"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _sanitize_origin(scheme: str, host: str, port: int | None, path: str) -> str:
    """Build a credential-free, query-free, fragment-free origin locator."""
    clean_path = path.split("?", 1)[0].split("#", 1)[0]
    if port is not None:
        return f"{scheme}://{host}:{port}{clean_path}"
    return f"{scheme}://{host}{clean_path}"


def _find_forbidden_keys(
    value: Any, *, key_set: frozenset[str], path: str = "$"
) -> list[str]:
    """Return paths of any forbidden keys without copying their values."""
    hits: list[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_lower = str(key).lower()
            child_path = f"{path}.{key}"
            if key_lower in key_set:
                hits.append(child_path)
            hits.extend(_find_forbidden_keys(child, key_set=key_set, path=child_path))
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            hits.extend(_find_forbidden_keys(child, key_set=key_set, path=f"{path}[{idx}]"))
    return hits


@dataclass(frozen=True)
class RequestSpec:
    """Single bounded inventory read request against an authorized endpoint."""

    endpoint_id: str
    scheme: str
    host: str
    port: int
    path: str
    method: str
    device_id: str
    protocol: str
    operation: str
    protocol_meta: Mapping[str, Any] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RecordedRequest:
    """Audit record captured by RequestRecorder (never contains credential values)."""

    endpoint_id: str
    origin: str
    method: str
    device_id: str
    protocol: str
    operation: str
    allowlisted: bool
    dispatched: bool
    disposition: str
    reason_code: str | None
    recorded_at: str


class RequestRecorder:
    """Injected recorder capturing every pre-wire check and outbound request."""

    def __init__(self) -> None:
        self._records: list[RecordedRequest] = []

    @property
    def records(self) -> tuple[RecordedRequest, ...]:
        return tuple(self._records)

    @property
    def dispatched_requests(self) -> tuple[RecordedRequest, ...]:
        return tuple(r for r in self._records if r.dispatched)

    @property
    def outside_allowlist_dispatches(self) -> tuple[RecordedRequest, ...]:
        return tuple(r for r in self._records if r.dispatched and not r.allowlisted)

    def record(self, entry: RecordedRequest) -> None:
        self._records.append(entry)

    def assert_no_requests_outside_allowlist(self) -> None:
        dispatched_bad = self.outside_allowlist_dispatches
        if dispatched_bad:
            raise AssertionError(
                f"dispatched request(s) outside allowlist: {dispatched_bad!r}"
            )


@dataclass(frozen=True)
class AllowlistPolicy:
    """Strict pre-wire allowlist for hosts, schemes, paths, devices, and protocols."""

    allowed_hosts: frozenset[str]
    allowed_schemes: frozenset[str]
    allowed_path_templates: frozenset[str]
    allowed_device_ids: frozenset[str]
    allowed_protocols: Mapping[str, Mapping[str, Any]]
    allowed_ports: frozenset[int] | None = None
    loopback_only: bool = True

    @classmethod
    def from_fixture(
        cls, raw_allowlist: Mapping[str, Any], *, allowed_ports: frozenset[int] | None = None
    ) -> "AllowlistPolicy":
        return cls(
            allowed_hosts=frozenset(raw_allowlist["allowed_hosts"]),
            allowed_schemes=frozenset(raw_allowlist["allowed_schemes"]),
            allowed_path_templates=frozenset(raw_allowlist["allowed_path_templates"]),
            allowed_device_ids=frozenset(raw_allowlist["allowed_device_ids"]),
            allowed_protocols={
                k: dict(v) for k, v in raw_allowlist["allowed_protocols"].items()
            },
            allowed_ports=allowed_ports,
            loopback_only=True,
        )

    def expected_paths_for_device(self, device_id: str) -> frozenset[str]:
        return frozenset(
            tpl.replace("{device_id}", device_id) for tpl in self.allowed_path_templates
        )

    def evaluate(self, req: RequestSpec) -> tuple[bool, OutcomeState | None, str | None]:
        """Validate a RequestSpec fail-closed before any transport call."""
        # Reject any credential-bearing headers or host/path userinfo/query/fragment.
        header_secret_hits = _find_forbidden_keys(
            {k.lower(): v for k, v in req.headers.items()},
            key_set=FORBIDDEN_SECRET_KEYS,
            path="headers",
        )
        if header_secret_hits:
            return False, OutcomeState.DENIED, "secret_present"
        if "@" in req.host or "?" in req.path or "#" in req.path:
            return False, OutcomeState.DENIED, "origin_credentials_or_query_disallowed"
        if req.scheme not in self.allowed_schemes:
            return False, OutcomeState.UNSUPPORTED, "unsupported_scheme"
        if req.host not in self.allowed_hosts:
            return False, OutcomeState.DENIED, "host_not_allowlisted"
        if self.loopback_only and not _is_loopback_host(req.host):
            return False, OutcomeState.DENIED, "non_loopback_host_disallowed"
        if not isinstance(req.port, int) or not 1 <= req.port <= 65535:
            return False, OutcomeState.DENIED, "invalid_port"
        if self.allowed_ports is not None and req.port not in self.allowed_ports:
            return False, OutcomeState.DENIED, "port_not_allowlisted"
        if "/" in req.device_id or not _UUID_RE.fullmatch(req.device_id):
            return False, OutcomeState.UNSUPPORTED, "invalid_device_id"
        if req.device_id not in self.allowed_device_ids:
            return False, OutcomeState.UNSUPPORTED, "device_not_allowlisted"
        if req.path not in self.expected_paths_for_device(req.device_id):
            return False, OutcomeState.DENIED, "path_not_allowlisted"
        if req.method != "GET":
            return False, OutcomeState.UNSUPPORTED, "non_read_only_operation"

        proto_cfg = self.allowed_protocols.get(req.protocol)
        if proto_cfg is None:
            return False, OutcomeState.UNSUPPORTED, "unsupported_protocol"

        scan_hits = _find_forbidden_keys(
            dict(req.protocol_meta), key_set=FORBIDDEN_SCAN_KEYS, path="protocol_meta"
        )
        if scan_hits:
            return False, OutcomeState.DENIED, "active_probe_disallowed"

        secret_hits = _find_forbidden_keys(
            dict(req.protocol_meta), key_set=FORBIDDEN_SECRET_KEYS, path="protocol_meta"
        )
        if secret_hits:
            return False, OutcomeState.DENIED, "secret_present"

        if req.operation not in proto_cfg.get("operations", ()):
            return False, OutcomeState.UNSUPPORTED, "non_read_only_operation"

        if req.protocol == "snmpv3-authpriv-snapshot":
            snmp_ver = req.protocol_meta.get("snmp_version", 3)
            sec_level = req.protocol_meta.get("security_level", "authPriv")
            if snmp_ver != 3:
                return False, OutcomeState.UNSUPPORTED, "insecure_transport"
            if sec_level != "authPriv":
                return False, OutcomeState.UNSUPPORTED, "insecure_security_level"

        return True, None, None

    def is_redirect_target_allowed(self, location: str) -> bool:
        """Check whether a redirect URI stays strictly inside the allowlist."""
        parts = urlsplit(location)
        if parts.username or parts.password or "@" in parts.netloc:
            return False
        if parts.scheme not in self.allowed_schemes:
            return False
        host = parts.hostname or ""
        if host not in self.allowed_hosts:
            return False
        if self.loopback_only and not _is_loopback_host(host):
            return False
        return True


@dataclass(frozen=True)
class TransportResponse:
    """Raw HTTP-style response returned by an authorized fixture endpoint."""

    http_status: int
    headers: Mapping[str, str]
    raw_bytes: bytes
    connection_error: str | None = None


class EndpointTransport(Protocol):
    """Injected transport interface (in-memory or real loopback HTTP)."""

    def send(self, req: RequestSpec) -> TransportResponse:
        ...


class InMemoryAuthorizedEndpoint:
    """Deterministic in-memory mock management endpoint without credentials."""

    def __init__(self, *, allow_unauthenticated: bool = True) -> None:
        self.allow_unauthenticated = allow_unauthenticated
        self._queued: list[TransportResponse] = []
        self._by_path: dict[tuple[str, str], TransportResponse] = {}
        self.received_paths: list[tuple[str, str]] = []

    def set_next_response(
        self,
        *,
        http_status: int,
        body: Any = None,
        raw_bytes: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        connection_error: str | None = None,
    ) -> None:
        encoded = (
            raw_bytes
            if raw_bytes is not None
            else json.dumps(body if body is not None else {}, sort_keys=True).encode("utf-8")
        )
        self._queued.append(
            TransportResponse(
                http_status=http_status,
                headers=dict(headers or {"Content-Type": "application/json"}),
                raw_bytes=encoded,
                connection_error=connection_error,
            )
        )

    def register_route(
        self,
        method: str,
        path: str,
        *,
        http_status: int,
        body: Any = None,
        raw_bytes: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        connection_error: str | None = None,
    ) -> None:
        encoded = (
            raw_bytes
            if raw_bytes is not None
            else json.dumps(body if body is not None else {}, sort_keys=True).encode("utf-8")
        )
        self._by_path[(method, path)] = TransportResponse(
            http_status=http_status,
            headers=dict(headers or {"Content-Type": "application/json"}),
            raw_bytes=encoded,
            connection_error=connection_error,
        )

    def send(self, req: RequestSpec) -> TransportResponse:
        self.received_paths.append((req.method, req.path))
        if self._queued:
            return self._queued.pop(0)
        if (req.method, req.path) in self._by_path:
            return self._by_path[(req.method, req.path)]
        return TransportResponse(
            http_status=404,
            headers={"Content-Type": "application/json"},
            raw_bytes=json.dumps({"error": "not_found"}).encode("utf-8"),
        )


class LoopbackHttpFixtureEndpoint:
    """HTTP/1.1 wire-level loopback fixture endpoint over an in-process socketpair.

    Exercises real stdlib HTTP/1.1 request/response framing (headers, status codes,
    Content-Length, Location redirects, and server access_log) with zero external
    network connections and zero credentials.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current_mode: str = "healthy"
        self._mode_responses: dict[str, tuple[int, bytes, dict[str, str]]] = {}
        self.access_log: list[dict[str, Any]] = []

    def set_mode(self, mode: str) -> None:
        with self._lock:
            self._current_mode = mode

    def configure_mode(
        self,
        mode: str,
        *,
        http_status: int,
        body: Any = None,
        raw_bytes: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        encoded = (
            raw_bytes
            if raw_bytes is not None
            else json.dumps(body if body is not None else {}, sort_keys=True).encode("utf-8")
        )
        with self._lock:
            self._mode_responses[mode] = (
                http_status,
                encoded,
                dict(headers or {"Content-Type": "application/json"}),
            )

    def handle_wire_request(self, raw_http_request: bytes) -> bytes:
        """Parse an HTTP/1.1 request over a local socketpair and emit HTTP/1.1 bytes."""
        server_sock, peer_sock = socket.socketpair()
        try:
            peer_sock.sendall(raw_http_request)
            peer_sock.shutdown(socket.SHUT_WR)
            rfile = server_sock.makefile("rb")
            request_line = rfile.readline().decode("iso-8859-1").rstrip("\r\n")
            parts = request_line.split(" ")
            method = parts[0] if len(parts) >= 1 else ""
            path = parts[1] if len(parts) >= 2 else ""
            req_headers: dict[str, str] = {}
            while True:
                line = rfile.readline().decode("iso-8859-1")
                if line in ("\r\n", "\n", ""):
                    break
                if ":" in line:
                    k, v = line.split(":", 1)
                    req_headers[k.strip().lower()] = v.strip()

            with self._lock:
                mode = self._current_mode
                self.access_log.append(
                    {
                        "method": method,
                        "path": path,
                        "mode": mode,
                        "has_auth_header": "authorization" in req_headers,
                    }
                )
                entry = self._mode_responses.get(mode)

            if entry is None:
                status = 500
                payload = json.dumps({"error": "mode_not_configured"}).encode("utf-8")
                hdrs = {"Content-Type": "application/json"}
            else:
                status, payload, hdrs = entry

            reason = http.client.responses.get(status, "Unknown")
            head_lines = [f"HTTP/1.1 {status} {reason}"]
            for k, v in hdrs.items():
                head_lines.append(f"{k}: {v}")
            head_lines.append(f"Content-Length: {len(payload)}")
            head_lines.append("Connection: close")
            wire_response = ("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1") + payload
            server_sock.sendall(wire_response)
            server_sock.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            while True:
                chunk = peer_sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            server_sock.close()
            peer_sock.close()


class LoopbackWireTransport:
    """Stdlib http.client.HTTPResponse parser bound to an authorized loopback endpoint."""

    def __init__(self, endpoint: LoopbackHttpFixtureEndpoint) -> None:
        self.endpoint = endpoint

    def send(self, req: RequestSpec) -> TransportResponse:
        if not _is_loopback_host(req.host):
            raise AssertionError(f"Refusing non-loopback HTTP request to {req.host!r}")
        lines = [
            f"{req.method} {req.path} HTTP/1.1",
            f"Host: {req.host}:{req.port}",
            "Connection: close",
        ]
        for k, v in req.headers.items():
            lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
        raw_resp = self.endpoint.handle_wire_request(raw_req)

        client_sock, feed_sock = socket.socketpair()
        try:
            feed_sock.sendall(raw_resp)
            feed_sock.close()
            resp = http.client.HTTPResponse(client_sock)
            resp.begin()
            body = resp.read()
            headers = {k: v for k, v in resp.getheaders()}
            return TransportResponse(
                http_status=resp.status,
                headers=headers,
                raw_bytes=body,
            )
        finally:
            client_sock.close()


@dataclass(frozen=True)
class UnsupportedInputRecord:
    """Explicit record of an unsupported protocol, operation, OID, device, or field."""

    category: str
    identifier: str
    reason_code: str
    detail: str


@dataclass(frozen=True)
class AdapterResult:
    """Typed outcome of a single authorized managed-device inventory query."""

    outcome: OutcomeState
    reason_code: str | None
    origin: str
    device_id: str
    protocol: str
    operation: str
    observed_at: str | None
    ingested_at: str
    requests_made: int
    fallback_attempted: bool
    raw_digest: str | None
    user_data_envelope: dict[str, Any] | None
    catalog_projection: dict[str, Any] | None
    redacted_fields: tuple[str, ...]
    unknown_fields: tuple[str, ...]
    unsupported_inputs: tuple[UnsupportedInputRecord, ...]
    operational_approval_granted: bool = False
    passive_discovery_only: bool = True
    compute_opt_in_granted: bool = False


class ManagedInventoryAdapter:
    """Read-only authorized managed-device adapter with fail-closed allowlist."""

    def __init__(
        self,
        *,
        policy: AllowlistPolicy,
        transport: EndpointTransport,
        recorder: RequestRecorder,
        tenant_id: str,
        source_id: str,
        consent_event_id: str,
    ) -> None:
        self.policy = policy
        self.transport = transport
        self.recorder = recorder
        self.tenant_id = tenant_id
        self.source_id = source_id
        self.consent_event_id = consent_event_id

    def fetch_device_inventory(
        self,
        req: RequestSpec,
        *,
        clock: SyntheticClock,
        consent_granted: bool = True,
        compute_opt_in_granted: bool = False,
    ) -> AdapterResult:
        """Fetch and classify one allowlisted endpoint response without fallback."""
        origin = _sanitize_origin(req.scheme, req.host, req.port, req.path)
        ingested_at = clock.now_iso()

        if compute_opt_in_granted:
            self.recorder.record(
                RecordedRequest(
                    endpoint_id=req.endpoint_id,
                    origin=origin,
                    method=req.method,
                    device_id=req.device_id,
                    protocol=req.protocol,
                    operation=req.operation,
                    allowlisted=False,
                    dispatched=False,
                    disposition="blocked_prewire",
                    reason_code="compute_opt_in_disallowed_for_passive_discovery",
                    recorded_at=ingested_at,
                )
            )
            return self._failure_result(
                outcome=OutcomeState.DENIED,
                reason_code="compute_opt_in_disallowed_for_passive_discovery",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=0,
                raw_digest=None,
            )

        if not consent_granted:
            self.recorder.record(
                RecordedRequest(
                    endpoint_id=req.endpoint_id,
                    origin=origin,
                    method=req.method,
                    device_id=req.device_id,
                    protocol=req.protocol,
                    operation=req.operation,
                    allowlisted=False,
                    dispatched=False,
                    disposition="blocked_prewire",
                    reason_code="consent_missing",
                    recorded_at=ingested_at,
                )
            )
            return self._failure_result(
                outcome=OutcomeState.DENIED,
                reason_code="consent_missing",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=0,
                raw_digest=None,
            )

        allowed, fail_outcome, fail_reason = self.policy.evaluate(req)
        if not allowed:
            assert fail_outcome is not None and fail_reason is not None
            self.recorder.record(
                RecordedRequest(
                    endpoint_id=req.endpoint_id,
                    origin=origin,
                    method=req.method,
                    device_id=req.device_id,
                    protocol=req.protocol,
                    operation=req.operation,
                    allowlisted=False,
                    dispatched=False,
                    disposition="blocked_prewire",
                    reason_code=fail_reason,
                    recorded_at=ingested_at,
                )
            )
            unsupported = (
                (
                    UnsupportedInputRecord(
                        category="request",
                        identifier=f"{req.protocol}:{req.operation}:{req.device_id}",
                        reason_code=fail_reason,
                        detail=f"Blocked pre-wire without fallback: {fail_reason}",
                    ),
                )
                if fail_outcome == OutcomeState.UNSUPPORTED
                else ()
            )
            return self._failure_result(
                outcome=fail_outcome,
                reason_code=fail_reason,
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=0,
                raw_digest=None,
                unsupported_inputs=unsupported,
            )

        self.recorder.record(
            RecordedRequest(
                endpoint_id=req.endpoint_id,
                origin=origin,
                method=req.method,
                device_id=req.device_id,
                protocol=req.protocol,
                operation=req.operation,
                allowlisted=True,
                dispatched=True,
                disposition="dispatched",
                reason_code=None,
                recorded_at=ingested_at,
            )
        )

        resp = self.transport.send(req)
        raw_digest = sha256(resp.raw_bytes) if resp.raw_bytes else None

        if resp.connection_error is not None or resp.http_status in (0, 502, 503, 504):
            return self._failure_result(
                outcome=OutcomeState.UNAVAILABLE,
                reason_code="endpoint_unavailable",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        if resp.http_status in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location") or resp.headers.get("location") or ""
            target_ok = bool(location) and self.policy.is_redirect_target_allowed(location)
            reason = (
                "redirect_not_followed" if target_ok else "redirect_outside_allowlist"
            )
            return self._failure_result(
                outcome=OutcomeState.DENIED,
                reason_code=reason,
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        if resp.http_status in (401, 403):
            return self._failure_result(
                outcome=OutcomeState.DENIED,
                reason_code="access_denied",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        if resp.http_status in (400, 404, 415, 501):
            return self._failure_result(
                outcome=OutcomeState.UNSUPPORTED,
                reason_code="endpoint_unsupported_reply",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
                unsupported_inputs=(
                    UnsupportedInputRecord(
                        category="endpoint_reply",
                        identifier=f"http_{resp.http_status}",
                        reason_code="endpoint_unsupported_reply",
                        detail=f"Endpoint returned HTTP {resp.http_status}; stopped without fallback",
                    ),
                ),
            )

        if resp.http_status != 200:
            return self._failure_result(
                outcome=OutcomeState.UNAVAILABLE,
                reason_code=f"unexpected_http_{resp.http_status}",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        try:
            payload = json.loads(resp.raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._failure_result(
                outcome=OutcomeState.INCOMPATIBLE_DATA,
                reason_code="malformed_json",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        if not isinstance(payload, dict):
            return self._failure_result(
                outcome=OutcomeState.INCOMPATIBLE_DATA,
                reason_code="payload_not_object",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        # Reject secrets or active scan keys before mapping or storing any payload fields.
        if _find_forbidden_keys(payload, key_set=FORBIDDEN_SECRET_KEYS):
            return self._failure_result(
                outcome=OutcomeState.DENIED,
                reason_code="secret_present",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )
        if _find_forbidden_keys(payload, key_set=FORBIDDEN_SCAN_KEYS):
            return self._failure_result(
                outcome=OutcomeState.DENIED,
                reason_code="active_probe_disallowed",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        if payload.get("device_id") != req.device_id:
            return self._failure_result(
                outcome=OutcomeState.INCOMPATIBLE_DATA,
                reason_code="device_id_mismatch",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        observed_at = payload.get("observed_at")
        parsed_obs = parse_utc_iso(observed_at)
        if parsed_obs is None:
            return self._failure_result(
                outcome=OutcomeState.INCOMPATIBLE_DATA,
                reason_code="invalid_timestamp",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        source_record_id = payload.get("source_record_id")
        if not isinstance(source_record_id, str) or not source_record_id.strip():
            return self._failure_result(
                outcome=OutcomeState.INCOMPATIBLE_DATA,
                reason_code="missing_source_record_id",
                origin=origin,
                req=req,
                observed_at=None,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
            )

        age_seconds = (clock.now_dt() - parsed_obs).total_seconds()
        is_stale = age_seconds > clock.staleness_threshold_seconds

        mapped = self._map_protocol_payload(req, payload, origin=origin, ingested_at=ingested_at)
        if mapped["error"] is not None:
            err_outcome, err_code, unsupported_records = mapped["error"]
            return self._failure_result(
                outcome=err_outcome,
                reason_code=err_code,
                origin=origin,
                req=req,
                observed_at=observed_at,
                ingested_at=ingested_at,
                requests_made=1,
                raw_digest=raw_digest,
                unsupported_inputs=unsupported_records,
            )

        unknown_fields: tuple[str, ...] = mapped["unknown_fields"]
        redacted_fields: tuple[str, ...] = mapped["redacted_fields"]
        reasons: list[str] = []
        if is_stale:
            reasons.append("stale_endpoint_reply")
        if unknown_fields:
            reasons.append("partial_unverified_fields")

        if is_stale:
            outcome = OutcomeState.STALE
            quality_state = "partial"
        elif unknown_fields:
            outcome = OutcomeState.HEALTHY
            quality_state = "partial"
        else:
            outcome = OutcomeState.HEALTHY
            quality_state = "observed"

        envelope = self._build_envelope(
            req=req,
            source_record_id=source_record_id,
            observed_at=observed_at,
            ingested_at=ingested_at,
            raw_digest=raw_digest or sha256(canonical(payload)),
            raw_size_bytes=len(resp.raw_bytes),
            normalized_value=mapped["user_data_normalized"],
            quality_state=quality_state,
            quality_reasons=reasons,
        )

        return AdapterResult(
            outcome=outcome,
            reason_code="stale_endpoint_reply" if is_stale else None,
            origin=origin,
            device_id=req.device_id,
            protocol=req.protocol,
            operation=req.operation,
            observed_at=observed_at,
            ingested_at=ingested_at,
            requests_made=1,
            fallback_attempted=False,
            raw_digest=raw_digest,
            user_data_envelope=envelope,
            catalog_projection=mapped["catalog_projection"],
            redacted_fields=redacted_fields,
            unknown_fields=unknown_fields,
            unsupported_inputs=(),
        )

    def _map_protocol_payload(
        self,
        req: RequestSpec,
        payload: Mapping[str, Any],
        *,
        origin: str,
        ingested_at: str,
    ) -> dict[str, Any]:
        if req.protocol == "managed-rest-v1":
            return self._map_rest_payload(req, payload, origin=origin)
        if req.protocol == "snmpv3-authpriv-snapshot":
            return self._map_snmpv3_payload(req, payload, origin=origin)
        if req.protocol == "apple-mdm-inventory":
            return self._map_apple_mdm_payload(req, payload, origin=origin, ingested_at=ingested_at)
        return {
            "error": (
                OutcomeState.UNSUPPORTED,
                "unsupported_protocol",
                (
                    UnsupportedInputRecord(
                        category="protocol",
                        identifier=req.protocol,
                        reason_code="unsupported_protocol",
                        detail=f"Unsupported protocol: {req.protocol}",
                    ),
                ),
            )
        }

    def _map_rest_payload(
        self, req: RequestSpec, payload: Mapping[str, Any], *, origin: str
    ) -> dict[str, Any]:
        unknown_top = sorted(k for k in payload if k not in ALLOWED_REST_TOP_KEYS)
        if unknown_top:
            return {
                "error": (
                    OutcomeState.UNSUPPORTED,
                    "unknown_extension",
                    tuple(
                        UnsupportedInputRecord(
                            category="field",
                            identifier=key,
                            reason_code="unknown_extension",
                            detail=f"Unallowlisted REST payload field: {key}",
                        )
                        for key in unknown_top
                    ),
                )
            }

        hw = payload.get("hardware")
        sw = payload.get("software")
        if not isinstance(hw, Mapping) or not isinstance(sw, Mapping):
            return {
                "error": (
                    OutcomeState.INCOMPATIBLE_DATA,
                    "missing_hardware_or_software_section",
                    (),
                )
            }

        unknown_fields: list[str] = []
        user_hw: dict[str, Any] = {}
        catalog_hw: dict[str, Any] = {}
        redacted: list[str] = []

        for key in sorted(hw):
            if key not in ALLOWED_REST_HARDWARE_FIELDS:
                return {
                    "error": (
                        OutcomeState.UNSUPPORTED,
                        "unknown_extension",
                        (
                            UnsupportedInputRecord(
                                category="field",
                                identifier=f"hardware.{key}",
                                reason_code="unknown_extension",
                                detail=f"Unallowlisted hardware field: {key}",
                            ),
                        ),
                    )
                }
            val = hw[key]
            user_hw[key] = val
            if val is None:
                unknown_fields.append(f"hardware.{key}")
            if key in SENSITIVE_REST_HARDWARE_FIELDS:
                if val is not None:
                    redacted.append(f"hardware.{key}")
            else:
                catalog_hw[key] = val

        user_sw: dict[str, Any] = {}
        catalog_sw: dict[str, Any] = {}
        for key in sorted(sw):
            if key not in ALLOWED_REST_SOFTWARE_FIELDS:
                return {
                    "error": (
                        OutcomeState.UNSUPPORTED,
                        "unknown_extension",
                        (
                            UnsupportedInputRecord(
                                category="field",
                                identifier=f"software.{key}",
                                reason_code="unknown_extension",
                                detail=f"Unallowlisted software field: {key}",
                            ),
                        ),
                    )
                }
            val = sw[key]
            user_sw[key] = val
            catalog_sw[key] = val
            if val is None:
                unknown_fields.append(f"software.{key}")

        return {
            "error": None,
            "unknown_fields": tuple(sorted(unknown_fields)),
            "redacted_fields": tuple(sorted(redacted)),
            "user_data_normalized": {
                "target_collection": "user_data",
                "origin": origin,
                "protocol": req.protocol,
                "management_state": payload.get("management_state", "managed"),
                "hardware": user_hw,
                "software": user_sw,
                "unknown_fields": sorted(unknown_fields),
            },
            "catalog_projection": {
                "hardware_catalog": {
                    "catalog_id": None,
                    "match_confidence": None,
                    "attributes": catalog_hw,
                },
                "software_catalog": {
                    "catalog_id": None,
                    "match_confidence": None,
                    "attributes": catalog_sw,
                },
                "redacted_fields": sorted(redacted),
            },
        }

    def _map_snmpv3_payload(
        self, req: RequestSpec, payload: Mapping[str, Any], *, origin: str
    ) -> dict[str, Any]:
        oid_values = payload.get("oid_values")
        if not isinstance(oid_values, list) or not oid_values:
            return {
                "error": (
                    OutcomeState.INCOMPATIBLE_DATA,
                    "missing_oid_values",
                    (),
                )
            }

        user_oids: list[dict[str, Any]] = []
        catalog_fields: list[dict[str, Any]] = []
        redacted: list[str] = []
        unknown_oids: list[UnsupportedInputRecord] = []

        for entry in oid_values:
            if not isinstance(entry, Mapping) or not isinstance(entry.get("oid"), str):
                return {
                    "error": (
                        OutcomeState.INCOMPATIBLE_DATA,
                        "malformed_oid_entry",
                        (),
                    )
                }
            oid = entry["oid"]
            meta = inventory_import.classify_oid(oid)
            if meta is None:
                unknown_oids.append(
                    UnsupportedInputRecord(
                        category="oid",
                        identifier=oid,
                        reason_code="unknown_oid",
                        detail=f"OID {oid!r} is outside RFC allowlist; never fetched",
                    )
                )
                continue
            val = entry.get("value")
            user_oids.append(
                {
                    "oid": oid,
                    "name": meta["name"],
                    "rfc": meta["rfc"],
                    "value": val,
                }
            )
            if meta["scope"] == "user_data_only":
                redacted.append(meta["name"])
            else:
                catalog_fields.append(
                    {
                        "name": meta["name"],
                        "rfc": meta["rfc"],
                        "value": val,
                    }
                )

        if unknown_oids:
            return {
                "error": (
                    OutcomeState.UNSUPPORTED,
                    "unknown_oid",
                    tuple(unknown_oids),
                )
            }

        return {
            "error": None,
            "unknown_fields": (),
            "redacted_fields": tuple(sorted(set(redacted))),
            "user_data_normalized": {
                "target_collection": "user_data",
                "origin": origin,
                "protocol": req.protocol,
                "management_state": payload.get("management_state", "managed"),
                "oid_values": user_oids,
            },
            "catalog_projection": {
                "hardware_catalog": {
                    "catalog_id": None,
                    "match_confidence": None,
                    "attributes": {"oid_fields": catalog_fields},
                },
                "software_catalog": {
                    "catalog_id": None,
                    "match_confidence": None,
                    "attributes": {},
                },
                "redacted_fields": sorted(set(redacted)),
            },
        }

    def _map_apple_mdm_payload(
        self,
        req: RequestSpec,
        payload: Mapping[str, Any],
        *,
        origin: str,
        ingested_at: str,
    ) -> dict[str, Any]:
        del ingested_at
        enrollment_mode = payload.get("enrollment_mode", apple_mdm_policy.UNKNOWN_ENROLLMENT)
        mdm_response = payload.get("mdm_response")
        if not isinstance(mdm_response, Mapping):
            return {
                "error": (
                    OutcomeState.INCOMPATIBLE_DATA,
                    "missing_mdm_response",
                    (),
                )
            }
        scope = apple_mdm.QueryScope(
            tenant_id=self.tenant_id,
            device_id=req.device_id,
            enrollment_mode=enrollment_mode,
            command=req.operation,
            queried_at=payload["observed_at"],
        )
        parsed = apple_mdm.parse_inventory_response(mdm_response, scope)
        if parsed.status in (apple_mdm.STATUS_UNSUPPORTED, apple_mdm.STATUS_DENIED):
            mapped_outcome = (
                OutcomeState.DENIED
                if parsed.status == apple_mdm.STATUS_DENIED
                else OutcomeState.UNSUPPORTED
            )
            return {
                "error": (
                    mapped_outcome,
                    parsed.partial_reasons[0] if parsed.partial_reasons else parsed.status,
                    tuple(
                        UnsupportedInputRecord(
                            category="mdm_command",
                            identifier=req.operation,
                            reason_code=reason,
                            detail=f"Apple MDM parser returned {parsed.status}: {reason}",
                        )
                        for reason in parsed.partial_reasons
                    ),
                )
            }

        user_only = set(apple_mdm_policy.DEVICE_INFORMATION_USER_DATA)
        catalog_device_info = {
            k: v
            for k, v in parsed.device_information.items()
            if k not in user_only
        }
        redacted = sorted(
            set(parsed.redacted_fields)
            | (set(parsed.device_information) & user_only)
        )
        return {
            "error": None,
            "unknown_fields": (),
            "redacted_fields": tuple(redacted),
            "user_data_normalized": {
                "target_collection": "user_data",
                "origin": origin,
                "protocol": req.protocol,
                "management_state": payload.get("management_state", "managed"),
                "enrollment_mode": enrollment_mode,
                "device_information": dict(parsed.device_information),
                "installed_applications": [dict(a) for a in parsed.installed_applications],
                "security_info": dict(parsed.security_info),
            },
            "catalog_projection": {
                "hardware_catalog": {
                    "catalog_id": None,
                    "match_confidence": None,
                    "attributes": catalog_device_info,
                },
                "software_catalog": {
                    "catalog_id": None,
                    "match_confidence": None,
                    "attributes": {"applications": [dict(a) for a in parsed.installed_applications]},
                },
                "redacted_fields": redacted,
            },
        }

    def _build_envelope(
        self,
        *,
        req: RequestSpec,
        source_record_id: str,
        observed_at: str,
        ingested_at: str,
        raw_digest: str,
        raw_size_bytes: int,
        normalized_value: Mapping[str, Any],
        quality_state: str,
        quality_reasons: list[str],
    ) -> dict[str, Any]:
        obs_seed = f"{self.tenant_id}\x1f{self.source_id}\x1f{source_record_id}\x1f{raw_digest}"
        observation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, obs_seed))
        idem = observation_envelope.idempotency_key(
            self.tenant_id, self.source_id, source_record_id
        )
        envelope: dict[str, Any] = {
            "tenant_id": self.tenant_id,
            "device_id": req.device_id,
            "observation_id": observation_id,
            "idempotency_key": idem,
            "source_id": self.source_id,
            "source_record_id": source_record_id,
            "observed_at": observed_at,
            "ingested_at": ingested_at,
            "clock": {
                "origin": "source_record",
                "quality": "synchronized",
                "skew_ms": 0,
            },
            "collector_version": ADAPTER_VERSION,
            "schema_version": "2.0.0",
            "consent": {
                "purpose": "passive_discovery",
                "consent_event_id": self.consent_event_id,
            },
            "payload_schema": {
                "id": "uad.payload.managed_device_inventory",
                "version": SCHEMA_VERSION,
            },
            "raw_ref": {
                "digest": raw_digest,
                "size_bytes": max(1, raw_size_bytes),
                "media_type": "application/json",
                "location": f"raw-store://{self.tenant_id}/{req.device_id}/{source_record_id}",
            },
            "normalized_value": dict(normalized_value),
            "catalog_id": None,
            "match_confidence": None,
            "quality": {
                "state": quality_state,
                "reasons": quality_reasons,
            },
        }
        return envelope

    @staticmethod
    def _failure_result(
        *,
        outcome: OutcomeState,
        reason_code: str,
        origin: str,
        req: RequestSpec,
        observed_at: str | None,
        ingested_at: str,
        requests_made: int,
        raw_digest: str | None,
        unsupported_inputs: tuple[UnsupportedInputRecord, ...] = (),
    ) -> AdapterResult:
        return AdapterResult(
            outcome=outcome,
            reason_code=reason_code,
            origin=origin,
            device_id=req.device_id,
            protocol=req.protocol,
            operation=req.operation,
            observed_at=observed_at,
            ingested_at=ingested_at,
            requests_made=requests_made,
            fallback_attempted=False,
            raw_digest=raw_digest,
            user_data_envelope=None,
            catalog_projection=None,
            redacted_fields=(),
            unknown_fields=(),
            unsupported_inputs=unsupported_inputs,
        )


def build_request_spec(raw: Mapping[str, Any]) -> RequestSpec:
    """Construct a RequestSpec from a synthetic fixture case dictionary."""
    return RequestSpec(
        endpoint_id=str(raw["endpoint_id"]),
        scheme=str(raw["scheme"]),
        host=str(raw["host"]),
        port=int(raw["port"]),
        path=str(raw["path"]),
        method=str(raw["method"]),
        device_id=str(raw["device_id"]),
        protocol=str(raw["protocol"]),
        operation=str(raw["operation"]),
        protocol_meta=dict(raw.get("protocol_meta", {})),
        headers=dict(raw.get("headers", {})),
    )


def verify_fixture_case(
    fixture: Mapping[str, Any], case: Mapping[str, Any]
) -> AdapterResult:
    """Execute one fixture case against an InMemoryAuthorizedEndpoint with recorder."""
    ident = fixture["identities"]
    clock = SyntheticClock(
        now=fixture["synthetic_clock"]["now"],
        staleness_threshold_seconds=fixture["synthetic_clock"]["staleness_threshold_seconds"],
    )
    policy = AllowlistPolicy.from_fixture(fixture["allowlist"])
    endpoint = InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
    reply = case.get("endpoint_reply")
    if reply is not None:
        endpoint.set_next_response(
            http_status=reply["http_status"],
            body=reply.get("body"),
            headers=reply.get("headers"),
        )
    recorder = RequestRecorder()
    adapter = ManagedInventoryAdapter(
        policy=policy,
        transport=endpoint,
        recorder=recorder,
        tenant_id=ident["tenant_id"],
        source_id=ident["source_id"],
        consent_event_id=ident["consent_event_id"],
    )
    req = build_request_spec(case["request"])
    result = adapter.fetch_device_inventory(req, clock=clock)
    recorder.assert_no_requests_outside_allowlist()
    assert len(recorder.dispatched_requests) == result.requests_made
    return result
