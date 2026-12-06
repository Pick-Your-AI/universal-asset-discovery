"""Read-only BOINC GUI RPC client (E04-WP11-T01 / #368).

A bounded, version-scoped XML-over-TCP client for the local BOINC GUI RPC
surface. The allowlist contains only passive read operations plus the auth
handshake; every mutating RPC is rejected before any byte is written to the
transport, non-loopback endpoints are refused, replies are bounded by size
and time, and credentials never enter this module, its fixtures, or its
logs (auth secrets are supplied by an injectable provider at call time).

Standard library only (Python 3.12+). This module lives in a hyphenated
directory and is imported flat by its test file.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

PINNED_REVISION = "2feb97963f86a2e483d399adbf627696b8b05b82"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 31416
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_REPLY_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_REQUEST_BYTES = 4096

FRAME_DELIMITER = "\x03"
REQUEST_WRAPPER = "boinc_gui_rpc_request"
REPLY_WRAPPER = "boinc_gui_rpc_reply"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

#: Version-scoped allowlist: passive reads only.
ALLOWED_RPC_OPS = frozenset(
    {
        "get_state",
        "get_host_info",
        "get_cc_status",
        "get_disk_usage",
    }
)

#: Auth handshake tags (never in ALLOWED_RPC_OPS; handled by authorize()).
AUTH_OPS = ("auth1", "auth2")

#: Denied-by-default per ADR 0002; rejected pre-wire.
MUTATING_RPCS = frozenset(
    {
        "project_attach",
        "project_attach_poll",
        "project_op",
        "run_benchmarks",
        "set_run_mode",
        "set_gpu_mode",
        "set_network_mode",
        "set_host_info",
        "set_global_prefs_override",
        "read_cc_config",
        "result_op",
        "file_transfer_op",
        "acct_mgr_rpc",
        "quit",
        "get_messages",
    }
)

CLIENT_VERSION_RE = re.compile(r"^\d+\.\d+(\.\d+)?$")

#: Disposition -> HTTP-ish status for callers that need one.
DISPOSITION_STATUS = {
    "forbidden_runtime_action": 403,
    "unsupported_transport": 400,
    "permission_denied": 403,
    "malformed_frame": 422,
    "reply_too_large": 413,
    "timeout": 504,
    "daemon_offline": 503,
    "unsupported_version": 422,
}


class RpcClientError(Exception):
    """Non-leaking RPC failure with an internal disposition code."""

    def __init__(self, disposition: str, audit_reason: str) -> None:
        self.disposition = disposition
        self.audit_reason = audit_reason
        self.http_status = DISPOSITION_STATUS.get(disposition, 500)
        super().__init__(disposition)


class Transport(Protocol):
    """Injected loopback transport; the client never opens sockets itself."""

    def connect(self, host: str, port: int) -> None: ...
    def send(self, frame: bytes) -> None: ...
    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes: ...


class AuthHashProvider(Protocol):
    """Computes the auth2 nonce hash; secrets live with the caller only."""

    def __call__(self, nonce: str) -> str: ...


@dataclass(frozen=True)
class ParsedReply:
    """A validated, bounded XML reply with direct-child text fields."""

    rpc: str
    root_tag: str
    fields: Mapping[str, str]
    raw: str


def _validate_frame(raw: str) -> None:
    if raw.count(FRAME_DELIMITER) > 1:
        raise RpcClientError("malformed_frame", "multiple_frame_delimiters")
    if "<!DOCTYPE" in raw or "<!ENTITY" in raw:
        raise RpcClientError("malformed_frame", "dtd_or_entity_rejected")


def _parse_reply(rpc: str, raw: str) -> ParsedReply:
    # XXE/billion-laughs safe: replies are size-bounded before parsing and any
    # DOCTYPE/ENTITY declaration is rejected before ElementTree sees the XML;
    # stdlib ET resolves no external resources when the DTD cannot even be
    # declared. External-entity delivery requires a DOCTYPE, which is blocked.
    _validate_frame(raw)
    body = raw.rstrip(FRAME_DELIMITER)
    if not body.startswith(f"<{REPLY_WRAPPER}>") or not body.endswith(f"</{REPLY_WRAPPER}>"):
        raise RpcClientError("malformed_frame", "missing_reply_wrapper")
    try:
        root = ET.fromstring(body)
    except ET.ParseError as error:
        raise RpcClientError("malformed_frame", f"xml_parse_error:{error.__class__.__name__}") from error
    if root.tag != REPLY_WRAPPER:
        raise RpcClientError("malformed_frame", "unexpected_root_tag")
    if root.find("unauthorized") is not None:
        raise RpcClientError("permission_denied", "unauthorized_reply")
    fields = {child.tag: (child.text or "") for child in root.iter() if len(child) == 0}
    return ParsedReply(rpc=rpc, root_tag=root.tag, fields=fields, raw=raw)


class BoincRpcClient:
    """Read-only GUI RPC client with pre-wire policy enforcement."""

    def __init__(
        self,
        transport: Transport,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_reply_bytes: int = DEFAULT_MAX_REPLY_BYTES,
        max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise RpcClientError("unsupported_transport", "non_loopback_host")
        self._transport = transport
        self._host = host
        self._port = port
        self._timeout = timeout
        self._max_reply_bytes = max_reply_bytes
        self._max_request_bytes = max_request_bytes
        self._connected = False

    # ---------------------------------------------------------------- guards

    def _ensure_policy(self, name: str) -> None:
        if name in MUTATING_RPCS:
            raise RpcClientError("forbidden_runtime_action", f"mutating_rpc:{name}")
        if name not in ALLOWED_RPC_OPS:
            raise RpcClientError("forbidden_runtime_action", f"unknown_rpc:{name}")

    def _connect_once(self) -> None:
        if self._connected:
            return
        try:
            self._transport.connect(self._host, self._port)
        except (ConnectionRefusedError, OSError) as error:
            raise RpcClientError("daemon_offline", "connect_refused") from error
        self._connected = True

    # ------------------------------------------------------------------ rpc

    def rpc(self, name: str, payload: str = "") -> ParsedReply:
        """Send one allowlisted passive read and parse the framed reply."""
        self._ensure_policy(name)
        request = f"<{REQUEST_WRAPPER}><{name}/>{payload}</{REQUEST_WRAPPER}>{FRAME_DELIMITER}"
        data = request.encode("utf-8")
        if len(data) > self._max_request_bytes:
            raise RpcClientError("forbidden_runtime_action", "request_over_bound")
        self._connect_once()
        try:
            self._transport.send(data)
            raw_bytes = self._transport.recv_frame(
                FRAME_DELIMITER.encode("utf-8"), self._max_reply_bytes, self._timeout
            )
        except TimeoutError as error:
            raise RpcClientError("timeout", "read_timeout") from error
        except RpcClientError:
            raise
        except OSError as error:
            raise RpcClientError("daemon_offline", "recv_failed") from error
        if len(raw_bytes) > self._max_reply_bytes:
            raise RpcClientError("reply_too_large", "reply_over_max_bytes")
        raw = raw_bytes.decode("utf-8", errors="replace")
        return _parse_reply(name, raw)

    def authorize(self, hash_provider: AuthHashProvider) -> bool:
        """auth1/auth2 handshake; secrets are supplied by the caller only."""
        self._connect_once()
        try:
            self._transport.send(
                f"<{REQUEST_WRAPPER}><auth1/></{REQUEST_WRAPPER}>{FRAME_DELIMITER}".encode("utf-8")
            )
            nonce_bytes = self._transport.recv_frame(
                FRAME_DELIMITER.encode("utf-8"), self._max_reply_bytes, self._timeout
            )
        except TimeoutError as error:
            raise RpcClientError("timeout", "auth_timeout") from error
        except OSError as error:
            raise RpcClientError("daemon_offline", "auth_connect_failed") from error
        nonce_reply = _parse_reply("auth1", nonce_bytes.decode("utf-8", errors="replace"))
        nonce = nonce_reply.fields.get("nonce", "")
        if not nonce:
            raise RpcClientError("permission_denied", "missing_auth_nonce")
        nonce_hash = hash_provider(nonce)
        try:
            self._transport.send(
                (
                    f"<{REQUEST_WRAPPER}><auth2><nonce_hash>{nonce_hash}</nonce_hash></auth2>"
                    f"</{REQUEST_WRAPPER}>{FRAME_DELIMITER}"
                ).encode("utf-8")
            )
            auth_bytes = self._transport.recv_frame(
                FRAME_DELIMITER.encode("utf-8"), self._max_reply_bytes, self._timeout
            )
        except TimeoutError as error:
            raise RpcClientError("timeout", "auth_timeout") from error
        except OSError as error:
            raise RpcClientError("daemon_offline", "auth_connect_failed") from error
        auth_reply = _parse_reply("auth2", auth_bytes.decode("utf-8", errors="replace"))
        return "authorized" in auth_reply.fields

    def extract_client_version(self, state_reply: ParsedReply) -> str:
        """Validate the client version from a filtered get_state reply."""
        version = state_reply.fields.get("client_version", "").strip()
        if not CLIENT_VERSION_RE.fullmatch(version):
            raise RpcClientError("unsupported_version", "unparseable_client_version")
        return version


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    """Assert a fixture conforms to this contract's pinned metadata."""
    assert fixture.get("source") == "boinc", "fixture source must be boinc"
    assert fixture.get("pinned_revision") == PINNED_REVISION, "pinned revision mismatch"
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
