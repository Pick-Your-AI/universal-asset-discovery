"""Stdlib-only loopback collector transports for Phase B F2 verification.

Implements bounded, loopback-restricted transports and passive clients using
Python 3.12+ standard library modules only (zero third-party HTTP/WebSocket
dependencies):

- ``LoopbackBoincTransport``: BOINC GUI RPC TCP/stream transport (`0x03` framed).
- ``LoopbackFahBastetClient``: RFC 6455 WebSocket passive client for Bastet v8.5.
- ``LoopbackFleetRestTransport``: TLS 1.3 GET-only REST transport with fault mapping.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
from typing import Any
from urllib.parse import urlparse

from .transport import TransportError, TransportErrorCode

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
BOINC_FRAME_DELIMITER = b"\x03"
BOINC_MAX_REQUEST_BYTES = 4096
BOINC_DEFAULT_MAX_REPLY_BYTES = 2 * 1024 * 1024

FAH_BASTET_PATH = "/api/websocket"
FAH_LEGACY_V7_PORT = 36330
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

WS_OPCODE_CONTINUATION = 0x0
WS_OPCODE_TEXT = 0x1
WS_OPCODE_BINARY = 0x2
WS_OPCODE_CLOSE = 0x8
WS_OPCODE_PING = 0x9
WS_OPCODE_PONG = 0xA

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_BEARER_SCRUB_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]+")


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_module(module_name: str, rel_path: str) -> Any:
    existing = importlib.util.sys.modules.get(module_name)
    if existing is not None:
        return existing
    target = _repo_root() / rel_path
    spec = importlib.util.spec_from_file_location(module_name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {target}")
    module = importlib.util.module_from_spec(spec)
    importlib.util.sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _validate_loopback_host(host: str) -> str:
    if not isinstance(host, str):
        raise TransportError(
            TransportErrorCode.DESTINATION_NOT_ALLOWED,
            "loopback host must be a string",
        )
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized not in LOOPBACK_HOSTS:
        raise TransportError(
            TransportErrorCode.DESTINATION_NOT_ALLOWED,
            f"non-loopback host {host!r} is forbidden",
        )
    return normalized


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise TransportError(
            TransportErrorCode.INSECURE_CONFIGURATION,
            f"invalid TCP port {port!r}",
        )
    return port


def _scrub_secret_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    scrubbed = _BEARER_SCRUB_RE.sub(r"\1[REDACTED]", text)
    for secret in extra_secrets:
        if secret:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
    return scrubbed


# ----------------------------------------------------------------------- BOINC


class LoopbackBoincTransport:
    """Loopback-only TCP or injected-stream transport for ``BoincRpcClient``."""

    def __init__(
        self,
        *,
        sock: socket.socket | None = None,
        connect_timeout_s: float = 5.0,
        max_request_bytes: int = BOINC_MAX_REQUEST_BYTES,
    ) -> None:
        if connect_timeout_s <= 0:
            raise ValueError("connect_timeout_s must be positive")
        if max_request_bytes < 1 or max_request_bytes > BOINC_MAX_REQUEST_BYTES:
            raise ValueError(f"max_request_bytes must be in 1..{BOINC_MAX_REQUEST_BYTES}")
        self._injected_sock = sock
        self._sock: socket.socket | None = None
        self._connect_timeout_s = float(connect_timeout_s)
        self._max_request_bytes = max_request_bytes
        self._buffer = bytearray()
        self._connected_target: tuple[str, int] | None = None

    def connect(self, host: str, port: int) -> None:
        normalized_host = _validate_loopback_host(host)
        valid_port = _validate_port(port)
        if self._sock is not None:
            return
        self._buffer.clear()
        if self._injected_sock is not None:
            self._sock = self._injected_sock
            self._connected_target = (normalized_host, valid_port)
            return
        self._sock = socket.create_connection(
            (normalized_host, valid_port),
            timeout=self._connect_timeout_s,
        )
        self._connected_target = (normalized_host, valid_port)

    def send(self, frame: bytes) -> None:
        if not isinstance(frame, (bytes, bytearray)):
            raise TypeError("frame must be bytes")
        if len(frame) > self._max_request_bytes:
            raise TransportError(
                TransportErrorCode.PAYLOAD_TOO_LARGE,
                f"request frame {len(frame)} bytes exceeds limit {self._max_request_bytes}",
            )
        if self._sock is None:
            raise OSError("transport is not connected")
        self._sock.sendall(bytes(frame))

    def recv_frame(
        self,
        delimiter: bytes = BOINC_FRAME_DELIMITER,
        max_bytes: int = BOINC_DEFAULT_MAX_REPLY_BYTES,
        timeout: float = 5.0,
    ) -> bytes:
        if not delimiter:
            raise ValueError("delimiter must be non-empty")
        if max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if self._sock is None:
            raise OSError("transport is not connected")

        self._sock.settimeout(timeout)
        while True:
            idx = self._buffer.find(delimiter)
            if idx != -1:
                end = idx + len(delimiter)
                if end > max_bytes:
                    raise TransportError(
                        TransportErrorCode.PAYLOAD_TOO_LARGE,
                        f"reply frame {end} bytes exceeds limit {max_bytes}",
                    )
                frame = bytes(self._buffer[:end])
                del self._buffer[:end]
                return frame
            if len(self._buffer) >= max_bytes:
                raise TransportError(
                    TransportErrorCode.PAYLOAD_TOO_LARGE,
                    f"reply exceeded limit {max_bytes} bytes before delimiter",
                )
            to_read = min(4096, max_bytes - len(self._buffer) + 1)
            chunk = self._sock.recv(to_read)
            if not chunk:
                if not self._buffer:
                    raise ConnectionResetError("connection closed before frame")
                partial = bytes(self._buffer)
                self._buffer.clear()
                return partial
            self._buffer.extend(chunk)
            if len(self._buffer) > max_bytes and self._buffer.find(delimiter) == -1:
                raise TransportError(
                    TransportErrorCode.PAYLOAD_TOO_LARGE,
                    f"reply exceeded limit {max_bytes} bytes before delimiter",
                )

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        self._buffer.clear()
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self) -> LoopbackBoincTransport:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


# ------------------------------------------------------------------ Folding@home


@dataclass(frozen=True)
class FahLoopbackResult:
    """Outcome of a passive Folding@home Bastet WebSocket observation."""

    discovery_state: Any
    reason: str
    snapshot: dict[str, Any] | None = None
    telemetry: dict[str, Any] | None = None
    pings_answered: int = 0
    closed_cleanly: bool = False
    os_errno: int | None = None


class LoopbackFahBastetClient:
    """Stdlib RFC 6455 receive-only WebSocket client for local Bastet v8.5."""

    def __init__(
        self,
        endpoint: str = "ws://127.0.0.1:7396/api/websocket",
        *,
        origin: str = "http://127.0.0.1",
        timeout: float = 5.0,
        max_payload_bytes: int = 2 * 1024 * 1024,
        sock: socket.socket | None = None,
    ) -> None:
        self._host, self._port, self._path = self._validate_endpoint(endpoint)
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_payload_bytes < 1:
            raise ValueError("max_payload_bytes must be positive")
        self._endpoint = endpoint
        self._origin = origin
        self._timeout = float(timeout)
        self._max_payload_bytes = max_payload_bytes
        self._injected_sock = sock
        self._sock: socket.socket | None = None
        self._rx_buf = bytearray()
        self._handshake_complete = False
        self._client_mod = _load_module(
            "fah_client_contract",
            "collectors/foldingathome/client.py",
        )
        self._telemetry_mod = _load_module(
            "fah_telemetry",
            "collectors/foldingathome/client-telemetry/fah_telemetry.py",
        )

    @staticmethod
    def _validate_endpoint(endpoint: str) -> tuple[str, int, str]:
        parsed = urlparse(endpoint)
        if parsed.scheme.lower() != "ws":
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                f"Bastet loopback WebSocket requires ws:// scheme, got {parsed.scheme!r}",
            )
        if parsed.username or parsed.password:
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                "embedded URL credentials are prohibited",
            )
        host = _validate_loopback_host(parsed.hostname or "")
        port = parsed.port if parsed.port is not None else 7396
        _validate_port(port)
        if port == FAH_LEGACY_V7_PORT:
            raise TransportError(
                TransportErrorCode.DESTINATION_NOT_ALLOWED,
                f"legacy Folding@home v7 TCP port {FAH_LEGACY_V7_PORT} is forbidden",
            )
        path = parsed.path or ""
        if path != FAH_BASTET_PATH or parsed.query or parsed.fragment:
            raise TransportError(
                TransportErrorCode.DESTINATION_NOT_ALLOWED,
                f"Bastet WebSocket path must be {FAH_BASTET_PATH!r}, got {path!r}",
            )
        return host, port, path

    def send_command(self, payload: Any) -> None:
        """Refuse any outbound client->backend command or text frame."""
        if isinstance(payload, dict):
            self._client_mod.assert_passive_frame(payload)
        raise self._client_mod.BoundaryError(
            "client->backend frames are forbidden in passive discovery"
        )

    def send_text(self, text: str) -> None:
        """Refuse any outbound client->backend text frame after handshake."""
        try:
            decoded = json.loads(text)
        except Exception:
            decoded = None
        if isinstance(decoded, dict):
            self._client_mod.assert_passive_frame(decoded)
        raise self._client_mod.BoundaryError(
            "outbound WebSocket text frames are forbidden in passive discovery"
        )

    def _read_exact(self, n: int) -> bytes:
        assert self._sock is not None
        while len(self._rx_buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._rx_buf)))
            if not chunk:
                raise EOFError("unexpected EOF on WebSocket stream")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def _read_http_headers(self) -> tuple[int, dict[str, str]]:
        assert self._sock is not None
        while True:
            idx = self._rx_buf.find(b"\r\n\r\n")
            if idx != -1:
                raw_head = bytes(self._rx_buf[:idx]).decode("latin-1")
                del self._rx_buf[: idx + 4]
                break
            if len(self._rx_buf) > 16384:
                raise TransportError(
                    TransportErrorCode.PAYLOAD_TOO_LARGE,
                    "HTTP upgrade response headers exceeded 16 KiB",
                )
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("connection closed during HTTP upgrade handshake")
            self._rx_buf.extend(chunk)

        lines = raw_head.split("\r\n")
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[1].isdigit():
            raise TransportError(
                TransportErrorCode.CONNECTION_FAILED,
                f"malformed HTTP upgrade status line: {lines[0]!r}",
            )
        status = int(status_parts[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return status, headers

    def _send_masked_control_frame(self, opcode: int, payload: bytes = b"") -> None:
        if self._sock is None or not self._handshake_complete:
            raise OSError("WebSocket handshake not complete")
        if opcode not in {WS_OPCODE_CLOSE, WS_OPCODE_PONG}:
            raise self._client_mod.BoundaryError(
                f"client opcode 0x{opcode:x} is forbidden in passive mode"
            )
        if len(payload) > 125:
            raise ValueError("RFC 6455 control frame payload must be <= 125 bytes")
        mask = os.urandom(4)
        header = bytes([0x80 | opcode, 0x80 | len(payload)]) + mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(header + masked)

    def _read_ws_frame(self) -> tuple[bool, int, bytes]:
        b0, b1 = self._read_exact(2)
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(8))
        if length > self._max_payload_bytes:
            raise TransportError(
                TransportErrorCode.PAYLOAD_TOO_LARGE,
                f"WebSocket frame length {length} exceeds {self._max_payload_bytes}",
            )
        mask_key = self._read_exact(4) if masked else b""
        payload = self._read_exact(length) if length else b""
        if masked:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return fin, opcode, payload

    def observe(self, *, observed_at: str | None = None) -> FahLoopbackResult:
        """Connect, complete RFC 6455 handshake, answer PINGs, read and parse snapshot."""
        discovery_state_cls = self._client_mod.DiscoveryState
        ts = observed_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._rx_buf.clear()
        self._handshake_complete = False

        try:
            if self._injected_sock is not None:
                self._sock = self._injected_sock
            else:
                self._sock = socket.create_connection(
                    (self._host, self._port),
                    timeout=self._timeout,
                )
            self._sock.settimeout(self._timeout)
        except ConnectionRefusedError as exc:
            return FahLoopbackResult(
                discovery_state=discovery_state_cls.UNAVAILABLE,
                reason="connection refused",
                os_errno=exc.errno,
            )
        except OSError as exc:
            return FahLoopbackResult(
                discovery_state=discovery_state_cls.UNAVAILABLE,
                reason=f"connect failed: {exc}",
                os_errno=exc.errno,
            )

        try:
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            expected_accept = base64.b64encode(
                hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            host_header = f"[{self._host}]" if ":" in self._host else self._host
            req = (
                f"GET {self._path} HTTP/1.1\r\n"
                f"Host: {host_header}:{self._port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                f"Origin: {self._origin}\r\n"
                "\r\n"
            ).encode("ascii")
            self._sock.sendall(req)

            status, headers = self._read_http_headers()
            if status == 403:
                return FahLoopbackResult(
                    discovery_state=discovery_state_cls.PERMISSION_DENIED,
                    reason="HTTP 403 Origin rejected",
                )
            if status != 101:
                raise TransportError(
                    TransportErrorCode.CONNECTION_FAILED,
                    f"expected HTTP 101 Switching Protocols, got {status}",
                )
            if headers.get("upgrade", "").lower() != "websocket":
                raise TransportError(
                    TransportErrorCode.CONNECTION_FAILED,
                    "missing Upgrade: websocket header",
                )
            if "upgrade" not in headers.get("connection", "").lower():
                raise TransportError(
                    TransportErrorCode.CONNECTION_FAILED,
                    "missing Connection: Upgrade header",
                )
            if headers.get("sec-websocket-accept") != expected_accept:
                raise TransportError(
                    TransportErrorCode.CONNECTION_FAILED,
                    "Sec-WebSocket-Accept mismatch",
                )
            self._handshake_complete = True

            pings_answered = 0
            fragments: list[bytes] = []
            fragment_bytes = 0
            closed_cleanly = False

            while True:
                fin, opcode, payload = self._read_ws_frame()
                if opcode == WS_OPCODE_PING:
                    self._send_masked_control_frame(WS_OPCODE_PONG, payload[:125])
                    pings_answered += 1
                    continue
                if opcode == WS_OPCODE_PONG:
                    continue
                if opcode == WS_OPCODE_CLOSE:
                    try:
                        self._send_masked_control_frame(WS_OPCODE_CLOSE, b"")
                    except OSError:
                        pass
                    closed_cleanly = True
                    return FahLoopbackResult(
                        discovery_state=discovery_state_cls.UNAVAILABLE,
                        reason="server closed WebSocket before sending state snapshot",
                        pings_answered=pings_answered,
                        closed_cleanly=closed_cleanly,
                    )
                if opcode in {WS_OPCODE_TEXT, WS_OPCODE_BINARY, WS_OPCODE_CONTINUATION}:
                    fragment_bytes += len(payload)
                    if fragment_bytes > self._max_payload_bytes:
                        raise TransportError(
                            TransportErrorCode.PAYLOAD_TOO_LARGE,
                            "fragmented WebSocket message exceeded max_payload_bytes",
                        )
                    fragments.append(payload)
                    if not fin:
                        continue
                    raw_text = b"".join(fragments).decode("utf-8")
                    fragments.clear()
                    snapshot = json.loads(raw_text)
                    self._client_mod.assert_passive_frame(snapshot)
                    self._client_mod.validate_state_snapshot(snapshot)
                    telemetry = self._telemetry_mod.parse_telemetry(snapshot, ts)
                    try:
                        self._send_masked_control_frame(WS_OPCODE_CLOSE, b"")
                        closed_cleanly = True
                    except OSError:
                        pass
                    return FahLoopbackResult(
                        discovery_state=discovery_state_cls.READY,
                        reason="ok",
                        snapshot=snapshot,
                        telemetry=telemetry,
                        pings_answered=pings_answered,
                        closed_cleanly=closed_cleanly,
                    )
        finally:
            self.close()

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        self._handshake_complete = False
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ----------------------------------------------------------------------- Fleet


class _PinnedLoopbackHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection bound to an explicit loopback TCP target with TLS 1.3 + leaf pin."""

    def __init__(
        self,
        *,
        connect_host: str,
        connect_port: int,
        server_hostname: str,
        context: ssl.SSLContext,
        pinned_leaf_sha256: str,
        timeout: float,
    ) -> None:
        super().__init__(
            host=server_hostname,
            port=connect_port,
            timeout=timeout,
            context=context,
        )
        self._connect_host = connect_host
        self._connect_port = connect_port
        self._server_hostname = server_hostname
        self._pinned_leaf_sha256 = pinned_leaf_sha256.lower()

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._connect_host, self._connect_port),
            timeout=self.timeout,
        )
        try:
            tls_sock = self._context.wrap_socket(
                raw_sock,
                server_hostname=self._server_hostname,
            )
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise
        if self._pinned_leaf_sha256:
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                tls_sock.close()
                raise ssl.SSLCertVerificationError("peer presented no certificate")
            digest = hashlib.sha256(der).hexdigest().lower()
            if digest != self._pinned_leaf_sha256:
                tls_sock.close()
                raise ssl.SSLCertVerificationError(
                    "peer leaf fingerprint does not match pinned digest"
                )
        self.sock = tls_sock


class LoopbackFleetRestTransport:
    """Loopback-only TLS 1.3 GET-only RestTransport for Fleet connectors."""

    def __init__(
        self,
        *,
        trust_anchor_pem: str = "",
        connect_host: str = "127.0.0.1",
        connect_port: int | None = None,
        server_hostname: str | None = None,
        allowed_url_hosts: frozenset[str] | tuple[str, ...] = (),
        pinned_leaf_sha256: str = "",
        max_payload_bytes: int = 262144,
        http_invoker: Callable[[str, str, Mapping[str, str], float], Mapping[str, Any]]
        | None = None,
    ) -> None:
        self._connect_host = _validate_loopback_host(connect_host)
        if connect_port is not None:
            _validate_port(connect_port)
        self._connect_port = connect_port
        self._server_hostname = server_hostname
        self._allowed_url_hosts = frozenset(h.lower() for h in allowed_url_hosts)
        pin = pinned_leaf_sha256.lower()
        if pin and (len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin)):
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                "pinned_leaf_sha256 must be a 64-char hex digest",
            )
        self._pinned_leaf_sha256 = pin
        if max_payload_bytes < 1:
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                "max_payload_bytes must be positive",
            )
        self._max_payload_bytes = max_payload_bytes
        self._http_invoker = http_invoker
        self.requests: list[str] = []
        self.seen_headers: list[dict[str, str]] = []

        if http_invoker is None:
            if not trust_anchor_pem:
                raise TransportError(
                    TransportErrorCode.INSECURE_CONFIGURATION,
                    "trust_anchor_pem is required for TLS loopback transport",
                )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
            ctx.load_verify_locations(cafile=trust_anchor_pem)
            self._context: ssl.SSLContext | None = ctx
        else:
            self._context = None

    @staticmethod
    def _scrub_headers(headers: Mapping[str, str]) -> dict[str, str]:
        scrubbed: dict[str, str] = {}
        for k, v in headers.items():
            if k.lower() in {"authorization", "x-api-key", "api-key", "token"}:
                scrubbed[k] = "[REDACTED]"
            else:
                scrubbed[k] = _scrub_secret_text(str(v))
        return scrubbed

    def _extract_secrets(self, headers: Mapping[str, str]) -> tuple[str, ...]:
        secrets: list[str] = []
        for k, v in headers.items():
            if k.lower() == "authorization" and isinstance(v, str):
                secrets.append(v)
                if v.lower().startswith("bearer "):
                    secrets.append(v.split(None, 1)[1])
        return tuple(secrets)

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        upper_method = method.strip().upper()
        if upper_method != "GET":
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                f"Fleet REST transport is strictly GET-only, refused {upper_method!r}",
            )

        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                f"HTTPS is required, got scheme {parsed.scheme!r}",
            )
        url_host = (parsed.hostname or "").lower()
        if not url_host:
            raise TransportError(
                TransportErrorCode.DESTINATION_NOT_ALLOWED,
                "URL is missing target hostname",
            )

        if url_host not in LOOPBACK_HOSTS and url_host not in self._allowed_url_hosts:
            raise TransportError(
                TransportErrorCode.DESTINATION_NOT_ALLOWED,
                f"host {url_host!r} is not loopback or explicitly mapped loopback alias",
            )

        port = self._connect_port if self._connect_port is not None else (parsed.port or 443)
        _validate_port(port)
        path_and_query = parsed.path or "/"
        if parsed.query:
            path_and_query = f"{path_and_query}?{parsed.query}"

        self.requests.append(f"{upper_method} {path_and_query}")
        self.seen_headers.append(self._scrub_headers(headers))
        secrets = self._extract_secrets(headers)

        if self._http_invoker is not None:
            try:
                raw_resp = self._http_invoker(upper_method, url, headers, timeout)
            except (ssl.SSLError, ssl.CertificateError) as exc:
                return {
                    "fault": "tls_error",
                    "detail": _scrub_secret_text(str(exc), secrets),
                }
            except TimeoutError as exc:
                return {
                    "fault": "timeout",
                    "detail": _scrub_secret_text(str(exc) or "request timed out", secrets),
                }
            except OSError as exc:
                return {
                    "fault": "connection_error",
                    "detail": _scrub_secret_text(str(exc), secrets),
                }
            fault = raw_resp.get("fault")
            if fault:
                detail = _scrub_secret_text(str(raw_resp.get("detail", fault)), secrets)
                return {**raw_resp, "detail": detail}
            status = raw_resp.get("status")
            if isinstance(status, int) and status in REDIRECT_STATUS_CODES:
                return {
                    "fault": "redirect",
                    "status": status,
                    "detail": f"HTTP {status} redirect refused; allow_redirects=False",
                }
            return raw_resp

        assert self._context is not None
        sni_host = self._server_hostname or url_host
        conn = _PinnedLoopbackHTTPSConnection(
            connect_host=self._connect_host,
            connect_port=port,
            server_hostname=sni_host,
            context=self._context,
            pinned_leaf_sha256=self._pinned_leaf_sha256,
            timeout=timeout,
        )
        try:
            conn.request(upper_method, path_and_query, headers=dict(headers))
            resp = conn.getresponse()
            raw_body = resp.read(self._max_payload_bytes + 1)
            if len(raw_body) > self._max_payload_bytes:
                return {
                    "fault": "connection_error",
                    "detail": f"response exceeded max_payload_bytes ({self._max_payload_bytes})",
                }
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in REDIRECT_STATUS_CODES:
                return {
                    "fault": "redirect",
                    "status": resp.status,
                    "headers": resp_headers,
                    "detail": f"HTTP {resp.status} redirect refused; allow_redirects=False",
                }
            parsed_body: Any = {}
            if raw_body:
                try:
                    parsed_body = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed_body = {"raw_text": _scrub_secret_text(raw_body.decode("utf-8", errors="replace"), secrets)}
            return {
                "status": resp.status,
                "headers": resp_headers,
                "body": parsed_body,
            }
        except (ssl.SSLCertVerificationError, ssl.SSLError, ssl.CertificateError) as exc:
            return {
                "fault": "tls_error",
                "detail": _scrub_secret_text(str(exc), secrets),
            }
        except TimeoutError as exc:
            return {
                "fault": "timeout",
                "detail": _scrub_secret_text(str(exc) or "request timed out", secrets),
            }
        except OSError as exc:
            fault_payload: dict[str, Any] = {
                "fault": "connection_error",
                "detail": _scrub_secret_text(str(exc), secrets),
            }
            if exc.errno is not None:
                fault_payload["errno"] = exc.errno
            return fault_payload
        finally:
            conn.close()
