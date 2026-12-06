"""Versioned secure-transport contract for UAD (#312 / UAD-E03-WP11-T01).

Stdlib-only Python 3.12 implementation of the collector transport profile:

  - TLS 1.3 minimum, peer verification and hostname checking mandatory; no
    verification override and no caller-supplied callbacks exist.
  - Peer trust via leaf pinning (SHA-256 over the peer certificate DER),
    which doubles as the mTLS credential-binding mechanism.
  - Restrictive destination allowlist; anything else fails closed before a
    socket is created.
  - Bounded payloads and bounded retry/backoff; only transport-level
    connection failures are retried, never verification failures (no
    downgrade).
  - Every rejection carries a classified error code (see TransportErrorCode).

This package lives at packages/uad_transport/ because repository convention
forbids .py files inside hyphenated directories under packages/; the work
item path packages/agent-runtime/secure-transport holds a pointer README.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import socket
import ssl
import time

CONTRACT_VERSION = "1.0.0"


class TransportErrorCode(str, Enum):
    INSECURE_CONFIGURATION = "insecure_configuration"
    DESTINATION_NOT_ALLOWED = "destination_not_allowed"
    UNTRUSTED_CERTIFICATE = "untrusted_certificate"
    HOSTNAME_MISMATCH = "hostname_mismatch"
    EXPIRED_CERTIFICATE = "expired_certificate"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    RETRY_EXHAUSTED = "retry_exhausted"
    CONNECTION_FAILED = "connection_failed"


class TransportError(Exception):
    """Classified transport failure. Only connection_failed is retryable."""

    def __init__(self, code: TransportErrorCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message

    @property
    def retryable(self) -> bool:
        return self.code == TransportErrorCode.CONNECTION_FAILED


@dataclass(frozen=True)
class TransportProfile:
    """Supported transport profile. Insecure variants fail validation."""

    min_tls_version: str = "TLSv1.3"
    verify_peer: bool = True
    check_hostname: bool = True
    scheme: str = "https"
    trust_anchor_pem: str = ""
    pinned_leaf_sha256: str = ""
    client_cert_pem: str = ""
    client_key_pem: str = ""
    allowed_destinations: tuple[tuple[str, int], ...] = ()
    connect_timeout_s: float = 5.0
    max_payload_bytes: int = 262144
    max_retries: int = 2
    base_backoff_s: float = 0.5
    max_backoff_s: float = 15.0


def validate_profile(profile: TransportProfile) -> None:
    """Reject insecure or unbounded profiles (fail closed)."""
    def _reject(message: str) -> None:
        raise TransportError(TransportErrorCode.INSECURE_CONFIGURATION, message)

    if profile.min_tls_version != "TLSv1.3":
        _reject("only TLS 1.3+ is supported; downgrades are rejected")
    if not profile.verify_peer:
        _reject("peer verification must stay enabled (no override exists)")
    if not profile.check_hostname:
        _reject("hostname checking must stay enabled")
    if profile.scheme != "https":
        _reject("only https destinations are supported")
    if not profile.trust_anchor_pem:
        _reject("a pinned trust anchor certificate is required")
    if not profile.allowed_destinations:
        _reject("an explicit destination allowlist is required")
    for host, port in profile.allowed_destinations:
        if not isinstance(host, str) or not host:
            _reject("destination hosts must be non-empty strings")
        if not isinstance(port, int) or not 0 < port < 65536:
            _reject(f"invalid destination port {port!r}")
    pin = profile.pinned_leaf_sha256.lower()
    if pin and (len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin)):
        _reject("pinned_leaf_sha256 must be a 64-char hex digest when set")
    if profile.max_payload_bytes < 1:
        _reject("max_payload_bytes must be positive")
    if profile.max_retries < 0:
        _reject("max_retries must not be negative")
    if profile.base_backoff_s < 0 or profile.max_backoff_s < 0:
        _reject("backoff values must not be negative")
    if profile.connect_timeout_s <= 0:
        _reject("connect_timeout_s must be positive")
    if (profile.client_cert_pem and not profile.client_key_pem) or (
        profile.client_key_pem and not profile.client_cert_pem
    ):
        _reject("client certificate and key must be provided together")


class SecureTransportClient:
    """HTTPS client bound to one validated TransportProfile."""

    def __init__(self, profile: TransportProfile) -> None:
        validate_profile(profile)
        self.profile = profile
        self._context = self._build_context()

    # ------------------------------------------------------------- context

    def _build_context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_verify_locations(cafile=self.profile.trust_anchor_pem)
        if self.profile.client_cert_pem:
            context.load_cert_chain(
                certfile=self.profile.client_cert_pem,
                keyfile=self.profile.client_key_pem,
            )
        return context

    # ------------------------------------------------------------ request

    def request(
        self,
        method: str,
        host: str,
        port: int,
        path: str,
        *,
        body: bytes = b"",
        server_hostname: str | None = None,
    ) -> bytes:
        """Perform one bounded, retried request. Returns response body bytes."""
        if (host, port) not in self.profile.allowed_destinations:
            raise TransportError(
                TransportErrorCode.DESTINATION_NOT_ALLOWED,
                f"destination {host}:{port} is not in the allowlist",
            )
        if method.upper() not in {"GET", "POST"}:
            raise TransportError(
                TransportErrorCode.INSECURE_CONFIGURATION,
                f"scoped API does not support method {method!r}",
            )
        if len(body) > self.profile.max_payload_bytes:
            raise TransportError(
                TransportErrorCode.PAYLOAD_TOO_LARGE,
                f"request body {len(body)} bytes exceeds limit "
                f"{self.profile.max_payload_bytes}",
            )
        hostname = server_hostname or host
        attempts = self.profile.max_retries + 1
        last_error: TransportError | None = None
        for attempt in range(attempts):
            try:
                return self._attempt(method, host, port, path, body, hostname)
            except TransportError as error:
                if not error.retryable:
                    raise
                last_error = error
                if attempt + 1 < attempts:
                    backoff = min(
                        self.profile.base_backoff_s * (2 ** attempt),
                        self.profile.max_backoff_s,
                    )
                    time.sleep(backoff)
        if attempts == 1 and last_error is not None:
            raise last_error
        raise TransportError(
            TransportErrorCode.RETRY_EXHAUSTED,
            f"request failed after {attempts} attempts: {last_error and last_error.message}",
        )

    def _attempt(
        self, method: str, host: str, port: int, path: str,
        body: bytes, server_hostname: str,
    ) -> bytes:
        try:
            with socket.create_connection(
                (host, port), timeout=self.profile.connect_timeout_s
            ) as raw:
                with self._context.wrap_socket(
                    raw, server_hostname=server_hostname
                ) as conn:
                    self._check_leaf_pin(conn)
                    request_line = (
                        f"{method.upper()} {path} HTTP/1.1\r\n"
                        f"Host: {server_hostname}\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(request_line + body)
                    return self._read_bounded(conn)
        except ssl.SSLCertVerificationError as error:
            message = str(error.verify_message or "")
            lowered = message.lower()
            if "expired" in lowered:
                raise TransportError(
                    TransportErrorCode.EXPIRED_CERTIFICATE,
                    "peer certificate has expired",
                ) from error
            if "hostname" in lowered or "not valid for" in lowered:
                raise TransportError(
                    TransportErrorCode.HOSTNAME_MISMATCH,
                    "peer certificate hostname does not match the connect target",
                ) from error
            raise TransportError(
                TransportErrorCode.UNTRUSTED_CERTIFICATE,
                "peer certificate is not trusted by the pinned anchor",
            ) from error
        except ssl.SSLError as error:
            raise TransportError(
                TransportErrorCode.CONNECTION_FAILED,
                f"TLS handshake or connection failed: {error}",
            ) from error
        except (socket.timeout, OSError) as error:
            raise TransportError(
                TransportErrorCode.CONNECTION_FAILED,
                f"connection failed: {error}",
            ) from error

    def _check_leaf_pin(self, conn: ssl.SSLSocket) -> None:
        """Enforce the pinned leaf digest after the handshake (binding)."""
        if not self.profile.pinned_leaf_sha256:
            return
        der = conn.getpeercert(binary_form=True)
        if not der:
            raise TransportError(
                TransportErrorCode.UNTRUSTED_CERTIFICATE,
                "peer presented no certificate",
            )
        digest = hashlib.sha256(der).hexdigest()
        if digest.lower() != self.profile.pinned_leaf_sha256.lower():
            raise TransportError(
                TransportErrorCode.UNTRUSTED_CERTIFICATE,
                "peer leaf fingerprint does not match the pinned digest",
            )

    def _read_bounded(self, conn: ssl.SSLSocket) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = conn.recv(65536)
            except (socket.timeout, OSError) as error:
                raise TransportError(
                    TransportErrorCode.CONNECTION_FAILED,
                    f"read failed: {error}",
                ) from error
            if not chunk:
                break
            total += len(chunk)
            if total > self.profile.max_payload_bytes:
                raise TransportError(
                    TransportErrorCode.PAYLOAD_TOO_LARGE,
                    f"response exceeds limit {self.profile.max_payload_bytes}",
                )
            chunks.append(chunk)
        return b"".join(chunks)


def build_client(
    *,
    trust_anchor_pem: str,
    allowed_destinations: tuple[tuple[str, int], ...],
    client_cert_pem: str = "",
    client_key_pem: str = "",
    pinned_leaf_sha256: str = "",
    max_payload_bytes: int = 262144,
    max_retries: int = 2,
) -> SecureTransportClient:
    """Construct a validated client with sensible bounded defaults."""
    profile = TransportProfile(
        trust_anchor_pem=trust_anchor_pem,
        pinned_leaf_sha256=pinned_leaf_sha256,
        client_cert_pem=client_cert_pem,
        client_key_pem=client_key_pem,
        allowed_destinations=allowed_destinations,
        max_payload_bytes=max_payload_bytes,
        max_retries=max_retries,
    )
    return SecureTransportClient(profile)
