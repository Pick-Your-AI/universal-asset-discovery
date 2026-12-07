"""Authenticated encrypted network transport policy & verifier (UAD-E16-WP10-T01 / #1212).

Stdlib-only Python 3.12 implementation covering:
  - Transport profile validation for collector/API, service/database, and
    operational management links (ST01).
  - Endpoint matrix linter rejecting plaintext remote endpoints, TLS
    downgrades, insecure fallbacks, direct collector-to-DB routes, and
    remote abuse of local/offline exceptions (ST01).
  - Real loopback TLS 1.3 / mTLS exchange verifier with sanitized failure
    codes and zero unsecured retry (T01 + ST02).
  - Normative markdown table parser for doc-fixture parity.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
import socket
import ssl
from typing import Any


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "unix_socket", "local_disk"})
ALLOWED_REMOTE_SCHEMES = frozenset({"https", "postgresql+tls"})
ALLOWED_LINK_CLASSES = frozenset(
    {"collector_api", "service_database", "operational_management"}
)
PLAINTEXT_SCHEMES = frozenset({"http", "ws", "tcp", "postgresql", "postgresql+plaintext"})
REQUIRED_REMOTE_KINDS = frozenset(
    {
        "remote_collector_submit",
        "remote_collector_enroll",
        "remote_health_check",
        "remote_user_api",
        "service_database_link",
        "operational_management_link",
    }
)


class TransitErrorCode(str, Enum):
    PLAINTEXT_ENDPOINT_REJECTED = "plaintext_endpoint_rejected"
    INSECURE_CONFIGURATION = "insecure_configuration"
    INSECURE_FALLBACK_REJECTED = "insecure_fallback_rejected"
    UNTRUSTED_CERTIFICATE = "untrusted_certificate"
    HOSTNAME_MISMATCH = "hostname_mismatch"
    EXPIRED_CERTIFICATE = "expired_certificate"
    MISSING_PEER_IDENTITY = "missing_peer_identity"
    UNTRUSTED_PEER_IDENTITY = "untrusted_peer_identity"
    REMOTE_EXCEPTION_FORBIDDEN = "remote_exception_forbidden"
    DIRECT_DB_PATH_FORBIDDEN = "direct_db_path_forbidden"
    UNDECLARED_PROFILE_REJECTED = "undeclared_profile_rejected"


@dataclass(frozen=True)
class TransitAttemptResult:
    succeeded: bool
    tls_version: str
    response_body: bytes
    attempts_made: int
    retried_unsecured: bool


class TransitPolicyError(Exception):
    """Fail-closed transport security rejection with sanitized code."""

    def __init__(self, code: TransitErrorCode, sanitized_message: str) -> None:
        super().__init__(f"{code.value}: {sanitized_message}")
        self.code = code
        self.sanitized_message = sanitized_message
        self.retry_unsecured = False

    def to_sanitized_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.sanitized_message,
            "retry_unsecured": self.retry_unsecured,
            "details": {},
        }


def validate_transport_profile(profile: dict[str, Any]) -> None:
    """Validate a single declared transport profile fail closed."""
    if not isinstance(profile, dict):
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "transport profile must be a mapping",
        )
    if profile.get("allow_insecure_fallback") is not False:
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_FALLBACK_REJECTED,
            "insecure fallback is prohibited on transport profiles",
        )
    if profile.get("link_class") not in ALLOWED_LINK_CLASSES:
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "unknown or missing link_class",
        )
    protocol = str(profile.get("protocol", "")).lower()
    if protocol in PLAINTEXT_SCHEMES:
        raise TransitPolicyError(
            TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED,
            "plaintext protocol is prohibited",
        )
    if protocol not in ALLOWED_REMOTE_SCHEMES:
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "unsupported transport protocol",
        )
    if profile.get("min_tls_version") != "TLSv1.3":
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "minimum TLS version must be TLSv1.3",
        )
    if profile.get("verify_peer") is not True:
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "peer verification must remain enabled",
        )
    if profile.get("check_hostname") is not True:
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "hostname verification must remain enabled",
        )
    for required_field in (
        "profile_id",
        "auth_mode",
        "allowed_endpoint_identity",
        "trust_roots",
        "renewal_owner",
    ):
        val = profile.get(required_field)
        if not isinstance(val, str) or not val.strip():
            raise TransitPolicyError(
                TransitErrorCode.INSECURE_CONFIGURATION,
                f"missing required profile field {required_field}",
            )


def _finding(endpoint_id: str, code: TransitErrorCode, message: str) -> dict[str, str]:
    return {"endpoint_id": endpoint_id, "code": code.value, "message": message}


def lint_endpoint_matrix(
    endpoints: list[dict[str, Any]],
    profiles: dict[str, dict[str, Any]],
    exceptions: dict[str, dict[str, Any]],
) -> list[dict[str, str]]:
    """Lint an endpoint matrix for plaintext paths, downgrades, or fallback abuse."""
    findings: list[dict[str, str]] = []

    for endpoint in endpoints:
        endpoint_id = str(endpoint.get("endpoint_id") or "<unnamed>")
        kind = str(endpoint.get("kind") or "")
        link_class = str(endpoint.get("link_class") or "")
        caller_role = str(endpoint.get("caller_role") or "")
        target_host = str(endpoint.get("target_host") or "").strip().lower()
        scheme = str(endpoint.get("scheme") or "").strip().lower()
        exception_id = endpoint.get("exception_id")

        if endpoint.get("allow_insecure_fallback") is True:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.INSECURE_FALLBACK_REJECTED,
                    "allow_insecure_fallback must be false",
                )
            )
            continue

        if caller_role == "role_collector_client" and link_class == "service_database":
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.DIRECT_DB_PATH_FORBIDDEN,
                    "collectors must never connect directly to database schemas",
                )
            )
            continue

        if kind == "local_exception" or exception_id:
            if not exception_id or exception_id not in exceptions:
                findings.append(
                    _finding(
                        endpoint_id,
                        TransitErrorCode.REMOTE_EXCEPTION_FORBIDDEN,
                        "undeclared local exception",
                    )
                )
                continue
            exc_rule = exceptions[exception_id]
            allowed_hosts = {str(h).lower() for h in exc_rule.get("allowed_hosts", [])}
            if (
                exc_rule.get("loopback_only") is not True
                or exc_rule.get("remote_allowed") is not False
                or target_host not in LOOPBACK_HOSTS
                or target_host not in allowed_hosts
            ):
                findings.append(
                    _finding(
                        endpoint_id,
                        TransitErrorCode.REMOTE_EXCEPTION_FORBIDDEN,
                        "local exception is forbidden on non-loopback or disallowed hosts",
                    )
                )
            continue

        if kind not in REQUIRED_REMOTE_KINDS:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.INSECURE_CONFIGURATION,
                    f"unknown endpoint kind {kind!r}",
                )
            )
            continue

        if scheme in PLAINTEXT_SCHEMES:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED,
                    f"plaintext scheme {scheme!r} is prohibited on remote endpoints",
                )
            )
            continue

        if scheme == "postgresql+tls" and endpoint.get("sslmode") != "verify-full":
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED,
                    "PostgreSQL links require sslmode=verify-full",
                )
            )
            continue

        profile_id = endpoint.get("profile_id")
        if not profile_id or profile_id not in profiles:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.UNDECLARED_PROFILE_REJECTED,
                    "endpoint references missing or undeclared transport profile",
                )
            )
            continue

        profile = profiles[profile_id]
        try:
            validate_transport_profile(profile)
        except TransitPolicyError as error:
            findings.append(_finding(endpoint_id, error.code, error.sanitized_message))
            continue

        if profile["link_class"] != link_class:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.INSECURE_CONFIGURATION,
                    "endpoint link_class does not match declared profile link_class",
                )
            )
        if profile["protocol"] != scheme:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.INSECURE_CONFIGURATION,
                    "endpoint scheme does not match declared profile protocol",
                )
            )
        expected_identity = str(profile["allowed_endpoint_identity"]).lower()
        if target_host != expected_identity:
            findings.append(
                _finding(
                    endpoint_id,
                    TransitErrorCode.HOSTNAME_MISMATCH,
                    "endpoint target_host does not match profile allowed_endpoint_identity",
                )
            )

    return findings


def assert_endpoint_matrix_secure(
    endpoints: list[dict[str, Any]],
    profiles: dict[str, dict[str, Any]],
    exceptions: dict[str, dict[str, Any]],
) -> None:
    """Raise TransitPolicyError on the first matrix violation (fail closed)."""
    findings = lint_endpoint_matrix(endpoints, profiles, exceptions)
    if findings:
        first = findings[0]
        raise TransitPolicyError(TransitErrorCode(first["code"]), first["message"])


def parse_profile_table_from_doc(doc_text: str) -> list[dict[str, str]]:
    """Extract the marker-delimited transport-profiles table from markdown."""
    match = re.search(
        r"<!-- BEGIN transport-profiles -->\s*(.*?)\s*<!-- END transport-profiles -->",
        doc_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("missing transport-profiles markers in markdown")
    lines = [ln.strip() for ln in match.group(1).splitlines() if ln.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError("transport-profiles table has fewer than 3 rows")
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != 9:
            raise ValueError(f"unexpected column count in table row: {line}")
        proto, min_tls = [part.strip().strip("`") for part in cells[2].split("/", 1)]
        rows.append(
            {
                "profile_id": cells[0],
                "link_class": cells[1],
                "protocol": proto,
                "min_tls_version": min_tls,
                "auth_mode": cells[3],
                "allowed_endpoint_identity": cells[4],
                "trust_roots": cells[5],
                "renewal_owner": cells[6],
                "renewal_cadence": cells[7],
                "allow_insecure_fallback": cells[8],
            }
        )
    return rows


def _classify_cert_verification_error(error: ssl.SSLCertVerificationError) -> TransitPolicyError:
    msg = str(error.verify_message or error).lower()
    if "not yet valid" in msg or "expired" in msg:
        return TransitPolicyError(
            TransitErrorCode.EXPIRED_CERTIFICATE,
            "peer certificate failed temporal validity check",
        )
    if "hostname" in msg or "not valid for" in msg or "ip address mismatch" in msg:
        return TransitPolicyError(
            TransitErrorCode.HOSTNAME_MISMATCH,
            "peer certificate identity does not match expected hostname",
        )
    return TransitPolicyError(
        TransitErrorCode.UNTRUSTED_CERTIFICATE,
        "peer certificate chain is not trusted by configured trust root",
    )


def execute_tls_exchange(
    *,
    scheme: str,
    host: str,
    port: int,
    server_hostname: str,
    trust_bundle_pem: str,
    client_cert_pem: str | None = None,
    client_key_pem: str | None = None,
    payload: bytes = b"GET /status HTTP/1.1\r\nConnection: close\r\n\r\n",
    timeout_s: float = 5.0,
) -> TransitAttemptResult:
    """Perform a single strict TLS 1.3 exchange with zero unsecured retry."""
    if scheme.lower() != "https":
        raise TransitPolicyError(
            TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED,
            "plaintext or non-HTTPS remote endpoint refused before socket creation",
        )
    if not trust_bundle_pem:
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "trust root bundle is required",
        )
    if (client_cert_pem and not client_key_pem) or (client_key_pem and not client_cert_pem):
        raise TransitPolicyError(
            TransitErrorCode.INSECURE_CONFIGURATION,
            "client certificate and key must both be provided for mTLS",
        )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.load_verify_locations(cafile=trust_bundle_pem)
    if client_cert_pem and client_key_pem:
        context.load_cert_chain(certfile=client_cert_pem, keyfile=client_key_pem)

    has_client_cert = bool(client_cert_pem and client_key_pem)
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as raw:
            with context.wrap_socket(raw, server_hostname=server_hostname) as tls:
                tls_version = tls.version() or ""
                if tls_version != "TLSv1.3":
                    raise TransitPolicyError(
                        TransitErrorCode.INSECURE_CONFIGURATION,
                        "negotiated TLS version is below TLSv1.3",
                    )
                try:
                    tls.sendall(payload)
                    chunks: list[bytes] = []
                    while True:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    body = b"".join(chunks)
                    if not body:
                        raise EOFError("empty TLS response after handshake")
                    return TransitAttemptResult(
                        succeeded=True,
                        tls_version=tls_version,
                        response_body=body,
                        attempts_made=1,
                        retried_unsecured=False,
                    )
                except (ssl.SSLError, EOFError, ConnectionResetError, BrokenPipeError) as exc:
                    if not has_client_cert:
                        raise TransitPolicyError(
                            TransitErrorCode.MISSING_PEER_IDENTITY,
                            "server rejected connection due to missing peer identity",
                        ) from exc
                    raise TransitPolicyError(
                        TransitErrorCode.UNTRUSTED_PEER_IDENTITY,
                        "server rejected client peer certificate identity",
                    ) from exc
    except ssl.SSLCertVerificationError as error:
        raise _classify_cert_verification_error(error) from error
    except ssl.SSLError as error:
        lowered = str(error).lower()
        if "certificate required" in lowered or (
            not has_client_cert and ("handshake" in lowered or "eof" in lowered or "alert" in lowered)
        ):
            raise TransitPolicyError(
                TransitErrorCode.MISSING_PEER_IDENTITY,
                "server rejected connection due to missing peer identity",
            ) from error
        if has_client_cert and ("bad certificate" in lowered or "unknown ca" in lowered or "certificate" in lowered or "alert" in lowered):
            raise TransitPolicyError(
                TransitErrorCode.UNTRUSTED_PEER_IDENTITY,
                "server rejected client peer certificate identity",
            ) from error
        raise TransitPolicyError(
            TransitErrorCode.UNTRUSTED_CERTIFICATE,
            "TLS handshake rejected",
        ) from error
    except OSError as error:
        if not has_client_cert:
            raise TransitPolicyError(
                TransitErrorCode.MISSING_PEER_IDENTITY,
                "connection closed before authenticated response",
            ) from error
        raise TransitPolicyError(
            TransitErrorCode.UNTRUSTED_PEER_IDENTITY,
            "connection closed during peer identity verification",
        ) from error
