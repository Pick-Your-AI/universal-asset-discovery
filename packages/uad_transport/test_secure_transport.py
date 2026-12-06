"""Pytest checks for the secure-transport contract (#312 / UAD-E03-WP11-T01).

Targets Python 3.12 with the standard library only; the sole test dependency
is pytest. No private keys live in this repository: all certificate material
is generated ephemerally inside pytest's tmp_path via the openssl CLI
(standard on macOS and Ubuntu runners), so gitleaks sees no key material.

The policy/metadata fixture tests/fixtures/security/transport/fixtures.json
describes the supported profile and the named cases; the tests below execute
those cases against live local TLS handshakes.

Coverage map:
  - valid trusted test cert passes (acceptance case)
  - wrong hostname fails closed without downgrade (acceptance case)
  - expired fixture fails closed without downgrade (acceptance case)
  - insecure profiles are rejected at construction (no verify override,
    no TLS downgrade, no arbitrary destinations)
  - leaf pinning and mTLS client credential binding are enforced
  - bounded payloads and bounded retry/backoff
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from transport import (  # noqa: E402
    SecureTransportClient,
    TransportError,
    TransportErrorCode,
    TransportProfile,
    validate_profile,
)

ROOT = HERE.parents[1]  # packages/uad_transport -> repo root
FIXTURE_DIR = ROOT / "tests/fixtures/security/transport"


# ------------------------------------------------------- ephemeral certs

@dataclass(frozen=True)
class CertPaths:
    ca_pem: str
    server_valid_pem: str
    server_valid_key: str
    server_wrong_pem: str
    server_wrong_key: str
    server_expired_pem: str
    server_expired_key: str
    client_pem: str
    client_key: str
    pin_valid: str
    pin_expired: str


def _openssl(*args: str, cwd: Path) -> None:
    result = subprocess.run(
        ["openssl", *args], cwd=str(cwd), capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed: {result.stderr[-400:]}")


@pytest.fixture(scope="session")
def certs(tmp_path_factory) -> CertPaths:
    """Generate throwaway CA, server, wrong-host, expired, and client
    certificates inside pytest's tmp_path. Nothing is committed."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")
    d = tmp_path_factory.mktemp("transport-certs")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key",
             "-out", "ca.pem", "-days", "730",
             "-subj", "/CN=UAD Ephemeral Test CA", "-nodes", cwd=d)
    _openssl("req", "-x509", "-newkey", "rsa:2048",
             "-keyout", "server_valid_key.pem", "-out", "server_valid.pem",
             "-days", "730", "-subj", "/CN=collector.synthetic.uad.invalid",
             "-addext", "subjectAltName=DNS:collector.synthetic.uad.invalid",
             "-nodes", cwd=d)
    _openssl("req", "-x509", "-newkey", "rsa:2048",
             "-keyout", "server_wrong_host_key.pem",
             "-out", "server_wrong_host.pem", "-days", "730",
             "-subj", "/CN=wrong-host.synthetic.uad.invalid",
             "-addext", "subjectAltName=DNS:wrong-host.synthetic.uad.invalid",
             "-nodes", cwd=d)
    _openssl("req", "-x509", "-newkey", "rsa:2048",
             "-keyout", "client_key.pem", "-out", "client.pem",
             "-days", "730",
             "-subj", "/CN=synthetic-collector-client.synthetic.uad.invalid",
             "-nodes", cwd=d)
    # Expired server cert: issued by the throwaway CA with past dates.
    (d / "newcerts").mkdir(exist_ok=True)
    (d / "index.txt").write_text("", encoding="utf-8")
    (d / "serial").write_text("1000\n", encoding="utf-8")
    ca_cnf = (
        "[ ca ]\n"
        "default_ca = uad_ca\n"
        "[ uad_ca ]\n"
        f"dir = {d}\n"
        "database = $dir/index.txt\n"
        "serial = $dir/serial\n"
        "new_certs_dir = $dir/newcerts\n"
        "certificate = $dir/ca.pem\n"
        "private_key = $dir/ca.key\n"
        "default_md = sha256\n"
        "policy = policy_any\n"
        "default_days = 365\n"
        "unique_subject = no\n"
        "[ policy_any ]\n"
        "commonName = supplied\n"
    )
    (d / "ca.cnf").write_text(ca_cnf, encoding="utf-8")
    _openssl("req", "-newkey", "rsa:2048",
             "-keyout", "server_expired_key.pem",
             "-out", "server_expired.csr",
             "-subj", "/CN=collector.synthetic.uad.invalid", "-nodes", cwd=d)
    _openssl("ca", "-config", "ca.cnf", "-in", "server_expired.csr",
             "-out", "server_expired.pem",
             "-startdate", "20250101000000Z", "-enddate", "20251101000000Z",
             "-batch", "-notext", cwd=d)
    return CertPaths(
        ca_pem=str(d / "ca.pem"),
        server_valid_pem=str(d / "server_valid.pem"),
        server_valid_key=str(d / "server_valid_key.pem"),
        server_wrong_pem=str(d / "server_wrong_host.pem"),
        server_wrong_key=str(d / "server_wrong_host_key.pem"),
        server_expired_pem=str(d / "server_expired.pem"),
        server_expired_key=str(d / "server_expired_key.pem"),
        client_pem=str(d / "client.pem"),
        client_key=str(d / "client_key.pem"),
        pin_valid=_pin_sha256(d / "server_valid.pem"),
        pin_expired=_pin_sha256(d / "server_expired.pem"),
    )


def _load_fixtures() -> dict:
    return json.loads((FIXTURE_DIR / "fixtures.json").read_text(encoding="utf-8"))


def _pin_sha256(cert_pem_path: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert_pem_path.read_text(encoding="utf-8"))
    return hashlib.sha256(der).hexdigest()


def _profile(certs: CertPaths, allowlist_port: int, *,
             trust_anchor: str = "server_valid", pin: str | None = None,
             client_cert: bool = False, **overrides) -> TransportProfile:
    anchors = {
        "server_valid": (certs.server_valid_pem, certs.pin_valid),
        "server_wrong_host": (certs.server_wrong_pem,
                              _pin_sha256(Path(certs.server_wrong_pem))),
        "server_expired": (certs.ca_pem, certs.pin_expired),
    }
    anchor_file, anchor_pin = anchors[trust_anchor]
    fields = dict(
        min_tls_version="TLSv1.3",
        verify_peer=True,
        check_hostname=True,
        scheme="https",
        trust_anchor_pem=anchor_file,
        pinned_leaf_sha256=(pin if pin is not None else anchor_pin),
        allowed_destinations=(("127.0.0.1", allowlist_port),),
        connect_timeout_s=5.0,
        max_payload_bytes=262144,
        max_retries=2,
        base_backoff_s=0.01,
        max_backoff_s=0.05,
    )
    if client_cert:
        fields["client_cert_pem"] = certs.client_pem
        fields["client_key_pem"] = certs.client_key
    fields.update(overrides)
    return TransportProfile(**fields)


def _serve_tls(server_ctx: ssl.SSLContext, response: bytes,
               refuse_first: int = 0) -> tuple[threading.Thread, int]:
    """Start a one-shot TLS server; returns (thread, port)."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    ready = threading.Event()

    def run() -> None:
        ready.set()
        for _ in range(refuse_first):
            conn, _ = listener.accept()
            conn.close()
        conn, _ = listener.accept()
        with conn:
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(65536)
                    tls.sendall(response)
            except (ssl.SSLError, OSError):
                pass
        listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    ready.wait(5)
    return thread, port


def _server_context(certs: CertPaths, kind: str, *,
                    require_client_cert: bool = False) -> ssl.SSLContext:
    entries = {
        "server_valid": (certs.server_valid_pem, certs.server_valid_key),
        "server_wrong_host": (certs.server_wrong_pem, certs.server_wrong_key),
        "server_expired": (certs.server_expired_pem, certs.server_expired_key),
    }
    cert_file, key_file = entries[kind]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=certs.client_pem)
    return ctx


# ------------------------------------------------------- acceptance cases

def test_case_valid_trusted_cert_pass(certs):
    server_ctx = _server_context(certs, "server_valid")
    thread, port = _serve_tls(server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok")
    client = SecureTransportClient(_profile(certs, port))
    body = client.request(
        "GET", "127.0.0.1", port, "/status",
        server_hostname="collector.synthetic.uad.invalid")
    thread.join(5)
    assert b"ok" in body


def test_case_wrong_hostname_fails_closed(certs):
    server_ctx = _server_context(certs, "server_wrong_host")
    thread, port = _serve_tls(server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok")
    client = SecureTransportClient(
        _profile(certs, port, trust_anchor="server_wrong_host"))
    try:
        client.request(
            "GET", "127.0.0.1", port, "/status", server_hostname="127.0.0.1")
        raise AssertionError("expected wrong-hostname rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.HOSTNAME_MISMATCH
    thread.join(5)


def test_case_expired_fixture_fails_closed_no_downgrade(certs):
    server_ctx = _server_context(certs, "server_expired")
    thread, port = _serve_tls(server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok")
    # The profile still demands TLS 1.3 + verification; only the cert state
    # differs, so a rejection here proves no downgrade path was taken.
    client = SecureTransportClient(
        _profile(certs, port, trust_anchor="server_expired"))
    try:
        client.request(
            "GET", "127.0.0.1", port, "/status",
            server_hostname="collector.synthetic.uad.invalid")
        raise AssertionError("expected expired-certificate rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.EXPIRED_CERTIFICATE
    thread.join(5)


# ----------------------------------------------------------- pinning

def test_case_leaf_pin_mismatch_rejected(certs):
    server_ctx = _server_context(certs, "server_valid")
    thread, port = _serve_tls(server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok")
    client = SecureTransportClient(_profile(certs, port, pin="0" * 64))
    try:
        client.request(
            "GET", "127.0.0.1", port, "/status",
            server_hostname="collector.synthetic.uad.invalid")
        raise AssertionError("expected leaf-pin rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.UNTRUSTED_CERTIFICATE
    thread.join(5)


# ---------------------------------------------- insecure profile rejection

def test_insecure_profiles_rejected(certs):
    cases = [
        {"verify_peer": False},
        {"check_hostname": False},
        {"min_tls_version": "TLSv1.2"},
        {"min_tls_version": "TLSv1"},
        {"scheme": "http"},
        {"trust_anchor_pem": ""},
        {"allowed_destinations": ()},
        {"pinned_leaf_sha256": "zz" * 32},
        {"max_payload_bytes": 0},
        {"connect_timeout_s": 0},
    ]
    for mutation in cases:
        profile = _profile(certs, 8443, **mutation)
        try:
            validate_profile(profile)
            raise AssertionError(f"profile not rejected: {mutation}")
        except TransportError as error:
            assert error.code == TransportErrorCode.INSECURE_CONFIGURATION, mutation


# ------------------------------------------------------------ allowlist

def test_case_destination_not_allowed_rejected(certs):
    client = SecureTransportClient(_profile(certs, 65530))
    try:
        client.request("GET", "127.0.0.1", 65529, "/")
        raise AssertionError("expected destination rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.DESTINATION_NOT_ALLOWED
    # Also reject foreign hosts outright.
    profile = TransportProfile(
        trust_anchor_pem=certs.server_valid_pem,
        allowed_destinations=(("127.0.0.1", 8443),),
    )
    try:
        SecureTransportClient(profile).request(
            "GET", "evil.invalid", 8443, "/")
        raise AssertionError("expected destination rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.DESTINATION_NOT_ALLOWED


# --------------------------------------------------------- bounded payload

def test_case_payload_too_large_rejected(certs):
    client = SecureTransportClient(_profile(certs, 8443))
    try:
        client.request("POST", "127.0.0.1", 8443, "/submit", body=b"x" * 262145)
        raise AssertionError("expected payload rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.PAYLOAD_TOO_LARGE


def test_oversized_response_rejected_bounded(certs):
    server_ctx = _server_context(certs, "server_valid")
    oversized = b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n" + b"y" * 300000
    thread, port = _serve_tls(server_ctx, oversized)
    client = SecureTransportClient(_profile(certs, port))
    try:
        client.request(
            "GET", "127.0.0.1", port, "/",
            server_hostname="collector.synthetic.uad.invalid")
        raise AssertionError("expected response-size rejection")
    except TransportError as error:
        assert error.code == TransportErrorCode.PAYLOAD_TOO_LARGE
    thread.join(5)


# ------------------------------------------------------ retry and backoff

def test_case_retry_exhausted_fails_closed(certs):
    client = SecureTransportClient(_profile(certs, 1))
    attempts: list[float] = []
    original_sleep = time.sleep
    time.sleep = attempts.append  # type: ignore[assignment]
    try:
        try:
            client.request("GET", "127.0.0.1", 1, "/")
            raise AssertionError("expected retry exhaustion")
        except TransportError as error:
            assert error.code == TransportErrorCode.RETRY_EXHAUSTED
    finally:
        time.sleep = original_sleep  # type: ignore[method-assign]
    assert len(attempts) == 2  # max_retries backoffs between 3 attempts


def test_retry_recovers_after_transient_failures(certs):
    server_ctx = _server_context(certs, "server_valid")
    thread, port = _serve_tls(
        server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok", refuse_first=2)
    client = SecureTransportClient(_profile(certs, port))
    body = client.request(
        "GET", "127.0.0.1", port, "/status",
        server_hostname="collector.synthetic.uad.invalid")
    thread.join(5)
    assert b"ok" in body


# ---------------------------------------------------------------- mTLS

def test_case_mtls_client_binding_required(certs):
    server_ctx = _server_context(certs, "server_valid", require_client_cert=True)
    thread, port = _serve_tls(server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok")
    try:
        without_client = SecureTransportClient(
            _profile(certs, port, client_cert=False, max_retries=0))
        try:
            without_client.request(
                "GET", "127.0.0.1", port, "/",
                server_hostname="collector.synthetic.uad.invalid")
            raise AssertionError("expected client-cert rejection")
        except TransportError as error:
            assert error.code == TransportErrorCode.CONNECTION_FAILED
    finally:
        thread.join(5)


def test_mtls_client_credential_binding_succeeds(certs):
    server_ctx = _server_context(certs, "server_valid", require_client_cert=True)
    thread, port = _serve_tls(server_ctx, b"HTTP/1.1 200 OK\r\n\r\nok")
    client = SecureTransportClient(_profile(certs, port, client_cert=True))
    body = client.request(
        "GET", "127.0.0.1", port, "/",
        server_hostname="collector.synthetic.uad.invalid")
    thread.join(5)
    assert b"ok" in body


# ------------------------------------------------------------- fixtures

def test_fixture_policy_metadata_matches_contract():
    fixtures = _load_fixtures()
    assert fixtures["synthetic_only"] is True
    assert fixtures["contains_real_pii_or_serials"] is False
    profile = fixtures["transport_profile"]
    assert profile["min_tls_version"] == "TLSv1.3"
    assert profile["verify_peer"] is True
    assert profile["check_hostname"] is True
    # Certificates are generated ephemerally; no key material exists here.
    cert_files = [p for p in FIXTURE_DIR.iterdir()
                  if p.suffix in {".pem", ".key", ".csr"}]
    assert not cert_files, f"unexpected committed certificate material: {cert_files}"


def test_fixture_cases_name_the_acceptance_matrix():
    fixtures = _load_fixtures()
    case_ids = {case["case_id"] for case in fixtures["cases"]}
    assert {
        "case_valid_trusted_cert_pass",
        "case_wrong_hostname_fails_closed",
        "case_expired_fixture_fails_closed_no_downgrade",
        "case_leaf_pin_mismatch_rejected",
        "case_insecure_profile_rejected",
        "case_tls_downgrade_rejected",
        "case_destination_not_allowed_rejected",
        "case_payload_too_large_rejected",
        "case_retry_exhausted_fails_closed",
        "case_mtls_client_binding_required",
    } <= case_ids
