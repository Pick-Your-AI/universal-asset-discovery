"""Offline contract tests for UAD-E03-WP11-T02 (#313) and UAD-E03-WP11-T02-ST01 (#338).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/transport.json` against the secure transport
contract (`packages/uad_transport/transport.py`, `docs/planning/e03/transport.md`,
`tests/fixtures/security/transport/fixtures.json`, and
`docs/architecture/three-collections.md`):
- Preserves zero committed certificate/private-key material; generates all
  throwaway test certificates ephemerally inside pytest's `tmp_path` via the
  `openssl` CLI
- Replays every positive, negative, and boundary acceptance case (`TRN-T02-001`
  through `TRN-T02-012`) through `SecureTransportClient` and `validate_profile`
  using real TLS 1.3 `ssl.SSLContext` handshakes over offline `socket.socketpair()`
  streams (zero TCP port binding, zero network access)
- Verifies valid trusted test cert passes; wrong hostname (`hostname_mismatch`)
  and expired cert (`expired_certificate`) fail closed without downgrade or retry
- Verifies leaf pin mismatch and untrusted anchor rejection (`untrusted_certificate`),
  insecure profile / TLS downgrade / unpaired mTLS rejection (`insecure_configuration`),
  off-allowlist destinations (`destination_not_allowed`) and disallowed HTTP methods
  before socket creation, exact & oversized payload boundaries (`payload_too_large`),
  bounded retry/backoff (`retry_exhausted` and transient recovery), mTLS client
  credential binding, zero verification-override/callback API surface, and
  three-collection `user_data` payload lineage with explicit unverified fields
- Enforces separate recording of `input_preconditions`, `expected_outcome`,
  `failure_state`, and `observed_outcome` with `live_pass=False` and zero
  credentials, secrets, or real device/user telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, fields
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "transport.json"
SECURITY_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "transport" / "fixtures.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_transport" / "transport.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_transport" / "test_secure_transport.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "transport.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "TRN-T02-001-VALID-TRUSTED-CERT-PASS",
    "TRN-T02-002-WRONG-HOSTNAME-FAILS-CLOSED",
    "TRN-T02-003-EXPIRED-CERT-FAILS-CLOSED-NO-DOWNGRADE",
    "TRN-T02-004-LEAF-PIN-MISMATCH-REJECTED",
    "TRN-T02-005-UNTRUSTED-ANCHOR-REJECTED",
    "TRN-T02-006-INSECURE-PROFILES-AND-DOWNGRADE-REJECTED",
    "TRN-T02-007-DESTINATION-ALLOWLIST-AND-SCOPED-METHODS",
    "TRN-T02-008-PAYLOAD-BOUNDARY-EXACT-AND-OVERSIZED",
    "TRN-T02-009-RETRY-BOUNDED-EXHAUSTION-AND-RECOVERY",
    "TRN-T02-010-MTLS-CLIENT-BINDING-REQUIRED",
    "TRN-T02-011-MTLS-CLIENT-BINDING-SUCCEEDS",
    "TRN-T02-012-NO-OVERRIDE-SURFACE-AND-USER-DATA-LINEAGE",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load packages/uad_transport/transport.py with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp11_t01_transport"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


transport_mod = _load_parent_module()
SecureTransportClient = transport_mod.SecureTransportClient
TransportError = transport_mod.TransportError
TransportErrorCode = transport_mod.TransportErrorCode
TransportProfile = transport_mod.TransportProfile
validate_profile = transport_mod.validate_profile


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(v)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


# ------------------------------------------------------- ephemeral test certs


@dataclass(frozen=True)
class EphemeralCerts:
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
    pin_wrong_host: str
    pin_expired: str


def _openssl(*args: str, cwd: Path) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {proc.stderr[-400:]}")


def _pin_sha256(cert_pem_path: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert_pem_path.read_text(encoding="utf-8"))
    return hashlib.sha256(der).hexdigest()


@pytest.fixture(scope="module")
def ephemeral_certs(tmp_path_factory: pytest.TempPathFactory) -> EphemeralCerts:
    """Generate throwaway synthetic certificates inside tmp_path (never committed)."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")
    d = tmp_path_factory.mktemp("e03-wp11-t02-certs")
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key",
        "-out", "ca.pem", "-days", "730",
        "-subj", "/CN=UAD Ephemeral Test CA", "-nodes", cwd=d,
    )
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "server_valid_key.pem", "-out", "server_valid.pem",
        "-days", "730", "-subj", "/CN=collector.synthetic.uad.invalid",
        "-addext", "subjectAltName=DNS:collector.synthetic.uad.invalid",
        "-nodes", cwd=d,
    )
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "server_wrong_host_key.pem", "-out", "server_wrong_host.pem",
        "-days", "730", "-subj", "/CN=wrong-host.synthetic.uad.invalid",
        "-addext", "subjectAltName=DNS:wrong-host.synthetic.uad.invalid",
        "-nodes", cwd=d,
    )
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "client_key.pem", "-out", "client.pem",
        "-days", "730",
        "-subj", "/CN=synthetic-collector-client.synthetic.uad.invalid",
        "-nodes", cwd=d,
    )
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
    _openssl(
        "req", "-newkey", "rsa:2048",
        "-keyout", "server_expired_key.pem", "-out", "server_expired.csr",
        "-subj", "/CN=collector.synthetic.uad.invalid", "-nodes", cwd=d,
    )
    _openssl(
        "ca", "-config", "ca.cnf", "-in", "server_expired.csr",
        "-out", "server_expired.pem",
        "-startdate", "20250101000000Z", "-enddate", "20251101000000Z",
        "-batch", "-notext", cwd=d,
    )
    return EphemeralCerts(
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
        pin_wrong_host=_pin_sha256(d / "server_wrong_host.pem"),
        pin_expired=_pin_sha256(d / "server_expired.pem"),
    )


def _server_context(
    certs: EphemeralCerts,
    kind: str,
    *,
    require_client_cert: bool = False,
    min_tls_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
    max_tls_version: ssl.TLSVersion | None = None,
) -> ssl.SSLContext:
    entries = {
        "server_valid": (certs.server_valid_pem, certs.server_valid_key),
        "server_wrong_host": (certs.server_wrong_pem, certs.server_wrong_key),
        "server_expired": (certs.server_expired_pem, certs.server_expired_key),
    }
    cert_file, key_file = entries[kind]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = min_tls_version
    if max_tls_version is not None:
        ctx.maximum_version = max_tls_version
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=certs.client_pem)
    return ctx


def _profile_from_fixture(
    certs: EphemeralCerts,
    fixture: dict[str, Any],
    *,
    trust_anchor_role: str = "server_valid",
    pin: str | None = None,
    client_cert: bool = False,
    **overrides: Any,
) -> Any:
    tp = fixture["preconditions"]["transport_profile"]
    anchors = {
        "server_valid": (certs.server_valid_pem, certs.pin_valid),
        "server_wrong_host": (certs.server_wrong_pem, certs.pin_wrong_host),
        "ca_throwaway": (certs.ca_pem, certs.pin_expired),
    }
    anchor_pem, default_pin = anchors[trust_anchor_role]
    fields_dict: dict[str, Any] = {
        "min_tls_version": tp["min_tls_version"],
        "verify_peer": tp["verify_peer"],
        "check_hostname": tp["check_hostname"],
        "scheme": tp["scheme"],
        "trust_anchor_pem": anchor_pem,
        "pinned_leaf_sha256": default_pin if pin is None else pin,
        "allowed_destinations": tuple((h, int(p)) for h, p in tp["allowed_destinations"]),
        "connect_timeout_s": tp["connect_timeout_s"],
        "max_payload_bytes": tp["max_payload_bytes"],
        "max_retries": tp["max_retries"],
        "base_backoff_s": tp["base_backoff_s"],
        "max_backoff_s": tp["max_backoff_s"],
    }
    if client_cert:
        fields_dict["client_cert_pem"] = certs.client_pem
        fields_dict["client_key_pem"] = certs.client_key
    fields_dict.update(overrides)
    return TransportProfile(**fields_dict)


@contextmanager
def _mock_tls_transport(
    server_ctx: ssl.SSLContext | None,
    *,
    response: bytes = b"HTTP/1.1 200 OK\r\n\r\nok",
    refuse_first: int = 0,
    record_requests: list[bytes] | None = None,
    record_tls_versions: list[str | None] | None = None,
    record_sleeps: list[float] | None = None,
) -> Iterator[dict[str, int]]:
    """Run real TLS handshakes over offline socket.socketpair() without binding TCP ports."""
    stats = {"connect_calls": 0, "handshakes": 0}
    threads: list[threading.Thread] = []
    original_create_connection = transport_mod.socket.create_connection
    original_sleep = transport_mod.time.sleep

    def fake_create_connection(address: tuple[str, int], timeout: float | None = None) -> socket.socket:
        stats["connect_calls"] += 1
        call_idx = stats["connect_calls"]
        if call_idx <= refuse_first or server_ctx is None:
            raise ConnectionRefusedError("synthetic offline connection refused")
        client_sock, server_sock = socket.socketpair()
        if timeout is not None:
            client_sock.settimeout(timeout)
            server_sock.settimeout(timeout)

        def serve() -> None:
            try:
                with server_ctx.wrap_socket(server_sock, server_side=True) as tls:
                    stats["handshakes"] += 1
                    if record_tls_versions is not None:
                        record_tls_versions.append(tls.version())
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = tls.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                    if b"\r\n\r\n" in buf:
                        header_part, body_part = buf.split(b"\r\n\r\n", 1)
                        content_length = 0
                        for line in header_part.split(b"\r\n"):
                            if line.lower().startswith(b"content-length:"):
                                content_length = int(line.split(b":", 1)[1].strip())
                        while len(body_part) < content_length:
                            chunk = tls.recv(65536)
                            if not chunk:
                                break
                            body_part += chunk
                        buf = header_part + b"\r\n\r\n" + body_part
                    if record_requests is not None:
                        record_requests.append(buf)
                    tls.sendall(response)
                    try:
                        tls.unwrap()
                    except (ssl.SSLError, OSError):
                        pass
            except (ssl.SSLError, OSError):
                server_sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        threads.append(thread)
        thread.start()
        return client_sock

    def fake_sleep(seconds: float) -> None:
        if record_sleeps is not None:
            record_sleeps.append(seconds)

    transport_mod.socket.create_connection = fake_create_connection
    transport_mod.time.sleep = fake_sleep
    try:
        yield stats
    finally:
        transport_mod.socket.create_connection = original_create_connection
        transport_mod.time.sleep = original_sleep
        for thread in threads:
            thread.join(timeout=5)


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_or_key_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert SECURITY_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory
    for fixture_dir in (
        FIXTURE_PATH.parent,
        SECURITY_FIXTURE_PATH.parent,
    ):
        key_like = [
            p
            for p in fixture_dir.iterdir()
            if p.suffix.lower() in {".pem", ".key", ".csr", ".crt", ".p12", ".pfx"}
        ]
        assert not key_like, f"unexpected committed cert/key files: {key_like}"


def test_fixture_metadata_architectural_constraints_and_secret_hygiene() -> None:
    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E03-WP11-T02"
    assert fixture["issue"] == 313
    assert fixture["parent"] == {"id": "UAD-E03-WP11", "issue": 105}
    assert fixture["parent_implementation"]["id"] == "UAD-E03-WP11-T01"
    assert fixture["parent_implementation"]["issue"] == 312
    assert fixture["subtask"] == {"id": "UAD-E03-WP11-T02-ST01", "issue": 338}
    assert fixture["contract_version"] == transport_mod.CONTRACT_VERSION == "1.0.0"

    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["ephemeral_trust_material"]["committed_key_material"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert len(unsupported) >= 4
    for value in unsupported.values():
        assert isinstance(value, str) and value

    keys, strings = _walk_keys_and_strings(fixture)
    leaked_keys = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not leaked_keys, f"forbidden credential/telemetry keys: {leaked_keys}"
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret pattern in fixture: {text}"
        assert not UNDASHED_HEX_RE.search(text), f"unexpected hex blob in fixture: {text}"


def test_st01_fixture_case_structure_and_coverage() -> None:
    fixture = _load_fixture()
    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    classifications = {case["classification"] for case in fixture["cases"]}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in fixture["cases"]:
        assert case["classification"] in ALLOWED_CLASSIFICATIONS
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert isinstance(case["expected_outcome"], dict)
        assert isinstance(case["failure_state"], dict)
        assert case["failure_state"]["not_a_live_pass"] is True
        assert isinstance(case["observed_outcome"], dict)
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False


def test_alignment_with_security_fixture_and_planning_doc() -> None:
    fixture = _load_fixture()
    sec_fixture = json.loads(SECURITY_FIXTURE_PATH.read_text(encoding="utf-8"))
    tp = fixture["preconditions"]["transport_profile"]
    sec_tp = sec_fixture["transport_profile"]
    for key in ("min_tls_version", "verify_peer", "check_hostname", "scheme", "connect_timeout_s", "max_payload_bytes"):
        assert tp[key] == sec_tp[key], key

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for code in TransportErrorCode:
        assert f"`{code.value}`" in doc_text, f"missing error code {code.value} in docs/planning/e03/transport.md"


# ------------------------------------------------------- acceptance case replay


def test_trn_t02_001_valid_trusted_cert_passes(ephemeral_certs: EphemeralCerts) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-001-VALID-TRUSTED-CERT-PASS")
    pre = case["input_preconditions"]
    host, port = pre["destination"]
    server_ctx = _server_context(ephemeral_certs, pre["server_cert_role"])
    tls_versions: list[str | None] = []
    sleeps: list[float] = []

    client = SecureTransportClient(
        _profile_from_fixture(ephemeral_certs, fixture, trust_anchor_role=pre["trust_anchor_role"])
    )
    with _mock_tls_transport(
        server_ctx,
        response=b"HTTP/1.1 200 OK\r\n\r\nok",
        record_tls_versions=tls_versions,
        record_sleeps=sleeps,
    ) as stats:
        body = client.request(
            pre["method"], host, port, pre["path"], server_hostname=pre["server_hostname"]
        )

    assert case["expected_outcome"]["handshake_succeeded"] is True
    assert case["failure_state"]["failed"] is False
    assert case["observed_outcome"]["handshake_succeeded"] is True
    assert case["observed_outcome"]["response_contains"].encode("ascii") in body
    assert tls_versions == [case["expected_outcome"]["tls_version"]]
    assert stats["connect_calls"] == case["observed_outcome"]["attempts"] == 1
    assert sleeps == []


def test_trn_t02_002_wrong_hostname_fails_closed_without_downgrade_or_retry(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-002-WRONG-HOSTNAME-FAILS-CLOSED")
    pre = case["input_preconditions"]
    host, port = pre["destination"]
    server_ctx = _server_context(ephemeral_certs, pre["server_cert_role"])
    sleeps: list[float] = []

    client = SecureTransportClient(
        _profile_from_fixture(ephemeral_certs, fixture, trust_anchor_role=pre["trust_anchor_role"])
    )
    with _mock_tls_transport(server_ctx, record_sleeps=sleeps) as stats:
        with pytest.raises(TransportError) as exc_info:
            client.request(
                pre["method"], host, port, pre["path"], server_hostname=pre["server_hostname"]
            )

    err = exc_info.value
    assert err.code.value == case["expected_outcome"]["error_code"] == TransportErrorCode.HOSTNAME_MISMATCH.value
    assert err.retryable is case["expected_outcome"]["retryable"] is False
    assert stats["connect_calls"] == case["observed_outcome"]["attempts"] == 1
    assert sleeps == []
    assert client.profile.min_tls_version == "TLSv1.3"
    assert client.profile.verify_peer is True
    assert client.profile.check_hostname is True


def test_trn_t02_003_expired_cert_fails_closed_without_downgrade_or_retry(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-003-EXPIRED-CERT-FAILS-CLOSED-NO-DOWNGRADE")
    pre = case["input_preconditions"]
    host, port = pre["destination"]
    server_ctx = _server_context(ephemeral_certs, pre["server_cert_role"])
    sleeps: list[float] = []

    client = SecureTransportClient(
        _profile_from_fixture(
            ephemeral_certs,
            fixture,
            trust_anchor_role=pre["trust_anchor_role"],
            pin=ephemeral_certs.pin_expired,
        )
    )
    with _mock_tls_transport(server_ctx, record_sleeps=sleeps) as stats:
        with pytest.raises(TransportError) as exc_info:
            client.request(
                pre["method"], host, port, pre["path"], server_hostname=pre["server_hostname"]
            )

    err = exc_info.value
    assert err.code.value == case["expected_outcome"]["error_code"] == TransportErrorCode.EXPIRED_CERTIFICATE.value
    assert err.retryable is case["expected_outcome"]["retryable"] is False
    assert stats["connect_calls"] == case["observed_outcome"]["attempts"] == 1
    assert sleeps == []
    assert client.profile.min_tls_version == "TLSv1.3"
    assert client.profile.verify_peer is True
    assert client.profile.check_hostname is True


def test_trn_t02_004_leaf_pin_mismatch_rejected(ephemeral_certs: EphemeralCerts) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-004-LEAF-PIN-MISMATCH-REJECTED")
    pre = case["input_preconditions"]
    host, port = pre["destination"]
    server_ctx = _server_context(ephemeral_certs, pre["server_cert_role"])
    sleeps: list[float] = []

    client = SecureTransportClient(
        _profile_from_fixture(
            ephemeral_certs,
            fixture,
            trust_anchor_role=pre["trust_anchor_role"],
            pin="0" * 64,
        )
    )
    with _mock_tls_transport(server_ctx, record_sleeps=sleeps) as stats:
        with pytest.raises(TransportError) as exc_info:
            client.request(
                pre["method"], host, port, pre["path"], server_hostname=pre["server_hostname"]
            )

    err = exc_info.value
    assert err.code.value == case["expected_outcome"]["error_code"] == TransportErrorCode.UNTRUSTED_CERTIFICATE.value
    assert err.retryable is False
    assert stats["connect_calls"] == case["observed_outcome"]["attempts"] == 1
    assert sleeps == []


def test_trn_t02_005_untrusted_anchor_rejected(ephemeral_certs: EphemeralCerts) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-005-UNTRUSTED-ANCHOR-REJECTED")
    pre = case["input_preconditions"]
    host, port = pre["destination"]
    server_ctx = _server_context(ephemeral_certs, pre["server_cert_role"])
    sleeps: list[float] = []

    client = SecureTransportClient(
        _profile_from_fixture(
            ephemeral_certs,
            fixture,
            trust_anchor_role=pre["trust_anchor_role"],
            pin="",
        )
    )
    with _mock_tls_transport(server_ctx, record_sleeps=sleeps) as stats:
        with pytest.raises(TransportError) as exc_info:
            client.request(
                pre["method"], host, port, pre["path"], server_hostname=pre["server_hostname"]
            )

    err = exc_info.value
    assert err.code.value == case["expected_outcome"]["error_code"] == TransportErrorCode.UNTRUSTED_CERTIFICATE.value
    assert err.retryable is False
    assert stats["connect_calls"] == case["observed_outcome"]["attempts"] == 1
    assert sleeps == []


def test_trn_t02_006_insecure_profiles_and_downgrades_rejected(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-006-INSECURE-PROFILES-AND-DOWNGRADE-REJECTED")
    mutations = case["input_preconditions"]["mutations"]
    assert len(mutations) == case["observed_outcome"]["rejected_count"]

    for mutation in mutations:
        overrides = dict(mutation)
        if "allowed_destinations" in overrides:
            overrides["allowed_destinations"] = tuple(
                (h, int(p)) for h, p in overrides["allowed_destinations"]
            )
        profile = _profile_from_fixture(ephemeral_certs, fixture, **overrides)
        with pytest.raises(TransportError) as exc_info:
            validate_profile(profile)
        err = exc_info.value
        assert err.code.value == case["expected_outcome"]["error_code"] == TransportErrorCode.INSECURE_CONFIGURATION.value
        assert err.retryable is False


def test_trn_t02_007_destination_allowlist_and_scoped_methods_enforced_pre_socket(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-007-DESTINATION-ALLOWLIST-AND-SCOPED-METHODS")
    pre = case["input_preconditions"]
    server_ctx = _server_context(ephemeral_certs, "server_valid")
    client = SecureTransportClient(_profile_from_fixture(ephemeral_certs, fixture))

    with _mock_tls_transport(server_ctx) as stats:
        for bad_host, bad_port in pre["off_allowlist_targets"]:
            with pytest.raises(TransportError) as exc_info:
                client.request("GET", bad_host, int(bad_port), "/status")
            assert exc_info.value.code.value == case["expected_outcome"]["off_allowlist_error_code"]

        allowed_host, allowed_port = pre["allowed_destinations"][0]
        for bad_method in pre["disallowed_methods"]:
            with pytest.raises(TransportError) as exc_info:
                client.request(
                    bad_method,
                    allowed_host,
                    int(allowed_port),
                    "/status",
                    server_hostname="collector.synthetic.uad.invalid",
                )
            assert exc_info.value.code.value == case["expected_outcome"]["disallowed_method_error_code"]

    assert stats["connect_calls"] == case["observed_outcome"]["sockets_created"] == 0


def test_trn_t02_008_payload_boundary_exact_and_oversized(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-008-PAYLOAD-BOUNDARY-EXACT-AND-OVERSIZED")
    pre = case["input_preconditions"]
    host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
    server_ctx = _server_context(ephemeral_certs, "server_valid")
    client = SecureTransportClient(_profile_from_fixture(ephemeral_certs, fixture))

    with _mock_tls_transport(server_ctx, response=b"HTTP/1.1 200 OK\r\n\r\nok") as stats:
        ok_body = client.request(
            "POST",
            host,
            int(port),
            "/ingest",
            body=b"a" * pre["exact_request_bytes"],
            server_hostname="collector.synthetic.uad.invalid",
        )
        assert b"ok" in ok_body
        assert stats["connect_calls"] == 1

        with pytest.raises(TransportError) as req_exc:
            client.request(
                "POST",
                host,
                int(port),
                "/ingest",
                body=b"a" * pre["oversized_request_bytes"],
                server_hostname="collector.synthetic.uad.invalid",
            )
        assert req_exc.value.code.value == case["expected_outcome"]["oversized_request_error_code"]
        # Oversized request fails before opening a socket.
        assert stats["connect_calls"] == 1

    oversized_response = (
        b"HTTP/1.1 200 OK\r\nContent-Length: "
        + str(pre["oversized_response_bytes"]).encode("ascii")
        + b"\r\n\r\n"
        + b"y" * pre["oversized_response_bytes"]
    )
    with _mock_tls_transport(server_ctx, response=oversized_response):
        with pytest.raises(TransportError) as resp_exc:
            client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname="collector.synthetic.uad.invalid",
            )
        assert resp_exc.value.code.value == case["expected_outcome"]["oversized_response_error_code"]
        assert resp_exc.value.retryable is False


def test_trn_t02_009_retry_bounded_exhaustion_and_recovery(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-009-RETRY-BOUNDED-EXHAUSTION-AND-RECOVERY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
    server_ctx = _server_context(ephemeral_certs, "server_valid")
    client = SecureTransportClient(_profile_from_fixture(ephemeral_certs, fixture))

    # Transient failures recover within max_retries without downgrade.
    recovery_sleeps: list[float] = []
    with _mock_tls_transport(
        server_ctx,
        response=b"HTTP/1.1 200 OK\r\n\r\nok",
        refuse_first=pre["transient_refuse_count"],
        record_sleeps=recovery_sleeps,
    ) as stats:
        body = client.request(
            "GET", host, int(port), "/status", server_hostname="collector.synthetic.uad.invalid"
        )
    assert b"ok" in body
    assert stats["connect_calls"] == exp["transient_attempts"] == 3
    assert recovery_sleeps == pytest.approx(exp["backoff_schedule_s"])

    # Persistent failure exhausts retries and fails closed with retry_exhausted.
    exhaust_sleeps: list[float] = []
    with _mock_tls_transport(
        None,
        refuse_first=pre["persistent_refuse_count"],
        record_sleeps=exhaust_sleeps,
    ) as stats:
        with pytest.raises(TransportError) as exc_info:
            client.request(
                "GET", host, int(port), "/status", server_hostname="collector.synthetic.uad.invalid"
            )
    err = exc_info.value
    assert err.code.value == exp["exhausted_error_code"] == TransportErrorCode.RETRY_EXHAUSTED.value
    assert err.retryable is exp["retryable_on_exhausted"] is False
    assert stats["connect_calls"] == exp["exhausted_attempts"] == 3
    assert exhaust_sleeps == pytest.approx(exp["backoff_schedule_s"])


def test_trn_t02_010_and_011_mtls_client_credential_binding(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    req_case = _case_by_id(fixture, "TRN-T02-010-MTLS-CLIENT-BINDING-REQUIRED")
    ok_case = _case_by_id(fixture, "TRN-T02-011-MTLS-CLIENT-BINDING-SUCCEEDS")
    host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
    server_ctx = _server_context(
        ephemeral_certs, "server_valid", require_client_cert=True
    )

    # Without client credential, server CERT_REQUIRED rejects the connection.
    client_no_cert = SecureTransportClient(
        _profile_from_fixture(
            ephemeral_certs,
            fixture,
            client_cert=False,
            max_retries=req_case["input_preconditions"]["max_retries"],
        )
    )
    with _mock_tls_transport(server_ctx):
        with pytest.raises(TransportError) as exc_info:
            client_no_cert.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname=req_case["input_preconditions"]["server_hostname"],
            )
    assert exc_info.value.code.value == req_case["expected_outcome"]["error_code"]

    # With bound client certificate + key, mTLS succeeds.
    client_with_cert = SecureTransportClient(
        _profile_from_fixture(ephemeral_certs, fixture, client_cert=True)
    )
    with _mock_tls_transport(server_ctx, response=b"HTTP/1.1 200 OK\r\n\r\nok"):
        body = client_with_cert.request(
            "GET",
            host,
            int(port),
            "/status",
            server_hostname=ok_case["input_preconditions"]["server_hostname"],
        )
    assert ok_case["expected_outcome"]["response_contains"].encode("ascii") in body


def test_trn_t02_012_no_override_or_callback_surface_and_user_data_lineage(
    ephemeral_certs: EphemeralCerts,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TRN-T02-012-NO-OVERRIDE-SURFACE-AND-USER-DATA-LINEAGE")

    # Verify zero verification-override or arbitrary-callback surface.
    profile_field_names = {f.name for f in fields(TransportProfile)}
    forbidden_api_names = {
        "verify_callback",
        "ssl_context_override",
        "allow_insecure",
        "skip_verify",
        "disable_verification",
        "on_verify",
    }
    assert not (profile_field_names & forbidden_api_names)
    client_sig = inspect.signature(SecureTransportClient)
    request_sig = inspect.signature(SecureTransportClient.request)
    assert not (set(client_sig.parameters) & forbidden_api_names)
    assert not (set(request_sig.parameters) & forbidden_api_names)

    # POST synthetic passive observation envelope under user_data with raw lineage.
    envelope = fixture["synthetic_envelope"]
    assert envelope["collection"] == case["expected_outcome"]["collection"] == "user_data"
    assert envelope["compute_opt_in_granted"] is False
    assert envelope["payload"]["catalog_id"] is None
    assert envelope["payload"]["match_confidence"] is None
    assert envelope["payload"]["verification_status"] == "unverified"
    assert envelope["payload"]["raw_lineage"]["source_id"] == envelope["source_id"]
    assert envelope["payload"]["raw_lineage"]["source_record_id"] == envelope["source_record_id"]

    host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
    server_ctx = _server_context(ephemeral_certs, "server_valid")
    recorded_requests: list[bytes] = []
    client = SecureTransportClient(_profile_from_fixture(ephemeral_certs, fixture))
    encoded = json.dumps(envelope, sort_keys=True).encode("utf-8")

    with _mock_tls_transport(
        server_ctx,
        response=b"HTTP/1.1 200 OK\r\n\r\naccepted",
        record_requests=recorded_requests,
    ):
        reply = client.request(
            case["input_preconditions"]["method"],
            host,
            int(port),
            case["input_preconditions"]["path"],
            body=encoded,
            server_hostname=case["input_preconditions"]["server_hostname"],
        )

    assert b"accepted" in reply
    assert len(recorded_requests) == 1
    assert encoded in recorded_requests[0]


def test_negative_control_tls12_only_server_rejected_without_downgrade(
    ephemeral_certs: EphemeralCerts,
) -> None:
    """Negative control: a TLS 1.2-only peer must be rejected (no TLS downgrade)."""
    fixture = _load_fixture()
    host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
    tls12_server_ctx = _server_context(
        ephemeral_certs,
        "server_valid",
        min_tls_version=ssl.TLSVersion.TLSv1_2,
        max_tls_version=ssl.TLSVersion.TLSv1_2,
    )
    client = SecureTransportClient(
        _profile_from_fixture(ephemeral_certs, fixture, max_retries=0)
    )
    with _mock_tls_transport(tls12_server_ctx):
        with pytest.raises(TransportError) as exc_info:
            client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname="collector.synthetic.uad.invalid",
            )
    assert exc_info.value.code == TransportErrorCode.CONNECTION_FAILED
