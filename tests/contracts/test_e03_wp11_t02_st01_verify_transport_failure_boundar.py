"""Offline negative & boundary contract replay tests for UAD-E03-WP11-T02-ST01 (#338).

Replays every negative and boundary acceptance case (plus positive parity checks)
in ``tests/fixtures/planning/e03/transport.json`` against the real secure-transport
contract module (``packages/uad_transport/transport.py``) and the parent T02
contract suite (``tests/contracts/test_e03_wp11_t02_transport.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp11_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` or committed key files in
  contract/fixture directories.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms/permissions and
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Generates throwaway synthetic certificates ephemerally in pytest ``tmp_path``
  via ``openssl`` CLI (zero committed key material) and replays all cases
  using real TLS 1.3 ``ssl.SSLContext`` handshakes over ``socket.socketpair()``
  with live network connections and subprocesses blocked during replay.
- Exercises exact payload/backoff/pinning/method boundaries and negative controls
  confirming weakened invariants fail.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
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
import unittest.mock
from typing import Any, Iterator

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "transport.json"
SECURITY_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "transport" / "fixtures.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_transport" / "transport.py"
PARENT_T01_TEST_PATH = ROOT / "packages" / "uad_transport" / "test_secure_transport.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp11_t02_transport.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "transport.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP11-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp11_t02_st01_"
TRANSPORT_MODULE_KEY = f"{MODULE_KEY_PREFIX}transport"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_transport"

POSITIVE_CASE_IDS = (
    "TRN-T02-001-VALID-TRUSTED-CERT-PASS",
    "TRN-T02-011-MTLS-CLIENT-BINDING-SUCCEEDS",
)

NEGATIVE_CASE_IDS = (
    "TRN-T02-002-WRONG-HOSTNAME-FAILS-CLOSED",
    "TRN-T02-003-EXPIRED-CERT-FAILS-CLOSED-NO-DOWNGRADE",
    "TRN-T02-004-LEAF-PIN-MISMATCH-REJECTED",
    "TRN-T02-005-UNTRUSTED-ANCHOR-REJECTED",
    "TRN-T02-006-INSECURE-PROFILES-AND-DOWNGRADE-REJECTED",
    "TRN-T02-007-DESTINATION-ALLOWLIST-AND-SCOPED-METHODS",
    "TRN-T02-010-MTLS-CLIENT-BINDING-REQUIRED",
)

BOUNDARY_CASE_IDS = (
    "TRN-T02-008-PAYLOAD-BOUNDARY-EXACT-AND-OVERSIZED",
    "TRN-T02-009-RETRY-BOUNDED-EXHAUSTION-AND-RECOVERY",
    "TRN-T02-012-NO-OVERRIDE-SURFACE-AND-USER-DATA-LINEAGE",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_network_ingestion_endpoint",
        "live_device_or_user_telemetry",
        "committed_private_keys_or_credentials",
        "arbitrary_verification_callbacks_or_overrides",
        "sandboxed_or_unprivileged_tcp_loopback",
        "compute_participation_without_separate_opt_in",
    }
)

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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


TRANSPORT_MOD = _load_module(TRANSPORT_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)

SecureTransportClient = TRANSPORT_MOD.SecureTransportClient
TransportError = TRANSPORT_MOD.TransportError
TransportErrorCode = TRANSPORT_MOD.TransportErrorCode
TransportProfile = TRANSPORT_MOD.TransportProfile
validate_profile = TRANSPORT_MOD.validate_profile
build_client = TRANSPORT_MOD.build_client


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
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
    d = tmp_path_factory.mktemp("e03-wp11-t02-st01-certs")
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


def _pin_for_mode(certs: EphemeralCerts, pin_mode: str) -> str:
    if pin_mode == "matching_leaf_der_sha256":
        return certs.pin_valid
    if pin_mode == "matching_expired_leaf_der_sha256":
        return certs.pin_expired
    if pin_mode == "mismatched_zero_digest":
        return "0" * 64
    if pin_mode == "empty":
        return ""
    raise KeyError(f"unknown pin_mode: {pin_mode}")


@contextmanager
def _offline_guard() -> Iterator[None]:
    """Block unmocked socket connections and subprocess calls during replay."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        yield


@contextmanager
def _offline_tls_transport(
    server_ctx: ssl.SSLContext | None,
    *,
    response: bytes = b"HTTP/1.1 200 OK\r\n\r\nok",
    refuse_first: int = 0,
    record_requests: list[bytes] | None = None,
    record_tls_versions: list[str | None] | None = None,
    record_sleeps: list[float] | None = None,
) -> Iterator[dict[str, int]]:
    """Run real TLS handshakes over offline socket.socketpair() with subprocess blocked."""
    stats = {"connect_calls": 0, "handshakes": 0}
    threads: list[threading.Thread] = []

    def fake_create_connection(
        address: tuple[str, int],
        timeout: float | None = None,
    ) -> socket.socket:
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

    with (
        unittest.mock.patch.object(
            TRANSPORT_MOD.socket,
            "create_connection",
            side_effect=fake_create_connection,
        ),
        unittest.mock.patch.object(
            TRANSPORT_MOD.time,
            "sleep",
            side_effect=fake_sleep,
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        try:
            yield stats
        finally:
            for thread in threads:
                thread.join(timeout=5)


def _profile_is_undowngraded(client: Any) -> bool:
    return (
        client.profile.min_tls_version == "TLSv1.3"
        and client.profile.verify_peer is True
        and client.profile.check_hostname is True
        and client.profile.scheme == "https"
    )


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_or_key_files() -> None:
    assert TRANSPORT_MODULE_KEY in sys.modules
    assert sys.modules[TRANSPORT_MODULE_KEY] is TRANSPORT_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.transport_mod is not TRANSPORT_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory

    for fixture_dir in (FIXTURE_PATH.parent, SECURITY_FIXTURE_PATH.parent):
        key_like = [
            p
            for p in fixture_dir.iterdir()
            if p.suffix.lower() in {".pem", ".key", ".csr", ".crt", ".p12", ".pfx"}
        ]
        assert not key_like, f"unexpected committed cert/key files: {key_like}"


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        SECURITY_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP11-T02-ST01" in prompt_text
    assert "Valid trusted test cert passes; wrong hostname or expired fixture fails closed without downgrade." in prompt_text
    assert "tests/fixtures/planning/e03/transport.json" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for code in TransportErrorCode:
        assert f"`{code.value}`" in doc_text, code.value

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text

    sec_fixture = json.loads(SECURITY_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert sec_fixture["synthetic_only"] is True
    assert sec_fixture["contains_real_pii_or_serials"] is False
    tp = FIXTURE["preconditions"]["transport_profile"]
    sec_tp = sec_fixture["transport_profile"]
    for key in (
        "min_tls_version",
        "verify_peer",
        "check_hostname",
        "scheme",
        "connect_timeout_s",
        "max_payload_bytes",
    ):
        assert tp[key] == sec_tp[key], key


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.transport.v1"
    assert fixture["contract_version"] == TRANSPORT_MOD.CONTRACT_VERSION == "1.0.0"
    assert fixture["work_item"] == "UAD-E03-WP11-T02"
    assert fixture["issue"] == 313
    assert fixture["parent"] == {"id": "UAD-E03-WP11", "issue": 105}
    assert fixture["parent_implementation"]["id"] == "UAD-E03-WP11-T01"
    assert fixture["parent_implementation"]["issue"] == 312
    assert fixture["subtask"] == {"id": "UAD-E03-WP11-T02-ST01", "issue": 338}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled_ephemeral_socketpair_only"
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

    env = fixture["synthetic_envelope"]
    assert env["collection"] == "user_data"
    assert env["compute_opt_in_granted"] is False
    assert env["payload"]["catalog_id"] is None
    assert env["payload"]["match_confidence"] is None
    assert env["payload"]["verification_status"] == "unverified"
    assert env["payload"]["raw_lineage"] == {
        "source_id": env["source_id"],
        "source_record_id": env["source_record_id"],
    }

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in (
        "live_network_ingestion_endpoint",
        "live_device_or_user_telemetry",
        "sandboxed_or_unprivileged_tcp_loopback",
    ):
        assert "not_a_live_pass" in unsupported[key], key
    assert "prohibited" in unsupported["committed_private_keys_or_credentials"]
    assert "fail_closed" in unsupported["arbitrary_verification_callbacks_or_overrides"]
    assert "requires_separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret pattern: {text}"
        assert not UNDASHED_HEX_RE.search(text), f"unexpected hex blob: {text}"


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 12

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(negative_ids) + len(boundary_ids) == 10

    for case in cases:
        cid = case["case_id"]
        pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert failure_state["no_downgrade"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid

        if case["classification"] == "negative":
            assert failure_state["failed"] is True, cid
        elif case["classification"] == "positive":
            assert failure_state["failed"] is False, cid
            assert failure_state["error_code"] == "none", cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}, cid


# ------------------------------------------------------------------ replay helpers


def _replay_case_to_observed(
    certs: EphemeralCerts,
    fixture: dict[str, Any],
    case: dict[str, Any],
) -> dict[str, Any]:
    """Execute one fixture case against SecureTransportClient / validate_profile."""
    cid = case["case_id"]
    pre = case["input_preconditions"]

    if cid == "TRN-T02-001-VALID-TRUSTED-CERT-PASS":
        host, port = pre["destination"]
        server_ctx = _server_context(certs, pre["server_cert_role"])
        tls_versions: list[str | None] = []
        sleeps: list[float] = []
        client = SecureTransportClient(
            _profile_from_fixture(
                certs,
                fixture,
                trust_anchor_role=pre["trust_anchor_role"],
                pin=_pin_for_mode(certs, pre["pin_mode"]),
            )
        )
        with _offline_tls_transport(
            server_ctx,
            response=b"HTTP/1.1 200 OK\r\n\r\nok",
            record_tls_versions=tls_versions,
            record_sleeps=sleeps,
        ) as stats:
            body = client.request(
                pre["method"],
                host,
                int(port),
                pre["path"],
                server_hostname=pre["server_hostname"],
            )
        return {
            "handshake_succeeded": True,
            "response_contains": body.decode("utf-8", errors="replace").split("\r\n\r\n", 1)[-1],
            "tls_version": tls_versions[0],
            "no_downgrade": _profile_is_undowngraded(client) and sleeps == [],
            "attempts": stats["connect_calls"],
        }

    if cid in {
        "TRN-T02-002-WRONG-HOSTNAME-FAILS-CLOSED",
        "TRN-T02-003-EXPIRED-CERT-FAILS-CLOSED-NO-DOWNGRADE",
        "TRN-T02-004-LEAF-PIN-MISMATCH-REJECTED",
        "TRN-T02-005-UNTRUSTED-ANCHOR-REJECTED",
    }:
        host, port = pre["destination"]
        server_ctx = _server_context(certs, pre["server_cert_role"])
        sleeps: list[float] = []
        pin = (
            certs.pin_wrong_host
            if cid == "TRN-T02-002-WRONG-HOSTNAME-FAILS-CLOSED"
            and pre["pin_mode"] == "matching_leaf_der_sha256"
            else _pin_for_mode(certs, pre["pin_mode"])
        )
        client = SecureTransportClient(
            _profile_from_fixture(
                certs,
                fixture,
                trust_anchor_role=pre["trust_anchor_role"],
                pin=pin,
            )
        )
        with _offline_tls_transport(server_ctx, record_sleeps=sleeps) as stats:
            with pytest.raises(TransportError) as exc_info:
                client.request(
                    pre["method"],
                    host,
                    int(port),
                    pre["path"],
                    server_hostname=pre["server_hostname"],
                )
        err = exc_info.value
        return {
            "handshake_succeeded": False,
            "rejected": True,
            "error_code": err.code.value,
            "retryable": err.retryable,
            "no_downgrade": _profile_is_undowngraded(client) and sleeps == [],
            "attempts": stats["connect_calls"],
        }

    if cid == "TRN-T02-006-INSECURE-PROFILES-AND-DOWNGRADE-REJECTED":
        error_codes: set[str] = set()
        retryables: set[bool] = set()
        rejected_count = 0
        with _offline_guard():
            for mutation in pre["mutations"]:
                overrides = dict(mutation)
                if "allowed_destinations" in overrides:
                    overrides["allowed_destinations"] = tuple(
                        (h, int(p)) for h, p in overrides["allowed_destinations"]
                    )
                profile = _profile_from_fixture(certs, fixture, **overrides)
                with pytest.raises(TransportError) as exc_info:
                    validate_profile(profile)
                with pytest.raises(TransportError) as client_exc:
                    SecureTransportClient(profile)
                assert exc_info.value.code == client_exc.value.code
                error_codes.add(exc_info.value.code.value)
                retryables.add(exc_info.value.retryable)
                rejected_count += 1
        assert error_codes == {"insecure_configuration"}
        assert retryables == {False}
        return {
            "all_rejected": rejected_count == len(pre["mutations"]),
            "rejected_count": rejected_count,
            "error_code": next(iter(error_codes)),
            "retryable": next(iter(retryables)),
            "no_downgrade": True,
        }

    if cid == "TRN-T02-007-DESTINATION-ALLOWLIST-AND-SCOPED-METHODS":
        allowed = tuple((h, int(p)) for h, p in pre["allowed_destinations"])
        client = SecureTransportClient(
            _profile_from_fixture(certs, fixture, allowed_destinations=allowed)
        )
        server_ctx = _server_context(certs, "server_valid")
        off_codes: set[str] = set()
        method_codes: set[str] = set()
        retryables: set[bool] = set()
        with _offline_tls_transport(server_ctx) as stats:
            for bad_host, bad_port in pre["off_allowlist_targets"]:
                with pytest.raises(TransportError) as exc_info:
                    client.request("GET", bad_host, int(bad_port), "/status")
                off_codes.add(exc_info.value.code.value)
                retryables.add(exc_info.value.retryable)
            allowed_host, allowed_port = allowed[0]
            for bad_method in pre["disallowed_methods"]:
                with pytest.raises(TransportError) as exc_info:
                    client.request(
                        bad_method,
                        allowed_host,
                        allowed_port,
                        "/status",
                        server_hostname="collector.synthetic.uad.invalid",
                    )
                method_codes.add(exc_info.value.code.value)
                retryables.add(exc_info.value.retryable)
        assert off_codes == {"destination_not_allowed"}
        assert method_codes == {"insecure_configuration"}
        assert retryables == {False}
        return {
            "sockets_created": stats["connect_calls"],
            "off_allowlist_error_code": next(iter(off_codes)),
            "disallowed_method_error_code": next(iter(method_codes)),
            "retryable": next(iter(retryables)),
        }

    if cid == "TRN-T02-008-PAYLOAD-BOUNDARY-EXACT-AND-OVERSIZED":
        host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
        server_ctx = _server_context(certs, "server_valid")
        client = SecureTransportClient(
            _profile_from_fixture(
                certs,
                fixture,
                max_payload_bytes=pre["max_payload_bytes"],
            )
        )
        with _offline_tls_transport(server_ctx, response=b"HTTP/1.1 200 OK\r\n\r\nok") as stats:
            ok_body = client.request(
                "POST",
                host,
                int(port),
                "/ingest",
                body=b"a" * pre["exact_request_bytes"],
                server_hostname="collector.synthetic.uad.invalid",
            )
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
            # Oversized request fails pre-socket.
            assert stats["connect_calls"] == 1

        oversized_response = (
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(pre["oversized_response_bytes"]).encode("ascii")
            + b"\r\n\r\n"
            + b"y" * pre["oversized_response_bytes"]
        )
        with _offline_tls_transport(server_ctx, response=oversized_response):
            with pytest.raises(TransportError) as resp_exc:
                client.request(
                    "GET",
                    host,
                    int(port),
                    "/status",
                    server_hostname="collector.synthetic.uad.invalid",
                )
        return {
            "exact_request_succeeded": b"ok" in ok_body,
            "oversized_request_error_code": req_exc.value.code.value,
            "oversized_response_error_code": resp_exc.value.code.value,
            "retryable": req_exc.value.retryable or resp_exc.value.retryable,
        }

    if cid == "TRN-T02-009-RETRY-BOUNDED-EXHAUSTION-AND-RECOVERY":
        host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
        server_ctx = _server_context(certs, "server_valid")
        client = SecureTransportClient(
            _profile_from_fixture(
                certs,
                fixture,
                max_retries=pre["max_retries"],
                base_backoff_s=pre["base_backoff_s"],
                max_backoff_s=pre["max_backoff_s"],
            )
        )
        recovery_sleeps: list[float] = []
        with _offline_tls_transport(
            server_ctx,
            response=b"HTTP/1.1 200 OK\r\n\r\nok",
            refuse_first=pre["transient_refuse_count"],
            record_sleeps=recovery_sleeps,
        ) as recovery_stats:
            body = client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname="collector.synthetic.uad.invalid",
            )

        exhaust_sleeps: list[float] = []
        with _offline_tls_transport(
            None,
            refuse_first=pre["persistent_refuse_count"],
            record_sleeps=exhaust_sleeps,
        ) as exhaust_stats:
            with pytest.raises(TransportError) as exc_info:
                client.request(
                    "GET",
                    host,
                    int(port),
                    "/status",
                    server_hostname="collector.synthetic.uad.invalid",
                )
        assert recovery_sleeps == pytest.approx(exhaust_sleeps)
        return {
            "transient_recovered": b"ok" in body,
            "transient_attempts": recovery_stats["connect_calls"],
            "backoff_schedule_s": recovery_sleeps,
            "exhausted_error_code": exc_info.value.code.value,
            "exhausted_attempts": exhaust_stats["connect_calls"],
            "retryable_on_exhausted": exc_info.value.retryable,
        }

    if cid == "TRN-T02-010-MTLS-CLIENT-BINDING-REQUIRED":
        host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
        server_ctx = _server_context(
            certs,
            pre["server_cert_role"],
            require_client_cert=pre["require_client_cert"],
        )
        sleeps: list[float] = []
        client = SecureTransportClient(
            _profile_from_fixture(
                certs,
                fixture,
                client_cert=pre["client_cert_present"],
                max_retries=pre["max_retries"],
            )
        )
        with _offline_tls_transport(server_ctx, record_sleeps=sleeps):
            with pytest.raises(TransportError) as exc_info:
                client.request(
                    "GET",
                    host,
                    int(port),
                    "/status",
                    server_hostname=pre["server_hostname"],
                )
        return {
            "handshake_succeeded": False,
            "rejected": True,
            "error_code": exc_info.value.code.value,
            "retryable": exc_info.value.retryable,
            "no_downgrade": _profile_is_undowngraded(client) and sleeps == [],
        }

    if cid == "TRN-T02-011-MTLS-CLIENT-BINDING-SUCCEEDS":
        host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
        server_ctx = _server_context(
            certs,
            pre["server_cert_role"],
            require_client_cert=pre["require_client_cert"],
        )
        client = SecureTransportClient(
            _profile_from_fixture(
                certs,
                fixture,
                client_cert=pre["client_cert_present"],
            )
        )
        with _offline_tls_transport(server_ctx, response=b"HTTP/1.1 200 OK\r\n\r\nok"):
            body = client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname=pre["server_hostname"],
            )
        return {
            "handshake_succeeded": True,
            "response_contains": body.decode("utf-8", errors="replace").split("\r\n\r\n", 1)[-1],
            "no_downgrade": _profile_is_undowngraded(client),
        }

    if cid == "TRN-T02-012-NO-OVERRIDE-SURFACE-AND-USER-DATA-LINEAGE":
        profile_field_names = {f.name for f in fields(TransportProfile)}
        forbidden_api_names = {
            "verify_callback",
            "ssl_context_override",
            "allow_insecure",
            "skip_verify",
            "disable_verification",
            "on_verify",
        }
        override_absent = (
            not (profile_field_names & forbidden_api_names)
            and not (set(inspect.signature(SecureTransportClient).parameters) & forbidden_api_names)
            and not (set(inspect.signature(SecureTransportClient.request).parameters) & forbidden_api_names)
        )
        envelope = fixture[pre["envelope_ref"]]
        encoded = json.dumps(envelope, sort_keys=True).encode("utf-8")
        host, port = fixture["preconditions"]["transport_profile"]["allowed_destinations"][0]
        server_ctx = _server_context(certs, "server_valid")
        recorded_requests: list[bytes] = []
        client = SecureTransportClient(_profile_from_fixture(certs, fixture))
        with _offline_tls_transport(
            server_ctx,
            response=b"HTTP/1.1 200 OK\r\n\r\naccepted",
            record_requests=recorded_requests,
        ):
            reply = client.request(
                pre["method"],
                host,
                int(port),
                pre["path"],
                body=encoded,
                server_hostname=pre["server_hostname"],
            )
        assert len(recorded_requests) == 1
        sent_body = recorded_requests[0].split(b"\r\n\r\n", 1)[1]
        decoded = json.loads(sent_body.decode("utf-8"))
        payload = decoded["payload"]
        lineage_preserved = (
            payload["raw_lineage"]["source_id"] == decoded["source_id"]
            and payload["raw_lineage"]["source_record_id"] == decoded["source_record_id"]
        )
        unverified_explicit = (
            payload["catalog_id"] is None
            and payload["match_confidence"] is None
            and payload["verification_status"] == "unverified"
        )
        return {
            "override_or_callback_params_absent": override_absent,
            "post_succeeded": b"accepted" in reply,
            "collection": decoded["collection"],
            "lineage_preserved": lineage_preserved,
            "unverified_fields_explicit": unverified_explicit,
            "compute_opt_in_granted": decoded["compute_opt_in_granted"],
        }

    raise AssertionError(f"Unhandled case_id: {cid}")


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    ephemeral_certs: EphemeralCerts,
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    live_observed = _replay_case_to_observed(ephemeral_certs, FIXTURE, case)

    for key, exp_val in expected.items():
        if isinstance(exp_val, list) and all(isinstance(x, float) for x in exp_val):
            assert live_observed[key] == pytest.approx(exp_val), (cid, key)
        else:
            assert live_observed[key] == exp_val, (cid, key)

    for key, rec_val in recorded_observed.items():
        if key in {"offline_verification", "live_pass"}:
            continue
        if isinstance(rec_val, list) and all(isinstance(x, float) for x in rec_val):
            assert live_observed[key] == pytest.approx(rec_val), (cid, key)
        else:
            assert live_observed[key] == rec_val, (cid, key)


def test_positive_cases_replay_with_non_live_guard(
    ephemeral_certs: EphemeralCerts,
) -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["failed"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert recorded_observed["offline_verification"] is True, cid
        assert recorded_observed["live_pass"] is False, cid

        live_observed = _replay_case_to_observed(ephemeral_certs, FIXTURE, case)
        for key, exp_val in expected.items():
            assert live_observed[key] == exp_val, (cid, key)
        for key, rec_val in recorded_observed.items():
            if key in {"offline_verification", "live_pass"}:
                continue
            assert live_observed[key] == rec_val, (cid, key)


# ------------------------------------------------------------------ boundary & negative controls


def test_response_exact_and_plus_one_boundaries_and_backoff_cap(
    ephemeral_certs: EphemeralCerts,
) -> None:
    host, port = FIXTURE["preconditions"]["transport_profile"]["allowed_destinations"][0]
    server_ctx = _server_context(ephemeral_certs, "server_valid")

    # Exact response boundary succeeds; +1 byte response fails closed.
    header = b"HTTP/1.1 200 OK\r\n\r\n"
    limit = 262144
    exact_response = header + b"z" * (limit - len(header))
    assert len(exact_response) == limit
    oversized_response = exact_response + b"!"
    assert len(oversized_response) == limit + 1

    client = build_client(
        trust_anchor_pem=ephemeral_certs.server_valid_pem,
        pinned_leaf_sha256=ephemeral_certs.pin_valid.upper(),
        allowed_destinations=((host, int(port)),),
        max_payload_bytes=limit,
        max_retries=0,
    )
    with _offline_tls_transport(server_ctx, response=exact_response):
        body = client.request(
            "get",
            host,
            int(port),
            "/status",
            server_hostname="collector.synthetic.uad.invalid",
        )
    assert len(body) == limit

    with _offline_tls_transport(server_ctx, response=oversized_response):
        with pytest.raises(TransportError) as resp_exc:
            client.request(
                "post",
                host,
                int(port),
                "/ingest",
                body=b"{}",
                server_hostname="collector.synthetic.uad.invalid",
            )
    assert resp_exc.value.code == TransportErrorCode.PAYLOAD_TOO_LARGE
    assert resp_exc.value.retryable is False

    # When max_retries=0, connection refusal raises CONNECTION_FAILED directly.
    with _offline_tls_transport(None, refuse_first=1) as stats:
        with pytest.raises(TransportError) as conn_exc:
            client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname="collector.synthetic.uad.invalid",
            )
    assert conn_exc.value.code == TransportErrorCode.CONNECTION_FAILED
    assert conn_exc.value.retryable is True
    assert stats["connect_calls"] == 1

    # Exponential backoff caps cleanly at max_backoff_s.
    capped_client = SecureTransportClient(
        _profile_from_fixture(
            ephemeral_certs,
            FIXTURE,
            max_retries=4,
            base_backoff_s=0.01,
            max_backoff_s=0.03,
        )
    )
    sleeps: list[float] = []
    with _offline_tls_transport(None, refuse_first=5, record_sleeps=sleeps) as stats:
        with pytest.raises(TransportError) as cap_exc:
            capped_client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname="collector.synthetic.uad.invalid",
            )
    assert cap_exc.value.code == TransportErrorCode.RETRY_EXHAUSTED
    assert stats["connect_calls"] == 5
    assert sleeps == pytest.approx([0.01, 0.02, 0.03, 0.03])


@pytest.mark.parametrize(
    "bad_pin",
    ("a" * 63, "a" * 65, "g" * 64),
)
def test_pin_format_and_build_client_reject_malformed_or_insecure_inputs(
    ephemeral_certs: EphemeralCerts,
    bad_pin: str,
) -> None:
    host, port = FIXTURE["preconditions"]["transport_profile"]["allowed_destinations"][0]
    with _offline_guard():
        with pytest.raises(TransportError) as pin_exc:
            build_client(
                trust_anchor_pem=ephemeral_certs.server_valid_pem,
                pinned_leaf_sha256=bad_pin,
                allowed_destinations=((host, int(port)),),
            )
        assert pin_exc.value.code == TransportErrorCode.INSECURE_CONFIGURATION
        assert pin_exc.value.retryable is False

        with pytest.raises(TransportError) as empty_dest_exc:
            build_client(
                trust_anchor_pem=ephemeral_certs.server_valid_pem,
                allowed_destinations=(),
            )
        assert empty_dest_exc.value.code == TransportErrorCode.INSECURE_CONFIGURATION


def test_negative_controls_catch_weakened_invariants(
    ephemeral_certs: EphemeralCerts,
) -> None:
    by_id = _cases_by_id(FIXTURE)
    host, port = FIXTURE["preconditions"]["transport_profile"]["allowed_destinations"][0]

    # 1. TLS 1.2-only peer is rejected with CONNECTION_FAILED (no downgrade).
    tls12_ctx = _server_context(
        ephemeral_certs,
        "server_valid",
        min_tls_version=ssl.TLSVersion.TLSv1_2,
        max_tls_version=ssl.TLSVersion.TLSv1_2,
    )
    strict_client = SecureTransportClient(
        _profile_from_fixture(ephemeral_certs, FIXTURE, max_retries=0)
    )
    with _offline_tls_transport(tls12_ctx):
        with pytest.raises(TransportError) as tls_exc:
            strict_client.request(
                "GET",
                host,
                int(port),
                "/status",
                server_hostname="collector.synthetic.uad.invalid",
            )
    assert tls_exc.value.code == TransportErrorCode.CONNECTION_FAILED

    # 2. Weakening _check_leaf_pin to a no-op breaks TRN-T02-004 pin enforcement.
    case_004 = by_id["TRN-T02-004-LEAF-PIN-MISMATCH-REJECTED"]
    pre_004 = case_004["input_preconditions"]
    valid_ctx = _server_context(ephemeral_certs, pre_004["server_cert_role"])
    pinned_client = SecureTransportClient(
        _profile_from_fixture(
            ephemeral_certs,
            FIXTURE,
            trust_anchor_role=pre_004["trust_anchor_role"],
            pin="0" * 64,
        )
    )
    orig_check_leaf_pin = SecureTransportClient._check_leaf_pin
    SecureTransportClient._check_leaf_pin = lambda self, conn: None
    try:
        with _offline_tls_transport(valid_ctx, response=b"HTTP/1.1 200 OK\r\n\r\nok"):
            bypassed_body = pinned_client.request(
                pre_004["method"],
                host,
                int(port),
                pre_004["path"],
                server_hostname=pre_004["server_hostname"],
            )
        assert b"ok" in bypassed_body
    finally:
        SecureTransportClient._check_leaf_pin = orig_check_leaf_pin

    # 3. Disallowing HEAD/OPTIONS/empty methods fails pre-socket.
    with _offline_tls_transport(valid_ctx) as stats:
        for method in ("HEAD", "OPTIONS", ""):
            with pytest.raises(TransportError) as m_exc:
                strict_client.request(
                    method,
                    host,
                    int(port),
                    "/status",
                    server_hostname="collector.synthetic.uad.invalid",
                )
            assert m_exc.value.code == TransportErrorCode.INSECURE_CONFIGURATION
    assert stats["connect_calls"] == 0
