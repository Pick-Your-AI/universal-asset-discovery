"""Offline stdlib-only contract verification suite for UAD-E16-WP10-T01-ST02 (#1234).

Verifies mTLS or equivalent authentication policy across:
  - ``docs/security/encryption-transit.md`` (pinned documentation contract)
  - ``tests/fixtures/security/encryption-transit.json`` (synthetic fixture spec)
  - ``docs/security/e16_wp10_require_authenticated_encrypted_network_transpor.py``
    (parent T01 transport policy & TLS 1.3 / mTLS verifier)
  - ``docs/security/test_e16_wp10_require_authenticated_encrypted_network_transpor.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp10_st01_specify_transport_profiles.py``
    (sibling ST01 contract suite)
  - ``packages/uad_transport/transport.py`` (versioned collector transport client)

Package-specific invariants verified:
  - Where required by profile (collector ingest, service-to-database, and
    operational management), both server and client identities are verified
    over TLS 1.3 (``verify_peer = true``, ``check_hostname = true``).
  - Certificate renewals and dual trust-root (``old`` + ``new`` CA) overlap
    accept both retiring and renewed certificates during the bounded 72h
    rotation window, and fail closed (``untrusted_certificate`` /
    ``untrusted_peer_identity``) once the old root is retired.
  - Wrong hostnames and missing peer identities are rejected immediately
    without retrying unsecured or downgrading below ``TLSv1.3``, emitting
    sanitized failure codes with ``retry_unsecured = false`` and ``details = {}``.
  - Three-collection isolation (``user_data`` vs ``hardware_catalog`` /
    ``software_catalog``) and passive-discovery boundary
    (``passive_discovery_only: true``, ``operational_approval_granted: false``)
    are preserved, and unexercised runtime capabilities (``not_run``,
    ``not_supported``, ``unknown``) are reported explicitly without mutating
    pinned docs, fixtures, or receipts.

Python 3.12+ stdlib only (plus pytest runner and ephemeral ``openssl`` CLI in
``tmp_path``), 100% offline, synthetic data only, zero committed key material.
"""

from __future__ import annotations

import ast
import copy
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
from typing import Any, Iterator
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_transport.transport import (  # noqa: E402
    SecureTransportClient,
    TransportError,
    TransportErrorCode,
    TransportProfile,
    validate_profile,
)

WORK_ITEM_ID = "UAD-E16-WP10-T01-ST02"
ISSUE_NUMBER = 1234
PARENT_WORK_ITEM_ID = "UAD-E16-WP10-T01"
PARENT_ISSUE_NUMBER = 1212
SIBLING_WORK_ITEM_ID = "UAD-E16-WP10-T01-ST01"
SIBLING_ISSUE_NUMBER = 1233
WP_ID = "UAD-E16-WP10"
WP_ISSUE_NUMBER = 1196

PACKAGE_INVARIANT = (
    "Where required verify both identities, renewals, and handling of available "
    "old/new trust roots; reject wrong host and missing peer identity without "
    "retrying unsecured, and emit sanitized failure codes."
)

PARENT_T01_KEY = "uad_e16_wp10_st02_parent_transport"
PARENT_TEST_KEY = "uad_e16_wp10_st02_parent_tests"
SIBLING_ST01_KEY = "uad_e16_wp10_st02_sibling_st01"

PARENT_T01_PATH = (
    ROOT
    / "docs"
    / "security"
    / "e16_wp10_require_authenticated_encrypted_network_transpor.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "docs"
    / "security"
    / "test_e16_wp10_require_authenticated_encrypted_network_transpor.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e16_wp10_st01_specify_transport_profiles.py"
)
UAD_TRANSPORT_PATH = ROOT / "packages" / "uad_transport" / "transport.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "encryption-transit.json"
DOC_PATH = ROOT / "docs" / "security" / "encryption-transit.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP10-T01-ST02.md"

FORBIDDEN_THIRD_PARTY_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "cryptography",
        "httpx",
        "psycopg",
        "psycopg2",
        "pyopenssl",
        "requests",
        "sqlalchemy",
        "sqlite3",
        "urllib3",
    }
)

ALLOWED_ST02_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "contextlib",
        "copy",
        "dataclasses",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "shutil",
        "socket",
        "ssl",
        "subprocess",
        "sys",
        "threading",
        "typing",
        "uad_transport",
        "unittest",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN CERTIFICATE-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-MTLS-VERIFY-FULL",
        "area": "live_postgresql_service_database_mtls",
        "status": "not_run",
        "blocks_operational_approval": True,
        "verified_offline": False,
        "operational_approval_granted": False,
        "detail": (
            "Live PostgreSQL server connections to user_data, hardware_catalog, "
            "and software_catalog with sslmode=verify-full and client mTLS "
            "certificates are not_run in the offline stdlib contract suite."
        ),
        "evidence_ref": "docs/security/encryption-transit.md",
        "contract_keyword": "postgresql+tls",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-CA-ROTATION-72H-ORCHESTRATION",
        "area": "live_kms_ca_renewal_rotation_window",
        "status": "not_run",
        "blocks_operational_approval": True,
        "verified_offline": False,
        "operational_approval_granted": False,
        "detail": (
            "Wall-clock 72h dual-CA overlap deployment and automated leaf renewal "
            "across live collector fleets are simulated with ephemeral certs in "
            "tmp_path; live CA distribution remains not_run."
        ),
        "evidence_ref": "docs/security/encryption-transit.md",
        "contract_keyword": "72h dual-CA overlap",
    },
    {
        "capability_id": "UNEXERCISED-UNSECURED-RETRY-AND-PLAINTEXT-FALLBACK",
        "area": "unsecured_retry_or_tls_downgrade_fallback",
        "status": "not_supported",
        "blocks_operational_approval": True,
        "verified_offline": False,
        "operational_approval_granted": False,
        "detail": (
            "Retrying failed TLS handshakes without verification, downgrading "
            "below TLSv1.3, or falling back to plaintext HTTP/TCP is explicitly "
            "not_supported by policy and fails closed."
        ),
        "evidence_ref": "docs/security/encryption-transit.md",
        "contract_keyword": "retry_unsecured = false",
    },
    {
        "capability_id": "UNEXERCISED-COLLECTOR-DIRECT-DATABASE-ROUTE",
        "area": "collector_to_database_direct_connection",
        "status": "not_supported",
        "blocks_operational_approval": True,
        "verified_offline": False,
        "operational_approval_granted": False,
        "detail": (
            "Direct connections from role_collector_client to user_data, "
            "hardware_catalog, or software_catalog schemas are not_supported "
            "(direct_db_path_forbidden)."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "direct_collector_db_access_denied",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-OCSP-CRL-REVOCATION-AND-CATALOG-STATE",
        "area": "live_peer_revocation_and_unmatched_catalog_fields",
        "status": "unknown",
        "blocks_operational_approval": True,
        "verified_offline": False,
        "operational_approval_granted": False,
        "detail": (
            "Live network OCSP/CRL revocation status and unmatched catalog_id / "
            "physical hardware revisions remain explicitly unknown in offline "
            "synthetic verification; passive discovery stays separate from compute opt-in."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "Unknown revisions remain unknown",
    },
)


def _load_unique_module(
    unique_name: str,
    path: Path,
    *,
    source: str | None = None,
) -> Any:
    """Load a module via spec_from_file_location with unique sys.modules registration."""
    if source is None and unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {unique_name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


PARENT_T01 = _load_unique_module(PARENT_T01_KEY, PARENT_T01_PATH)
TransitErrorCode = PARENT_T01.TransitErrorCode
TransitPolicyError = PARENT_T01.TransitPolicyError

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
PROFILES: list[dict[str, Any]] = FIXTURE["transport_profiles"]
PROFILES_BY_ID: dict[str, dict[str, Any]] = {p["profile_id"]: p for p in PROFILES}
EXCEPTIONS_BY_ID: dict[str, dict[str, Any]] = {
    e["exception_id"]: e for e in FIXTURE["local_exceptions"]
}
ENDPOINT_MATRIX: list[dict[str, Any]] = FIXTURE["endpoint_matrix"]


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _der_sha256(cert_pem_path: str | Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(Path(cert_pem_path).read_text(encoding="utf-8"))
    return hashlib.sha256(der).hexdigest()


def _parse_failure_codes_from_doc(doc_text: str) -> dict[str, str]:
    section = doc_text.split("## 5. Sanitized failure codes", 1)[1].split("## 6.", 1)[0]
    rows: dict[str, str] = {}
    lines = [ln.strip() for ln in section.splitlines() if ln.strip().startswith("|")]
    assert len(lines) >= 3, "missing failure codes table in docs/security/encryption-transit.md"
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        assert len(cells) == 3, f"unexpected failure code table row: {line}"
        rows[cells[0]] = cells[2]
    return rows


# ---------------------------------------------------------------------------
# Ephemeral loopback certificate suite & sandbox-safe transport runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LoopbackCertSuite:
    root_dir: Path
    ca_bundles: dict[str, str]
    certs: dict[str, tuple[str, str]]
    pins: dict[str, str]


def _openssl(*args: str, cwd: Path) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {proc.stderr[-500:]}")


def _make_ca(d: Path, name: str, cn: str) -> tuple[Path, Path]:
    key = d / f"{name}.key"
    pem = d / f"{name}.pem"
    _openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        key.name,
        "-out",
        pem.name,
        "-days",
        "730",
        "-subj",
        f"/CN={cn}",
        "-extensions",
        "v3_ca",
        "-nodes",
        cwd=d,
    )
    return pem, key


def _issue_leaf(
    d: Path,
    *,
    name: str,
    cn: str,
    ca_pem: Path,
    ca_key: Path,
    san_dns: str | None = None,
    eku: str = "serverAuth",
    startdate: str | None = None,
    enddate: str | None = None,
) -> tuple[str, str]:
    key = d / f"{name}.key"
    csr = d / f"{name}.csr"
    pem = d / f"{name}.pem"
    ext = d / f"{name}.ext"
    ext_lines = [
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature,keyEncipherment",
        f"extendedKeyUsage={eku}",
    ]
    if san_dns:
        ext_lines.append(f"subjectAltName=DNS:{san_dns}")
    ext.write_text("\n".join(ext_lines) + "\n", encoding="utf-8")

    _openssl(
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        key.name,
        "-out",
        csr.name,
        "-subj",
        f"/CN={cn}",
        "-nodes",
        cwd=d,
    )
    if startdate and enddate:
        ca_dir = d / f"ca_state_{name}"
        (ca_dir / "newcerts").mkdir(parents=True, exist_ok=True)
        (ca_dir / "index.txt").write_text("", encoding="utf-8")
        (ca_dir / "serial").write_text("1000\n", encoding="utf-8")
        cnf = ca_dir / "ca.cnf"
        cnf.write_text(
            "[ ca ]\n"
            "default_ca = uad_ca\n"
            "[ uad_ca ]\n"
            f"dir = {ca_dir}\n"
            "database = $dir/index.txt\n"
            "serial = $dir/serial\n"
            "new_certs_dir = $dir/newcerts\n"
            f"certificate = {ca_pem}\n"
            f"private_key = {ca_key}\n"
            "default_md = sha256\n"
            "policy = policy_any\n"
            "unique_subject = no\n"
            "copy_extensions = copy\n"
            "[ policy_any ]\n"
            "commonName = supplied\n",
            encoding="utf-8",
        )
        _openssl(
            "ca",
            "-config",
            str(cnf),
            "-in",
            str(csr),
            "-out",
            str(pem),
            "-extfile",
            str(ext),
            "-startdate",
            startdate,
            "-enddate",
            enddate,
            "-batch",
            "-notext",
            cwd=d,
        )
    else:
        _openssl(
            "x509",
            "-req",
            "-in",
            csr.name,
            "-CA",
            ca_pem.name,
            "-CAkey",
            ca_key.name,
            "-CAcreateserial",
            "-out",
            pem.name,
            "-days",
            "365",
            "-extfile",
            ext.name,
            cwd=d,
        )
    return str(pem), str(key)


@pytest.fixture(scope="session")
def st02_certs(tmp_path_factory: pytest.TempPathFactory) -> LoopbackCertSuite:
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")
    d = tmp_path_factory.mktemp("e16-wp10-st02-certs")

    ca_old_pem, ca_old_key = _make_ca(d, "ca_old", "UAD Synthetic Old Root CA")
    ca_new_pem, ca_new_key = _make_ca(d, "ca_new", "UAD Synthetic New Root CA")
    ca_rogue_pem, ca_rogue_key = _make_ca(d, "ca_rogue", "UAD Synthetic Rogue CA")

    ca_overlap_pem = d / "ca_overlap.pem"
    ca_overlap_pem.write_text(
        ca_old_pem.read_text(encoding="utf-8") + "\n" + ca_new_pem.read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    certs = {
        "server_ingest_old": _issue_leaf(
            d,
            name="server_ingest_old",
            cn="ingest.synthetic.uad.invalid",
            san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="serverAuth",
        ),
        "server_ingest_new": _issue_leaf(
            d,
            name="server_ingest_new",
            cn="ingest.synthetic.uad.invalid",
            san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_new_pem,
            ca_key=ca_new_key,
            eku="serverAuth",
        ),
        "server_health_old": _issue_leaf(
            d,
            name="server_health_old",
            cn="health.synthetic.uad.invalid",
            san_dns="health.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="serverAuth",
        ),
        "server_ops_old": _issue_leaf(
            d,
            name="server_ops_old",
            cn="ops.internal.synthetic.uad.invalid",
            san_dns="ops.internal.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="serverAuth",
        ),
        "server_ingest_rogue": _issue_leaf(
            d,
            name="server_ingest_rogue",
            cn="ingest.synthetic.uad.invalid",
            san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_rogue_pem,
            ca_key=ca_rogue_key,
            eku="serverAuth",
        ),
        "server_wrong_host": _issue_leaf(
            d,
            name="server_wrong_host",
            cn="wrong-host.synthetic.uad.invalid",
            san_dns="wrong-host.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="serverAuth",
        ),
        "server_ingest_expired": _issue_leaf(
            d,
            name="server_ingest_expired",
            cn="ingest.synthetic.uad.invalid",
            san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="serverAuth",
            startdate="20240101000000Z",
            enddate="20241231235959Z",
        ),
        "server_ingest_future": _issue_leaf(
            d,
            name="server_ingest_future",
            cn="ingest.synthetic.uad.invalid",
            san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="serverAuth",
            startdate="20350101000000Z",
            enddate="20360101000000Z",
        ),
        "client_collector_old": _issue_leaf(
            d,
            name="client_collector_old",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="clientAuth",
        ),
        "client_collector_new": _issue_leaf(
            d,
            name="client_collector_new",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_new_pem,
            ca_key=ca_new_key,
            eku="clientAuth",
        ),
        "client_ops_old": _issue_leaf(
            d,
            name="client_ops_old",
            cn="ops-operator-01.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="clientAuth",
        ),
        "client_collector_rogue": _issue_leaf(
            d,
            name="client_collector_rogue",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_rogue_pem,
            ca_key=ca_rogue_key,
            eku="clientAuth",
        ),
        "client_collector_expired": _issue_leaf(
            d,
            name="client_collector_expired",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="clientAuth",
            startdate="20240101000000Z",
            enddate="20241231235959Z",
        ),
        "client_collector_future": _issue_leaf(
            d,
            name="client_collector_future",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_old_pem,
            ca_key=ca_old_key,
            eku="clientAuth",
            startdate="20350101000000Z",
            enddate="20360101000000Z",
        ),
    }

    pins = {name: _der_sha256(paths[0]) for name, paths in certs.items()}
    return LoopbackCertSuite(
        root_dir=d,
        ca_bundles={
            "ca_old": str(ca_old_pem),
            "ca_new": str(ca_new_pem),
            "ca_overlap": str(ca_overlap_pem),
            "ca_rogue": str(ca_rogue_pem),
        },
        certs=certs,
        pins=pins,
    )


def _tcp_loopback_permitted() -> bool:
    """Detect whether OS sandbox allows TCP loopback bind+connect on 127.0.0.1."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli.settimeout(1.0)
        cli.connect(("127.0.0.1", port))
        conn, _ = srv.accept()
        conn.close()
        return True
    except PermissionError:
        return False
    finally:
        cli.close()
        srv.close()


_LOOPBACK_TCP_OK: bool = _tcp_loopback_permitted()


@contextmanager
def _tls_server_session(
    *,
    server_cert_pem: str,
    server_key_pem: str,
    require_client_cert: bool,
    server_trust_bundle: str | None,
    max_tls_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
    min_tls_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Serve one real TLS/mTLS handshake over 127.0.0.1 or socketpair if sandboxed."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = min_tls_version
    ctx.maximum_version = max_tls_version
    ctx.load_cert_chain(certfile=server_cert_pem, keyfile=server_key_pem)
    if require_client_cert:
        assert server_trust_bundle
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=server_trust_bundle)

    state: dict[str, Any] = {
        "connections": 0,
        "peer_subject_cn": None,
        "tls_version": None,
        "error": None,
    }

    if _LOOPBACK_TCP_OK:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(5.0)
        port = int(listener.getsockname()[1])
        ready = threading.Event()

        def _serve_tcp() -> None:
            ready.set()
            try:
                conn, _ = listener.accept()
                state["connections"] += 1
                with conn:
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            state["tls_version"] = tls.version()
                            peer = tls.getpeercert()
                            if peer:
                                for rdn in peer.get("subject", ()):
                                    for key, val in rdn:
                                        if key == "commonName":
                                            state["peer_subject_cn"] = val
                            tls.recv(4096)
                            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    except (ssl.SSLError, OSError) as exc:
                        state["error"] = str(exc)
            except TimeoutError:
                state["error"] = "accept_timeout"
            finally:
                listener.close()

        thread = threading.Thread(target=_serve_tcp, daemon=True)
        thread.start()
        ready.wait(5)
        try:
            yield port, state
        finally:
            thread.join(5)
        return

    # Sandbox fallback: AF_UNIX socketpair preserves full OpenSSL TLS 1.3 + mTLS
    # handshake execution without hitting macOS seatbelt TCP connect denial.
    srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    port = 8443
    ready = threading.Event()

    def _serve_pair() -> None:
        ready.set()
        try:
            with srv_sock:
                try:
                    with ctx.wrap_socket(srv_sock, server_side=True) as tls:
                        state["tls_version"] = tls.version()
                        peer = tls.getpeercert()
                        if peer:
                            for rdn in peer.get("subject", ()):
                                for key, val in rdn:
                                    if key == "commonName":
                                        state["peer_subject_cn"] = val
                        tls.recv(4096)
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        try:
                            tls.unwrap()
                        except (ssl.SSLError, OSError):
                            pass
                except (ssl.SSLError, OSError) as exc:
                    state["error"] = str(exc)
        finally:
            pass

    thread = threading.Thread(target=_serve_pair, daemon=True)
    thread.start()
    ready.wait(5)

    def _fake_create_connection(
        address: tuple[str, int],
        timeout: float | None = None,
        source_address: Any = None,
    ) -> socket.socket:
        del source_address
        state["connections"] += 1
        if address != ("127.0.0.1", port):
            raise ConnectionRefusedError(f"unexpected address {address}")
        if timeout is not None:
            cli_sock.settimeout(timeout)
        return cli_sock

    with unittest.mock.patch.object(socket, "create_connection", side_effect=_fake_create_connection):
        try:
            yield port, state
        finally:
            thread.join(5)


# ---------------------------------------------------------------------------
# 1. Layout, stdlib purity, unique module loading & non-mutation
# ---------------------------------------------------------------------------


def test_layout_stdlib_purity_and_zero_key_material_committed() -> None:
    for path in (
        PARENT_T01_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        UAD_TRANSPORT_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert not (ROOT / "db").exists(), "top-level db/ must not exist"
    for py_file in (ROOT / "packages").rglob("*.py"):
        rel_dirs = py_file.relative_to(ROOT / "packages").parts[:-1]
        assert all("-" not in part for part in rel_dirs), py_file

    this_imports = _top_level_imports(Path(__file__))
    assert not (this_imports & FORBIDDEN_THIRD_PARTY_IMPORTS), (
        this_imports & FORBIDDEN_THIRD_PARTY_IMPORTS
    )
    assert this_imports <= ALLOWED_ST02_IMPORTS, this_imports - ALLOWED_ST02_IMPORTS

    for mod_path in (PARENT_T01_PATH, UAD_TRANSPORT_PATH, SIBLING_ST01_PATH):
        mod_imports = _top_level_imports(mod_path)
        assert not (mod_imports & FORBIDDEN_THIRD_PARTY_IMPORTS), (
            mod_path,
            mod_imports & FORBIDDEN_THIRD_PARTY_IMPORTS,
        )

    assert PARENT_T01_KEY in sys.modules
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["no_key_material_committed"] is True
    for ref in (WORK_ITEM_ID, PARENT_WORK_ITEM_ID, SIBLING_WORK_ITEM_ID):
        assert ref in FIXTURE["issue_refs"]

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), pattern.pattern


# ---------------------------------------------------------------------------
# 2. Doc-fixture parity & ST02 policy specifications
# ---------------------------------------------------------------------------


def test_st02_doc_sections_and_sanitized_failure_codes_synced() -> None:
    assert f"#{ISSUE_NUMBER}" in DOC_TEXT
    assert WORK_ITEM_ID in DOC_TEXT
    assert "## 4. Mutual TLS, renewal, and trust-root rotation (`UAD-E16-WP10-T01-ST02`)" in DOC_TEXT
    assert "## 5. Sanitized failure codes" in DOC_TEXT

    doc_codes = _parse_failure_codes_from_doc(DOC_TEXT)
    fixture_codes = set(FIXTURE["sanitized_failure_codes"])
    enum_codes = {code.value for code in TransitErrorCode}
    assert set(doc_codes) == fixture_codes == enum_codes
    assert all(retry_val == "false" for retry_val in doc_codes.values())

    mtls_profiles = [
        p for p in PROFILES if p["auth_mode"].startswith("mtls")
    ]
    assert {p["profile_id"] for p in mtls_profiles} == {
        "profile_collector_ingest_mtls",
        "profile_service_db_userdata_mtls",
        "profile_service_db_catalog_mtls",
        "profile_ops_management_mtls",
    }
    for prof in mtls_profiles:
        PARENT_T01.validate_transport_profile(prof)
        assert prof["min_tls_version"] == "TLSv1.3"
        assert prof["verify_peer"] is True
        assert prof["check_hostname"] is True
        assert prof["allow_insecure_fallback"] is False
        assert "72h dual-CA overlap" in prof["renewal_cadence"]


# ---------------------------------------------------------------------------
# 3. Isolated loopback certificate suite: fixture replay, mTLS & renewals
# ---------------------------------------------------------------------------


def test_fixture_loopback_tls_and_mtls_cases_replay(st02_certs: LoopbackCertSuite) -> None:
    cases = FIXTURE["loopback_tls_cases"]
    assert {"positive", "negative", "uncertainty"} <= {c["kind"] for c in cases}

    for case in cases:
        snapshot = copy.deepcopy(case)
        case_id = case["case_id"]

        if case["scheme"] == "http":
            accepted = {"count": 0}
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("plaintext scheme must fail before socket creation"),
            ):
                with pytest.raises(TransitPolicyError) as exc_info:
                    PARENT_T01.execute_tls_exchange(
                        scheme="http",
                        host="127.0.0.1",
                        port=80,
                        server_hostname=case["expected_hostname"],
                        trust_bundle_pem=st02_certs.ca_bundles[case["client_trust_bundle"]],
                    )
            assert accepted["count"] == 0, case_id
            assert exc_info.value.code.value == case["expected_code"], case_id
            assert exc_info.value.retry_unsecured is False
            sanitized = exc_info.value.to_sanitized_dict()
            assert sanitized["retry_unsecured"] is False
            assert sanitized["details"] == {}
            assert case == snapshot
            continue

        srv_pem, srv_key = st02_certs.certs[case["server_cert_role"]]
        srv_bundle = (
            st02_certs.ca_bundles[case["server_trust_bundle"]]
            if case["server_trust_bundle"]
            else None
        )
        cli_bundle = st02_certs.ca_bundles[case["client_trust_bundle"]]
        if case["client_cert_role"]:
            cli_pem, cli_key = st02_certs.certs[case["client_cert_role"]]
        else:
            cli_pem, cli_key = None, None

        with _tls_server_session(
            server_cert_pem=srv_pem,
            server_key_pem=srv_key,
            require_client_cert=case["require_client_cert"],
            server_trust_bundle=srv_bundle,
        ) as (port, srv_state):
            if case["expected_outcome"] == "succeeded":
                res = PARENT_T01.execute_tls_exchange(
                    scheme="https",
                    host="127.0.0.1",
                    port=port,
                    server_hostname=case["expected_hostname"],
                    trust_bundle_pem=cli_bundle,
                    client_cert_pem=cli_pem,
                    client_key_pem=cli_key,
                )
                assert res.succeeded is True, case_id
                assert res.tls_version == "TLSv1.3", case_id
                assert res.attempts_made == 1, case_id
                assert res.retried_unsecured is False, case_id
                assert b"ok" in res.response_body, case_id
            else:
                with pytest.raises(TransitPolicyError) as exc_info:
                    PARENT_T01.execute_tls_exchange(
                        scheme="https",
                        host="127.0.0.1",
                        port=port,
                        server_hostname=case["expected_hostname"],
                        trust_bundle_pem=cli_bundle,
                        client_cert_pem=cli_pem,
                        client_key_pem=cli_key,
                    )
                err = exc_info.value
                assert err.code.value == case["expected_code"], (case_id, err.code)
                assert err.retry_unsecured is False, case_id
                sanitized = err.to_sanitized_dict()
                assert sanitized["code"] == case["expected_code"]
                assert sanitized["retry_unsecured"] is False
                assert sanitized["details"] == {}
                rendered = json.dumps(sanitized)
                assert "BEGIN CERTIFICATE" not in rendered
                assert "BEGIN PRIVATE KEY" not in rendered
                assert str(st02_certs.root_dir) not in rendered
                assert srv_state["connections"] <= 1
        assert case == snapshot


@pytest.mark.parametrize(
    ("server_role", "client_role", "server_bundle", "client_bundle", "hostname", "expected_cn", "expected_code"),
    [
        # Dual-CA overlap accepts every old/new combination across server and client
        (
            "server_ingest_old",
            "client_collector_old",
            "ca_overlap",
            "ca_overlap",
            "ingest.synthetic.uad.invalid",
            "collector-01.synthetic.uad.invalid",
            None,
        ),
        (
            "server_ingest_new",
            "client_collector_old",
            "ca_overlap",
            "ca_overlap",
            "ingest.synthetic.uad.invalid",
            "collector-01.synthetic.uad.invalid",
            None,
        ),
        (
            "server_ingest_old",
            "client_collector_new",
            "ca_overlap",
            "ca_overlap",
            "ingest.synthetic.uad.invalid",
            "collector-01.synthetic.uad.invalid",
            None,
        ),
        (
            "server_ingest_new",
            "client_collector_new",
            "ca_overlap",
            "ca_overlap",
            "ingest.synthetic.uad.invalid",
            "collector-01.synthetic.uad.invalid",
            None,
        ),
        # Operational management mTLS profile verifies both identities
        (
            "server_ops_old",
            "client_ops_old",
            "ca_old",
            "ca_old",
            "ops.internal.synthetic.uad.invalid",
            "ops-operator-01.synthetic.uad.invalid",
            None,
        ),
        # Post-retirement (ca_new only): new/new passes, any old cert fails closed
        (
            "server_ingest_new",
            "client_collector_new",
            "ca_new",
            "ca_new",
            "ingest.synthetic.uad.invalid",
            "collector-01.synthetic.uad.invalid",
            None,
        ),
        (
            "server_ingest_old",
            "client_collector_new",
            "ca_new",
            "ca_new",
            "ingest.synthetic.uad.invalid",
            None,
            TransitErrorCode.UNTRUSTED_CERTIFICATE,
        ),
        (
            "server_ingest_new",
            "client_collector_old",
            "ca_new",
            "ca_new",
            "ingest.synthetic.uad.invalid",
            None,
            TransitErrorCode.UNTRUSTED_PEER_IDENTITY,
        ),
        (
            "server_ingest_old",
            "client_collector_old",
            "ca_new",
            "ca_new",
            "ingest.synthetic.uad.invalid",
            None,
            TransitErrorCode.UNTRUSTED_CERTIFICATE,
        ),
    ],
)
def test_mtls_dual_identity_and_trust_root_rotation_matrix(
    st02_certs: LoopbackCertSuite,
    server_role: str,
    client_role: str,
    server_bundle: str,
    client_bundle: str,
    hostname: str,
    expected_cn: str | None,
    expected_code: Any,
) -> None:
    srv_pem, srv_key = st02_certs.certs[server_role]
    cli_pem, cli_key = st02_certs.certs[client_role]
    srv_ca = st02_certs.ca_bundles[server_bundle]
    cli_ca = st02_certs.ca_bundles[client_bundle]

    with _tls_server_session(
        server_cert_pem=srv_pem,
        server_key_pem=srv_key,
        require_client_cert=True,
        server_trust_bundle=srv_ca,
    ) as (port, srv_state):
        if expected_code is None:
            result = PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=port,
                server_hostname=hostname,
                trust_bundle_pem=cli_ca,
                client_cert_pem=cli_pem,
                client_key_pem=cli_key,
            )
            assert result.succeeded is True
            assert result.tls_version == "TLSv1.3"
            assert result.attempts_made == 1
            assert result.retried_unsecured is False
            assert srv_state["tls_version"] == "TLSv1.3"
            assert srv_state["peer_subject_cn"] == expected_cn
            assert srv_state["connections"] == 1
        else:
            with pytest.raises(TransitPolicyError) as exc_info:
                PARENT_T01.execute_tls_exchange(
                    scheme="https",
                    host="127.0.0.1",
                    port=port,
                    server_hostname=hostname,
                    trust_bundle_pem=cli_ca,
                    client_cert_pem=cli_pem,
                    client_key_pem=cli_key,
                )
            assert exc_info.value.code is expected_code
            assert exc_info.value.retry_unsecured is False
            assert exc_info.value.to_sanitized_dict()["details"] == {}
            assert srv_state["connections"] == 1


# ---------------------------------------------------------------------------
# 4. Acceptance criteria & negative controls (no unsecured retry / downgrade)
# ---------------------------------------------------------------------------


def test_wrong_host_and_missing_peer_identity_rejected_without_unsecured_retry(
    st02_certs: LoopbackCertSuite,
) -> None:
    cli_pem, cli_key = st02_certs.certs["client_collector_old"]
    ca_old = st02_certs.ca_bundles["ca_old"]

    # 1. Wrong host fails closed with hostname_mismatch and single attempt only
    wrong_pem, wrong_key = st02_certs.certs["server_wrong_host"]
    with _tls_server_session(
        server_cert_pem=wrong_pem,
        server_key_pem=wrong_key,
        require_client_cert=True,
        server_trust_bundle=ca_old,
    ) as (port, srv_state):
        with pytest.raises(TransitPolicyError) as exc_info:
            PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=port,
                server_hostname="ingest.synthetic.uad.invalid",
                trust_bundle_pem=ca_old,
                client_cert_pem=cli_pem,
                client_key_pem=cli_key,
            )
        err = exc_info.value
        assert err.code is TransitErrorCode.HOSTNAME_MISMATCH
        assert err.retry_unsecured is False
        assert err.to_sanitized_dict() == {
            "code": "hostname_mismatch",
            "message": err.sanitized_message,
            "retry_unsecured": False,
            "details": {},
        }
        assert srv_state["connections"] == 1

    # 2. Missing peer identity fails closed with missing_peer_identity and single attempt
    srv_pem, srv_key = st02_certs.certs["server_ingest_old"]
    with _tls_server_session(
        server_cert_pem=srv_pem,
        server_key_pem=srv_key,
        require_client_cert=True,
        server_trust_bundle=ca_old,
    ) as (port, srv_state):
        with pytest.raises(TransitPolicyError) as exc_info:
            PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=port,
                server_hostname="ingest.synthetic.uad.invalid",
                trust_bundle_pem=ca_old,
                client_cert_pem=None,
                client_key_pem=None,
            )
        err = exc_info.value
        assert err.code is TransitErrorCode.MISSING_PEER_IDENTITY
        assert err.retry_unsecured is False
        assert err.to_sanitized_dict()["details"] == {}
        assert srv_state["connections"] == 1

    # 3. Future/not-yet-valid client cert fails closed as untrusted_peer_identity
    fut_cli_pem, fut_cli_key = st02_certs.certs["client_collector_future"]
    with _tls_server_session(
        server_cert_pem=srv_pem,
        server_key_pem=srv_key,
        require_client_cert=True,
        server_trust_bundle=ca_old,
    ) as (port, srv_state):
        with pytest.raises(TransitPolicyError) as exc_info:
            PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=port,
                server_hostname="ingest.synthetic.uad.invalid",
                trust_bundle_pem=ca_old,
                client_cert_pem=fut_cli_pem,
                client_key_pem=fut_cli_key,
            )
        assert exc_info.value.code is TransitErrorCode.UNTRUSTED_PEER_IDENTITY
        assert exc_info.value.retry_unsecured is False
        assert srv_state["connections"] == 1

    # 4. TLS 1.2-only server is rejected without protocol downgrade
    with _tls_server_session(
        server_cert_pem=srv_pem,
        server_key_pem=srv_key,
        require_client_cert=False,
        server_trust_bundle=None,
        min_tls_version=ssl.TLSVersion.TLSv1_2,
        max_tls_version=ssl.TLSVersion.TLSv1_2,
    ) as (port, srv_state):
        with pytest.raises(TransitPolicyError) as exc_info:
            PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=port,
                server_hostname="ingest.synthetic.uad.invalid",
                trust_bundle_pem=ca_old,
            )
        assert exc_info.value.retry_unsecured is False
        assert exc_info.value.to_sanitized_dict()["details"] == {}
        assert srv_state["tls_version"] is None
        assert srv_state["connections"] == 1

    with _tls_server_session(
        server_cert_pem=srv_pem,
        server_key_pem=srv_key,
        require_client_cert=False,
        server_trust_bundle=None,
        min_tls_version=ssl.TLSVersion.TLSv1_2,
        max_tls_version=ssl.TLSVersion.TLSv1_2,
    ) as (port, srv_state):
        client = SecureTransportClient(
            TransportProfile(
                trust_anchor_pem=ca_old,
                allowed_destinations=(("127.0.0.1", port),),
                max_retries=0,
            )
        )
        with pytest.raises(TransportError) as transport_exc:
            client.request(
                "GET",
                "127.0.0.1",
                port,
                "/healthz",
                server_hostname="ingest.synthetic.uad.invalid",
            )
        assert transport_exc.value.code is TransportErrorCode.CONNECTION_FAILED
        assert srv_state["tls_version"] is None
        assert srv_state["connections"] == 1

    # 5. Incomplete client cert/key or missing trust bundle fail before any socket
    with unittest.mock.patch.object(
        socket,
        "create_connection",
        side_effect=AssertionError("misconfigured TLS must fail before socket"),
    ):
        with pytest.raises(TransitPolicyError) as exc_info:
            PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=8443,
                server_hostname="ingest.synthetic.uad.invalid",
                trust_bundle_pem=ca_old,
                client_cert_pem=cli_pem,
                client_key_pem=None,
            )
        assert exc_info.value.code is TransitErrorCode.INSECURE_CONFIGURATION
        assert exc_info.value.retry_unsecured is False

        with pytest.raises(TransitPolicyError) as exc_info:
            PARENT_T01.execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=8443,
                server_hostname="ingest.synthetic.uad.invalid",
                trust_bundle_pem="",
            )
        assert exc_info.value.code is TransitErrorCode.INSECURE_CONFIGURATION
        assert exc_info.value.retry_unsecured is False


def test_uad_transport_client_mtls_pin_rotation_and_fail_closed(
    st02_certs: LoopbackCertSuite,
) -> None:
    srv_new_pem, srv_new_key = st02_certs.certs["server_ingest_new"]
    cli_old_pem, cli_old_key = st02_certs.certs["client_collector_old"]
    ca_overlap = st02_certs.ca_bundles["ca_overlap"]
    ca_old = st02_certs.ca_bundles["ca_old"]

    # Renewed server + old client under dual-CA overlap with updated leaf pin succeeds
    with _tls_server_session(
        server_cert_pem=srv_new_pem,
        server_key_pem=srv_new_key,
        require_client_cert=True,
        server_trust_bundle=ca_overlap,
    ) as (port, srv_state):
        client = SecureTransportClient(
            TransportProfile(
                trust_anchor_pem=ca_overlap,
                pinned_leaf_sha256=st02_certs.pins["server_ingest_new"],
                client_cert_pem=cli_old_pem,
                client_key_pem=cli_old_key,
                allowed_destinations=(("127.0.0.1", port),),
                max_retries=2,
                base_backoff_s=0.01,
                max_backoff_s=0.02,
            )
        )
        body = client.request(
            "POST",
            "127.0.0.1",
            port,
            "/v1/observations/ingest",
            body=b"{}",
            server_hostname="ingest.synthetic.uad.invalid",
        )
        assert b"ok" in body
        assert srv_state["connections"] == 1

    # Leaf pin mismatch fails closed on first attempt without retrying
    with _tls_server_session(
        server_cert_pem=srv_new_pem,
        server_key_pem=srv_new_key,
        require_client_cert=True,
        server_trust_bundle=ca_overlap,
    ) as (port, srv_state):
        client = SecureTransportClient(
            TransportProfile(
                trust_anchor_pem=ca_overlap,
                pinned_leaf_sha256=st02_certs.pins["server_ingest_old"],
                client_cert_pem=cli_old_pem,
                client_key_pem=cli_old_key,
                allowed_destinations=(("127.0.0.1", port),),
                max_retries=2,
            )
        )
        with pytest.raises(TransportError) as exc_info:
            client.request(
                "POST",
                "127.0.0.1",
                port,
                "/v1/observations/ingest",
                body=b"{}",
                server_hostname="ingest.synthetic.uad.invalid",
            )
        assert exc_info.value.code is TransportErrorCode.UNTRUSTED_CERTIFICATE
        assert exc_info.value.retryable is False
        assert srv_state["connections"] == 1

    # Wrong host via SecureTransportClient fails closed without retry
    wrong_pem, wrong_key = st02_certs.certs["server_wrong_host"]
    with _tls_server_session(
        server_cert_pem=wrong_pem,
        server_key_pem=wrong_key,
        require_client_cert=False,
        server_trust_bundle=None,
    ) as (port, srv_state):
        client = SecureTransportClient(
            TransportProfile(
                trust_anchor_pem=ca_old,
                allowed_destinations=(("127.0.0.1", port),),
                max_retries=2,
            )
        )
        with pytest.raises(TransportError) as exc_info:
            client.request(
                "GET",
                "127.0.0.1",
                port,
                "/healthz",
                server_hostname="ingest.synthetic.uad.invalid",
            )
        assert exc_info.value.code is TransportErrorCode.HOSTNAME_MISMATCH
        assert exc_info.value.retryable is False
        assert srv_state["connections"] == 1


def test_negative_control_source_mutations_break_transport_invariants(
    st02_certs: LoopbackCertSuite,
) -> None:
    """Prove invariants depend on real checks via in-memory source mutations."""
    src = PARENT_T01_PATH.read_text(encoding="utf-8")

    # Mutation 1: Disabling check_hostname allows wrong-host certificate through
    target_host_check = "    context.check_hostname = True\n"
    assert src.count(target_host_check) == 1
    mutant_no_host = _load_unique_module(
        "uad_e16_wp10_st02_mutant_no_hostname",
        PARENT_T01_PATH,
        source=src.replace(target_host_check, "    context.check_hostname = False\n"),
    )
    wrong_pem, wrong_key = st02_certs.certs["server_wrong_host"]
    with _tls_server_session(
        server_cert_pem=wrong_pem,
        server_key_pem=wrong_key,
        require_client_cert=False,
        server_trust_bundle=None,
    ) as (port, _):
        res = mutant_no_host.execute_tls_exchange(
            scheme="https",
            host="127.0.0.1",
            port=port,
            server_hostname="ingest.synthetic.uad.invalid",
            trust_bundle_pem=st02_certs.ca_bundles["ca_old"],
        )
        assert res.succeeded is True

    # Mutation 2: Removing TLSv1.3 profile check permits TLSv1.2 downgrade
    target_tls_check = '    if profile.get("min_tls_version") != "TLSv1.3":'
    assert src.count(target_tls_check) == 1
    mutant_tls12 = _load_unique_module(
        "uad_e16_wp10_st02_mutant_tls12",
        PARENT_T01_PATH,
        source=src.replace(target_tls_check, '    if False and profile.get("min_tls_version") != "TLSv1.3":'),
    )
    downgraded = dict(PROFILES_BY_ID["profile_collector_ingest_mtls"])
    downgraded["min_tls_version"] = "TLSv1.2"
    mutant_tls12.validate_transport_profile(downgraded)

    # Mutation 3: Leaking internal message/details breaks sanitized error envelope
    target_details = '            "details": {},'
    assert src.count(target_details) == 1
    mutant_leaky = _load_unique_module(
        "uad_e16_wp10_st02_mutant_leaky_details",
        PARENT_T01_PATH,
        source=src.replace(target_details, '            "details": {"leaked": self.sanitized_message},'),
    )
    leaked = mutant_leaky.TransitPolicyError(
        mutant_leaky.TransitErrorCode.HOSTNAME_MISMATCH, "internal detail"
    ).to_sanitized_dict()
    assert leaked["details"] != {}


# ---------------------------------------------------------------------------
# 5. Three-collection isolation, passive opt-in & unexercised reporting
# ---------------------------------------------------------------------------


def test_three_collection_isolation_and_passive_discovery_boundary() -> None:
    findings = PARENT_T01.lint_endpoint_matrix(
        ENDPOINT_MATRIX, PROFILES_BY_ID, EXCEPTIONS_BY_ID
    )
    assert findings == []

    db_links = [ep for ep in ENDPOINT_MATRIX if ep["kind"] == "service_database_link"]
    assert len(db_links) == 3
    userdata_links = [ep for ep in db_links if ep["path"] == "user_data"]
    catalog_links = [
        ep for ep in db_links if ep["path"] == "hardware_catalog,software_catalog"
    ]
    assert len(userdata_links) == 1
    assert len(catalog_links) == 2
    assert userdata_links[0]["profile_id"] == "profile_service_db_userdata_mtls"
    assert all(ep["profile_id"] == "profile_service_db_catalog_mtls" for ep in catalog_links)
    assert all(ep["caller_role"] != "role_collector_client" for ep in db_links)

    # Direct collector-to-DB fails closed regardless of which schema it targets
    for target_ep in db_links:
        bad_ep = copy.deepcopy(target_ep)
        bad_ep["caller_role"] = "role_collector_client"
        bad_findings = PARENT_T01.lint_endpoint_matrix(
            [bad_ep], PROFILES_BY_ID, EXCEPTIONS_BY_ID
        )
        assert bad_findings and bad_findings[0]["code"] == "direct_db_path_forbidden"

    # Passive local probe exception stays loopback-only and does not authorize compute
    passive_ep = next(
        ep for ep in ENDPOINT_MATRIX if ep["endpoint_id"] == "ep_local_boinc_passive_probe"
    )
    assert passive_ep["target_host"] == "127.0.0.1"
    assert passive_ep["exception_id"] == "exception_local_passive_source_ipc"
    passive_exc = EXCEPTIONS_BY_ID["exception_local_passive_source_ipc"]
    assert passive_exc["loopback_only"] is True
    assert passive_exc["remote_allowed"] is False


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Assemble deterministic offline ST02 verification summary without mutating files."""
    pre_hashes = {
        "encryption_transit_doc": _sha256_hex(DOC_PATH),
        "encryption_transit_fixture": _sha256_hex(FIXTURE_PATH),
        "parent_t01": _sha256_hex(PARENT_T01_PATH),
        "parent_tests": _sha256_hex(PARENT_TEST_PATH),
        "sibling_st01": _sha256_hex(SIBLING_ST01_PATH),
        "uad_transport": _sha256_hex(UAD_TRANSPORT_PATH),
    }

    findings = PARENT_T01.lint_endpoint_matrix(
        ENDPOINT_MATRIX, PROFILES_BY_ID, EXCEPTIONS_BY_ID
    )
    doc_codes = _parse_failure_codes_from_doc(DOC_TEXT)

    post_hashes = {
        "encryption_transit_doc": _sha256_hex(DOC_PATH),
        "encryption_transit_fixture": _sha256_hex(FIXTURE_PATH),
        "parent_t01": _sha256_hex(PARENT_T01_PATH),
        "parent_tests": _sha256_hex(PARENT_TEST_PATH),
        "sibling_st01": _sha256_hex(SIBLING_ST01_PATH),
        "uad_transport": _sha256_hex(UAD_TRANSPORT_PATH),
    }

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "exercised": {
            "transport_profiles": len(PROFILES),
            "endpoint_matrix_entries": len(ENDPOINT_MATRIX),
            "loopback_tls_cases": len(FIXTURE["loopback_tls_cases"]),
            "sanitized_failure_codes": len(doc_codes),
            "matrix_findings": len(findings),
            "tcp_loopback_mode": "tcp_loopback" if _LOOPBACK_TCP_OK else "unix_socketpair_fallback",
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_unexercised_capabilities_and_non_mutation_report() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["exercised"]["matrix_findings"] == 0
    assert report["exercised"]["sanitized_failure_codes"] == 11

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "not_supported",
        "unknown",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["blocks_operational_approval"] is True
        assert item["verified_offline"] is False
        assert item["operational_approval_granted"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
