"""Defensive tests for authenticated encrypted network transports (#1212 / UAD-E16-WP10-T01).

Covers:
  - UAD-E16-WP10-T01: Plaintext remote endpoints and untrusted certificate
    chains fail closed; loopback synthetic cert refusal, success, expiration.
  - UAD-E16-WP10-T01-ST01: Every remote health check and collector submit
    path uses its declared profile; endpoint matrix lint rejects insecure
    fallbacks, downgrades, direct collector-DB links, and remote exceptions.
  - UAD-E16-WP10-T01-ST02: mTLS dual identity verification, renewal with
    old/new trust-root overlap and retirement, wrong host / missing peer
    identity rejection without unsecured retry, sanitized failure codes.

Stdlib-only Python 3.12+ (plus pytest). All certificate material is generated
ephemerally in pytest tmp_path using openssl; zero keys live in git.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import threading

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODULE_PATH = HERE / "e16_wp10_require_authenticated_encrypted_network_transpor.py"

SPEC = importlib.util.spec_from_file_location(
    "e16_wp10_require_authenticated_encrypted_network_transpor",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

TransitErrorCode = MOD.TransitErrorCode
TransitPolicyError = MOD.TransitPolicyError
assert_endpoint_matrix_secure = MOD.assert_endpoint_matrix_secure
execute_tls_exchange = MOD.execute_tls_exchange
lint_endpoint_matrix = MOD.lint_endpoint_matrix
parse_profile_table_from_doc = MOD.parse_profile_table_from_doc
validate_transport_profile = MOD.validate_transport_profile

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "encryption-transit.json"
DOC_PATH = HERE / "encryption-transit.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


# --------------------------------------------------- ephemeral loopback certs

@dataclass(frozen=True)
class LoopbackSuiteCerts:
    ca_bundles: dict[str, str]
    certs: dict[str, tuple[str, str]]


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
    ext = d / f"{name}_ca.ext"
    ext.write_text(
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n",
        encoding="utf-8",
    )
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", key.name, "-out", pem.name,
        "-days", "730", "-subj", f"/CN={cn}",
        "-extensions", "v3_ca", "-nodes",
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
        "req", "-newkey", "rsa:2048",
        "-keyout", key.name, "-out", csr.name,
        "-subj", f"/CN={cn}", "-nodes",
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
            "ca", "-config", str(cnf),
            "-in", str(csr), "-out", str(pem),
            "-extfile", str(ext),
            "-startdate", startdate, "-enddate", enddate,
            "-batch", "-notext",
            cwd=d,
        )
    else:
        _openssl(
            "x509", "-req", "-in", csr.name,
            "-CA", ca_pem.name, "-CAkey", ca_key.name, "-CAcreateserial",
            "-out", pem.name, "-days", "365",
            "-extfile", ext.name,
            cwd=d,
        )
    return str(pem), str(key)


@pytest.fixture(scope="session")
def loopback_certs(tmp_path_factory) -> LoopbackSuiteCerts:
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")
    d = tmp_path_factory.mktemp("e16-wp10-tls-certs")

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
            d, name="server_ingest_old",
            cn="ingest.synthetic.uad.invalid", san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="serverAuth",
        ),
        "server_ingest_new": _issue_leaf(
            d, name="server_ingest_new",
            cn="ingest.synthetic.uad.invalid", san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_new_pem, ca_key=ca_new_key, eku="serverAuth",
        ),
        "server_health_old": _issue_leaf(
            d, name="server_health_old",
            cn="health.synthetic.uad.invalid", san_dns="health.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="serverAuth",
        ),
        "server_ingest_rogue": _issue_leaf(
            d, name="server_ingest_rogue",
            cn="ingest.synthetic.uad.invalid", san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_rogue_pem, ca_key=ca_rogue_key, eku="serverAuth",
        ),
        "server_wrong_host": _issue_leaf(
            d, name="server_wrong_host",
            cn="wrong-host.synthetic.uad.invalid", san_dns="wrong-host.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="serverAuth",
        ),
        "server_ingest_expired": _issue_leaf(
            d, name="server_ingest_expired",
            cn="ingest.synthetic.uad.invalid", san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="serverAuth",
            startdate="20240101000000Z", enddate="20241231235959Z",
        ),
        "server_ingest_future": _issue_leaf(
            d, name="server_ingest_future",
            cn="ingest.synthetic.uad.invalid", san_dns="ingest.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="serverAuth",
            startdate="20350101000000Z", enddate="20360101000000Z",
        ),
        "client_collector_old": _issue_leaf(
            d, name="client_collector_old",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="clientAuth",
        ),
        "client_collector_new": _issue_leaf(
            d, name="client_collector_new",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_new_pem, ca_key=ca_new_key, eku="clientAuth",
        ),
        "client_collector_rogue": _issue_leaf(
            d, name="client_collector_rogue",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_rogue_pem, ca_key=ca_rogue_key, eku="clientAuth",
        ),
        "client_collector_expired": _issue_leaf(
            d, name="client_collector_expired",
            cn="collector-01.synthetic.uad.invalid",
            ca_pem=ca_old_pem, ca_key=ca_old_key, eku="clientAuth",
            startdate="20240101000000Z", enddate="20241231235959Z",
        ),
    }

    return LoopbackSuiteCerts(
        ca_bundles={
            "ca_old": str(ca_old_pem),
            "ca_new": str(ca_new_pem),
            "ca_overlap": str(ca_overlap_pem),
            "ca_rogue": str(ca_rogue_pem),
        },
        certs=certs,
    )


def _serve_once_tls(
    *,
    server_cert_pem: str,
    server_key_pem: str,
    require_client_cert: bool,
    server_trust_bundle: str | None,
) -> tuple[threading.Thread, int, dict[str, str]]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=server_cert_pem, keyfile=server_key_pem)
    if require_client_cert:
        assert server_trust_bundle
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=server_trust_bundle)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    ready = threading.Event()
    server_state: dict[str, str] = {}

    def _run() -> None:
        ready.set()
        try:
            conn, _ = listener.accept()
            with conn:
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(4096)
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        server_state["status"] = "ok"
                except (ssl.SSLError, OSError) as exc:
                    server_state["error"] = str(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    ready.wait(5)
    return thread, port, server_state


# ---------------------------------------------- fixture & doc-sync checks

def test_fixture_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in raw
    assert "BEGIN RSA PRIVATE KEY" not in raw
    assert "BEGIN CERTIFICATE" not in raw


def test_doc_profile_table_synced_with_fixture() -> None:
    fixture = _fixture()
    doc_rows = parse_profile_table_from_doc(DOC_PATH.read_text(encoding="utf-8"))
    fixture_profiles = fixture["transport_profiles"]
    assert len(doc_rows) == len(fixture_profiles)
    by_id = {row["profile_id"]: row for row in doc_rows}
    for prof in fixture_profiles:
        row = by_id[prof["profile_id"]]
        assert row["link_class"] == prof["link_class"]
        assert row["protocol"] == prof["protocol"]
        assert row["min_tls_version"] == prof["min_tls_version"]
        assert row["auth_mode"] == prof["auth_mode"]
        assert row["allowed_endpoint_identity"] == prof["allowed_endpoint_identity"]
        assert row["trust_roots"] == prof["trust_roots"]
        assert row["renewal_owner"] == prof["renewal_owner"]
        assert row["renewal_cadence"] == prof["renewal_cadence"]
        assert row["allow_insecure_fallback"] == str(prof["allow_insecure_fallback"]).lower()


# -------------------------------------------- ST01 profile & matrix linting

def test_all_declared_profiles_and_link_classes_validate() -> None:
    fixture = _fixture()
    profiles = fixture["transport_profiles"]
    assert {p["link_class"] for p in profiles} == {
        "collector_api",
        "service_database",
        "operational_management",
    }
    for prof in profiles:
        validate_transport_profile(prof)


def test_declared_endpoint_matrix_passes_lint_and_covers_health_and_submit() -> None:
    fixture = _fixture()
    profiles = {p["profile_id"]: p for p in fixture["transport_profiles"]}
    exceptions = {e["exception_id"]: e for e in fixture["local_exceptions"]}
    endpoints = fixture["endpoint_matrix"]

    findings = lint_endpoint_matrix(endpoints, profiles, exceptions)
    assert findings == []
    assert_endpoint_matrix_secure(endpoints, profiles, exceptions)

    health_endpoints = [ep for ep in endpoints if ep["kind"] == "remote_health_check"]
    submit_endpoints = [ep for ep in endpoints if ep["kind"] == "remote_collector_submit"]
    assert len(health_endpoints) >= 2
    assert len(submit_endpoints) >= 1
    for ep in health_endpoints + submit_endpoints:
        assert ep["profile_id"] in profiles
        assert ep["scheme"] == "https"
        assert ep["allow_insecure_fallback"] is False


def test_negative_endpoint_matrix_cases_fail_closed() -> None:
    fixture = _fixture()
    base_profiles = {p["profile_id"]: dict(p) for p in fixture["transport_profiles"]}
    exceptions = {e["exception_id"]: e for e in fixture["local_exceptions"]}

    kinds = {c["kind"] for c in fixture["negative_matrix_cases"]}
    assert {"negative", "uncertainty"} <= kinds

    for case in fixture["negative_matrix_cases"]:
        profiles = {k: dict(v) for k, v in base_profiles.items()}
        ep = case["endpoint"]
        if "profile_override" in case and ep.get("profile_id") in profiles:
            profiles[ep["profile_id"]].update(case["profile_override"])

        findings = lint_endpoint_matrix([ep], profiles, exceptions)
        assert findings, f"{case['case_id']} expected lint failure"
        assert findings[0]["code"] == case["expected_code"], (case["case_id"], findings)

        with pytest.raises(TransitPolicyError) as exc_info:
            assert_endpoint_matrix_secure([ep], profiles, exceptions)
        assert exc_info.value.code.value == case["expected_code"]
        assert exc_info.value.retry_unsecured is False


def test_local_exceptions_are_narrowly_loopback_scoped() -> None:
    fixture = _fixture()
    for exc in fixture["local_exceptions"]:
        assert exc["loopback_only"] is True
        assert exc["remote_allowed"] is False
        assert all(host in {"127.0.0.1", "::1", "unix_socket", "local_disk"} for host in exc["allowed_hosts"])


# ------------------------------------ T01 + ST02 loopback TLS & mTLS suite

def test_loopback_tls_and_mtls_cases(loopback_certs: LoopbackSuiteCerts) -> None:
    fixture = _fixture()
    cases = fixture["loopback_tls_cases"]
    assert {"positive", "negative", "uncertainty"} <= {c["kind"] for c in cases}

    for case in cases:
        case_id = case["case_id"]

        if case["scheme"] == "http":
            # Bind a cleartext TCP listener to prove the client refuses plaintext
            # BEFORE making a socket connection (zero accepted connections).
            accepted = {"count": 0}
            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            probe_sock.listen(1)
            probe_sock.settimeout(0.2)
            port = probe_sock.getsockname()[1]

            def _wait_cleartext() -> None:
                try:
                    c, _ = probe_sock.accept()
                    accepted["count"] += 1
                    c.close()
                except TimeoutError:
                    pass
                finally:
                    probe_sock.close()

            t = threading.Thread(target=_wait_cleartext, daemon=True)
            t.start()
            with pytest.raises(TransitPolicyError) as exc_info:
                execute_tls_exchange(
                    scheme="http",
                    host="127.0.0.1",
                    port=port,
                    server_hostname=case["expected_hostname"],
                    trust_bundle_pem=loopback_certs.ca_bundles[case["client_trust_bundle"]],
                )
            t.join(2)
            assert accepted["count"] == 0, f"{case_id}: plaintext socket was touched"
            assert exc_info.value.code.value == case["expected_code"], case_id
            assert exc_info.value.retry_unsecured is False
            sanitized = exc_info.value.to_sanitized_dict()
            assert sanitized["retry_unsecured"] is False
            assert sanitized["details"] == {}
            continue

        srv_pem, srv_key = loopback_certs.certs[case["server_cert_role"]]
        srv_bundle = (
            loopback_certs.ca_bundles[case["server_trust_bundle"]]
            if case["server_trust_bundle"]
            else None
        )
        cli_bundle = loopback_certs.ca_bundles[case["client_trust_bundle"]]
        if case["client_cert_role"]:
            cli_pem, cli_key = loopback_certs.certs[case["client_cert_role"]]
        else:
            cli_pem, cli_key = None, None

        thread, port, _ = _serve_once_tls(
            server_cert_pem=srv_pem,
            server_key_pem=srv_key,
            require_client_cert=case["require_client_cert"],
            server_trust_bundle=srv_bundle,
        )

        if case["expected_outcome"] == "succeeded":
            result = execute_tls_exchange(
                scheme="https",
                host="127.0.0.1",
                port=port,
                server_hostname=case["expected_hostname"],
                trust_bundle_pem=cli_bundle,
                client_cert_pem=cli_pem,
                client_key_pem=cli_key,
            )
            thread.join(5)
            assert result.succeeded is True, case_id
            assert result.tls_version == "TLSv1.3", case_id
            assert result.attempts_made == 1, case_id
            assert result.retried_unsecured is False, case_id
            assert b"ok" in result.response_body, case_id
        else:
            with pytest.raises(TransitPolicyError) as exc_info:
                execute_tls_exchange(
                    scheme="https",
                    host="127.0.0.1",
                    port=port,
                    server_hostname=case["expected_hostname"],
                    trust_bundle_pem=cli_bundle,
                    client_cert_pem=cli_pem,
                    client_key_pem=cli_key,
                )
            thread.join(5)
            err = exc_info.value
            assert err.code.value == case["expected_code"], (case_id, err.code, err.sanitized_message)
            assert err.retry_unsecured is False, case_id
            sanitized = err.to_sanitized_dict()
            assert sanitized["code"] == case["expected_code"]
            assert sanitized["retry_unsecured"] is False
            assert sanitized["details"] == {}
            rendered = json.dumps(sanitized)
            assert "BEGIN CERTIFICATE" not in rendered
            assert "BEGIN PRIVATE KEY" not in rendered
            assert "/tmp" not in rendered and "/var" not in rendered


def test_sanitized_failure_codes_match_fixture_catalog() -> None:
    fixture = _fixture()
    declared = set(fixture["sanitized_failure_codes"])
    implemented = {code.value for code in TransitErrorCode}
    assert declared == implemented


def test_profile_validation_rejects_insecure_mutations() -> None:
    base = dict(_fixture()["transport_profiles"][0])
    mutations = [
        ({"min_tls_version": "TLSv1.2"}, TransitErrorCode.INSECURE_CONFIGURATION),
        ({"verify_peer": False}, TransitErrorCode.INSECURE_CONFIGURATION),
        ({"check_hostname": False}, TransitErrorCode.INSECURE_CONFIGURATION),
        ({"protocol": "http"}, TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED),
        ({"trust_roots": ""}, TransitErrorCode.INSECURE_CONFIGURATION),
        ({"renewal_owner": ""}, TransitErrorCode.INSECURE_CONFIGURATION),
        ({"allow_insecure_fallback": True}, TransitErrorCode.INSECURE_FALLBACK_REJECTED),
    ]
    for override, expected_code in mutations:
        mutated = dict(base)
        mutated.update(override)
        with pytest.raises(TransitPolicyError) as exc_info:
            validate_transport_profile(mutated)
        assert exc_info.value.code is expected_code


def test_uad_transport_client_aligns_on_loopback_certs(loopback_certs: LoopbackSuiteCerts) -> None:
    from uad_transport.transport import (  # noqa: PLC0415
        SecureTransportClient,
        TransportError,
        TransportErrorCode,
        TransportProfile,
    )

    srv_pem, srv_key = loopback_certs.certs["server_ingest_old"]
    cli_pem, cli_key = loopback_certs.certs["client_collector_old"]
    thread, port, _ = _serve_once_tls(
        server_cert_pem=srv_pem,
        server_key_pem=srv_key,
        require_client_cert=True,
        server_trust_bundle=loopback_certs.ca_bundles["ca_overlap"],
    )
    client = SecureTransportClient(
        TransportProfile(
            trust_anchor_pem=loopback_certs.ca_bundles["ca_overlap"],
            client_cert_pem=cli_pem,
            client_key_pem=cli_key,
            allowed_destinations=(("127.0.0.1", port),),
            max_retries=0,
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
    thread.join(5)
    assert b"ok" in body

    with pytest.raises(TransportError) as exc_info:
        SecureTransportClient(
            TransportProfile(
                scheme="http",
                trust_anchor_pem=loopback_certs.ca_bundles["ca_old"],
                allowed_destinations=(("127.0.0.1", port),),
            )
        )
    assert exc_info.value.code is TransportErrorCode.INSECURE_CONFIGURATION
