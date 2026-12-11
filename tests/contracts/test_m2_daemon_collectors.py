"""Offline contract and live loopback binary tests for Go 1.22 stdlib collectors."""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_runtime import validate_manifest, validate_observation_output  # noqa: E402

DAEMON_DIR = ROOT / "daemon"
COLLECTORS_DIR = DAEMON_DIR / "internal" / "collectors"
MAIN_GO = DAEMON_DIR / "cmd" / "uad-collector" / "main.go"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "daemon-spike.yml"
REPRO_SCRIPT = DAEMON_DIR / "scripts" / "repro_build_and_sbom.py"
WORKFLOW_AUDIT_PATH = (
    ROOT
    / "infrastructure"
    / "unprivileged-change-validation-jobs"
    / "e17_wp02_unprivileged_change_validation_jobs.py"
)

import importlib.util  # noqa: E402


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


repro_mod = _load_module("uad_daemon_repro_build_and_sbom", REPRO_SCRIPT)
workflow_audit_mod = _load_module("uad_e17_wp02_workflow_audit_ref", WORKFLOW_AUDIT_PATH)


def _valid_manifest_for_source(source_family: str, perms: list[str]) -> dict[str, Any]:
    return validate_manifest(
        {
            "plugin_id": f"{source_family}-passive-test",
            "name": f"Passive Test ({source_family})",
            "version": "0.1.0",
            "contract_version": "1.0.0",
            "min_runtime_version": "1.0.0",
            "max_runtime_version": "1.99.99",
            "adapter_kind": "passive_discovery",
            "source_family": source_family,
            "entrypoint": f"collectors.{source_family}.adapter:PassiveAdapter",
            "capabilities": {
                "read_domains": ["host", "cpu", "os", "capability"],
                "target_collections": ["user_data"],
                "declared_unknowns": True,
            },
            "permissions": {
                "allowed": perms,
                "implicit_enrollment": False,
                "remote_execution": False,
                "workload_start": False,
            },
            "isolation": {
                "process_isolation": "subprocess_sandbox",
                "network_egress": "local_loopback_only",
                "filesystem_access": "read_only_allowlist",
                "allowed_read_paths": [],
                "resource_budget": {
                    "max_cpu_percent": 25,
                    "max_memory_mb": 512,
                    "max_execution_seconds": 120,
                    "max_payload_bytes": 1_048_576,
                },
            },
        }
    )


def _require_daemon_bin() -> Path:
    bin_env = os.environ.get("UAD_DAEMON_BIN", "").strip()
    if not bin_env:
        pytest.skip("UAD_DAEMON_BIN not set; compiled Go collector tests run in daemon-spike CI")
    bin_path = Path(bin_env)
    assert bin_path.is_file(), f"UAD_DAEMON_BIN missing: {bin_path}"
    return bin_path


def _run_daemon(bin_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(bin_path), *args],
        capture_output=True,
        text=True,
        timeout=15,
    )


# --- Offline Go collector layout, zero-dep, and CI matrix checks ------------


def test_go_collectors_layout_zero_external_deps_and_cli_subcommands() -> None:
    expected_files = [
        COLLECTORS_DIR / "boinc.go",
        COLLECTORS_DIR / "fah.go",
        COLLECTORS_DIR / "fleet.go",
        COLLECTORS_DIR / "osquery.go",
        COLLECTORS_DIR / "uploader.go",
        COLLECTORS_DIR / "collectors_test.go",
        MAIN_GO,
    ]
    for path in expected_files:
        assert path.is_file(), f"missing Go collector file: {path}"

    info = repro_mod.verify_go_mod_zero_external_deps(DAEMON_DIR)
    assert info["zero_third_party_deps"] is True
    assert info["go_version"] == "1.22"

    # Verify zero non-stdlib imports across daemon/internal/collectors/*.go
    import_block_re = re.compile(r'import\s*\((.*?)\)', re.DOTALL)
    for go_file in sorted(COLLECTORS_DIR.glob("*.go")):
        text = go_file.read_text(encoding="utf-8")
        for block in import_block_re.findall(text):
            for line in block.splitlines():
                cleaned = line.strip().strip('"')
                if not cleaned or cleaned.startswith("//"):
                    continue
                parts = cleaned.split()
                pkg_path = parts[-1].strip('"')
                if "." in pkg_path.split("/", 1)[0]:
                    assert pkg_path.startswith("github.com/Pick-Your-AI/universal-asset-discovery/daemon/"), (
                        f"unexpected external import {pkg_path!r} in {go_file.name}"
                    )

    main_text = MAIN_GO.read_text(encoding="utf-8")
    for subcmd in ("collect-boinc", "collect-fah", "collect-fleet", "collect-osquery", "upload-batch"):
        assert f'"{subcmd}"' in main_text, f"missing CLI subcommand {subcmd!r}"


def test_go_collector_source_safety_invariants() -> None:
    boinc_src = (COLLECTORS_DIR / "boinc.go").read_text(encoding="utf-8")
    for marker in ("0x03", "2 * 1024 * 1024", "auth1", "auth2", "get_host_info", "get_state", "get_cc_status", "get_disk_usage", "project_attach", "run_benchmarks", "quit"):
        assert marker in boinc_src, f"boinc.go missing {marker!r}"

    fah_src = (COLLECTORS_DIR / "fah.go").read_text(encoding="utf-8")
    for marker in ("/api/websocket", "ValidatePort", "wsOpcodePing", "wsOpcodePong", "wsOpcodeClose", "permission_denied", '"info"', '"gpus"', '"groups"', '"config"', '"units"'):
        assert marker in fah_src, f"fah.go missing {marker!r}"

    fleet_src = (COLLECTORS_DIR / "fleet.go").read_text(encoding="utf-8")
    for marker in ("tls.VersionTLS13", "http.MethodGet", "CheckRedirect", "LeafCertDERPin", "LeafCertSPKIPin", "ScrubSecretText"):
        assert marker in fleet_src, f"fleet.go missing {marker!r}"

    osquery_src = (COLLECTORS_DIR / "osquery.go").read_text(encoding="utf-8")
    for kw in ("ATTACH", "PRAGMA", "INSERT", "UPDATE", "DELETE", "DROP"):
        assert kw in osquery_src, f"osquery.go missing forbidden keyword {kw!r}"
    assert "--json" in osquery_src

    uploader_src = (COLLECTORS_DIR / "uploader.go").read_text(encoding="utf-8")
    for marker in ("/v1/observations:batch", "Idempotency-Key", "MaxBatchBytes", "MaxBatchRecords", "compute_opt_in", "CheckBatchBytes", "FahLegacyV7Port"):
        assert marker in uploader_src, f"uploader.go missing {marker!r}"


def test_daemon_spike_workflow_defines_3os_native_matrix_safely() -> None:
    report = workflow_audit_mod.audit_workflow_file(WORKFLOW_PATH)
    assert report["valid"] is True, report["violations"]
    assert set(report["jobs"]) == {"daemon-spike", "native-matrix"}
    assert report["job_permissions"] == {
        "daemon-spike": {"contents": "read"},
        "native-matrix": {"contents": "read"},
    }

    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    for runner in ("ubuntu-24.04", "macos-latest", "windows-latest"):
        assert runner in text, f"missing matrix OS {runner!r} in daemon-spike.yml"
    assert "shell: bash" in text
    assert "go test -v ./..." in text
    assert "benchmark --count 500" in text
    assert "test_m2_daemon_collectors.py" in text
    assert "uad-collector.exe" in text


# --- Live compiled Go binary collector conformance tests (run in CI) --------


def test_compiled_boinc_loopback_and_negative_controls() -> None:
    bin_path = _require_daemon_bin()

    # Pre-wire negative controls (must fail before network dial).
    for args in (
        ("collect-boinc", "--host", "192.0.2.10", "--port", "31416"),
        ("collect-boinc", "--host", "127.0.0.1", "--port", "36330"),
        ("collect-boinc", "--op", "project_attach"),
        ("collect-boinc", "--op", "run_benchmarks"),
        ("collect-boinc", "--op", "quit"),
    ):
        proc = _run_daemon(bin_path, *args)
        assert proc.returncode == 1, (args, proc.stdout, proc.stderr)
        payload = json.loads(proc.stdout)
        assert payload["status"] == "error"

    # Live loopback BOINC TCP server with auth1/auth2 + 0x03 framing.
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    port = srv_sock.getsockname()[1]

    def _serve() -> None:
        conn, _ = srv_sock.accept()
        with conn:
            conn.settimeout(5.0)
            buf = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\x03" in buf:
                    frame, buf = buf.split(b"\x03", 1)
                    if b"<auth1/>" in frame:
                        conn.sendall(b"<boinc_gui_rpc_reply><nonce>test-nonce</nonce></boinc_gui_rpc_reply>\x03")
                    elif b"<auth2>" in frame:
                        conn.sendall(b"<boinc_gui_rpc_reply><authorized/></boinc_gui_rpc_reply>\x03")
                    elif b"<get_host_info/>" in frame:
                        conn.sendall(
                            b"<boinc_gui_rpc_reply><host_info><p_ncpus>16</p_ncpus><os_name>Linux</os_name></host_info></boinc_gui_rpc_reply>\x03"
                        )

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        proc = _run_daemon(
            bin_path,
            "collect-boinc",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--op",
            "get_host_info",
            "--password",
            "test-boinc-pw",
        )
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        out = json.loads(proc.stdout)
        assert out["status"] == "ok"
        assert out["fields"]["p_ncpus"] == "16"
        manifest = _valid_manifest_for_source("boinc", ["local_rpc_read", "telemetry_buffer_write"])
        validate_observation_output(manifest, out["observation"], target_collection="user_data")
    finally:
        srv_sock.close()
        thread.join(timeout=3.0)


def test_compiled_fah_websocket_loopback_and_negative_controls() -> None:
    bin_path = _require_daemon_bin()

    # Pre-dial blocks 36330 and non-loopback.
    for ep in ("ws://127.0.0.1:36330/api/websocket", "ws://192.0.2.5:7396/api/websocket"):
        proc = _run_daemon(bin_path, "collect-fah", "--endpoint", ep)
        assert proc.returncode == 1
        assert json.loads(proc.stdout)["status"] == "error"

    def _ws_frame(opcode: int, payload: bytes) -> bytes:
        n = len(payload)
        if n < 126:
            hdr = bytes([0x80 | opcode, n])
        elif n <= 65535:
            hdr = bytes([0x80 | opcode, 126]) + struct.pack("!H", n)
        else:
            hdr = bytes([0x80 | opcode, 127]) + struct.pack("!Q", n)
        return hdr + payload

    def _read_masked(conn: socket.socket) -> tuple[int, bytes]:
        hdr = conn.recv(2)
        opcode = hdr[0] & 0x0F
        length = hdr[1] & 0x7F
        mask = conn.recv(4)
        data = conn.recv(length) if length else b""
        unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, unmasked

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    port = srv_sock.getsockname()[1]

    def _serve_ws() -> None:
        conn, _ = srv_sock.accept()
        with conn:
            conn.settimeout(5.0)
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(4096)
            headers: dict[str, str] = {}
            for line in req.decode("latin-1").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            accept = base64.b64encode(
                hashlib.sha1((headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            conn.sendall(_ws_frame(0x9, b"ping-1"))
            op, pong = _read_masked(conn)
            assert op == 0xA and pong == b"ping-1"
            snap = json.dumps(
                {
                    "info": {"version": "8.5.4", "os": "linux"},
                    "gpus": {},
                    "groups": {},
                    "config": {},
                    "units": [],
                }
            ).encode("utf-8")
            conn.sendall(_ws_frame(0x1, snap))
            op, _ = _read_masked(conn)
            assert op == 0x8

    t = threading.Thread(target=_serve_ws, daemon=True)
    t.start()
    try:
        proc = _run_daemon(bin_path, "collect-fah", "--endpoint", f"ws://127.0.0.1:{port}/api/websocket")
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        out = json.loads(proc.stdout)
        assert out["discovery_state"] == "ready"
        assert out["pings_answered"] == 1
        assert out["closed_cleanly"] is True
        manifest = _valid_manifest_for_source("foldingathome", ["local_websocket_read", "telemetry_buffer_write"])
        validate_observation_output(manifest, out["observation"], target_collection="user_data")
    finally:
        srv_sock.close()
        t.join(timeout=3.0)

    # 403 Origin rejection -> permission_denied.
    srv403 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv403.bind(("127.0.0.1", 0))
    srv403.listen(1)
    port403 = srv403.getsockname()[1]

    def _serve_403() -> None:
        conn, _ = srv403.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

    t403 = threading.Thread(target=_serve_403, daemon=True)
    t403.start()
    try:
        proc = _run_daemon(bin_path, "collect-fah", "--endpoint", f"ws://127.0.0.1:{port403}/api/websocket")
        assert proc.returncode == 1
        out = json.loads(proc.stdout)
        assert out["discovery_state"] == "permission_denied"
        assert out["code"] == "PERMISSION_DENIED"
    finally:
        srv403.close()
        t403.join(timeout=3.0)


def test_compiled_fleet_negative_controls_and_optional_tls13(tmp_path: Path) -> None:
    bin_path = _require_daemon_bin()
    fake_secret = "test-fleet-secret-token-should-redact"

    for args in (
        ("collect-fleet", "--url", "https://127.0.0.1:8443/api/v1/fleet/hosts", "--method", "POST", "--token", fake_secret),
        ("collect-fleet", "--url", "http://127.0.0.1:8080/api/v1/fleet/hosts", "--token", fake_secret),
        ("collect-fleet", "--url", "https://192.0.2.10:8443/api/v1/fleet/hosts", "--token", fake_secret),
        ("collect-fleet", "--url", "https://127.0.0.1:8443/api/v1/fleet/enroll_secret", "--token", fake_secret),
    ):
        proc = _run_daemon(bin_path, *args)
        assert proc.returncode == 1, args
        assert fake_secret not in proc.stdout
        assert fake_secret not in proc.stderr

    openssl = shutil.which("openssl")
    if openssl:
        cert_file = tmp_path / "cert.pem"
        key_file = tmp_path / "key.pem"
        gen = subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ],
            capture_output=True,
            text=True,
        )
        if gen.returncode == 0:
            der_bytes = ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="utf-8"))
            pin = hashlib.sha256(der_bytes).hexdigest()

            class _FleetHandler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    if self.path == "/api/v1/fleet/redirect":
                        self.send_response(302)
                        self.send_header("Location", "/api/v1/fleet/hosts")
                        self.end_headers()
                        return
                    body = json.dumps({"hosts": [{"uuid": "00000000-0000-4000-8000-000000000301", "platform": "linux"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    return

            httpd = HTTPServer(("127.0.0.1", 0), _FleetHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                base = f"https://127.0.0.1:{httpd.server_port}"
                ok_proc = _run_daemon(
                    bin_path,
                    "collect-fleet",
                    "--url",
                    f"{base}/api/v1/fleet/hosts",
                    "--ca-file",
                    str(cert_file),
                    "--cert-pin",
                    pin,
                    "--token",
                    fake_secret,
                )
                assert ok_proc.returncode == 0, (ok_proc.stdout, ok_proc.stderr)
                out = json.loads(ok_proc.stdout)
                assert out["tls_version"] == "TLSv1.3"
                manifest = _valid_manifest_for_source("fleet", ["network_api_read", "telemetry_buffer_write"])
                validate_observation_output(manifest, out["observation"], target_collection="user_data")

                redir_proc = _run_daemon(
                    bin_path,
                    "collect-fleet",
                    "--url",
                    f"{base}/api/v1/fleet/redirect",
                    "--ca-file",
                    str(cert_file),
                    "--cert-pin",
                    pin,
                    "--token",
                    fake_secret,
                )
                assert redir_proc.returncode == 1
                assert json.loads(redir_proc.stdout)["code"] == "REDIRECT_PROHIBITED"
                assert fake_secret not in redir_proc.stdout

                bad_pin_proc = _run_daemon(
                    bin_path,
                    "collect-fleet",
                    "--url",
                    f"{base}/api/v1/fleet/hosts",
                    "--ca-file",
                    str(cert_file),
                    "--cert-pin",
                    "0" * 64,
                    "--token",
                    fake_secret,
                )
                assert bad_pin_proc.returncode == 1
                assert fake_secret not in bad_pin_proc.stdout
            finally:
                httpd.shutdown()
                httpd.server_close()
                t.join(timeout=3.0)


def test_compiled_osquery_allowlist_and_recorded_json(tmp_path: Path) -> None:
    bin_path = _require_daemon_bin()
    rec_path = tmp_path / "osquery_recorded.json"
    rec_path.write_text(
        json.dumps(
            [
                {
                    "hostname": "synthetic-host-01",
                    "cpu_brand": "Synthetic CPU",
                    "hardware_model": "Workstation-Test",
                    "hardware_serial": "DROP-ME-SERIAL",
                }
            ]
        ),
        encoding="utf-8",
    )

    proc = _run_daemon(
        bin_path,
        "collect-osquery",
        "--query",
        "SELECT hostname, cpu_brand, hardware_model FROM system_info LIMIT 1",
        "--recorded-json",
        str(rec_path),
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    out = json.loads(proc.stdout)
    assert out["status"] == "ok"
    assert out["dropped_columns"] == ["hardware_serial"]
    assert out["partial"] is True
    manifest = _valid_manifest_for_source("osquery", ["os_inventory_read", "telemetry_buffer_write"])
    for obs in out["observations"]:
        validate_observation_output(manifest, obs, target_collection="user_data")

    for bad_sql in (
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "PRAGMA table_info(system_info)",
        "INSERT INTO system_info VALUES ('h')",
        "UPDATE system_info SET hostname='h'",
        "DELETE FROM system_info",
        "DROP TABLE system_info",
        "SELECT hardware_serial FROM system_info",
    ):
        bad_proc = _run_daemon(
            bin_path,
            "collect-osquery",
            "--query",
            bad_sql,
            "--recorded-json",
            str(rec_path),
        )
        assert bad_proc.returncode == 1, bad_sql
        assert json.loads(bad_proc.stdout)["status"] == "error"


def test_compiled_upload_batch_loopback_and_negative_controls(tmp_path: Path) -> None:
    bin_path = _require_daemon_bin()
    received: list[dict[str, Any]] = []

    class _UploadHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append(
                {
                    "path": self.path,
                    "idem": self.headers.get("Idempotency-Key"),
                    "body": json.loads(raw.decode("utf-8")),
                }
            )
            # A 202 can still reject every record; the daemon must not report "ok".
            rejected = 1 if self.headers.get("Idempotency-Key") == "idem-ci-rejected" else 0
            resp = json.dumps(
                {
                    "receipt": {
                        "status": "accepted",
                        "counts": {"accepted": 1 - rejected, "duplicate": 0, "conflict": 0, "rejected": rejected},
                    }
                }
            ).encode("utf-8")
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    httpd = HTTPServer(("127.0.0.1", 0), _UploadHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        obs = {
            "source_id": "00000000-0000-4000-8000-000000000101",
            "source_record_id": "uploader-test-001",
            "device_id": "00000000-0000-4000-8000-000000000201",
            "observation_id": "00000000-0000-4000-8000-000000000001",
            "observed_at": "2026-12-08T00:00:00Z",
            "ingested_at": "2026-12-08T00:00:01Z",
            "collector_version": "0.1.0-spike",
            "schema_version": "1.0.0",
            "raw_value": {"p_ncpus": 8},
            "normalized_value": {"passive_only": True, "compute_opt_in": False},
            "catalog_id": None,
            "match_confidence": None,
            "quality": {"state": "observed", "reasons": ["uploader_test"]},
        }

        # Negative batches rejected pre-send (server receives 0 hits).
        bad_opt_in = tmp_path / "bad_opt_in.json"
        bad_opt_in.write_text(
            json.dumps(
                {
                    "batch_version": "1.0.0",
                    "batch_id": "00000000-0000-4000-8000-000000000900",
                    "compute_opt_in": True,
                    "observations": [obs],
                }
            ),
            encoding="utf-8",
        )
        assert _run_daemon(bin_path, "upload-batch", "--url", f"http://127.0.0.1:{httpd.server_port}", "--batch", str(bad_opt_in)).returncode == 1

        ctrl_obs = dict(obs)
        ctrl_obs["raw_value"] = {"nested": {"workload_started": True}}
        bad_ctrl = tmp_path / "bad_ctrl.json"
        bad_ctrl.write_text(
            json.dumps(
                {
                    "batch_version": "1.0.0",
                    "batch_id": "00000000-0000-4000-8000-000000000900",
                    "compute_opt_in": False,
                    "observations": [ctrl_obs],
                }
            ),
            encoding="utf-8",
        )
        assert _run_daemon(bin_path, "upload-batch", "--url", f"http://127.0.0.1:{httpd.server_port}", "--batch", str(bad_ctrl)).returncode == 1
        assert len(received) == 0

        # Valid upload.
        good = tmp_path / "good.json"
        good.write_text(
            json.dumps(
                {
                    "batch_version": "1.0.0",
                    "batch_id": "00000000-0000-4000-8000-000000000900",
                    "compute_opt_in": False,
                    "observations": [obs],
                }
            ),
            encoding="utf-8",
        )
        proc = _run_daemon(
            bin_path,
            "upload-batch",
            "--url",
            f"http://127.0.0.1:{httpd.server_port}",
            "--batch",
            str(good),
            "--idempotency-key",
            "idem-ci-test-001",
        )
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        out = json.loads(proc.stdout)
        assert out["http_status"] == 202
        assert out["idempotency_key"] == "idem-ci-test-001"
        assert len(received) == 1
        assert received[0]["path"] == "/v1/observations:batch"
        assert received[0]["idem"] == "idem-ci-test-001"
        assert out["counts"] == {"accepted": 1, "duplicate": 0, "conflict": 0, "rejected": 0}

        # 202 with every record rejected: exit 1, status error, counts shown.
        rej = _run_daemon(
            bin_path,
            "upload-batch",
            "--url",
            f"http://127.0.0.1:{httpd.server_port}",
            "--batch",
            str(good),
            "--idempotency-key",
            "idem-ci-rejected",
        )
        assert rej.returncode == 1, (rej.stdout, rej.stderr)
        rej_out = json.loads(rej.stdout)
        assert rej_out["status"] == "error"
        assert rej_out["code"] == "RECORDS_REJECTED"
        assert rej_out["http_status"] == 202
        assert rej_out["counts"]["rejected"] == 1
        assert len(received) == 2
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=3.0)
