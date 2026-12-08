"""Stdlib-only F2 loopback emulators for BOINC, Folding@home Bastet, and Fleet.

Provides ephemeral ``127.0.0.1:0`` loopback servers (plus direct
``handle_connection`` / ``handle_request`` hooks for offline ``socketpair`` and
in-memory protocol verification) using Python 3.12+ standard library only.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse
import xml.etree.ElementTree as ET

from .loopback import (
    BOINC_FRAME_DELIMITER,
    WS_GUID,
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
)

BOINC_MUTATING_RPCS = frozenset(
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


# ----------------------------------------------------------------------- BOINC


class BoincLoopbackEmulator:
    """Ephemeral ``127.0.0.1:0`` BOINC GUI RPC TCP emulator (``0x03`` framed)."""

    def __init__(
        self,
        *,
        nonce: str = "0123456789abcdef",
        password: str = "",
        client_version: str = "8.2.1",
        os_name: str = "synthetic-os",
        ncpus: int = 8,
    ) -> None:
        self.nonce = nonce
        self.password = password
        self.client_version = client_version
        self.os_name = os_name
        self.ncpus = ncpus
        self._lock = threading.Lock()
        self.mutating_rpc_count = 0
        self.rpcs_seen: list[str] = []
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._port = 0

    @property
    def port(self) -> int:
        return self._port

    def start(self) -> int:
        if self._listener is not None:
            return self._port
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listener.settimeout(0.2)
        self._listener = listener
        self._port = listener.getsockname()[1]
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self._port

    def stop(self) -> None:
        self._stop_event.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _serve_loop(self) -> None:
        assert self._listener is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(
                target=self.handle_connection,
                args=(conn,),
                daemon=True,
            )
            worker.start()

    def _dispatch_rpc(self, raw_xml: str) -> bytes:
        try:
            root = ET.fromstring(raw_xml)
        except ET.ParseError:
            return b"<boinc_gui_rpc_reply><error>malformed_request</error></boinc_gui_rpc_reply>\x03"
        if root.tag != "boinc_gui_rpc_request" or len(root) == 0:
            return b"<boinc_gui_rpc_reply><error>invalid_request</error></boinc_gui_rpc_reply>\x03"

        op = root[0]
        tag = op.tag
        with self._lock:
            self.rpcs_seen.append(tag)

        if tag in BOINC_MUTATING_RPCS:
            with self._lock:
                self.mutating_rpc_count += 1
            return b"<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03"

        if tag == "auth1":
            body = f"<boinc_gui_rpc_reply><nonce>{self.nonce}</nonce></boinc_gui_rpc_reply>"
            return body.encode("utf-8") + BOINC_FRAME_DELIMITER

        if tag == "auth2":
            provided = (op.findtext("nonce_hash") or "").strip()
            expected = hashlib.md5(
                (self.nonce + self.password).encode("utf-8")
            ).hexdigest()
            if self.password:
                ok = provided == expected
            else:
                ok = bool(provided)
            reply = "<authorized/>" if ok else "<unauthorized/>"
            return f"<boinc_gui_rpc_reply>{reply}</boinc_gui_rpc_reply>".encode("utf-8") + BOINC_FRAME_DELIMITER

        if tag == "get_state":
            body = (
                "<boinc_gui_rpc_reply><client_state>"
                f"<client_version>{self.client_version}</client_version>"
                f"<host_info><os_name>{self.os_name}</os_name><p_ncpus>{self.ncpus}</p_ncpus></host_info>"
                "</client_state></boinc_gui_rpc_reply>"
            )
            return body.encode("utf-8") + BOINC_FRAME_DELIMITER

        if tag == "get_host_info":
            body = (
                "<boinc_gui_rpc_reply><host_info>"
                f"<os_name>{self.os_name}</os_name>"
                f"<p_ncpus>{self.ncpus}</p_ncpus>"
                "<m_nbytes>17179869184</m_nbytes>"
                "</host_info></boinc_gui_rpc_reply>"
            )
            return body.encode("utf-8") + BOINC_FRAME_DELIMITER

        if tag == "get_cc_status":
            body = (
                "<boinc_gui_rpc_reply><cc_status>"
                "<task_mode>2</task_mode><gpu_mode>2</gpu_mode><network_status>0</network_status>"
                "</cc_status></boinc_gui_rpc_reply>"
            )
            return body.encode("utf-8") + BOINC_FRAME_DELIMITER

        if tag == "get_disk_usage":
            body = (
                "<boinc_gui_rpc_reply><disk_usage_summary>"
                "<d_total>1099511627776</d_total><d_free>549755813888</d_free>"
                "</disk_usage_summary></boinc_gui_rpc_reply>"
            )
            return body.encode("utf-8") + BOINC_FRAME_DELIMITER

        with self._lock:
            self.mutating_rpc_count += 1
        return b"<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03"

    def handle_connection(self, conn: socket.socket) -> None:
        """Serve one BOINC GUI RPC stream until EOF or stop."""
        buf = bytearray()
        conn.settimeout(2.0)
        try:
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                while True:
                    idx = buf.find(BOINC_FRAME_DELIMITER)
                    if idx == -1:
                        break
                    raw_xml = bytes(buf[:idx]).decode("utf-8", errors="replace")
                    del buf[: idx + 1]
                    conn.sendall(self._dispatch_rpc(raw_xml))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def __enter__(self) -> BoincLoopbackEmulator:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()


# ------------------------------------------------------------------ Folding@home


def _default_bastet_snapshot() -> dict[str, Any]:
    return {
        "info": {
            "version": "8.5.7",
            "connected": True,
            "paused": False,
            "cpus": 8,
        },
        "gpus": {},
        "groups": {},
        "config": {},
        "units": [{"state": "running"}],
    }


def _encode_server_ws_frame(opcode: int, payload: bytes) -> bytes:
    """Encode an unmasked server->client RFC 6455 WebSocket frame."""
    length = len(payload)
    if length < 126:
        header = bytes([0x80 | opcode, length])
    elif length < 65536:
        header = bytes([0x80 | opcode, 126]) + struct.pack("!H", length)
    else:
        header = bytes([0x80 | opcode, 127]) + struct.pack("!Q", length)
    return header + payload


class FahBastetLoopbackEmulator:
    """Ephemeral ``127.0.0.1:0`` Folding@home Bastet RFC 6455 WebSocket emulator."""

    def __init__(
        self,
        *,
        snapshot: Mapping[str, Any] | None = None,
        reject_origin: bool = False,
        send_ping: bool = True,
    ) -> None:
        self.snapshot = dict(snapshot) if snapshot is not None else _default_bastet_snapshot()
        self.reject_origin = reject_origin
        self.send_ping = send_ping
        self._lock = threading.Lock()
        self.client_command_frame_count = 0
        self.pongs_received = 0
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._port = 0

    @property
    def port(self) -> int:
        return self._port

    def start(self) -> int:
        if self._listener is not None:
            return self._port
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listener.settimeout(0.2)
        self._listener = listener
        self._port = listener.getsockname()[1]
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self._port

    def stop(self) -> None:
        self._stop_event.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _serve_loop(self) -> None:
        assert self._listener is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(
                target=self.handle_connection,
                args=(conn,),
                daemon=True,
            )
            worker.start()

    @staticmethod
    def _read_exact(conn: socket.socket, buf: bytearray, n: int) -> bytes:
        while len(buf) < n:
            chunk = conn.recv(max(4096, n - len(buf)))
            if not chunk:
                raise EOFError("client closed connection")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    def _read_client_ws_frame(self, conn: socket.socket, buf: bytearray) -> tuple[int, bytes]:
        b0, b1 = self._read_exact(conn, buf, 2)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(conn, buf, 2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(conn, buf, 8))
        mask_key = self._read_exact(conn, buf, 4) if masked else b""
        payload = self._read_exact(conn, buf, length) if length else b""
        if masked:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def handle_connection(self, conn: socket.socket) -> None:
        """Serve one Bastet RFC 6455 handshake + snapshot exchange."""
        buf = bytearray()
        conn.settimeout(3.0)
        try:
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
                if len(buf) > 16384:
                    return

            idx = buf.find(b"\r\n\r\n")
            raw_req = bytes(buf[:idx]).decode("latin-1")
            del buf[: idx + 4]
            lines = raw_req.split("\r\n")
            req_line = lines[0].split(" ", 2)
            path = req_line[1] if len(req_line) > 1 else ""
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if self.reject_origin:
                conn.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                return

            if path != "/api/websocket":
                conn.sendall(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                return

            ws_key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(
                hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "\r\n"
            ).encode("ascii")
            conn.sendall(handshake)

            if self.send_ping:
                conn.sendall(_encode_server_ws_frame(WS_OPCODE_PING, b"uad-ping"))
                while True:
                    opcode, _ = self._read_client_ws_frame(conn, buf)
                    if opcode == WS_OPCODE_PONG:
                        with self._lock:
                            self.pongs_received += 1
                        break
                    if opcode in {WS_OPCODE_TEXT, WS_OPCODE_BINARY}:
                        with self._lock:
                            self.client_command_frame_count += 1
                    elif opcode == WS_OPCODE_CLOSE:
                        conn.sendall(_encode_server_ws_frame(WS_OPCODE_CLOSE, b""))
                        return

            payload = json.dumps(self.snapshot, separators=(",", ":")).encode("utf-8")
            conn.sendall(_encode_server_ws_frame(WS_OPCODE_TEXT, payload))

            while True:
                try:
                    opcode, _ = self._read_client_ws_frame(conn, buf)
                except (EOFError, TimeoutError, OSError):
                    break
                if opcode in {WS_OPCODE_TEXT, WS_OPCODE_BINARY}:
                    with self._lock:
                        self.client_command_frame_count += 1
                elif opcode == WS_OPCODE_PONG:
                    with self._lock:
                        self.pongs_received += 1
                elif opcode == WS_OPCODE_CLOSE:
                    try:
                        conn.sendall(_encode_server_ws_frame(WS_OPCODE_CLOSE, b""))
                    except OSError:
                        pass
                    break
        except (EOFError, TimeoutError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def __enter__(self) -> FahBastetLoopbackEmulator:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()


# ----------------------------------------------------------------------- Fleet


class FleetLoopbackEmulator:
    """Ephemeral ``127.0.0.1:0`` TLS 1.3 Fleet API emulator (plus offline HTTP mode)."""

    def __init__(
        self,
        *,
        tenant_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        org_id: str = "org-synthetic-alpha",
        expected_token: str = "synthetic-test-bearer-token-placeholder",
        fleet_version: str = "4.62.0",
        edition: str = "free",
        server_hostname: str = "fleet.synthetic.uad.invalid",
        redirect_paths: frozenset[str] | set[str] = frozenset(),
        rate_limit_once_paths: frozenset[str] | set[str] = frozenset(),
    ) -> None:
        self.tenant_id = tenant_id
        self.org_id = org_id
        self.expected_token = expected_token
        self.fleet_version = fleet_version
        self.edition = edition
        self.server_hostname = server_hostname
        self.redirect_paths = set(redirect_paths)
        self._rate_limit_pending = set(rate_limit_once_paths)

        self._lock = threading.Lock()
        self.requests_received: list[str] = []

        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.cert_pem_path: str = ""
        self.key_pem_path: str = ""
        self.leaf_sha256: str = ""
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port = 0

        self._hosts: list[dict[str, Any]] = [
            {
                "id": 1,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "platform": "ubuntu",
                "platform_like": "debian",
                "os_version": "Ubuntu 24.04.1 LTS",
                "osquery_version": "5.14.1",
                "build": "",
                "code_name": "noble",
                "status": "online",
                "seen_time": "2026-01-01T00:00:00Z",
                "detail_updated_at": "2026-01-01T00:00:00Z",
                "team_id": None,
                "team_name": None,
                "hardware_serial": "SYNTH-SERIAL-REDACTED-001",
            },
            {
                "id": 2,
                "uuid": "22222222-2222-4222-8222-222222222222",
                "platform": "darwin",
                "platform_like": "darwin",
                "os_version": "macOS 15.1",
                "osquery_version": "5.14.1",
                "build": "24B83",
                "code_name": "Sequoia",
                "status": "online",
                "seen_time": "2026-01-01T00:00:00Z",
                "detail_updated_at": "2026-01-01T00:00:00Z",
                "team_id": None,
                "team_name": None,
            },
            {
                "id": 3,
                "uuid": "33333333-3333-4333-8333-333333333333",
                "platform": "windows",
                "platform_like": "windows",
                "os_version": "Windows 11 Pro 24H2",
                "osquery_version": "5.14.1",
                "build": "26100",
                "code_name": "",
                "status": "offline",
                "seen_time": "2026-01-01T00:00:00Z",
                "detail_updated_at": "2026-01-01T00:00:00Z",
                "team_id": None,
                "team_name": None,
            },
        ]
        self._software_titles: list[dict[str, Any]] = [
            {
                "id": 10,
                "name": "Example Synthetic Browser",
                "source": "apps",
                "browser": "chromium",
                "versions_count": 1,
            },
            {
                "id": 11,
                "name": "Example Synthetic Runtime",
                "source": "deb_packages",
                "browser": "",
                "versions_count": 2,
            },
        ]

    @property
    def port(self) -> int:
        return self._port

    def _generate_ephemeral_cert(self) -> None:
        if shutil.which("openssl") is None:
            raise RuntimeError("openssl CLI not available for TLS emulator")
        self._tmpdir = tempfile.TemporaryDirectory(prefix="uad-fleet-emu-")
        d = Path(self._tmpdir.name)
        cert_path = d / "server.pem"
        key_path = d / "server.key"
        res = subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "7",
                "-subj",
                f"/CN={self.server_hostname}",
                "-addext",
                f"subjectAltName=DNS:{self.server_hostname},IP:127.0.0.1",
                "-nodes",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"openssl failed: {res.stderr[-300:]}")
        self.cert_pem_path = str(cert_path)
        self.key_pem_path = str(key_path)
        der = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="utf-8"))
        self.leaf_sha256 = hashlib.sha256(der).hexdigest()

    def handle_request(
        self,
        method: str,
        url_or_path: str,
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Process one Fleet REST request and return ``(status, headers, body)``."""
        parsed = urlparse(url_or_path)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query)
        upper_method = method.strip().upper()

        with self._lock:
            key = f"{upper_method} {path}" + (f"?{parsed.query}" if parsed.query else "")
            self.requests_received.append(key)

        if upper_method != "GET":
            return 405, {}, {"message": "method not allowed"}

        auth_header = ""
        for k, v in headers.items():
            if k.lower() == "authorization":
                auth_header = v
                break
        if self.expected_token and auth_header != f"Bearer {self.expected_token}":
            return 401, {}, {"message": "Authentication failed"}

        if path in self.redirect_paths:
            return (
                302,
                {"Location": f"https://{self.server_hostname}/redirected"},
                {"message": "redirect"},
            )

        with self._lock:
            if path in self._rate_limit_pending:
                self._rate_limit_pending.remove(path)
                return 429, {"Retry-After": "0"}, {"message": "rate limit exceeded"}

        if path == "/api/v1/fleet/version":
            return (
                200,
                {},
                {
                    "version": self.fleet_version,
                    "revision": "0105dc68e6d702a911db54f99206d0dfff8f0d3f",
                    "edition": self.edition,
                },
            )

        if path == "/api/v1/fleet/me":
            return (
                200,
                {},
                {
                    "tenant_id": self.tenant_id,
                    "org_id": self.org_id,
                    "user": {
                        "id": 101,
                        "name": "synthetic-observer",
                        "api_only": True,
                        "global_role": "observer",
                        "teams": [],
                    },
                },
            )

        if path == "/api/v1/fleet/hosts":
            per_page = int(qs.get("per_page", ["2"])[0])
            after = qs.get("after", [None])[0]
            if after is not None and after.startswith("page:"):
                page = int(after.split(":", 1)[1])
            else:
                page = int(qs.get("page", ["0"])[0])
            start = page * per_page
            end = start + per_page
            slice_hosts = self._hosts[start:end]
            has_next = end < len(self._hosts)
            meta: dict[str, Any] = {"has_next_results": has_next}
            if has_next:
                meta["next_cursor"] = f"page:{page + 1}"
            return 200, {}, {"hosts": slice_hosts, "meta": meta}

        if path == "/api/v1/fleet/software/titles":
            per_page = int(qs.get("per_page", ["50"])[0])
            page = int(qs.get("page", ["0"])[0])
            start = page * per_page
            end = start + per_page
            slice_titles = self._software_titles[start:end]
            has_next = end < len(self._software_titles)
            return (
                200,
                {},
                {
                    "software_titles": slice_titles,
                    "meta": {"has_next_results": has_next},
                },
            )

        return 404, {}, {"message": f"unknown route {path}"}

    def as_http_invoker(self):
        """Return an offline ``http_invoker`` callable for ``LoopbackFleetRestTransport``."""
        def _invoke(
            method: str,
            url: str,
            headers: Mapping[str, str],
            timeout: float,
        ) -> Mapping[str, Any]:
            del timeout
            status, resp_headers, body = self.handle_request(method, url, headers)
            return {
                "status": status,
                "headers": {k.lower(): v for k, v in resp_headers.items()},
                "body": body,
            }

        return _invoke

    def start(self) -> int:
        if self._httpd is not None:
            return self._port
        self._generate_ephemeral_cert()
        emulator = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                status, resp_headers, body = emulator.handle_request(
                    "GET",
                    self.path,
                    dict(self.headers.items()),
                )
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                for hk, hv in resp_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                del format, args

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=self.cert_pem_path, keyfile=self.key_pem_path)

        class _Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True

            def finish_request(self, request: Any, client_address: Any) -> None:
                try:
                    tls_sock = ctx.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
                try:
                    self.RequestHandlerClass(tls_sock, client_address, self)
                finally:
                    try:
                        tls_sock.close()
                    except OSError:
                        pass

        httpd = _Server(("127.0.0.1", 0), _Handler)

        self._httpd = httpd
        self._port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        return self._port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    def __enter__(self) -> FleetLoopbackEmulator:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()
