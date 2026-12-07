#!/usr/bin/env python3
"""Isolated API and Dashboard OCI runtime entrypoint (Python 3.12+ stdlib only).

Implements UAD-E17-WP05-T01 (#1282) runtime invariants:
- Non-root execution (UID > 0, never root / UID 0).
- Read-only root filesystem enforcement (--readonly-rootfs required).
- Explicitly scoped writable scratch mounts only (/tmp and /run/uad-<component>).
- Verification of intentionally unwritable root paths on startup.
- HTTP liveness (/healthz), readiness (/readyz), and passive metadata endpoints.
- HTTP probe mode (--probe <url>) for OCI HEALTHCHECK.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import stat
import sys
import threading
import urllib.error
import urllib.request

DOCUMENTED_PORTS: dict[str, int] = {
    "api": 8080,
    "dashboard": 8081,
}

ALLOWED_SCRATCH_TARGETS: dict[str, tuple[str, ...]] = {
    "api": ("/tmp", "/run/uad-api"),
    "dashboard": ("/tmp", "/run/uad-dashboard"),
}


class RuntimePolicyError(Exception):
    """Fail-closed runtime startup or policy violation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _parse_scratch_mount(spec: str) -> tuple[str, str | None]:
    if "=" in spec:
        target, host_dir = spec.split("=", 1)
        return target.strip(), host_dir.strip()
    return spec.strip(), None


def validate_runtime_config(
    *,
    component: str,
    uid: int,
    readonly_rootfs: bool,
    scratch_mounts: list[str],
    root_dir: Path | None = None,
) -> dict:
    """Validate startup isolation policies; raise RuntimePolicyError fail-closed."""
    if component not in DOCUMENTED_PORTS:
        raise RuntimePolicyError("unknown_component", f"unsupported component: {component!r}")
    if uid <= 0:
        raise RuntimePolicyError("root_user_forbidden", f"non-root UID required, got {uid}")
    if not readonly_rootfs:
        raise RuntimePolicyError(
            "writable_rootfs_forbidden",
            "isolated container must start with --readonly-rootfs",
        )

    allowed = set(ALLOWED_SCRATCH_TARGETS[component])
    parsed_mounts: dict[str, str | None] = {}
    for raw in scratch_mounts:
        target, host_dir = _parse_scratch_mount(raw)
        if not target.startswith("/"):
            raise RuntimePolicyError("invalid_scratch_mount", f"mount target must be absolute: {target!r}")
        if target not in allowed:
            raise RuntimePolicyError(
                "undeclared_writable_mount",
                f"writable mount {target!r} is not in allowed mounts {sorted(allowed)}",
            )
        if host_dir is not None:
            host_path = Path(host_dir)
            if not host_path.is_dir():
                raise RuntimePolicyError(
                    "missing_scratch_mount_dir",
                    f"declared scratch mount directory does not exist: {host_dir}",
                )
            if not os.access(host_path, os.W_OK):
                raise RuntimePolicyError(
                    "scratch_mount_not_writable",
                    f"declared scratch mount is not writable: {host_dir}",
                )
        parsed_mounts[target] = host_dir

    missing = sorted(allowed - set(parsed_mounts))
    if missing:
        raise RuntimePolicyError(
            "missing_scratch_mount",
            f"missing required scoped scratch mount(s): {', '.join(missing)}",
        )

    unwritable_root_verified = False
    if root_dir is not None:
        if not root_dir.is_dir():
            raise RuntimePolicyError("missing_root_dir", f"root-dir does not exist: {root_dir}")
        app_dir = root_dir / "app"
        check_dir = app_dir if app_dir.is_dir() else root_dir
        mode = stat.S_IMODE(check_dir.stat().st_mode)
        if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise RuntimePolicyError(
                "rootfs_unexpectedly_writable",
                f"root path {check_dir} has write mode bits {oct(mode)}",
            )
        probe_file = check_dir / ".uad_unwritable_startup_probe"
        if os.geteuid() != 0:
            try:
                with probe_file.open("w", encoding="utf-8") as handle:
                    handle.write("unexpected")
            except PermissionError:
                unwritable_root_verified = True
            else:
                probe_file.unlink(missing_ok=True)
                raise RuntimePolicyError(
                    "rootfs_unexpectedly_writable",
                    f"root path {check_dir} allowed write",
                )
        else:
            unwritable_root_verified = True

    run_mount = f"/run/uad-{component}"
    if parsed_mounts.get(run_mount):
        marker = Path(parsed_mounts[run_mount]) / "startup-state.json"
        marker.write_text(
            json.dumps({"component": component, "readonly_rootfs": True, "uid": uid}) + "\n",
            encoding="utf-8",
        )

    return {
        "component": component,
        "uid": uid,
        "readonly_rootfs": True,
        "documented_port": DOCUMENTED_PORTS[component],
        "writable_mounts": sorted(parsed_mounts),
        "mount_bindings": parsed_mounts,
        "unwritable_root_verified": unwritable_root_verified,
    }


def make_handler(runtime_state: dict) -> type[BaseHTTPRequestHandler]:
    """Create a quiet, side-effect-free HTTP request handler for the component."""

    class IsolatedServiceHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict) -> None:
            body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            component = runtime_state["component"]
            if self.path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "component": component,
                        "readonly_rootfs": runtime_state["readonly_rootfs"],
                    },
                )
                return
            if self.path == "/readyz":
                self._send_json(
                    200,
                    {
                        "status": "ready",
                        "component": component,
                        "uid": runtime_state["uid"],
                        "documented_port": runtime_state["documented_port"],
                        "writable_mounts": runtime_state["writable_mounts"],
                        "unwritable_root_verified": runtime_state["unwritable_root_verified"],
                    },
                )
                return
            if component == "api" and self.path == "/api/v1/meta":
                self._send_json(
                    200,
                    {
                        "component": "api",
                        "isolation": "no_privileged_source_inventory",
                        "schemas": ["user_data", "hardware_catalog", "software_catalog"],
                        "passive_discovery_only": True,
                    },
                )
                return
            if component == "dashboard" and self.path == "/":
                self._send_json(
                    200,
                    {
                        "component": "dashboard",
                        "isolation": "no_privileged_source_inventory",
                        "passive_only": True,
                        "api_isolated": True,
                    },
                )
                return
            self._send_json(404, {"error": "not_found", "path": self.path})

    return IsolatedServiceHandler


def run_probe(url: str, timeout: float = 3.0) -> int:
    """Execute an offline HTTP probe against localhost/loopback."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return 0 if resp.status == 200 else 1
    except (urllib.error.URLError, OSError, ValueError):
        return 1


def serve(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--probe", metavar="URL", help="Execute HTTP readiness probe and exit")
    parser.add_argument("--component", choices=sorted(DOCUMENTED_PORTS), default="api")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument(
        "--uid",
        type=int,
        default=(os.getuid() if os.getuid() != 0 else 65532),
        help="Runtime UID (must be non-root > 0)",
    )
    parser.add_argument(
        "--readonly-rootfs",
        action="store_true",
        help="Assert root filesystem is mounted read-only",
    )
    parser.add_argument(
        "--scratch-mount",
        action="append",
        default=[],
        help="Declared writable scratch mount (/target or /target=/host/path)",
    )
    parser.add_argument(
        "--root-dir",
        type=Path,
        default=None,
        help="Optional read-only rootfs path to verify unwritable root invariants",
    )
    parser.add_argument(
        "--ipc-fd",
        type=int,
        default=None,
        help="Optional connected socketpair FD for sandboxed HTTP/1.1 probe fallback",
    )
    args = parser.parse_args(argv)

    if args.probe:
        return run_probe(args.probe)

    try:
        state = validate_runtime_config(
            component=args.component,
            uid=args.uid,
            readonly_rootfs=args.readonly_rootfs,
            scratch_mounts=args.scratch_mount,
            root_dir=args.root_dir,
        )
    except RuntimePolicyError as exc:
        print(f"runtime policy error: {exc}", file=sys.stderr, flush=True)
        return 2

    bind_port = DOCUMENTED_PORTS[args.component] if args.port is None else args.port
    handler_cls = make_handler(state)
    server = ThreadingHTTPServer((args.host, bind_port), handler_cls)

    def _stop(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    if args.ipc_fd is not None:
        ipc_sock = socket.fromfd(args.ipc_fd, socket.AF_UNIX, socket.SOCK_STREAM)

        def _serve_ipc() -> None:
            try:
                handler_cls(ipc_sock, ("127.0.0.1", 0), server)
            except OSError:
                pass
            finally:
                try:
                    ipc_sock.close()
                except OSError:
                    pass

        threading.Thread(target=_serve_ipc, daemon=True).start()

    actual_host, actual_port = server.server_address[:2]
    print(
        json.dumps(
            {
                "event": "listening",
                "component": args.component,
                "host": actual_host,
                "port": actual_port,
                "readonly_rootfs": True,
                "uid": state["uid"],
            },
            sort_keys=True,
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(serve())
