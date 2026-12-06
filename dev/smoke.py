#!/usr/bin/env python3
"""Seeded smoke application for the disposable dev stack (UAD-E17-WP01-T01, #1278).

Python 3.12+ standard library only. Serves a synthetic API and dashboard and
exposes a `smoke` command that verifies both plus the seeded observations.
Everything is synthetic and passive-only: no real device data, no workload
starts, no database credentials beyond loopback environment values.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.request import urlopen

SEEDED_OBSERVATIONS = [
    {
        "source": "boinc",
        "device_uuid": "15941709-aeca-49bd-bad5-7bda6f21a620",
        "raw_value": {"p_ncpus": 8, "workload_started": False},
    },
    {
        "source": "foldingathome",
        "device_uuid": "15941709-aeca-49bd-bad5-7bda6f21a620",
        "raw_value": {"cpus": 8, "slot": "01", "workload_started": False},
    },
]


def _env(name, default):
    return os.environ.get(name, default)


def _send_json(handler, payload, status=200):
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _fetch_json(url):
    with urlopen(url, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


class ApiHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            _send_json(
                self,
                {
                    "status": "ok",
                    "service": "api",
                    "env": _env("UAD_ENV", "synthetic-alpha-1a"),
                    "discovery_mode": _env("UAD_DISCOVERY_MODE", "passive-only"),
                    "allow_workload_start": _env("UAD_ALLOW_WORKLOAD_START", "false"),
                },
            )
        elif self.path == "/observations":
            _send_json(self, {"observations": SEEDED_OBSERVATIONS})
        elif self.path == "/seeded-count":
            _send_json(self, {"count": len(SEEDED_OBSERVATIONS)})
        else:
            _send_json(self, {"error": "not_found"}, status=404)

    def log_message(self, format, *args):
        pass


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/health"):
            api_url = _env("UAD_API_URL", "http://api:8080")
            try:
                api_health = _fetch_json(api_url + "/health")
                seeded = _fetch_json(api_url + "/seeded-count")
                payload = {
                    "status": "ok",
                    "service": "dashboard",
                    "env": _env("UAD_ENV", "synthetic-alpha-1a"),
                    "api": api_health,
                    "seeded_observations": seeded["count"],
                }
                _send_json(self, payload)
            except (URLError, KeyError, ValueError) as error:
                _send_json(self, {"status": "degraded", "service": "dashboard",
                                  "api_error": str(error)}, status=503)
        else:
            _send_json(self, {"error": "not_found"}, status=404)

    def log_message(self, format, *args):
        pass


def serve(handler_class, port):
    server = ThreadingHTTPServer(("0.0.0.0", port), handler_class)
    server.serve_forever()


def run_smoke(api_url, dashboard_url):
    checks = {}
    api_health = _fetch_json(api_url + "/health")
    checks["api"] = api_health["status"] == "ok"
    checks["api_passive"] = api_health.get("allow_workload_start") == "false"
    observations = _fetch_json(api_url + "/observations")["observations"]
    checks["seeded"] = len(observations) == len(SEEDED_OBSERVATIONS)
    dashboard = _fetch_json(dashboard_url + "/")
    checks["dashboard"] = dashboard.get("status") in ("ok", "degraded")
    checks["dashboard_seeded"] = dashboard.get("seeded_observations") == len(SEEDED_OBSERVATIONS)
    report = {"checks": checks, "api": api_health, "observations": len(observations)}
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if all(checks.values()) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    api = sub.add_parser("serve-api")
    api.add_argument("--port", type=int, default=8080)
    dashboard = sub.add_parser("serve-dashboard")
    dashboard.add_argument("--port", type=int, default=8081)
    dashboard.add_argument("--api-url", default="http://api:8080")
    smoke = sub.add_parser("smoke")
    smoke.add_argument("--api-url", default="http://127.0.0.1:18080")
    smoke.add_argument("--dashboard-url", default="http://127.0.0.1:18081")
    args = parser.parse_args(argv)
    if args.command == "serve-api":
        serve(ApiHandler, args.port)
    elif args.command == "serve-dashboard":
        serve(DashboardHandler, args.port)
    elif args.command == "smoke":
        return run_smoke(args.api_url, args.dashboard_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
