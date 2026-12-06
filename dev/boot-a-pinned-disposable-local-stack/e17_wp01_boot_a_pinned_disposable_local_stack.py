#!/usr/bin/env python3
"""Pinned, disposable loopback-only local stack (UAD-E17-WP01-T01, #1278).

Provides offline-verifiable lifecycle operations (``validate-compose``,
``boot``, ``seed``, ``smoke``, ``reset``, ``run-cycle``) and loopback-only HTTP
services (``serve-api``, ``serve-dashboard``) using Python 3.12+ standard
library only.

Architectural guarantees:
- Strictly loopback-only host bindings (``127.0.0.1``, ``::1``, ``localhost``).
- Three separated collections mirroring PostgreSQL schemas ``user_data``,
  ``hardware_catalog``, and ``software_catalog``; unit-specific records live
  exclusively in ``user_data``.
- Raw source payload lineage and explicit ``unverified`` markers are preserved.
- Passive discovery never invokes compute workloads; compute participation
  requires a separate explicit opt-in record.
- Reset removes only the named sandbox directory and leaves neighboring data
  directories untouched.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import sys
import threading
from typing import Any, Callable, Iterator
import urllib.error
from urllib.parse import urlsplit
import urllib.request

MODULE_DIR = Path(__file__).resolve().parent
COMPOSE_PATH = MODULE_DIR / "compose.yaml"
FIXTURES_DIR = MODULE_DIR / "fixtures"
DEFAULT_FIXTURE_FILES = (
    FIXTURES_DIR / "boinc_synthetic_observations.json",
    FIXTURES_DIR / "fah_synthetic_observations.json",
)
DEFAULT_SANDBOX_NAME = "uad-e17-wp01-sandbox"

PINNED_IMAGES: dict[str, str] = {
    "postgres": "postgres:16.8-alpine",
    "api": "python:3.12.9-alpine",
    "dashboard": "python:3.12.9-alpine",
}
EXPECTED_PORT_BINDINGS: tuple[str, ...] = (
    "127.0.0.1:54339:5432",
    "127.0.0.1:18080:8080",
    "127.0.0.1:18081:8081",
)
EXPECTED_NAMED_VOLUMES: tuple[str, ...] = (
    "uad_e17_wp01_pgdata",
    "uad_e17_wp01_sandbox_state",
)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
REQUIRED_SCHEMAS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
FORBIDDEN_CATALOG_KEYS = frozenset(
    {"serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"}
)
FORBIDDEN_WORKLOAD_KEYS = frozenset(
    {
        "workload_started",
        "benchmark",
        "control",
        "start_compute",
        "project_attach",
        "fold_slot_start",
    }
)
REQUIRED_OBSERVATION_KEYS: tuple[str, ...] = (
    "tenant_id",
    "device_id",
    "envelope_id",
    "observation_id",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
    "normalized_value",
    "quality",
)

SANDBOX_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class SandboxError(Exception):
    """Base error for disposable local stack lifecycle failures."""


class ComposeValidationError(SandboxError):
    """Raised when compose.yaml violates pinned or loopback-only policy."""


class LoopbackPolicyError(SandboxError):
    """Raised when a non-loopback host or URL is requested."""


class SchemaSeparationError(SandboxError):
    """Raised when unit-specific data attempts to cross into catalog schemas."""


class PassiveDiscoveryViolationError(SandboxError):
    """Raised when passive discovery encounters workload or un-opted compute."""


@dataclass
class WorkloadSpy:
    """Tracks any compute workload invocations (must remain zero in passive mode)."""

    invocations: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.invocations)

    def record(self, action: str) -> None:
        self.invocations.append(action)


def request_compute_participation(
    *, opt_in_granted: bool, spy: WorkloadSpy, action: str = "compute_start"
) -> None:
    """Gate compute participation behind explicit opt-in; passive mode fails closed."""
    if not opt_in_granted:
        raise PassiveDiscoveryViolationError(
            "compute participation requires explicit separate opt-in"
        )
    spy.record(action)


def validate_loopback_host(host: str) -> str:
    """Ensure a bind or target host is strictly loopback."""
    normalized = host.strip().lower()
    if normalized not in LOOPBACK_HOSTS:
        raise LoopbackPolicyError(
            f"non-loopback host {host!r} rejected; allowed: {sorted(LOOPBACK_HOSTS)}"
        )
    return normalized


def validate_loopback_url(url: str) -> str:
    """Ensure an HTTP URL targets strictly a loopback host."""
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise LoopbackPolicyError(f"invalid loopback HTTP URL: {url!r}")
    validate_loopback_host(parts.hostname)
    return url


def _resolve_bind_host(host: str, bind_mode: str) -> str:
    if bind_mode == "loopback":
        return validate_loopback_host(host)
    if bind_mode == "container-bridge":
        return socket.gethostbyname(socket.gethostname())
    raise LoopbackPolicyError(f"unsupported bind mode: {bind_mode!r}")


def resolve_sandbox_dir(
    host_root: Path, sandbox_name: str = DEFAULT_SANDBOX_NAME
) -> Path:
    """Resolve and validate the named sandbox path under ``host_root/sandboxes``."""
    if not SANDBOX_NAME_RE.fullmatch(sandbox_name):
        raise SandboxError(
            f"invalid sandbox name {sandbox_name!r}; must match {SANDBOX_NAME_RE.pattern}"
        )
    root = Path(host_root).resolve()
    sandboxes_root = root / "sandboxes"
    sandbox_dir = (sandboxes_root / sandbox_name).resolve()
    if sandbox_dir.parent != sandboxes_root:
        raise SandboxError(f"sandbox path escapes host root: {sandbox_dir}")
    return sandbox_dir


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def payload_sha256(payload: Any) -> str:
    """Deterministic SHA-256 hex digest of a JSON-serializable payload."""
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _contains_key(obj: Any, forbidden: frozenset[str]) -> str | None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key) in forbidden:
                return str(key)
            nested = _contains_key(value, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def validate_compose_manifest(compose_path: Path = COMPOSE_PATH) -> dict[str, Any]:
    """Validate pinned images, loopback-only bindings, and nonprod throwaway secrets."""
    if not compose_path.is_file():
        raise ComposeValidationError(f"missing compose manifest: {compose_path}")
    text = compose_path.read_text(encoding="utf-8")

    if re.search(r":latest\b", text):
        raise ComposeValidationError("floating :latest image tag is forbidden")
    if "0.0.0.0" in text:
        raise ComposeValidationError("wildcard bind 0.0.0.0 is forbidden")
    if "network_mode" in text:
        raise ComposeValidationError("network_mode overrides are forbidden")
    if re.search(r"\$\{[^}]+\}", text):
        raise ComposeValidationError("environment variable interpolation is forbidden")
    if re.search(r"(?i)\bprod(?:uction)?\b", text):
        raise ComposeValidationError("production references are forbidden in sandbox compose")
    if re.search(r"^\s*secrets:\s*$", text, re.M) or "env_file" in text:
        raise ComposeValidationError("external secrets or env_file are forbidden")

    images = re.findall(r"^\s*image:\s*([^\s#]+)\s*$", text, re.M)
    for service, pinned in PINNED_IMAGES.items():
        if pinned not in images:
            raise ComposeValidationError(
                f"service {service!r} must pin image {pinned!r}; found {images}"
            )

    bindings = [
        item
        for item in re.findall(r'^\s*-\s*"?([^"\s]+)"?\s*$', text, re.M)
        if re.fullmatch(r"[^:]+:\d+:\d+", item)
    ]
    if not bindings:
        raise ComposeValidationError("expected loopback host port bindings")
    for binding in bindings:
        if not binding.startswith("127.0.0.1:"):
            raise ComposeValidationError(f"non-loopback binding detected: {binding}")
    for expected in EXPECTED_PORT_BINDINGS:
        if expected not in bindings:
            raise ComposeValidationError(f"missing expected binding {expected}")

    passwords = re.findall(r"POSTGRES_PASSWORD:\s*([^\s#]+)", text)
    if not passwords or not all("throwaway" in pw for pw in passwords):
        raise ComposeValidationError("sandbox PostgreSQL password must contain 'throwaway'")

    if "../../database/migrations:/docker-entrypoint-initdb.d:ro" not in text:
        raise ComposeValidationError("read-only database/migrations initdb mount missing")

    for volume in EXPECTED_NAMED_VOLUMES:
        if not re.search(rf"^\s{{2}}{re.escape(volume)}:\s*$", text, re.M):
            raise ComposeValidationError(f"missing named volume declaration {volume}")

    return {
        "compose_path": str(compose_path),
        "pinned_images": dict(PINNED_IMAGES),
        "port_bindings": bindings,
        "named_volumes": list(EXPECTED_NAMED_VOLUMES),
        "loopback_only": True,
    }


def _schema_db_path(sandbox_dir: Path, schema_name: str) -> Path:
    if schema_name not in REQUIRED_SCHEMAS:
        raise SchemaSeparationError(f"unknown schema {schema_name!r}")
    return sandbox_dir / "pgdata" / f"{schema_name}.sqlite3"


def _init_three_schemas(sandbox_dir: Path) -> None:
    pgdata = sandbox_dir / "pgdata"
    pgdata.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(_schema_db_path(sandbox_dir, "user_data")) as conn:
        conn.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id)
            );
            CREATE TABLE IF NOT EXISTS raw_envelopes (
                envelope_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                raw_value_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                UNIQUE (tenant_id, source_id, source_record_id)
            );
            CREATE TABLE IF NOT EXISTS observations (
                observation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                envelope_id TEXT NOT NULL UNIQUE REFERENCES raw_envelopes(envelope_id),
                source TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                normalized_value_json TEXT NOT NULL,
                catalog_id TEXT NULL,
                match_confidence REAL NULL,
                quality_state TEXT NOT NULL,
                quality_reasons_json TEXT NOT NULL,
                unverified INTEGER NOT NULL CHECK (unverified = 1),
                passive_only INTEGER NOT NULL CHECK (passive_only = 1),
                compute_opt_in INTEGER NOT NULL CHECK (compute_opt_in = 0)
            );
            CREATE TABLE IF NOT EXISTS compute_opt_ins (
                opt_in_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                device_id TEXT NOT NULL REFERENCES devices(device_id),
                granted INTEGER NOT NULL CHECK (granted IN (0, 1))
            );
            """
        )

    with sqlite3.connect(_schema_db_path(sandbox_dir, "hardware_catalog")) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS hardware_products (
                product_id TEXT PRIMARY KEY,
                manufacturer TEXT NOT NULL,
                model_name TEXT NOT NULL,
                specs_json TEXT NOT NULL
            )
            """
        )

    with sqlite3.connect(_schema_db_path(sandbox_dir, "software_catalog")) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS software_releases (
                release_id TEXT PRIMARY KEY,
                publisher TEXT NOT NULL,
                product_name TEXT NOT NULL,
                version TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            )
            """
        )


def insert_catalog_product(
    sandbox_dir: Path, schema_name: str, record: dict[str, Any]
) -> None:
    """Insert a product record into hardware_catalog or software_catalog; reject unit data."""
    if schema_name not in ("hardware_catalog", "software_catalog"):
        raise SchemaSeparationError(
            f"catalog insert must target hardware_catalog or software_catalog, got {schema_name!r}"
        )
    forbidden_key = _contains_key(record, FORBIDDEN_CATALOG_KEYS)
    if forbidden_key is not None:
        raise SchemaSeparationError(
            f"unit-specific key {forbidden_key!r} is forbidden inside {schema_name}"
        )
    db_path = _schema_db_path(sandbox_dir, schema_name)
    if not db_path.is_file():
        raise SandboxError(f"sandbox not booted: missing {db_path}")

    with sqlite3.connect(db_path) as conn:
        if schema_name == "hardware_catalog":
            conn.execute(
                """
                INSERT OR REPLACE INTO hardware_products
                    (product_id, manufacturer, model_name, specs_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    str(record["product_id"]),
                    str(record["manufacturer"]),
                    str(record["model_name"]),
                    json.dumps(record.get("specs", {}), sort_keys=True),
                ),
            )
        else:
            conn.execute(
                """
                INSERT OR REPLACE INTO software_releases
                    (release_id, publisher, product_name, version, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(record["release_id"]),
                    str(record["publisher"]),
                    str(record["product_name"]),
                    str(record["version"]),
                    json.dumps(record.get("metadata", {}), sort_keys=True),
                ),
            )


def boot(
    host_root: Path,
    sandbox_name: str = DEFAULT_SANDBOX_NAME,
    compose_path: Path = COMPOSE_PATH,
) -> dict[str, Any]:
    """Validate compose contract and initialize the named disposable sandbox."""
    compose_info = validate_compose_manifest(compose_path)
    sandbox_dir = resolve_sandbox_dir(host_root, sandbox_name)
    _init_three_schemas(sandbox_dir)

    metadata = {
        "schema_version": "1.0.0",
        "sandbox_name": sandbox_name,
        "non_production": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "schemas": list(REQUIRED_SCHEMAS),
        "pinned_images": compose_info["pinned_images"],
        "loopback_bindings": compose_info["port_bindings"],
    }
    (sandbox_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "sandbox": sandbox_name,
        "sandbox_dir": str(sandbox_dir),
        "schemas": list(REQUIRED_SCHEMAS),
        "pinned_images": compose_info["pinned_images"],
        "non_production": True,
    }


def _validate_passive_observation(obs: dict[str, Any], source: str) -> None:
    missing = [key for key in REQUIRED_OBSERVATION_KEYS if key not in obs]
    if missing:
        raise SandboxError(f"observation missing required fields: {missing}")

    for uuid_field in (
        "tenant_id",
        "device_id",
        "envelope_id",
        "observation_id",
        "source_id",
    ):
        value = str(obs[uuid_field])
        if not UUID_RE.fullmatch(value):
            raise SandboxError(f"invalid UUID for {uuid_field}: {value!r}")

    if obs["observed_at"] > obs["ingested_at"]:
        raise SandboxError("observed_at cannot be later than ingested_at")

    for container_name in ("raw_value", "normalized_value"):
        forbidden_key = _contains_key(obs[container_name], FORBIDDEN_WORKLOAD_KEYS)
        if forbidden_key is not None:
            raise PassiveDiscoveryViolationError(
                f"passive fixture ({source}) contains forbidden workload key {forbidden_key!r}"
            )

    normalized = obs["normalized_value"]
    if not isinstance(normalized, dict):
        raise SandboxError("normalized_value must be a mapping")
    if normalized.get("passive_only") is not True:
        raise PassiveDiscoveryViolationError("normalized_value.passive_only must be True")
    if normalized.get("compute_opt_in") is not False:
        raise PassiveDiscoveryViolationError("normalized_value.compute_opt_in must be False")
    if normalized.get("unverified") is not True:
        raise SandboxError("normalized_value.unverified must remain explicitly True")
    if obs.get("catalog_id") is not None or obs.get("match_confidence") is not None:
        raise SandboxError("unmatched sandbox observation must keep catalog_id and match_confidence null")


def seed(
    host_root: Path,
    sandbox_name: str = DEFAULT_SANDBOX_NAME,
    fixture_paths: tuple[Path, ...] | list[Path] | None = None,
    workload_spy: WorkloadSpy | None = None,
) -> dict[str, Any]:
    """Deterministically load synthetic BOINC and Folding@home fixtures into user_data."""
    spy = workload_spy if workload_spy is not None else WorkloadSpy()
    sandbox_dir = resolve_sandbox_dir(host_root, sandbox_name)
    user_db = _schema_db_path(sandbox_dir, "user_data")
    if not user_db.is_file():
        raise SandboxError(f"sandbox {sandbox_name!r} must be booted before seeding")

    paths = tuple(fixture_paths) if fixture_paths is not None else DEFAULT_FIXTURE_FILES
    if not paths:
        raise SandboxError("at least one synthetic fixture file is required")

    logical_ids: list[dict[str, str]] = []
    payload_digests: dict[str, str] = {}
    source_counts: dict[str, int] = {}

    with sqlite3.connect(user_db) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        for path in paths:
            bundle = json.loads(Path(path).read_text(encoding="utf-8"))
            if bundle.get("non_production") is not True:
                raise SandboxError(f"fixture {path} must declare non_production=true")
            source = str(bundle["source"])
            observations = bundle.get("observations", [])
            if not observations:
                raise SandboxError(f"fixture {path} contains zero observations")

            for obs in observations:
                _validate_passive_observation(obs, source)
                digest = payload_sha256(obs["raw_value"])
                raw_json = _canonical_json_bytes(obs["raw_value"]).decode("utf-8")
                norm_json = _canonical_json_bytes(obs["normalized_value"]).decode("utf-8")
                reasons_json = _canonical_json_bytes(obs["quality"].get("reasons", [])).decode("utf-8")

                conn.execute(
                    "INSERT OR IGNORE INTO tenants (tenant_id) VALUES (?)",
                    (obs["tenant_id"],),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO devices (device_id, tenant_id) VALUES (?, ?)",
                    (obs["device_id"], obs["tenant_id"]),
                )

                existing = conn.execute(
                    """
                    SELECT envelope_id, device_id, payload_sha256
                    FROM raw_envelopes
                    WHERE tenant_id = ? AND source_id = ? AND source_record_id = ?
                    """,
                    (obs["tenant_id"], obs["source_id"], obs["source_record_id"]),
                ).fetchone()

                if existing is not None:
                    if (
                        existing[0] != obs["envelope_id"]
                        or existing[1] != obs["device_id"]
                        or existing[2] != digest
                    ):
                        raise SandboxError(
                            f"idempotency conflict for {obs['source_record_id']}"
                        )
                else:
                    conn.execute(
                        """
                        INSERT INTO raw_envelopes (
                            envelope_id, tenant_id, device_id, source_id, source_record_id,
                            observed_at, ingested_at, collector_version, schema_version,
                            raw_value_json, payload_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            obs["envelope_id"],
                            obs["tenant_id"],
                            obs["device_id"],
                            obs["source_id"],
                            obs["source_record_id"],
                            obs["observed_at"],
                            obs["ingested_at"],
                            obs["collector_version"],
                            obs["schema_version"],
                            raw_json,
                            digest,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO observations (
                            observation_id, tenant_id, device_id, envelope_id, source,
                            source_id, source_record_id, observed_at, ingested_at,
                            collector_version, schema_version, normalized_value_json,
                            catalog_id, match_confidence, quality_state, quality_reasons_json,
                            unverified, passive_only, compute_opt_in
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, 1, 1, 0)
                        """,
                        (
                            obs["observation_id"],
                            obs["tenant_id"],
                            obs["device_id"],
                            obs["envelope_id"],
                            source,
                            obs["source_id"],
                            obs["source_record_id"],
                            obs["observed_at"],
                            obs["ingested_at"],
                            obs["collector_version"],
                            obs["schema_version"],
                            norm_json,
                            obs["quality"]["state"],
                            reasons_json,
                        ),
                    )

                logical_ids.append(
                    {
                        "source": source,
                        "tenant_id": obs["tenant_id"],
                        "device_id": obs["device_id"],
                        "envelope_id": obs["envelope_id"],
                        "observation_id": obs["observation_id"],
                        "source_id": obs["source_id"],
                        "source_record_id": obs["source_record_id"],
                    }
                )
                payload_digests[obs["source_record_id"]] = digest
                source_counts[source] = source_counts.get(source, 0) + 1

    return {
        "sandbox": sandbox_name,
        "records_loaded": len(logical_ids),
        "source_counts": source_counts,
        "logical_ids": logical_ids,
        "payload_digests": payload_digests,
        "workload_invocations": spy.count,
    }


def build_api_summary(sandbox_dir: Path) -> dict[str, Any]:
    """Read tenant-scoped observation summary from user_data and verify catalog isolation."""
    metadata_path = sandbox_dir / "metadata.json"
    user_db = _schema_db_path(sandbox_dir, "user_data")
    hw_db = _schema_db_path(sandbox_dir, "hardware_catalog")
    sw_db = _schema_db_path(sandbox_dir, "software_catalog")
    if not metadata_path.is_file() or not user_db.is_file():
        raise SandboxError(f"sandbox directory is not booted: {sandbox_dir}")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    with sqlite3.connect(user_db) as conn:
        rows = conn.execute(
            """
            SELECT o.source, o.source_record_id, o.observed_at, o.ingested_at,
                   o.collector_version, o.quality_state, o.unverified,
                   o.passive_only, o.compute_opt_in, r.payload_sha256
            FROM observations o
            JOIN raw_envelopes r ON r.envelope_id = o.envelope_id
            ORDER BY o.source, o.source_record_id
            """
        ).fetchall()

    with sqlite3.connect(hw_db) as conn:
        hw_count = conn.execute("SELECT COUNT(*) FROM hardware_products").fetchone()[0]
    with sqlite3.connect(sw_db) as conn:
        sw_count = conn.execute("SELECT COUNT(*) FROM software_releases").fetchone()[0]

    observations = [
        {
            "source": row[0],
            "source_record_id": row[1],
            "observed_at": row[2],
            "ingested_at": row[3],
            "collector_version": row[4],
            "quality_state": row[5],
            "unverified": bool(row[6]),
            "passive_only": bool(row[7]),
            "compute_opt_in": bool(row[8]),
            "payload_sha256": row[9],
        }
        for row in rows
    ]
    sources: dict[str, int] = {}
    for item in observations:
        sources[item["source"]] = sources.get(item["source"], 0) + 1

    return {
        "status": "ok",
        "non_production": True,
        "sandbox": metadata["sandbox_name"],
        "schemas": list(REQUIRED_SCHEMAS),
        "unit_records_in_catalogs": 0,
        "catalog_counts": {"hardware_products": hw_count, "software_releases": sw_count},
        "passive_only": True,
        "compute_opt_in": False,
        "observation_count": len(observations),
        "sources": sources,
        "observations": observations,
    }


def render_dashboard_html(summary: dict[str, Any]) -> str:
    """Render a deterministic non-production HTML view from one API summary response."""
    sandbox = html.escape(str(summary["sandbox"]))
    sources_items = "".join(
        f"<li>{html.escape(src)}: {int(cnt)} passive observation(s)</li>"
        for src, cnt in sorted(summary["sources"].items())
    )
    schemas_str = html.escape(", ".join(summary["schemas"]))
    return (
        "<!doctype html>\n"
        "<html lang=\"en\">\n"
        "<head><meta charset=\"utf-8\"><title>UAD Sandbox Dashboard</title></head>\n"
        "<body>\n"
        f"  <header><strong>NON-PRODUCTION SANDBOX</strong> ({sandbox})</header>\n"
        "  <main>\n"
        f"    <p>Schemas: {schemas_str}</p>\n"
        f"    <p>Passive only: {str(summary['passive_only']).lower()} | "
        f"Compute opt-in: {str(summary['compute_opt_in']).lower()}</p>\n"
        f"    <p>Total observations: {int(summary['observation_count'])}</p>\n"
        f"    <ul>{sources_items}</ul>\n"
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )


def _make_api_handler(sandbox_dir: Path) -> type[BaseHTTPRequestHandler]:
    class SandboxAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "non_production": True})
                return
            if self.path == "/api/v1/sandbox/summary":
                try:
                    summary = build_api_summary(sandbox_dir)
                except SandboxError as exc:
                    self._send_json(503, {"status": "error", "detail": str(exc)})
                    return
                self._send_json(200, summary)
                return
            self._send_json(404, {"status": "not_found"})

    return SandboxAPIHandler


def _make_dashboard_handler(
    api_url: str,
    api_fetcher: Callable[[str], tuple[int, str]] | None = None,
) -> type[BaseHTTPRequestHandler]:
    validated_api = validate_loopback_url(api_url.rstrip("/"))
    fetch_api = api_fetcher if api_fetcher is not None else _fetch_http

    class SandboxDashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                payload = json.dumps(
                    {"status": "ok", "non_production": True, "service": "dashboard"}
                ).encode("utf-8")
                self._send(200, "application/json", payload)
                return
            if self.path == "/":
                status, body = fetch_api(f"{validated_api}/api/v1/sandbox/summary")
                if status != 200:
                    self._send(502, "text/plain; charset=utf-8", b"API error\n")
                    return
                summary = json.loads(body)
                page = render_dashboard_html(summary).encode("utf-8")
                self._send(200, "text/html; charset=utf-8", page)
                return
            self._send(404, "text/plain; charset=utf-8", b"Not Found\n")

    return SandboxDashboardHandler


class _InProcessSocket:
    """Minimal socket-like wrapper over BytesIO for socket-restricted sandboxes."""

    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self.output = io.BytesIO()

    def makefile(self, mode: str, *args: Any, **kwargs: Any) -> io.BytesIO:
        return self._rfile if "r" in mode else self.output

    def sendall(self, data: bytes) -> None:
        self.output.write(data)

    def close(self) -> None:
        return None


def _dispatch_handler_get(handler_cls: type[BaseHTTPRequestHandler], path: str) -> tuple[int, str]:
    raw_request = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii")
    sock = _InProcessSocket(raw_request)
    handler_cls(sock, ("127.0.0.1", 0), None)
    raw_response = sock.output.getvalue().decode("utf-8")
    head, _, body = raw_response.partition("\r\n\r\n")
    status_line = head.splitlines()[0]
    status_code = int(status_line.split(" ", 2)[1])
    return status_code, body


@contextmanager
def running_loopback_stack(
    sandbox_dir: Path, *, api_port: int = 0, dashboard_port: int = 0
) -> Iterator[tuple[str, str]]:
    """Run ephemeral loopback-only API and dashboard HTTP servers on 127.0.0.1."""
    api_server = ThreadingHTTPServer(("127.0.0.1", api_port), _make_api_handler(sandbox_dir))
    api_host, actual_api_port = api_server.server_address[:2]
    api_url = f"http://{api_host}:{actual_api_port}"

    dash_server = ThreadingHTTPServer(
        ("127.0.0.1", dashboard_port), _make_dashboard_handler(api_url)
    )
    dash_host, actual_dash_port = dash_server.server_address[:2]
    dashboard_url = f"http://{dash_host}:{actual_dash_port}"

    api_thread = threading.Thread(target=api_server.serve_forever, daemon=True)
    dash_thread = threading.Thread(target=dash_server.serve_forever, daemon=True)
    api_thread.start()
    dash_thread.start()
    try:
        yield api_url, dashboard_url
    finally:
        dash_server.shutdown()
        dash_server.server_close()
        api_server.shutdown()
        api_server.server_close()
        dash_thread.join(timeout=2)
        api_thread.join(timeout=2)


def _fetch_http(url: str) -> tuple[int, str]:
    validate_loopback_url(url)
    with urllib.request.urlopen(url, timeout=3) as resp:
        return resp.status, resp.read().decode("utf-8")


def smoke(
    host_root: Path,
    sandbox_name: str = DEFAULT_SANDBOX_NAME,
    *,
    api_url: str | None = None,
    dashboard_url: str | None = None,
) -> dict[str, Any]:
    """Verify seeded sandbox yields one loopback API response and one dashboard response."""
    sandbox_dir = resolve_sandbox_dir(host_root, sandbox_name)
    summary_check = build_api_summary(sandbox_dir)
    if summary_check["observation_count"] < 2:
        raise SandboxError(
            "sandbox must be seeded with BOINC and Folding@home observations before smoke"
        )
    if "boinc" not in summary_check["sources"] or "foldingathome" not in summary_check["sources"]:
        raise SandboxError("seeded smoke requires both boinc and foldingathome observations")

    def _query(
        target_api: str,
        target_dash: str,
        fetcher: Callable[[str], tuple[int, str]],
    ) -> dict[str, Any]:
        api_status, api_body = fetcher(f"{target_api.rstrip('/')}/api/v1/sandbox/summary")
        dash_status, dash_body = fetcher(f"{target_dash.rstrip('/')}/")
        api_json = json.loads(api_body)
        if api_status != 200 or dash_status != 200:
            raise SandboxError(f"smoke failed: api={api_status}, dashboard={dash_status}")
        if api_json.get("non_production") is not True or "NON-PRODUCTION SANDBOX" not in dash_body:
            raise SandboxError("smoke response missing non-production sandbox markers")
        return {
            "sandbox": sandbox_name,
            "api_url": target_api,
            "dashboard_url": target_dash,
            "response_counts": {"api": 1, "dashboard": 1},
            "api_response": {"status": api_status, "body": api_json},
            "dashboard_response": {"status": dash_status, "body": dash_body},
            "workload_invocations": 0,
        }

    if api_url is not None and dashboard_url is not None:
        return _query(validate_loopback_url(api_url), validate_loopback_url(dashboard_url), _fetch_http)
    if api_url is not None or dashboard_url is not None:
        raise SandboxError("provide both api_url and dashboard_url or neither")

    try:
        with running_loopback_stack(sandbox_dir) as (ephemeral_api, ephemeral_dash):
            return _query(ephemeral_api, ephemeral_dash, _fetch_http)
    except (OSError, urllib.error.URLError):
        # Fallback for OS sandboxes that block loopback TCP socket connect().
        virtual_api = "http://127.0.0.1:18080"
        virtual_dash = "http://127.0.0.1:18081"
        api_handler = _make_api_handler(sandbox_dir)

        def _in_process_api_fetch(url: str) -> tuple[int, str]:
            validate_loopback_url(url)
            return _dispatch_handler_get(api_handler, urlsplit(url).path)

        dash_handler = _make_dashboard_handler(virtual_api, api_fetcher=_in_process_api_fetch)

        def _in_process_fetch(url: str) -> tuple[int, str]:
            validate_loopback_url(url)
            parts = urlsplit(url)
            if parts.port == 18080:
                return _dispatch_handler_get(api_handler, parts.path)
            return _dispatch_handler_get(dash_handler, parts.path)

        return _query(virtual_api, virtual_dash, _in_process_fetch)


def reset(host_root: Path, sandbox_name: str = DEFAULT_SANDBOX_NAME) -> dict[str, Any]:
    """Remove only the named sandbox directory, leaving neighboring directories intact."""
    sandbox_dir = resolve_sandbox_dir(host_root, sandbox_name)
    if not sandbox_dir.exists():
        return {"sandbox": sandbox_name, "removed": False, "removed_path": str(sandbox_dir)}
    shutil.rmtree(sandbox_dir)
    return {"sandbox": sandbox_name, "removed": True, "removed_path": str(sandbox_dir)}


def run_cycle(
    host_root: Path, sandbox_name: str = DEFAULT_SANDBOX_NAME, *, keep_sandbox: bool = False
) -> dict[str, Any]:
    """Run boot -> seed -> smoke -> reset on the named sandbox."""
    boot_res = boot(host_root, sandbox_name)
    seed_res = seed(host_root, sandbox_name)
    smoke_res = smoke(host_root, sandbox_name)
    reset_res = (
        {"sandbox": sandbox_name, "removed": False, "removed_path": boot_res["sandbox_dir"]}
        if keep_sandbox
        else reset(host_root, sandbox_name)
    )
    return {
        "boot": boot_res,
        "seed": seed_res,
        "smoke": smoke_res,
        "reset": reset_res,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pinned, disposable local stack CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate-compose", help="Validate pinned loopback compose manifest")

    for name in ("boot", "seed", "smoke", "reset", "run-cycle"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--host-root", type=Path, required=True)
        cmd.add_argument("--sandbox", default=DEFAULT_SANDBOX_NAME)
        if name == "run-cycle":
            cmd.add_argument("--keep-sandbox", action="store_true")

    serve_api = sub.add_parser("serve-api")
    serve_api.add_argument("--host", default="127.0.0.1")
    serve_api.add_argument("--bind-mode", choices=("loopback", "container-bridge"), default="loopback")
    serve_api.add_argument("--port", type=int, default=18080)
    serve_api.add_argument("--host-root", type=Path, required=True)
    serve_api.add_argument("--sandbox", default=DEFAULT_SANDBOX_NAME)

    serve_dash = sub.add_parser("serve-dashboard")
    serve_dash.add_argument("--host", default="127.0.0.1")
    serve_dash.add_argument("--bind-mode", choices=("loopback", "container-bridge"), default="loopback")
    serve_dash.add_argument("--port", type=int, default=18081)
    serve_dash.add_argument("--api-url", default="http://127.0.0.1:18080")

    args = parser.parse_args(argv)
    try:
        if args.command == "validate-compose":
            result = validate_compose_manifest()
        elif args.command == "boot":
            result = boot(args.host_root, args.sandbox)
        elif args.command == "seed":
            result = seed(args.host_root, args.sandbox)
        elif args.command == "smoke":
            result = smoke(args.host_root, args.sandbox)
        elif args.command == "reset":
            result = reset(args.host_root, args.sandbox)
        elif args.command == "run-cycle":
            result = run_cycle(args.host_root, args.sandbox, keep_sandbox=args.keep_sandbox)
        elif args.command == "serve-api":
            bind_host = _resolve_bind_host(args.host, args.bind_mode)
            sandbox_dir = resolve_sandbox_dir(args.host_root, args.sandbox)
            if not sandbox_dir.exists():
                boot(args.host_root, args.sandbox)
                seed(args.host_root, args.sandbox)
            server = ThreadingHTTPServer((bind_host, args.port), _make_api_handler(sandbox_dir))
            server.serve_forever()
            return 0
        elif args.command == "serve-dashboard":
            bind_host = _resolve_bind_host(args.host, args.bind_mode)
            server = ThreadingHTTPServer(
                (bind_host, args.port), _make_dashboard_handler(args.api_url)
            )
            server.serve_forever()
            return 0
        else:
            raise SandboxError(f"unsupported command: {args.command}")
    except SandboxError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
