"""Isolated database restore drill and independent verification (UAD-E17-WP19-T01, #1296).

Implements fail-closed restore verification for UAD-E17-WP19 (#1275),
UAD-E17-WP19-T01 (#1296), and UAD-E17-WP19-T01-ST01 (#1319):
- Restores only into an explicitly isolated, empty local_test scratch target.
- Validates encryption key, artifact SHA-256 digest, schema version, PostgreSQL 16
  release bounds, and migration ledger before importing data.
- Replays only an approved recovery-point log up to approved_recovery_cutoff_utc so
  synthetic deleted data is never reintroduced beyond the approved recovery point.
- Verifies three-collections separation (user_data, hardware_catalog, software_catalog),
  synthetic UUID/UTC-timestamp/lineage parity, unverified field nullability, role grants
  against deploy/postgres/access_matrix.json, forced RLS, cross-tenant read probes,
  and RPO/RTO bounds before independent promotion eligibility sign-off.

Python 3.12+ standard library only; 100% offline; synthetic fixtures only.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURE_PATH = REPO_ROOT / "ops" / "backup" / "e17-wp19-restore-drill-fixtures.json"
ACCESS_MATRIX_PATH = REPO_ROOT / "deploy" / "postgres" / "access_matrix.json"
RESTORE_DRILL_DOC_PATH = REPO_ROOT / "ops" / "backup" / "restore-drill.md"

THREE_COLLECTIONS: tuple[str, ...] = ("user_data", "hardware_catalog", "software_catalog")
USER_DATA_TABLES: tuple[str, ...] = ("tenants", "devices", "raw_envelopes", "observations")
ALL_DOMAIN_TABLES: tuple[str, ...] = (
    "user_data.tenants",
    "user_data.devices",
    "user_data.raw_envelopes",
    "user_data.observations",
    "hardware_catalog.hardware_products",
    "software_catalog.software_releases",
)
CATALOG_FORBIDDEN_UNIT_KEYS = frozenset({"serial_number", "device_id", "tenant_id", "raw_payload"})

SUPPORTED_MANIFEST_VERSION = "1.0.0"
SUPPORTED_SCHEMA_VERSION = "1.0.0"
PG16_MIN = 160000
PG16_MAX = 169999

SCRATCH_TARGET_NAME_RE = re.compile(r"^uad_restore_(?:scratch|test)_[a-z0-9_]+$")
KEY_REF_RE = re.compile(r"^(kms|vault)://[a-z0-9][a-z0-9-]*/[A-Za-z0-9/_.:-]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

GATES: tuple[str, ...] = (
    "target_isolation",
    "schema_and_manifest",
    "digest_and_key",
    "recovery_log_validation",
    "load_and_replay",
    "integrity_and_parity",
    "roles_and_tenant_isolation",
    "rpo_rto_bounds",
    "independent_verification",
)
NOT_RUN_MARKER = "not_run"


class RestoreGateError(ValueError):
    """Fail-closed error carrying a machine-readable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_utc_iso(raw: str, *, field_name: str = "timestamp") -> datetime:
    if not isinstance(raw, str) or not raw:
        raise RestoreGateError("invalid_timestamp", f"{field_name} must be a non-empty UTC ISO-8601 string")
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None or dt.utcoffset() != timezone.utc.utcoffset(dt):
        raise RestoreGateError("invalid_timestamp", f"{field_name} must be timezone-aware UTC: {raw}")
    return dt.astimezone(timezone.utc)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Synthetic authenticated envelope cipher (stdlib-only, offline drill use)
# ---------------------------------------------------------------------------


def _derive_stream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks.extend(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(blocks[:length])


def encrypt_backup_payload(
    plaintext: bytes,
    key_secret: str,
    *,
    key_ref: str,
    key_version: str,
    aad: bytes,
    nonce_seed: str = "synthetic-nonce-e17-wp19",
) -> dict[str, Any]:
    """Encrypt synthetic backup bytes with deterministic stdlib CTR + HMAC-SHA256."""
    enc_key = hashlib.sha256(f"enc:{key_secret}".encode("utf-8")).digest()
    mac_key = hashlib.sha256(f"mac:{key_secret}".encode("utf-8")).digest()
    nonce = hashlib.sha256(nonce_seed.encode("utf-8")).digest()[:16]
    stream = _derive_stream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).hexdigest()
    return {
        "algorithm": "synthetic-hmac-ctr-256",
        "key_ref": key_ref,
        "key_version": key_version,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext,
        "ciphertext_bytes": len(ciphertext),
        "ciphertext_sha256": sha256_bytes(ciphertext),
        "auth_tag_sha256": tag,
    }


def decrypt_backup_payload(
    envelope: dict[str, Any],
    key_secret: str,
    *,
    expected_key_ref: str,
    aad: bytes,
) -> bytes:
    """Verify ciphertext digest, key reference, and HMAC tag before decrypting."""
    ciphertext = envelope.get("ciphertext")
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise RestoreGateError("corrupt_artifact_digest", "encrypted artifact payload must be bytes")
    ciphertext_bytes = bytes(ciphertext)
    if len(ciphertext_bytes) != envelope.get("ciphertext_bytes"):
        raise RestoreGateError(
            "corrupt_artifact_digest",
            f"ciphertext size mismatch: {len(ciphertext_bytes)} != {envelope.get('ciphertext_bytes')}",
        )
    if sha256_bytes(ciphertext_bytes) != envelope.get("ciphertext_sha256"):
        raise RestoreGateError("corrupt_artifact_digest", "ciphertext sha256 mismatch")

    if envelope.get("key_ref") != expected_key_ref:
        raise RestoreGateError(
            "wrong_decryption_key",
            f"key_ref mismatch: got {envelope.get('key_ref')}, expected {expected_key_ref}",
        )

    nonce = bytes.fromhex(str(envelope.get("nonce", "")))
    enc_key = hashlib.sha256(f"enc:{key_secret}".encode("utf-8")).digest()
    mac_key = hashlib.sha256(f"mac:{key_secret}".encode("utf-8")).digest()
    expected_tag = hmac.new(mac_key, aad + nonce + ciphertext_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_tag, str(envelope.get("auth_tag_sha256", ""))):
        raise RestoreGateError("wrong_decryption_key", "HMAC authentication tag failed for supplied key")

    stream = _derive_stream(enc_key, nonce, len(ciphertext_bytes))
    return bytes(a ^ b for a, b in zip(ciphertext_bytes, stream))


# ---------------------------------------------------------------------------
# Offline isolated SQLite target simulating PostgreSQL three-collections & RLS
# ---------------------------------------------------------------------------


_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE user_data__tenants (
        tenant_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE user_data__devices (
        device_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL REFERENCES user_data__tenants(tenant_id),
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE user_data__raw_envelopes (
        envelope_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        device_id TEXT NOT NULL REFERENCES user_data__devices(device_id),
        source_id TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        ingested_at TEXT NOT NULL,
        collector_version TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        raw_value TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        UNIQUE (tenant_id, source_id, source_record_id)
    )
    """,
    """
    CREATE TABLE user_data__observations (
        observation_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        device_id TEXT NOT NULL REFERENCES user_data__devices(device_id),
        envelope_id TEXT NOT NULL UNIQUE REFERENCES user_data__raw_envelopes(envelope_id),
        source_id TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        ingested_at TEXT NOT NULL,
        collector_version TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        normalized_value TEXT NOT NULL,
        catalog_id TEXT NULL,
        match_confidence REAL NULL,
        quality_state TEXT NOT NULL,
        quality_reasons TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE hardware_catalog__hardware_products (
        product_id TEXT PRIMARY KEY,
        manufacturer TEXT NOT NULL,
        model_name TEXT NOT NULL,
        specs TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE software_catalog__software_releases (
        release_id TEXT PRIMARY KEY,
        publisher TEXT NOT NULL,
        product_name TEXT NOT NULL,
        version TEXT NOT NULL,
        metadata TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE public__uad_migration_ledger (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        release_id TEXT NOT NULL,
        action TEXT NOT NULL,
        checksum TEXT NOT NULL,
        executed_at TEXT NOT NULL
    )
    """,
)


def _sqlite_table_name(qualified: str) -> str:
    return qualified.replace(".", "__")


def _insert_base_dataset(conn: sqlite3.Connection, dataset: dict[str, Any], policy: dict[str, Any]) -> None:
    for ddl in _DDL_STATEMENTS:
        conn.execute(ddl)
    conn.executemany(
        "INSERT INTO user_data__tenants (tenant_id, created_at) VALUES (?, ?)",
        [(t["tenant_id"], t["created_at"]) for t in dataset["tenants"]],
    )
    conn.executemany(
        "INSERT INTO user_data__devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
        [(d["device_id"], d["tenant_id"], d["created_at"]) for d in dataset["devices"]],
    )
    conn.executemany(
        """
        INSERT INTO user_data__raw_envelopes (
            envelope_id, tenant_id, device_id, source_id, source_record_id,
            observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                e["envelope_id"],
                e["tenant_id"],
                e["device_id"],
                e["source_id"],
                e["source_record_id"],
                e["observed_at"],
                e["ingested_at"],
                e["collector_version"],
                e["schema_version"],
                json.dumps(e["raw_value"], sort_keys=True),
                e["payload_sha256"],
            )
            for e in dataset["raw_envelopes"]
        ],
    )
    conn.executemany(
        """
        INSERT INTO user_data__observations (
            observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id,
            observed_at, ingested_at, collector_version, schema_version, normalized_value,
            catalog_id, match_confidence, quality_state, quality_reasons
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                o["observation_id"],
                o["tenant_id"],
                o["device_id"],
                o["envelope_id"],
                o["source_id"],
                o["source_record_id"],
                o["observed_at"],
                o["ingested_at"],
                o["collector_version"],
                o["schema_version"],
                json.dumps(o["normalized_value"], sort_keys=True),
                o["catalog_id"],
                o["match_confidence"],
                o["quality_state"],
                json.dumps(o["quality_reasons"]),
            )
            for o in dataset["observations"]
        ],
    )
    conn.executemany(
        "INSERT INTO hardware_catalog__hardware_products (product_id, manufacturer, model_name, specs) VALUES (?, ?, ?, ?)",
        [
            (p["product_id"], p["manufacturer"], p["model_name"], json.dumps(p["specs"], sort_keys=True))
            for p in dataset["hardware_products"]
        ],
    )
    conn.executemany(
        "INSERT INTO software_catalog__software_releases (release_id, publisher, product_name, version, metadata) VALUES (?, ?, ?, ?, ?)",
        [
            (s["release_id"], s["publisher"], s["product_name"], s["version"], json.dumps(s["metadata"], sort_keys=True))
            for s in dataset["software_releases"]
        ],
    )
    conn.execute(
        "INSERT INTO public__uad_migration_ledger (release_id, action, checksum, executed_at) VALUES (?, ?, ?, ?)",
        (
            policy["migration_release_id"],
            "up",
            policy["migration_ledger_checksum_sha256"],
            "2026-11-30T11:00:00+00:00",
        ),
    )
    conn.commit()


def _apply_structured_log_op(conn: sqlite3.Connection, entry: dict[str, Any]) -> list[str]:
    """Apply one approved recovery-point log entry and return any deleted record IDs."""
    op = entry["op"]
    deleted_ids: list[str] = []
    if op == "insert_envelope_and_observation":
        e = entry["envelope"]
        o = entry["observation"]
        conn.execute(
            """
            INSERT INTO user_data__raw_envelopes (
                envelope_id, tenant_id, device_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                e["envelope_id"],
                e["tenant_id"],
                e["device_id"],
                e["source_id"],
                e["source_record_id"],
                e["observed_at"],
                e["ingested_at"],
                e["collector_version"],
                e["schema_version"],
                json.dumps(e["raw_value"], sort_keys=True),
                e["payload_sha256"],
            ),
        )
        conn.execute(
            """
            INSERT INTO user_data__observations (
                observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version, normalized_value,
                catalog_id, match_confidence, quality_state, quality_reasons
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                o["observation_id"],
                o["tenant_id"],
                o["device_id"],
                o["envelope_id"],
                o["source_id"],
                o["source_record_id"],
                o["observed_at"],
                o["ingested_at"],
                o["collector_version"],
                o["schema_version"],
                json.dumps(o["normalized_value"], sort_keys=True),
                o["catalog_id"],
                o["match_confidence"],
                o["quality_state"],
                json.dumps(o["quality_reasons"]),
            ),
        )
    elif op == "delete_device_cascade":
        tenant_id = entry["tenant_id"]
        device_id = entry["device_id"]
        conn.execute(
            "DELETE FROM user_data__observations WHERE tenant_id = ? AND device_id = ?",
            (tenant_id, device_id),
        )
        conn.execute(
            "DELETE FROM user_data__raw_envelopes WHERE tenant_id = ? AND device_id = ?",
            (tenant_id, device_id),
        )
        conn.execute(
            "DELETE FROM user_data__devices WHERE tenant_id = ? AND device_id = ?",
            (tenant_id, device_id),
        )
        deleted_ids.extend(entry.get("deleted_record_ids", [device_id]))
    elif op == "reintroduce_deleted_device_and_observation":
        d = entry["device"]
        e = entry["envelope"]
        o = entry["observation"]
        conn.execute(
            "INSERT INTO user_data__devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
            (d["device_id"], d["tenant_id"], d["created_at"]),
        )
        conn.execute(
            """
            INSERT INTO user_data__raw_envelopes (
                envelope_id, tenant_id, device_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                e["envelope_id"],
                e["tenant_id"],
                e["device_id"],
                e["source_id"],
                e["source_record_id"],
                e["observed_at"],
                e["ingested_at"],
                e["collector_version"],
                e["schema_version"],
                json.dumps(e["raw_value"], sort_keys=True),
                e["payload_sha256"],
            ),
        )
        conn.execute(
            """
            INSERT INTO user_data__observations (
                observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version, normalized_value,
                catalog_id, match_confidence, quality_state, quality_reasons
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                o["observation_id"],
                o["tenant_id"],
                o["device_id"],
                o["envelope_id"],
                o["source_id"],
                o["source_record_id"],
                o["observed_at"],
                o["ingested_at"],
                o["collector_version"],
                o["schema_version"],
                json.dumps(o["normalized_value"], sort_keys=True),
                o["catalog_id"],
                o["match_confidence"],
                o["quality_state"],
                json.dumps(o["quality_reasons"]),
            ),
        )
    else:
        raise RestoreGateError("load_or_replay_failed", f"unsupported recovery-point log op: {op}")
    return deleted_ids


def compute_table_digests(conn: sqlite3.Connection) -> dict[str, str]:
    digests: dict[str, str] = {}
    for qualified in ALL_DOMAIN_TABLES:
        tbl = _sqlite_table_name(qualified)
        rows = conn.execute(f"SELECT * FROM {tbl} ORDER BY 1").fetchall()
        digests[qualified] = canonical_sha256(rows)
    return digests


def extract_database_report(
    conn: sqlite3.Connection,
    *,
    snapshot_ref: str,
    migration_release_id: str,
    approved_recovery_cutoff_utc: str,
) -> dict[str, Any]:
    """Produce a structured parity report covering lineage counts, UUIDs, UTC timestamps, and unknowns."""
    conn.row_factory = sqlite3.Row
    lineage_counts: dict[str, int] = {}
    uuids: dict[str, list[str]] = {}
    timestamps: dict[str, list[str]] = {}

    pk_col_map = {
        "user_data.tenants": ("tenant_id", ("created_at",)),
        "user_data.devices": ("device_id", ("created_at",)),
        "user_data.raw_envelopes": ("envelope_id", ("observed_at", "ingested_at")),
        "user_data.observations": ("observation_id", ("observed_at", "ingested_at")),
        "hardware_catalog.hardware_products": ("product_id", ()),
        "software_catalog.software_releases": ("release_id", ()),
    }

    for qualified, (pk_col, ts_cols) in pk_col_map.items():
        tbl = _sqlite_table_name(qualified)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM {tbl} ORDER BY {pk_col}").fetchall()]
        lineage_counts[qualified] = len(rows)
        uuids[qualified] = [str(r[pk_col]) for r in rows]
        if ts_cols:
            timestamps[qualified] = [
                "|".join(f"{col}={parse_utc_iso(str(r[col]), field_name=col).isoformat()}" for col in ts_cols)
                for r in rows
            ]

    obs_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id, "
            "observed_at, ingested_at, collector_version, schema_version, catalog_id, match_confidence, quality_state "
            "FROM user_data__observations ORDER BY observation_id"
        ).fetchall()
    ]
    env_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT envelope_id, tenant_id, device_id, source_id, source_record_id, payload_sha256 "
            "FROM user_data__raw_envelopes ORDER BY envelope_id"
        ).fetchall()
    ]
    env_by_id = {e["envelope_id"]: e for e in env_rows}
    lineage_links = []
    unverified_ids = []
    for obs in obs_rows:
        env = env_by_id.get(obs["envelope_id"])
        lineage_links.append(
            {
                "observation_id": obs["observation_id"],
                "envelope_id": obs["envelope_id"],
                "tenant_id": obs["tenant_id"],
                "device_id": obs["device_id"],
                "source_id": obs["source_id"],
                "source_record_id": obs["source_record_id"],
                "payload_sha256": env["payload_sha256"] if env else None,
                "collector_version": obs["collector_version"],
                "schema_version": obs["schema_version"],
            }
        )
        if obs["catalog_id"] is None:
            unverified_ids.append(obs["observation_id"])

    ledger_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT release_id, action, checksum FROM public__uad_migration_ledger ORDER BY event_id"
        ).fetchall()
    ]
    conn.row_factory = None
    return {
        "snapshot_ref": snapshot_ref,
        "migration_release_id": migration_release_id,
        "approved_recovery_cutoff_utc": approved_recovery_cutoff_utc,
        "lineage_counts": lineage_counts,
        "synthetic_uuids": uuids,
        "utc_timestamps": timestamps,
        "lineage_links": lineage_links,
        "unverified_observation_ids": unverified_ids,
        "migration_ledger": ledger_rows,
    }


class ScratchSqliteTarget:
    """Offline isolated scratch target modeling three collections, roles, grants, and forced RLS."""

    def __init__(
        self,
        *,
        name: str = "uad_restore_scratch_e17_wp19",
        environment: str = "local_test",
        is_scratch: bool = True,
        postgres_version_num: int = PG16_MIN + 8,
        access_matrix: dict[str, Any] | None = None,
        rls_enabled_tables: set[str] | None = None,
        rls_forced_tables: set[str] | None = None,
    ) -> None:
        self.name = name
        self.environment = environment
        self.is_scratch = is_scratch
        self.postgres_version_num = postgres_version_num
        matrix = copy.deepcopy(access_matrix if access_matrix is not None else load_json(ACCESS_MATRIX_PATH))
        self.roles: dict[str, dict[str, Any]] = matrix["roles"]
        self.grants: dict[str, dict[str, list[str]]] = matrix["grants"]
        default_rls = {f"user_data.{t}" for t in USER_DATA_TABLES}
        self.rls_enabled_tables: set[str] = set(default_rls if rls_enabled_tables is None else rls_enabled_tables)
        self.rls_forced_tables: set[str] = set(default_rls if rls_forced_tables is None else rls_forced_tables)
        self.db = sqlite3.connect(":memory:")
        self.db.execute("PRAGMA foreign_keys = ON")

    def table_count(self) -> int:
        return int(
            self.db.execute(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchone()[0]
        )

    def load_snapshot_sql(self, sql_script: str) -> None:
        try:
            self.db.execute("PRAGMA foreign_keys = OFF")
            self.db.executescript(sql_script)  # iterdump() emits a single BEGIN TRANSACTION ... COMMIT
            self.db.execute("PRAGMA foreign_keys = ON")
            fk_violations = self.db.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RestoreGateError("load_or_replay_failed", f"foreign key violations after snapshot load: {fk_violations}")
        except RestoreGateError:
            raise
        except Exception as exc:
            raise RestoreGateError("load_or_replay_failed", f"snapshot load failed: {exc}") from exc

    def apply_recovery_log_entries(
        self,
        entries: list[dict[str, Any]],
        *,
        replay_until_utc: str,
    ) -> dict[str, Any]:
        cutoff_dt = parse_utc_iso(replay_until_utc, field_name="replay_until_utc")
        applied_seqs: list[int] = []
        skipped_post_cutoff_seqs: list[int] = []
        deleted_record_ids: list[str] = []
        achieved_dt: datetime | None = None

        try:
            self.db.execute("BEGIN")
            for entry in sorted(entries, key=lambda item: item["seq"]):
                entry_dt = parse_utc_iso(entry["timestamp_utc"], field_name="entry.timestamp_utc")
                if entry_dt > cutoff_dt:
                    skipped_post_cutoff_seqs.append(int(entry["seq"]))
                    continue
                deleted_record_ids.extend(_apply_structured_log_op(self.db, entry))
                applied_seqs.append(int(entry["seq"]))
                achieved_dt = entry_dt
            self.db.commit()
        except RestoreGateError:
            self.db.rollback()
            raise
        except Exception as exc:
            self.db.rollback()
            raise RestoreGateError("load_or_replay_failed", f"log replay failed: {exc}") from exc

        return {
            "applied_seqs": applied_seqs,
            "skipped_post_cutoff_seqs": skipped_post_cutoff_seqs,
            "deleted_record_ids": sorted(set(deleted_record_ids)),
            "achieved_recovery_point_utc": achieved_dt.isoformat() if achieved_dt else None,
        }

    def table_digests(self) -> dict[str, str]:
        return compute_table_digests(self.db)

    def query_as_role(self, role: str, table: str, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if role not in self.roles:
            raise PermissionError(f"unknown role: {role}")
        if table not in ALL_DOMAIN_TABLES:
            raise ValueError(f"unknown table: {table}")
        role_meta = self.roles[role]
        table_privs = self.grants.get(role, {}).get(table, [])
        if "SELECT" not in table_privs:
            raise PermissionError(f"permission denied for role {role} on {table}")

        sql_table = _sqlite_table_name(table)
        self.db.row_factory = sqlite3.Row
        try:
            if table.startswith("user_data.") and not role_meta.get("bypassrls", False):
                if table in self.rls_enabled_tables:
                    if not tenant_id:
                        return []
                    rows = self.db.execute(
                        f"SELECT * FROM {sql_table} WHERE tenant_id = ?",
                        (tenant_id,),
                    ).fetchall()
                    return [dict(r) for r in rows]
            rows = self.db.execute(f"SELECT * FROM {sql_table}").fetchall()
            return [dict(r) for r in rows]
        finally:
            self.db.row_factory = None


# ---------------------------------------------------------------------------
# Bundle builder from synthetic fixture
# ---------------------------------------------------------------------------


def build_synthetic_bundle(fixture: dict[str, Any]) -> dict[str, Any]:
    """Create encrypted synthetic backup artifact, recovery-point log, and authoritative source report."""
    policy = fixture["recovery_policy"]
    snap_meta = fixture["snapshot_metadata"]
    dataset = fixture["synthetic_dataset"]

    # 1. Build base snapshot in an isolated source SQLite instance
    src = sqlite3.connect(":memory:")
    src.execute("PRAGMA foreign_keys = ON")
    _insert_base_dataset(src, dataset, policy)

    base_table_digests = compute_table_digests(src)
    dump_sql = "\n".join(src.iterdump())
    plaintext = dump_sql.encode("utf-8")

    manifest: dict[str, Any] = {
        "manifest_version": policy["manifest_version"],
        "schema_version": policy["schema_version"],
        "snapshot_ref": snap_meta["snapshot_ref"],
        "snapshot_at_utc": snap_meta["snapshot_at_utc"],
        "postgres_version_num": policy["postgres_version_num"],
        "migration_release_id": policy["migration_release_id"],
        "migration_ledger_checksum_sha256": policy["migration_ledger_checksum_sha256"],
        "three_collections": list(THREE_COLLECTIONS),
        "passive_discovery_only": True,
        "compute_opt_in_required": True,
        "plaintext_bytes": len(plaintext),
        "plaintext_sha256": sha256_bytes(plaintext),
        "base_table_digests": base_table_digests,
        "encryption": {
            "encrypted": True,
            "scheme": "synthetic-hmac-ctr-256",
            "key_ref": policy["key_ref"],
            "key_version": policy["key_version"],
        },
    }
    aad = canonical_json_bytes(
        {
            "snapshot_ref": manifest["snapshot_ref"],
            "schema_version": manifest["schema_version"],
            "migration_release_id": manifest["migration_release_id"],
        }
    )
    envelope = encrypt_backup_payload(
        plaintext,
        policy["synthetic_key_material"],
        key_ref=policy["key_ref"],
        key_version=policy["key_version"],
        aad=aad,
    )
    manifest["artifact"] = {
        "ciphertext_bytes": envelope["ciphertext_bytes"],
        "ciphertext_sha256": envelope["ciphertext_sha256"],
    }

    # 2. Build approved recovery-point log (including one post-cutoff forbidden reintroduction entry)
    entries = copy.deepcopy(fixture["recovery_point_log_entries"])
    recovery_log = {
        "log_version": "1.0.0",
        "snapshot_ref": snap_meta["snapshot_ref"],
        "approved": True,
        "approval_ref": "chg-e17-wp19-synthetic-approved-001",
        "approved_recovery_cutoff_utc": snap_meta["approved_recovery_cutoff_utc"],
        "entries": entries,
        "log_sha256": canonical_sha256(entries),
    }

    # 3. Advance the ephemeral source DB only up to approved_recovery_cutoff_utc to record source_report
    cutoff_dt = parse_utc_iso(snap_meta["approved_recovery_cutoff_utc"], field_name="approved_recovery_cutoff_utc")
    deleted_ids: list[str] = []
    for entry in sorted(entries, key=lambda item: item["seq"]):
        if parse_utc_iso(entry["timestamp_utc"], field_name="entry.timestamp_utc") <= cutoff_dt:
            deleted_ids.extend(_apply_structured_log_op(src, entry))
    src.commit()
    source_report = extract_database_report(
        src,
        snapshot_ref=snap_meta["snapshot_ref"],
        migration_release_id=policy["migration_release_id"],
        approved_recovery_cutoff_utc=snap_meta["approved_recovery_cutoff_utc"],
    )
    source_report["deleted_record_ids"] = sorted(set(deleted_ids))
    src.close()

    return {
        "policy": copy.deepcopy(policy),
        "snapshot_metadata": copy.deepcopy(snap_meta),
        "manifest": manifest,
        "envelope": envelope,
        "recovery_log": recovery_log,
        "source_report": source_report,
    }


# ---------------------------------------------------------------------------
# Gate checks and fail-closed drill runner
# ---------------------------------------------------------------------------


@dataclass
class DrillReport:
    gates: dict[str, dict[str, Any]] = field(default_factory=dict)
    failed_gate: str | None = None
    error_code: str | None = None
    target_mutated: bool = False
    measured_rto_seconds: float | None = None
    measured_rpo_seconds: float | None = None
    achieved_recovery_point_utc: str | None = None
    skipped_post_cutoff_seqs: list[int] = field(default_factory=list)
    cross_tenant_probe: dict[str, Any] = field(default_factory=dict)
    restore_report: dict[str, Any] | None = None
    promotion_eligible: bool = False
    target_promoted: bool = False
    independent_signoff: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "gates": self.gates,
            "failed_gate": self.failed_gate,
            "error_code": self.error_code,
            "target_mutated": self.target_mutated,
            "measured_rto_seconds": self.measured_rto_seconds,
            "measured_rpo_seconds": self.measured_rpo_seconds,
            "achieved_recovery_point_utc": self.achieved_recovery_point_utc,
            "skipped_post_cutoff_seqs": self.skipped_post_cutoff_seqs,
            "cross_tenant_probe": self.cross_tenant_probe,
            "promotion_eligible": self.promotion_eligible,
            "target_promoted": self.target_promoted,
            "independent_signoff": self.independent_signoff,
        }


def _check_target_isolation(target: ScratchSqliteTarget) -> None:
    if target.environment != "local_test" or not target.is_scratch or not SCRATCH_TARGET_NAME_RE.fullmatch(target.name):
        raise RestoreGateError(
            "non_scratch_target",
            f"refused non-scratch target name={target.name!r} env={target.environment!r} is_scratch={target.is_scratch}",
        )
    if target.table_count() != 0:
        raise RestoreGateError(
            "target_not_empty",
            f"refused non-empty scratch target {target.name!r}: {target.table_count()} tables exist",
        )


def _check_schema_and_manifest(manifest: dict[str, Any], target: ScratchSqliteTarget) -> None:
    if manifest.get("manifest_version") != SUPPORTED_MANIFEST_VERSION:
        raise RestoreGateError("invalid_manifest", f"unsupported manifest_version {manifest.get('manifest_version')!r}")
    if manifest.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        raise RestoreGateError(
            "schema_version_mismatch",
            f"schema_version {manifest.get('schema_version')!r} != {SUPPORTED_SCHEMA_VERSION!r}",
        )
    pg_ver = manifest.get("postgres_version_num")
    if not isinstance(pg_ver, int) or not (PG16_MIN <= pg_ver <= PG16_MAX):
        raise RestoreGateError("unsupported_postgres_version", f"manifest postgres_version_num {pg_ver!r} outside 16.x")
    if not (PG16_MIN <= target.postgres_version_num <= PG16_MAX):
        raise RestoreGateError("unsupported_postgres_version", f"target postgres_version_num {target.postgres_version_num!r} outside 16.x")
    if not re.fullmatch(r"^[0-9]{4}$", str(manifest.get("migration_release_id", ""))):
        raise RestoreGateError("unapproved_migration_release", "migration_release_id must be a 4-digit release ID")
    if not SHA256_RE.fullmatch(str(manifest.get("migration_ledger_checksum_sha256", ""))):
        raise RestoreGateError("unapproved_migration_release", "migration_ledger_checksum_sha256 missing or invalid")
    if tuple(manifest.get("three_collections", ())) != THREE_COLLECTIONS:
        raise RestoreGateError("invalid_manifest", "three_collections mismatch")
    if manifest.get("passive_discovery_only") is not True or manifest.get("compute_opt_in_required") is not True:
        raise RestoreGateError("invalid_manifest", "passive_discovery_only and compute_opt_in_required must be true")
    enc = manifest.get("encryption", {})
    if enc.get("encrypted") is not True or not KEY_REF_RE.fullmatch(str(enc.get("key_ref", ""))):
        raise RestoreGateError("invalid_manifest", "encryption requires encrypted=true and a valid kms/vault key_ref")


def _check_digest_and_key(manifest: dict[str, Any], envelope: dict[str, Any], decryption_key: str) -> bytes:
    artifact = manifest.get("artifact", {})
    if envelope.get("ciphertext_bytes") != artifact.get("ciphertext_bytes") or envelope.get("ciphertext_sha256") != artifact.get("ciphertext_sha256"):
        raise RestoreGateError("corrupt_artifact_digest", "manifest artifact metadata disagrees with envelope")
    aad = canonical_json_bytes(
        {
            "snapshot_ref": manifest["snapshot_ref"],
            "schema_version": manifest["schema_version"],
            "migration_release_id": manifest["migration_release_id"],
        }
    )
    plaintext = decrypt_backup_payload(
        envelope,
        decryption_key,
        expected_key_ref=manifest["encryption"]["key_ref"],
        aad=aad,
    )
    if len(plaintext) != manifest.get("plaintext_bytes") or sha256_bytes(plaintext) != manifest.get("plaintext_sha256"):
        raise RestoreGateError("corrupt_artifact_digest", "decrypted payload size or sha256 mismatch")
    return plaintext


def _check_recovery_log(
    recovery_log: dict[str, Any],
    manifest: dict[str, Any],
    *,
    replay_until_utc: str,
) -> None:
    if recovery_log.get("approved") is not True or not recovery_log.get("approval_ref"):
        raise RestoreGateError("unapproved_recovery_log", "recovery-point log is not approved")
    if recovery_log.get("snapshot_ref") != manifest.get("snapshot_ref"):
        raise RestoreGateError("snapshot_ref_mismatch", "recovery-point log snapshot_ref does not match manifest")
    entries = recovery_log.get("entries", [])
    if canonical_sha256(entries) != recovery_log.get("log_sha256"):
        raise RestoreGateError("corrupt_recovery_log", "recovery-point log sha256 mismatch")

    expected_seq = 1
    prev_dt: datetime | None = None
    for entry in entries:
        seq = entry.get("seq")
        if seq != expected_seq:
            raise RestoreGateError("recovery_log_sequence_gap", f"expected seq {expected_seq}, got {seq}")
        dt = parse_utc_iso(entry.get("timestamp_utc", ""), field_name="entry.timestamp_utc")
        if prev_dt is not None and dt < prev_dt:
            raise RestoreGateError("recovery_log_sequence_gap", "recovery-point log timestamps went backwards")
        prev_dt = dt
        expected_seq += 1

    cutoff_dt = parse_utc_iso(
        recovery_log.get("approved_recovery_cutoff_utc", ""),
        field_name="approved_recovery_cutoff_utc",
    )
    requested_dt = parse_utc_iso(replay_until_utc, field_name="replay_until_utc")
    if requested_dt > cutoff_dt:
        raise RestoreGateError(
            "recovery_cutoff_exceeded",
            f"requested replay_until_utc {requested_dt.isoformat()} exceeds approved cutoff {cutoff_dt.isoformat()}",
        )


def _check_integrity_and_parity(
    target: ScratchSqliteTarget,
    manifest: dict[str, Any],
    restore_report: dict[str, Any],
    source_report: dict[str, Any],
    deleted_record_ids: list[str],
) -> None:
    # 1. No synthetic deleted record ID may appear anywhere in user_data after cutoff replay
    present_ids = set()
    for qualified in ("user_data.devices", "user_data.raw_envelopes", "user_data.observations"):
        present_ids.update(restore_report["synthetic_uuids"].get(qualified, []))
    reintroduced = sorted(set(deleted_record_ids) & present_ids)
    if reintroduced:
        raise RestoreGateError(
            "deleted_data_reintroduced",
            f"synthetic deleted record(s) reintroduced beyond cutoff: {reintroduced}",
        )

    # 2. Catalogs must never carry unit-specific fields or keys
    for row in target.db.execute("SELECT specs FROM hardware_catalog__hardware_products").fetchall():
        parsed = json.loads(row[0])
        if set(parsed) & CATALOG_FORBIDDEN_UNIT_KEYS:
            raise RestoreGateError("catalog_unit_leak", "hardware_catalog contains unit-specific keys")
    for row in target.db.execute("SELECT metadata FROM software_catalog__software_releases").fetchall():
        parsed = json.loads(row[0])
        if set(parsed) & CATALOG_FORBIDDEN_UNIT_KEYS:
            raise RestoreGateError("catalog_unit_leak", "software_catalog contains unit-specific keys")

    # 3. Unverified observations must preserve null catalog_id & match_confidence
    for row in target.db.execute(
        "SELECT observation_id, catalog_id, match_confidence, quality_state FROM user_data__observations"
    ).fetchall():
        obs_id, cat_id, conf, q_state = row
        if not UUID_RE.fullmatch(str(obs_id)):
            raise RestoreGateError("lineage_parity_mismatch", f"non-UUID observation_id {obs_id!r}")
        if cat_id is None and conf is not None:
            raise RestoreGateError("lineage_parity_mismatch", f"observation {obs_id} has match_confidence without catalog_id")
        if q_state not in ("observed", "partial", "unknown", "conflicting"):
            raise RestoreGateError("lineage_parity_mismatch", f"invalid quality_state {q_state!r}")

    # 4. Migration ledger parity
    expected_ledger = [
        {
            "release_id": manifest["migration_release_id"],
            "action": "up",
            "checksum": manifest["migration_ledger_checksum_sha256"],
        }
    ]
    if restore_report["migration_ledger"] != expected_ledger:
        raise RestoreGateError("unapproved_migration_release", "restored migration ledger mismatch")

    # 5. UUID, UTC timestamp, lineage count, and envelope-to-observation parity with source_report
    for key in ("lineage_counts", "synthetic_uuids", "utc_timestamps", "lineage_links", "unverified_observation_ids"):
        if restore_report[key] != source_report[key]:
            raise RestoreGateError(
                "lineage_parity_mismatch",
                f"source vs restore parity mismatch on {key}",
            )


def _check_roles_and_tenant_isolation(
    target: ScratchSqliteTarget,
    expected_matrix: dict[str, Any],
    tenant_a: str,
    tenant_b: str,
) -> dict[str, Any]:
    # 1. Exact role attribute and grant parity against deploy/postgres/access_matrix.json
    for role_name, attrs in expected_matrix["roles"].items():
        got_attrs = target.roles.get(role_name)
        if got_attrs != attrs:
            raise RestoreGateError("role_grant_drift", f"role attribute drift for {role_name}")
        if target.grants.get(role_name) != expected_matrix["grants"].get(role_name):
            raise RestoreGateError("role_grant_drift", f"grant drift for {role_name}")

    # 2. Forced RLS on all user_data tables
    required_rls = {f"user_data.{t}" for t in USER_DATA_TABLES}
    if not required_rls <= target.rls_enabled_tables or not required_rls <= target.rls_forced_tables:
        raise RestoreGateError("cross_tenant_isolation_breach", "RLS not enabled and forced on all user_data tables")

    # 3. Cross-tenant read probes under fixture roles
    a_devices = target.query_as_role("uad_tenant_reader", "user_data.devices", tenant_id=tenant_a)
    a_obs = target.query_as_role("uad_tenant_reader", "user_data.observations", tenant_id=tenant_a)
    b_devices = target.query_as_role("uad_tenant_reader", "user_data.devices", tenant_id=tenant_b)
    unset_devices = target.query_as_role("uad_tenant_reader", "user_data.devices", tenant_id=None)

    if not a_devices or not b_devices:
        raise RestoreGateError("cross_tenant_isolation_breach", "expected non-empty synthetic rows for tenant_a and tenant_b")
    if any(r["tenant_id"] != tenant_a for r in a_devices + a_obs):
        raise RestoreGateError("cross_tenant_isolation_breach", "cross-tenant leak detected under uad_tenant_reader (tenant_a)")
    if any(r["tenant_id"] != tenant_b for r in b_devices):
        raise RestoreGateError("cross_tenant_isolation_breach", "cross-tenant leak detected under uad_tenant_reader (tenant_b)")
    if unset_devices:
        raise RestoreGateError("cross_tenant_isolation_breach", "unset tenant context returned user_data rows")

    # uad_tenant_reader cannot read raw_envelopes
    try:
        target.query_as_role("uad_tenant_reader", "user_data.raw_envelopes", tenant_id=tenant_a)
    except PermissionError:
        tenant_reader_raw_denied = True
    else:
        raise RestoreGateError("role_grant_drift", "uad_tenant_reader unexpectedly allowed to read raw_envelopes")

    # uad_raw_envelope_reader scoped to tenant_a sees only tenant_a envelopes and is denied observations
    a_envs = target.query_as_role("uad_raw_envelope_reader", "user_data.raw_envelopes", tenant_id=tenant_a)
    if not a_envs or any(r["tenant_id"] != tenant_a for r in a_envs):
        raise RestoreGateError("cross_tenant_isolation_breach", "cross-tenant leak under uad_raw_envelope_reader")
    try:
        target.query_as_role("uad_raw_envelope_reader", "user_data.observations", tenant_id=tenant_a)
    except PermissionError:
        raw_reader_obs_denied = True
    else:
        raise RestoreGateError("role_grant_drift", "uad_raw_envelope_reader unexpectedly allowed to read observations")

    # uad_catalog_reader reads catalogs and is denied user_data
    hw = target.query_as_role("uad_catalog_reader", "hardware_catalog.hardware_products")
    sw = target.query_as_role("uad_catalog_reader", "software_catalog.software_releases")
    if not hw or not sw:
        raise RestoreGateError("lineage_parity_mismatch", "catalog tables empty under uad_catalog_reader")
    try:
        target.query_as_role("uad_catalog_reader", "user_data.devices", tenant_id=tenant_a)
    except PermissionError:
        catalog_reader_user_data_denied = True
    else:
        raise RestoreGateError("cross_tenant_isolation_breach", "uad_catalog_reader unexpectedly read user_data")

    # uad_ingest_writer is write-only (SELECT denied)
    try:
        target.query_as_role("uad_ingest_writer", "user_data.devices", tenant_id=tenant_a)
    except PermissionError:
        ingest_writer_select_denied = True
    else:
        raise RestoreGateError("role_grant_drift", "uad_ingest_writer unexpectedly allowed to SELECT user_data")

    return {
        "tenant_a_devices": len(a_devices),
        "tenant_b_devices": len(b_devices),
        "unset_tenant_rows": len(unset_devices),
        "tenant_reader_raw_denied": tenant_reader_raw_denied,
        "raw_reader_obs_denied": raw_reader_obs_denied,
        "catalog_reader_user_data_denied": catalog_reader_user_data_denied,
        "ingest_writer_select_denied": ingest_writer_select_denied,
    }


def run_isolated_restore_drill(
    bundle: dict[str, Any],
    target: ScratchSqliteTarget,
    *,
    decryption_key: str,
    replay_until_utc: str | None = None,
    operator_id: str | None = None,
    independent_verifier_id: str | None = None,
    clock: Callable[[], float] | None = None,
    access_matrix: dict[str, Any] | None = None,
    hooks: dict[str, Callable[[ScratchSqliteTarget], None]] | None = None,
) -> DrillReport:
    """Execute the fail-closed restore drill across all 9 gates in strict order."""
    clock_fn = clock or time.monotonic
    hooks_map = hooks or {}
    expected_matrix = access_matrix if access_matrix is not None else load_json(ACCESS_MATRIX_PATH)
    policy = bundle["policy"]
    snap_meta = bundle["snapshot_metadata"]
    manifest = bundle["manifest"]
    envelope = bundle["envelope"]
    recovery_log = bundle["recovery_log"]
    source_report = bundle["source_report"]

    effective_replay_until = replay_until_utc or snap_meta["approved_recovery_cutoff_utc"]
    effective_operator = operator_id if operator_id is not None else snap_meta["operator_id"]
    effective_verifier = independent_verifier_id if independent_verifier_id is not None else snap_meta["independent_verifier_id"]

    report = DrillReport()
    plaintext_holder: dict[str, bytes] = {}
    replay_meta_holder: dict[str, Any] = {}

    def run_gate(name: str, fn: Callable[[], None]) -> bool:
        if report.failed_gate is not None:
            report.gates[name] = {"outcome": NOT_RUN_MARKER, "error_code": None, "detail": "skipped after earlier failure"}
            return False
        if name in hooks_map:
            hooks_map[name](target)
        try:
            fn()
        except RestoreGateError as exc:
            report.gates[name] = {"outcome": "fail", "error_code": exc.code, "detail": exc.message}
            report.failed_gate = name
            report.error_code = exc.code
            return False
        except Exception as exc:
            report.gates[name] = {"outcome": "fail", "error_code": "unexpected_error", "detail": str(exc)}
            report.failed_gate = name
            report.error_code = "unexpected_error"
            return False
        report.gates[name] = {"outcome": "pass", "error_code": None, "detail": "ok"}
        return True

    # Gate 1: target_isolation
    run_gate("target_isolation", lambda: _check_target_isolation(target))

    # Gate 2: schema_and_manifest
    run_gate("schema_and_manifest", lambda: _check_schema_and_manifest(manifest, target))

    # Gate 3: digest_and_key
    def gate_digest_and_key() -> None:
        plaintext_holder["sql"] = _check_digest_and_key(manifest, envelope, decryption_key)

    run_gate("digest_and_key", gate_digest_and_key)

    # Gate 4: recovery_log_validation
    run_gate(
        "recovery_log_validation",
        lambda: _check_recovery_log(recovery_log, manifest, replay_until_utc=effective_replay_until),
    )

    # Gate 5: load_and_replay (timed for RTO; also checks base snapshot per-table digests before replay)
    def gate_load_and_replay() -> None:
        started = clock_fn()
        target.load_snapshot_sql(plaintext_holder["sql"].decode("utf-8"))
        report.target_mutated = True
        got_base_digests = target.table_digests()
        if got_base_digests != manifest["base_table_digests"]:
            raise RestoreGateError("table_digest_mismatch", "base snapshot per-table sha256 mismatch before replay")
        replay_meta = target.apply_recovery_log_entries(
            recovery_log["entries"],
            replay_until_utc=effective_replay_until,
        )
        finished = clock_fn()
        report.measured_rto_seconds = round(finished - started, 6)
        report.achieved_recovery_point_utc = (
            replay_meta["achieved_recovery_point_utc"] or manifest["snapshot_at_utc"]
        )
        report.skipped_post_cutoff_seqs = replay_meta["skipped_post_cutoff_seqs"]
        replay_meta_holder.update(replay_meta)

    run_gate("load_and_replay", gate_load_and_replay)

    # Gate 6: integrity_and_parity
    def gate_integrity_and_parity() -> None:
        restored = extract_database_report(
            target.db,
            snapshot_ref=manifest["snapshot_ref"],
            migration_release_id=manifest["migration_release_id"],
            approved_recovery_cutoff_utc=recovery_log["approved_recovery_cutoff_utc"],
        )
        report.restore_report = restored
        _check_integrity_and_parity(
            target,
            manifest,
            restored,
            source_report,
            replay_meta_holder.get("deleted_record_ids", []),
        )

    run_gate("integrity_and_parity", gate_integrity_and_parity)

    # Gate 7: roles_and_tenant_isolation
    def gate_roles_and_tenant() -> None:
        tenant_ids = source_report["synthetic_uuids"]["user_data.tenants"]
        report.cross_tenant_probe = _check_roles_and_tenant_isolation(
            target,
            expected_matrix,
            tenant_ids[0],
            tenant_ids[1],
        )

    run_gate("roles_and_tenant_isolation", gate_roles_and_tenant)

    # Gate 8: rpo_rto_bounds
    def gate_rpo_rto() -> None:
        rto = report.measured_rto_seconds
        if rto is None or rto < 0 or rto > float(policy["max_rto_seconds"]):
            raise RestoreGateError(
                "rto_breach",
                f"measured RTO {rto}s exceeds max_rto_seconds={policy['max_rto_seconds']}s",
            )
        achieved_dt = parse_utc_iso(str(report.achieved_recovery_point_utc), field_name="achieved_recovery_point_utc")
        incident_dt = parse_utc_iso(snap_meta["incident_occurred_at_utc"], field_name="incident_occurred_at_utc")
        rpo = round((incident_dt - achieved_dt).total_seconds(), 6)
        report.measured_rpo_seconds = rpo
        if rpo < 0:
            raise RestoreGateError("rpo_breach", f"achieved recovery point {achieved_dt.isoformat()} is after incident")
        if rpo > float(policy["max_rpo_seconds"]):
            raise RestoreGateError(
                "rpo_breach",
                f"measured RPO {rpo}s exceeds max_rpo_seconds={policy['max_rpo_seconds']}s",
            )

    run_gate("rpo_rto_bounds", gate_rpo_rto)

    # Gate 9: independent_verification (ST01)
    def gate_independent_verification() -> None:
        if not effective_verifier or effective_verifier == effective_operator:
            raise RestoreGateError(
                "self_approval_denied",
                "independent verifier must be distinct from drill operator",
            )
        restored = report.restore_report
        if restored is None:
            raise RestoreGateError("source_restore_report_mismatch", "missing restore_report")
        for key in ("snapshot_ref", "migration_release_id", "approved_recovery_cutoff_utc", "lineage_counts"):
            if restored.get(key) != source_report.get(key):
                raise RestoreGateError("source_restore_report_mismatch", f"independent verification mismatch on {key}")
        report.promotion_eligible = True
        report.independent_signoff = {
            "operator_id": effective_operator,
            "independent_verifier_id": effective_verifier,
            "snapshot_ref": restored["snapshot_ref"],
            "approved_recovery_cutoff_utc": restored["approved_recovery_cutoff_utc"],
            "migration_release_id": restored["migration_release_id"],
            "cross_tenant_probe_passed": True,
            "deleted_data_reintroduced": False,
        }

    run_gate("independent_verification", gate_independent_verification)
    return report


# ---------------------------------------------------------------------------
# Built-in fixture suite & CLI
# ---------------------------------------------------------------------------


class _FixedStepClock:
    def __init__(self, step_seconds: float) -> None:
        self.step = step_seconds
        self.t = 0.0

    def __call__(self) -> float:
        self.t += self.step
        return self.t


def run_scenario(fixture: dict[str, Any], name: str) -> DrillReport:
    bundle = build_synthetic_bundle(fixture)
    key = bundle["policy"]["synthetic_key_material"]
    target = ScratchSqliteTarget()
    kwargs: dict[str, Any] = {"decryption_key": key, "clock": _FixedStepClock(0.05)}

    if name == "clean_isolated_restore":
        pass
    elif name == "reject_production_target":
        target = ScratchSqliteTarget(name="uad_production_primary", environment="production", is_scratch=False)
    elif name == "reject_non_empty_scratch_target":
        target.db.execute("CREATE TABLE leftover_scratch_table (id INTEGER PRIMARY KEY)")
    elif name == "reject_schema_version_mismatch":
        bundle["manifest"]["schema_version"] = "2.0.0"
    elif name == "reject_wrong_decryption_key":
        kwargs["decryption_key"] = bundle["policy"]["wrong_synthetic_key_material"]
    elif name == "reject_corrupt_artifact_digest":
        corrupted = bytearray(bundle["envelope"]["ciphertext"])
        corrupted[0] ^= 0xFF
        bundle["envelope"]["ciphertext"] = bytes(corrupted)
    elif name == "reject_unapproved_recovery_log":
        bundle["recovery_log"]["approved"] = False
    elif name == "reject_replay_past_approved_cutoff":
        kwargs["replay_until_utc"] = "2026-12-01T01:30:00+00:00"
    elif name == "reject_cross_tenant_isolation_breach":
        target.rls_enabled_tables.discard("user_data.devices")
    elif name == "reject_rto_breach":
        kwargs["clock"] = _FixedStepClock(120.0)
    elif name == "reject_rpo_breach":
        bundle["snapshot_metadata"]["incident_occurred_at_utc"] = "2026-12-02T12:00:00+00:00"
    elif name == "reject_operator_self_approval":
        kwargs["independent_verifier_id"] = bundle["snapshot_metadata"]["operator_id"]
    else:
        raise ValueError(f"unknown drill scenario: {name}")

    return run_isolated_restore_drill(bundle, target, **kwargs)


def run_fixture_suite(fixture_path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    fixture = load_json(fixture_path)
    failures: list[str] = []
    results: list[dict[str, Any]] = []
    for case in fixture["drill_scenarios"]:
        report = run_scenario(fixture, case["name"])
        if report.promotion_eligible != case["expected_promotable"]:
            failures.append(f"{case['name']}: promotion_eligible={report.promotion_eligible}")
        if report.failed_gate != case["expected_failed_gate"]:
            failures.append(f"{case['name']}: failed_gate={report.failed_gate!r} != {case['expected_failed_gate']!r}")
        if report.error_code != case["expected_error_code"]:
            failures.append(f"{case['name']}: error_code={report.error_code!r} != {case['expected_error_code']!r}")
        results.append(
            {
                "name": case["name"],
                "promotion_eligible": report.promotion_eligible,
                "failed_gate": report.failed_gate,
                "error_code": report.error_code,
                "target_mutated": report.target_mutated,
                "measured_rto_seconds": report.measured_rto_seconds,
                "measured_rpo_seconds": report.measured_rpo_seconds,
            }
        )
    return {
        "work_item": fixture["work_item"],
        "issue_number": fixture["issue_number"],
        "synthetic_only": fixture["synthetic_only"],
        "scenario_count": len(results),
        "passed": not failures,
        "failures": failures,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run offline synthetic isolated restore drill suite.")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE_PATH)
    args = parser.parse_args(argv)
    summary = run_fixture_suite(args.fixture)
    print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
