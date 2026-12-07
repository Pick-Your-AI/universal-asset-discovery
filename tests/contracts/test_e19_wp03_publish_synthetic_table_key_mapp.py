"""Offline stdlib-only contract tests for UAD-E19-WP03-T01 (#1412) and ST01 (#1433).

Validates ``docs/data-model/lineage.md`` and its companion synthetic fixture
``tests/fixtures/data-model/e19-wp03-t01/synthetic-table-key-lineage.json``
against a disposable SQLite schema and the repository's three-collection,
deduplication, and provenance-lineage contracts:

  - Device UUID (``device_id``) and installation identity (``installation_id``)
    map strictly into ``user_data``.
  - Source replay identifies dedupe keys (``(tenant_id, source_id, source_record_id)``
    and ``uad-idem-v1/...``) and preserves both ``observed_at`` and ``ingested_at``.
  - Product tables (``hardware_catalog``, ``software_catalog``) contain no unit
    serial keys or unit identifiers at any nesting depth.
  - Unknown matches stay source-specific (``catalog_id = NULL``,
    ``match_confidence = NULL``, ``quality_state = 'unknown'``) with zero
    invented catalog rows.
  - Multi-tenant queries using overlapping source names and overlapping
    ``source_record_id`` values preserve tenant isolation and keep one
    ``device_id`` UUID across distinct observations.
  - Passive discovery consent never implies compute participation.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_deduplication.deduplication import DedupLedger, content_digest, scoped_key
from uad_provenance.source_provenance import canonical, match_id, sha256

DOC_PATH = ROOT / "docs" / "data-model" / "lineage.md"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "data-model"
    / "e19-wp03-t01"
    / "synthetic-table-key-lineage.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

THREE_COLLECTIONS_PATH = (
    ROOT / "docs" / "data-model" / "three-collection-architecture" / "three_collections.py"
)
INGEST_LINEAGE_PATH = (
    ROOT / "services" / "ingest" / "provenance" / "lineage" / "ingest_lineage.py"
)
INGEST_IDEMPOTENCY_PATH = (
    ROOT / "services" / "ingest" / "dedup" / "idempotency" / "ingest_idempotency.py"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


THREE_COLLECTIONS = _load_module("uad_e19_wp03_three_collections", THREE_COLLECTIONS_PATH)
INGEST_LINEAGE = _load_module("uad_e19_wp03_ingest_lineage", INGEST_LINEAGE_PATH)
INGEST_IDEMPOTENCY = _load_module("uad_e19_wp03_ingest_idempotency", INGEST_IDEMPOTENCY_PATH)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

FORBIDDEN_UNIT_KEYS = frozenset(
    {
        "serial_number",
        "serial",
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_value",
        "raw_payload",
    }
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _extract_block(markdown_text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert markdown_text.count(begin) == 1, f"missing or duplicate {begin}"
    assert markdown_text.count(end) == 1, f"missing or duplicate {end}"
    return markdown_text.split(begin, 1)[1].split(end, 1)[0].strip()


def _extract_sql_block(markdown_text: str, name: str) -> str:
    raw = _extract_block(markdown_text, name)
    match = re.fullmatch(r"```sql\n(.*?)\n```", raw, flags=re.DOTALL)
    assert match is not None, f"block {name} must contain a single ```sql fenced block"
    return match.group(1).strip()


def _has_no_unit_keys(raw_json: str) -> int:
    """Return 1 if JSON object contains zero unit/serial keys at any depth, else 0."""
    try:
        doc = json.loads(raw_json)
    except (TypeError, ValueError):
        return 0
    if not isinstance(doc, dict):
        return 0

    def _walk(node: Any) -> bool:
        if isinstance(node, dict):
            for key, value in node.items():
                low = str(key).lower()
                if "serial" in low or low in FORBIDDEN_UNIT_KEYS:
                    return False
                if not _walk(value):
                    return False
        elif isinstance(node, list):
            for item in node:
                if not _walk(item):
                    return False
        return True

    return 1 if _walk(doc) else 0


def _assert_catalog_table_columns_clean(conn: sqlite3.Connection) -> None:
    """Mirror PostgreSQL event trigger hardware_catalog_no_unit_columns for all catalog tables."""
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND (name LIKE 'hardware_catalog_%' OR name LIKE 'software_catalog_%')"
    ).fetchall()
    for (table_name,) in tables:
        cols = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        for col in cols:
            col_name = col[1].lower()
            if "serial" in col_name or col_name in FORBIDDEN_UNIT_KEYS:
                raise AssertionError(
                    f"forbidden unit/serial column {col_name!r} in catalog table {table_name}"
                )


def _create_disposable_schema() -> sqlite3.Connection:
    """Build an in-memory disposable schema mirroring PostgreSQL constraints."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.create_function("no_unit_keys", 1, _has_no_unit_keys)

    conn.executescript(
        """
        CREATE TABLE user_data_tenants (
            tenant_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        );

        CREATE TABLE user_data_tenant_members (
            tenant_id TEXT NOT NULL REFERENCES user_data_tenants (tenant_id),
            member_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
            effective_from TEXT NOT NULL,
            effective_to TEXT NULL CHECK (effective_to IS NULL OR effective_to > effective_from),
            PRIMARY KEY (tenant_id, member_id)
        );

        CREATE TABLE user_data_consent_events (
            tenant_id TEXT NOT NULL,
            consent_event_id TEXT NOT NULL,
            member_id TEXT NOT NULL,
            purpose TEXT NOT NULL CHECK (purpose IN ('passive_discovery', 'compute_participation')),
            decision TEXT NOT NULL CHECK (decision IN ('granted', 'revoked')),
            recorded_at TEXT NOT NULL,
            supersedes_event_id TEXT NULL,
            PRIMARY KEY (tenant_id, consent_event_id),
            FOREIGN KEY (tenant_id, member_id) REFERENCES user_data_tenant_members (tenant_id, member_id)
        );

        CREATE TABLE user_data_devices (
            device_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES user_data_tenants (tenant_id),
            created_at TEXT NOT NULL,
            UNIQUE (device_id, tenant_id)
        );

        CREATE TABLE user_data_device_identifiers (
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            namespace TEXT NOT NULL CHECK (length(namespace) BETWEEN 1 AND 64),
            identifier TEXT NOT NULL CHECK (length(identifier) BETWEEN 1 AND 256),
            source_id TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, namespace, identifier),
            FOREIGN KEY (device_id, tenant_id) REFERENCES user_data_devices (device_id, tenant_id)
        );

        CREATE TABLE user_data_raw_envelopes (
            envelope_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
            observed_at TEXT NOT NULL,
            ingested_at TEXT NOT NULL CHECK (ingested_at >= observed_at),
            collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
            schema_version TEXT NOT NULL CHECK (schema_version = '1.0.0'),
            raw_value TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
            UNIQUE (envelope_id, tenant_id),
            UNIQUE (tenant_id, source_id, source_record_id),
            FOREIGN KEY (device_id, tenant_id) REFERENCES user_data_devices (device_id, tenant_id)
        );

        CREATE TRIGGER raw_envelopes_append_only_update
        BEFORE UPDATE ON user_data_raw_envelopes
        BEGIN
            SELECT RAISE(ABORT, 'user_data.raw_envelopes is append-only: UPDATE refused');
        END;

        CREATE TRIGGER raw_envelopes_append_only_delete
        BEFORE DELETE ON user_data_raw_envelopes
        BEGIN
            SELECT RAISE(ABORT, 'user_data.raw_envelopes is append-only: DELETE refused');
        END;

        CREATE TABLE user_data_observations (
            observation_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            envelope_id TEXT NOT NULL UNIQUE,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
            observed_at TEXT NOT NULL,
            ingested_at TEXT NOT NULL CHECK (ingested_at >= observed_at),
            collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
            schema_version TEXT NOT NULL CHECK (schema_version = '1.0.0'),
            normalized_value TEXT NOT NULL,
            catalog_id TEXT NULL,
            match_confidence REAL NULL CHECK (match_confidence IS NULL OR (match_confidence >= 0.0 AND match_confidence <= 1.0)),
            quality_state TEXT NULL CHECK (quality_state IN ('observed', 'partial', 'unknown', 'conflicting')),
            quality_reasons TEXT NOT NULL DEFAULT '[]',
            CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
            FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data_raw_envelopes (envelope_id, tenant_id),
            FOREIGN KEY (device_id, tenant_id) REFERENCES user_data_devices (device_id, tenant_id)
        );

        CREATE TABLE user_data_software_installations (
            tenant_id TEXT NOT NULL,
            installation_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            envelope_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
            observed_at TEXT NULL,
            ingested_at TEXT NOT NULL CHECK (observed_at IS NULL OR ingested_at >= observed_at),
            collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
            schema_version TEXT NOT NULL CHECK (length(schema_version) >= 1),
            normalized_value TEXT NOT NULL,
            software_catalog_id TEXT NULL,
            match_confidence REAL NULL CHECK (match_confidence IS NULL OR (match_confidence >= 0.0 AND match_confidence <= 1.0)),
            PRIMARY KEY (tenant_id, installation_id),
            CHECK ((software_catalog_id IS NULL) = (match_confidence IS NULL)),
            FOREIGN KEY (device_id, tenant_id) REFERENCES user_data_devices (device_id, tenant_id),
            FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data_raw_envelopes (envelope_id, tenant_id)
        );

        CREATE TRIGGER software_installations_append_only_update
        BEFORE UPDATE ON user_data_software_installations
        BEGIN
            SELECT RAISE(ABORT, 'user_data.software_installations is append-only: UPDATE refused');
        END;

        CREATE TRIGGER software_installations_append_only_delete
        BEFORE DELETE ON user_data_software_installations
        BEGIN
            SELECT RAISE(ABORT, 'user_data.software_installations is append-only: DELETE refused');
        END;

        CREATE TABLE hardware_catalog_hardware_products (
            product_id TEXT PRIMARY KEY,
            manufacturer TEXT NOT NULL,
            model_name TEXT NOT NULL,
            specs TEXT NOT NULL DEFAULT '{}' CHECK (no_unit_keys(specs) = 1)
        );

        CREATE TABLE software_catalog_software_releases (
            release_id TEXT PRIMARY KEY,
            publisher TEXT NOT NULL,
            product_name TEXT NOT NULL,
            version TEXT NOT NULL,
            metadata TEXT NOT NULL DEFAULT '{}' CHECK (no_unit_keys(metadata) = 1)
        );
        """
    )
    _assert_catalog_table_columns_clean(conn)
    return conn


def _seed_disposable_schema(conn: sqlite3.Connection, dataset: dict[str, Any]) -> None:
    for tenant in dataset["tenants"]:
        conn.execute(
            "INSERT INTO user_data_tenants (tenant_id, created_at) VALUES (?, ?)",
            (tenant["tenant_id"], tenant["created_at"]),
        )
    for member in dataset["tenant_members"]:
        conn.execute(
            "INSERT INTO user_data_tenant_members (tenant_id, member_id, role, effective_from, effective_to) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                member["tenant_id"],
                member["member_id"],
                member["role"],
                member["effective_from"],
                member["effective_to"],
            ),
        )
    for event in dataset["consent_events"]:
        conn.execute(
            "INSERT INTO user_data_consent_events "
            "(tenant_id, consent_event_id, member_id, purpose, decision, recorded_at, supersedes_event_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                event["tenant_id"],
                event["consent_event_id"],
                event["member_id"],
                event["purpose"],
                event["decision"],
                event["recorded_at"],
                event["supersedes_event_id"],
            ),
        )
    for device in dataset["devices"]:
        conn.execute(
            "INSERT INTO user_data_devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
            (device["device_id"], device["tenant_id"], device["created_at"]),
        )
    for ident in dataset["device_identifiers"]:
        conn.execute(
            "INSERT INTO user_data_device_identifiers "
            "(tenant_id, device_id, namespace, identifier, source_id, first_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                ident["tenant_id"],
                ident["device_id"],
                ident["namespace"],
                ident["identifier"],
                ident["source_id"],
                ident["first_seen_at"],
            ),
        )
    for hw in dataset["hardware_catalog"]["hardware_products"]:
        conn.execute(
            "INSERT INTO hardware_catalog_hardware_products (product_id, manufacturer, model_name, specs) "
            "VALUES (?, ?, ?, ?)",
            (hw["product_id"], hw["manufacturer"], hw["model_name"], json.dumps(hw["specs"])),
        )
    for sw in dataset["software_catalog"]["software_releases"]:
        conn.execute(
            "INSERT INTO software_catalog_software_releases (release_id, publisher, product_name, version, metadata) "
            "VALUES (?, ?, ?, ?, ?)",
            (sw["release_id"], sw["publisher"], sw["product_name"], sw["version"], json.dumps(sw["metadata"])),
        )
    for env in dataset["raw_envelopes"]:
        conn.execute(
            "INSERT INTO user_data_raw_envelopes "
            "(envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, "
            "ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                env["envelope_id"],
                env["tenant_id"],
                env["device_id"],
                env["source_id"],
                env["source_record_id"],
                env["observed_at"],
                env["ingested_at"],
                env["collector_version"],
                env["schema_version"],
                canonical(env["raw_value"]).decode("utf-8"),
                env["payload_sha256"],
            ),
        )
    for obs in dataset["observations"]:
        conn.execute(
            "INSERT INTO user_data_observations "
            "(observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id, "
            "observed_at, ingested_at, collector_version, schema_version, normalized_value, "
            "catalog_id, match_confidence, quality_state, quality_reasons) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                obs["observation_id"],
                obs["tenant_id"],
                obs["device_id"],
                obs["envelope_id"],
                obs["source_id"],
                obs["source_record_id"],
                obs["observed_at"],
                obs["ingested_at"],
                obs["collector_version"],
                obs["schema_version"],
                json.dumps(obs["normalized_value"], sort_keys=True),
                obs["catalog_id"],
                obs["match_confidence"],
                obs["quality_state"],
                json.dumps(obs["quality_reasons"]),
            ),
        )
    for inst in dataset["software_installations"]:
        conn.execute(
            "INSERT INTO user_data_software_installations "
            "(tenant_id, installation_id, device_id, envelope_id, source_id, source_record_id, "
            "observed_at, ingested_at, collector_version, schema_version, normalized_value, "
            "software_catalog_id, match_confidence) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                inst["tenant_id"],
                inst["installation_id"],
                inst["device_id"],
                inst["envelope_id"],
                inst["source_id"],
                inst["source_record_id"],
                inst["observed_at"],
                inst["ingested_at"],
                inst["collector_version"],
                inst["schema_version"],
                json.dumps(inst["normalized_value"], sort_keys=True),
                inst["software_catalog_id"],
                inst["match_confidence"],
            ),
        )
    conn.commit()


def _has_active_consent(conn: sqlite3.Connection, tenant_id: str, purpose: str) -> bool:
    row = conn.execute(
        "SELECT decision FROM user_data_consent_events "
        "WHERE tenant_id = ? AND purpose = ? "
        "ORDER BY recorded_at DESC LIMIT 1",
        (tenant_id, purpose),
    ).fetchone()
    return row is not None and row["decision"] == "granted"


# ---------------------------------------------------------------------------
# 1. Documentation, source pins, and synthetic hygiene
# ---------------------------------------------------------------------------

def test_doc_exists_and_all_relative_links_resolve() -> None:
    assert DOC_PATH.is_file(), "docs/data-model/lineage.md must exist"
    text = DOC_PATH.read_text(encoding="utf-8")
    doc_dir = DOC_PATH.parent

    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text)
        if not m.group(1).strip().startswith(("http://", "https://"))
    ]
    assert len(links) >= 15, "lineage.md must pin its repository sources"
    for target in links:
        resolved = (doc_dir / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken markdown link {target!r}"
        assert resolved.is_relative_to(ROOT), f"link escapes repo root: {target!r}"

    for pinned in FIXTURE["pinned_sources"]:
        assert (ROOT / pinned).is_file(), f"pinned source missing: {pinned}"
        assert Path(pinned).name in text, f"doc must reference pinned source {pinned}"


def test_documented_schema_and_key_tables_match_source_migrations() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    ownership_block = _extract_block(text, "schema-ownership-table")
    key_block = _extract_block(text, "key-mapping-table")

    for schema_name, info in FIXTURE["schemas"].items():
        assert f"`{schema_name}`" in ownership_block
        for table in info["tables"]:
            assert table in ownership_block, f"missing table {table} in schema ownership table"

    for required_token in (
        "UNIQUE (tenant_id, source_id, source_record_id)",
        "uad-idem-v1/",
        "uad-match-v1/",
        "(tenant_id, installation_id)",
        "(tenant_id, namespace, identifier)",
        "payload_sha256",
    ):
        assert required_token in key_block

    base_sql = (ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql").read_text(
        encoding="utf-8"
    )
    user_sql = (ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql").read_text(
        encoding="utf-8"
    )
    assert "UNIQUE (tenant_id, source_id, source_record_id)" in base_sql
    assert "PRIMARY KEY (tenant_id, installation_id)" in user_sql
    assert "PRIMARY KEY (tenant_id, namespace, identifier)" in user_sql


def test_fixture_synthetic_hygiene_and_observation_envelope_contract() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_real_device_values"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] == "off"
    assert FIXTURE["run_permission_implied"] is False

    required = set(OBS_SCHEMA["required"])
    dataset = FIXTURE["synthetic_dataset"]
    env_by_id = {row["envelope_id"]: row for row in dataset["raw_envelopes"]}

    for obs in dataset["observations"]:
        env = env_by_id[obs["envelope_id"]]
        envelope_view = {
            "source_id": obs["source_id"],
            "source_record_id": obs["source_record_id"],
            "device_id": obs["device_id"],
            "observation_id": obs["observation_id"],
            "observed_at": obs["observed_at"],
            "ingested_at": obs["ingested_at"],
            "collector_version": obs["collector_version"],
            "schema_version": obs["schema_version"],
            "raw_value": env["raw_value"],
            "normalized_value": obs["normalized_value"],
            "catalog_id": obs["catalog_id"],
            "match_confidence": obs["match_confidence"],
        }
        assert required <= envelope_view.keys()
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.match(envelope_view[uuid_field]), uuid_field
        if obs["catalog_id"] is None:
            assert obs["match_confidence"] is None


def test_three_collections_validator_accepts_synthetic_dataset() -> None:
    dataset = FIXTURE["synthetic_dataset"]
    normalized = {
        "user_data": {
            "device": [
                {"id": d["device_id"], "tenant_id": d["tenant_id"], "device_id": d["device_id"]}
                for d in dataset["devices"]
            ],
            "observation": [
                {
                    "id": o["observation_id"],
                    "tenant_id": o["tenant_id"],
                    "device_id": o["device_id"],
                    **(
                        {"hardware_catalog_id": o["catalog_id"]}
                        if o["catalog_id"] and o["catalog_id"].startswith("d1")
                        else {}
                    ),
                    **(
                        {"software_catalog_id": o["catalog_id"]}
                        if o["catalog_id"] and o["catalog_id"].startswith("e1")
                        else {}
                    ),
                }
                for o in dataset["observations"]
            ],
            "installation": [
                {
                    "id": s["installation_id"],
                    "tenant_id": s["tenant_id"],
                    "device_id": s["device_id"],
                    **(
                        {"software_catalog_id": s["software_catalog_id"]}
                        if s["software_catalog_id"]
                        else {}
                    ),
                }
                for s in dataset["software_installations"]
            ],
        },
        "hardware_catalog": {
            "hardware_products": [
                {"id": hw["product_id"], "manufacturer": hw["manufacturer"], "specs": hw["specs"]}
                for hw in dataset["hardware_catalog"]["hardware_products"]
            ]
        },
        "software_catalog": {
            "software_releases": [
                {"id": sw["release_id"], "publisher": sw["publisher"], "metadata": sw["metadata"]}
                for sw in dataset["software_catalog"]["software_releases"]
            ]
        },
    }
    violations = THREE_COLLECTIONS.validate_dataset(normalized)
    assert violations == []


# ---------------------------------------------------------------------------
# 2. Disposable-schema validation, multi-tenant joins, and source replay
# ---------------------------------------------------------------------------

def test_disposable_schema_multi_tenant_joins_and_single_device_uuid() -> None:
    conn = _create_disposable_schema()
    _seed_disposable_schema(conn, FIXTURE["synthetic_dataset"])

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    lineage_sql = _extract_sql_block(doc_text, "sql-tenant-lineage-join")
    install_sql = _extract_sql_block(doc_text, "sql-tenant-installations-join")

    tenant_alpha = "10000000-0000-4000-8000-000000000001"
    tenant_beta = "20000000-0000-4000-8000-000000000002"
    expected_counts = FIXTURE["expected_query_results"]

    alpha_rows = conn.execute(lineage_sql, {"tenant_id": tenant_alpha}).fetchall()
    beta_rows = conn.execute(lineage_sql, {"tenant_id": tenant_beta}).fetchall()
    alpha_installs = conn.execute(install_sql, {"tenant_id": tenant_alpha}).fetchall()
    beta_installs = conn.execute(install_sql, {"tenant_id": tenant_beta}).fetchall()

    assert len(alpha_rows) == expected_counts["tenant_alpha_observation_count"]
    assert len({r["device_id"] for r in alpha_rows}) == expected_counts["tenant_alpha_distinct_device_count"]
    assert all(r["tenant_id"] == tenant_alpha for r in alpha_rows)
    assert all(r["device_id"] == "a1000000-0000-4000-8000-000000000001" for r in alpha_rows)

    # Distinct sources on one device UUID preserve separate observed_at and ingested_at clocks.
    clocks = [(r["source_record_id"], r["observed_at"], r["ingested_at"]) for r in alpha_rows]
    assert clocks == [
        ("synthetic-rec-001", "2026-01-01T08:00:00Z", "2026-01-01T14:30:00Z"),
        ("synthetic-rec-002", "2026-01-01T08:05:00Z", "2026-01-01T14:31:00Z"),
        ("synthetic-rec-003", "2026-01-01T08:10:00Z", "2026-01-01T14:32:00Z"),
    ]

    # Unknown match stays source-specific: catalog_id & match_confidence stay NULL, zero catalog joins.
    unknown_rows = [r for r in alpha_rows if r["quality_state"] == "unknown"]
    assert len(unknown_rows) == expected_counts["tenant_alpha_unknown_match_count"]
    u = unknown_rows[0]
    assert u["source_record_id"] == "synthetic-rec-003"
    assert u["catalog_id"] is None
    assert u["match_confidence"] is None
    assert u["hw_manufacturer"] is None
    assert u["sw_product_name"] is None
    assert conn.execute("SELECT COUNT(*) FROM hardware_catalog_hardware_products").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM software_catalog_software_releases").fetchone()[0] == 1

    # Overlapping source_id and source_record_id across tenants never leaks across tenant boundary.
    assert len(beta_rows) == expected_counts["tenant_beta_observation_count"]
    assert len({r["device_id"] for r in beta_rows}) == expected_counts["tenant_beta_distinct_device_count"]
    assert beta_rows[0]["tenant_id"] == tenant_beta
    assert beta_rows[0]["source_record_id"] == "synthetic-rec-001"
    assert beta_rows[0]["source_id"] == alpha_rows[0]["source_id"]
    assert beta_rows[0]["device_id"] == "b2000000-0000-4000-8000-000000000001"
    assert (beta_rows[0]["observed_at"], beta_rows[0]["ingested_at"]) == (
        "2026-01-01T09:00:00Z",
        "2026-01-01T15:00:00Z",
    )

    # Installation identity joins cleanly in user_data; unmatched keeps observed_at NULL.
    assert len(alpha_installs) == expected_counts["tenant_alpha_installation_count"]
    assert len(beta_installs) == 0
    matched_inst, unmatched_inst = alpha_installs
    assert matched_inst["software_catalog_id"] == "e1000000-0000-4000-8000-000000000001"
    assert matched_inst["product_name"] == "example-fah-client"
    assert unmatched_inst["observed_at"] is None
    assert unmatched_inst["ingested_at"] == "2026-01-01T14:32:00Z"
    assert unmatched_inst["software_catalog_id"] is None
    assert unmatched_inst["match_confidence"] is None
    assert unmatched_inst["product_name"] is None


def test_source_replay_identifies_dedupe_keys_and_preserves_both_clocks() -> None:
    conn = _create_disposable_schema()
    dataset = FIXTURE["synthetic_dataset"]
    _seed_disposable_schema(conn, dataset)

    ledger = DedupLedger()
    idempotency_store = INGEST_IDEMPOTENCY.IngestIdempotencyStore()
    lineage_stores_by_tenant: dict[str, dict[tuple[str, str], Any]] = {}

    # Seed initial deliveries from fixture.
    for env in dataset["raw_envelopes"]:
        raw_bytes = canonical(env["raw_value"])
        computed_sha = sha256(raw_bytes)
        assert computed_sha == f"sha256:{env['payload_sha256']}"
        computed_idem = scoped_key(env["tenant_id"], env["source_id"], env["source_record_id"])
        assert computed_idem == env["idempotency_key"]
        computed_match = match_id(
            env["tenant_id"], env["source_id"], env["source_record_id"], computed_sha
        )
        assert computed_match == env["match_id"]

        outcome = ledger.deliver(
            {
                "tenant_id": env["tenant_id"],
                "source_id": env["source_id"],
                "source_record_id": env["source_record_id"],
                "idempotency_key": computed_idem,
                "observation_id": env["envelope_id"],
                "delivered_at": env["ingested_at"],
                "payload": raw_bytes,
            }
        )
        assert outcome == "accepted"

        ns = INGEST_IDEMPOTENCY.AuthenticatedNamespace(env["tenant_id"], env["source_id"])
        binding = INGEST_IDEMPOTENCY.bind(ns, env["source_record_id"], env["raw_value"])
        receipt = idempotency_store.deliver(binding)
        assert receipt.outcome == "accepted"

        lin = INGEST_LINEAGE.build_lineage(
            {**env, "payload_sha256": computed_sha},
            raw_reference=f"user_data/raw_envelopes/{env['envelope_id']}",
        )
        tenant_lineage = lineage_stores_by_tenant.setdefault(env["tenant_id"], {})
        _, action = INGEST_LINEAGE.merge_into_store(tenant_lineage, lin)
        assert action == "new"

    # Idempotent replay of Alpha synthetic-rec-001 at a later ingested_at.
    replay = FIXTURE["replay_scenarios"]["idempotent_replay"]
    replay_bytes = canonical(replay["raw_value"])
    replay_idem = scoped_key(replay["tenant_id"], replay["source_id"], replay["source_record_id"])
    assert ledger.deliver(
        {
            "tenant_id": replay["tenant_id"],
            "source_id": replay["source_id"],
            "source_record_id": replay["source_record_id"],
            "idempotency_key": replay_idem,
            "observation_id": "f1000000-0000-4000-8000-000000000099",
            "delivered_at": replay["replayed_ingested_at"],
            "payload": replay_bytes,
        }
    ) == replay["expected_outcome"]

    # Disposable schema rejects duplicate insert on UNIQUE (tenant_id, source_id, source_record_id).
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO user_data_raw_envelopes "
            "(envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, "
            "ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "f1000000-0000-4000-8000-000000000099",
                replay["tenant_id"],
                replay["device_id"],
                replay["source_id"],
                replay["source_record_id"],
                replay["replayed_observed_at"],
                replay["replayed_ingested_at"],
                "fixture-1.0.0",
                "1.0.0",
                replay_bytes.decode("utf-8"),
                content_digest(replay_bytes).split(":", 1)[1],
            ),
        )

    # Original clocks and count remain intact.
    row = conn.execute(
        "SELECT observed_at, ingested_at, payload_sha256 FROM user_data_raw_envelopes "
        "WHERE tenant_id = ? AND source_id = ? AND source_record_id = ?",
        (replay["tenant_id"], replay["source_id"], replay["source_record_id"]),
    ).fetchone()
    assert row["observed_at"] == replay["expected_preserved_observed_at"]
    assert row["ingested_at"] == replay["expected_preserved_ingested_at"]
    alpha_count = conn.execute(
        "SELECT COUNT(*) FROM user_data_raw_envelopes WHERE tenant_id = ?",
        (replay["tenant_id"],),
    ).fetchone()[0]
    assert alpha_count == replay["expected_envelope_count_for_tenant"]

    # Conflicting replay: same dedupe key, altered payload -> conflict recorded without overwrite.
    conflict = FIXTURE["replay_scenarios"]["conflicting_replay"]
    conflict_bytes = canonical(conflict["raw_value"])
    conflict_sha_hex = sha256(conflict_bytes).split(":", 1)[1]
    assert conflict_sha_hex == conflict["expected_payload_sha256"]
    assert ledger.deliver(
        {
            "tenant_id": conflict["tenant_id"],
            "source_id": conflict["source_id"],
            "source_record_id": conflict["source_record_id"],
            "idempotency_key": replay_idem,
            "observation_id": "f1000000-0000-4000-8000-000000000098",
            "delivered_at": conflict["replayed_ingested_at"],
            "payload": conflict_bytes,
        }
    ) == conflict["expected_outcome"]
    assert ledger.record(replay_idem)["first_digest"] == f"sha256:{conflict['expected_prior_preserved_sha256']}"

    conflict_lineage = INGEST_LINEAGE.build_lineage(
        {
            "source_id": conflict["source_id"],
            "source_record_id": conflict["source_record_id"],
            "device_id": conflict["device_id"],
            "observed_at": conflict["replayed_observed_at"],
            "ingested_at": conflict["replayed_ingested_at"],
            "collector_version": "fixture-1.0.0",
            "schema_version": "1.0.0",
            "raw_value": conflict["raw_value"],
        },
        raw_reference="user_data/raw_envelopes/f1000000-0000-4000-8000-000000000098",
    )
    with pytest.raises(INGEST_LINEAGE.ProvenanceConflict):
        INGEST_LINEAGE.merge_into_store(
            lineage_stores_by_tenant[conflict["tenant_id"]], conflict_lineage
        )


# ---------------------------------------------------------------------------
# 3. Negative & boundary controls (fail-closed)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_key,bad_value",
    [
        ("serial_number", "synthetic-serial-001"),
        ("unit_serial", "synthetic-serial-002"),
        ("device_id", "a1000000-0000-4000-8000-000000000001"),
        ("tenant_id", "10000000-0000-4000-8000-000000000001"),
        ("raw_payload", {"synthetic": True}),
        ("mac_address", "02:00:00:00:00:01"),
    ],
)
def test_product_tables_reject_unit_and_serial_keys(bad_key: str, bad_value: Any) -> None:
    conn = _create_disposable_schema()
    nested_payload = json.dumps({"nested": {bad_key: bad_value}})

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO hardware_catalog_hardware_products (product_id, manufacturer, model_name, specs) "
            "VALUES (?, ?, ?, ?)",
            ("d1000000-0000-4000-8000-000000000099", "ExampleSilicon", "BadModel", nested_payload),
        )

    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO software_catalog_software_releases (release_id, publisher, product_name, version, metadata) "
            "VALUES (?, ?, ?, ?, ?)",
            ("e1000000-0000-4000-8000-000000000099", "ExamplePub", "bad-app", "1.0.0", nested_payload),
        )

    bad_dataset = copy.deepcopy(
        {
            "user_data": {},
            "hardware_catalog": {
                "hardware_products": [
                    {
                        "id": "d1000000-0000-4000-8000-000000000099",
                        "specs": {"nested": {bad_key: bad_value}},
                    }
                ]
            },
            "software_catalog": {},
        }
    )
    if "serial" in bad_key or bad_key in {
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "raw_value",
        "raw_payload",
    }:
        codes = {v.code for v in THREE_COLLECTIONS.validate_dataset(bad_dataset)}
        assert "catalog_forbidden_field" in codes


def test_catalog_table_ddl_with_serial_column_is_rejected() -> None:
    conn = _create_disposable_schema()
    conn.execute(
        "CREATE TABLE hardware_catalog_bad_table (product_id TEXT PRIMARY KEY, unit_serial TEXT);"
    )
    with pytest.raises(AssertionError, match="forbidden unit/serial column"):
        _assert_catalog_table_columns_clean(conn)


def test_cross_tenant_reference_and_confidence_without_catalog_fail_closed() -> None:
    conn = _create_disposable_schema()
    _seed_disposable_schema(conn, FIXTURE["synthetic_dataset"])

    # Cross-tenant device FK fails closed.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO user_data_raw_envelopes "
            "(envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, "
            "ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "f1000000-0000-4000-8000-000000000088",
                "10000000-0000-4000-8000-000000000001",
                "b2000000-0000-4000-8000-000000000001",  # belongs to tenant_beta
                "c0000000-0000-4000-8000-000000000001",
                "synthetic-rec-cross-tenant",
                "2026-01-01T08:00:00Z",
                "2026-01-01T14:30:00Z",
                "fixture-1.0.0",
                "1.0.0",
                "{}",
                "0" * 64,
            ),
        )

    # Confidence without catalog_id fails closed on observations and software_installations.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO user_data_observations "
            "(observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id, "
            "observed_at, ingested_at, collector_version, schema_version, normalized_value, "
            "catalog_id, match_confidence, quality_state, quality_reasons) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "a2000000-0000-4000-8000-000000000088",
                "10000000-0000-4000-8000-000000000001",
                "a1000000-0000-4000-8000-000000000001",
                "f1000000-0000-4000-8000-000000000001",
                "c0000000-0000-4000-8000-000000000001",
                "synthetic-rec-001",
                "2026-01-01T08:00:00Z",
                "2026-01-01T14:30:00Z",
                "fixture-1.0.0",
                "1.0.0",
                "{}",
                None,
                0.75,
                "unknown",
                "[]",
            ),
        )


def test_clocks_lineage_append_only_and_consent_boundaries_fail_closed() -> None:
    conn = _create_disposable_schema()
    _seed_disposable_schema(conn, FIXTURE["synthetic_dataset"])

    # Skewed clock (ingested_at < observed_at) fails closed in schema and build_lineage.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO user_data_raw_envelopes "
            "(envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, "
            "ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "f1000000-0000-4000-8000-000000000077",
                "10000000-0000-4000-8000-000000000001",
                "a1000000-0000-4000-8000-000000000001",
                "c0000000-0000-4000-8000-000000000001",
                "synthetic-rec-skew",
                "2026-01-02T10:00:00Z",
                "2026-01-01T10:00:00Z",
                "fixture-1.0.0",
                "1.0.0",
                "{}",
                "0" * 64,
            ),
        )

    base_env = copy.deepcopy(FIXTURE["synthetic_dataset"]["raw_envelopes"][0])
    with pytest.raises(INGEST_LINEAGE.MissingObservedAt):
        missing_obs = dict(base_env)
        missing_obs.pop("observed_at")
        INGEST_LINEAGE.build_lineage(missing_obs)

    with pytest.raises(INGEST_LINEAGE.LineageError, match="timestamp_skew"):
        skewed = dict(base_env, observed_at="2026-01-02T10:00:00Z", ingested_at="2026-01-01T10:00:00Z")
        INGEST_LINEAGE.build_lineage(skewed)

    with pytest.raises(INGEST_LINEAGE.DigestMismatch):
        tampered = dict(base_env, payload_sha256="sha256:" + "f" * 64)
        INGEST_LINEAGE.build_lineage(tampered)

    # Append-only raw_envelopes & software_installations reject UPDATE and DELETE.
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute(
            "UPDATE user_data_raw_envelopes SET ingested_at = '2026-01-09T00:00:00Z' "
            "WHERE envelope_id = 'f1000000-0000-4000-8000-000000000001'"
        )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute(
            "DELETE FROM user_data_software_installations "
            "WHERE installation_id = 'a4000000-0000-4000-8000-000000000001'"
        )

    # Passive discovery consent never implies compute participation.
    tenant_alpha = "10000000-0000-4000-8000-000000000001"
    assert _has_active_consent(conn, tenant_alpha, "passive_discovery") is True
    assert _has_active_consent(conn, tenant_alpha, "compute_participation") is False
