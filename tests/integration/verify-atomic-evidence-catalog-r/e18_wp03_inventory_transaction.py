#!/usr/bin/env python3
"""Atomic evidence and catalog reference persistence harness (UAD-E18-WP03-T01, #1345).

Verifies atomic binding of ``user_data`` observations and raw-evidence pointers
to ``hardware_catalog`` and ``software_catalog`` references with full source
lineage intact, using Python 3.12+ standard library only.

Offline mode (default) executes against a disposable three-schema SQLite
sandbox (separate ``user_data.sqlite3``, ``hardware_catalog.sqlite3``, and
``software_catalog.sqlite3`` database files attached atomically) and validates
the repository's PostgreSQL 16+ schema contracts. Optional live PostgreSQL 16+
execution runs only when ``UAD_TEST_PG_CONTAINER`` or ``UAD_TEST_PG_DSN`` is
explicitly configured.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
from typing import Any
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observations" / "e18-wp03-atomic-evidence-catalog-r.json"
)
MIGRATION_0001_PATH = ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql"
MIGRATION_0001_ROLLBACK_PATH = ROOT / "database" / "migrations" / "0001_rollback.sql"
USER_DATA_TABLES_PATH = ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql"
HW_CATALOG_TABLES_PATH = (
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql"
)
SW_CATALOG_TABLES_PATH = (
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql"
)

REQUIRED_SCHEMAS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0.0"})
SUPPORTED_OBSERVATION_KINDS = frozenset({"hardware_observation", "software_installation"})
SUPPORTED_CATALOG_KINDS = frozenset({"hardware_catalog", "software_catalog"})
QUALITY_STATES = frozenset({"observed", "partial", "unknown", "conflicting"})
VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})

FORBIDDEN_CATALOG_KEYS = frozenset(
    {
        "serial_number",
        "device_id",
        "tenant_id",
        "raw_payload",
        "raw_value",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "hostname",
        "user_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
    }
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
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class TransactionBoundaryError(Exception):
    """Structured failure raised at the atomic persistence boundary."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        constraint: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.constraint = constraint
        self.details = details or {}
        super().__init__(f"[{code}] {message}")


class UnsupportedInputError(TransactionBoundaryError):
    """Raised when an input uses an unsupported version, kind, or capability."""


class PassiveDiscoveryViolationError(TransactionBoundaryError):
    """Raised when passive discovery receives compute/workload operations without opt-in."""


class CatalogContaminationError(TransactionBoundaryError):
    """Raised when unit-specific or tenant data is submitted to a catalog schema."""


class UnresolvedCatalogReferenceError(TransactionBoundaryError):
    """Raised when a non-null catalog reference does not exist in the target catalog."""


class IdempotencyConflictError(TransactionBoundaryError):
    """Raised when an idempotency key is replayed with a conflicting payload digest."""


class TenantIsolationError(TransactionBoundaryError):
    """Raised on unauthorized or cross-tenant access attempts."""


class InjectedTransactionFailure(TransactionBoundaryError):
    """Raised by deterministic mid-transaction failure injection tests."""


@dataclass
class WorkloadSpy:
    """Tracks compute workload invocations (must remain 0 in passive mode)."""

    invocations: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.invocations)

    def record(self, action: str) -> None:
        self.invocations.append(action)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def compute_payload_sha256(raw_value: Any) -> str:
    return hashlib.sha256(canonical_json(raw_value).encode("utf-8")).hexdigest()


def find_forbidden_key(
    obj: Any,
    forbidden: frozenset[str],
    *,
    forbid_serial_substring: bool = False,
) -> str | None:
    """Recursively return the first forbidden key found inside a nested object."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = str(key).lower()
            if key_lower in forbidden or (forbid_serial_substring and "serial" in key_lower):
                return str(key)
            nested = find_forbidden_key(
                value, forbidden, forbid_serial_substring=forbid_serial_substring
            )
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = find_forbidden_key(
                item, forbidden, forbid_serial_substring=forbid_serial_substring
            )
            if nested is not None:
                return nested
    return None


def load_fixture(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def check_postgres_sql_contracts(
    *,
    overrides: dict[str, str] | None = None,
) -> list[str]:
    """Verify repo PostgreSQL SQL definitions encode the three-schema transaction invariants."""
    problems: list[str] = []
    if (ROOT / "db").exists():
        problems.append("forbidden top-level db/ directory exists")

    required_files = (
        MIGRATION_0001_PATH,
        MIGRATION_0001_ROLLBACK_PATH,
        USER_DATA_TABLES_PATH,
        HW_CATALOG_TABLES_PATH,
        SW_CATALOG_TABLES_PATH,
    )
    for path in required_files:
        if not path.is_file():
            problems.append(f"missing SQL file: {path.relative_to(ROOT)}")
    if problems:
        return problems

    texts = overrides or {}
    m0001 = texts.get("0001", MIGRATION_0001_PATH.read_text(encoding="utf-8"))
    ud_sql = texts.get("user_data", USER_DATA_TABLES_PATH.read_text(encoding="utf-8"))
    hw_sql = texts.get("hw", HW_CATALOG_TABLES_PATH.read_text(encoding="utf-8"))
    sw_sql = texts.get("sw", SW_CATALOG_TABLES_PATH.read_text(encoding="utf-8"))

    for schema in REQUIRED_SCHEMAS:
        if not re.search(rf"CREATE\s+SCHEMA\s+{schema}\b", m0001, re.I):
            problems.append(f"0001 migration missing schema {schema}")

    for table in ("tenants", "devices", "raw_envelopes", "observations"):
        if f"ALTER TABLE user_data.{table} ENABLE ROW LEVEL SECURITY" not in m0001:
            problems.append(f"user_data.{table} missing ENABLE ROW LEVEL SECURITY")
        if f"ALTER TABLE user_data.{table} FORCE ROW LEVEL SECURITY" not in m0001:
            problems.append(f"user_data.{table} missing FORCE ROW LEVEL SECURITY")

    if "observations_confidence_needs_catalog" not in m0001:
        problems.append("missing observations_confidence_needs_catalog constraint")
    if "hardware_products_no_unit_data" not in m0001:
        problems.append("missing hardware_products_no_unit_data constraint")
    if "software_releases_no_unit_data" not in m0001:
        problems.append("missing software_releases_no_unit_data constraint")
    if "software_installations_catalog_pair" not in ud_sql:
        problems.append("missing software_installations_catalog_pair constraint")
    if "hardware_catalog.no_unit_keys" not in hw_sql:
        problems.append("missing hardware_catalog.no_unit_keys guard")
    if "software_packages_qualifiers_no_unit_data" not in sw_sql:
        problems.append("missing software_packages_qualifiers_no_unit_data guard")

    # Verify zero cross-schema foreign key REFERENCES across the three schemas.
    for label, text in (("0001", m0001), ("user_data", ud_sql), ("hw", hw_sql), ("sw", sw_sql)):
        for match in re.finditer(r"REFERENCES\s+(user_data|hardware_catalog|software_catalog)\.\w+", text, re.I):
            target_schema = match.group(1).lower()
            if label == "hw" and target_schema != "hardware_catalog":
                problems.append(f"cross-schema FK in hardware_catalog: {match.group(0)}")
            elif label == "sw" and target_schema != "software_catalog":
                problems.append(f"cross-schema FK in software_catalog: {match.group(0)}")
            elif label == "user_data" and target_schema != "user_data":
                problems.append(f"cross-schema FK in user_data: {match.group(0)}")
            elif label == "0001" and target_schema != "user_data":
                problems.append(f"cross-schema FK in 0001: {match.group(0)}")

    return problems


class DisposableThreeSchemaStore:
    """Disposable three-schema store for offline transactional verification.

    Uses three distinct SQLite database files (``user_data.sqlite3``,
    ``hardware_catalog.sqlite3``, ``software_catalog.sqlite3``) attached into
    one connection so multi-table writes in ``user_data`` commit or roll back
    atomically while keeping schema files and projections cleanly separated.
    """

    def __init__(self, sandbox_dir: Path) -> None:
        self.sandbox_dir = Path(sandbox_dir)
        self.pgdata_dir = self.sandbox_dir / "pgdata"
        self.pgdata_dir.mkdir(parents=True, exist_ok=True)
        self.spy = WorkloadSpy()
        self.unsupported_ledger: list[dict[str, Any]] = []
        self._conn: sqlite3.Connection | None = None
        self._open_and_init()

    def _schema_file(self, schema: str) -> Path:
        if schema not in REQUIRED_SCHEMAS:
            raise ValueError(f"unknown schema {schema!r}")
        return self.pgdata_dir / f"{schema}.sqlite3"

    def _open_and_init(self) -> None:
        if self._conn is not None:
            self._conn.close()
        conn = sqlite3.connect(":memory:", isolation_level=None)
        conn.row_factory = sqlite3.Row
        for schema in REQUIRED_SCHEMAS:
            conn.execute(f"ATTACH DATABASE ? AS {schema}", (str(self._schema_file(schema)),))
        conn.execute("PRAGMA foreign_keys = ON")
        self._conn = conn
        self._create_tables()

    def _create_tables(self) -> None:
        assert self._conn is not None
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS user_data.tenants (
                tenant_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_data.devices (
                device_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                created_at TEXT NOT NULL,
                UNIQUE (device_id, tenant_id)
            );
            CREATE TABLE IF NOT EXISTS user_data.consent_events (
                tenant_id TEXT NOT NULL,
                consent_event_id TEXT NOT NULL,
                member_id TEXT NOT NULL,
                purpose TEXT NOT NULL CHECK (purpose IN ('passive_discovery', 'compute_participation')),
                decision TEXT NOT NULL CHECK (decision IN ('granted', 'revoked')),
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, consent_event_id)
            );
            CREATE TABLE IF NOT EXISTS user_data.raw_envelopes (
                envelope_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
                schema_version TEXT NOT NULL CHECK (schema_version = '1.0.0'),
                raw_value_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL CHECK (
                    length(payload_sha256) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'
                ),
                UNIQUE (envelope_id, tenant_id),
                UNIQUE (tenant_id, source_id, source_record_id),
                FOREIGN KEY (device_id, tenant_id) REFERENCES devices(device_id, tenant_id)
            );
            CREATE TABLE IF NOT EXISTS user_data.observations (
                observation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                envelope_id TEXT NOT NULL UNIQUE,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
                schema_version TEXT NOT NULL CHECK (schema_version = '1.0.0'),
                normalized_value_json TEXT NOT NULL,
                catalog_kind TEXT NULL CHECK (
                    catalog_kind IS NULL OR catalog_kind IN ('hardware_catalog', 'software_catalog')
                ),
                catalog_id TEXT NULL,
                match_confidence REAL NULL CHECK (
                    match_confidence IS NULL OR (match_confidence >= 0.0 AND match_confidence <= 1.0)
                ),
                quality_state TEXT NOT NULL CHECK (
                    quality_state IN ('observed', 'partial', 'unknown', 'conflicting')
                ),
                quality_reasons_json TEXT NOT NULL,
                verification_state TEXT NOT NULL CHECK (
                    verification_state IN ('verified', 'unverified', 'unknown')
                ),
                passive_only INTEGER NOT NULL CHECK (passive_only = 1),
                compute_opt_in INTEGER NOT NULL CHECK (compute_opt_in IN (0, 1)),
                CONSTRAINT observations_confidence_needs_catalog
                    CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
                CONSTRAINT observations_catalog_kind_pair
                    CHECK (catalog_kind IS NOT NULL OR catalog_id IS NULL),
                FOREIGN KEY (envelope_id, tenant_id) REFERENCES raw_envelopes(envelope_id, tenant_id),
                FOREIGN KEY (device_id, tenant_id) REFERENCES devices(device_id, tenant_id)
            );
            CREATE TABLE IF NOT EXISTS user_data.software_installations (
                tenant_id TEXT NOT NULL,
                installation_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                envelope_id TEXT NOT NULL UNIQUE,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
                schema_version TEXT NOT NULL CHECK (schema_version = '1.0.0'),
                normalized_value_json TEXT NOT NULL,
                software_catalog_id TEXT NULL,
                match_confidence REAL NULL CHECK (
                    match_confidence IS NULL OR (match_confidence >= 0.0 AND match_confidence <= 1.0)
                ),
                verification_state TEXT NOT NULL CHECK (
                    verification_state IN ('verified', 'unverified', 'unknown')
                ),
                PRIMARY KEY (tenant_id, installation_id),
                CONSTRAINT software_installations_catalog_pair
                    CHECK ((software_catalog_id IS NULL) = (match_confidence IS NULL)),
                FOREIGN KEY (device_id, tenant_id) REFERENCES devices(device_id, tenant_id),
                FOREIGN KEY (envelope_id, tenant_id) REFERENCES raw_envelopes(envelope_id, tenant_id)
            );

            CREATE TABLE IF NOT EXISTS hardware_catalog.hardware_products (
                product_id TEXT PRIMARY KEY,
                manufacturer TEXT NOT NULL CHECK (length(manufacturer) >= 1),
                model_name TEXT NOT NULL CHECK (length(model_name) >= 1),
                category TEXT NOT NULL CHECK (
                    category IN ('cpu', 'gpu', 'memory', 'storage', 'motherboard', 'network', 'other')
                ),
                revision_id TEXT NULL,
                revision_label TEXT NULL,
                revision_status TEXT NOT NULL CHECK (revision_status IN ('evidenced', 'unresolved')),
                identifier_namespace TEXT NULL,
                identifier_value TEXT NULL,
                specs_json TEXT NOT NULL,
                CONSTRAINT hardware_revision_label_matches_status
                    CHECK ((revision_status = 'evidenced') = (revision_label IS NOT NULL))
            );

            CREATE TABLE IF NOT EXISTS software_catalog.software_releases (
                release_id TEXT PRIMARY KEY,
                product_id TEXT NOT NULL,
                publisher TEXT NOT NULL CHECK (length(publisher) >= 1),
                product_name TEXT NOT NULL CHECK (length(product_name) >= 1),
                edition_name TEXT NOT NULL CHECK (length(edition_name) >= 1),
                version TEXT NOT NULL CHECK (length(version) >= 1),
                version_scheme TEXT NOT NULL CHECK (
                    version_scheme IN ('semver', 'calver', 'custom', 'unknown')
                ),
                canonical_purl TEXT NOT NULL UNIQUE,
                platform TEXT NOT NULL CHECK (length(platform) >= 1),
                architecture TEXT NOT NULL CHECK (length(architecture) >= 1),
                metadata_json TEXT NOT NULL
            );
            """
        )

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("disposable store is closed")
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def reopen(self) -> None:
        """Restart only the disposable database connection against persisted files."""
        self.close()
        self._open_and_init()

    def reset(self) -> None:
        """Close connection and remove only this disposable sandbox directory."""
        self.close()
        if self.sandbox_dir.exists():
            shutil.rmtree(self.sandbox_dir)

    def seed_tenant(
        self,
        tenant_id: str,
        *,
        member_id: str | None = None,
        passive_discovery_consent: bool = True,
        compute_opt_in: bool = False,
        created_at: str = "2026-02-10T00:00:00Z",
    ) -> None:
        self.conn.execute("BEGIN")
        try:
            self.conn.execute(
                "INSERT OR IGNORE INTO user_data.tenants (tenant_id, created_at) VALUES (?, ?)",
                (tenant_id, created_at),
            )
            if member_id is not None:
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO user_data.consent_events
                        (tenant_id, consent_event_id, member_id, purpose, decision, recorded_at)
                    VALUES (?, ?, ?, 'passive_discovery', ?, ?)
                    """,
                    (
                        tenant_id,
                        f"consent-passive-{member_id}",
                        member_id,
                        "granted" if passive_discovery_consent else "revoked",
                        created_at,
                    ),
                )
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO user_data.consent_events
                        (tenant_id, consent_event_id, member_id, purpose, decision, recorded_at)
                    VALUES (?, ?, ?, 'compute_participation', ?, ?)
                    """,
                    (
                        tenant_id,
                        f"consent-compute-{member_id}",
                        member_id,
                        "granted" if compute_opt_in else "revoked",
                        created_at,
                    ),
                )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def seed_device(
        self,
        device_id: str,
        tenant_id: str,
        *,
        created_at: str = "2026-02-10T00:00:00Z",
    ) -> None:
        self.conn.execute("BEGIN")
        try:
            self.conn.execute(
                "INSERT OR IGNORE INTO user_data.devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
                (device_id, tenant_id, created_at),
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def insert_hardware_product(self, record: dict[str, Any]) -> None:
        bad_key = find_forbidden_key(
            record, FORBIDDEN_CATALOG_KEYS, forbid_serial_substring=True
        )
        if bad_key is not None:
            raise CatalogContaminationError(
                "catalog_contamination",
                f"unit-specific key {bad_key!r} is forbidden in hardware_catalog",
                constraint="hardware_products_no_unit_data",
                details={"forbidden_key": bad_key, "schema": "hardware_catalog"},
            )
        self.conn.execute("BEGIN")
        try:
            self.conn.execute(
                """
                INSERT INTO hardware_catalog.hardware_products
                    (product_id, manufacturer, model_name, category, revision_id,
                     revision_label, revision_status, identifier_namespace,
                     identifier_value, specs_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["product_id"],
                    record["manufacturer"],
                    record["model_name"],
                    record.get("category", "other"),
                    record.get("revision_id"),
                    record.get("revision_label"),
                    record.get("revision_status", "unresolved"),
                    record.get("identifier_namespace"),
                    record.get("identifier_value"),
                    canonical_json(record.get("specs", {})),
                ),
            )
            self.conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            self.conn.execute("ROLLBACK")
            raise TransactionBoundaryError(
                "constraint_violation",
                f"hardware_catalog insert rejected: {exc}",
                constraint="hardware_catalog_integrity",
            ) from exc

    def insert_software_release(self, record: dict[str, Any]) -> None:
        bad_key = find_forbidden_key(
            record, FORBIDDEN_CATALOG_KEYS, forbid_serial_substring=True
        )
        if bad_key is not None:
            raise CatalogContaminationError(
                "catalog_contamination",
                f"unit-specific key {bad_key!r} is forbidden in software_catalog",
                constraint="software_releases_no_unit_data",
                details={"forbidden_key": bad_key, "schema": "software_catalog"},
            )
        self.conn.execute("BEGIN")
        try:
            self.conn.execute(
                """
                INSERT INTO software_catalog.software_releases
                    (release_id, product_id, publisher, product_name, edition_name,
                     version, version_scheme, canonical_purl, platform,
                     architecture, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["release_id"],
                    record.get("product_id", record["release_id"]),
                    record["publisher"],
                    record["product_name"],
                    record.get("edition_name", "Standard"),
                    record["version"],
                    record.get("version_scheme", "unknown"),
                    record.get("canonical_purl", f"pkg:generic/{record['product_name']}@{record['version']}"),
                    record.get("platform", "unknown"),
                    record.get("architecture", "unknown"),
                    canonical_json(record.get("metadata", {})),
                ),
            )
            self.conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            self.conn.execute("ROLLBACK")
            raise TransactionBoundaryError(
                "constraint_violation",
                f"software_catalog insert rejected: {exc}",
                constraint="software_catalog_integrity",
            ) from exc

    def seed_from_fixture(self, fixture: dict[str, Any]) -> None:
        for tenant in fixture.get("seeded_tenants", []):
            self.seed_tenant(
                tenant["tenant_id"],
                member_id=tenant.get("member_id"),
                passive_discovery_consent=bool(tenant.get("passive_discovery_consent", True)),
                compute_opt_in=bool(tenant.get("compute_opt_in", False)),
            )
        for device in fixture.get("seeded_devices", []):
            self.seed_device(device["device_id"], device["tenant_id"])
        for hw in fixture.get("seeded_hardware_catalog", []):
            self.insert_hardware_product(hw)
        for sw in fixture.get("seeded_software_catalog", []):
            self.insert_software_release(sw)

    def _has_compute_opt_in(self, tenant_id: str) -> bool:
        row = self.conn.execute(
            """
            SELECT 1 FROM user_data.consent_events
             WHERE tenant_id = ? AND purpose = 'compute_participation' AND decision = 'granted'
             LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        return row is not None

    def _record_unsupported(self, payload: dict[str, Any], field_name: str, value: Any, reason: str) -> None:
        self.unsupported_ledger.append(
            {
                "case_id": payload.get("case_id", "unknown"),
                "tenant_id": payload.get("tenant_id"),
                "source_record_id": payload.get("source_record_id"),
                "field": field_name,
                "value": value,
                "reason": reason,
                "disposition": "unsupported",
            }
        )

    def _validate_passive_and_supported(self, payload: dict[str, Any]) -> None:
        bad_workload = find_forbidden_key(payload, FORBIDDEN_WORKLOAD_KEYS)
        if bad_workload is not None:
            raise PassiveDiscoveryViolationError(
                "passive_discovery_violation",
                f"workload/control key {bad_workload!r} is forbidden during passive discovery",
                constraint="compute_requires_separate_opt_in",
                details={"forbidden_key": bad_workload},
            )
        if payload.get("passive_only", True) is not True:
            raise PassiveDiscoveryViolationError(
                "passive_discovery_violation",
                "passive_only must remain True for discovery ingestion",
                constraint="compute_requires_separate_opt_in",
            )
        if payload.get("compute_opt_in"):
            tenant_id = str(payload.get("tenant_id", ""))
            if not self._has_compute_opt_in(tenant_id):
                raise PassiveDiscoveryViolationError(
                    "passive_discovery_violation",
                    "compute_opt_in requires separate granted consent_events record",
                    constraint="compute_requires_separate_opt_in",
                    details={"tenant_id": tenant_id},
                )

        schema_version = payload.get("schema_version")
        if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            self._record_unsupported(
                payload,
                "schema_version",
                schema_version,
                f"unsupported schema_version {schema_version!r}",
            )
            raise UnsupportedInputError(
                "unsupported_input",
                f"unsupported schema_version {schema_version!r}",
                constraint="supported_schema_version",
                details={"field": "schema_version", "value": schema_version},
            )

        kind = payload.get("kind", "hardware_observation")
        if kind not in SUPPORTED_OBSERVATION_KINDS:
            self._record_unsupported(
                payload,
                "kind",
                kind,
                f"unsupported observation kind {kind!r}",
            )
            raise UnsupportedInputError(
                "unsupported_input",
                f"unsupported observation kind {kind!r}",
                constraint="supported_observation_kind",
                details={"field": "kind", "value": kind},
            )

        catalog_kind = payload.get("catalog_kind")
        if catalog_kind is not None and catalog_kind not in SUPPORTED_CATALOG_KINDS:
            self._record_unsupported(
                payload,
                "catalog_kind",
                catalog_kind,
                f"unsupported catalog_kind {catalog_kind!r}",
            )
            raise UnsupportedInputError(
                "unsupported_input",
                f"unsupported catalog_kind {catalog_kind!r}",
                constraint="supported_catalog_kind",
                details={"field": "catalog_kind", "value": catalog_kind},
            )

        for required_uuid in ("tenant_id", "device_id", "envelope_id", "observation_id", "source_id"):
            val = payload.get(required_uuid)
            if not isinstance(val, str) or not UUID_RE.fullmatch(val):
                raise TransactionBoundaryError(
                    "invalid_uuid",
                    f"{required_uuid} must be a valid lowercase UUID, got {val!r}",
                    constraint=f"valid_{required_uuid}",
                )

    def _catalog_entry_exists(self, catalog_kind: str | None, catalog_id: str | None) -> bool:
        if catalog_id is None:
            return True
        if catalog_kind == "hardware_catalog":
            row = self.conn.execute(
                "SELECT 1 FROM hardware_catalog.hardware_products WHERE product_id = ?",
                (catalog_id,),
            ).fetchone()
            return row is not None
        if catalog_kind == "software_catalog":
            row = self.conn.execute(
                "SELECT 1 FROM software_catalog.software_releases WHERE release_id = ?",
                (catalog_id,),
            ).fetchone()
            return row is not None
        return False

    def persist_atomic_observation(
        self,
        payload: dict[str, Any],
        *,
        inject_failure_stage: str | None = None,
    ) -> dict[str, Any]:
        """Persist raw_envelope, observation, and optional software installation atomically."""
        self._validate_passive_and_supported(payload)

        tenant_id = payload["tenant_id"]
        device_id = payload["device_id"]
        envelope_id = payload["envelope_id"]
        observation_id = payload["observation_id"]
        source_id = payload["source_id"]
        source_record_id = payload["source_record_id"]
        observed_at = payload["observed_at"]
        ingested_at = payload["ingested_at"]
        collector_version = payload["collector_version"]
        schema_version = payload["schema_version"]
        raw_value = payload["raw_value"]
        raw_value_json = canonical_json(raw_value)
        payload_sha256 = payload.get("payload_sha256") or compute_payload_sha256(raw_value)
        normalized_value = payload["normalized_value"]
        normalized_value_json = canonical_json(normalized_value)
        catalog_kind = payload.get("catalog_kind")
        catalog_id = payload.get("catalog_id")
        match_confidence = payload.get("match_confidence")
        quality = payload.get("quality", {"state": "unknown", "reasons": []})
        quality_state = quality.get("state", "unknown")
        quality_reasons_json = canonical_json(quality.get("reasons", []))
        verification_state = payload.get(
            "verification_state",
            "verified" if catalog_id is not None else "unverified",
        )
        kind = payload.get("kind", "hardware_observation")

        existing = self.conn.execute(
            """
            SELECT r.envelope_id, r.payload_sha256, o.observation_id, o.catalog_id
              FROM user_data.raw_envelopes r
              JOIN user_data.observations o ON o.envelope_id = r.envelope_id AND o.tenant_id = r.tenant_id
             WHERE r.tenant_id = ? AND r.source_id = ? AND r.source_record_id = ?
            """,
            (tenant_id, source_id, source_record_id),
        ).fetchone()
        if existing is not None:
            if existing["payload_sha256"] != payload_sha256 or existing["catalog_id"] != catalog_id:
                raise IdempotencyConflictError(
                    "idempotency_conflict",
                    (
                        f"idempotency key ({tenant_id}, {source_id}, {source_record_id}) "
                        f"replayed with conflicting payload or catalog reference"
                    ),
                    constraint="idempotency_digest_match",
                )
            return {
                "status": "idempotent_replay",
                "committed": False,
                "durable": True,
                "tenant_id": tenant_id,
                "device_id": device_id,
                "envelope_id": existing["envelope_id"],
                "observation_id": existing["observation_id"],
                "catalog_id": existing["catalog_id"],
                "payload_sha256": existing["payload_sha256"],
            }

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """
                INSERT INTO user_data.raw_envelopes
                    (envelope_id, tenant_id, device_id, source_id, source_record_id,
                     observed_at, ingested_at, collector_version, schema_version,
                     raw_value_json, payload_sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope_id,
                    tenant_id,
                    device_id,
                    source_id,
                    source_record_id,
                    observed_at,
                    ingested_at,
                    collector_version,
                    schema_version,
                    raw_value_json,
                    payload_sha256,
                ),
            )

            if inject_failure_stage == "after_raw_envelope_insert":
                raise InjectedTransactionFailure(
                    "injected_transaction_failure",
                    "simulated failure after raw_envelopes insert before observation commit",
                    constraint="atomic_rollback_no_orphans",
                )

            if not self._catalog_entry_exists(catalog_kind, catalog_id):
                raise UnresolvedCatalogReferenceError(
                    "unresolved_catalog_reference",
                    f"{catalog_kind} reference {catalog_id!r} does not exist",
                    constraint="catalog_reference_exists",
                    details={"catalog_kind": catalog_kind, "catalog_id": catalog_id},
                )

            self.conn.execute(
                """
                INSERT INTO user_data.observations
                    (observation_id, tenant_id, device_id, envelope_id, source_id,
                     source_record_id, observed_at, ingested_at, collector_version,
                     schema_version, normalized_value_json, catalog_kind, catalog_id,
                     match_confidence, quality_state, quality_reasons_json,
                     verification_state, passive_only, compute_opt_in)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation_id,
                    tenant_id,
                    device_id,
                    envelope_id,
                    source_id,
                    source_record_id,
                    observed_at,
                    ingested_at,
                    collector_version,
                    schema_version,
                    normalized_value_json,
                    catalog_kind,
                    catalog_id,
                    match_confidence,
                    quality_state,
                    quality_reasons_json,
                    verification_state,
                    1 if payload.get("passive_only", True) else 0,
                    1 if payload.get("compute_opt_in", False) else 0,
                ),
            )

            installation_id: str | None = None
            if kind == "software_installation":
                installation_id = payload["installation_id"]
                self.conn.execute(
                    """
                    INSERT INTO user_data.software_installations
                        (tenant_id, installation_id, device_id, envelope_id, source_id,
                         source_record_id, observed_at, ingested_at, collector_version,
                         schema_version, normalized_value_json, software_catalog_id,
                         match_confidence, verification_state)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        installation_id,
                        device_id,
                        envelope_id,
                        source_id,
                        source_record_id,
                        observed_at,
                        ingested_at,
                        collector_version,
                        schema_version,
                        normalized_value_json,
                        catalog_id,
                        match_confidence,
                        verification_state,
                    ),
                )

            if inject_failure_stage == "before_commit":
                raise InjectedTransactionFailure(
                    "injected_transaction_failure",
                    "simulated failure immediately before COMMIT",
                    constraint="atomic_rollback_no_orphans",
                )

            self.conn.execute("COMMIT")
            return {
                "status": "committed",
                "committed": True,
                "durable": True,
                "tenant_id": tenant_id,
                "device_id": device_id,
                "envelope_id": envelope_id,
                "observation_id": observation_id,
                "installation_id": installation_id,
                "catalog_kind": catalog_kind,
                "catalog_id": catalog_id,
                "payload_sha256": payload_sha256,
                "verification_state": verification_state,
            }
        except TransactionBoundaryError:
            self.conn.execute("ROLLBACK")
            raise
        except sqlite3.IntegrityError as exc:
            self.conn.execute("ROLLBACK")
            msg = str(exc)
            low = msg.lower()
            if "foreign key" in low:
                raise TransactionBoundaryError(
                    "foreign_key_violation",
                    f"local foreign key constraint rejected transaction: {msg}",
                    constraint="observations_device_tenant_fk",
                ) from exc
            if "unique" in low:
                raise TransactionBoundaryError(
                    "unique_violation",
                    f"unique constraint rejected transaction: {msg}",
                    constraint="unique_identity",
                ) from exc
            raise TransactionBoundaryError(
                "constraint_violation",
                f"local CHECK constraint rejected transaction: {msg}",
                constraint=msg,
            ) from exc
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def table_counts(self) -> dict[str, int]:
        tables = (
            "user_data.tenants",
            "user_data.devices",
            "user_data.raw_envelopes",
            "user_data.observations",
            "user_data.software_installations",
            "hardware_catalog.hardware_products",
            "software_catalog.software_releases",
        )
        return {
            tbl: int(self.conn.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0])
            for tbl in tables
        }

    def project_three_schemas(self, *, tenant_id: str | None) -> dict[str, Any]:
        """Return independent projections of user_data (tenant-scoped), hardware_catalog, and software_catalog."""
        if not tenant_id:
            ud_rows: dict[str, list[dict[str, Any]]] = {
                "tenants": [],
                "devices": [],
                "raw_envelopes": [],
                "observations": [],
                "software_installations": [],
            }
        else:
            ud_rows = {
                "tenants": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT tenant_id, created_at FROM user_data.tenants WHERE tenant_id = ? ORDER BY tenant_id",
                        (tenant_id,),
                    ).fetchall()
                ],
                "devices": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT device_id, tenant_id, created_at FROM user_data.devices WHERE tenant_id = ? ORDER BY device_id",
                        (tenant_id,),
                    ).fetchall()
                ],
                "raw_envelopes": [
                    {
                        "envelope_id": r["envelope_id"],
                        "tenant_id": r["tenant_id"],
                        "device_id": r["device_id"],
                        "source_id": r["source_id"],
                        "source_record_id": r["source_record_id"],
                        "observed_at": r["observed_at"],
                        "ingested_at": r["ingested_at"],
                        "collector_version": r["collector_version"],
                        "schema_version": r["schema_version"],
                        "raw_value": json.loads(r["raw_value_json"]),
                        "payload_sha256": r["payload_sha256"],
                    }
                    for r in self.conn.execute(
                        "SELECT * FROM user_data.raw_envelopes WHERE tenant_id = ? ORDER BY envelope_id",
                        (tenant_id,),
                    ).fetchall()
                ],
                "observations": [
                    {
                        "observation_id": r["observation_id"],
                        "tenant_id": r["tenant_id"],
                        "device_id": r["device_id"],
                        "envelope_id": r["envelope_id"],
                        "source_id": r["source_id"],
                        "source_record_id": r["source_record_id"],
                        "observed_at": r["observed_at"],
                        "ingested_at": r["ingested_at"],
                        "collector_version": r["collector_version"],
                        "schema_version": r["schema_version"],
                        "normalized_value": json.loads(r["normalized_value_json"]),
                        "catalog_kind": r["catalog_kind"],
                        "catalog_id": r["catalog_id"],
                        "match_confidence": r["match_confidence"],
                        "quality": {
                            "state": r["quality_state"],
                            "reasons": json.loads(r["quality_reasons_json"]),
                        },
                        "verification_state": r["verification_state"],
                        "passive_only": bool(r["passive_only"]),
                        "compute_opt_in": bool(r["compute_opt_in"]),
                    }
                    for r in self.conn.execute(
                        "SELECT * FROM user_data.observations WHERE tenant_id = ? ORDER BY observation_id",
                        (tenant_id,),
                    ).fetchall()
                ],
                "software_installations": [
                    {
                        "tenant_id": r["tenant_id"],
                        "installation_id": r["installation_id"],
                        "device_id": r["device_id"],
                        "envelope_id": r["envelope_id"],
                        "source_id": r["source_id"],
                        "source_record_id": r["source_record_id"],
                        "observed_at": r["observed_at"],
                        "ingested_at": r["ingested_at"],
                        "collector_version": r["collector_version"],
                        "schema_version": r["schema_version"],
                        "normalized_value": json.loads(r["normalized_value_json"]),
                        "software_catalog_id": r["software_catalog_id"],
                        "match_confidence": r["match_confidence"],
                        "verification_state": r["verification_state"],
                    }
                    for r in self.conn.execute(
                        "SELECT * FROM user_data.software_installations WHERE tenant_id = ? ORDER BY installation_id",
                        (tenant_id,),
                    ).fetchall()
                ],
            }

        hw_rows = [
            {
                "product_id": r["product_id"],
                "manufacturer": r["manufacturer"],
                "model_name": r["model_name"],
                "category": r["category"],
                "revision_id": r["revision_id"],
                "revision_label": r["revision_label"],
                "revision_status": r["revision_status"],
                "identifier_namespace": r["identifier_namespace"],
                "identifier_value": r["identifier_value"],
                "specs": json.loads(r["specs_json"]),
            }
            for r in self.conn.execute(
                "SELECT * FROM hardware_catalog.hardware_products ORDER BY product_id"
            ).fetchall()
        ]
        sw_rows = [
            {
                "release_id": r["release_id"],
                "product_id": r["product_id"],
                "publisher": r["publisher"],
                "product_name": r["product_name"],
                "edition_name": r["edition_name"],
                "version": r["version"],
                "version_scheme": r["version_scheme"],
                "canonical_purl": r["canonical_purl"],
                "platform": r["platform"],
                "architecture": r["architecture"],
                "metadata": json.loads(r["metadata_json"]),
            }
            for r in self.conn.execute(
                "SELECT * FROM software_catalog.software_releases ORDER BY release_id"
            ).fetchall()
        ]

        return {
            "user_data": ud_rows,
            "hardware_catalog": {"hardware_products": hw_rows},
            "software_catalog": {"software_releases": sw_rows},
        }

    def round_trip_seeded_uuids(self, tenant_id: str, device_id: str) -> dict[str, Any]:
        """Round-trip seeded tenant/device UUIDs and join resolved catalog metadata without merging schemas."""
        projections = self.project_three_schemas(tenant_id=tenant_id)
        tenants = [t for t in projections["user_data"]["tenants"] if t["tenant_id"] == tenant_id]
        devices = [d for d in projections["user_data"]["devices"] if d["device_id"] == device_id]
        if not tenants or not devices:
            raise TenantIsolationError(
                "seeded_uuid_not_found",
                f"seeded tenant {tenant_id!r} or device {device_id!r} not visible in user_data",
            )
        envelopes_by_id = {
            e["envelope_id"]: e
            for e in projections["user_data"]["raw_envelopes"]
            if e["device_id"] == device_id
        }
        hw_by_id = {
            p["product_id"]: p for p in projections["hardware_catalog"]["hardware_products"]
        }
        sw_by_id = {
            s["release_id"]: s for s in projections["software_catalog"]["software_releases"]
        }
        bound_observations = []
        for obs in projections["user_data"]["observations"]:
            if obs["device_id"] != device_id:
                continue
            envelope = envelopes_by_id[obs["envelope_id"]]
            resolved_ref = None
            if obs["catalog_kind"] == "hardware_catalog" and obs["catalog_id"] is not None:
                resolved_ref = hw_by_id.get(obs["catalog_id"])
            elif obs["catalog_kind"] == "software_catalog" and obs["catalog_id"] is not None:
                resolved_ref = sw_by_id.get(obs["catalog_id"])
            bound_observations.append(
                {
                    "observation": obs,
                    "raw_envelope": envelope,
                    "resolved_catalog_reference": resolved_ref,
                }
            )
        return {
            "tenant_id": tenant_id,
            "device_id": device_id,
            "observations": bound_observations,
            "projections": projections,
        }


# ---------------------------------------------------------------------------
# Optional live disposable PostgreSQL 16+ helper (when env target is set)
# ---------------------------------------------------------------------------
class SqlError(Exception):
    pass


class Psql:
    """Runs psql via docker exec or local psql against one disposable database."""

    def __init__(self, container=None, dsn=None, user="postgres", database="postgres"):
        self.container, self.dsn, self.user, self.database = container, dsn, user, database

    def on(self, database: str) -> Psql:
        return Psql(self.container, self.dsn, self.user, database)

    def _command(self, variables: dict[str, str]) -> list[str]:
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        for name, value in variables.items():
            flags += ["-v", f"{name}={value}"]
        if self.container:
            return [
                "docker",
                "exec",
                "-i",
                self.container,
                "psql",
                "-U",
                self.user,
                "-d",
                self.database,
                *flags,
            ]
        return ["psql", "-d", _dsn_for(self.dsn, self.database), *flags]

    def run(self, sql: str, single_transaction: bool = False, **variables: str) -> str:
        cmd = self._command(variables)
        if single_transaction:
            cmd.append("--single-transaction")
        result = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise SqlError(result.stderr.strip() or f"psql exited {result.returncode}")
        return result.stdout.strip()

    def expect_error(
        self, sql: str, sqlstate: str, single_transaction: bool = False, **variables: str
    ) -> str:
        try:
            self.run(sql, single_transaction=single_transaction, **variables)
        except SqlError as error:
            if sqlstate not in str(error):
                raise AssertionError(f"expected SQLSTATE {sqlstate}, got: {error}") from None
            return str(error)
        raise AssertionError(f"expected SQLSTATE {sqlstate}, but the statement succeeded")


def _dsn_for(dsn: str | None, database: str | None) -> str:
    if dsn is None:
        raise ValueError("DSN required")
    if database is None:
        return dsn
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, "/" + database, parts.query, parts.fragment))
    return f"{dsn} dbname={database}"


def admin_from_env() -> Psql | None:
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    if container:
        return Psql(container=container, user=os.environ.get("UAD_TEST_PG_USER", "postgres"))
    if dsn:
        return Psql(dsn=dsn, database=None)
    return None


def run_live_postgres(admin: Psql, fixture: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify atomic commit, constraint rollback, and three-schema projection on disposable PostgreSQL 16+."""
    data = fixture or load_fixture()
    version = int(admin.run("SHOW server_version_num;"))
    if version < 160000:
        raise AssertionError(f"PostgreSQL 16+ required, server is {version}")

    scratch = "uad_e18_wp03_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";')
    db = admin.on(scratch)
    try:
        db.run(MIGRATION_0001_PATH.read_text(encoding="utf-8"), single_transaction=True)
        for tenant in data["seeded_tenants"]:
            db.run(
                "INSERT INTO user_data.tenants (tenant_id) VALUES (:'tid');",
                tid=tenant["tenant_id"],
            )
        for device in data["seeded_devices"]:
            db.run(
                "INSERT INTO user_data.devices (device_id, tenant_id) VALUES (:'did', :'tid');",
                did=device["device_id"],
                tid=device["tenant_id"],
            )
        for hw in data["seeded_hardware_catalog"]:
            db.run(
                "SET ROLE uad_hw_catalog_writer;\n"
                "INSERT INTO hardware_catalog.hardware_products (product_id, manufacturer, model_name, specs) "
                "VALUES (:'pid', :'mfr', :'model', :'specs'::jsonb);",
                pid=hw["product_id"],
                mfr=hw["manufacturer"],
                model=hw["model_name"],
                specs=canonical_json(hw["specs"]),
            )
        for sw in data["seeded_software_catalog"]:
            db.run(
                "SET ROLE uad_sw_catalog_writer;\n"
                "INSERT INTO software_catalog.software_releases (release_id, publisher, product_name, version, metadata) "
                "VALUES (:'rid', :'pub', :'pname', :'ver', :'meta'::jsonb);",
                rid=sw["release_id"],
                pub=sw["publisher"],
                pname=sw["product_name"],
                ver=sw["version"],
                meta=canonical_json(sw["metadata"]),
            )

        tx = data["valid_transactions"][0]
        raw = canonical_json(tx["raw_value"])
        sha = compute_payload_sha256(tx["raw_value"])
        db.run(
            "BEGIN;\n"
            "SET LOCAL ROLE uad_ingest_writer;\n"
            "SELECT set_config('uad.tenant_id', :'tid', true) \\g /dev/null\n"
            "INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
            "source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (:'eid', :'tid', :'did', :'sid', :'srid', :'oat', :'iat', :'cv', :'sv', :'rv'::jsonb, :'sha');\n"
            "INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
            "source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
            "normalized_value, catalog_id, match_confidence, quality_state, quality_reasons) "
            "VALUES (:'oid', :'tid', :'did', :'eid', :'sid', :'srid', :'oat', :'iat', :'cv', :'sv', "
            ":'nv'::jsonb, :'cid'::uuid, :'conf'::numeric, :'qs', ARRAY(SELECT jsonb_array_elements_text(:'qr'::jsonb)));\n"
            "COMMIT;",
            tid=tx["tenant_id"],
            did=tx["device_id"],
            eid=tx["envelope_id"],
            oid=tx["observation_id"],
            sid=tx["source_id"],
            srid=tx["source_record_id"],
            oat=tx["observed_at"],
            iat=tx["ingested_at"],
            cv=tx["collector_version"],
            sv=tx["schema_version"],
            rv=raw,
            sha=sha,
            nv=canonical_json(tx["normalized_value"]),
            cid=tx["catalog_id"],
            conf=str(tx["match_confidence"]),
            qs=tx["quality"]["state"],
            qr=canonical_json(tx["quality"]["reasons"]),
        )

        # Induce local CHECK constraint failure in a multi-statement atomic transaction -> 0 orphans.
        neg = data["negative_cases"][0]["mutation"]
        db.expect_error(
            "SET ROLE uad_ingest_writer;\n"
            "SELECT set_config('uad.tenant_id', :'tid', false) \\g /dev/null\n"
            "INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, "
            "source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (:'eid', :'tid', :'did', :'sid', :'srid', '2026-02-10T12:00:00Z', '2026-02-10T12:00:01Z', "
            "'synthetic-1', '1.0.0', '{}'::jsonb, :'sha');\n"
            "INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, "
            "source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, "
            "normalized_value, catalog_id, match_confidence, quality_state) "
            "VALUES (:'oid', :'tid', :'did', :'eid', :'sid', :'srid', '2026-02-10T12:00:00Z', "
            "'2026-02-10T12:00:01Z', 'synthetic-1', '1.0.0', '{}'::jsonb, NULL, 0.85, 'unknown');",
            "23514",
            single_transaction=True,
            tid=data["valid_transactions"][2]["tenant_id"],
            did=data["valid_transactions"][2]["device_id"],
            eid=neg["envelope_id"],
            oid=neg["observation_id"],
            sid=data["valid_transactions"][2]["source_id"],
            srid=neg["source_record_id"],
            sha=compute_payload_sha256({}),
        )
        orphan_count = int(
            db.run(
                "SELECT count(*) FROM user_data.raw_envelopes WHERE envelope_id = :'eid';",
                eid=neg["envelope_id"],
            )
        )
        assert orphan_count == 0, f"orphan raw_envelope left after constraint failure: {orphan_count}"
        obs_count = int(db.run("SELECT count(*) FROM user_data.observations;"))
        env_count = int(db.run("SELECT count(*) FROM user_data.raw_envelopes;"))
        return {
            "server_version": version,
            "observations": obs_count,
            "raw_envelopes": env_count,
            "orphan_count": orphan_count,
        }
    finally:
        try:
            db.run(MIGRATION_0001_ROLLBACK_PATH.read_text(encoding="utf-8"), single_transaction=True)
        finally:
            admin.run(f'DROP DATABASE IF EXISTS "{scratch}";')


def run_offline_verification(sandbox_dir: Path, fixture_path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    """Run full offline verification suite on a disposable sandbox and return structured report."""
    problems = check_postgres_sql_contracts()
    if problems:
        raise AssertionError(f"SQL contract failures: {problems}")

    fixture = load_fixture(fixture_path)
    store = DisposableThreeSchemaStore(sandbox_dir)
    try:
        store.seed_from_fixture(fixture)
        committed: list[dict[str, Any]] = []
        for tx in fixture["valid_transactions"]:
            committed.append(store.persist_atomic_observation(tx))

        before_counts = store.table_counts()
        rejected: list[dict[str, Any]] = []
        for neg in fixture["negative_cases"]:
            base = next(
                t for t in fixture["valid_transactions"] if t["case_id"] == neg["mutation"]["base_case_id"]
            )
            mutated = json.loads(json.dumps(base))
            mutated.update(neg["mutation"])
            mutated.pop("base_case_id", None)
            try:
                store.persist_atomic_observation(
                    mutated,
                    inject_failure_stage=neg.get("inject_failure_stage"),
                )
            except TransactionBoundaryError as exc:
                rejected.append(
                    {
                        "case_id": neg["case_id"],
                        "code": exc.code,
                        "constraint": exc.constraint,
                    }
                )
        after_counts = store.table_counts()
        assert before_counts == after_counts, f"counts mutated by negative cases: {before_counts} != {after_counts}"

        # Restart only the disposable store and replay the first observation's idempotency key.
        store.reopen()
        replay = store.persist_atomic_observation(fixture["valid_transactions"][0])
        assert replay["status"] == "idempotent_replay"
        assert store.table_counts() == after_counts

        round_trip = store.round_trip_seeded_uuids(
            fixture["seeded_tenants"][0]["tenant_id"],
            fixture["seeded_devices"][0]["device_id"],
        )
        return {
            "mode": "offline-disposable",
            "sql_contracts_ok": True,
            "committed_count": len(committed),
            "rejected_count": len(rejected),
            "unsupported_count": len(store.unsupported_ledger),
            "replay_status": replay["status"],
            "workload_spy_count": store.spy.count,
            "table_counts": after_counts,
            "round_trip_observations": len(round_trip["observations"]),
        }
    finally:
        store.reset()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--offline-only", action="store_true", help="run offline disposable verification only")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON summary")
    args = parser.parse_args(argv)

    import tempfile

    with tempfile.TemporaryDirectory(prefix="uad-e18-wp03-") as tmp:
        report = run_offline_verification(Path(tmp) / "sandbox")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"PASS offline disposable verification: {report['committed_count']} committed, "
            f"{report['rejected_count']} rejected, {report['unsupported_count']} unsupported"
        )
    if args.offline_only:
        print("SKIP live checks (--offline-only)")
        return 0

    admin = admin_from_env()
    if admin is None:
        print("ERROR set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, or pass --offline-only", file=sys.stderr)
        return 2
    live_report = run_live_postgres(admin)
    print(f"PASS live PostgreSQL checks: {json.dumps(live_report, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
