"""Offline migration & reconciliation rehearsal harness and receipt evaluator (UAD-E20-WP10-T01, #1477).

Standard library only (Python >= 3.12), 100% offline, synthetic data only.
Rehearses forward migrations and evidence backfills across the three logically
independent schemas (`user_data`, `hardware_catalog`, `software_catalog`) in a
disposable SQLite target, verifying:
  - preserved device_id UUID, observed_at/ingested_at timestamps, and lineage;
  - row-count reconciliations and mutations recorded by schema;
  - atomic rollback on mid-transaction interruption;
  - idempotent replay with zero duplication (and conflict rejection);
  - quarantine of malformed rows without silent drops or corruption;
  - fail-closed rejection of cross-schema unit leakage, lineage mutation,
    digest mismatches, unknown dispositions, and unverified operational claims.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp10" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "migration.md"

SCHEMAS: tuple[str, ...] = ("user_data", "hardware_catalog", "software_catalog")
FORBIDDEN_CATALOG_KEYS: frozenset[str] = frozenset(
    {"serial_number", "device_id", "tenant_id", "raw_payload"}
)
VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "database/migrations/0001_three_schemas_and_rls.sql",
    "database/migrations/0001_rollback.sql",
    "database/migrate/releases/bootstrap.sql",
    "database/migrate/releases/synthetic/readers.json",
    "database/migrate/releases/synthetic/seed.sql",
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
)

SCHEMA_TABLES: dict[str, tuple[str, ...]] = {
    "user_data": (
        "tenants",
        "devices",
        "raw_envelopes",
        "observations",
        "device_labels",
        "quarantined_rows",
    ),
    "hardware_catalog": ("hardware_products",),
    "software_catalog": ("software_releases",),
}


class MigrationRehearsalError(RuntimeError):
    """Raised when a migration or backfill invariant is violated."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def sha256_of_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _contains_forbidden_catalog_key(value: Any) -> str | None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in FORBIDDEN_CATALOG_KEYS:
                return str(key)
            found = _contains_forbidden_catalog_key(child)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _contains_forbidden_catalog_key(child)
            if found is not None:
                return found
    return None


@dataclass(frozen=True)
class BackfillBatchSummary:
    inserted: int
    deduplicated_skips: int
    quarantined: int


class DisposableMigrationTarget:
    """In-memory disposable three-schema target modeling PostgreSQL 0001 + expand/contract.

    Table names follow `<schema>__<table>` so schema boundaries stay explicit
    while running 100% offline on stdlib sqlite3.
    """

    def __init__(self, target_name: str = "uad_migration_rehearsal_synthetic") -> None:
        if "synthetic" not in target_name and "test" not in target_name:
            raise MigrationRehearsalError(
                "UNSAFE_TARGET",
                "only disposable synthetic/test targets are permitted",
            )
        self.target_name = target_name
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self._bootstrapped = False
        self._mutation_counters: dict[str, dict[str, int]] = {
            schema: {
                "inserted": 0,
                "updated": 0,
                "deleted": 0,
                "quarantined": 0,
                "deduplicated_skips": 0,
            }
            for schema in SCHEMAS
        }

    def close(self) -> None:
        self.conn.close()

    def bootstrap_and_apply_0001(self) -> None:
        """Apply the three-schema DDL + migration ledger + quarantine table."""
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS public__uad_migration_ledger (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    release_id TEXT NOT NULL,
                    action TEXT NOT NULL CHECK (action IN ('up', 'down')),
                    checksum TEXT NOT NULL,
                    approval TEXT
                );

                CREATE TABLE IF NOT EXISTS user_data__tenants (
                    tenant_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_data__devices (
                    device_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (device_id, tenant_id),
                    FOREIGN KEY (tenant_id) REFERENCES user_data__tenants (tenant_id)
                );

                CREATE TABLE IF NOT EXISTS user_data__raw_envelopes (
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
                    UNIQUE (envelope_id, tenant_id),
                    UNIQUE (tenant_id, source_id, source_record_id),
                    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data__devices (device_id, tenant_id)
                );

                CREATE TABLE IF NOT EXISTS user_data__observations (
                    observation_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    envelope_id TEXT NOT NULL UNIQUE,
                    source_id TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    collector_version TEXT NOT NULL,
                    schema_version TEXT NOT NULL CHECK (schema_version = '1.0.0'),
                    normalized_value_json TEXT NOT NULL,
                    catalog_id TEXT,
                    match_confidence REAL,
                    quality_state TEXT CHECK (quality_state IN ('observed', 'partial', 'unknown', 'conflicting')),
                    quality_reasons_json TEXT NOT NULL DEFAULT '[]',
                    CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
                    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data__raw_envelopes (envelope_id, tenant_id),
                    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data__devices (device_id, tenant_id)
                );

                CREATE TABLE IF NOT EXISTS user_data__device_labels (
                    device_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    label TEXT,
                    display_name TEXT,
                    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data__devices (device_id, tenant_id)
                );

                CREATE TABLE IF NOT EXISTS user_data__quarantined_rows (
                    quarantine_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    quarantine_reason TEXT NOT NULL,
                    raw_payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    quarantined_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS hardware_catalog__hardware_products (
                    product_id TEXT PRIMARY KEY,
                    manufacturer TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    specs_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS software_catalog__software_releases (
                    release_id TEXT PRIMARY KEY,
                    publisher TEXT NOT NULL,
                    product_name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            existing = self.conn.execute(
                "SELECT count(*) FROM public__uad_migration_ledger WHERE release_id = '0001' AND action = 'up'"
            ).fetchone()[0]
            if existing == 0:
                self.conn.execute(
                    "INSERT INTO public__uad_migration_ledger (release_id, action, checksum, approval) VALUES (?, ?, ?, ?)",
                    ("0001", "up", "a" * 64, None),
                )
        self._bootstrapped = True

    def counts_by_schema(self) -> dict[str, dict[str, int]]:
        result: dict[str, dict[str, int]] = {}
        for schema, tables in SCHEMA_TABLES.items():
            table_counts: dict[str, int] = {}
            for table in tables:
                fq = f"{schema}__{table}"
                row = self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                    (fq,),
                ).fetchone()
                table_counts[table] = (
                    int(self.conn.execute(f"SELECT count(*) FROM {fq}").fetchone()[0])
                    if row is not None
                    else 0
                )
            result[schema] = table_counts
        return result

    def mutations_by_schema(self) -> dict[str, dict[str, int]]:
        return {schema: dict(counts) for schema, counts in self._mutation_counters.items()}

    def reset_mutation_counters(self) -> None:
        for counters in self._mutation_counters.values():
            for key in counters:
                counters[key] = 0

    def seed_tenant_and_device(self, tenant_id: str, device_id: str, created_at: str) -> None:
        if not UUID_RE.fullmatch(tenant_id):
            raise MigrationRehearsalError("INVALID_TENANT_UUID", f"bad tenant_id: {tenant_id}")
        if not UUID_RE.fullmatch(device_id):
            raise MigrationRehearsalError("INVALID_DEVICE_UUID", f"bad device_id: {device_id}")
        with self.conn:
            t_cur = self.conn.execute(
                "INSERT OR IGNORE INTO user_data__tenants (tenant_id, created_at) VALUES (?, ?)",
                (tenant_id, created_at),
            )
            self._mutation_counters["user_data"]["inserted"] += t_cur.rowcount
            d_cur = self.conn.execute(
                "INSERT OR IGNORE INTO user_data__devices (device_id, tenant_id, created_at) VALUES (?, ?, ?)",
                (device_id, tenant_id, created_at),
            )
            self._mutation_counters["user_data"]["inserted"] += d_cur.rowcount

    def insert_hardware_product(
        self, product_id: str, manufacturer: str, model_name: str, specs: dict[str, Any]
    ) -> None:
        forbidden = _contains_forbidden_catalog_key(specs)
        if forbidden is not None:
            raise MigrationRehearsalError(
                "CROSS_SCHEMA_UNIT_DATA_REJECTED",
                f"hardware_catalog forbids unit/tenant key '{forbidden}'",
            )
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO hardware_catalog__hardware_products "
                "(product_id, manufacturer, model_name, specs_json) VALUES (?, ?, ?, ?)",
                (product_id, manufacturer, model_name, json.dumps(specs, sort_keys=True)),
            )
            self._mutation_counters["hardware_catalog"]["inserted"] += cur.rowcount

    def insert_software_release(
        self, release_id: str, publisher: str, product_name: str, version: str, metadata: dict[str, Any]
    ) -> None:
        forbidden = _contains_forbidden_catalog_key(metadata)
        if forbidden is not None:
            raise MigrationRehearsalError(
                "CROSS_SCHEMA_UNIT_DATA_REJECTED",
                f"software_catalog forbids unit/tenant key '{forbidden}'",
            )
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO software_catalog__software_releases "
                "(release_id, publisher, product_name, version, metadata_json) VALUES (?, ?, ?, ?, ?)",
                (release_id, publisher, product_name, version, json.dumps(metadata, sort_keys=True)),
            )
            self._mutation_counters["software_catalog"]["inserted"] += cur.rowcount

    def insert_device_label(self, device_id: str, tenant_id: str, label: str) -> None:
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO user_data__device_labels (device_id, tenant_id, label, display_name) "
                "VALUES (?, ?, ?, NULL)",
                (device_id, tenant_id, label),
            )
            self._mutation_counters["user_data"]["inserted"] += cur.rowcount

    def rehearse_expand_backfill_display_name(self, *, inject_failure: bool = False) -> int:
        """Rehearse expand-phase backfill (0002_display_name_expand) with atomic rollback on interruption."""
        self.conn.execute("BEGIN")
        try:
            cur = self.conn.execute(
                "UPDATE user_data__device_labels SET display_name = label WHERE display_name IS NULL"
            )
            if inject_failure:
                raise MigrationRehearsalError(
                    "INTERRUPTED_MIGRATION_STEP",
                    "simulated interruption before commit; rolling back transaction",
                )
            self.conn.execute(
                "INSERT INTO public__uad_migration_ledger (release_id, action, checksum, approval) VALUES (?, ?, ?, ?)",
                ("0002", "up", "b" * 64, None),
            )
            self.conn.commit()
            self._mutation_counters["user_data"]["updated"] += cur.rowcount
            return cur.rowcount
        except Exception:
            self.conn.rollback()
            raise

    @staticmethod
    def validate_observation_record(record: Any) -> list[str]:
        """Validate observation envelope lineage, UUIDs, timestamps, and unverified catalog fields."""
        reasons: list[str] = []
        if not isinstance(record, dict):
            return ["record_not_object"]
        for uuid_field in ("device_id", "observation_id", "source_id"):
            val = record.get(uuid_field)
            if not isinstance(val, str) or not UUID_RE.fullmatch(val):
                reasons.append(f"invalid_{uuid_field}")
        sr_id = record.get("source_record_id")
        if not isinstance(sr_id, str) or not (1 <= len(sr_id) <= 256):
            reasons.append("invalid_source_record_id")
        for ts_field in ("observed_at", "ingested_at"):
            val = record.get(ts_field)
            if not isinstance(val, str) or not ISO_UTC_RE.fullmatch(val):
                reasons.append(f"invalid_{ts_field}")
        if not isinstance(record.get("collector_version"), str) or not record["collector_version"]:
            reasons.append("missing_collector_version")
        if record.get("schema_version") != "1.0.0":
            reasons.append("unsupported_schema_version")
        if not isinstance(record.get("raw_value"), dict):
            reasons.append("invalid_raw_value")
        if not isinstance(record.get("normalized_value"), dict):
            reasons.append("invalid_normalized_value")
        if record.get("catalog_id") is None and record.get("match_confidence") is not None:
            reasons.append("match_confidence_without_catalog_id")
        return reasons

    def backfill_observations(
        self,
        tenant_id: str,
        records: list[Any],
        *,
        batch_id: str = "synthetic-backfill-batch-001",
        quarantine_invalid: bool = True,
        inject_failure_after: int | None = None,
    ) -> BackfillBatchSummary:
        """Backfill observations into user_data preserving UUIDs, timestamps, and lineage.

        - Duplicate replays with identical lineage & payload digest are idempotently skipped.
        - Replay attempting to mutate device_id, timestamps, or payload raises LINEAGE_MUTATION_REJECTED.
        - Malformed rows are quarantined into user_data__quarantined_rows when quarantine_invalid=True.
        """
        inserted = 0
        dedup_skips = 0
        quarantined = 0

        self.conn.execute("BEGIN")
        try:
            for idx, rec in enumerate(records):
                if inject_failure_after is not None and idx == inject_failure_after:
                    raise MigrationRehearsalError(
                        "INTERRUPTED_BACKFILL_BATCH",
                        f"simulated mid-batch interruption at index {idx}",
                    )

                errors = self.validate_observation_record(rec)
                if errors:
                    if not quarantine_invalid:
                        raise MigrationRehearsalError(
                            "MALFORMED_BACKFILL_ROW",
                            ",".join(errors),
                        )
                    raw_text = json.dumps(rec, sort_keys=True)
                    self.conn.execute(
                        "INSERT INTO user_data__quarantined_rows "
                        "(batch_id, quarantine_reason, raw_payload_json, payload_sha256, quarantined_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            batch_id,
                            ",".join(errors),
                            raw_text,
                            hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
                            "2026-01-01T00:00:10Z",
                        ),
                    )
                    quarantined += 1
                    continue

                raw_json = json.dumps(rec["raw_value"], sort_keys=True, separators=(",", ":"))
                payload_sha = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
                norm_json = json.dumps(rec["normalized_value"], sort_keys=True, separators=(",", ":"))
                quality = rec.get("quality") or {}
                q_state = quality.get("state")
                q_reasons = json.dumps(quality.get("reasons", []))

                existing = self.conn.execute(
                    "SELECT r.envelope_id, r.device_id, r.observed_at, r.ingested_at, "
                    "r.payload_sha256, o.observation_id "
                    "FROM user_data__raw_envelopes r "
                    "JOIN user_data__observations o ON o.envelope_id = r.envelope_id "
                    "WHERE r.tenant_id = ? AND r.source_id = ? AND r.source_record_id = ?",
                    (tenant_id, rec["source_id"], rec["source_record_id"]),
                ).fetchone()

                if existing is not None:
                    lineage_matches = (
                        existing["device_id"] == rec["device_id"]
                        and existing["observed_at"] == rec["observed_at"]
                        and existing["ingested_at"] == rec["ingested_at"]
                        and existing["payload_sha256"] == payload_sha
                        and existing["observation_id"] == rec["observation_id"]
                    )
                    if not lineage_matches:
                        raise MigrationRehearsalError(
                            "LINEAGE_MUTATION_REJECTED",
                            f"replay attempted to mutate lineage/timestamps for {rec['source_record_id']}",
                        )
                    dedup_skips += 1
                    continue

                # Ensure device exists in user_data (never in catalog schemas)
                dev_row = self.conn.execute(
                    "SELECT 1 FROM user_data__devices WHERE device_id = ? AND tenant_id = ?",
                    (rec["device_id"], tenant_id),
                ).fetchone()
                if dev_row is None:
                    raise MigrationRehearsalError(
                        "MISSING_DEVICE_FK",
                        f"device {rec['device_id']} not enrolled for tenant {tenant_id}",
                    )

                envelope_id = hashlib.sha256(
                    f"{tenant_id}:{rec['source_id']}:{rec['source_record_id']}".encode("utf-8")
                ).hexdigest()
                envelope_uuid = (
                    f"{envelope_id[:8]}-{envelope_id[8:12]}-4{envelope_id[13:16]}-"
                    f"8{envelope_id[17:20]}-{envelope_id[20:32]}"
                )
                self.conn.execute(
                    "INSERT INTO user_data__raw_envelopes "
                    "(envelope_id, tenant_id, device_id, source_id, source_record_id, "
                    "observed_at, ingested_at, collector_version, schema_version, "
                    "raw_value_json, payload_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        envelope_uuid,
                        tenant_id,
                        rec["device_id"],
                        rec["source_id"],
                        rec["source_record_id"],
                        rec["observed_at"],
                        rec["ingested_at"],
                        rec["collector_version"],
                        rec["schema_version"],
                        raw_json,
                        payload_sha,
                    ),
                )
                self.conn.execute(
                    "INSERT INTO user_data__observations "
                    "(observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id, "
                    "observed_at, ingested_at, collector_version, schema_version, normalized_value_json, "
                    "catalog_id, match_confidence, quality_state, quality_reasons_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        rec["observation_id"],
                        tenant_id,
                        rec["device_id"],
                        envelope_uuid,
                        rec["source_id"],
                        rec["source_record_id"],
                        rec["observed_at"],
                        rec["ingested_at"],
                        rec["collector_version"],
                        rec["schema_version"],
                        norm_json,
                        rec.get("catalog_id"),
                        rec.get("match_confidence"),
                        q_state,
                        q_reasons,
                    ),
                )
                inserted += 2  # 1 raw_envelope + 1 observation
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

        self._mutation_counters["user_data"]["inserted"] += inserted
        self._mutation_counters["user_data"]["deduplicated_skips"] += dedup_skips
        self._mutation_counters["user_data"]["quarantined"] += quarantined
        return BackfillBatchSummary(
            inserted=inserted,
            deduplicated_skips=dedup_skips,
            quarantined=quarantined,
        )


def evaluate_migration_receipt(receipt: dict[str, Any], stage: str = "rehearsal") -> dict[str, Any]:
    """Evaluate a migration & reconciliation receipt against fail-closed gates.

    Stages:
      - 'rehearsal': verifies synthetic rehearsal evidence, pinned digests, schema
        reconciliations, positive controls (`observed_pass`), negative controls
        (`expected_fail_blocked`), and explicit `non_covered_cases`.
      - 'operational': fails closed unless zero `not_run` items exist AND explicit
        operational approval has been granted (never allowed on synthetic receipts).
    """
    violations: list[str] = []
    if stage not in ("rehearsal", "operational"):
        return {"stage": stage, "decision": "block", "violations": [f"unknown_stage:{stage}"]}
    if not isinstance(receipt, dict):
        return {"stage": stage, "decision": "block", "violations": ["invalid_receipt"]}

    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("invalid_owner")
    if receipt.get("implicit_deploy_allowed") is not False:
        violations.append("implicit_deploy_allowed")
    if receipt.get("compute_participation_opt_in") is not False:
        violations.append("implicit_compute_opt_in")

    source = receipt.get("source") or {}
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha", ""))):
        violations.append("invalid_source_sha")

    input_digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_INPUT_PATHS:
        recorded = input_digests.get(rel_path)
        if recorded is None:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = ROOT / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_PREFIXED_RE.fullmatch(str(recorded)) or sha256_of_file(target) != recorded:
            violations.append(f"digest_mismatch:{rel_path}")

    artifact_hashes = receipt.get("artifact_hashes") or {}
    if not artifact_hashes:
        violations.append("missing_artifact_hashes")
    for name, digest in artifact_hashes.items():
        if not SHA256_PREFIXED_RE.fullmatch(str(digest)):
            violations.append(f"invalid_artifact_hash:{name}")

    if tuple(receipt.get("schemas") or ()) != SCHEMAS:
        violations.append("invalid_schema_list")

    isolation = receipt.get("schema_isolation") or {}
    if isolation.get("cross_schema_mixing_detected") is not False:
        violations.append("cross_schema_mixing_detected")

    reconciliations = receipt.get("reconciliation_by_schema") or {}
    for schema in SCHEMAS:
        rec = reconciliations.get(schema)
        if not isinstance(rec, dict):
            violations.append(f"missing_schema_reconciliation:{schema}")
            continue
        if rec.get("delta_reconciled") is not True:
            violations.append(f"unreconciled_schema:{schema}")
        before = rec.get("before_counts") or {}
        after = rec.get("after_counts") or {}
        if sum(before.values()) + int(rec.get("mutations", {}).get("inserted", 0)) - int(
            rec.get("mutations", {}).get("deleted", 0)
        ) + int(rec.get("mutations", {}).get("quarantined", 0)) != sum(after.values()):
            violations.append(f"row_count_math_mismatch:{schema}")
        if schema in ("hardware_catalog", "software_catalog") and rec.get("unit_records_present") != 0:
            violations.append(f"unit_records_in_catalog:{schema}")

    non_covered = receipt.get("non_covered_cases") or []
    if not isinstance(non_covered, list) or not non_covered:
        violations.append("missing_non_covered_cases")

    checks = receipt.get("checks") or []
    if not checks:
        violations.append("missing_checks")
    for check in checks:
        cid = str(check.get("id", ""))
        kind = check.get("kind")
        expected = check.get("expected_disposition")
        actual = check.get("actual_disposition")
        if expected not in VALID_DISPOSITIONS:
            violations.append(f"unknown_expected_disposition:{cid}:{expected}")
            continue
        if actual not in VALID_DISPOSITIONS:
            violations.append(f"unknown_disposition:{cid}:{actual}")
            continue
        if kind == "positive":
            if actual != "observed_pass":
                if actual == "not_run":
                    if stage == "operational":
                        violations.append(f"not_run_blocks_operational:{cid}")
                else:
                    violations.append(f"positive_failed:{cid}:{actual}")
        elif kind == "negative_control":
            if actual != "expected_fail_blocked" or check.get("mutation_committed") is not False:
                violations.append(f"negative_control_not_blocked:{cid}")
        elif kind == "deferred_live":
            if actual == "not_run" and stage == "operational":
                violations.append(f"not_run_blocks_operational:{cid}")
        elif kind == "out_of_scope":
            if actual != "not_supported":
                violations.append(f"out_of_scope_unexpected_disposition:{cid}:{actual}")
            non_cov_ref = str(check.get("non_covered_ref") or "").strip()
            documented = any(
                cid in str(entry) or (bool(non_cov_ref) and non_cov_ref in str(entry))
                for entry in non_covered
            )
            if not documented:
                violations.append(f"not_supported_undocumented:{cid}")
        else:
            violations.append(f"unknown_check_kind:{cid}:{kind}")

    if stage == "operational":
        if receipt.get("operational_approval_granted") is not True:
            violations.append("operational_approval_not_granted")
    else:
        if receipt.get("operational_approval_granted") is not False:
            violations.append("synthetic_rehearsal_cannot_grant_operational_approval")

    return {
        "stage": stage,
        "decision": "block" if violations else "recorded",
        "violations": violations,
        "operational_approval_granted": False,
    }


def compare_runbook_and_receipt(runbook_text: str, receipt: dict[str, Any]) -> list[str]:
    """Independently cross-check docs/release/migration.md against receipt.json."""
    mismatches: list[str] = []
    if receipt.get("work_item", "") not in runbook_text:
        mismatches.append("missing_work_item")
    if receipt.get("version", "") not in runbook_text:
        mismatches.append("missing_version")
    if receipt.get("owner", "") not in runbook_text:
        mismatches.append("missing_owner")
    if receipt.get("overall_decision", "") not in runbook_text:
        mismatches.append("missing_overall_decision")
    if receipt.get("source", {}).get("commit_sha", "") not in runbook_text:
        mismatches.append("missing_source_commit_sha")
    for path, digest in (receipt.get("input_digests") or {}).items():
        if path not in runbook_text or digest not in runbook_text:
            mismatches.append(f"missing_input_digest_in_runbook:{path}")
    for disp in VALID_DISPOSITIONS:
        if disp not in runbook_text:
            mismatches.append(f"missing_disposition_definition:{disp}")
    for check in receipt.get("checks") or []:
        cid = check.get("id", "")
        actual = check.get("actual_disposition", "")
        if cid not in runbook_text:
            mismatches.append(f"missing_check_in_runbook:{cid}")
        elif actual not in runbook_text:
            mismatches.append(f"missing_disposition_for_check:{cid}")
    normalized_runbook = runbook_text.replace("`", "")
    for non_cov in receipt.get("non_covered_cases") or []:
        if non_cov not in normalized_runbook:
            mismatches.append(f"missing_non_covered_case:{non_cov}")
    return mismatches
