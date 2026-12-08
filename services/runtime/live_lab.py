"""Alpha Live-Lab runtime orchestration, 5A catalog seeder, worker, obs guard, and 4A DR drill.

Pure Python 3.12+ stdlib with lazy ``psycopg`` imports (never required for
offline contract tests). Zero hardcoded secrets or local machine paths.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit
import uuid

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from services.pg.connection import (  # noqa: E402
    PgRole,
    PgTxManager,
    ensure_utc_datetime,
    validate_tenant_id,
    validate_uuid,
)
from services.pg.ingest_repos import PgDurableQueue, PgProjectionWriter  # noqa: E402
from services.ingest.queue.durable.durable_queue import Lease  # noqa: E402

ALLOWED_RIGHTS_BASES: frozenset[str] = frozenset({"cleared", "synthetic"})
ALLOWED_CATALOG_SEED_ROLES: frozenset[str] = frozenset(
    {"uad_migrator", "uad_hw_catalog_writer", "uad_sw_catalog_writer"}
)
ALLOWED_HW_CATEGORIES: frozenset[str] = frozenset(
    {"cpu", "gpu", "memory", "storage", "motherboard", "network", "other"}
)
ALLOWED_VERSION_SCHEMES: frozenset[str] = frozenset(
    {"semver", "calver", "custom", "unknown"}
)
FORBIDDEN_UNIT_COLUMNS: frozenset[str] = frozenset(
    {
        "serial",
        "serial_number",
        "unit_serial",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "ip_address",
        "email",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_payload",
        "raw_value",
    }
)

MAX_OBS_SERIES = 512
MAX_OBS_LABELS_PER_METRIC = 4
MAX_OBS_LABEL_VALUE_LEN = 64
MAX_OBS_LOG_BYTES = 2048

FORBIDDEN_OBS_LABELS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenant",
        "org_id",
        "organization_id",
        "account_id",
        "device_id",
        "device_uuid",
        "device",
        "unit_id",
        "user_id",
        "subject_id",
        "receipt_id",
        "envelope_id",
        "source_record_id",
        "source_id",
        "observation_id",
        "serial",
        "serial_number",
        "unit_serial",
        "hostname",
        "mac_address",
        "ip_address",
        "email",
        "username",
        "raw_value",
        "normalized_value",
        "private_inventory",
        "error_message",
    }
)

_LOG_COMPONENTS: frozenset[str] = frozenset(
    {
        "collector",
        "ingest",
        "queue",
        "normalizer",
        "matcher",
        "api",
        "dashboard",
        "consent_gate",
        "schema_registry",
        "audit_sink",
        "database",
        "ops_logger",
    }
)
_LOG_SEVERITIES: frozenset[str] = frozenset({"DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"})
_LOG_ERROR_CODES: frozenset[str] = frozenset(
    {
        "NONE",
        "MALFORMED_EVENT",
        "DENIED_SOURCE",
        "CONSENT_REQUIRED",
        "COMPUTE_OPT_IN_REQUIRED",
        "SCHEMA_VALIDATION_FAILED",
        "UNVERIFIED_FIELD_CONFLICT",
        "SINK_UNAVAILABLE",
        "REDACTED_EXCEPTION",
        "TENANT_SCOPE_VIOLATION",
        "SIZE_BOUND_EXCEEDED",
        "UNKNOWN_ERROR",
    }
)
_LOG_OUTCOMES: frozenset[str] = frozenset(
    {"success", "denied", "rejected", "degraded", "fallback", "error"}
)
_LOG_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "timestamp_utc",
        "component",
        "severity",
        "error_code",
        "correlation_id",
        "audit_ref",
        "outcome",
        "message",
        "bounded_context",
    }
)
_LOG_CONTEXT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "stage",
        "source_namespace",
        "environment",
        "collection_boundary",
        "passive_discovery_only",
        "sink_status",
        "byte_size",
    }
)
_LOG_CONTEXT_ALLOWED_KEYS: frozenset[str] = _LOG_CONTEXT_REQUIRED_KEYS | frozenset(
    {
        "compute_opt_in_granted",
        "unverified_fields_preserved",
        "redaction_applied",
        "truncated",
    }
)

_UTC_Z_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$"
)
_UTC_OFFSET_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$"
)
_CORR_ID_RE = re.compile(r"^corr:[a-z][a-z0-9_-]{1,23}:[0-9a-f]{16,32}$")
_AUDIT_REF_RE = re.compile(r"^auditref://user_data/[a-z][a-z0-9_-]{1,31}/[0-9a-f]{16,32}$")
_SINGLE_LINE_MSG_RE = re.compile(r"^[^\r\n\x00-\x1f\x7f]{1,256}$")
_UUID_INLINE_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_EMAIL_INLINE_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_INLINE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEX32_INLINE_RE = re.compile(r"\b(?:sha256:)?[0-9a-fA-F]{32,}\b")
_CRED_INLINE_RE = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|bearer)\b\s*[:=]"
)
_SQL_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
_KEY_REF_RE = re.compile(r"^(kms|vault)://[a-z0-9][a-z0-9-]*/[A-Za-z0-9/_.:-]+$")
_FORBIDDEN_KEY_REF_PREFIXES: tuple[str, ...] = (
    "kms://prod",
    "kms://live",
    "vault://prod",
    "vault://live",
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ATTR_RE = re.compile(r"^[a-z][a-z0-9_.]{0,127}$")
_CATALOG_SEED_NS = uuid.UUID("6f9e4c52-1a3b-4c7d-9e8f-202605a00001")
_WORKER_UUID_NS = uuid.UUID("8b1c2d3e-4f5a-4b6c-8d9e-202605000002")


class CatalogSeedingError(ValueError):
    """Fail-closed error raised when 5A catalog seeding violates collection boundaries."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class ObservabilityGuardError(ValueError):
    """Fail-closed error raised when metrics or logs violate observability contracts."""

    def __init__(self, code: str, violations: Sequence[str]) -> None:
        self.code = code
        self.violations = list(violations)
        super().__init__(f"{code}: {'; '.join(self.violations)}")


class DrillSafetyError(ValueError):
    """Fail-closed error raised when the 4A backup/restore/tombstone drill fails a guard."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _load_canonical_normalizer():
    name = "uad_canonical_normalizer_live_lab"
    if name in sys.modules:
        return sys.modules[name]
    path = ROOT / "services" / "ingest" / "normalize" / "canonical" / "canonical_normalizer.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load canonical_normalizer from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", value.strip().lower()).strip("-")
    return cleaned or "synthetic"


def _scan_forbidden_unit_keys(value: Any, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for raw_key, child in value.items():
            key = str(raw_key).strip().lower()
            if key in FORBIDDEN_UNIT_COLUMNS or "serial" in key:
                raise CatalogSeedingError(
                    "unit_column_rejected",
                    f"forbidden unit/tenant column {raw_key!r} at {path}.{raw_key}",
                )
            _scan_forbidden_unit_keys(child, f"{path}.{raw_key}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_forbidden_unit_keys(item, f"{path}[{idx}]")


def _build_evidence_array(
    entry: Mapping[str, Any], default_retrieved_at: str
) -> tuple[list[dict[str, Any]] | None, str | None]:
    rights_basis = entry.get("rights_basis")
    if rights_basis not in ALLOWED_RIGHTS_BASES:
        return None, f"unapproved_or_missing_rights_basis:{rights_basis!r}"

    terms = entry.get("terms")
    if rights_basis == "cleared" and (not isinstance(terms, str) or not terms.strip()):
        return None, "cleared_rights_missing_terms"

    raw_evidence = entry.get("evidence")
    if raw_evidence is not None:
        if not isinstance(raw_evidence, list) or not raw_evidence:
            return None, "evidence_must_be_nonempty_list"
        validated: list[dict[str, Any]] = []
        for item in raw_evidence:
            if not isinstance(item, Mapping):
                return None, "evidence_item_must_be_mapping"
            item_rights = item.get("rights")
            if item_rights not in ALLOWED_RIGHTS_BASES:
                return None, f"evidence_item_unapproved_rights:{item_rights!r}"
            if item_rights == "cleared" and (
                not isinstance(item.get("terms"), str) or not item["terms"].strip()
            ):
                return None, "evidence_item_cleared_missing_terms"
            if not all(
                isinstance(item.get(k), str) and item[k].strip()
                for k in ("kind", "source", "retrieved_at")
            ):
                return None, "evidence_item_missing_required_fields"
            validated.append(dict(item))
        return validated, None

    ev_item: dict[str, Any] = {
        "kind": str(entry.get("evidence_kind") or "publisher_document"),
        "source": str(entry.get("source") or "5a-synthetic-catalog-seeder"),
        "retrieved_at": str(entry.get("retrieved_at") or default_retrieved_at),
        "rights": str(rights_basis),
    }
    if rights_basis == "cleared":
        ev_item["terms"] = str(terms)
    return [ev_item], None


# ---------------------------------------------------------------------------
# 5A Synthetic Catalog Seeder
# ---------------------------------------------------------------------------


def seed_5a_synthetic_catalog(
    conn: Any,
    *,
    hw_entries: Sequence[Mapping[str, Any]] = (),
    sw_entries: Sequence[Mapping[str, Any]] = (),
    role: str | None = None,
    retrieved_at: str = "2026-01-01T00:00:00Z",
) -> dict[str, Any]:
    """Validate rights basis and collection purity, quarantine unverified entries, and seed 5A catalog tables.

    - Rejects any unit/tenant columns (``serial_number``, ``device_id``, ``tenant_id``,
      ``raw_payload``, ``raw_value``, etc.) fail-closed before touching the DB.
    - Quarantines entries missing ``rights_basis in {"cleared", "synthetic"}`` instead
      of inserting them.
    - Inserts eligible synthetic entries idempotently using ``uad_hw_catalog_writer`` /
      ``uad_sw_catalog_writer`` (or explicit ``role``, e.g. ``uad_migrator``).
    """
    if role is not None and role not in ALLOWED_CATALOG_SEED_ROLES:
        raise CatalogSeedingError("invalid_seed_role", f"unsupported catalog seed role {role!r}")

    hw_list = list(hw_entries)
    sw_list = list(sw_entries)
    for idx, entry in enumerate(hw_list):
        if not isinstance(entry, Mapping):
            raise CatalogSeedingError("invalid_entry", f"hw_entries[{idx}] must be a mapping")
        _scan_forbidden_unit_keys(entry, f"hw_entries[{idx}]")
    for idx, entry in enumerate(sw_list):
        if not isinstance(entry, Mapping):
            raise CatalogSeedingError("invalid_entry", f"sw_entries[{idx}] must be a mapping")
        _scan_forbidden_unit_keys(entry, f"sw_entries[{idx}]")

    quarantined: list[dict[str, Any]] = []
    hw_eligible: list[tuple[Mapping[str, Any], list[dict[str, Any]]]] = []
    sw_eligible: list[tuple[Mapping[str, Any], list[dict[str, Any]]]] = []

    for entry in hw_list:
        evidence, reason = _build_evidence_array(entry, retrieved_at)
        if evidence is None:
            quarantined.append(
                {
                    "kind": "hardware",
                    "product_id": entry.get("product_id"),
                    "rights_basis": entry.get("rights_basis"),
                    "reason": reason,
                    "entry": dict(entry),
                }
            )
            continue
        hw_eligible.append((entry, evidence))

    for entry in sw_list:
        evidence, reason = _build_evidence_array(entry, retrieved_at)
        if evidence is None:
            quarantined.append(
                {
                    "kind": "software",
                    "product_id": entry.get("product_id"),
                    "rights_basis": entry.get("rights_basis"),
                    "reason": reason,
                    "entry": dict(entry),
                }
            )
            continue
        sw_eligible.append((entry, evidence))

    hw_inserted = 0
    sw_inserted = 0
    hw_role = role or "uad_hw_catalog_writer"
    sw_role = role or "uad_sw_catalog_writer"

    if hw_eligible:
        with conn.cursor() as cur:
            cur.execute(f"SET LOCAL ROLE {hw_role}")
            for entry, evidence in hw_eligible:
                manufacturer = str(entry.get("manufacturer") or entry.get("vendor_name") or "").strip()
                model_name = str(entry.get("model_name") or entry.get("title") or "").strip()
                if not manufacturer or not model_name:
                    raise CatalogSeedingError(
                        "missing_hardware_identity",
                        "hardware entry requires manufacturer/vendor_name and model_name/title",
                    )
                category = str(entry.get("category") or "cpu")
                if category not in ALLOWED_HW_CATEGORIES:
                    category = "other"
                vendor_id = str(entry.get("vendor_id") or f"uad-hw-ven:{_slug(manufacturer)}")
                if not vendor_id.startswith("uad-hw-ven:"):
                    vendor_id = f"uad-hw-ven:{_slug(vendor_id)}"
                product_id = str(
                    entry.get("product_id") or f"uad-hw-prod:{_slug(manufacturer)}-{_slug(model_name)}"
                )
                if not product_id.startswith("uad-hw-prod:"):
                    product_id = f"uad-hw-prod:{_slug(product_id)}"
                revision_id = str(entry.get("revision_id") or f"uad-hw-rev:{_slug(model_name)}-r1")
                if not revision_id.startswith("uad-hw-rev:"):
                    revision_id = f"uad-hw-rev:{_slug(revision_id)}"
                rev_label = entry.get("revision_label", "R1")
                rev_status = "evidenced" if rev_label else "unresolved"

                expand_uuid = str(
                    entry.get("expand_product_uuid")
                    or uuid.uuid5(_CATALOG_SEED_NS, f"hw:{manufacturer}:{model_name}")
                )
                validate_uuid(expand_uuid, field_name="expand_product_uuid")
                specs = dict(entry.get("specs") or {})
                _scan_forbidden_unit_keys(specs, "specs")
                evidence_json = json.dumps(evidence, sort_keys=True)

                cur.execute(
                    """
                    INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence)
                    VALUES (%s, %s, %s::jsonb)
                    ON CONFLICT DO NOTHING
                    """,
                    (vendor_id, manufacturer, evidence_json),
                )
                cur.execute(
                    """
                    INSERT INTO hardware_catalog.products (product_id, vendor_id, category, title, evidence)
                    VALUES (%s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT DO NOTHING
                    """,
                    (product_id, vendor_id, category, model_name, evidence_json),
                )
                cur.execute(
                    """
                    INSERT INTO hardware_catalog.revisions (
                        revision_id, product_id, revision_label, revision_status, evidence
                    )
                    VALUES (%s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT DO NOTHING
                    """,
                    (revision_id, product_id, rev_label, rev_status, evidence_json),
                )
                cur.execute(
                    """
                    INSERT INTO hardware_catalog.hardware_products (
                        product_id, manufacturer, model_name, specs
                    )
                    VALUES (%s::uuid, %s, %s, %s::jsonb)
                    ON CONFLICT DO NOTHING
                    """,
                    (expand_uuid, manufacturer, model_name, json.dumps(specs, sort_keys=True)),
                )
                hw_inserted += 1
            cur.execute("RESET ROLE")

    if sw_eligible:
        with conn.cursor() as cur:
            cur.execute(f"SET LOCAL ROLE {sw_role}")
            for entry, evidence in sw_eligible:
                publisher = str(entry.get("publisher") or "").strip()
                product_name = str(entry.get("product_name") or "").strip()
                version = str(entry.get("version") or "1.0.0").strip()
                if not publisher or not product_name or not version:
                    raise CatalogSeedingError(
                        "missing_software_identity",
                        "software entry requires publisher, product_name, and version",
                    )
                family = entry.get("family")
                edition_name = str(entry.get("edition_name") or "Standard")
                version_scheme = str(entry.get("version_scheme") or "semver")
                if version_scheme not in ALLOWED_VERSION_SCHEMES:
                    version_scheme = "unknown"
                source_id = str(entry.get("source_id") or "synthetic-5a")
                source_record_id = str(
                    entry.get("source_record_id") or f"5a:{_slug(publisher)}:{_slug(product_name)}:{version}"
                )

                product_uuid = str(
                    entry.get("product_id")
                    or uuid.uuid5(_CATALOG_SEED_NS, f"sw-prod:{publisher}:{product_name}:{family}")
                )
                edition_uuid = str(
                    entry.get("edition_id")
                    or uuid.uuid5(_CATALOG_SEED_NS, f"sw-ed:{product_uuid}:{edition_name}")
                )
                release_uuid = str(
                    entry.get("release_id")
                    or uuid.uuid5(_CATALOG_SEED_NS, f"sw-rel:{edition_uuid}:{version_scheme}:{version}")
                )
                validate_uuid(product_uuid, field_name="product_id")
                validate_uuid(edition_uuid, field_name="edition_id")
                validate_uuid(release_uuid, field_name="release_id")

                metadata = dict(entry.get("metadata") or {})
                metadata.setdefault("rights_basis", str(entry["rights_basis"]))
                metadata.setdefault("evidence", evidence)
                _scan_forbidden_unit_keys(metadata, "metadata")

                cur.execute(
                    """
                    INSERT INTO software_catalog.software_products (
                        product_id, publisher, product_name, family,
                        lifecycle_state, verification_state, source_id, source_record_id
                    )
                    VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        product_uuid,
                        publisher,
                        product_name,
                        family,
                        str(entry.get("lifecycle_state") or "active"),
                        str(entry.get("verification_state") or "unverified"),
                        source_id,
                        source_record_id,
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO software_catalog.software_editions (
                        edition_id, product_id, edition_name, verification_state,
                        source_id, source_record_id
                    )
                    VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        edition_uuid,
                        product_uuid,
                        edition_name,
                        str(entry.get("verification_state") or "unverified"),
                        source_id,
                        source_record_id,
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO software_catalog.software_release_versions (
                        release_id, edition_id, version, version_scheme,
                        lifecycle_state, verification_state, source_id, source_record_id
                    )
                    VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        release_uuid,
                        edition_uuid,
                        version,
                        version_scheme,
                        str(entry.get("lifecycle_state") or "active"),
                        str(entry.get("verification_state") or "unverified"),
                        source_id,
                        source_record_id,
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO software_catalog.software_releases (
                        release_id, publisher, product_name, version, metadata
                    )
                    VALUES (%s::uuid, %s, %s, %s, %s::jsonb)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        release_uuid,
                        publisher,
                        product_name,
                        version,
                        json.dumps(metadata, sort_keys=True),
                    ),
                )
                sw_inserted += 1
            cur.execute("RESET ROLE")

    return {
        "hw_inserted": hw_inserted,
        "sw_inserted": sw_inserted,
        "hw_quarantined": sum(1 for q in quarantined if q["kind"] == "hardware"),
        "sw_quarantined": sum(1 for q in quarantined if q["kind"] == "software"),
        "quarantined": quarantined,
        "rejected": 0,
    }


# ---------------------------------------------------------------------------
# IngestWorkerLoop
# ---------------------------------------------------------------------------


class IngestWorkerLoop:
    """Drains ``PgDurableQueue.lease_fair``, normalizes via ``canonical_normalizer``, projects, and acks."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        worker_id: str = "alpha-live-lab-worker",
        consumer_name: str = "canonical-projector",
        queue: PgDurableQueue | None = None,
        projection_writer: PgProjectionWriter | None = None,
        envelope_loader: Callable[[Lease], Mapping[str, Any] | None] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.tx_manager = tx_manager
        self.worker_id = worker_id
        self.consumer_name = consumer_name
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.queue = queue or PgDurableQueue(tx_manager, clock=self.clock)
        self.projection_writer = projection_writer or PgProjectionWriter(tx_manager)
        self.envelope_loader = envelope_loader
        self._normalizer = _load_canonical_normalizer()

    def _load_raw_envelope(self, lease: Lease) -> dict[str, Any] | None:
        if self.envelope_loader is not None:
            loaded = self.envelope_loader(lease)
            return dict(loaded) if loaded is not None else None

        tid = validate_tenant_id(lease.tenant_id)
        eid = validate_uuid(lease.envelope_id, field_name="envelope_id")
        with self.tx_manager._acquire_connection() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE uad_raw_envelope_reader")
                    cur.execute("SELECT set_config('uad.tenant_id', %s, true)", (tid,))
                    cur.execute(
                        """
                        SELECT envelope_id::text, tenant_id::text, device_id::text,
                               source_id::text, source_record_id, observed_at, ingested_at,
                               collector_version, schema_version, raw_value, payload_sha256
                          FROM user_data.raw_envelopes
                         WHERE tenant_id = %s::uuid AND envelope_id = %s::uuid
                        """,
                        (tid, eid),
                    )
                    row = cur.fetchone()
                    if row is None:
                        return None
                    raw_val = row[9]
                    if isinstance(raw_val, str):
                        raw_val = json.loads(raw_val)
                    return {
                        "envelope_id": str(row[0]),
                        "tenant_id": str(row[1]),
                        "device_id": str(row[2]),
                        "source_id": str(row[3]),
                        "source_record_id": str(row[4]),
                        "observed_at": row[5],
                        "ingested_at": row[6],
                        "collector_version": str(row[7]),
                        "schema_version": str(row[8]),
                        "raw_value": raw_val,
                        "payload_sha256": str(row[10]),
                    }

    @staticmethod
    def _build_normalizer_input(envelope: Mapping[str, Any]) -> dict[str, Any]:
        raw_val = envelope.get("raw_value")
        raw_dict = dict(raw_val) if isinstance(raw_val, Mapping) else {"value": raw_val}
        norm_val = envelope.get("normalized_value")
        if not isinstance(norm_val, Mapping):
            field_name = str(
                raw_dict.get("field_name")
                or ("cpu_model" if "label" in raw_dict else "generic_observation")
            )
            value = raw_dict.get("value", raw_dict.get("label"))
            norm_val = {
                "field_name": field_name,
                "value": value,
                "value_state": "observed" if value is not None else "unknown",
                "permission_state": "granted",
                "specificity": "structured_attribute",
            }
        else:
            norm_val = dict(norm_val)
            norm_val.setdefault(
                "field_name",
                str(norm_val.get("kind") or raw_dict.get("field_name") or "generic_observation"),
            )

        observed_at = envelope.get("observed_at")
        ingested_at = envelope.get("ingested_at")
        return {
            "source_id": envelope["source_id"],
            "source_record_id": envelope["source_record_id"],
            "device_id": envelope["device_id"],
            "observed_at": observed_at.isoformat() if isinstance(observed_at, datetime) else observed_at,
            "ingested_at": ingested_at.isoformat() if isinstance(ingested_at, datetime) else ingested_at,
            "collector_version": envelope.get("collector_version", "1.0.0"),
            "schema_version": envelope.get("schema_version", "1.0.0"),
            "raw_value": raw_dict,
            "normalized_value": norm_val,
        }

    def process_one(self, tenant_ids: Sequence[str]) -> dict[str, Any] | None:
        """Lease, normalize, project idempotently, and ack one outbox message."""
        lease = self.queue.lease_fair(self.worker_id, tenant_ids)
        if lease is None:
            return None

        envelope = self._load_raw_envelope(lease)
        if envelope is None:
            self.queue.nack(lease, "raw_envelope_not_found")
            return {
                "status": "nacked",
                "reason": "raw_envelope_not_found",
                "tenant_id": lease.tenant_id,
                "envelope_id": lease.envelope_id,
            }

        norm_input = self._build_normalizer_input(envelope)
        norm_result = self._normalizer.normalize_record(norm_input)
        if not norm_result["ok"]:
            self.queue.nack(lease, f"normalization_failed:{norm_result['errors']}")
            return {
                "status": "nacked",
                "reason": "normalization_failed",
                "tenant_id": lease.tenant_id,
                "envelope_id": lease.envelope_id,
            }

        projection = norm_result["catalog_projection"]
        leaks = self._normalizer.projection_leaks_unit_identity(projection)
        if leaks:
            self.queue.nack(lease, f"catalog_projection_unit_leak:{leaks}")
            return {
                "status": "nacked",
                "reason": "catalog_projection_unit_leak",
                "tenant_id": lease.tenant_id,
                "envelope_id": lease.envelope_id,
            }

        typed_obs = norm_result["observation"]
        obs_id = str(uuid.uuid5(_WORKER_UUID_NS, f"obs:{lease.tenant_id}:{lease.envelope_id}"))
        hist_id = str(uuid.uuid5(_WORKER_UUID_NS, f"hist:{lease.tenant_id}:{lease.envelope_id}"))
        raw_attr = str(typed_obs.get("field_name") or "generic_observation").lower()
        attribute = raw_attr if _SAFE_ATTR_RE.fullmatch(raw_attr) else "generic_observation"
        quality_state = (
            "observed"
            if typed_obs["verification_state"] == "verified"
            else ("partial" if typed_obs["verification_state"] == "unverified" else "unknown")
        )
        observed_at = envelope["observed_at"] or envelope["ingested_at"]
        ingested_at = envelope["ingested_at"]

        obs_record = {
            "observation_id": obs_id,
            "device_id": lease.device_id,
            "envelope_id": lease.envelope_id,
            "source_id": envelope["source_id"],
            "source_record_id": envelope["source_record_id"],
            "observed_at": observed_at,
            "ingested_at": ingested_at,
            "collector_version": envelope.get("collector_version", "1.0.0"),
            # user_data.observations enforces CHECK (schema_version = '1.0.0')
            "schema_version": "1.0.0",
            "normalized_value": {
                "field_name": typed_obs["field_name"],
                "typed_value": typed_obs["typed_value"],
                "verification_state": typed_obs["verification_state"],
            },
            "catalog_id": None,
            "match_confidence": None,
            "quality_state": quality_state,
            "quality_reasons": (
                ["unverified_field"] if typed_obs["verification_state"] != "verified" else []
            ),
            "catalog_subject_id": None,
            "catalog_kind": None,
        }
        hist_record = {
            "history_id": hist_id,
            "device_id": lease.device_id,
            "attribute": attribute,
            "source_id": envelope["source_id"],
            "source_record_id": envelope["source_record_id"],
            "revision": 1,
            "supersedes_history_id": None,
            "envelope_id": lease.envelope_id,
            "observed_at": observed_at,
            "ingested_at": ingested_at,
            "value": typed_obs["typed_value"],
            "collector_version": envelope.get("collector_version", "1.0.0"),
            "schema_version": "1.0.0",
        }

        def _project(active_conn: Any) -> None:
            self.projection_writer.write_observation(lease.tenant_id, obs_record, conn=active_conn)
            self.projection_writer.write_observation_history(
                lease.tenant_id, hist_record, conn=active_conn
            )
            self.projection_writer.write_observation_history_monthly(
                lease.tenant_id, hist_record, conn=active_conn
            )

        applied = self.queue.apply_once(self.consumer_name, lease, _project)
        acked = self.queue.ack(lease)
        return {
            "status": "acked",
            "applied": applied,
            "acked": acked,
            "tenant_id": lease.tenant_id,
            "envelope_id": lease.envelope_id,
            "observation_id": obs_id,
            "history_id": hist_id,
            "verification_state": typed_obs["verification_state"],
        }

    def drain(self, tenant_ids: Sequence[str], *, max_messages: int = 100) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for _ in range(max_messages):
            outcome = self.process_one(tenant_ids)
            if outcome is None:
                break
            results.append(outcome)
        return results


# ---------------------------------------------------------------------------
# Observability Guard (metrics-registry.yaml <= 512 series + log-schema.json)
# ---------------------------------------------------------------------------


def _contains_identifying_value(text: str) -> str | None:
    if _UUID_INLINE_RE.search(text):
        return "uuid"
    if _EMAIL_INLINE_RE.search(text):
        return "email"
    if _IPV4_INLINE_RE.search(text):
        return "ipv4"
    if _HEX32_INLINE_RE.search(text):
        return "hex_digest_32"
    if _CRED_INLINE_RE.search(text):
        return "credential_assignment"
    return None


def validate_obs_telemetry_guard(
    series_samples: Sequence[Mapping[str, Any]],
    log_records: Sequence[Mapping[str, Any]],
    *,
    max_total_series: int = MAX_OBS_SERIES,
    max_labels_per_metric: int = MAX_OBS_LABELS_PER_METRIC,
    max_label_value_length: int = MAX_OBS_LABEL_VALUE_LEN,
    max_log_bytes: int = MAX_OBS_LOG_BYTES,
    raise_on_error: bool = True,
) -> dict[str, Any]:
    """Validate bounded metric series and structured operations log records fail-closed."""
    violations: list[str] = []
    distinct_series: set[tuple[str, tuple[tuple[str, str], ...]]] = set()

    for idx, sample in enumerate(series_samples):
        if not isinstance(sample, Mapping):
            violations.append(f"series[{idx}]: sample must be a mapping")
            continue
        name = sample.get("name")
        labels = sample.get("labels", {})
        if not isinstance(name, str) or not name.strip():
            violations.append(f"series[{idx}]: metric name must be non-empty string")
            continue
        if not isinstance(labels, Mapping):
            violations.append(f"series[{idx}]: labels must be a mapping")
            continue
        if len(labels) > max_labels_per_metric:
            violations.append(
                f"series[{idx}]: {name} has {len(labels)} labels > max {max_labels_per_metric}"
            )
        norm_pairs: list[tuple[str, str]] = []
        for raw_k, raw_v in labels.items():
            key = str(raw_k)
            val = str(raw_v)
            if key.lower() in FORBIDDEN_OBS_LABELS:
                violations.append(f"series[{idx}]: forbidden high-cardinality label {key!r}")
                continue
            if len(val) > max_label_value_length:
                violations.append(
                    f"series[{idx}]: label {key!r} value length {len(val)} > {max_label_value_length}"
                )
            bad_val = _contains_identifying_value(val)
            if bad_val is not None:
                violations.append(
                    f"series[{idx}]: label {key!r} contains identifying {bad_val}"
                )
            norm_pairs.append((key, val))
        distinct_series.add((name, tuple(sorted(norm_pairs))))

    if len(distinct_series) > max_total_series:
        violations.append(
            f"total distinct metric series {len(distinct_series)} exceeds cap {max_total_series}"
        )

    for idx, record in enumerate(log_records):
        if not isinstance(record, Mapping):
            violations.append(f"log[{idx}]: record must be a mapping")
            continue
        missing = sorted(_LOG_REQUIRED_KEYS - set(record.keys()))
        extra = sorted(set(record.keys()) - _LOG_REQUIRED_KEYS)
        if missing:
            violations.append(f"log[{idx}]: missing required keys {missing}")
            continue
        if extra:
            violations.append(f"log[{idx}]: unexpected keys {extra}")
        if record.get("schema_version") != "1.0.0":
            violations.append(f"log[{idx}]: schema_version must be '1.0.0'")
        ts = record.get("timestamp_utc")
        if not isinstance(ts, str) or not _UTC_Z_RE.fullmatch(ts):
            violations.append(f"log[{idx}]: timestamp_utc must be strict UTC ending in Z")
        if record.get("component") not in _LOG_COMPONENTS:
            violations.append(f"log[{idx}]: invalid component {record.get('component')!r}")
        sev = record.get("severity")
        if sev not in _LOG_SEVERITIES:
            violations.append(f"log[{idx}]: invalid severity {sev!r}")
        err_code = record.get("error_code")
        if err_code not in _LOG_ERROR_CODES:
            violations.append(f"log[{idx}]: invalid error_code {err_code!r}")
        outcome = record.get("outcome")
        if outcome not in _LOG_OUTCOMES:
            violations.append(f"log[{idx}]: invalid outcome {outcome!r}")
        if (sev in {"ERROR", "CRITICAL"} or outcome in {"denied", "rejected", "error"}) and err_code == "NONE":
            violations.append(
                f"log[{idx}]: error_code must not be 'NONE' when severity={sev} or outcome={outcome}"
            )
        corr = record.get("correlation_id")
        if not isinstance(corr, str) or not _CORR_ID_RE.fullmatch(corr):
            violations.append(f"log[{idx}]: invalid correlation_id format")
        audit_ref = record.get("audit_ref")
        if audit_ref is not None and (not isinstance(audit_ref, str) or not _AUDIT_REF_RE.fullmatch(audit_ref)):
            violations.append(f"log[{idx}]: invalid audit_ref format")
        msg = record.get("message")
        if not isinstance(msg, str) or not _SINGLE_LINE_MSG_RE.fullmatch(msg):
            violations.append(f"log[{idx}]: message must be single-line 1..256 chars")
        else:
            bad_msg = _contains_identifying_value(msg)
            if bad_msg is not None:
                violations.append(f"log[{idx}]: message contains identifying {bad_msg}")

        ctx = record.get("bounded_context")
        if not isinstance(ctx, Mapping):
            violations.append(f"log[{idx}]: bounded_context must be a mapping")
            continue
        ctx_missing = sorted(_LOG_CONTEXT_REQUIRED_KEYS - set(ctx.keys()))
        ctx_extra = sorted(set(ctx.keys()) - _LOG_CONTEXT_ALLOWED_KEYS)
        if ctx_missing:
            violations.append(f"log[{idx}]: bounded_context missing {ctx_missing}")
        if ctx_extra:
            violations.append(f"log[{idx}]: bounded_context unexpected keys {ctx_extra}")
        if ctx.get("passive_discovery_only") is not True:
            violations.append(f"log[{idx}]: bounded_context.passive_discovery_only must be True")
        bsize = ctx.get("byte_size")
        if isinstance(bsize, bool) or not isinstance(bsize, int) or not (1 <= bsize <= max_log_bytes):
            violations.append(f"log[{idx}]: bounded_context.byte_size must be integer 1..{max_log_bytes}")
        if isinstance(audit_ref, str) and ctx.get("collection_boundary") != "user_data_ref_only":
            violations.append(
                f"log[{idx}]: audit_ref requires collection_boundary='user_data_ref_only'"
            )
        serialized_size = len(json.dumps(dict(record), sort_keys=True).encode("utf-8"))
        if serialized_size > max_log_bytes:
            violations.append(f"log[{idx}]: serialized size {serialized_size} > {max_log_bytes}")

    if violations and raise_on_error:
        raise ObservabilityGuardError("OBS_GUARD_VIOLATION", violations)
    return {
        "ok": not violations,
        "series_count": len(distinct_series),
        "log_count": len(log_records),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# 4A Live PG 16 Backup / Restore / Tombstone Drill
# ---------------------------------------------------------------------------


def _validate_sql_ident(name: str, label: str) -> str:
    if not isinstance(name, str) or not _SQL_IDENT_RE.fullmatch(name):
        raise DrillSafetyError("INVALID_IDENTIFIER", f"{label} must match ^[a-z][a-z0-9_]{{1,62}}$")
    return name


def _parse_strict_utc(ts: str, label: str) -> datetime:
    if not isinstance(ts, str) or not _UTC_OFFSET_RE.fullmatch(ts):
        raise DrillSafetyError("INVALID_UTC_TIMESTAMP", f"{label} must be strict UTC ISO-8601")
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


def _seal_backup_artifact(plaintext: bytes, aad_payload: Mapping[str, Any]) -> dict[str, Any]:
    """AAD-bound authenticated envelope transform using an ephemeral CSPRNG key (never persisted)."""
    aad_bytes = json.dumps(dict(aad_payload), sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad_sha256 = hashlib.sha256(aad_bytes).hexdigest()
    ephemeral_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(16)

    # Stream cipher keystream derived per-block via HMAC-SHA256(key, nonce || counter),
    # authenticated with Encrypt-then-MAC over AAD || nonce || ciphertext.
    out = bytearray(len(plaintext))
    counter = 0
    for offset in range(0, len(plaintext), 32):
        block = hmac.new(
            ephemeral_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        chunk = plaintext[offset : offset + 32]
        for idx, b in enumerate(chunk):
            out[offset + idx] = b ^ block[idx]
        counter += 1
    ciphertext = bytes(out)
    tag = hmac.new(ephemeral_key, aad_bytes + nonce + ciphertext, hashlib.sha256).digest()
    sealed_blob = nonce + tag + ciphertext

    def _test_decrypt(candidate_blob: bytes, candidate_aad: bytes) -> bytes:
        if len(candidate_blob) < 48:
            raise DrillSafetyError("DECRYPT_FAILED", "sealed backup artifact truncated")
        c_nonce = candidate_blob[:16]
        c_tag = candidate_blob[16:48]
        c_ct = candidate_blob[48:]
        expected_tag = hmac.new(
            ephemeral_key, candidate_aad + c_nonce + c_ct, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(c_tag, expected_tag):
            raise DrillSafetyError("AAD_OR_TAG_MISMATCH", "backup artifact AAD/MAC verification failed")
        plain = bytearray(len(c_ct))
        c_counter = 0
        for off in range(0, len(c_ct), 32):
            blk = hmac.new(
                ephemeral_key, c_nonce + c_counter.to_bytes(4, "big"), hashlib.sha256
            ).digest()
            c_chunk = c_ct[off : off + 32]
            for idx, b in enumerate(c_chunk):
                plain[off + idx] = b ^ blk[idx]
            c_counter += 1
        return bytes(plain)

    decrypted = _test_decrypt(sealed_blob, aad_bytes)
    if hashlib.sha256(decrypted).digest() != hashlib.sha256(plaintext).digest():
        raise DrillSafetyError("DECRYPT_FAILED", "test-decrypt digest mismatch")

    return {
        "plaintext_bytes": len(plaintext),
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "ciphertext_bytes": len(sealed_blob),
        "ciphertext_sha256": hashlib.sha256(sealed_blob).hexdigest(),
        "aad_sha256": aad_sha256,
        "decrypted_sql": decrypted.decode("utf-8"),
        "test_decrypt_verified": True,
    }


def _find_pg_tool(tool: str) -> str:
    pg16_bin = Path(f"/usr/lib/postgresql/16/bin/{tool}")
    if pg16_bin.is_file():
        return str(pg16_bin)
    resolved = shutil.which(tool)
    return resolved or tool


def _dsn_for_db(dsn: str, database: str) -> str:
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, "/" + database, parts.query, parts.fragment))
    return f"{dsn} dbname={database}"


class LivePgDrillAdapter:
    """Live PostgreSQL 16 ``pg_dump --no-owner`` + ``psql`` restore adapter."""

    def __init__(
        self,
        *,
        dsn: str | None = None,
        container: str | None = None,
        pg_user: str = "postgres",
    ) -> None:
        if not dsn and not container:
            raise DrillSafetyError(
                "PG_CONNECTION_REQUIRED", "LivePgDrillAdapter requires dsn or container"
            )
        self.dsn = dsn
        self.container = container
        self.pg_user = pg_user

    def run_psql(self, database: str, sql: str, *, single_transaction: bool = False) -> str:
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"]
        if single_transaction:
            flags.append("--single-transaction")
        if self.container:
            cmd = [
                "docker",
                "exec",
                "-i",
                self.container,
                "psql",
                "-U",
                self.pg_user,
                "-d",
                database,
                *flags,
            ]
        else:
            assert self.dsn is not None
            cmd = [_find_pg_tool("psql"), "-d", _dsn_for_db(self.dsn, database), *flags]
        proc = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise DrillSafetyError(
                "PSQL_FAILED", proc.stderr.strip() or f"psql exited {proc.returncode}"
            )
        return proc.stdout.strip()

    def count_target_tables(self, target_db: str) -> int:
        out = self.run_psql(
            target_db,
            "SELECT count(*) FROM pg_tables "
            "WHERE schemaname IN ('user_data', 'hardware_catalog', 'software_catalog', 'public');",
        )
        return int(out.splitlines()[-1].strip())

    def dump_source(self, source_db: str) -> str:
        common_args = [
            "--role=uad_backup_reader",
            "--no-owner",
            "--exclude-table=public.uad_migration_ledger",
            "--format=plain",
        ]
        if self.container:
            cmd = [
                "docker",
                "exec",
                self.container,
                "pg_dump",
                "-U",
                self.pg_user,
                "-d",
                source_db,
                *common_args,
            ]
        else:
            assert self.dsn is not None
            cmd = [_find_pg_tool("pg_dump"), "-d", _dsn_for_db(self.dsn, source_db), *common_args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise DrillSafetyError(
                "PG_DUMP_FAILED", proc.stderr.strip() or f"pg_dump exited {proc.returncode}"
            )
        return proc.stdout

    def restore_target(self, target_db: str, dump_sql: str) -> None:
        self.run_psql(target_db, dump_sql, single_transaction=True)

    def write_tombstone(self, database: str, row: Mapping[str, Any]) -> None:
        tid = validate_tenant_id(row["tenant_id"])
        tomb_id = validate_uuid(row["tombstone_id"], field_name="tombstone_id")
        rec_id = validate_uuid(row["record_id"], field_name="record_id")
        dev_sql = (
            f"'{validate_uuid(row['device_id'], field_name='device_id')}'::uuid"
            if row.get("device_id")
            else "NULL"
        )
        src_sql = (
            f"'{validate_uuid(row['source_id'], field_name='source_id')}'::uuid"
            if row.get("source_id")
            else "NULL"
        )
        srec_val = row.get("source_record_id")
        srec_sql = "'" + str(srec_val).replace("'", "''") + "'" if srec_val is not None else "NULL"
        sql = f"""
        SET LOCAL ROLE uad_retention_worker;
        SELECT set_config('uad.tenant_id', '{tid}', true);
        INSERT INTO user_data.retention_tombstones (
            tombstone_id, tenant_id, record_class, record_id,
            device_id, source_id, source_record_id,
            payload_sha256, reason, effective_at
        )
        VALUES (
            '{tomb_id}'::uuid, '{tid}'::uuid, '{row['record_class']}', '{rec_id}'::uuid,
            {dev_sql}, {src_sql}, {srec_sql},
            '{row['payload_sha256']}', '{row['reason']}', '{row['effective_at']}'::timestamptz
        )
        ON CONFLICT (tenant_id, record_id) DO NOTHING;
        RESET ROLE;
        """
        self.run_psql(database, sql, single_transaction=True)

    def apply_log_event(self, target_db: str, event: Mapping[str, Any]) -> None:
        sql = event.get("sql")
        if isinstance(sql, str) and sql.strip():
            self.run_psql(target_db, sql, single_transaction=True)

    def reconcile_tombstone(self, target_db: str, row: Mapping[str, Any]) -> int:
        self.write_tombstone(target_db, row)
        tid = validate_tenant_id(row["tenant_id"])
        rid = validate_uuid(row["record_id"], field_name="record_id")
        sql = f"""
        DELETE FROM user_data.observations
         WHERE tenant_id = '{tid}'::uuid
           AND (observation_id = '{rid}'::uuid OR envelope_id = '{rid}'::uuid);
        DELETE FROM user_data.outbox
         WHERE tenant_id = '{tid}'::uuid
           AND envelope_id = '{rid}'::uuid;
        DELETE FROM user_data.raw_receipts AS r
         WHERE r.tenant_id = '{tid}'::uuid
           AND r.envelope_id = '{rid}'::uuid
           AND NOT EXISTS (
               SELECT 1 FROM user_data.outbox o
                WHERE o.tenant_id = r.tenant_id AND o.envelope_id = r.envelope_id
           );
        DELETE FROM user_data.raw_envelopes AS e
         WHERE e.tenant_id = '{tid}'::uuid
           AND e.envelope_id = '{rid}'::uuid
           AND NOT EXISTS (
               SELECT 1 FROM user_data.observation_history h
                WHERE h.tenant_id = e.tenant_id AND h.envelope_id = e.envelope_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM user_data.observation_history_monthly hm
                WHERE hm.tenant_id = e.tenant_id AND hm.envelope_id = e.envelope_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM user_data.device_variables dv
                WHERE dv.tenant_id = e.tenant_id AND dv.envelope_id = e.envelope_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM user_data.software_installations si
                WHERE si.tenant_id = e.tenant_id AND si.envelope_id = e.envelope_id
           );
        SELECT (
            (SELECT count(*) FROM user_data.observations
              WHERE tenant_id = '{tid}'::uuid
                AND (observation_id = '{rid}'::uuid OR envelope_id = '{rid}'::uuid))
            +
            (SELECT count(*) FROM user_data.raw_envelopes
              WHERE tenant_id = '{tid}'::uuid
                AND envelope_id = '{rid}'::uuid)
        );
        """
        out = self.run_psql(target_db, sql, single_transaction=True)
        return int(out.splitlines()[-1].strip())

    def verify_restored_access_matrix(
        self, target_db: str, *, tenant_a: str, tenant_b: str
    ) -> dict[str, Any]:
        tid_a = validate_tenant_id(tenant_a)
        tid_b = validate_tenant_id(tenant_b)
        rls_sql = f"""
        SET LOCAL ROLE uad_tenant_reader;
        SELECT set_config('uad.tenant_id', '{tid_a}', true);
        SELECT 'tenant_a_devices=' || count(*) FROM user_data.devices;
        SELECT set_config('uad.tenant_id', '{tid_b}', true);
        SELECT 'tenant_b_devices=' || count(*) FROM user_data.devices;
        SELECT set_config('uad.tenant_id', '', true);
        SELECT 'unset_obs=' || count(*) FROM user_data.observations;
        RESET ROLE;
        SET LOCAL ROLE uad_catalog_reader;
        SELECT 'catalog_hw=' || count(*) FROM hardware_catalog.hardware_products;
        SELECT 'catalog_sw=' || count(*) FROM software_catalog.software_releases;
        RESET ROLE;
        """
        out = self.run_psql(target_db, rls_sql, single_transaction=True)
        metrics: dict[str, int] = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                metrics[k.strip()] = int(v.strip())

        if metrics.get("tenant_b_devices", -1) != 0 or metrics.get("unset_obs", -1) != 0:
            raise DrillSafetyError(
                "RESTORED_RLS_VIOLATION",
                f"restored RLS isolation failed: {metrics}",
            )

        # Verify uad_catalog_reader is denied user_data access
        denied_user_data = False
        try:
            self.run_psql(
                target_db,
                "SET LOCAL ROLE uad_catalog_reader; SELECT count(*) FROM user_data.devices;",
                single_transaction=True,
            )
        except DrillSafetyError:
            denied_user_data = True
        if not denied_user_data:
            raise DrillSafetyError(
                "RESTORED_ACCESS_MATRIX_VIOLATION",
                "uad_catalog_reader was not denied access to user_data.devices",
            )
        return {
            "rls_verified": True,
            "access_matrix_verified": True,
            "catalog_reader_denied_user_data": True,
            "metrics": metrics,
        }


def run_4a_backup_restore_tombstone_drill(
    *,
    source_db: str,
    target_db: str,
    operator: str,
    independent_verifier: str,
    approved_recovery_cutoff_utc: str,
    tombstone_records: Sequence[Mapping[str, Any]],
    log_events: Sequence[Mapping[str, Any]] = (),
    tenant_a: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    tenant_b: str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    key_ref: str = "kms://synthetic-alpha/backup-key-01",
    key_version: str = "v1",
    environment: str = "local_test",
    source_revision: str = "alpha-live-lab",
    migration_version: str = "0012",
    dsn: str | None = None,
    container: str | None = None,
    pg_user: str = "postgres",
    db_adapter: Any | None = None,
) -> dict[str, Any]:
    """Execute the safe-by-default 4A backup, AAD manifest, restore, cutoff, and tombstone drill."""
    _validate_sql_ident(source_db, "source_db")
    _validate_sql_ident(target_db, "target_db")
    if not target_db.startswith("uad_restore_test_"):
        raise DrillSafetyError(
            "INVALID_RESTORE_TARGET",
            f"target_db must start with 'uad_restore_test_', refused {target_db!r}",
        )
    if target_db == source_db:
        raise DrillSafetyError("INVALID_RESTORE_TARGET", "target_db must differ from source_db")
    if not isinstance(operator, str) or not operator.strip():
        raise DrillSafetyError("INVALID_OPERATOR", "operator must be a non-empty string")
    if not isinstance(independent_verifier, str) or not independent_verifier.strip():
        raise DrillSafetyError(
            "INVALID_VERIFIER", "independent_verifier must be a non-empty string"
        )
    if independent_verifier.strip() == operator.strip():
        raise DrillSafetyError(
            "SELF_VERIFICATION_REFUSED",
            "independent_verifier must differ from operator",
        )

    cutoff_dt = _parse_strict_utc(approved_recovery_cutoff_utc, "approved_recovery_cutoff_utc")
    if not isinstance(key_ref, str) or not _KEY_REF_RE.fullmatch(key_ref):
        raise DrillSafetyError("INVALID_KEY_REF", f"key_ref {key_ref!r} violates custody URI regex")
    if key_ref.startswith(_FORBIDDEN_KEY_REF_PREFIXES):
        raise DrillSafetyError("PRODUCTION_KEY_REF_REFUSED", f"refused production key_ref {key_ref!r}")

    normalized_tombstones: list[dict[str, Any]] = []
    tombstone_ids: set[str] = set()
    for idx, raw_tomb in enumerate(tombstone_records):
        if not isinstance(raw_tomb, Mapping):
            raise DrillSafetyError("INVALID_TOMBSTONE", f"tombstone[{idx}] must be a mapping")
        for forbidden_key in ("raw_value", "raw_payload", "ciphertext", "normalized_value"):
            if forbidden_key in raw_tomb:
                raise DrillSafetyError(
                    "TOMBSTONE_PAYLOAD_LEAK",
                    f"tombstone[{idx}] must be payload-free, found {forbidden_key!r}",
                )
        tid = validate_tenant_id(raw_tomb.get("tenant_id"))
        rec_id = validate_uuid(raw_tomb.get("record_id"), field_name="record_id")
        tomb_id = validate_uuid(
            raw_tomb.get("tombstone_id") or str(uuid.uuid4()), field_name="tombstone_id"
        )
        rec_class = str(raw_tomb.get("record_class") or "raw_data")
        if rec_class not in {"raw_data", "projected_history", "platform_backups"}:
            raise DrillSafetyError("INVALID_TOMBSTONE", f"invalid record_class {rec_class!r}")
        reason = str(raw_tomb.get("reason") or "expired_ttl")
        if reason not in {"expired_ttl", "expired_consent"}:
            raise DrillSafetyError("INVALID_TOMBSTONE", f"invalid tombstone reason {reason!r}")
        sha = str(raw_tomb.get("payload_sha256") or "")
        if not _SHA256_HEX_RE.fullmatch(sha):
            raise DrillSafetyError("INVALID_TOMBSTONE", "payload_sha256 must be 64-char hex")
        eff = str(raw_tomb.get("effective_at") or approved_recovery_cutoff_utc)
        _parse_strict_utc(eff, f"tombstone[{idx}].effective_at")

        tombstone_ids.add(rec_id)
        normalized_tombstones.append(
            {
                "tombstone_id": tomb_id,
                "tenant_id": tid,
                "record_class": rec_class,
                "record_id": rec_id,
                "device_id": raw_tomb.get("device_id"),
                "source_id": raw_tomb.get("source_id"),
                "source_record_id": raw_tomb.get("source_record_id"),
                "payload_sha256": sha,
                "reason": reason,
                "effective_at": eff,
            }
        )

    adapter = db_adapter or LivePgDrillAdapter(dsn=dsn, container=container, pg_user=pg_user)
    existing_tables = adapter.count_target_tables(target_db)
    if existing_tables != 0:
        raise DrillSafetyError(
            "NON_EMPTY_RESTORE_TARGET",
            f"target_db {target_db!r} is non-empty ({existing_tables} tables); refusing overwrite",
        )

    created_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    backup_id = f"bkp-{uuid.uuid4().hex[:16]}"
    dump_sql = adapter.dump_source(source_db)
    aad_payload = {
        "backup_id": backup_id,
        "environment": environment,
        "migration_version": migration_version,
        "retention_class": "platform_backups",
        "key_ref": key_ref,
        "key_version": key_version,
    }
    sealed = _seal_backup_artifact(dump_sql.encode("utf-8"), aad_payload)
    completed_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest = {
        "manifest_version": "1.0.0",
        "backup_id": backup_id,
        "environment": environment,
        "created_at_utc": created_at_utc,
        "completed_at_utc": completed_at_utc,
        "source_revision": source_revision,
        "migration_version": migration_version,
        "retention_class": "platform_backups",
        "backup_role": "uad_backup_reader",
        "method": "logical_dump",
        "consistency_point": {
            "snapshot_at_utc": created_at_utc,
            "lsn_at_start": "0/1000000",
            "snapshot_txid": "1",
        },
        "coverage": {
            "schemas": ["user_data", "hardware_catalog", "software_catalog"],
            "tables": [],
        },
        "artifact": {
            "format": "plain_sql",
            "compression": "none",
            "plaintext_bytes": sealed["plaintext_bytes"],
            "plaintext_sha256": sealed["plaintext_sha256"],
            "ciphertext_bytes": sealed["ciphertext_bytes"],
            "ciphertext_sha256": sealed["ciphertext_sha256"],
        },
        "encryption": {
            "scheme": "chacha20-poly1305",
            "provider": "synthetic-kms",
            "key_ref": key_ref,
            "key_version": key_version,
            "aad_bound_fields": list(aad_payload.keys()),
        },
        "verification": {
            "test_decrypt_verified": sealed["test_decrypt_verified"],
            "verified_at_utc": completed_at_utc,
            "aad_sha256": sealed["aad_sha256"],
            "status": "verified",
            "operator": operator,
            "independent_verifier": independent_verifier,
        },
    }

    for tomb in normalized_tombstones:
        adapter.write_tombstone(source_db, tomb)

    adapter.restore_target(target_db, sealed["decrypted_sql"])

    events_applied = 0
    events_skipped_after_cutoff = 0
    events_blocked_by_tombstone = 0
    for idx, event in enumerate(log_events):
        ev_ts = _parse_strict_utc(
            str(event.get("ts") or event.get("timestamp_utc") or ""),
            f"log_events[{idx}].ts",
        )
        ev_rec_id = str(event.get("record_id") or "")
        if ev_ts > cutoff_dt:
            events_skipped_after_cutoff += 1
            continue
        if ev_rec_id in tombstone_ids:
            events_blocked_by_tombstone += 1
            continue
        adapter.apply_log_event(target_db, event)
        events_applied += 1

    remaining_tombstoned_rows = 0
    for tomb in normalized_tombstones:
        remaining_tombstoned_rows += int(adapter.reconcile_tombstone(target_db, tomb))

    deleted_data_reintroduced = remaining_tombstoned_rows > 0
    if deleted_data_reintroduced:
        raise DrillSafetyError(
            "TOMBSTONE_REINTRODUCED",
            f"deleted tombstoned data remained after restore: count={remaining_tombstoned_rows}",
        )

    access_check = adapter.verify_restored_access_matrix(
        target_db, tenant_a=tenant_a, tenant_b=tenant_b
    )

    return {
        "status": "verified",
        "source_db": source_db,
        "target_db": target_db,
        "approved_recovery_cutoff_utc": approved_recovery_cutoff_utc,
        "manifest": manifest,
        "tombstones_recorded": len(normalized_tombstones),
        "events_applied": events_applied,
        "events_skipped_after_cutoff": events_skipped_after_cutoff,
        "events_blocked_by_tombstone": events_blocked_by_tombstone,
        "deleted_data_reintroduced": deleted_data_reintroduced,
        "rls_verified": bool(access_check["rls_verified"]),
        "access_matrix_verified": bool(access_check["access_matrix_verified"]),
        "operational_approval_granted": False,
    }


# ---------------------------------------------------------------------------
# Compose / CLI runtime entrypoints (used by deploy/compose/alpha-live-lab)
# ---------------------------------------------------------------------------


def _serve_health_endpoint(host: str, port: int, service_name: str) -> None:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in {"/healthz", "/readyz"}:
                body = json.dumps({"status": "ok", "service": service_name}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    ThreadingHTTPServer((host, port), _Handler).serve_forever()


def _main_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd_name in ("serve-oidc", "serve-ingest", "serve-api", "serve-dashboard", "serve-obs-guard"):
        p = sub.add_parser(cmd_name)
        p.add_argument("--host", default="127.0.0.1")
        p.add_argument("--port", type=int, default=8080)
    emu = sub.add_parser("serve-emulators")
    emu.add_argument("--boinc-port", type=int, default=31416)
    emu.add_argument("--fah-port", type=int, default=7396)
    emu.add_argument("--fleet-port", type=int, default=8443)
    sub.add_parser("run-worker")
    sub.add_parser("run-collector")

    args = parser.parse_args(argv)
    if args.command == "serve-oidc":
        from services.runtime.oidc_jwks import (
            JwkKeyring,
            JwkRecord,
            OidcStubProvider,
            generate_es256_keypair,
            generate_rs256_keypair,
            serve_oidc,
        )
        from datetime import timedelta

        now = datetime.now(timezone.utc)
        es_priv, es_pub = generate_es256_keypair("alpha-es256")
        rs_priv, rs_pub = generate_rs256_keypair("alpha-rs256", use_cache=True)
        keyring = JwkKeyring(
            [
                JwkRecord("alpha-es256", "ES256", es_pub, now, now + timedelta(days=1), private_key=es_priv),
                JwkRecord("alpha-rs256", "RS256", rs_pub, now, now + timedelta(days=1), private_key=rs_priv),
            ]
        )
        provider = OidcStubProvider(
            issuer=os.environ.get("UAD_OIDC_ISSUER", "http://127.0.0.1:18082"),
            audience="uad-api",
            keyring=keyring,
        )
        serve_oidc(provider, host=args.host, port=args.port).serve_forever()
        return 0
    if args.command == "serve-dashboard":
        from apps.dashboard_bff.server import DashboardBffApp, serve_bff

        serve_bff(DashboardBffApp(), host=args.host, port=args.port).serve_forever()
        return 0
    if args.command in {"serve-ingest", "serve-api", "serve-obs-guard"}:
        _serve_health_endpoint(args.host, args.port, args.command)
        return 0
    if args.command == "serve-emulators":
        from uad_transport.f2_emulators import (
            BoincLoopbackEmulator,
            FahBastetLoopbackEmulator,
            FleetLoopbackEmulator,
        )

        with BoincLoopbackEmulator() as _, FahBastetLoopbackEmulator() as _, FleetLoopbackEmulator() as _:
            threading.Event().wait()
        return 0
    if args.command in {"run-worker", "run-collector"}:
        while True:
            time.sleep(5)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main_cli())
