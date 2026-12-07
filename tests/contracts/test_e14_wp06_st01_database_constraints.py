"""Offline contract tests for UAD-E14-WP06-T01-ST01 (#1051).

Exercises every synthetic fixture case, negative control, and concurrent
uniqueness race at ``tests/fixtures/uad/e14/constraints/invariants/`` against
the parent T01 verifier (``database/constraints/invariants/verify_db_invariants.py``),
SQL/rollback definitions (``invariants.sql`` / ``invariants_rollback.sql``),
enumeration registry (``enumerations.json``), and checked contract
(``docs/architecture/contracts/e14-06-constraints-invariants.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any
import unittest.mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
T01_DIR = REPO_ROOT / "database" / "constraints" / "invariants"
VERIFIER_PATH = T01_DIR / "verify_db_invariants.py"
FORWARD_SQL_PATH = T01_DIR / "invariants.sql"
ROLLBACK_SQL_PATH = T01_DIR / "invariants_rollback.sql"
REGISTRY_PATH = T01_DIR / "enumerations.json"
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "uad" / "e14" / "constraints" / "invariants"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTRACT_DOC_PATH = REPO_ROOT / "docs" / "architecture" / "contracts" / "e14-06-constraints-invariants.md"
WORK_ITEM_PATH = REPO_ROOT / "prompts" / "work-items" / "UAD-E14-WP06-T01-ST01.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXPECTED_CASES_BY_GROUP: dict[str, list[str]] = {
    "referential": [
        "fk-without-tenant-is-refused",
        "fk-across-schemas-is-refused",
        "tenant-qualified-fk-is-allowed",
        "cross-tenant-row-reference-is-refused",
    ],
    "enumerations": [
        "enum-type-is-refused",
        "explicit-unknown-token-is-accepted",
        "value-outside-enumeration-is-refused",
    ],
    "temporal": [
        "infinite-observed-at-is-refused",
        "infinite-effective-to-is-refused",
        "infinite-catalog-time-is-refused",
        "ingested-in-the-future-is-refused",
        "ingested-before-2020-is-refused",
        "skewed-device-clock-is-kept-as-reported",
        "missing-observed-time-stays-null",
        "inverted-effective-range-is-refused",
        "consent-superseding-an-earlier-event-is-allowed",
        "consent-superseding-a-later-event-is-refused",
        "consent-superseding-another-purpose-is-refused",
        "event-after-retirement-is-refused",
        "event-before-enrollment-is-refused",
        "overlapping-primary-user-is-refused",
        "handover-of-primary-user-is-allowed",
        "overlapping-shared-users-are-allowed",
    ],
}

EXPECTED_RACE_NAMES: list[str] = [
    "race-same-device-identifier",
    "race-same-device-uuid-two-tenants",
    "race-two-primary-users",
    "race-two-unknown-revisions",
    "race-retirement-and-later-event",
]

OBSERVATIONAL_ENUMERATIONS: dict[str, str] = {
    "user_data.observations.quality_state": "unknown",
    "hardware_catalog.revisions.revision_status": "unresolved",
    "hardware_catalog.specifications.value_status": "unknown",
    "software_catalog.software_products.lifecycle_state": "unknown",
    "software_catalog.software_products.verification_state": "unknown",
    "software_catalog.software_editions.verification_state": "unknown",
    "software_catalog.software_release_versions.version_scheme": "unknown",
    "software_catalog.software_release_versions.lifecycle_state": "unknown",
    "software_catalog.software_release_versions.verification_state": "unknown",
    "software_catalog.software_packages.verification_state": "unknown",
    "software_catalog.software_release_licenses.license_state": "unknown",
}

CLOSED_ENUMERATIONS: tuple[str, ...] = (
    "user_data.tenant_members.role",
    "user_data.device_associations.role",
    "user_data.device_lifecycle_events.event",
    "user_data.consent_events.purpose",
    "user_data.consent_events.decision",
    "hardware_catalog.products.category",
    "hardware_catalog.identifiers.namespace",
)


def _load_verifier(name: str = "verify_db_invariants_st01_1051") -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FORWARD_SQL = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
REGISTRY = v.load(REGISTRY_PATH)
CASES_BYTES = CASES_PATH.read_bytes()
CASES = json.loads(CASES_BYTES.decode("utf-8"))
CASES_BY_NAME = {c["name"]: c for c in CASES["cases"]}
RACES_BY_NAME = {r["name"]: r for r in CASES["races"]}
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
WORK_ITEM_DOC = WORK_ITEM_PATH.read_text(encoding="utf-8")

TENANT_SCOPED_TABLES = {
    "tenants",
    "devices",
    "tenant_members",
    "raw_envelopes",
    "observations",
    "device_associations",
    "device_lifecycle_events",
    "device_identifiers",
    "device_variables",
    "software_installations",
    "consent_events",
}


def _split_sql_args(raw: str) -> list[str]:
    """Split a top-level comma-separated SQL VALUES tuple into raw tokens."""
    items: list[str] = []
    buf: list[str] = []
    in_quote = False
    depth = 0
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "'" and not in_quote:
            in_quote = True
            buf.append(ch)
        elif ch == "'" and in_quote:
            buf.append(ch)
            if i + 1 < len(raw) and raw[i + 1] == "'":
                buf.append("'")
                i += 1
            else:
                in_quote = False
        elif not in_quote:
            if ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")":
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    if buf:
        items.append("".join(buf).strip())
    return items


def _split_value_tuples(values_clause: str) -> list[list[str]]:
    tuples: list[list[str]] = []
    in_quote = False
    depth = 0
    start = -1
    i = 0
    while i < len(values_clause):
        ch = values_clause[i]
        if ch == "'" and not in_quote:
            in_quote = True
        elif ch == "'" and in_quote:
            if i + 1 < len(values_clause) and values_clause[i + 1] == "'":
                i += 1
            else:
                in_quote = False
        elif not in_quote:
            if ch == "(":
                if depth == 0:
                    start = i + 1
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and start >= 0:
                    tuples.append(_split_sql_args(values_clause[start:i]))
                    start = -1
        i += 1
    return tuples


def _parse_ts(value: str | None) -> datetime | None:
    if value is None:
        return None
    low = value.lower()
    if low in ("infinity", "+infinity", "-infinity"):
        raise ValueError(f"infinite timestamp: {value}")
    if low.endswith("z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def _ranges_overlap(
    start_a: datetime, end_a: datetime | None, start_b: datetime, end_b: datetime | None
) -> bool:
    """Half-open tstzrange [start, end) overlap check (None means +infinity)."""
    if end_a is not None and end_a <= start_b:
        return False
    if end_b is not None and end_b <= start_a:
        return False
    return True


class _OfflineInvariantsPG:
    """Offline PostgreSQL 16 invariant simulator for E14-WP06-T01-ST01.

    Models the referential DDL event trigger, PG ENUM prohibition, stack CHECK
    enumerations, finite timestamp checks, ingested_at bounds trigger, unbounded
    observed_at retention, consent_events supersession trigger, device lifecycle
    order trigger with per-device locking, GiST primary-user exclusion, and
    concurrent uniqueness races across two sessions with rollback/commit.
    """

    def __init__(self, seed_statements: list[str], ids: dict[str, str], enumerations: dict[str, list[str]]) -> None:
        self.enumerations = enumerations
        self.tables: dict[str, list[dict[str, Any]]] = {
            "user_data.tenants": [],
            "user_data.devices": [],
            "user_data.tenant_members": [],
            "user_data.raw_envelopes": [],
            "user_data.device_lifecycle_events": [],
            "user_data.device_associations": [],
            "user_data.device_identifiers": [],
            "user_data.device_variables": [],
            "user_data.consent_events": [],
            "hardware_catalog.vendors": [],
            "hardware_catalog.products": [],
            "hardware_catalog.revisions": [],
            "software_catalog.software_products": [],
        }
        self._seq = 0
        self._lock = threading.Lock()
        self._now = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
        for raw_stmt in seed_statements:
            self._exec_statement(v.substitute(raw_stmt, ids), self.tables)

    def _next_uuid(self) -> str:
        self._seq += 1
        return f"99999999-0000-4000-8000-{self._seq:012d}"

    def _eval_token(self, token: str) -> Any:
        if token == "NULL":
            return None
        if token == "gen_random_uuid()":
            return self._next_uuid()
        if m := re.fullmatch(r"repeat\('([^']+)',\s*(\d+)\)", token):
            return m.group(1) * int(m.group(2))
        if token == "now() + interval '1 day'":
            return (self._now + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        if token.startswith("'") and token.endswith("'"):
            return token[1:-1].replace("''", "'")
        return token

    def _raise(self, sqlstate: str, detail: str, constraint: str | None = None) -> None:
        lines = [f"ERROR:  {sqlstate}: {detail}"]
        if constraint is not None:
            lines.append(f'DETAIL:  violates constraint "{constraint}"')
        raise v.base.SqlError("\n".join(lines))

    def _check_finite(self, table_short: str, col: str, raw_val: str | None) -> datetime | None:
        if raw_val is None:
            return None
        try:
            return _parse_ts(raw_val)
        except ValueError:
            constraint = f"{table_short}_{col}"[:56] + "_finite"
            self._raise("23514", f'new row for relation "{table_short}" violates check constraint "{constraint}"', constraint)
            return None  # unreachable

    def _check_ingested_at(self, raw_val: str | None) -> None:
        dt = _parse_ts(raw_val)
        assert dt is not None
        min_dt = datetime(2020, 1, 1, 0, 0, tzinfo=timezone.utc)
        max_dt = self._now + timedelta(minutes=5)
        if dt < min_dt or dt > max_dt:
            self._raise(
                "22008",
                f"temporal invariant: ingested_at {raw_val} is outside [2020-01-01, now() + 5 minutes]",
            )

    def _exec_ddl(self, stmt: str) -> None:
        if re.match(r"^CREATE\s+TYPE\s+(user_data|hardware_catalog|software_catalog)\.\w+\s+AS\s+ENUM\b", stmt, re.I):
            self._raise(
                "42P16",
                "enumeration invariant: use a CHECK list with an explicit unknown token, not ENUM type",
            )
        if m := re.match(r"^ALTER\s+TABLE\s+(\w+)\.(\w+)\s+ADD\s+CONSTRAINT\s+(\w+)\s+FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)", stmt, re.I):
            src_schema, _, con_name, src_cols_raw, dst_schema, dst_table, dst_cols_raw = m.groups()
            src_cols = [c.strip() for c in src_cols_raw.split(",")]
            dst_cols = [c.strip() for c in dst_cols_raw.split(",")]
            if src_schema != dst_schema:
                self._raise("42830", f"referential invariant: {con_name} (crosses {src_schema} -> {dst_schema})")
            if src_schema == "user_data" and dst_table in TENANT_SCOPED_TABLES:
                if "tenant_id" not in src_cols or "tenant_id" not in dst_cols:
                    self._raise("42830", f"referential invariant: {con_name} (tenant-scoped target without tenant_id on both sides)")
            return
        if m := re.match(r"^CREATE\s+TABLE\s+(\w+)\.(\w+)\s*\((.*)\)$", stmt, re.I | re.S):
            src_schema, _, body = m.groups()
            inline_refs = re.findall(r"(\w+)\s+\w+[^,]*\bREFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)", body, re.I)
            for col_name, dst_schema, dst_table, dst_cols_raw in inline_refs:
                if src_schema != dst_schema:
                    self._raise("42830", f"referential invariant: inline_fkey (crosses {src_schema} -> {dst_schema})")
                if src_schema == "user_data" and dst_table in TENANT_SCOPED_TABLES and col_name != "tenant_id":
                    self._raise("42830", "referential invariant: inline_fkey (tenant-scoped target without tenant_id on both sides)")
            table_fks = re.findall(r"FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)", body, re.I)
            for src_cols_raw, dst_schema, dst_table, dst_cols_raw in table_fks:
                src_cols = [c.strip() for c in src_cols_raw.split(",")]
                dst_cols = [c.strip() for c in dst_cols_raw.split(",")]
                if src_schema != dst_schema:
                    self._raise("42830", f"referential invariant: table_fkey (crosses {src_schema} -> {dst_schema})")
                if src_schema == "user_data" and dst_table in TENANT_SCOPED_TABLES:
                    if "tenant_id" not in src_cols or "tenant_id" not in dst_cols:
                        self._raise("42830", "referential invariant: table_fkey (tenant-scoped target without tenant_id on both sides)")
            return
        raise AssertionError(f"Unhandled DDL in offline simulator: {stmt}")

    def _insert_row(self, fq_table: str, row: dict[str, Any], state: dict[str, list[dict[str, Any]]]) -> None:
        _, table_short = fq_table.split(".", 1)
        rows = state[fq_table]

        if fq_table == "user_data.tenants":
            if any(r["tenant_id"] == row["tenant_id"] for r in rows):
                self._raise("23505", 'duplicate key value violates unique constraint "tenants_pkey"', "tenants_pkey")

        elif fq_table == "user_data.devices":
            if any(r["device_id"] == row["device_id"] for r in rows):
                self._raise("23505", 'duplicate key value violates unique constraint "devices_pkey"', "devices_pkey")
            if not any(t["tenant_id"] == row["tenant_id"] for t in state["user_data.tenants"]):
                self._raise("23503", "missing tenant_id", "devices_tenant_id_fkey")

        elif fq_table == "user_data.tenant_members":
            if row["role"] not in self.enumerations["user_data.tenant_members.role"]:
                self._raise("23514", "bad role", "tenant_members_role_check")
            ef = self._check_finite("tenant_members", "effective_from", row["effective_from"])
            et = self._check_finite("tenant_members", "effective_to", row["effective_to"])
            if et is not None and et <= ef:
                self._raise("23514", "effective_to <= effective_from", "tenant_members_effective_to_check")

        elif fq_table == "user_data.raw_envelopes":
            self._check_finite("raw_envelopes", "observed_at", row["observed_at"])
            self._check_finite("raw_envelopes", "ingested_at", row["ingested_at"])
            self._check_ingested_at(row["ingested_at"])
            if not any(d["device_id"] == row["device_id"] and d["tenant_id"] == row["tenant_id"] for d in state["user_data.devices"]):
                self._raise("23503", "cross-tenant or missing device", "raw_envelopes_device_id_tenant_id_fkey")

        elif fq_table == "user_data.device_lifecycle_events":
            if row["event"] not in self.enumerations["user_data.device_lifecycle_events.event"]:
                self._raise("23514", "bad lifecycle event", "device_lifecycle_events_event_check")
            occ = self._check_finite("device_lifecycle_events", "occurred_at", row["occurred_at"])
            assert occ is not None
            if not any(d["device_id"] == row["device_id"] and d["tenant_id"] == row["tenant_id"] for d in state["user_data.devices"]):
                self._raise("23503", "missing device", "device_lifecycle_events_device_id_tenant_id_fkey")
            same_dev = [r for r in rows if r["tenant_id"] == row["tenant_id"] and r["device_id"] == row["device_id"]]
            for existing in same_dev:
                ex_occ = _parse_ts(existing["occurred_at"])
                assert ex_occ is not None
                if existing["event"] == "retired" and ex_occ <= occ:
                    self._raise("23514", f"temporal invariant: device {row['device_id']} is retired; no later lifecycle event")
                if row["event"] != "enrolled" and existing["event"] == "enrolled" and ex_occ > occ:
                    self._raise("23514", f"temporal invariant: {row['event']} at {row['occurred_at']} predates the enrollment of device {row['device_id']}")

        elif fq_table == "user_data.device_associations":
            if row["role"] not in self.enumerations["user_data.device_associations.role"]:
                self._raise("23514", "bad role", "device_associations_role_check")
            ef = self._check_finite("device_associations", "effective_from", row["effective_from"])
            et = self._check_finite("device_associations", "effective_to", row["effective_to"])
            assert ef is not None
            if et is not None and et <= ef:
                self._raise("23514", "new row violates check constraint", "device_associations_effective_to_check")
            if not any(m["tenant_id"] == row["tenant_id"] and m["member_id"] == row["member_id"] for m in state["user_data.tenant_members"]):
                self._raise("23503", "missing member", "device_associations_tenant_id_member_id_fkey")
            if not any(d["device_id"] == row["device_id"] and d["tenant_id"] == row["tenant_id"] for d in state["user_data.devices"]):
                self._raise("23503", "cross-tenant device reference", "device_associations_device_id_tenant_id_fkey")
            if row["role"] == "primary_user":
                for existing in rows:
                    if (
                        existing["tenant_id"] == row["tenant_id"]
                        and existing["device_id"] == row["device_id"]
                        and existing["role"] == "primary_user"
                    ):
                        ex_ef = _parse_ts(existing["effective_from"])
                        ex_et = _parse_ts(existing["effective_to"])
                        assert ex_ef is not None
                        if _ranges_overlap(ef, et, ex_ef, ex_et):
                            self._raise(
                                "23P01",
                                'conflicting key value violates exclusion constraint "device_associations_one_primary_user"',
                                "device_associations_one_primary_user",
                            )

        elif fq_table == "user_data.device_identifiers":
            self._check_finite("device_identifiers", "first_seen_at", row["first_seen_at"])
            key = (row["tenant_id"], row["namespace"], row["identifier"])
            if any((r["tenant_id"], r["namespace"], r["identifier"]) == key for r in rows):
                self._raise("23505", 'duplicate key value violates unique constraint "device_identifiers_pkey"', "device_identifiers_pkey")

        elif fq_table == "user_data.device_variables":
            self._check_finite("device_variables", "observed_at", row["observed_at"])
            self._check_finite("device_variables", "ingested_at", row["ingested_at"])
            self._check_ingested_at(row["ingested_at"])

        elif fq_table == "user_data.consent_events":
            if row["purpose"] not in self.enumerations["user_data.consent_events.purpose"]:
                self._raise("23514", "bad purpose", "consent_events_purpose_check")
            if row["decision"] not in self.enumerations["user_data.consent_events.decision"]:
                self._raise("23514", "bad decision", "consent_events_decision_check")
            rec = self._check_finite("consent_events", "recorded_at", row["recorded_at"])
            assert rec is not None
            sup = row["supersedes_event_id"]
            if sup is not None:
                prior = next(
                    (r for r in rows if r["tenant_id"] == row["tenant_id"] and r["consent_event_id"] == sup),
                    None,
                )
                if prior is None:
                    self._raise("23503", "missing supersedes_event_id", "consent_events_tenant_id_supersedes_event_id_fkey")
                if prior["member_id"] != row["member_id"] or prior["purpose"] != row["purpose"]:
                    self._raise("23514", "temporal invariant: consent event supersedes another member or purpose")
                prior_rec = _parse_ts(prior["recorded_at"])
                assert prior_rec is not None
                if rec <= prior_rec:
                    self._raise("23514", f"temporal invariant: consent event at {row['recorded_at']} does not follow the event it supersedes ({prior['recorded_at']})")

        elif fq_table == "hardware_catalog.vendors":
            pass

        elif fq_table == "hardware_catalog.products":
            if row["category"] not in self.enumerations["hardware_catalog.products.category"]:
                self._raise("23514", "bad category", "products_category_check")

        elif fq_table == "hardware_catalog.revisions":
            if row["revision_status"] not in self.enumerations["hardware_catalog.revisions.revision_status"]:
                self._raise("23514", "bad revision_status", "revisions_revision_status_check")
            if (row["revision_status"] == "evidenced") != (row["revision_label"] is not None):
                self._raise("23514", "label status mismatch", "revisions_label_matches_status")
            if row["revision_status"] == "unresolved":
                if any(r["product_id"] == row["product_id"] and r["revision_status"] == "unresolved" for r in rows):
                    self._raise(
                        "23505",
                        'duplicate key value violates unique constraint "revisions_one_unresolved_per_product"',
                        "revisions_one_unresolved_per_product",
                    )

        elif fq_table == "software_catalog.software_products":
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            row.setdefault("created_at", self._now.isoformat().replace("+00:00", "Z"))
            if row["lifecycle_state"] not in self.enumerations["software_catalog.software_products.lifecycle_state"]:
                self._raise("23514", "bad lifecycle_state", "software_products_lifecycle_state_check")
            if row["verification_state"] not in self.enumerations["software_catalog.software_products.verification_state"]:
                self._raise("23514", "bad verification_state", "software_products_verification_state_check")
            self._check_finite("software_products", "created_at", row["created_at"])

        else:
            raise AssertionError(f"Unhandled table insert in offline simulator: {fq_table}")

        rows.append(row)

    def _exec_statement(self, stmt: str, state: dict[str, list[dict[str, Any]]]) -> str:
        stmt = stmt.strip().rstrip(";")
        if not stmt or stmt.upper().startswith("SELECT PG_SLEEP"):
            return ""

        if stmt.upper().startswith(("ALTER TABLE", "CREATE TABLE", "CREATE TYPE")):
            self._exec_ddl(stmt)
            return ""

        if m := re.match(
            r"^UPDATE\s+user_data\.device_associations\s+SET\s+effective_to\s*=\s*'([^']+)'\s+WHERE\s+member_id\s*=\s*'([^']+)'\s+AND\s+role\s*=\s*'([^']+)'$",
            stmt,
            re.I,
        ):
            new_to, member_id, role = m.groups()
            self._check_finite("device_associations", "effective_to", new_to)
            for row in state["user_data.device_associations"]:
                if row["member_id"] == member_id and row["role"] == role:
                    ef = _parse_ts(row["effective_from"])
                    et = _parse_ts(new_to)
                    assert ef is not None and et is not None
                    if et <= ef:
                        self._raise("23514", "effective_to <= effective_from", "device_associations_effective_to_check")
                    row["effective_to"] = new_to
            return ""

        if m := re.match(r"^SELECT\s+observed_at\s+AT\s+TIME\s+ZONE\s+'UTC'\s+FROM\s+user_data\.raw_envelopes\s+WHERE\s+source_record_id\s*=\s*'([^']+)'$", stmt, re.I):
            src_rec_id = m.group(1)
            for row in state["user_data.raw_envelopes"]:
                if row["source_record_id"] == src_rec_id:
                    dt = _parse_ts(row["observed_at"])
                    assert dt is not None
                    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            return ""

        if re.fullmatch(r"SELECT\s+count\(\*\)\s+FROM\s+user_data\.device_variables\s+WHERE\s+observed_at\s+IS\s+NULL", stmt, re.I):
            return str(sum(1 for r in state["user_data.device_variables"] if r["observed_at"] is None))

        if m := re.match(r"^INSERT\s+INTO\s+(\w+\.\w+)\s*(?:\(([^)]+)\))?\s*VALUES\s*(.+)$", stmt, re.I | re.S):
            fq_table, cols_raw, values_raw = m.groups()
            default_cols: dict[str, list[str]] = {
                "user_data.tenants": ["tenant_id"],
                "user_data.devices": ["device_id", "tenant_id"],
                "user_data.tenant_members": ["tenant_id", "member_id", "role", "effective_from", "effective_to"],
                "user_data.device_lifecycle_events": ["tenant_id", "event_id", "device_id", "event", "occurred_at", "reason"],
                "user_data.device_associations": ["tenant_id", "association_id", "member_id", "device_id", "role", "effective_from", "effective_to"],
                "user_data.device_identifiers": ["tenant_id", "device_id", "namespace", "identifier", "source_id", "first_seen_at"],
                "user_data.device_variables": ["tenant_id", "variable_event_id", "device_id", "name", "value", "envelope_id", "observed_at", "ingested_at"],
                "user_data.consent_events": ["tenant_id", "consent_event_id", "member_id", "purpose", "decision", "recorded_at", "supersedes_event_id"],
                "hardware_catalog.vendors": ["vendor_id", "name", "evidence"],
                "hardware_catalog.products": ["product_id", "vendor_id", "category", "title", "evidence"],
                "hardware_catalog.revisions": ["revision_id", "product_id", "revision_label", "revision_status", "evidence"],
            }
            cols = [c.strip() for c in cols_raw.split(",")] if cols_raw else default_cols[fq_table]
            for tup in _split_value_tuples(values_raw):
                assert len(tup) == len(cols), f"{fq_table}: {len(tup)} values != {len(cols)} cols"
                row = {col: self._eval_token(tok) for col, tok in zip(cols, tup)}
                self._insert_row(fq_table, row, state)
            return ""

        raise AssertionError(f"Unhandled SQL statement in offline simulator: {stmt}")

    def run(self, script: str, single_transaction: bool = False) -> str:
        lines = [line.strip() for line in script.splitlines() if line.strip()]
        assert lines[0] == "BEGIN;"
        end_cmd = lines[-1]
        assert end_cmd in ("ROLLBACK;", "COMMIT;")
        with self._lock:
            working = copy.deepcopy(self.tables)
            last_output = ""
            for stmt in lines[1:-1]:
                out = self._exec_statement(stmt, working)
                if out:
                    last_output = out
            if end_cmd == "COMMIT;":
                self.tables = working
            return last_output

    def _command(self, env: dict[str, str]) -> list[str]:
        return ["offline-psql"]


class _OfflineIntrospectDb:
    """Offline fake DB adapter exercising v.introspect against parsed stack metadata."""

    def __init__(
        self,
        enumerations: dict[str, list[str]],
        time_column_count: int,
        violations: str = "0",
        enums: str = "0",
        unchecked: str = "",
    ) -> None:
        self.enumerations = enumerations
        self.time_column_count = time_column_count
        self.violations = violations
        self.enums = enums
        self.unchecked = unchecked

    def run(self, query: str, single_transaction: bool = False) -> str:
        if "uad_inv_foreign_key_violations" in query:
            return self.violations
        if "uad_inv_enum_type_violations" in query:
            return self.enums
        if "string_agg(" in query:
            return self.unchecked
        if "SELECT count(*) FROM information_schema.columns" in query:
            return str(self.time_column_count)
        if "pg_get_constraintdef(k.oid) LIKE '%= ANY (ARRAY[%'" in query:
            lines = []
            for key in sorted(self.enumerations):
                schema, table, col = key.split(".")
                arr = ", ".join(f"'{val}'::text" for val in self.enumerations[key])
                lines.append(f"{schema}.{table}|CHECK (({col} = ANY (ARRAY[{arr}])))")
            return "\n".join(lines)
        raise AssertionError(f"Unexpected introspection query: {query}")


def _extract_stack_time_columns() -> list[tuple[str, str, str]]:
    """Extract every timestamp/date column from the four deployable stack DDL files."""
    cols: list[tuple[str, str, str]] = []
    for path in v.STACK:
        clean = v._strip_comments(path.read_text(encoding="utf-8"))
        for schema, table, body in re.findall(r"CREATE TABLE (\w+)\.(\w+) \((.*?)\n\);", clean, re.S):
            for col_name, col_type in re.findall(r"^\s{4}(\w+)\s+(timestamptz|timestamp|date)\b", body, re.M):
                cols.append((schema, table, col_name))
    return cols


# ---------------------------------------------------------------------------
# 1. Fixture metadata, synthetic labeling, deterministic IDs & seed
# ---------------------------------------------------------------------------


def test_fixture_exists_is_labelled_synthetic_and_passes_parent_checks() -> None:
    assert FIXTURE_DIR.is_dir()
    discovered = sorted(p.name for p in FIXTURE_DIR.iterdir())
    assert discovered == ["cases.json"]

    digest_a = hashlib.sha256(CASES_BYTES).hexdigest()
    digest_b = hashlib.sha256(CASES_PATH.read_bytes()).hexdigest()
    assert len(digest_a) == 64 and digest_a == digest_b

    assert CASES["contract"] == "uad.e14.constraints.invariants"
    assert CASES["contract_version"] == "1.0.0"
    assert CASES["synthetic"] is True
    assert "synthetic" in CASES["note"].lower()
    assert v.check_cases(CASES) == []

    by_group: dict[str, list[str]] = {}
    for case in CASES["cases"]:
        by_group.setdefault(case["group"], []).append(case["name"])
    assert by_group == EXPECTED_CASES_BY_GROUP
    assert [r["name"] for r in CASES["races"]] == EXPECTED_RACE_NAMES


def test_fixture_ids_and_seed_are_synthetic_and_substitute_cleanly() -> None:
    ids = CASES["ids"]
    uuid_keys = [k for k in ids if k != "ev"]
    assert len(uuid_keys) == 12
    for key in uuid_keys:
        assert UUID_RE.fullmatch(ids[key]), f"{key} must be lowercase UUID: {ids[key]!r}"
    assert len({ids[k] for k in uuid_keys}) == len(uuid_keys)

    ev_items = json.loads(ids["ev"])
    assert isinstance(ev_items, list) and len(ev_items) == 1
    assert ev_items[0]["rights"] == "synthetic"
    assert ev_items[0]["source"].startswith("synthetic")

    seed_sql = "\n".join(v.substitute(stmt, ids) for stmt in CASES["seed"])
    assert not re.search(r"\{[a-z_]+\}", seed_sql)
    assert "synthetic-record-1" in seed_sql
    assert "Example Manufacturer" in seed_sql
    assert "Example CPU A" in seed_sql
    assert "Example CPU B" in seed_sql
    for fq_table in (
        "user_data.tenants",
        "user_data.devices",
        "user_data.tenant_members",
        "user_data.raw_envelopes",
        "user_data.device_lifecycle_events",
        "user_data.device_associations",
        "user_data.consent_events",
        "hardware_catalog.vendors",
        "hardware_catalog.products",
    ):
        assert f"INSERT INTO {fq_table}" in seed_sql


# ---------------------------------------------------------------------------
# 2. Parent T01 SQL static verification, enumerations & offline introspection
# ---------------------------------------------------------------------------


def test_parent_t01_static_checks_and_cli_check_sql_only_pass_offline() -> None:
    assert v.check_sql(FORWARD_SQL, ROLLBACK_SQL) == []
    enumerations = v.stack_enumerations()
    assert len(enumerations) == 18
    assert v.check_registry(REGISTRY, enumerations) == []

    stdout = io.StringIO()
    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch("sys.stdout", stdout),
    ):
        rc = v.main(["--check-sql-only"])
    assert rc == 0
    out = stdout.getvalue()
    assert "PASS static checks" in out
    assert "SKIP live checks (--check-sql-only)" in out


def test_enumeration_registry_preserves_unknown_semantics_across_stack() -> None:
    enumerations = v.stack_enumerations()
    entries = REGISTRY["enumerations"]
    assert set(entries) == set(OBSERVATIONAL_ENUMERATIONS) | set(CLOSED_ENUMERATIONS)

    for key, unknown_token in OBSERVATIONAL_ENUMERATIONS.items():
        assert entries[key]["kind"] == "observational", key
        assert entries[key]["unknown"] == unknown_token, key
        assert unknown_token in enumerations[key], (key, enumerations[key])

    for key in CLOSED_ENUMERATIONS:
        assert entries[key]["kind"] == "closed", key
        assert entries[key]["reason"].strip(), key


def test_invariants_sql_and_rollback_match_contract_boundaries() -> None:
    fwd = v._strip_comments(FORWARD_SQL)
    assert "CREATE EXTENSION IF NOT EXISTS btree_gist;" in fwd
    assert not re.search(r"CREATE\s+SCHEMA\b", fwd, re.I)

    # All helper functions live in public with uad_inv_ prefix and are dropped on rollback.
    created_fns = re.findall(r"CREATE FUNCTION public\.(uad_inv_\w+)\(", fwd)
    assert len(created_fns) == 6
    for fn in created_fns:
        assert f"DROP FUNCTION IF EXISTS public.{fn}();" in ROLLBACK_SQL

    # Referential and enumeration DDL event trigger tags.
    assert "CREATE EVENT TRIGGER uad_inv_ddl ON ddl_command_end" in fwd
    for tag in ("CREATE TABLE", "ALTER TABLE", "CREATE TYPE", "CREATE TABLE AS"):
        assert f"'{tag}'" in fwd
    assert "USING ERRCODE = 'invalid_foreign_key'" in fwd
    assert "USING ERRCODE = 'invalid_table_definition'" in fwd

    # Temporal rules: finite checks, ingested_at [2020-01-01, now()+5m], observed_at unbounded.
    assert "isfinite(%I)" in fwd
    assert "timestamptz '2020-01-01T00:00:00Z'" in fwd
    assert "now() + interval '5 minutes'" in fwd
    assert "USING ERRCODE = 'datetime_field_overflow'" in fwd
    assert not re.search(r"observed_at\s*[<>]", fwd)

    # Consent, lifecycle advisory lock, and primary-user exclusion.
    assert "CREATE TRIGGER consent_events_supersedes_order" in fwd
    assert "pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || NEW.device_id::text, 0))" in fwd
    assert "CREATE TRIGGER device_lifecycle_events_order" in fwd
    assert "EXCLUDE USING gist (tenant_id WITH =, device_id WITH =, tstzrange(effective_from, effective_to) WITH &&)" in fwd
    assert "WHERE (role = 'primary_user')" in fwd


def test_offline_introspection_passes_and_detects_invariant_violations() -> None:
    enumerations = v.stack_enumerations()
    time_cols = _extract_stack_time_columns()
    assert len(time_cols) >= 15

    valid_db = _OfflineIntrospectDb(enumerations, len(time_cols))
    assert v.introspect(valid_db, REGISTRY) == (len(time_cols), len(enumerations))

    with pytest.raises(AssertionError, match="foreign key violations"):
        v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols), violations="1"), REGISTRY)

    with pytest.raises(AssertionError, match="ENUM types"):
        v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols), enums="1"), REGISTRY)

    with pytest.raises(AssertionError, match="time columns without a finite CHECK"):
        v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols), unchecked="user_data.raw_envelopes.observed_at"), REGISTRY)

    bad_enums = copy.deepcopy(enumerations)
    bad_enums["software_catalog.software_products.lifecycle_state"].remove("unknown")
    with pytest.raises(AssertionError, match="lacks its unknown token"):
        v.introspect(_OfflineIntrospectDb(bad_enums, len(time_cols)), REGISTRY)


# ---------------------------------------------------------------------------
# 3. Every fixture case (23) & race (5 x 2) exercised via T01 harness offline
# ---------------------------------------------------------------------------

_CASE_SIM = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], v.stack_enumerations())


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_every_fixture_case_executes_against_t01_run_case_offline(case: dict[str, Any]) -> None:
    sub_sql = v.substitute(case["sql"], CASES["ids"])
    sub_then = v.substitute(case.get("then", ""), CASES["ids"])
    assert not re.search(r"\{[a-z_]+\}", sub_sql), case["name"]
    assert not re.search(r"\{[a-z_]+\}", sub_then), case["name"]

    before = copy.deepcopy(_CASE_SIM.tables)
    problem = v.run_case(_CASE_SIM, case, CASES["ids"])
    assert problem is None, f"{case['name']}: {problem}"
    assert _CASE_SIM.tables == before, f"{case['name']} leaked state across ROLLBACK"


@pytest.mark.parametrize("race", CASES["races"], ids=lambda r: r["name"])
@pytest.mark.parametrize("first_ends", ["ROLLBACK", "COMMIT"])
def test_every_concurrent_race_executes_against_t01_run_race_offline(
    race: dict[str, Any],
    first_ends: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise v.run_race end-to-end with two synchronized threads offline."""
    sim = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], v.stack_enumerations())
    monkeypatch.setattr(v, "HOLD_SECONDS", 0.85)  # threshold: waited >= 0.05 s
    monkeypatch.setattr(v.time, "sleep", lambda _: threading.Event().wait(0.01))

    session1_started = threading.Event()
    session1_done = threading.Event()
    orig_lock = sim._lock

    class _LockingSessionAdapter:
        """Wraps sim.run so session 2 genuinely blocks until session 1 ends."""

        def _command(self, env: dict[str, str]) -> list[str]:
            return sim._command(env)

        def run(self, script: str, single_transaction: bool = False) -> str:
            session1_started.wait(timeout=5.0)
            session1_done.wait(timeout=5.0)
            return sim.run(script, single_transaction=single_transaction)

    class _FakePsqlPopen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.returncode = 0

        def communicate(self, script: str) -> tuple[str, str]:
            with orig_lock:
                lines = [ln.strip() for ln in script.splitlines() if ln.strip()]
                assert lines[0] == "BEGIN;"
                end_cmd = lines[-1]
                assert end_cmd in ("COMMIT;", "ROLLBACK;")
                working = copy.deepcopy(sim.tables)
                for stmt in lines[1:-1]:
                    if stmt.upper().startswith("SELECT PG_SLEEP"):
                        session1_started.set()
                        threading.Event().wait(0.10)
                        continue
                    sim._exec_statement(stmt, working)
                if end_cmd == "COMMIT;":
                    sim.tables = working
                session1_done.set()
            return ("", "")

    monkeypatch.setattr(v.subprocess, "Popen", _FakePsqlPopen)
    problem = v.run_race(_LockingSessionAdapter(), race, CASES["ids"], first_ends)
    assert problem is None, f"{race['name']} ({first_ends}): {problem}"


# ---------------------------------------------------------------------------
# 4. Negative controls for T01 harness & doc/work-item traceability
# ---------------------------------------------------------------------------


def test_t01_run_case_and_run_race_mismatch_detection_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    ok_case = CASES_BY_NAME["skewed-device-clock-is-kept-as-reported"]
    err_case = CASES_BY_NAME["cross-tenant-row-reference-is-refused"]
    msg_case = CASES_BY_NAME["fk-without-tenant-is-refused"]

    class _StubDb:
        def __init__(self, result: str = "", exc: Exception | None = None) -> None:
            self._result = result
            self._exc = exc

        def _command(self, env: dict[str, str]) -> list[str]:
            return ["stub"]

        def run(self, script: str) -> str:
            if self._exc is not None:
                raise self._exc
            return self._result

    assert "expected success" in v.run_case(_StubDb(exc=v.base.SqlError("42830: fail")), ok_case, CASES["ids"])
    assert "then: expected" in v.run_case(_StubDb(result="2026-01-01 00:00:00"), ok_case, CASES["ids"])
    assert "but it succeeded" in v.run_case(_StubDb(result=""), err_case, CASES["ids"])
    assert "expected SQLSTATE 23503" in v.run_case(_StubDb(exc=v.base.SqlError("23505: other")), err_case, CASES["ids"])
    assert "expected constraint device_associations_device_id_tenant_id_fkey" in v.run_case(
        _StubDb(exc=v.base.SqlError('23503: violates constraint "wrong_fkey"')), err_case, CASES["ids"]
    )
    assert "expected message 'tenant-scoped target without tenant_id'" in v.run_case(
        _StubDb(exc=v.base.SqlError("42830: different reason")), msg_case, CASES["ids"]
    )

    # Exercise run_race mismatch branches without subprocess/sleep overhead.
    race = RACES_BY_NAME["race-same-device-identifier"]

    class _FastFailPopen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.returncode = 1

        def communicate(self, script: str) -> tuple[str, str]:
            return ("", "psql boom")

    monkeypatch.setattr(v.subprocess, "Popen", _FastFailPopen)
    monkeypatch.setattr(v.time, "sleep", lambda *_: None)
    assert "first session failed" in v.run_race(_StubDb(), race, CASES["ids"], "COMMIT")

    class _FastOkPopen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.returncode = 0

        def communicate(self, script: str) -> tuple[str, str]:
            return ("", "")

    monkeypatch.setattr(v.subprocess, "Popen", _FastOkPopen)
    assert "did not wait" in v.run_race(_StubDb(), race, CASES["ids"], "COMMIT")

    monkeypatch.setattr(v, "HOLD_SECONDS", 0.0)
    assert "succeeded after the first committed" in v.run_race(_StubDb(), race, CASES["ids"], "COMMIT")
    assert "failed after the first rolled back" in v.run_race(
        _StubDb(exc=v.base.SqlError("23505: dup")), race, CASES["ids"], "ROLLBACK"
    )


def test_t01_check_cases_check_registry_and_check_sql_negative_controls() -> None:
    non_synth = copy.deepcopy(CASES)
    non_synth["synthetic"] = False
    assert "fixture is not labelled synthetic" in v.check_cases(non_synth)

    dup_names = copy.deepcopy(CASES)
    dup_names["races"][0]["name"] = dup_names["cases"][0]["name"]
    assert "duplicate names" in v.check_cases(dup_names)

    bad_then = copy.deepcopy(CASES)
    bad_then["cases"][0]["then"] = "SELECT 1;"
    assert any("then query needs an expected then value" in p for p in v.check_cases(bad_then))

    bad_race = copy.deepcopy(CASES)
    bad_race["races"][0]["expect_after_commit"]["sqlstate"] = "BAD"
    assert any("expect_after_commit needs a SQLSTATE" in p for p in v.check_cases(bad_race))

    for group in ("referential", "temporal", "enumerations"):
        dropped = copy.deepcopy(CASES)
        dropped["cases"] = [c for c in dropped["cases"] if c["group"] != group]
        assert f"no case in group {group}" in v.check_cases(dropped)

    bad_kind = copy.deepcopy(REGISTRY)
    bad_kind["enumerations"]["user_data.observations.quality_state"]["kind"] = "fluid"
    assert any("kind must be observational or closed" in p for p in v.check_registry(bad_kind, v.stack_enumerations()))

    bounded_observed = FORWARD_SQL + "\n-- test\nSELECT 1 WHERE observed_at < now();\n"
    assert any("observed_at must stay unbounded" in p for p in v.check_sql(bounded_observed, ROLLBACK_SQL))


def test_work_item_and_contract_doc_traceability() -> None:
    assert "tests/fixtures/uad/e14/constraints/invariants/" in WORK_ITEM_DOC
    assert "Negative SQL fixtures and concurrent uniqueness tests" in WORK_ITEM_DOC
    assert "synthetic" in WORK_ITEM_DOC.lower()

    assert "`db/constraints/invariants/`" in CONTRACT_DOC
    assert "`database/constraints/invariants/`" in CONTRACT_DOC
    assert "tests/fixtures/uad/e14/constraints/invariants/cases.json" in CONTRACT_DOC
    for key in REGISTRY["enumerations"]:
        assert f"`{key}`" in CONTRACT_DOC, key
    for item in CASES["cases"] + CASES["races"]:
        assert f"`{item['name']}`" in CONTRACT_DOC, item["name"]
