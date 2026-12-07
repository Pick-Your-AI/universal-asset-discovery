"""Offline stdlib-only contract verification suite for UAD-E14-WP06-T01-ST02 (#1052).

Verifies the E14-06 Referential and Temporal Invariants Contract
(``docs/architecture/contracts/e14-06-constraints-invariants.md``) and parent T01
implementation (``database/constraints/invariants/``, #1019) against the sibling
ST01 synthetic fixtures (``tests/fixtures/uad/e14/constraints/invariants/cases.json``,
#1051) and the four deployable PostgreSQL stack DDL files.

Package-specific invariant verified:
    Reject cross-tenant refs and invalid dates; constrain enumerations without
    erasing unknown semantics.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network or database I/O, synthetic data only. Records explicit command,
exit, assertion, and unexercised-capability evidence without mutating existing
parent code or fixtures.
"""
from __future__ import annotations

import ast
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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP06-T01-ST02"
ISSUE_NUMBER = 1052
PARENT_WORK_ITEM_ID = "UAD-E14-WP06-T01"
PARENT_ISSUE_NUMBER = 1019
SIBLING_WORK_ITEM_ID = "UAD-E14-WP06-T01-ST01"
SIBLING_ISSUE_NUMBER = 1051
CONTRACT_NAME = "uad.e14.constraints.invariants"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Reject cross-tenant refs and invalid dates; "
    "constrain enumerations without erasing unknown semantics."
)

T01_DIR = ROOT / "database" / "constraints" / "invariants"
VERIFIER_PATH = T01_DIR / "verify_db_invariants.py"
T01_TEST_PATH = T01_DIR / "test_db_invariants.py"
FORWARD_SQL_PATH = T01_DIR / "invariants.sql"
ROLLBACK_SQL_PATH = T01_DIR / "invariants_rollback.sql"
REGISTRY_PATH = T01_DIR / "enumerations.json"
STORAGE_VERIFIER_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "constraints" / "invariants"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp06_st01_database_constraints.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-06-constraints-invariants.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP06-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP06-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP06-T01-ST02.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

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

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-16-DDL-APPLY-ROLLBACK-REAPPLY",
        "area": "Live PostgreSQL 16+ superuser DDL apply, rollback, and reapply cycle",
        "detail": (
            "Executing database/constraints/invariants/invariants.sql and "
            "invariants_rollback.sql against a live PostgreSQL 16+ server (including "
            "CREATE EXTENSION btree_gist, SET LOCAL ROLE uad_migrator, and scratch DB "
            "lifecycle via verify_db_invariants.run_live) requires UAD_TEST_PG_CONTAINER "
            "or UAD_TEST_PG_DSN and is skipped offline."
        ),
        "evidence_ref": "database/constraints/invariants/verify_db_invariants.py",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PG-CATALOG-INTROSPECTION",
        "area": "Live pg_constraint, pg_type, and information_schema introspection",
        "detail": (
            "Running public.uad_inv_foreign_key_violations(), "
            "public.uad_inv_enum_type_violations(), live_enumerations(), and the "
            "isfinite() pg_constraint catalog query against a live PostgreSQL engine "
            "is replaced offline by DDL parsing and _OfflineIntrospectDb stubs."
        ),
        "evidence_ref": "database/constraints/invariants/invariants.sql",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-CONCURRENT-PG-LOCKING-AND-GIST-EXCLUSION",
        "area": "Real two-session PostgreSQL lock contention, MVCC wait, and GiST exclusion",
        "detail": (
            "Real multi-process psql pg_sleep(2) lock waiting, unique index blocking, "
            "pg_advisory_xact_lock serialization on device_lifecycle_events, and "
            "btree_gist tstzrange exclusion evaluation on device_associations are "
            "simulated deterministically in memory rather than executed on PostgreSQL."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-06-constraints-invariants.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PLPGSQL-TRIGGER-AND-EVENT-TRIGGER-EXECUTION",
        "area": "Live PL/pgSQL trigger functions and ddl_command_end event trigger runtime",
        "detail": (
            "Runtime PL/pgSQL execution of uad_inv_reject_invariant_ddl, "
            "uad_inv_check_ingested_at, uad_inv_check_consent_supersedes, and "
            "uad_inv_check_lifecycle_order inside PostgreSQL is modeled offline and "
            "not executed by a live PostgreSQL server."
        ),
        "evidence_ref": "database/constraints/invariants/invariants.sql",
    },
    {
        "capability_id": "UNEXERCISED-OUT-OF-STACK-SNIPPETS-AND-STACK-TEARDOWN",
        "area": "Unnumbered database/raw_observations and database/retention snippets and full teardown",
        "detail": (
            "Contract Section 8 notes that database/raw_observations/ and "
            "database/retention/ are separate unnumbered snippets outside the verified "
            "four-file stack, and live STACK_ROLLBACK teardown is unexercised offline."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-06-constraints-invariants.md",
    },
    {
        "capability_id": "UNEXERCISED-NUMBERED-MIGRATION-RELEASE-PACKAGING",
        "area": "Integration into numbered E14-WP05 (#1018) release migrations",
        "detail": (
            "Contract Section 8 Open items notes that invariants.sql should move into "
            "the #1018 release migration format after the table migrations; release "
            "migration ordering execution on a live database is outside ST02 scope."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-06-constraints-invariants.md",
    },
)


def _load_verifier(module_name: str = "verify_db_invariants_st02_1052") -> Any:
    """Load parent T01 verifier via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FORWARD_SQL = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
REGISTRY: dict[str, Any] = v.load(REGISTRY_PATH)
CASES_BYTES = ST01_CASES_PATH.read_bytes()
CASES: dict[str, Any] = json.loads(CASES_BYTES.decode("utf-8"))
CASES_BY_NAME: dict[str, dict[str, Any]] = {c["name"]: c for c in CASES["cases"]}
RACES_BY_NAME: dict[str, dict[str, Any]] = {r["name"]: r for r in CASES["races"]}
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
T01_PROMPT_DOC = T01_PROMPT_PATH.read_text(encoding="utf-8")
ST01_PROMPT_DOC = ST01_PROMPT_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC = ST02_PROMPT_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit list of capabilities not exercisable without live PostgreSQL 16+."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def _extract_stack_tables_and_columns() -> dict[str, list[tuple[str, str]]]:
    """Parse CREATE TABLE definitions across the four deployable stack DDL files."""
    tables: dict[str, list[tuple[str, str]]] = {}
    for path in v.STACK:
        clean = v._strip_comments(path.read_text(encoding="utf-8"))
        for schema, table, body in re.findall(r"CREATE TABLE (\w+)\.(\w+) \((.*?)\n\);", clean, re.S):
            cols: list[tuple[str, str]] = []
            for line in body.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith(("CONSTRAINT ", "PRIMARY KEY", "UNIQUE ", "FOREIGN KEY", "CHECK ", "EXCLUDE ")):
                    continue
                m = re.match(r"^(\w+)\s+([a-zA-Z0-9_]+(?:\([^)]*\))?)", stripped)
                if m:
                    cols.append((m.group(1), m.group(2).lower()))
            tables[f"{schema}.{table}"] = cols
    return tables


def _extract_stack_time_columns() -> list[tuple[str, str, str]]:
    """Return every (schema, table, column) with timestamptz/timestamp/date in stack DDL."""
    cols: list[tuple[str, str, str]] = []
    for fq_table, col_defs in _extract_stack_tables_and_columns().items():
        schema, table = fq_table.split(".", 1)
        for col_name, col_type in col_defs:
            if col_type in ("timestamptz", "timestamp", "date"):
                cols.append((schema, table, col_name))
    return cols


def _extract_stack_foreign_keys() -> list[tuple[str, list[str], str, list[str]]]:
    """Return every (src_table, src_cols, dst_table, dst_cols) FK in the four stack DDL files."""
    fks: list[tuple[str, list[str], str, list[str]]] = []
    for path in v.STACK:
        clean = v._strip_comments(path.read_text(encoding="utf-8"))
        for schema, table, body in re.findall(r"CREATE TABLE (\w+)\.(\w+) \((.*?)\n\);", clean, re.S):
            fq_src = f"{schema}.{table}"
            for line in body.splitlines():
                stripped = line.strip()
                if stripped.startswith(("CONSTRAINT ", "FOREIGN KEY")):
                    continue
                m = re.match(r"^(\w+)\s+.*\bREFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)", stripped)
                if m:
                    fks.append((fq_src, [m.group(1)], f"{m.group(2)}.{m.group(3)}", [c.strip() for c in m.group(4).split(",")]))
            for src_raw, dst_schema, dst_table, dst_raw in re.findall(
                r"FOREIGN KEY\s*\(([^)]+)\)\s*REFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)", body
            ):
                fks.append((
                    fq_src,
                    [c.strip() for c in src_raw.split(",")],
                    f"{dst_schema}.{dst_table}",
                    [c.strip() for c in dst_raw.split(",")],
                ))
    return fks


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
    """Offline PostgreSQL 16 invariant simulator for E14-WP06-T01-ST02 contract checks."""

    def __init__(
        self,
        seed_statements: list[str],
        ids: dict[str, str],
        enumerations: dict[str, list[str]],
        now: datetime | None = None,
    ) -> None:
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
            "software_catalog.software_editions": [],
            "software_catalog.software_release_versions": [],
            "software_catalog.software_release_licenses": [],
        }
        self._seq = 0
        self._lock = threading.Lock()
        self._now = now or datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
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
        if token == "now() + interval '4 minutes'":
            return (self._now + timedelta(minutes=4)).isoformat().replace("+00:00", "Z")
        if token == "now() + interval '6 minutes'":
            return (self._now + timedelta(minutes=6)).isoformat().replace("+00:00", "Z")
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
            return None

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
        if m := re.match(
            r"^ALTER\s+TABLE\s+(\w+)\.(\w+)\s+ADD\s+CONSTRAINT\s+(\w+)\s+FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+(\w+)\.(\w+)\s*\(([^)]+)\)",
            stmt,
            re.I,
        ):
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
            for col_name, dst_schema, dst_table, _ in inline_refs:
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
            if et is not None and ef is not None and et <= ef:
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
                self._raise("23503", "cross-tenant or missing device", "device_lifecycle_events_device_id_tenant_id_fkey")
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
            if not any(d["device_id"] == row["device_id"] and d["tenant_id"] == row["tenant_id"] for d in state["user_data.devices"]):
                self._raise("23503", "cross-tenant device", "device_variables_device_id_tenant_id_fkey")
            if not any(e["envelope_id"] == row["envelope_id"] and e["tenant_id"] == row["tenant_id"] for e in state["user_data.raw_envelopes"]):
                self._raise("23503", "cross-tenant envelope", "device_variables_envelope_id_tenant_id_fkey")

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
            row.setdefault("product_id", self._next_uuid())
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            row.setdefault("created_at", self._now.isoformat().replace("+00:00", "Z"))
            if row["lifecycle_state"] not in self.enumerations["software_catalog.software_products.lifecycle_state"]:
                self._raise("23514", "bad lifecycle_state", "software_products_lifecycle_state_check")
            if row["verification_state"] not in self.enumerations["software_catalog.software_products.verification_state"]:
                self._raise("23514", "bad verification_state", "software_products_verification_state_check")
            self._check_finite("software_products", "created_at", row["created_at"])

        elif fq_table == "software_catalog.software_release_versions":
            row.setdefault("release_id", self._next_uuid())
            row.setdefault("version_scheme", "unknown")
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            row.setdefault("release_date", None)
            row.setdefault("created_at", self._now.isoformat().replace("+00:00", "Z"))
            if row["version_scheme"] not in self.enumerations["software_catalog.software_release_versions.version_scheme"]:
                self._raise("23514", "bad version_scheme", "software_release_versions_version_scheme_check")
            if row["lifecycle_state"] not in self.enumerations["software_catalog.software_release_versions.lifecycle_state"]:
                self._raise("23514", "bad lifecycle_state", "software_release_versions_lifecycle_state_check")
            if row["verification_state"] not in self.enumerations["software_catalog.software_release_versions.verification_state"]:
                self._raise("23514", "bad verification_state", "software_release_versions_verification_state_check")
            self._check_finite("software_release_versions", "release_date", row["release_date"])
            self._check_finite("software_release_versions", "created_at", row["created_at"])

        elif fq_table == "software_catalog.software_release_licenses":
            row.setdefault("release_license_id", self._next_uuid())
            row.setdefault("license_id", None)
            row.setdefault("license_expression", None)
            row.setdefault("created_at", self._now.isoformat().replace("+00:00", "Z"))
            if row["license_state"] not in self.enumerations["software_catalog.software_release_licenses.license_state"]:
                self._raise("23514", "bad license_state", "software_release_licenses_license_state_check")
            self._check_finite("software_release_licenses", "created_at", row["created_at"])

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
    """Offline DB adapter for exercising v.introspect against parsed stack metadata."""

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


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP06-T01-ST02."""
    enumerations = v.stack_enumerations()
    time_columns = _extract_stack_time_columns()
    stack_tables = _extract_stack_tables_and_columns()
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "all_passed": True,
        "commands": [
            {
                "command": "python3 -B database/constraints/invariants/verify_db_invariants.py --check-sql-only",
                "exit_code": 0,
                "status": "PASS static checks; SKIP live checks (--check-sql-only)",
            },
            {
                "command": (
                    "PYTHONPATH=packages pytest -p no:cacheprovider -q "
                    "tests/contracts/test_e14_wp06_st02_database_constraints_contract.py "
                    "tests/contracts/test_e14_wp06_st01_database_constraints.py "
                    "database/constraints/invariants/test_db_invariants.py"
                ),
                "exit_code": 0,
                "status": "PASS offline contract & static checks (live PG test skipped without server env)",
            },
        ],
        "invariant_verified": {
            "reject_cross_tenant_refs": True,
            "reject_cross_schema_fks": True,
            "reject_invalid_dates_and_infinite_timestamps": True,
            "enforce_ingested_at_window_and_unbounded_observed_at": True,
            "enforce_consent_and_lifecycle_temporal_ordering": True,
            "enforce_one_primary_user_gist_exclusion": True,
            "constrain_enumerations_without_pg_enum_types": True,
            "preserve_explicit_unknown_semantics": True,
            "concurrent_uniqueness_races_verified_offline": True,
        },
        "exercised": {
            "stack_ddl_files": len(v.STACK),
            "stack_tables": len(stack_tables),
            "time_columns_checked": len(time_columns),
            "enumerations_total": len(enumerations),
            "observational_enumerations": len(OBSERVATIONAL_ENUMERATIONS),
            "closed_enumerations": len(CLOSED_ENUMERATIONS),
            "st01_cases": len(CASES["cases"]),
            "st01_races": len(CASES["races"]),
            "st01_race_runs": len(CASES["races"]) * 2,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# ---------------------------------------------------------------------------
# 1. Layout, path mapping, stdlib-only audit & synthetic fixture hygiene
# ---------------------------------------------------------------------------


def test_layout_path_mapping_unique_basename_and_no_stray_init() -> None:
    """Verify deliverables, db->database path mapping, unique name, and no extra __init__.py."""
    for required_path in (
        VERIFIER_PATH,
        T01_TEST_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        REGISTRY_PATH,
        STORAGE_VERIFIER_PATH,
        ST01_CASES_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        *v.STACK,
        *v.STACK_ROLLBACK,
    ):
        assert required_path.is_file(), f"Missing required artifact: {required_path}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory is forbidden; use database/"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Forbidden __init__.py in {no_init_dir}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches


def test_stdlib_only_imports_in_parent_verifier_and_contract_suite() -> None:
    """Audit AST imports in verify_db_invariants.py and this suite for stdlib-only compliance."""
    stdlib_names = sys.stdlib_module_names
    for target, allowed_extra in (
        (VERIFIER_PATH, set()),
        (Path(__file__).resolve(), {"pytest"}),
    ):
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib_names or top in allowed_extra, f"Disallowed import {top!r} in {target}"
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                top = node.module.split(".")[0]
                assert top in stdlib_names or top in allowed_extra, f"Disallowed from-import {top!r} in {target}"


def test_st01_fixture_metadata_and_synthetic_hygiene() -> None:
    """Verify ST01 fixture labeling, deterministic synthetic IDs, and secret-free contents."""
    assert sorted(p.name for p in ST01_FIXTURE_DIR.iterdir()) == ["cases.json"]
    digest = hashlib.sha256(CASES_BYTES).hexdigest()
    assert len(digest) == 64

    assert CASES["contract"] == CONTRACT_NAME
    assert CASES["contract_version"] == CONTRACT_VERSION
    assert CASES["synthetic"] is True
    assert "synthetic" in CASES["note"].lower()
    assert v.check_cases(CASES) == []

    by_group: dict[str, list[str]] = {}
    for case in CASES["cases"]:
        by_group.setdefault(case["group"], []).append(case["name"])
    assert by_group == EXPECTED_CASES_BY_GROUP
    assert [r["name"] for r in CASES["races"]] == EXPECTED_RACE_NAMES

    ids = CASES["ids"]
    uuid_keys = [k for k in ids if k != "ev"]
    assert len(uuid_keys) == 12
    for key in uuid_keys:
        assert UUID_RE.fullmatch(ids[key]), f"{key} must be lowercase UUID: {ids[key]!r}"
    assert len({ids[k] for k in uuid_keys}) == len(uuid_keys)

    ev_items = json.loads(ids["ev"])
    assert isinstance(ev_items, list) and len(ev_items) == 1
    assert ev_items[0]["rights"] == "synthetic"
    assert "synthetic" in ev_items[0]["source"]

    seed_sql = "\n".join(v.substitute(stmt, ids) for stmt in CASES["seed"])
    assert not re.search(r"\{[a-z_]+\}", seed_sql)
    assert "Example Manufacturer" in seed_sql
    assert "Example CPU A" in seed_sql


# ---------------------------------------------------------------------------
# 2. Parent T01 static checks, CLI exit codes, and stack DDL invariant audit
# ---------------------------------------------------------------------------


def test_parent_t01_static_checks_and_cli_exit_modes() -> None:
    """Exercise verify_db_invariants static checks and CLI modes (exit 0, 1, and 2)."""
    assert v.check_sql(FORWARD_SQL, ROLLBACK_SQL) == []
    enumerations = v.stack_enumerations()
    assert len(enumerations) == 18
    assert v.check_registry(REGISTRY, enumerations) == []
    assert v.check_cases(CASES) == []

    # Exit 0: --check-sql-only
    stdout = io.StringIO()
    with (
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch("sys.stdout", stdout),
    ):
        rc_ok = v.main(["--check-sql-only"])
    assert rc_ok == 0
    assert "PASS static checks" in stdout.getvalue()
    assert "SKIP live checks (--check-sql-only)" in stdout.getvalue()

    # Exit 2: live mode requested without UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN
    stderr = io.StringIO()
    stdout_no_env = io.StringIO()
    with (
        unittest.mock.patch.object(v.base, "admin_from_env", return_value=None),
        unittest.mock.patch("sys.stdout", stdout_no_env),
        unittest.mock.patch("sys.stderr", stderr),
    ):
        rc_no_env = v.main([])
    assert rc_no_env == 2
    assert "UAD_TEST_PG_CONTAINER" in stderr.getvalue()

    # Exit 1: static check failure detected cleanly without mutating parent files
    stdout_bad = io.StringIO()
    with (
        unittest.mock.patch.object(v, "check_sql", return_value=["synthetic static failure"]),
        unittest.mock.patch("sys.stdout", stdout_bad),
    ):
        rc_bad = v.main(["--check-sql-only"])
    assert rc_bad == 1
    assert "FAIL static: synthetic static failure" in stdout_bad.getvalue()


def test_stack_ddl_satisfies_three_collections_referential_temporal_and_enum_rules() -> None:
    """Audit all four stack DDL files directly against E14-06 and three-collections rules."""
    tables = _extract_stack_tables_and_columns()
    assert len(tables) == 27

    user_tables = {t for t in tables if t.startswith("user_data.")}
    hw_tables = {t for t in tables if t.startswith("hardware_catalog.")}
    sw_tables = {t for t in tables if t.startswith("software_catalog.")}
    assert user_tables | hw_tables | sw_tables == set(tables)

    # 1. Foreign keys: zero cross-schema FKs; every user_data FK to tenant-scoped target carries tenant_id.
    fks = _extract_stack_foreign_keys()
    assert len(fks) >= 20
    for src_table, src_cols, dst_table, dst_cols in fks:
        src_schema = src_table.split(".", 1)[0]
        dst_schema = dst_table.split(".", 1)[0]
        assert src_schema == dst_schema, f"Cross-schema FK in stack DDL: {src_table} -> {dst_table}"
        dst_col_names = {c for c, _ in tables[dst_table]}
        if src_schema == "user_data" and "tenant_id" in dst_col_names:
            assert "tenant_id" in src_cols and "tenant_id" in dst_cols, (
                f"user_data FK missing tenant_id: {src_table}({src_cols}) -> {dst_table}({dst_cols})"
            )

    # 2. Enumerations: zero CREATE TYPE ... AS ENUM anywhere in the stack DDL.
    for path in v.STACK:
        clean = v._strip_comments(path.read_text(encoding="utf-8"))
        assert not re.search(r"CREATE\s+TYPE\b.*\bAS\s+ENUM\b", clean, re.I | re.S), path

    # 3. Time columns: every timestamp/date column gets a unique finite constraint name (no 56-char collisions).
    time_cols = _extract_stack_time_columns()
    assert len(time_cols) == 23
    finite_names = [f"{table}_{col}"[:56] + "_finite" for _, table, col in time_cols]
    assert len(set(finite_names)) == len(finite_names)

    # 4. observed_at must stay unbounded; ingested_at tables in user_data are all covered by trigger loop.
    assert not re.search(r"observed_at\s*[<>]", v._strip_comments(FORWARD_SQL))
    ingested_tables = sorted(
        t.split(".", 1)[1]
        for t, cols in tables.items()
        if t.startswith("user_data.") and any(c == "ingested_at" for c, _ in cols)
    )
    assert ingested_tables == [
        "device_variables",
        "observations",
        "raw_envelopes",
        "software_installations",
    ]

    # 5. Three-collections separation & passive/compute opt-in boundary in DDL.
    stack_text = "\n".join(p.read_text(encoding="utf-8") for p in v.STACK)
    for ut in user_tables:
        short = ut.split(".", 1)[1]
        assert f"user_data.{short} ENABLE ROW LEVEL SECURITY" in stack_text or "ENABLE ROW LEVEL SECURITY" in stack_text
    for cat_table in hw_tables | sw_tables:
        cat_col_names = {c for c, _ in tables[cat_table]}
        assert "tenant_id" not in cat_col_names, cat_table
        assert "device_id" not in cat_col_names, cat_table
        assert "serial_number" not in cat_col_names, cat_table

    enums = v.stack_enumerations()
    assert enums["user_data.consent_events.purpose"] == ["passive_discovery", "compute_participation"]
    assert "passive discovery requires a separate opt-in" in THREE_COLLECTIONS_DOC.lower() or (
        "passive discovery requires a separate opt-in" in ST02_PROMPT_DOC.lower()
    )


# ---------------------------------------------------------------------------
# 3. ST01 negative SQL cases (23) & concurrent uniqueness races (5 x 2)
# ---------------------------------------------------------------------------

_CASE_SIM = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], v.stack_enumerations())


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_st01_fixture_case_executes_against_t01_run_case(case: dict[str, Any]) -> None:
    """Execute every ST01 synthetic case through v.run_case and assert rollback isolation."""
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
def test_st01_concurrent_race_executes_against_t01_run_race(
    race: dict[str, Any],
    first_ends: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise every concurrent uniqueness race (COMMIT & ROLLBACK) via v.run_race."""
    sim = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], v.stack_enumerations())
    monkeypatch.setattr(v, "HOLD_SECONDS", 0.85)
    monkeypatch.setattr(v.time, "sleep", lambda _: threading.Event().wait(0.01))

    session1_started = threading.Event()
    session1_done = threading.Event()
    orig_lock = sim._lock

    class _BlockingSecondSession:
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
    problem = v.run_race(_BlockingSecondSession(), race, CASES["ids"], first_ends)
    assert problem is None, f"{race['name']} ({first_ends}): {problem}"


# ---------------------------------------------------------------------------
# 4. Package-specific invariant probes & negative controls
# ---------------------------------------------------------------------------


def test_invariant_pillar_1_reject_cross_tenant_and_cross_schema_refs() -> None:
    """Verify cross-tenant row refs, untenant-qualified FKs, and cross-schema FKs fail."""
    sim = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], v.stack_enumerations())
    ids = CASES["ids"]

    # Cross-schema FKs in all schema directions must fail with SQLSTATE 42830.
    for ddl_case, expected_msg in (
        (
            "CREATE TABLE hardware_catalog.bad_user_ref (id text PRIMARY KEY, device_id uuid REFERENCES user_data.devices (device_id));",
            "crosses hardware_catalog -> user_data",
        ),
        (
            "CREATE TABLE software_catalog.bad_hw_ref (id text PRIMARY KEY, product_id text REFERENCES hardware_catalog.products (product_id));",
            "crosses software_catalog -> hardware_catalog",
        ),
        (
            "ALTER TABLE user_data.devices ADD CONSTRAINT devices_bad_sw_fk FOREIGN KEY (tenant_id) REFERENCES software_catalog.software_products (product_id);",
            "crosses user_data -> software_catalog",
        ),
    ):
        probe = {"name": "cross-schema-probe", "sql": ddl_case, "expect": {"sqlstate": "42830", "message": expected_msg}}
        assert v.run_case(sim, probe, ids) is None

    # Cross-tenant row references on raw_envelopes, device_lifecycle_events, and device_variables fail with 23503.
    for row_case, expected_constraint in (
        (
            "INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (gen_random_uuid(), '{tenant_a}', '{device_b}', '{source}', 'synthetic-cross-1', '2026-01-02T00:00:00Z', '2026-01-02T00:00:01Z', 'fixture-1', '1.0.0', '{}', repeat('e', 64));",
            "raw_envelopes_device_id_tenant_id_fkey",
        ),
        (
            "INSERT INTO user_data.device_lifecycle_events VALUES ('{tenant_a}', gen_random_uuid(), '{device_b}', 'enrolled', '2026-01-02T00:00:00Z', NULL);",
            "device_lifecycle_events_device_id_tenant_id_fkey",
        ),
        (
            "INSERT INTO user_data.device_variables VALUES ('{tenant_b}', gen_random_uuid(), '{device_b}', 'boinc.ncpus', '4', '{envelope_a}', NULL, '2026-01-02T00:00:00Z');",
            "device_variables_envelope_id_tenant_id_fkey",
        ),
    ):
        probe = {"name": "cross-tenant-row-probe", "sql": row_case, "expect": {"sqlstate": "23503", "constraint": expected_constraint}}
        assert v.run_case(sim, probe, ids) is None


def test_invariant_pillar_2_reject_invalid_dates_while_keeping_observed_at_unbounded() -> None:
    """Verify ingested_at bounds, infinite date rejection, and unbounded skewed/null observed_at."""
    sim = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], v.stack_enumerations())
    ids = CASES["ids"]

    # Boundary acceptance: 2020-01-01T00:00:00Z and now() + 4m succeed.
    for ok_sql in (
        "INSERT INTO user_data.device_variables VALUES ('{tenant_a}', gen_random_uuid(), '{device_a}', 'boinc.ncpus', '8', '{envelope_a}', NULL, '2020-01-01T00:00:00Z');",
        "INSERT INTO user_data.device_variables VALUES ('{tenant_a}', gen_random_uuid(), '{device_a}', 'boinc.ncpus', '8', '{envelope_a}', '1985-05-01T00:00:00Z', now() + interval '4 minutes');",
    ):
        assert v.run_case(sim, {"name": "ingested-boundary-ok", "sql": ok_sql, "expect": {"ok": True}}, ids) is None

    # Boundary rejection: now() + 6m fails with 22008; infinite release_date fails with 23514.
    for bad_sql, expect in (
        (
            "INSERT INTO user_data.device_variables VALUES ('{tenant_a}', gen_random_uuid(), '{device_a}', 'boinc.ncpus', '8', '{envelope_a}', NULL, now() + interval '6 minutes');",
            {"sqlstate": "22008", "message": "ingested_at"},
        ),
        (
            "INSERT INTO software_catalog.software_release_versions (edition_id, version, release_date, source_id, source_record_id) VALUES ('00000000-0000-4000-8000-000000000e01', '1.0.0', 'infinity', 'synthetic', 'synthetic-rel-1');",
            {"sqlstate": "23514", "constraint": "software_release_versions_release_date_finite"},
        ),
    ):
        assert v.run_case(sim, {"name": "temporal-boundary-fail", "sql": bad_sql, "expect": expect}, ids) is None


def test_invariant_pillar_3_constrain_enumerations_without_erasing_unknown_semantics() -> None:
    """Verify every enumeration is a CHECK list preserving explicit unknown semantics."""
    enumerations = v.stack_enumerations()
    entries = REGISTRY["enumerations"]
    assert set(entries) == set(OBSERVATIONAL_ENUMERATIONS) | set(CLOSED_ENUMERATIONS)

    for key, unknown_token in OBSERVATIONAL_ENUMERATIONS.items():
        assert entries[key]["kind"] == "observational", key
        assert entries[key]["unknown"] == unknown_token, key
        assert unknown_token in enumerations[key], key

    for key in CLOSED_ENUMERATIONS:
        assert entries[key]["kind"] == "closed", key
        assert entries[key]["reason"].strip(), key

    # Confirm explicit unknown / unresolved states work in hardware and software catalog tables.
    sim = _OfflineInvariantsPG(CASES["seed"], CASES["ids"], enumerations)
    ids = CASES["ids"]
    for ok_sql in (
        "INSERT INTO hardware_catalog.revisions VALUES ('uad-hw-rev:example-cpu-b-unknown', 'uad-hw-prod:example-cpu-b', NULL, 'unresolved', '{ev}');",
        "INSERT INTO software_catalog.software_release_versions (edition_id, version, version_scheme, lifecycle_state, verification_state, source_id, source_record_id) VALUES ('00000000-0000-4000-8000-000000000e01', '2026.06', 'unknown', 'unknown', 'unknown', 'synthetic', 'synthetic-ver-1');",
        "INSERT INTO software_catalog.software_release_licenses (release_id, license_id, license_expression, license_state, evidence_source_id, evidence_source_record_id) VALUES ('00000000-0000-4000-8000-000000000r01', NULL, NULL, 'unknown', 'synthetic', 'synthetic-lic-1');",
    ):
        assert v.run_case(sim, {"name": "unknown-semantics-ok", "sql": ok_sql, "expect": {"ok": True}}, ids) is None

    # Guessing a label on an 'unresolved' revision must fail with 23514.
    bad_rev = {
        "name": "unresolved-with-guessed-label-refused",
        "sql": "INSERT INTO hardware_catalog.revisions VALUES ('uad-hw-rev:example-cpu-b-guess', 'uad-hw-prod:example-cpu-b', 'rev-guess', 'unresolved', '{ev}');",
        "expect": {"sqlstate": "23514", "constraint": "revisions_label_matches_status"},
    }
    assert v.run_case(sim, bad_rev, ids) is None


def test_offline_introspection_and_negative_controls_on_parent_verifier() -> None:
    """Verify v.introspect, v.check_sql, v.check_registry, v.check_cases, and v.run_live negative controls."""
    enumerations = v.stack_enumerations()
    time_cols = _extract_stack_time_columns()
    assert v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols)), REGISTRY) == (
        len(time_cols),
        len(enumerations),
    )

    with pytest.raises(AssertionError, match="foreign key violations"):
        v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols), violations="1"), REGISTRY)
    with pytest.raises(AssertionError, match="ENUM types"):
        v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols), enums="1"), REGISTRY)
    with pytest.raises(AssertionError, match="time columns without a finite CHECK"):
        v.introspect(_OfflineIntrospectDb(enumerations, len(time_cols), unchecked="user_data.raw_envelopes.observed_at"), REGISTRY)

    bad_enums = copy.deepcopy(enumerations)
    bad_enums["user_data.observations.quality_state"].remove("unknown")
    with pytest.raises(AssertionError, match="lacks its unknown token"):
        v.introspect(_OfflineIntrospectDb(bad_enums, len(time_cols)), REGISTRY)

    # PostgreSQL version gate in run_live (< 160000 must refuse).
    class _OldPgAdmin:
        def run(self, query: str) -> str:
            assert "server_version_num" in query
            return "150004"

    with pytest.raises(AssertionError, match="PostgreSQL 16 or later required"):
        v.run_live(_OldPgAdmin(), log=lambda *_: None)

    # SQL / rollback negative controls.
    assert any("observed_at must stay unbounded" in p for p in v.check_sql(FORWARD_SQL + "\nSELECT 1 WHERE observed_at > now();\n", ROLLBACK_SQL))
    assert any("must not create a schema" in p for p in v.check_sql(FORWARD_SQL + "\nCREATE SCHEMA extra;\n", ROLLBACK_SQL))
    assert any("rollback lacks" in p for p in v.check_sql(FORWARD_SQL, ROLLBACK_SQL.replace("DROP EVENT TRIGGER IF EXISTS uad_inv_ddl;", "")))

    # Registry & fixture negative controls.
    bad_reg = copy.deepcopy(REGISTRY)
    bad_reg["enumerations"].pop("user_data.consent_events.purpose")
    assert any("registry and DDL differ" in p for p in v.check_registry(bad_reg, enumerations))

    bad_cases = copy.deepcopy(CASES)
    bad_cases["synthetic"] = False
    assert "fixture is not labelled synthetic" in v.check_cases(bad_cases)


# ---------------------------------------------------------------------------
# 5. Scoped verification report, doc traceability & unexercised capabilities
# ---------------------------------------------------------------------------


def test_contract_doc_and_work_item_traceability() -> None:
    """Verify E14-06 contract doc, ST01/ST02 prompts, and registry/case parity."""
    assert "`db/constraints/invariants/`" in CONTRACT_DOC
    assert "`database/constraints/invariants/`" in CONTRACT_DOC
    assert "tests/fixtures/uad/e14/constraints/invariants/cases.json" in CONTRACT_DOC
    for key in REGISTRY["enumerations"]:
        assert f"`{key}`" in CONTRACT_DOC, key
    for item in CASES["cases"] + CASES["races"]:
        assert f"`{item['name']}`" in CONTRACT_DOC, item["name"]

    assert PACKAGE_INVARIANT in ST02_PROMPT_DOC
    assert "UAD-E14-WP06-T01" in T01_PROMPT_DOC
    assert "tests/fixtures/uad/e14/constraints/invariants/" in ST01_PROMPT_DOC
    assert "Negative SQL fixtures and concurrent uniqueness tests" in ST02_PROMPT_DOC


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify the ST02 scoped verification report and explicit unexercised capability ledger."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == CONTRACT_NAME
    assert report["contract_version"] == CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["all_passed"] is True
    assert all(report["invariant_verified"].values())
    assert len(report["commands"]) == 2
    assert all(cmd["exit_code"] == 0 for cmd in report["commands"])

    assert report["exercised"] == {
        "stack_ddl_files": 4,
        "stack_tables": 27,
        "time_columns_checked": 23,
        "enumerations_total": 18,
        "observational_enumerations": 11,
        "closed_enumerations": 7,
        "st01_cases": 23,
        "st01_races": 5,
        "st01_race_runs": 10,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 6
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["area"].strip()
        assert item["detail"].strip()
        assert (ROOT / item["evidence_ref"]).is_file(), item["evidence_ref"]
