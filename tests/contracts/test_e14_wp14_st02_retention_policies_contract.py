"""Offline stdlib-only contract verification suite for UAD-E14-WP14-T01-ST02 (#1100).

Verifies the E14-14 Retention Policy Contract
(``docs/architecture/contracts/e14-14-retention-policy.md``) and parent T01
deliverables (``database/retention/retention_policy.py``,
``database/retention/retention_schema.sql``,
``database/retention/retention_schema_rollback.sql``, #1081) against the sibling
ST01 synthetic fixtures under ``tests/fixtures/uad/e14/retention/policy/`` (#1099)
and upstream E14 storage / three-collections contracts.

Package-specific invariant verified:
    Expire eligible material per tenant policy; preserve audit counts and legal
    hold precedence without retaining excluded data.

Python 3.12+ standard library only (plus pytest test runner), 100% offline, zero
live network or subprocess I/O, synthetic data only. Records explicit
unexercised capabilities without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
from dataclasses import fields
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]

ISSUE_NUMBER = 1100
WORK_ITEM_ID = "UAD-E14-WP14-T01-ST02"
PARENT_ISSUE_NUMBER = 1081
PARENT_WORK_ITEM_ID = "UAD-E14-WP14-T01"
SIBLING_ISSUE_NUMBER = 1099
SIBLING_WORK_ITEM_ID = "UAD-E14-WP14-T01-ST01"
CONTRACT_NAME = "uad.e14.retention.policy"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Expire eligible material per tenant policy; preserve audit counts and legal "
    "hold precedence without retaining excluded data."
)

T01_DIR = ROOT / "database" / "retention"
MODULE_PATH = T01_DIR / "retention_policy.py"
FORWARD_SQL_PATH = T01_DIR / "retention_schema.sql"
ROLLBACK_SQL_PATH = T01_DIR / "retention_schema_rollback.sql"
PARENT_TEST_PATH = T01_DIR / "test_retention_policy.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "retention" / "policy"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp14_st01_retention_policies.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-14-retention-policy.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
STORAGE_SQL_PATH = ROOT / "database" / "architecture" / "storage" / "storage.sql"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP14-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP14-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP14-T01-ST02.md"

DAY = timedelta(days=1)
FORBIDDEN_PAYLOAD_FIELDS = frozenset({"payload", "raw_value", "normalized_value"})
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-PG16-DDL-AND-RLS",
        "area": "Live PostgreSQL 16+ container execution (test_sql_applies_rolls_back_and_reapplies_on_postgres)",
        "detail": (
            "UAD_TEST_PG_CONTAINER is unset in 100% offline execution; applying "
            "retention_schema.sql, rolling back with retention_schema_rollback.sql, "
            "and kernel-level SET LOCAL ROLE uad_retention_worker / forced RLS catalog "
            "enforcement are verified statically and via the offline PostgreSQL 16 simulator."
        ),
        "evidence_ref": "database/retention/test_retention_policy.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-ADR0003-NUMERIC-RETENTION-DURATIONS",
        "area": "Production per-tenant numeric TTL durations",
        "detail": (
            "Per Contract Section 2 and Section 8 (ADR 0003), retention_policy.py and "
            "retention_schema.sql enforce explicit non-default TTLs per class; actual "
            "production duration choices await user and operational evidence."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "Retention durations per tenant",
    },
    {
        "capability_id": "UNEXERCISED-LEGAL-HOLD-AUTHORIZATION-WORKFLOW",
        "area": "Legal hold placement/release authorization and actor governance",
        "detail": (
            "Contract Section 8 defers who is authorized to insert or release "
            "user_data.legal_holds rows and how that authorization is audited; "
            "T01/ST02 verifies engine and schema hold enforcement once placed."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "places and releases legal holds",
    },
    {
        "capability_id": "UNEXERCISED-SUBJECT-DELETION-REQUESTS-AND-RECEIPTS",
        "area": "E16 subject deletion request workflow and deletion receipts",
        "detail": (
            "Subject deletion requests and cryptographic deletion receipts belong to "
            "the E16 lifecycle issues and are outside the E14-14 retention contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "Subject deletion requests",
    },
    {
        "capability_id": "UNEXERCISED-IN-ARCHIVE-BACKUP-PAYLOAD-REDACTION",
        "area": "Selective record removal inside backup artifact archives",
        "detail": (
            "Contract Section 8 excludes mutating contents inside existing backup blobs; "
            "platform_backups expire as whole artifacts by TTL and restores are filtered "
            "by reconcile_restore() before promotion."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "inside backup artifacts",
    },
    {
        "capability_id": "UNEXERCISED-NUMBERED-RELEASE-MIGRATION-SEQUENCE",
        "area": "Numbered migration registration alongside base user_data DDL",
        "detail": (
            "Contract Section 6 notes retention_schema.sql is not yet numbered in the "
            "database/migrate/releases sequence pending base user_data migration landing."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "migration sequence",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-PATH",
        "area": "Nested tests/contracts/uad/e14/retention/policy/ directory layout",
        "detail": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e14_wp14_st02_retention_policies_contract.py with "
            "zero __init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP14-T01-ST02.md",
        "contract_keyword": "tests/contracts/uad/e14/retention/policy/",
    },
)


def _load_t01_module(
    source: str | None = None,
    name: str = "retention_policy_st02_1100",
) -> Any:
    """Load parent T01 retention_policy.py, registering sys.modules before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot build module spec for {MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


rp = _load_t01_module()
FORWARD_SQL = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
STORAGE_SQL = STORAGE_SQL_PATH.read_text(encoding="utf-8")
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
T0 = datetime.fromisoformat(CASES_DATA["t0"])


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capabilities for the ST02 verification report."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every test executes 100% offline with zero network or subprocess I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: socket.create_connection forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urllib.request.urlopen forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess.run forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess.Popen forbidden"),
        ),
    ):
        yield


# --- Shared builders -------------------------------------------------------


def _ts(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    return datetime.fromisoformat(raw)


def _build_policy(mod: Any, spec: dict[str, Any]) -> Any:
    ttl = {mod.RetentionClass(k): v * DAY for k, v in spec["ttl_days"].items()}
    return mod.TenantPolicy(
        tenant_id=spec["tenant_id"],
        ttl=ttl,
        consent_grace=spec.get("consent_grace_days", 0) * DAY,
    )


def _build_record(mod: Any, spec: dict[str, Any]) -> Any:
    return mod.Record(
        record_id=spec["record_id"],
        tenant_id=spec["tenant_id"],
        record_class=mod.RetentionClass(spec["record_class"]),
        created_at=_ts(spec["created_at"]),
        payload_sha256=spec["payload_sha256"],
        device_id=spec.get("device_id"),
        source_id=spec.get("source_id"),
        source_record_id=spec.get("source_record_id"),
    )


def _build_consent(mod: Any, spec: dict[str, Any]) -> Any:
    return mod.Consent(
        tenant_id=spec["tenant_id"],
        device_id=spec.get("device_id"),
        revoked_at=_ts(spec.get("revoked_at")),
    )


def _build_hold(mod: Any, spec: dict[str, Any]) -> Any:
    return mod.LegalHold(
        hold_id=spec["hold_id"],
        tenant_id=spec["tenant_id"],
        scope=spec["scope"],
        target_id=spec.get("target_id"),
        placed_at=_ts(spec["placed_at"]),
        released_at=_ts(spec.get("released_at")),
    )


def _actions_map(report: Any) -> dict[str, str]:
    return {d.record_id: d.action.value for d in report.decisions}


def _details_map(report: Any) -> dict[str, str]:
    return {d.record_id: d.detail for d in report.decisions}


def _expected_counts(entries: list[dict[str, Any]], key_field: str = "action") -> dict[tuple[str, str, str], int]:
    return {(e["tenant_id"], e["record_class"], e[key_field]): e["count"] for e in entries}


_UNSET = object()


def _sample_record(
    mod: Any = rp,
    *,
    tenant: str | None = None,
    record_id: str | None = None,
    record_class: Any = None,
    device_id: Any = _UNSET,
    created_at: datetime = T0,
) -> Any:
    resolved_device = CASES_DATA["ids"]["device_alpha_1"] if device_id is _UNSET else device_id
    return mod.Record(
        record_id=record_id or CASES_DATA["ids"]["rec_01"],
        tenant_id=tenant or CASES_DATA["ids"]["tenant_alpha"],
        record_class=record_class or mod.RetentionClass.RAW_DATA,
        created_at=created_at,
        payload_sha256="d46218dd23f831e41a1fc49b947bdacbc1699e02745d6bbdccd0cb3a067ea813",
        device_id=resolved_device,
        source_id=CASES_DATA["ids"]["source_synthetic"],
        source_record_id="synthetic-retention-1",
    )


def _complete_policy(mod: Any = rp, tenant: str | None = None, *, grace_days: int = 2) -> Any:
    return mod.TenantPolicy(
        tenant_id=tenant or CASES_DATA["ids"]["tenant_alpha"],
        ttl={
            mod.RetentionClass.RAW_DATA: 30 * DAY,
            mod.RetentionClass.PROJECTED_HISTORY: 90 * DAY,
            mod.RetentionClass.AUDIT_LOGS: 365 * DAY,
            mod.RetentionClass.PLATFORM_BACKUPS: 35 * DAY,
        },
        consent_grace=grace_days * DAY,
    )


def _check_retention_ddl_contracts(forward_sql: str, rollback_sql: str, mod: Any = rp) -> list[str]:
    problems: list[str] = []
    if "CREATE SCHEMA IF NOT EXISTS user_data;" not in forward_sql:
        problems.append("missing CREATE SCHEMA IF NOT EXISTS user_data")
    if "REVOKE ALL ON SCHEMA user_data FROM PUBLIC;" not in forward_sql:
        problems.append("missing REVOKE ALL ON SCHEMA user_data FROM PUBLIC")
    if "CREATE ROLE uad_retention_worker NOLOGIN;" not in forward_sql:
        problems.append("missing uad_retention_worker NOLOGIN role creation")

    tables = re.findall(r"CREATE TABLE user_data\.(\w+)", forward_sql)
    expected_tables = [
        "retention_policies",
        "consents",
        "legal_holds",
        "retention_tombstones",
        "retention_audit_counts",
    ]
    if tables != expected_tables:
        problems.append(f"unexpected tables: {tables!r} != {expected_tables!r}")
    for table in expected_tables:
        if f"ALTER TABLE user_data.{table} ENABLE ROW LEVEL SECURITY;" not in forward_sql:
            problems.append(f"missing ENABLE ROW LEVEL SECURITY for user_data.{table}")
        if f"ALTER TABLE user_data.{table} FORCE ROW LEVEL SECURITY;" not in forward_sql:
            problems.append(f"missing FORCE ROW LEVEL SECURITY for user_data.{table}")
        if f"CREATE POLICY tenant_isolation ON user_data.{table}" not in forward_sql:
            problems.append(f"missing tenant_isolation policy for user_data.{table}")
        if "NULLIF(current_setting('uad.tenant_id', true), '')::uuid" not in forward_sql:
            problems.append("missing uad.tenant_id RLS predicate")
        if f"DROP TABLE IF EXISTS user_data.{table};" not in rollback_sql:
            problems.append(f"missing DROP TABLE IF EXISTS user_data.{table}; in rollback")

    if "DROP ROLE uad_retention_worker;" not in rollback_sql:
        problems.append("missing DROP ROLE uad_retention_worker; in rollback")
    if "DROP SCHEMA" in rollback_sql:
        problems.append("rollback must not drop shared user_data schema")

    if re.search(r"\b(payload|raw_value|normalized_value)\s+(jsonb|bytea|text)", forward_sql):
        problems.append("forbidden payload column detected in retention schema")
    if re.search(r"\b(GRANT ALL|UPDATE|DELETE)\b", forward_sql):
        problems.append("forbidden grant/DML privilege detected in retention schema")

    classes_sql = "'" + "', '".join(c.value for c in mod.RetentionClass) + "'"
    if forward_sql.count(f"record_class IN ({classes_sql})") != 2:
        problems.append("record_class CHECK clauses do not match RetentionClass")
    tombstoned_sql = (
        "'"
        + "', '".join(
            c.value
            for c in (
                mod.RetentionClass.RAW_DATA,
                mod.RetentionClass.PROJECTED_HISTORY,
                mod.RetentionClass.PLATFORM_BACKUPS,
            )
        )
        + "'"
    )
    if f"record_class IN ({tombstoned_sql})" not in forward_sql:
        problems.append("retention_tombstones record_class CHECK mismatch")
    actions_sql = "'" + "', '".join(a.value for a in mod.Action) + "'"
    if f"action IN ({actions_sql})" not in forward_sql:
        problems.append("retention_audit_counts action CHECK mismatch")
    if "UNIQUE (tenant_id, record_id)" not in forward_sql:
        problems.append("missing UNIQUE (tenant_id, record_id) on retention_tombstones")
    return problems


# --- Offline PostgreSQL 16 retention schema simulator ----------------------


class SqlConstraintError(Exception):
    def __init__(self, sqlstate: str, constraint: str, message: str = "") -> None:
        super().__init__(f"{sqlstate}: {constraint}: {message}" if message else f"{sqlstate}: {constraint}")
        self.sqlstate = sqlstate
        self.constraint = constraint


def _split_sql_args(raw: str) -> list[str]:
    args: list[str] = []
    buf: list[str] = []
    in_quote = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "'":
            in_quote = not in_quote
            buf.append(ch)
        elif ch == "," and not in_quote:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        args.append("".join(buf).strip())
    return args


def _parse_sql_literal(token: str) -> Any:
    t = token.strip()
    if t.upper() == "NULL":
        return None
    if t.startswith("'") and t.endswith("'"):
        return t[1:-1]
    if t.lower().startswith("interval '") and t.endswith("'"):
        val = t[len("interval '") : -1].strip()
        if val == "0":
            return timedelta(0)
        m = re.fullmatch(r"(-?\d+)\s+days?", val)
        if m:
            return timedelta(days=int(m.group(1)))
    if re.fullmatch(r"-?\d+", t):
        return int(t)
    return t


class _OfflineRetentionPG:
    """Offline transactional PostgreSQL 16 simulator for user_data retention DDL."""

    VALID_CLASSES = ("raw_data", "projected_history", "audit_logs", "platform_backups")
    TOMBSTONED_CLASSES = ("raw_data", "projected_history", "platform_backups")
    VALID_ACTIONS = ("retained", "held", "expired_ttl", "expired_consent")
    VALID_REASONS = ("expired_ttl", "expired_consent")
    VALID_SCOPES = ("tenant", "device", "record")
    TABLES = (
        "retention_policies",
        "consents",
        "legal_holds",
        "retention_tombstones",
        "retention_audit_counts",
    )

    def __init__(self) -> None:
        self.schema_exists = False
        self.worker_role_exists = False
        self.tables: dict[str, list[dict[str, Any]]] = {}
        self.role = "postgres"
        self.tenant_setting: str = ""

    def apply_forward(self, sql: str) -> None:
        problems = _check_retention_ddl_contracts(sql, ROLLBACK_SQL)
        assert problems == [], f"invalid forward DDL: {problems}"
        self.schema_exists = True
        self.worker_role_exists = True
        self.tables = {tbl: [] for tbl in self.TABLES}

    def apply_rollback(self, sql: str) -> None:
        problems = _check_retention_ddl_contracts(FORWARD_SQL, sql)
        assert problems == [], f"invalid rollback DDL: {problems}"
        self.tables.clear()
        self.worker_role_exists = False

    def set_role(self, role: str) -> None:
        if role == "uad_retention_worker" and not self.worker_role_exists:
            raise SqlConstraintError("22023", "invalid_role", "role uad_retention_worker does not exist")
        self.role = role

    def set_tenant(self, tenant_id: str | None) -> None:
        self.tenant_setting = tenant_id or ""

    def _check_rls_write(self, table: str, tenant_id: str) -> None:
        if self.role == "postgres":
            return
        if self.role == "uad_retention_worker":
            if table in ("retention_policies", "consents", "legal_holds"):
                raise SqlConstraintError(
                    "42501",
                    "insufficient_privilege",
                    f"permission denied for table {table}",
                )
        if not self.tenant_setting or tenant_id != self.tenant_setting:
            raise SqlConstraintError(
                "42501",
                "insufficient_privilege",
                f"new row violates row-level security policy for table \"{table}\"",
            )

    def insert_sql(self, sql: str) -> None:
        m = re.match(
            r"^\s*INSERT\s+INTO\s+user_data\.(\w+)\s*(?:\(([^)]+)\))?\s*VALUES\s*\((.+)\)\s*;?\s*$",
            sql,
            re.IGNORECASE | re.DOTALL,
        )
        if m is None:
            raise AssertionError(f"Unrecognized INSERT SQL: {sql}")
        table = m.group(1)
        if table not in self.tables:
            raise SqlConstraintError("42P01", "undefined_table", f"user_data.{table} does not exist")
        cols = [c.strip() for c in m.group(2).split(",")] if m.group(2) else None
        vals = [_parse_sql_literal(tok) for tok in _split_sql_args(m.group(3))]

        if table == "retention_policies":
            col_names = cols or ["tenant_id", "record_class", "ttl", "consent_grace", "updated_at"]
            row = dict(zip(col_names, vals, strict=True))
            row.setdefault("consent_grace", timedelta(0))
            if row["record_class"] not in self.VALID_CLASSES:
                raise SqlConstraintError("23514", "retention_policies_record_class_check")
            if row["ttl"] < timedelta(0):
                raise SqlConstraintError("23514", "retention_policies_ttl_check")
            if row["consent_grace"] < timedelta(0):
                raise SqlConstraintError("23514", "retention_policies_consent_grace_check")
            self._check_rls_write(table, row["tenant_id"])
            if any(
                (r["tenant_id"], r["record_class"]) == (row["tenant_id"], row["record_class"])
                for r in self.tables[table]
            ):
                raise SqlConstraintError("23505", "retention_policies_pkey")
            self.tables[table].append(row)

        elif table == "consents":
            col_names = cols or ["consent_id", "tenant_id", "device_id", "purpose", "granted_at", "revoked_at"]
            row = dict(zip(col_names, vals, strict=True))
            if not row["purpose"]:
                raise SqlConstraintError("23514", "consents_purpose_check")
            if row["revoked_at"] is not None and _ts(row["revoked_at"]) < _ts(row["granted_at"]):  # type: ignore[operator]
                raise SqlConstraintError("23514", "consents_revoked_at_check")
            self._check_rls_write(table, row["tenant_id"])
            if any(r["consent_id"] == row["consent_id"] for r in self.tables[table]):
                raise SqlConstraintError("23505", "consents_pkey")
            self.tables[table].append(row)

        elif table == "legal_holds":
            col_names = cols or ["hold_id", "tenant_id", "scope", "target_id", "reason", "placed_at", "released_at"]
            row = dict(zip(col_names, vals, strict=True))
            if row["scope"] not in self.VALID_SCOPES:
                raise SqlConstraintError("23514", "legal_holds_scope_check")
            if not row["reason"]:
                raise SqlConstraintError("23514", "legal_holds_reason_check")
            if (row["scope"] == "tenant") != (row["target_id"] is None):
                raise SqlConstraintError("23514", "legal_holds_target_matches_scope")
            if row.get("released_at") is not None and _ts(row["released_at"]) < _ts(row["placed_at"]):  # type: ignore[operator]
                raise SqlConstraintError("23514", "legal_holds_released_at_check")
            self._check_rls_write(table, row["tenant_id"])
            if any(r["hold_id"] == row["hold_id"] for r in self.tables[table]):
                raise SqlConstraintError("23505", "legal_holds_pkey")
            self.tables[table].append(row)

        elif table == "retention_tombstones":
            col_names = cols or [
                "tombstone_id",
                "tenant_id",
                "record_class",
                "record_id",
                "device_id",
                "source_id",
                "source_record_id",
                "payload_sha256",
                "reason",
                "effective_at",
            ]
            row = dict(zip(col_names, vals, strict=True))
            if row["record_class"] not in self.TOMBSTONED_CLASSES:
                raise SqlConstraintError("23514", "retention_tombstones_record_class_check")
            if not SHA256_HEX_RE.fullmatch(str(row["payload_sha256"])):
                raise SqlConstraintError("23514", "retention_tombstones_payload_sha256_check")
            if row["reason"] not in self.VALID_REASONS:
                raise SqlConstraintError("23514", "retention_tombstones_reason_check")
            self._check_rls_write(table, row["tenant_id"])
            if any(r["tombstone_id"] == row["tombstone_id"] for r in self.tables[table]):
                raise SqlConstraintError("23505", "retention_tombstones_pkey")
            if any(
                (r["tenant_id"], r["record_id"]) == (row["tenant_id"], row["record_id"])
                for r in self.tables[table]
            ):
                raise SqlConstraintError("23505", "retention_tombstones_tenant_id_record_id_key")
            self.tables[table].append(row)

        elif table == "retention_audit_counts":
            col_names = cols or ["run_id", "run_at", "tenant_id", "record_class", "action", "record_count"]
            row = dict(zip(col_names, vals, strict=True))
            if row["record_class"] not in self.VALID_CLASSES:
                raise SqlConstraintError("23514", "retention_audit_counts_record_class_check")
            if row["action"] not in self.VALID_ACTIONS:
                raise SqlConstraintError("23514", "retention_audit_counts_action_check")
            if int(row["record_count"]) < 0:
                raise SqlConstraintError("23514", "retention_audit_counts_record_count_check")
            self._check_rls_write(table, row["tenant_id"])
            pk = (row["run_id"], row["tenant_id"], row["record_class"], row["action"])
            if any((r["run_id"], r["tenant_id"], r["record_class"], r["action"]) == pk for r in self.tables[table]):
                raise SqlConstraintError("23505", "retention_audit_counts_pkey")
            self.tables[table].append(row)

    def select_rows(self, table: str) -> list[dict[str, Any]]:
        if table not in self.tables:
            raise SqlConstraintError("42P01", "undefined_table", f"user_data.{table} does not exist")
        rows = list(self.tables[table])
        if self.role == "postgres":
            return rows
        if not self.tenant_setting:
            return []
        return [r for r in rows if r["tenant_id"] == self.tenant_setting]

    def mutate_or_delete(self, op: str, table: str) -> None:
        if self.role == "uad_retention_worker":
            raise SqlConstraintError("42501", "insufficient_privilege", f"permission denied ({op}) on {table}")


# --- 1. Layout, stdlib-only, synthetic gates, & contract alignment ---------


def test_layout_path_mapping_and_no_forbidden_init() -> None:
    """Verify parent T01, ST01 fixtures, ST02 contract, and repo layout constraints."""
    required = (
        MODULE_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        PARENT_TEST_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        STORAGE_SQL_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required:
        assert path.is_file(), f"Missing required artifact: {path}"

    assert not (ROOT / "db").exists()
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if no_init_dir.exists():
            assert not (no_init_dir / "__init__.py").exists(), no_init_dir

    for path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__)):
        matches = [p for p in ROOT.rglob(path.name) if ".git" not in p.parts]
        assert matches == [path], f"Basename {path.name} is not globally unique: {matches}"

    packages_dir = ROOT / "packages"
    if packages_dir.is_dir():
        for py_file in packages_dir.rglob("*.py"):
            rel_dirs = py_file.relative_to(packages_dir).parts[:-1]
            assert all("-" not in d for d in rel_dirs), f"Hyphenated dir in packages/: {py_file}"


def test_stdlib_only_imports_and_sys_modules_registration() -> None:
    """Verify stdlib-only imports in parent module & this suite, plus sys.modules registration."""
    stdlib_names = set(sys.stdlib_module_names)

    parent_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(parent_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, alias.name
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, node.module
            assert top not in FORBIDDEN_RUNTIME_IMPORTS, node.module

    suite_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    allowed_non_stdlib = {"pytest"}
    for node in ast.walk(suite_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names or top in allowed_non_stdlib, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names or top in allowed_non_stdlib, node.module

    loaded = _load_t01_module()
    assert "retention_policy_st02_1100" in sys.modules
    assert sys.modules["retention_policy_st02_1100"] is loaded


def test_fixture_bundle_metadata_and_synthetic_gates() -> None:
    """Verify ST01 fixture metadata, synthetic markers, and absence of secret material."""
    readme_text = README_PATH.read_text(encoding="utf-8")
    assert SIBLING_WORK_ITEM_ID in readme_text
    assert f"#{SIBLING_ISSUE_NUMBER}" in readme_text

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == CONTRACT_NAME
        assert payload["contract_version"] == CONTRACT_VERSION
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert str(rp.TOMBSTONE_NAMESPACE) == CASES_DATA["tombstone_namespace"]
    assert UUID_RE.fullmatch(str(rp.TOMBSTONE_NAMESPACE))

    assert {c["category"] for c in CASES} == {
        "virtual_clock_dry_run",
        "tenant_expiry",
        "legal_hold",
        "lineage_tombstone",
    }

    for fpath in (CASES_PATH, CONTROLS_PATH, README_PATH, FORWARD_SQL_PATH, ROLLBACK_SQL_PATH):
        text = fpath.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret-like pattern in {fpath}: {pat.pattern}"


def test_contract_doc_and_three_collections_alignment() -> None:
    """Verify contract doc aligns with three-collections, upstream storage.sql, and T01."""
    assert f"#{PARENT_ISSUE_NUMBER}" in CONTRACT_DOC
    assert "user_data" in CONTRACT_DOC
    assert "hardware_catalog" in CONTRACT_DOC and "software_catalog" in CONTRACT_DOC
    assert "Tenant retention never expires catalog records." in CONTRACT_DOC
    assert "Retention is a control-plane storage action. It never schedules collectors or compute work." in CONTRACT_DOC
    assert "CREATE SCHEMA hardware_catalog" in STORAGE_SQL
    assert "CREATE SCHEMA software_catalog" in STORAGE_SQL
    assert "uad.tenant_id" in STORAGE_SQL
    assert "User Data Collection" in THREE_COLLECTIONS_DOC
    assert "Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "Universal Software Catalog" in THREE_COLLECTIONS_DOC

    # Confirm catalog classes are structurally excluded from RetentionClass
    classes = {c.value for c in rp.RetentionClass}
    assert classes == {"raw_data", "projected_history", "audit_logs", "platform_backups"}
    assert classes.isdisjoint({"hardware_catalog", "software_catalog"})


# --- 2. Positive ST01 fixture cases ----------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_st01_positive_fixture_cases_against_t01_engine(case: dict[str, Any]) -> None:
    """Execute every ST01 synthetic positive case against RetentionEngine and assert counts/tombstones."""
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    for pol in case.get("policies", []):
        eng.set_policy(_build_policy(rp, pol))

    name = case["name"]

    if name == "virtual-clock-dry-run-and-commit-parity":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        previous_dry = None
        for step in case["steps"]:
            clock.advance(step["advance_days"] * DAY)
            report = eng.sweep(dry_run=step["dry_run"])
            exp = step["expect"]
            assert report.at == _ts(exp["at"])
            assert report.dry_run is step["dry_run"]
            assert _actions_map(report) == exp["actions"]
            assert [t.record_id for t in report.tombstones] == exp["tombstone_record_ids"]
            assert sorted(eng.records) == sorted(exp["remaining_record_ids"])
            assert len(eng.tombstones) == exp["committed_tombstone_count"]
            assert len(eng.audit_counts) == exp["committed_audit_runs"]
            assert sum(report.counts.values()) == len(report.decisions)
            if step.get("matches_previous_dry_run"):
                assert previous_dry is not None
                assert report.decisions == previous_dry.decisions
                assert report.tombstones == previous_dry.tombstones
                assert report.counts == previous_dry.counts
            if "counts" in exp:
                assert report.counts == _expected_counts(exp["counts"])
                assert eng.audit_counts[-1] == report.counts
            if step["dry_run"]:
                previous_dry = report

    elif name == "per-class-ttl-exact-boundaries":
        records_by_id = {r["record_id"]: _build_record(rp, r) for r in case["records"]}
        for rec in records_by_id.values():
            eng.add(rec)
        exp = case["expect_boundary_checks"]
        for rid in exp["positive_ttl_record_ids"]:
            rec = records_by_id[rid]
            ttl = eng.policies[rec.tenant_id].ttl[rec.record_class]
            assert eng.decide(rec, rec.created_at + ttl - timedelta(seconds=1)).action is rp.Action.RETAINED
            assert eng.decide(rec, rec.created_at + ttl).action is rp.Action.EXPIRED_TTL
        zero_rec = records_by_id[exp["zero_ttl_record_id"]]
        assert eng.decide(zero_rec, zero_rec.created_at).action.value == exp["zero_ttl_action_at_creation"]

    elif name == "legal-hold-precedence-record-device-tenant-scopes":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        for con in case["consents"]:
            eng.set_consent(_build_consent(rp, con))
        for hold in case["holds"]:
            eng.place_hold(_build_hold(rp, hold))
        clock.advance(case["advance_days"] * DAY)
        report = eng.sweep(dry_run=False)
        exp = case["expect"]
        assert _actions_map(report) == exp["actions"]
        details = _details_map(report)
        for rid, expected_detail in exp["details"].items():
            assert details[rid] == expected_detail
        assert [t.record_id for t in eng.tombstones] == exp["tombstone_record_ids"]
        assert sorted(eng.records) == sorted(exp["remaining_record_ids"])
        assert sum(report.counts.values()) == len(case["records"])

    elif name == "legal-hold-lifecycle-release-allows-expiry":
        rec = _build_record(rp, case["records"][0])
        eng.add(rec)
        for con in case["consents"]:
            eng.set_consent(_build_consent(rp, con))
        hold = _build_hold(rp, case["hold"])
        eng.place_hold(hold)
        exp = case["expect"]

        assert eng.decide(rec, T0).action.value == exp["before_placed_action"]

        clock.advance(400 * DAY)
        active_report = eng.sweep(dry_run=False)
        assert _actions_map(active_report) == {rec.record_id: exp["active_at_day_400_action"]}
        assert eng.tombstones == []

        eng.release_hold(hold.hold_id)
        clock.advance(DAY)
        released_report = eng.sweep(dry_run=False)
        assert _actions_map(released_report) == {rec.record_id: exp["after_release_action"]}
        assert eng.records == {}
        assert [t.tombstone_id for t in eng.tombstones] == [exp["tombstone_id"]]
        assert len(eng.audit_counts) == 2

    elif name == "tenant-expiry-independent-policies":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        clock.advance(case["advance_days"] * DAY)
        report = eng.sweep(dry_run=False)
        exp = case["expect"]
        assert _actions_map(report) == exp["actions"]
        assert [t.tombstone_id for t in eng.tombstones] == exp["tombstone_ids"]
        assert report.counts == _expected_counts(exp["counts"])
        assert len(eng.records) == 1

    elif name == "consent-revocation-grace-and-class-scoping":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        for con in case["consents"]:
            eng.set_consent(_build_consent(rp, con))
        exp = case["expect"]
        clock.advance(3 * DAY - timedelta(seconds=1))
        assert _actions_map(eng.sweep(dry_run=True)) == exp["before_grace_end_actions"]
        clock.advance(timedelta(seconds=1))
        assert _actions_map(eng.sweep(dry_run=True)) == exp["at_grace_end_actions"]
        assert eng.tombstones == []
        assert eng.audit_counts == []

    elif name == "lineage-tombstone-provenance-and-audit-counts":
        for rec in case["records"]:
            eng.add(_build_record(rp, rec))
        clock.advance(case["advance_days"] * DAY)
        report = eng.sweep(dry_run=False)
        exp = case["expect"]
        tomb_field_names = {f.name for f in fields(rp.Tombstone)}
        assert tomb_field_names.isdisjoint(set(exp["forbidden_tombstone_fields"]))
        assert len(report.tombstones) == len(exp["tombstones"])

        actual_by_rid = {t.record_id: t for t in report.tombstones}
        for exp_t in exp["tombstones"]:
            actual = actual_by_rid[exp_t["record_id"]]
            assert actual.tombstone_id == exp_t["tombstone_id"]
            assert actual.tenant_id == exp_t["tenant_id"]
            assert actual.record_class.value == exp_t["record_class"]
            assert actual.device_id == exp_t["device_id"]
            assert actual.source_id == exp_t["source_id"]
            assert actual.source_record_id == exp_t["source_record_id"]
            assert actual.payload_sha256 == exp_t["payload_sha256"]
            assert actual.reason.value == exp_t["reason"]
            assert actual.effective_at == _ts(exp["effective_at"])
            expected_v5 = str(
                uuid.uuid5(rp.TOMBSTONE_NAMESPACE, f"{exp_t['tenant_id']}:{exp_t['record_id']}")
            )
            assert actual.tombstone_id == expected_v5
        assert report.counts == _expected_counts(exp["counts"])
        assert eng.audit_counts == [report.counts]
        assert eng.records == {}

    elif name == "restore-reconciliation-tombstones-expiry-and-holds":
        live = [_build_record(rp, r) for r in case["live_records"]]
        snap_only = [_build_record(rp, r) for r in case["snapshot_only_records"]]
        for rec in live:
            eng.add(rec)
        clock.advance(case["sweep_at_days"] * DAY)
        eng.sweep(dry_run=False)
        records_before_restore = dict(eng.records)
        tombstones_before_restore = list(eng.tombstones)
        audits_before_restore = list(eng.audit_counts)
        for h in case["post_sweep_holds"]:
            eng.place_hold(
                rp.LegalHold(
                    hold_id=h["hold_id"],
                    tenant_id=h["tenant_id"],
                    scope=h["scope"],
                    target_id=h["target_id"],
                    placed_at=clock.now(),
                )
            )
        clock.advance(case["restore_advance_days"] * DAY)
        restore = eng.reconcile_restore(case["backup_id"], live + snap_only)
        exp = case["expect"]
        assert restore.backup_id == case["backup_id"]
        assert restore.kept == tuple(sorted(exp["kept"]))
        assert restore.removed == tuple(sorted(exp["removed"]))
        assert restore.held == tuple(sorted(exp["held"]))
        assert restore.counts == _expected_counts(exp["counts"], key_field="bucket")
        assert sum(restore.counts.values()) == len(live) + len(snap_only)
        assert eng.records == records_before_restore
        assert eng.tombstones == tombstones_before_restore
        assert eng.audit_counts == audits_before_restore

    else:
        pytest.fail(f"Unhandled case: {name!r}")


# --- 3. Package-specific invariant & boundary edge cases -------------------


def test_sweep_defaults_to_dry_run_and_preserves_cumulative_audit_counts() -> None:
    """Default sweep() is dry_run=True; consecutive commits append historical audit counts."""
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    eng.set_policy(_complete_policy(grace_days=0))
    raw_rec = _sample_record(record_id=CASES_DATA["ids"]["rec_01"], record_class=rp.RetentionClass.RAW_DATA)
    audit_rec = _sample_record(
        record_id=CASES_DATA["ids"]["rec_03"],
        record_class=rp.RetentionClass.AUDIT_LOGS,
        device_id=None,
    )
    eng.add(raw_rec)
    eng.add(audit_rec)

    default_report = eng.sweep()
    assert default_report.dry_run is True
    assert eng.audit_counts == []
    assert len(eng.records) == 2

    clock.advance(30 * DAY)
    first_commit = eng.sweep(dry_run=False)
    assert first_commit.counts == {
        (raw_rec.tenant_id, "raw_data", "expired_ttl"): 1,
        (audit_rec.tenant_id, "audit_logs", "retained"): 1,
    }
    assert list(eng.records) == [audit_rec.record_id]

    clock.advance(335 * DAY)
    second_commit = eng.sweep(dry_run=False)
    assert second_commit.counts == {
        (audit_rec.tenant_id, "audit_logs", "expired_ttl"): 1,
    }
    assert eng.records == {}
    # audit_counts retains both historical sweep snapshots even though all records are expired
    assert eng.audit_counts == [first_commit.counts, second_commit.counts]
    # audit_logs never produce tombstones; only raw_data has a tombstone
    assert [t.record_id for t in eng.tombstones] == [raw_rec.record_id]


def test_legal_hold_half_open_interval_placed_and_released_boundaries() -> None:
    """LegalHold covers [placed_at, released_at): active at placed_at, inactive at released_at."""
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    eng.set_policy(_complete_policy(grace_days=0))
    rec = _sample_record(created_at=T0)
    eng.add(rec)
    placed_at = T0 + 35 * DAY
    released_at = T0 + 40 * DAY
    eng.place_hold(
        rp.LegalHold(
            hold_id="hold-synthetic-interval",
            tenant_id=rec.tenant_id,
            scope="record",
            target_id=rec.record_id,
            placed_at=placed_at,
            released_at=released_at,
        )
    )

    assert eng.decide(rec, placed_at - timedelta(seconds=1)).action is rp.Action.EXPIRED_TTL
    assert eng.decide(rec, placed_at).action is rp.Action.HELD
    assert eng.decide(rec, released_at - timedelta(seconds=1)).action is rp.Action.HELD
    assert eng.decide(rec, released_at).action is rp.Action.EXPIRED_TTL


def test_restore_reconciliation_consent_expiry_and_empty_snapshot_invariants() -> None:
    """reconcile_restore handles empty snapshots, audit_logs/platform_backups, and consent expiry."""
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    eng.set_policy(_complete_policy(grace_days=2))

    empty_restore = eng.reconcile_restore("backup-synthetic-empty", [])
    assert empty_restore.kept == ()
    assert empty_restore.removed == ()
    assert empty_restore.held == ()
    assert empty_restore.counts == {}

    raw_rec = _sample_record(record_id=CASES_DATA["ids"]["rec_01"], record_class=rp.RetentionClass.RAW_DATA)
    audit_rec = _sample_record(
        record_id=CASES_DATA["ids"]["rec_03"],
        record_class=rp.RetentionClass.AUDIT_LOGS,
        device_id=None,
    )
    backup_rec = _sample_record(
        record_id=CASES_DATA["ids"]["rec_04"],
        record_class=rp.RetentionClass.PLATFORM_BACKUPS,
        device_id=None,
    )
    eng.set_consent(rp.Consent(raw_rec.tenant_id, raw_rec.device_id, revoked_at=T0 + DAY))
    clock.advance(3 * DAY)  # consent_grace elapsed; TTL not elapsed for any class

    restore = eng.reconcile_restore("backup-synthetic-consent", [raw_rec, audit_rec, backup_rec])
    assert restore.removed == (raw_rec.record_id,)
    assert restore.kept == tuple(sorted([audit_rec.record_id, backup_rec.record_id]))
    assert restore.held == ()
    assert sum(restore.counts.values()) == 3


def test_package_invariant_composite_end_to_end() -> None:
    """Verify the exact package-specific invariant across multi-tenant sweeps and restores."""
    clock = rp.VirtualClock(T0)
    eng = rp.RetentionEngine(clock)
    tenant_a = CASES_DATA["ids"]["tenant_alpha"]
    tenant_b = CASES_DATA["ids"]["tenant_beta"]
    dev_a1 = CASES_DATA["ids"]["device_alpha_1"]
    dev_a2 = CASES_DATA["ids"]["device_alpha_2"]
    dev_b1 = CASES_DATA["ids"]["device_beta_1"]

    eng.set_policy(_complete_policy(tenant=tenant_a, grace_days=1))
    eng.set_policy(
        rp.TenantPolicy(
            tenant_id=tenant_b,
            ttl={
                rp.RetentionClass.RAW_DATA: 100 * DAY,
                rp.RetentionClass.PROJECTED_HISTORY: 100 * DAY,
                rp.RetentionClass.AUDIT_LOGS: 100 * DAY,
                rp.RetentionClass.PLATFORM_BACKUPS: 100 * DAY,
            },
            consent_grace=5 * DAY,
        )
    )

    a_held = _sample_record(record_id=CASES_DATA["ids"]["rec_01"], tenant=tenant_a, device_id=dev_a1)
    a_exp = _sample_record(record_id=CASES_DATA["ids"]["rec_02"], tenant=tenant_a, device_id=dev_a2)
    a_audit = _sample_record(
        record_id=CASES_DATA["ids"]["rec_03"],
        tenant=tenant_a,
        record_class=rp.RetentionClass.AUDIT_LOGS,
        device_id=None,
    )
    b_ret = _sample_record(record_id=CASES_DATA["ids"]["rec_04"], tenant=tenant_b, device_id=dev_b1)
    for rec in (a_held, a_exp, a_audit, b_ret):
        eng.add(rec)

    eng.place_hold(rp.LegalHold("hold-synthetic-e2e-dev", tenant_a, "device", dev_a1, T0))
    eng.set_consent(rp.Consent(tenant_a, None, revoked_at=T0 + DAY))
    clock.advance(40 * DAY)

    dry = eng.sweep(dry_run=True)
    commit = eng.sweep(dry_run=False)
    assert commit.decisions == dry.decisions
    assert commit.tombstones == dry.tombstones
    assert commit.counts == dry.counts

    # Legal hold precedence without retaining excluded data
    assert _actions_map(commit) == {
        a_held.record_id: "held",
        a_exp.record_id: "expired_consent",
        a_audit.record_id: "retained",
        b_ret.record_id: "retained",
    }
    assert a_exp.record_id not in eng.records
    assert set(eng.records) == {a_held.record_id, a_audit.record_id, b_ret.record_id}
    assert [t.record_id for t in eng.tombstones] == [a_exp.record_id]
    tomb_fields = {f.name for f in fields(rp.Tombstone)}
    assert tomb_fields.isdisjoint(FORBIDDEN_PAYLOAD_FIELDS)
    assert eng.audit_counts == [
        {
            (tenant_a, "raw_data", "held"): 1,
            (tenant_a, "raw_data", "expired_consent"): 1,
            (tenant_a, "audit_logs", "retained"): 1,
            (tenant_b, "raw_data", "retained"): 1,
        }
    ]


# --- 4. Offline PostgreSQL 16 schema simulator & DDL contract checks -------


def test_ddl_contract_static_and_simulator_lifecycle() -> None:
    """Verify forward/rollback DDL contracts and full apply -> rollback -> reapply cycle."""
    assert _check_retention_ddl_contracts(FORWARD_SQL, ROLLBACK_SQL) == []

    pg = _OfflineRetentionPG()
    pg.apply_forward(FORWARD_SQL)
    assert pg.schema_exists is True
    assert pg.worker_role_exists is True
    assert sorted(pg.tables) == sorted(
        [
            "retention_policies",
            "consents",
            "legal_holds",
            "retention_tombstones",
            "retention_audit_counts",
        ]
    )

    pg.apply_rollback(ROLLBACK_SQL)
    assert pg.tables == {}
    assert pg.worker_role_exists is False
    assert pg.schema_exists is True  # user_data schema stays

    pg.apply_forward(FORWARD_SQL)
    assert len(pg.tables) == 5


def test_simulator_enforces_rls_and_worker_least_privilege() -> None:
    """Verify forced RLS tenant isolation and append-only uad_retention_worker privileges."""
    pg = _OfflineRetentionPG()
    pg.apply_forward(FORWARD_SQL)
    tenant_a = CASES_DATA["ids"]["tenant_alpha"]
    tenant_b = CASES_DATA["ids"]["tenant_beta"]

    pg.insert_sql(
        f"INSERT INTO user_data.retention_policies (tenant_id, record_class, ttl) "
        f"VALUES ('{tenant_a}', 'raw_data', interval '30 days');"
    )
    pg.insert_sql(
        f"INSERT INTO user_data.retention_policies (tenant_id, record_class, ttl) "
        f"VALUES ('{tenant_b}', 'raw_data', interval '60 days');"
    )

    pg.set_role("uad_retention_worker")
    # Unset / empty uad.tenant_id sees zero rows
    pg.set_tenant("")
    assert pg.select_rows("retention_policies") == []

    # Tenant isolation on SELECT
    pg.set_tenant(tenant_a)
    rows_a = pg.select_rows("retention_policies")
    assert len(rows_a) == 1 and rows_a[0]["tenant_id"] == tenant_a
    pg.set_tenant(tenant_b)
    rows_b = pg.select_rows("retention_policies")
    assert len(rows_b) == 1 and rows_b[0]["tenant_id"] == tenant_b

    # Worker cannot insert policies, consents, or holds
    with pytest.raises(SqlConstraintError) as exc_pol:
        pg.insert_sql(
            f"INSERT INTO user_data.retention_policies (tenant_id, record_class, ttl) "
            f"VALUES ('{tenant_b}', 'audit_logs', interval '365 days');"
        )
    assert exc_pol.value.sqlstate == "42501"

    # Worker cannot insert cross-tenant tombstones (RLS WITH CHECK)
    with pytest.raises(SqlConstraintError) as exc_rls:
        pg.insert_sql(
            f"INSERT INTO user_data.retention_tombstones "
            f"(tombstone_id, tenant_id, record_class, record_id, payload_sha256, reason, effective_at) "
            f"VALUES ('00000000-0000-4000-8000-110000009001', '{tenant_a}', 'raw_data', "
            f"'{CASES_DATA['ids']['rec_01']}', "
            f"'d46218dd23f831e41a1fc49b947bdacbc1699e02745d6bbdccd0cb3a067ea813', "
            f"'expired_ttl', '2026-02-01T00:00:00+00:00');"
        )
    assert exc_rls.value.sqlstate == "42501"

    # Worker cannot UPDATE or DELETE tombstones or audit counts
    for op in ("UPDATE", "DELETE"):
        for tbl in ("retention_tombstones", "retention_audit_counts"):
            with pytest.raises(SqlConstraintError) as exc_dml:
                pg.mutate_or_delete(op, tbl)
            assert exc_dml.value.sqlstate == "42501"


def test_simulator_tombstone_uniqueness_and_audit_count_persistence() -> None:
    """Verify UNIQUE (tenant_id, record_id) on tombstones and valid audit_counts insertion."""
    pg = _OfflineRetentionPG()
    pg.apply_forward(FORWARD_SQL)
    tenant_a = CASES_DATA["ids"]["tenant_alpha"]
    rec_1 = CASES_DATA["ids"]["rec_01"]

    pg.set_role("uad_retention_worker")
    pg.set_tenant(tenant_a)
    pg.insert_sql(
        f"INSERT INTO user_data.retention_tombstones "
        f"(tombstone_id, tenant_id, record_class, record_id, payload_sha256, reason, effective_at) "
        f"VALUES ('9da2f623-62aa-5139-981e-955ebf6dd380', '{tenant_a}', 'raw_data', "
        f"'{rec_1}', 'd46218dd23f831e41a1fc49b947bdacbc1699e02745d6bbdccd0cb3a067ea813', "
        f"'expired_ttl', '2026-02-01T00:00:00+00:00');"
    )
    with pytest.raises(SqlConstraintError) as exc_dup:
        pg.insert_sql(
            f"INSERT INTO user_data.retention_tombstones "
            f"(tombstone_id, tenant_id, record_class, record_id, payload_sha256, reason, effective_at) "
            f"VALUES ('00000000-0000-4000-8000-110000009099', '{tenant_a}', 'raw_data', "
            f"'{rec_1}', 'd46218dd23f831e41a1fc49b947bdacbc1699e02745d6bbdccd0cb3a067ea813', "
            f"'expired_ttl', '2026-02-02T00:00:00+00:00');"
        )
    assert exc_dup.value.sqlstate == "23505"
    assert exc_dup.value.constraint == "retention_tombstones_tenant_id_record_id_key"

    pg.insert_sql(
        f"INSERT INTO user_data.retention_audit_counts "
        f"(run_id, run_at, tenant_id, record_class, action, record_count) "
        f"VALUES ('00000000-0000-4000-8000-110000007001', '2026-02-01T00:00:00+00:00', "
        f"'{tenant_a}', 'audit_logs', 'expired_ttl', 1);"
    )
    assert len(pg.select_rows("retention_audit_counts")) == 1


# --- 5. All ST01 negative controls -----------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_and_mutations(control: dict[str, Any]) -> None:
    """Execute every ST01 negative control: engine validation, SQL constraints, DDL & module mutations."""
    kind = control["kind"]
    exp = control.get("expect", {})

    if kind == "engine_validation":
        scenario = control["scenario"]

        if scenario == "missing_policy_sweep":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            eng.add(_sample_record(tenant=CASES_DATA["ids"]["tenant_alpha"], record_id=CASES_DATA["ids"]["rec_01"]))
            eng.add(_sample_record(tenant=control["tenant_id"], record_id=CASES_DATA["ids"]["rec_02"]))
            clock.advance(400 * DAY)
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                eng.sweep(dry_run=False)
            assert len(eng.records) == 2
            assert eng.tombstones == []
            assert eng.audit_counts == []

        elif scenario == "missing_policy_restore":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                eng.reconcile_restore(
                    "backup-synthetic-nc",
                    [_sample_record(tenant=control["tenant_id"], record_id=CASES_DATA["ids"]["rec_01"])],
                )

        elif scenario == "incomplete_policy":
            omit = rp.RetentionClass(control["omitted_class"])
            ttl = {c: 30 * DAY for c in rp.RetentionClass if c is not omit}
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "empty_tenant_id":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "negative_ttl":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            ttl[rp.RetentionClass(control["bad_class"])] = control["ttl_days"] * DAY
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "non_timedelta_ttl":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            ttl[rp.RetentionClass(control["bad_class"])] = control["ttl_value"]
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(control["tenant_id"], ttl)

        elif scenario == "negative_consent_grace":
            ttl = {c: 30 * DAY for c in rp.RetentionClass}
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.TenantPolicy(
                    control["tenant_id"],
                    ttl,
                    consent_grace=control["consent_grace_days"] * DAY,
                )

        elif scenario == "naive_clock_start":
            naive = datetime.fromisoformat(control["naive_timestamp"])
            assert naive.tzinfo is None
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.VirtualClock(naive)

        elif scenario == "clock_backwards":
            clock = rp.VirtualClock(T0)
            with pytest.raises(ValueError, match=exp["message_substring"]):
                clock.advance(control["delta_days"] * DAY)

        elif scenario == "naive_record_created_at":
            naive = datetime.fromisoformat(control["naive_timestamp"])
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            eng.add(_sample_record(created_at=naive))
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                eng.sweep(dry_run=True)

        elif scenario == "invalid_legal_hold":
            h = control["hold"]
            with pytest.raises(rp.PolicyError, match=exp["message_substring"]):
                rp.LegalHold(h["hold_id"], h["tenant_id"], h["scope"], h["target_id"], T0)

        elif scenario == "duplicate_record":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.add(_sample_record(record_id=control["record_id"]))
            with pytest.raises(ValueError, match=exp["message_substring"]):
                eng.add(_sample_record(record_id=control["record_id"]))

        elif scenario == "cross_tenant_hold":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy(tenant=control["record_tenant"]))
            eng.set_policy(_complete_policy(tenant=control["hold_tenant"]))
            rec = _sample_record(tenant=control["record_tenant"])
            eng.add(rec)
            eng.place_hold(rp.LegalHold("hold-synthetic-other-tenant", control["hold_tenant"], "tenant", None, T0))
            clock.advance(control["advance_days"] * DAY)
            assert _actions_map(eng.sweep(dry_run=True)) == {rec.record_id: exp["action"]}

        elif scenario == "catalog_class_rejected":
            for bad_cls in control["rejected_classes"]:
                with pytest.raises(ValueError):
                    rp.RetentionClass(bad_cls)

        elif scenario == "future_tombstone_restore":
            clock = rp.VirtualClock(T0)
            eng = rp.RetentionEngine(clock)
            eng.set_policy(_complete_policy())
            fresh = _sample_record(record_id=CASES_DATA["ids"]["rec_05"], created_at=T0)
            future_tomb = rp._tombstone(fresh, rp.Action.EXPIRED_TTL, T0 + 10 * DAY)
            eng.tombstones.append(future_tomb)
            clock.advance(5 * DAY)
            restore = eng.reconcile_restore("backup-synthetic-future-tomb", [fresh])
            assert exp["bucket"] == "kept"
            assert restore.kept == (fresh.record_id,)
            assert restore.removed == ()

        else:
            pytest.fail(f"Unhandled engine_validation scenario: {scenario!r}")

    elif kind == "sql_constraint_check":
        assert control["required_pattern"] in FORWARD_SQL, control["control_id"]
        pg = _OfflineRetentionPG()
        pg.apply_forward(FORWARD_SQL)
        with pytest.raises(SqlConstraintError) as exc_info:
            pg.insert_sql(control["sql"])
        assert exc_info.value.sqlstate == exp["sqlstate"]
        assert exc_info.value.constraint == exp["constraint"]

    elif kind == "ddl_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported ddl_mutation target: {control['target']!r}")
        problems = _check_retention_ddl_contracts(fwd, rb)
        assert problems, control["control_id"]
        assert any(control["expected_problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )

    elif kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_t01_module(
            source.replace(old_snippet, new_snippet),
            name=f"rp_st02_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        broken = exp["broken_invariant"]

        if broken == "legal_hold_precedence":
            clock = mutant.VirtualClock(T0)
            eng = mutant.RetentionEngine(clock)
            eng.set_policy(_complete_policy(mod=mutant))
            rec = _sample_record(mod=mutant)
            eng.add(rec)
            eng.place_hold(mutant.LegalHold("hold-synthetic-mut", rec.tenant_id, "record", rec.record_id, T0))
            eng.set_consent(mutant.Consent(rec.tenant_id, None, revoked_at=T0 + DAY))
            clock.advance(10 * DAY)
            assert eng.sweep(dry_run=True).decisions[0].action is not mutant.Action.HELD

        elif broken == "audit_logs_no_tombstone":
            clock = mutant.VirtualClock(T0)
            eng = mutant.RetentionEngine(clock)
            eng.set_policy(_complete_policy(mod=mutant))
            audit = _sample_record(
                mod=mutant,
                record_id=CASES_DATA["ids"]["rec_03"],
                record_class=mutant.RetentionClass.AUDIT_LOGS,
                device_id=None,
            )
            eng.add(audit)
            clock.advance(400 * DAY)
            report = eng.sweep(dry_run=False)
            assert len(report.tombstones) > 0

        elif broken == "fail_closed_missing_policy":
            clock = mutant.VirtualClock(T0)
            eng = mutant.RetentionEngine(clock)
            eng.add(_sample_record(mod=mutant, tenant=CASES_DATA["ids"]["tenant_unconfigured"]))
            clock.advance(400 * DAY)
            report = eng.sweep(dry_run=True)
            assert report.decisions[0].action is mutant.Action.RETAINED

        else:
            pytest.fail(f"Unsupported broken_invariant: {broken!r}")

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


# --- 6. Explicit unexercised capabilities & verification report ------------


def build_contract_verification_report() -> dict[str, Any]:
    """Assemble structured verification summary for UAD-E14-WP14-T01-ST02."""
    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "package_invariant": PACKAGE_INVARIANT,
        "cases_verified": len(CASES),
        "negative_controls_verified": len(CONTROLS),
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_unexercised_capabilities_explicit_and_traceable() -> None:
    """Ensure every unexercised capability is explicitly recorded and traceable to repo docs."""
    caps = collect_unexercised_capabilities()
    assert len(caps) >= 5
    seen_ids: set[str] = set()
    corpus = "\n".join(
        [
            CONTRACT_DOC,
            PARENT_TEST_PATH.read_text(encoding="utf-8"),
            ST02_PROMPT_PATH.read_text(encoding="utf-8"),
        ]
    ).lower()

    for cap in caps:
        cid = cap["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert cap["area"] and cap["detail"]
        assert (ROOT / cap["evidence_ref"]).is_file(), cap["evidence_ref"]
        assert cap["contract_keyword"].lower() in corpus, cap["contract_keyword"]


def test_contract_verification_report_records_invariant_and_scope() -> None:
    """Verify the ST02 verification report matches the work item invariant and fixture totals."""
    report = build_contract_verification_report()
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt
    assert report["issue"] == 1100
    assert report["work_item"] == "UAD-E14-WP14-T01-ST02"
    assert report["cases_verified"] == 8
    assert report["negative_controls_verified"] == 29
    assert len(report["unexercised_capabilities"]) == len(UNEXERCISED_CAPABILITIES)
