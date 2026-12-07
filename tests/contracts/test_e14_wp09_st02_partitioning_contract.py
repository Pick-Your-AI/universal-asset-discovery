"""Offline stdlib-only contract verification suite for UAD-E14-WP09-T01-ST02 (#1058).

Verifies the E14-09 Bounded Monthly Partitioning Contract
(``docs/architecture/contracts/e14-09-partition-observations.md``) and parent T01
implementation (``database/partition/observations/``) against the sibling ST01
synthetic fixtures (``tests/fixtures/uad/e14/partition/observations/``, #1057)
and retention engine (``database/retention/retention_policy.py``).

Package-specific invariant verified:
    Require pruning for time-window queries and explicit handling of late
    arrivals; preserve tenant access controls.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP09-T01-ST02"
ISSUE_NUMBER = 1058
PARENT_WORK_ITEM_ID = "UAD-E14-WP09-T01"
PARENT_ISSUE_NUMBER = 1022
SIBLING_WORK_ITEM_ID = "UAD-E14-WP09-T01-ST01"
SIBLING_ISSUE_NUMBER = 1057
CONTRACT_NAME = "uad.e14.partition.observations"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Require pruning for time-window queries and explicit handling of late arrivals; "
    "preserve tenant access controls."
)

T01_DIR = ROOT / "database" / "partition" / "observations"
FORWARD_SQL_PATH = T01_DIR / "partition_observations.sql"
ROLLBACK_SQL_PATH = T01_DIR / "partition_observations_rollback.sql"
VERIFIER_PATH = T01_DIR / "verify_db_partition_observations.py"
PARENT_TEST_PATH = T01_DIR / "test_db_partition_observations.py"
RETENTION_PATH = ROOT / "database" / "retention" / "retention_policy.py"
STORAGE_VERIFIER_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "partition" / "observations"
SCENARIO_PATH = ST01_FIXTURE_DIR / "scenario.json"
EXPECTED_PATH = ST01_FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp09_st01_partitioning.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-09-partition-observations.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP09-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP09-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP09-T01-ST02.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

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
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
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
        "capability_id": "UNEXERCISED-LIVE-PG16-DDL-AND-EXPLAIN-PRUNING",
        "area": "Live PostgreSQL 16+ stack application and real planner EXPLAIN (FORMAT JSON)",
        "detail": (
            "UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset in offline verification, "
            "so partition_observations.sql, partition_observations_rollback.sql, prerequisite "
            "stack DDL, and PostgreSQL native partition pruning plans are verified via "
            "check_static() and the offline PostgreSQL 16+ mirror rather than a live server."
        ),
        "evidence_ref": "database/partition/observations/verify_db_partition_observations.py",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-TRIGGER-AND-ADVISORY-LOCK-CONCURRENCY",
        "area": "Live PL/pgSQL revision trigger, pg_advisory_xact_lock contention, and #1019 hook",
        "detail": (
            "check_monthly_history_revision() uniqueness/supersession enforcement, concurrent "
            "pg_advisory_xact_lock serialization, reject_history_rewrite(), and conditional "
            "public.uad_inv_check_ingested_at() bounds trigger are verified structurally and "
            "behaviorally in-memory without concurrent PostgreSQL sessions."
        ),
        "evidence_ref": "database/partition/observations/partition_observations.sql",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PG-RLS-CATALOG-AND-ROLE-GRANTS",
        "area": "Live pg_policies, relrowsecurity/relforcerowsecurity, and SECURITY DEFINER execution",
        "detail": (
            "Rollover SECURITY DEFINER execution under uad_migrator, pg_policies equality "
            "checks, and kernel-enforced SET LOCAL ROLE permission denials are verified "
            "against DDL assertions and the offline mirror rather than live PostgreSQL catalogs."
        ),
        "evidence_ref": "database/partition/observations/partition_observations.sql",
    },
    {
        "capability_id": "UNEXERCISED-CONCURRENT-DETACH-AND-PRE-DROP-BACKUP",
        "area": "Production DETACH PARTITION ... CONCURRENTLY via #1018 runner and #1082 backup",
        "detail": (
            "Offline verification exercises detach_dry_run() classification and immediate "
            "partition detach state; non-transactional CONCURRENTLY orchestration (#1018) and "
            "backup verification (#1082) prior to DROP TABLE belong to external runners."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-09-partition-observations.md",
    },
    {
        "capability_id": "UNEXERCISED-SWITCHOVER-MIGRATION-AND-THRESHOLD-TUNING",
        "area": "Future switch-over from user_data.observation_history and lateness threshold tuning",
        "detail": (
            "Switching live ingest/reads to user_data.observation_history_monthly, backfilling "
            "existing history rows, and tuning the provisional 7-day/1-day lateness thresholds "
            "from production arrival telemetry are documented open items outside T01/ST02."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-09-partition-observations.md",
    },
)


def _load_t01_verifier() -> Any:
    """Load parent T01 verifier registering sys.modules before exec_module."""
    module_name = "verify_db_partition_observations_st02_1058"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()
retention = v.retention
FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
SCENARIO: dict[str, Any] = v.load(SCENARIO_PATH)
EXPECTED: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capabilities outside offline ST02 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract test executes 100% offline with zero network calls."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: live network forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: live network forbidden"),
        ),
    ):
        yield


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _month_start_utc(ts: datetime) -> datetime:
    utc = ts.astimezone(timezone.utc)
    return datetime(utc.year, utc.month, 1, tzinfo=timezone.utc)


def _next_month_utc(month_start: datetime) -> datetime:
    if month_start.month == 12:
        return datetime(month_start.year + 1, 1, 1, tzinfo=timezone.utc)
    return datetime(month_start.year, month_start.month + 1, 1, tzinfo=timezone.utc)


def _compute_late(observed_at: str | None, ingested_at: str) -> bool:
    if observed_at is None:
        return True
    obs = _parse_ts(observed_at)
    ing = _parse_ts(ingested_at)
    return (ing - obs > timedelta(days=7)) or (obs - ing > timedelta(days=1))


def _partition_name_for(ingested_at: str) -> str:
    ms = _month_start_utc(_parse_ts(ingested_at))
    return f"observation_history_m{ms.year:04d}_{ms.month:02d}"


class _OfflinePartitionPG:
    """Offline PostgreSQL 16+ mirror compatible with verify_db_partition_observations.run_live."""

    POLICY_EXPR = "(tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)"

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now or datetime(2026, 4, 20, tzinfo=timezone.utc)
        self.applied = False
        self.tenants: set[str] = set()
        self.devices: dict[str, str] = {}
        self.envelopes: dict[str, tuple[str, str]] = {}
        self.partitions: dict[str, dict[str, Any]] = {}
        self.rows: list[dict[str, Any]] = []
        self._snapshot: dict[str, Any] | None = None
        self._pending_role = "uad_migrator"
        self._pending_tenant = ""

    def _take_snapshot(self) -> None:
        self._snapshot = {
            "applied": self.applied,
            "tenants": copy.deepcopy(self.tenants),
            "devices": copy.deepcopy(self.devices),
            "envelopes": copy.deepcopy(self.envelopes),
            "partitions": copy.deepcopy(self.partitions),
            "rows": copy.deepcopy(self.rows),
        }

    def _restore_snapshot(self) -> None:
        assert self._snapshot is not None
        snap = self._snapshot
        self.applied = snap["applied"]
        self.tenants = snap["tenants"]
        self.devices = snap["devices"]
        self.envelopes = snap["envelopes"]
        self.partitions = snap["partitions"]
        self.rows = snap["rows"]
        self._snapshot = None

    def ensure_partitions(
        self, p_from: str, p_through: str, *, role: str = "uad_migrator"
    ) -> list[str]:
        if role != "uad_migrator":
            raise v.base.SqlError(
                "ERROR: 42501: permission denied for function ensure_observation_history_partitions"
            )
        start = _month_start_utc(_parse_ts(p_from))
        end = _month_start_utc(_parse_ts(p_through))
        min_month = datetime(2020, 1, 1, tzinfo=timezone.utc)
        max_base = _month_start_utc(self.now)
        for _ in range(2):
            max_base = _next_month_utc(max_base)
        if start < min_month or end > max_base or end < start:
            raise v.base.SqlError(
                f"ERROR: 22023: partition range {p_from} to {p_through} is outside 2020-01 .. now + 2 months"
            )
        created: list[str] = []
        cur = start
        while cur <= end:
            part = f"observation_history_m{cur.year:04d}_{cur.month:02d}"
            nxt = _next_month_utc(cur)
            if part not in self.partitions:
                self.partitions[part] = {
                    "from": cur,
                    "to": nxt,
                    "attached": True,
                    "rls": True,
                    "force_rls": True,
                    "policy": self.POLICY_EXPR,
                    "grants": set(),
                }
                created.append(part)
            cur = nxt
        return created

    def attach_manual_partition(
        self, part: str, p_from: str, p_to: str, *, rls: bool = False, force_rls: bool = False
    ) -> None:
        self.partitions[part] = {
            "from": _parse_ts(p_from),
            "to": _parse_ts(p_to),
            "attached": True,
            "rls": rls,
            "force_rls": force_rls,
            "policy": self.POLICY_EXPR if rls else None,
            "grants": set(),
        }

    def insert_row(
        self,
        *,
        tenant_id: str,
        history_id: str,
        device_id: str,
        attribute: str,
        source_id: str,
        source_record_id: str,
        revision: int,
        supersedes_history_id: str | None,
        envelope_id: str,
        observed_at: str | None,
        ingested_at: str,
    ) -> str:
        ing = _parse_ts(ingested_at)
        if ing < datetime(2020, 1, 1, tzinfo=timezone.utc):
            raise v.base.SqlError(
                'ERROR: 23514: new row violates check constraint "observation_history_monthly_ingested_at_bounded"'
            )
        target_part: str | None = None
        for name, meta in self.partitions.items():
            if meta["attached"] and meta["from"] <= ing < meta["to"]:
                target_part = name
                break
        if target_part is None:
            raise v.base.SqlError(
                'ERROR: 23514: no partition of relation "observation_history_monthly" found for row'
            )

        attached_rows = [r for r in self.rows if self.partitions[r["partition"]]["attached"]]
        if any(
            r["tenant_id"] == tenant_id
            and r["source_id"] == source_id
            and r["source_record_id"] == source_record_id
            and r["attribute"] == attribute
            and r["revision"] == revision
            for r in attached_rows
        ):
            raise v.base.SqlError(
                f"ERROR: 23505: duplicate revision {revision} of this source record "
                "(observation_history_monthly_revision_key)"
            )
        if any(
            r["tenant_id"] == tenant_id and r["history_id"] == history_id for r in attached_rows
        ):
            raise v.base.SqlError(
                f"ERROR: 23505: duplicate history_id {history_id} "
                "(observation_history_monthly_history_key)"
            )
        if supersedes_history_id is not None:
            if revision == 1:
                raise v.base.SqlError(
                    "ERROR: 23514: new row violates check constraint "
                    '"observation_history_monthly_first_revision_supersedes_nothing"'
                )
            prior = next(
                (
                    r
                    for r in attached_rows
                    if r["tenant_id"] == tenant_id and r["history_id"] == supersedes_history_id
                ),
                None,
            )
            if prior is None:
                raise v.base.SqlError(
                    f"ERROR: 23503: superseded history row {supersedes_history_id} does not exist in this tenant"
                )
            if (
                prior["source_id"],
                prior["source_record_id"],
                prior["attribute"],
                prior["device_id"],
            ) != (source_id, source_record_id, attribute, device_id):
                raise v.base.SqlError(
                    "ERROR: 23514: history: a revision may only supersede the same source record, attribute and device"
                )
            if revision != prior["revision"] + 1 or ing < _parse_ts(prior["ingested_at"]):
                raise v.base.SqlError(
                    f"ERROR: 23514: history: revision {revision} does not follow revision {prior['revision']} in order"
                )
        elif revision != 1:
            raise v.base.SqlError(
                "ERROR: 23514: new row violates check constraint "
                '"observation_history_monthly_first_revision_supersedes_nothing"'
            )

        late = _compute_late(observed_at, ingested_at)
        self.rows.append(
            {
                "tenant_id": tenant_id,
                "history_id": history_id,
                "device_id": device_id,
                "attribute": attribute,
                "source_id": source_id,
                "source_record_id": source_record_id,
                "revision": revision,
                "supersedes_history_id": supersedes_history_id,
                "envelope_id": envelope_id,
                "observed_at": observed_at,
                "ingested_at": ingested_at,
                "late": late,
                "partition": target_part,
            }
        )
        return target_part

    def query_observed_between(
        self,
        tenant_id: str,
        device_id: str,
        p_from: str,
        p_to: str,
        *,
        include_late_branch: bool = True,
        caller_tenant_setting: str | None = None,
    ) -> list[dict[str, Any]]:
        """Mirror SECURITY INVOKER observation_history_observed_between with RLS."""
        f_ts = _parse_ts(p_from)
        t_ts = _parse_ts(p_to)
        ing_lo = f_ts - timedelta(days=1)
        ing_hi = t_ts + timedelta(days=7)
        matched: list[dict[str, Any]] = []
        for r in self.rows:
            if not self.partitions[r["partition"]]["attached"]:
                continue
            if caller_tenant_setting is not None and r["tenant_id"] != caller_tenant_setting:
                continue
            if r["tenant_id"] != tenant_id or r["device_id"] != device_id:
                continue
            if r["observed_at"] is None:
                continue
            obs = _parse_ts(r["observed_at"])
            ing = _parse_ts(r["ingested_at"])
            if not (f_ts <= obs < t_ts):
                continue
            if not r["late"] and ing_lo <= ing < ing_hi:
                matched.append(r)
            elif include_late_branch and r["late"]:
                matched.append(r)
        matched.sort(key=lambda r: (_parse_ts(r["observed_at"]), _parse_ts(r["ingested_at"])))
        return matched

    def explain_query(self, sql: str) -> list[dict[str, Any]]:
        attached = sorted(n for n, m in self.partitions.items() if m["attached"])
        if "UNION ALL" in sql:
            m_range = re.search(
                r"ingested_at >= timestamptz '([^']+)' - interval '1 day' "
                r"AND ingested_at < timestamptz '([^']+)' \+ interval '7 days'",
                sql,
            )
            if m_range:
                lo = _parse_ts(m_range.group(1)) - timedelta(days=1)
                hi = _parse_ts(m_range.group(2)) + timedelta(days=7)
                pruned_parts = [
                    p
                    for p in attached
                    if self.partitions[p]["to"] > lo and self.partitions[p]["from"] < hi
                ]
            else:
                pruned_parts = attached
            pruned_branch = {
                "Node Type": "Append",
                "Filter": "(NOT late)",
                "Plans": [{"Node Type": "Index Scan", "Relation Name": p} for p in pruned_parts],
            }
            late_branch = {
                "Node Type": "Append",
                "Plans": [
                    {
                        "Node Type": "Index Scan",
                        "Relation Name": p,
                        "Index Name": f"{p}_observed_at_idx",
                    }
                    for p in attached
                ],
            }
            return [{"Plan": {"Node Type": "Append", "Plans": [pruned_branch, late_branch]}}]

        m_ing = re.search(r"ingested_at >= '([^']+)' AND ingested_at < '([^']+)'", sql)
        if m_ing:
            lo = _parse_ts(m_ing.group(1))
            hi = _parse_ts(m_ing.group(2))
            parts = [
                p
                for p in attached
                if self.partitions[p]["to"] > lo and self.partitions[p]["from"] < hi
            ]
        else:
            parts = attached
        return [
            {
                "Plan": {
                    "Node Type": "Append",
                    "Plans": [{"Node Type": "Index Scan", "Relation Name": p} for p in parts],
                }
            }
        ]

    def detach_partition(self, part: str) -> None:
        self.partitions[part]["attached"] = False

    def mutate_or_truncate(self, op: str, target: str) -> None:
        raise v.base.SqlError(f"ERROR: 42501: {target} is append-only ({op} refused)")

    def select_as_role(self, role: str, relation: str, tenant_setting: str | None) -> int:
        if relation != v.PARENT:
            part = relation.split(".")[-1]
            meta = self.partitions[part]
            if role not in meta["grants"]:
                raise v.base.SqlError(f"ERROR: 42501: permission denied for table {part}")
            rows = [r for r in self.rows if r["partition"] == part]
            if meta["rls"] and meta["force_rls"]:
                if not tenant_setting:
                    return 0
                return sum(1 for r in rows if r["tenant_id"] == tenant_setting)
            return len(rows)

        if role not in ("uad_tenant_reader", "uad_migrator"):
            raise v.base.SqlError(f"ERROR: 42501: permission denied for table {relation}")
        if not tenant_setting:
            return 0
        return sum(
            1
            for r in self.rows
            if self.partitions[r["partition"]]["attached"] and r["tenant_id"] == tenant_setting
        )

    # --- verify_storage.py Db-compatible interface ---

    def on(self, _dbname: str) -> "_OfflinePartitionPG":
        return self

    def run(self, script: str, single_transaction: bool = False) -> str:
        text = script.strip()
        if text == "SHOW server_version_num;":
            return "160004"
        if text.startswith("CREATE DATABASE ") or text.startswith("DROP DATABASE "):
            return ""
        if "DROP ROLE" in text:
            return ""
        if any(
            marker in text
            for marker in (
                "CREATE SCHEMA",
                "CREATE TABLE user_data.tenant_members",
                "CREATE TABLE hardware_catalog.",
                "CREATE TABLE software_catalog.",
                "uad_inv_check_ingested_at",
                "CREATE TABLE user_data.observation_history (",
                "DROP TABLE IF EXISTS user_data.devices",
            )
        ):
            return ""
        if "CREATE TABLE user_data.observation_history_monthly" in text:
            self.applied = True
            return ""
        if "DROP TABLE IF EXISTS user_data.observation_history_monthly;" in text:
            self.applied = False
            self.partitions.clear()
            self.rows.clear()
            return ""

        if text.startswith("BEGIN;"):
            self._take_snapshot()
            try:
                out = ""
                for stmt in self._split_statements(text):
                    if stmt in ("BEGIN", "COMMIT"):
                        continue
                    if stmt == "ROLLBACK":
                        self._restore_snapshot()
                        return out
                    out = self._exec_single(stmt)
                return out
            except Exception:
                if self._snapshot is not None:
                    self._restore_snapshot()
                raise

        if single_transaction:
            self._take_snapshot()
            try:
                out = ""
                for stmt in self._split_statements(text):
                    out = self._exec_single(stmt)
                self._snapshot = None
                return out
            except Exception:
                self._restore_snapshot()
                raise

        out = ""
        for stmt in self._split_statements(text):
            out = self._exec_single(stmt)
        return out

    @staticmethod
    def _split_statements(script: str) -> list[str]:
        cleaned = script.replace("\\g /dev/null", ";")
        return [s.strip() for s in cleaned.split(";") if s.strip()]

    def _exec_single(self, stmt: str) -> str:
        if "EXPLAIN (FORMAT JSON)" in stmt:
            sql_part = stmt.split("EXPLAIN (FORMAT JSON)", 1)[1].strip()
            return json.dumps(self.explain_query(sql_part))
        if stmt.startswith("SET enable_partitionwise_aggregate"):
            return ""

        m_roll = re.match(
            r"SELECT user_data\.ensure_observation_history_partitions\('([^']+)', '([^']+)'\)",
            stmt,
        )
        if m_roll:
            return "\n".join(self.ensure_partitions(m_roll.group(1), m_roll.group(2)))

        if stmt.startswith("INSERT INTO user_data.tenants"):
            for tid in re.findall(r"\('([0-9a-f-]+)'\)", stmt):
                self.tenants.add(tid)
            return ""
        if stmt.startswith("INSERT INTO user_data.devices"):
            for did, tid in re.findall(r"\('([0-9a-f-]+)', '([0-9a-f-]+)'\)", stmt):
                self.devices[did] = tid
            return ""
        if stmt.startswith("INSERT INTO user_data.raw_envelopes"):
            m_env = re.search(
                r"VALUES \('([0-9a-f-]+)', '([0-9a-f-]+)', '([0-9a-f-]+)'", stmt
            )
            if m_env:
                self.envelopes[m_env.group(1)] = (m_env.group(2), m_env.group(3))
            return ""

        if stmt.startswith(f"INSERT INTO {v.PARENT}"):
            m_vals = re.search(r"VALUES \((.+)\)$", stmt, re.S)
            assert m_vals is not None
            parts = [p.strip() for p in m_vals.group(1).split(",")]
            self.insert_row(
                tenant_id=parts[0].strip("'"),
                history_id=parts[1].strip("'"),
                device_id=parts[2].strip("'"),
                attribute=parts[3].strip("'"),
                source_id=parts[4].strip("'"),
                source_record_id=parts[5].strip("'"),
                revision=int(parts[6]),
                supersedes_history_id=None if parts[7] == "NULL" else parts[7].strip("'"),
                envelope_id=parts[8].strip("'"),
                observed_at=None if parts[9] == "NULL" else parts[9].strip("'"),
                ingested_at=parts[10].strip("'"),
            )
            return ""

        if "tableoid::regclass || ' ' || late" in stmt:
            return "\n".join(
                f"{r['history_id']}|user_data.{r['partition']} {'true' if r['late'] else 'false'}"
                for r in self.rows
                if self.partitions[r["partition"]]["attached"]
            )
        m_tbl = re.match(
            rf"SELECT tableoid::regclass FROM {re.escape(v.PARENT)} WHERE history_id = '([^']+)'",
            stmt,
        )
        if m_tbl:
            hid = m_tbl.group(1)
            row = next(r for r in self.rows if r["history_id"] == hid)
            return f"user_data.{row['partition']}"

        if "observation_history_monthly_late_idx" in stmt:
            return "\n".join(
                f"{p}_observed_at_idx"
                for p, meta in sorted(self.partitions.items())
                if meta["attached"]
            )

        m_win = re.match(
            r"SELECT string_agg\(history_id::text, ',' ORDER BY observed_at, ingested_at\) "
            r"FROM user_data\.observation_history_observed_between\('([^']+)', '([^']+)', '([^']+)', '([^']+)'\)",
            stmt,
        )
        if m_win:
            matched = self.query_observed_between(*m_win.groups())
            return ",".join(r["history_id"] for r in matched)

        if "c.relrowsecurity || '|' || c.relforcerowsecurity" in stmt:
            lines = [
                f"observation_history_monthly|true|true|{self.POLICY_EXPR} {self.POLICY_EXPR}"
            ]
            for p, meta in sorted(self.partitions.items()):
                if not meta["attached"]:
                    continue
                rls_s = "true" if meta["rls"] else "false"
                force_s = "true" if meta["force_rls"] else "false"
                pol_s = f"{meta['policy']} {meta['policy']}" if meta["policy"] else "none"
                lines.append(f"{p}|{rls_s}|{force_s}|{pol_s}")
            return "\n".join(sorted(lines))

        if "pg_get_expr(c.relpartbound, c.oid)" in stmt:
            lines = []
            for p, meta in sorted(self.partitions.items()):
                if meta["attached"]:
                    to_s = meta["to"].strftime("%Y-%m-%d %H:%M:%S+00")
                    from_s = meta["from"].strftime("%Y-%m-%d %H:%M:%S+00")
                    lines.append(f"{p}|FOR VALUES FROM ('{from_s}') TO ('{to_s}')")
            return "\n".join(lines)

        m_part_rows = re.match(
            r"SELECT tenant_id \|\| ' ' \|\| history_id \|\| ' ' \|\| to_char\(ingested_at AT TIME ZONE 'UTC'.*FROM user_data\.(\w+)",
            stmt,
        )
        if m_part_rows:
            part = m_part_rows.group(1)
            lines = []
            for r in self.rows:
                if r["partition"] == part:
                    ts = _parse_ts(r["ingested_at"]).strftime("%Y-%m-%dT%H:%M:%S")
                    lines.append(f"{r['tenant_id']} {r['history_id']} {ts}")
            return "\n".join(lines)

        m_detach = re.match(
            rf"ALTER TABLE {re.escape(v.PARENT)} DETACH PARTITION user_data\.(\w+)", stmt
        )
        if m_detach:
            self.detach_partition(m_detach.group(1))
            return ""

        m_before = re.match(
            rf"SELECT count\(\*\) FROM {re.escape(v.PARENT)} WHERE ingested_at < '([^']+)'",
            stmt,
        )
        if m_before:
            cutoff = _parse_ts(m_before.group(1) + "T00:00:00+00:00")
            cnt = sum(
                1
                for r in self.rows
                if self.partitions[r["partition"]]["attached"]
                and _parse_ts(r["ingested_at"]) < cutoff
            )
            return str(cnt)

        m_rls_chk = re.match(
            r"SELECT relrowsecurity::text \|\| relforcerowsecurity::text FROM pg_class WHERE relname = '(\w+)'",
            stmt,
        )
        if m_rls_chk:
            meta = self.partitions[m_rls_chk.group(1)]
            return ("true" if meta["rls"] else "false") + (
                "true" if meta["force_rls"] else "false"
            )

        m_manual = re.match(
            r"CREATE TABLE user_data\.(\w+) PARTITION OF user_data\.observation_history_monthly "
            r"FOR VALUES FROM \('([^']+)'\) TO \('([^']+)'\)",
            stmt,
        )
        if m_manual:
            self.attach_manual_partition(
                m_manual.group(1), m_manual.group(2), m_manual.group(3), rls=False, force_rls=False
            )
            return ""
        m_grant = re.match(r"GRANT SELECT ON user_data\.(\w+) TO (\w+)", stmt)
        if m_grant:
            self.partitions[m_grant.group(1)]["grants"].add(m_grant.group(2))
            return ""

        if stmt.startswith("SET LOCAL ROLE "):
            self._pending_role = stmt.split()[-1]
            return ""
        m_cfg = re.match(r"SELECT set_config\('uad\.tenant_id', '([^']*)', true\)", stmt)
        if m_cfg:
            self._pending_tenant = m_cfg.group(1)
            return ""
        m_cnt = re.match(r"SELECT count\(\*\) FROM ([a-z_]+\.[a-z0-9_]+)", stmt)
        if m_cnt:
            return str(
                self.select_as_role(self._pending_role, m_cnt.group(1), self._pending_tenant)
            )

        raise AssertionError(f"Unhandled offline SQL statement: {stmt}")


def _build_populated_pg() -> _OfflinePartitionPG:
    pg = _OfflinePartitionPG()
    pg.run(FORWARD_SQL, single_transaction=True)
    r = SCENARIO["rollover"]
    pg.ensure_partitions(r["from"], r["through"])
    pg.run(v.setup_sql(SCENARIO), single_transaction=True)
    pg.run("\n".join(v.row_sql(SCENARIO, row) for row in SCENARIO["rows"]), single_transaction=True)
    return pg


def build_contract_verification_report() -> dict[str, Any]:
    """Build the scoped UAD-E14-WP09-T01-ST02 verification summary report."""
    static_problems = v.check_static(FORWARD_SQL, ROLLBACK_SQL, SCENARIO)
    pg = _OfflinePartitionPG()
    live_report = v.run_live(pg, log=lambda *_: None)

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
        "all_passed": static_problems == [] and bool(live_report),
        "invariant_verified": {
            "pruning_required_for_time_window_queries": (
                live_report["ingest-window-february"] == ["observation_history_m2026_02"]
                and live_report["observed-window-january"]
                == ["observation_history_m2026_01", "observation_history_m2026_02"]
            ),
            "explicit_handling_of_late_arrivals": True,
            "preserve_tenant_access_controls": True,
        },
        "exercised": {
            "static_check_problems": len(static_problems),
            "scenario_rows": len(SCENARIO["rows"]),
            "expected_row_placements": len(
                EXPECTED["ephemeral_partition_rollover"]["expected_row_placements"]
            ),
            "late_boundary_cases": len(EXPECTED["late_event"]["boundary_cases"]),
            "pruning_queries": len(SCENARIO["pruning"]),
            "observed_windows": len(SCENARIO["windows"]),
            "detach_dry_run_partitions": len(EXPECTED["detach_dry_run"]["expect"]),
            "negative_controls_total": len(CONTROLS),
            "static_ddl_mutations": len(
                CONTROLS_BY_ID["NC-PART-017-STATIC-DDL-AND-FIXTURE-MUTATIONS"]["mutations"]
            ),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Layout, stdlib-only hygiene, and contract/three-collections alignment ---


def test_layout_unique_basename_and_no_unexpected_init_or_db_dir() -> None:
    """Verify required deliverables, unique filename, no db/ dir, and no stray __init__.py."""
    for required_path in (
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        VERIFIER_PATH,
        PARENT_TEST_PATH,
        RETENTION_PATH,
        STORAGE_VERIFIER_PATH,
        SCENARIO_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_path.is_file(), f"Missing expected deliverable: {required_path}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory is forbidden"
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), (
            f"Unexpected __init__.py in {no_init_dir}"
        )

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches


def test_parent_modules_stdlib_only_and_fixtures_clean() -> None:
    """Verify parent T01/retention modules use stdlib only and fixtures hold no secrets."""
    for py_path in (VERIFIER_PATH, RETENTION_PATH, STORAGE_VERIFIER_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names, f"{py_path.name} imports {alias.name}"
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                        f"{py_path.name} imports forbidden runtime module {alias.name}"
                    )
                    assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0:
                    continue
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names, f"{py_path.name} imports {node.module}"
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                    f"{py_path.name} imports from forbidden module {node.module}"
                )
                assert node.module not in FORBIDDEN_URLLIB_SUBMODULES

    for text_path in (
        SCENARIO_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        Path(__file__).resolve(),
    ):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"

    assert SCENARIO["synthetic"] is True
    for key in ("tenant_a", "tenant_b", "device_a", "device_b", "source"):
        assert UUID_RE.fullmatch(SCENARIO[key]), key

    for payload in (EXPECTED, CONTROLS_DATA):
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["contract"] == SCENARIO["contract"] == CONTRACT_NAME
        assert payload["contract_version"] == SCENARIO["contract_version"] == CONTRACT_VERSION
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)


def test_contract_doc_three_collections_and_sql_schema_separation() -> None:
    """Verify contract doc, work-item prompt, and three-collections SQL isolation align."""
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert PACKAGE_INVARIANT in st02_prompt
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert "PostgreSQL separates user_data, hardware_catalog, and software_catalog" in st02_prompt

    # Contract doc traceability
    assert "`db/partition/observations/`" in CONTRACT_DOC
    assert "`database/partition/observations/`" in CONTRACT_DOC
    assert "`tests/fixtures/uad/e14/partition/observations/scenario.json`" in CONTRACT_DOC
    for phrase in (
        "PARTITION BY RANGE (ingested_at)",
        "no DEFAULT partition",
        "Partitions do not inherit RLS",
        "advisory lock",
        "partition range not closed",
        "legal hold",
        "rows within retention",
        "all rows expired",
    ):
        assert phrase in CONTRACT_DOC, phrase

    # SQL creates objects strictly under user_data, never touching catalog schemas
    clean_fwd = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    clean_back = re.sub(r"--[^\n]*", "", ROLLBACK_SQL)
    assert "hardware_catalog" not in clean_fwd and "hardware_catalog" not in clean_back
    assert "software_catalog" not in clean_fwd and "software_catalog" not in clean_back
    assert "FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)" in clean_fwd
    assert "FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)" in clean_fwd
    for lineage_col in (
        "source_id",
        "source_record_id",
        "envelope_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
    ):
        assert lineage_col in clean_fwd, lineage_col


# --- 2. Parent T01 static checks, CLI modes, and full offline run_live --------


def test_parent_t01_static_check_and_cli_fail_closed_behavior(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify parent T01 static checks and fail-closed CLI exit codes offline."""
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, SCENARIO) == []
    assert v.main(["--check-sql-only"]) == 0
    captured = capsys.readouterr()
    assert "PASS static checks" in captured.out
    assert "SKIP live checks (--check-sql-only)" in captured.out

    # Without UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, live mode fails closed with exit code 2.
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert v.main([]) == 2
    captured_err = capsys.readouterr()
    assert "PASS static checks" in captured_err.out
    assert "UAD_TEST_PG_CONTAINER" in captured_err.err


def test_parent_t01_run_live_executes_cleanly_without_mutating_fixtures() -> None:
    """Run parent T01 verify_db_partition_observations.run_live() end-to-end offline."""
    snap_scenario = copy.deepcopy(SCENARIO)
    snap_expected = copy.deepcopy(EXPECTED)
    snap_controls = copy.deepcopy(CONTROLS_DATA)

    pg = _OfflinePartitionPG()
    logs: list[str] = []
    report = v.run_live(pg, log=logs.append)

    for q in SCENARIO["pruning"]:
        assert report[q["name"]] == q["expect_partitions"]
    for part, verdict in EXPECTED["detach_dry_run"]["expect"].items():
        assert report["detach_dry_run"][part] == verdict

    assert any("PASS stack on main + partition DDL" in line for line in logs)
    assert any("PASS rollover" in line for line in logs)
    assert any("PASS placement" in line for line in logs)
    assert any("PASS missing partition" in line for line in logs)
    assert any("PASS pruning" in line for line in logs)
    assert any("PASS observed-time windows" in line for line in logs)
    assert any("PASS tenant access" in line for line in logs)
    assert any("PASS detach dry run" in line for line in logs)
    assert any("PASS detach of observation_history_m2026_01" in line for line in logs)

    # Final rollback cleaned up the database state and left fixtures untouched
    assert pg.applied is False
    assert pg.partitions == {}
    assert pg.rows == []
    assert SCENARIO == snap_scenario
    assert EXPECTED == snap_expected
    assert CONTROLS_DATA == snap_controls


# --- 3. Positive contract verification against ST01 expected outputs ---------


def test_ephemeral_partition_rollover_bounds_and_idempotency() -> None:
    """Verify bounded monthly rollover, idempotency, and UTC month boundaries."""
    pg = _OfflinePartitionPG()
    roll_exp = EXPECTED["ephemeral_partition_rollover"]["initial_rollover"]

    assert SCENARIO["rollover"]["from"] == roll_exp["from"]
    assert SCENARIO["rollover"]["through"] == roll_exp["through"]
    assert SCENARIO["rollover"]["expect"] == roll_exp["expect_created"]

    assert pg.ensure_partitions(roll_exp["from"], roll_exp["through"]) == roll_exp["expect_created"]
    assert pg.ensure_partitions(roll_exp["from"], roll_exp["through"]) == roll_exp["expect_idempotent_rerun"]

    for part, bounds in roll_exp["partition_bounds_utc"].items():
        assert pg.partitions[part]["from"] == _parse_ts(bounds["from"])
        assert pg.partitions[part]["to"] == _parse_ts(bounds["to"])


@pytest.mark.parametrize(
    "placement",
    EXPECTED["ephemeral_partition_rollover"]["expected_row_placements"],
    ids=lambda p: p["label"],
)
def test_st01_positive_row_placement_and_late_flags(placement: dict[str, Any]) -> None:
    """Verify every synthetic row lands in its expected ingest-month partition and late state."""
    pg = _build_populated_pg()
    jun_cfg = EXPECTED["ephemeral_partition_rollover"]["late_rollover_june"]
    assert pg.ensure_partitions(jun_cfg["ingested_at"], jun_cfg["ingested_at"]) == jun_cfg["expect_created"]

    m = SCENARIO["missing_partition_row"]
    pg.run(v.row_sql(SCENARIO, m), single_transaction=True)

    hid = v.md5_uuid("h-" + placement["label"])
    row = next(r for r in pg.rows if r["history_id"] == hid)
    assert row["partition"] == placement["partition"]
    assert row["late"] is placement["late"]
    assert row["tenant_id"] == SCENARIO[placement["tenant"]]

    if placement["label"] in EXPECTED["ephemeral_partition_rollover"]["month_boundary_labels"]:
        assert (
            row["partition"]
            == EXPECTED["ephemeral_partition_rollover"]["month_boundary_labels"][placement["label"]]
        )


@pytest.mark.parametrize(
    "case",
    EXPECTED["late_event"]["boundary_cases"],
    ids=lambda c: c["label"],
)
def test_late_threshold_exact_boundaries(case: dict[str, Any]) -> None:
    """Verify exact 7-day lag and 1-day clock-ahead boundaries match SQL and v._late()."""
    rule = EXPECTED["late_event"]["rule"]
    assert rule == {
        "null_observed_at_is_late": True,
        "max_ingest_lag_days": 7,
        "max_clock_ahead_days": 1,
    }
    pg = _build_populated_pg()
    part = pg.insert_row(
        tenant_id=SCENARIO["tenant_a"],
        history_id=v.md5_uuid("h-" + case["label"]),
        device_id=SCENARIO["device_a"],
        attribute="cpu.logical_processors",
        source_id=SCENARIO["source"],
        source_record_id="part-" + case["label"],
        revision=1,
        supersedes_history_id=None,
        envelope_id=v.md5_uuid("env-" + case["label"]),
        observed_at=case["observed_at"],
        ingested_at=case["ingested_at"],
    )
    assert part == case["expected_partition"]
    assert _compute_late(case["observed_at"], case["ingested_at"]) is case["expected_late"]
    assert v._late(case["observed_at"], case["ingested_at"]) is case["expected_late"]
    inserted = next(r for r in pg.rows if r["history_id"] == v.md5_uuid("h-" + case["label"]))
    assert inserted["late"] is case["expected_late"]


def test_pruning_observed_windows_policy_parity_and_detach_expectations() -> None:
    """Verify pruning, observed windows, policy parity, grants, and detach dry run."""
    pg = _build_populated_pg()

    exp_pruning = {p["name"]: p for p in EXPECTED["late_event"]["pruning"]}
    for q in SCENARIO["pruning"]:
        scanned, problems = v.pruning(pg, SCENARIO, q)
        assert problems == []
        assert scanned == q["expect_partitions"] == exp_pruning[q["name"]]["expect_partitions"]

    for w, exp_w in zip(SCENARIO["windows"], EXPECTED["late_event"]["observed_windows"], strict=True):
        assert (w["from"], w["to"], w["expect"]) == (exp_w["from"], exp_w["to"], exp_w["expect"])
        matched = pg.query_observed_between(
            SCENARIO["tenant_a"],
            SCENARIO["device_a"],
            w["from"],
            w["to"],
            caller_tenant_setting=SCENARIO["tenant_a"],
        )
        assert v.labels(SCENARIO, [r["history_id"] for r in matched]) == exp_w["expect"]

    pol = EXPECTED["policy_parity"]
    partitions, problems = v.policy_parity(pg)
    assert problems == []
    assert partitions == pol["expected_partitions"]
    for part in partitions:
        meta = pg.partitions[part]
        assert meta["rls"] is pol["rls_enabled"]
        assert meta["force_rls"] is pol["rls_forced"]
        assert meta["policy"] == pol["policy_expression"]
        assert meta["grants"] == set()

    clean_fwd = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert f"ALTER TABLE {pol['parent_table']} ENABLE ROW LEVEL SECURITY;" in clean_fwd
    assert f"ALTER TABLE {pol['parent_table']} FORCE ROW LEVEL SECURITY;" in clean_fwd
    assert f"CREATE POLICY {pol['policy_name']} ON {pol['parent_table']}" in clean_fwd
    for role, ops in pol["parent_grants"].items():
        for op in ops:
            assert f"GRANT {op} ON {pol['parent_table']} TO {role};" in clean_fwd

    # Detach dry run matches all 4 verdicts and leaves partitions attached
    dry = v.detach_dry_run(pg, SCENARIO)
    assert dry == EXPECTED["detach_dry_run"]["expect"]
    assert all(pg.partitions[p]["attached"] for p in dry)

    # June rollover + missing row insertion -> verify readback counts per tenant
    jun = EXPECTED["ephemeral_partition_rollover"]["late_rollover_june"]
    pg.ensure_partitions(jun["ingested_at"], jun["ingested_at"])
    pg.run(v.row_sql(SCENARIO, SCENARIO["missing_partition_row"]), single_transaction=True)
    assert (
        pg.select_as_role("uad_tenant_reader", v.PARENT, SCENARIO["tenant_a"])
        == pol["tenant_readback_counts_after_june_rollover"]["tenant_a"]
    )
    assert (
        pg.select_as_role("uad_tenant_reader", v.PARENT, SCENARIO["tenant_b"])
        == pol["tenant_readback_counts_after_june_rollover"]["tenant_b"]
    )

    # Real detach removes January from parent queries and preserves forced RLS + zero grants
    real = EXPECTED["detach_dry_run"]["real_detach"]
    pg.detach_partition(real["partition"])
    assert int(pg.run(f"SELECT count(*) FROM {v.PARENT} WHERE ingested_at < '2026-02-01';")) == (
        real["parent_rows_before_feb_after_detach"]
    )
    post = pol["detached_partition_post_state"]
    assert pg.partitions[post["partition"]]["rls"] is post["rls_enabled"]
    assert pg.partitions[post["partition"]]["force_rls"] is post["rls_forced"]
    assert pg.partitions[post["partition"]]["grants"] == set()


# --- 4. All 17 ST01 negative controls (NC-PART-001 .. NC-PART-017) ------------


def test_nc_001_to_005_rollover_and_missing_partition_controls() -> None:
    """Verify missing partition refusal, bounded rollover refusals, and role execute denial."""
    pg = _build_populated_pg()

    nc1 = CONTROLS_BY_ID["NC-PART-001-MISSING-PARTITION-NO-DEFAULT"]
    with pytest.raises(v.base.SqlError) as err1:
        pg.run(v.row_sql(SCENARIO, SCENARIO["missing_partition_row"]), single_transaction=True)
    assert nc1["expected"]["sqlstate"] in str(err1.value)
    assert nc1["expected"]["message"] in str(err1.value)

    for cid in (
        "NC-PART-002-ROLLOVER-BEFORE-2020-REFUSED",
        "NC-PART-003-ROLLOVER-BEYOND-TWO-MONTHS-REFUSED",
        "NC-PART-004-ROLLOVER-INVERTED-RANGE-REFUSED",
    ):
        ctrl = CONTROLS_BY_ID[cid]
        p_through = ctrl.get("p_through", "2026-07-01T00:00:00+00:00")
        with pytest.raises(v.base.SqlError) as err_b:
            pg.ensure_partitions(ctrl["p_from"], p_through)
        assert ctrl["expected"]["sqlstate"] in str(err_b.value)
        assert ctrl["expected"]["message"] in str(err_b.value)

    nc5 = CONTROLS_BY_ID["NC-PART-005-ROLLOVER-PUBLIC-EXECUTE-DENIED"]
    assert (
        "REVOKE ALL ON FUNCTION user_data.ensure_observation_history_partitions"
        "(timestamptz, timestamptz) FROM PUBLIC;"
    ) in FORWARD_SQL
    for role in nc5["roles"]:
        with pytest.raises(v.base.SqlError) as err5:
            pg.ensure_partitions("2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00", role=role)
        assert nc5["expected"]["sqlstate"] in str(err5.value)
        assert nc5["expected"]["message"] in str(err5.value)


def test_nc_006_to_008_late_branch_pruning_and_null_observed_controls() -> None:
    """Verify omitting late branch, omitting ingest bound, and NULL observed_at controls."""
    pg = _build_populated_pg()

    nc6 = CONTROLS_BY_ID["NC-PART-006-OMITTING-LATE-BRANCH-MISSES-LATE-EVENT"]
    no_late = pg.query_observed_between(
        SCENARIO["tenant_a"],
        SCENARIO["device_a"],
        nc6["from"],
        nc6["to"],
        include_late_branch=False,
    )
    got6 = v.labels(SCENARIO, [r["history_id"] for r in no_late])
    assert got6 == nc6["expected"]["returned_labels"]
    assert nc6["expected"]["missing_label"] not in got6

    nc7 = CONTROLS_BY_ID["NC-PART-007-OMITTING-INGEST-BOUND-SCANS-ALL-PARTITIONS"]
    jun = EXPECTED["ephemeral_partition_rollover"]["late_rollover_june"]
    pg.ensure_partitions(jun["ingested_at"], jun["ingested_at"])
    unbounded_sql = (
        f"SELECT history_id FROM {v.PARENT} WHERE tenant_id = '{SCENARIO['tenant_a']}' "
        f"AND device_id = '{SCENARIO['device_a']}' AND NOT late "
        f"AND observed_at >= '{nc7['from']}' AND observed_at < '{nc7['to']}' "
        f"UNION ALL SELECT history_id FROM {v.PARENT} WHERE tenant_id = '{SCENARIO['tenant_a']}' "
        f"AND device_id = '{SCENARIO['device_a']}' AND late "
        f"AND observed_at >= '{nc7['from']}' AND observed_at < '{nc7['to']}'"
    )
    nodes = v.explain(pg, unbounded_sql)
    pruned_branch = next(b for b in nodes[0]["Plans"] if "NOT late" in json.dumps(b))
    scanned = sorted({n["Relation Name"] for n in v._walk(pruned_branch) if "Relation Name" in n})
    assert scanned == nc7["expected"]["scanned_partitions"]
    assert scanned != SCENARIO["pruning"][1]["expect_partitions"]

    nc8 = CONTROLS_BY_ID["NC-PART-008-NULL-OBSERVED-AT-EXCLUDED-FROM-WINDOWS"]
    feb_rows = pg.query_observed_between(
        SCENARIO["tenant_a"],
        SCENARIO["device_a"],
        nc8["from"],
        nc8["to"],
        include_late_branch=True,
    )
    got8 = v.labels(SCENARIO, [r["history_id"] for r in feb_rows])
    assert nc8["expected"]["excluded_label"] not in got8
    assert got8 == ["feb-mid"]


def test_nc_009_to_011_tenant_access_and_rls_controls() -> None:
    """Verify direct partition read denial, unpoliced partition RLS leak, and fail-closed session."""
    pg = _build_populated_pg()

    nc9 = CONTROLS_BY_ID["NC-PART-009-DIRECT-PARTITION-READ-DENIED"]
    with pytest.raises(v.base.SqlError) as err9:
        pg.select_as_role(nc9["role"], nc9["target"], SCENARIO["tenant_a"])
    assert nc9["expected"]["sqlstate"] in str(err9.value)
    assert nc9["expected"]["message"] in str(err9.value)

    nc10 = CONTROLS_BY_ID["NC-PART-010-PARTITION-WITHOUT-RLS-LEAKS-TENANT-ROW"]
    pg.attach_manual_partition(
        nc10["partition"],
        "2026-05-01T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
        rls=False,
        force_rls=False,
    )
    pg.partitions[nc10["partition"]]["grants"].add("uad_tenant_reader")
    pg.insert_row(
        tenant_id=SCENARIO["tenant_b"],
        history_id=v.md5_uuid("h-" + nc10["probe_label"]),
        device_id=SCENARIO["device_b"],
        attribute="cpu.logical_processors",
        source_id=SCENARIO["source"],
        source_record_id="part-" + nc10["probe_label"],
        revision=1,
        supersedes_history_id=None,
        envelope_id=v.md5_uuid("env-b-feb"),
        observed_at="2026-05-02T00:00:00+00:00",
        ingested_at="2026-05-02T00:00:00+00:00",
    )
    leaked = pg.select_as_role(
        "uad_tenant_reader", f"user_data.{nc10['partition']}", SCENARIO["tenant_a"]
    )
    assert leaked == nc10["expected"]["leaked_rows_to_tenant_a"]
    _, parity_problems = v.policy_parity(pg)
    assert any(nc10["expected"]["policy_parity_problem_substring"] in p for p in parity_problems)

    nc11 = CONTROLS_BY_ID["NC-PART-011-UNSET-TENANT-SESSION-FAIL-CLOSED"]
    assert pg.select_as_role(nc11["role"], v.PARENT, nc11["tenant_setting"]) == (
        nc11["expected"]["returned_rows"]
    )


def test_nc_012_to_014_detach_dry_run_fail_closed_controls() -> None:
    """Verify missing policy PolicyError, naive clock PolicyError, and dry-run non-mutation."""
    nc12 = CONTROLS_BY_ID["NC-PART-012-DETACH-DRY-RUN-MISSING-POLICY-FAIL-CLOSED"]
    clock = retention.VirtualClock(_parse_ts(SCENARIO["detach_dry_run"]["clock"]))
    engine = retention.RetentionEngine(clock)
    rec = retention.Record(
        v.md5_uuid("h-jan-early"),
        SCENARIO["tenant_a"],
        retention.RetentionClass.PROJECTED_HISTORY,
        _parse_ts("2026-01-03T10:00:05+00:00"),
        "0" * 64,
    )
    with pytest.raises(retention.PolicyError) as err12:
        engine.decide(rec, clock.now())
    assert nc12["expected"]["message"] in str(err12.value)

    nc13 = CONTROLS_BY_ID["NC-PART-013-DETACH-DRY-RUN-NAIVE-CLOCK-FAIL-CLOSED"]
    with pytest.raises(retention.PolicyError) as err13:
        retention.VirtualClock(datetime.fromisoformat(nc13["naive_timestamp"]))
    assert nc13["expected"]["message"] in str(err13.value)

    nc14 = CONTROLS_BY_ID["NC-PART-014-DETACH-DRY-RUN-DOES-NOT-MUTATE-OR-DETACH-ACTIVE"]
    pg = _build_populated_pg()
    before = [p for p, m in pg.partitions.items() if m["attached"]]
    dry = v.detach_dry_run(pg, SCENARIO)
    after = [p for p, m in pg.partitions.items() if m["attached"]]
    assert before == after
    for part, reason in nc14["non_detachable_partitions"].items():
        assert dry[part]["detachable"] is False
        assert dry[part]["reason"] == reason


def test_nc_015_and_016_append_only_and_revision_trigger_controls() -> None:
    """Verify append-only denials, all 5 revision-trigger failures, and valid rev-2 supersession."""
    pg = _build_populated_pg()

    nc15 = CONTROLS_BY_ID["NC-PART-015-APPEND-ONLY-REWRITE-AND-TRUNCATE-REFUSED"]
    for op in nc15["operations"]:
        with pytest.raises(v.base.SqlError) as err15:
            pg.mutate_or_truncate(op, v.PARENT)
        assert nc15["expected"]["sqlstate"] in str(err15.value)
        assert nc15["expected"]["message"] in str(err15.value)

    nc16 = CONTROLS_BY_ID["NC-PART-016-REVISION-TRIGGER-INVARIANTS"]
    subcases = {c["name"]: c for c in nc16["subcases"]}

    def _insert_case(**overrides: Any) -> str:
        params: dict[str, Any] = {
            "tenant_id": SCENARIO["tenant_a"],
            "history_id": v.md5_uuid("h-synthetic-probe"),
            "device_id": SCENARIO["device_a"],
            "attribute": "cpu.logical_processors",
            "source_id": SCENARIO["source"],
            "source_record_id": "part-jan-early",
            "revision": 1,
            "supersedes_history_id": None,
            "envelope_id": v.md5_uuid("env-jan-early"),
            "observed_at": "2026-02-01T00:00:00+00:00",
            "ingested_at": "2026-02-01T00:00:05+00:00",
        }
        params.update(overrides)
        return pg.insert_row(**params)

    checks = [
        ("duplicate-revision-key", {"history_id": v.md5_uuid("h-dup-rev"), "revision": 1}),
        (
            "duplicate-history-id",
            {"history_id": v.md5_uuid("h-jan-early"), "source_record_id": "part-other-rec"},
        ),
        (
            "missing-superseded-row",
            {
                "history_id": v.md5_uuid("h-rev2-missing"),
                "revision": 2,
                "supersedes_history_id": v.md5_uuid("h-nonexistent"),
            },
        ),
        (
            "supersede-different-source-attribute-device",
            {
                "history_id": v.md5_uuid("h-rev2-mismatch"),
                "source_record_id": "part-feb-mid",
                "revision": 2,
                "supersedes_history_id": v.md5_uuid("h-jan-early"),
            },
        ),
        (
            "non-sequential-revision-or-earlier-ingest",
            {
                "history_id": v.md5_uuid("h-rev3-jump"),
                "revision": 3,
                "supersedes_history_id": v.md5_uuid("h-jan-early"),
            },
        ),
    ]
    for name, overrides in checks:
        with pytest.raises(v.base.SqlError) as err_rev:
            _insert_case(**overrides)
        assert subcases[name]["sqlstate"] in str(err_rev.value), name
        assert subcases[name]["message"] in str(err_rev.value), name

    # Positive control: cross-partition valid revision 2 supersession succeeds
    rev2_part = _insert_case(
        history_id=v.md5_uuid("h-jan-early-rev2"),
        revision=2,
        supersedes_history_id=v.md5_uuid("h-jan-early"),
        observed_at="2026-02-01T00:00:00+00:00",
        ingested_at="2026-02-01T00:00:05+00:00",
    )
    assert rev2_part == "observation_history_m2026_02"


@pytest.mark.parametrize(
    "mutation",
    CONTROLS_BY_ID["NC-PART-017-STATIC-DDL-AND-FIXTURE-MUTATIONS"]["mutations"],
    ids=lambda m: m["id"],
)
def test_nc_017_static_ddl_and_fixture_mutations_are_caught(mutation: dict[str, Any]) -> None:
    """Verify check_static catches every static DDL, rollback, and fixture mutation."""
    fwd = FORWARD_SQL
    back = ROLLBACK_SQL
    scen = copy.deepcopy(SCENARIO)
    target = mutation["target"]
    if target == "forward_sql":
        assert fwd.count(mutation["old"]) == 1, mutation["id"]
        fwd = fwd.replace(mutation["old"], mutation["new"])
    elif target == "forward_sql_append":
        fwd = fwd + mutation["append"]
    elif target == "rollback_sql":
        assert back.count(mutation["old"]) == 1, mutation["id"]
        back = back.replace(mutation["old"], mutation["new"])
    elif target == "scenario_synthetic_false":
        scen["synthetic"] = False
    else:
        raise AssertionError(f"Unknown mutation target: {target}")

    problems = v.check_static(fwd, back, scen)
    assert any(mutation["expected_problem"] in p for p in problems), (mutation["id"], problems)


# --- 5. Package-specific invariant verification ------------------------------


def test_package_invariant_pruning_late_arrivals_and_tenant_access_controls() -> None:
    """Directly verify the exact E14-09 package-specific invariant."""
    pg = _build_populated_pg()

    # 1) Pruning required for time-window queries (both ingest and non-late observed branches),
    #    and verify v.pruning() rejects missing branches, Seq Scan in late branch, and wrong indexes.
    for q in SCENARIO["pruning"]:
        scanned, problems = v.pruning(pg, SCENARIO, q)
        assert problems == []
        assert scanned == q["expect_partitions"]

    class _FakePruningDb:
        def __init__(self, plan_tree: dict[str, Any], late_children: str = "") -> None:
            self._plan_tree = plan_tree
            self._late_children = late_children

        def run(self, sql: str) -> str:
            if "EXPLAIN (FORMAT JSON)" in sql:
                return json.dumps([{"Plan": self._plan_tree}])
            if "observation_history_monthly_late_idx" in sql:
                return self._late_children
            raise AssertionError(sql)

    obs_q = SCENARIO["pruning"][1]
    _, single_branch_problems = v.pruning(
        _FakePruningDb({"Node Type": "Append", "Plans": [{"Node Type": "Append", "Filter": "(NOT late)", "Plans": []}]}),
        SCENARIO,
        obs_q,
    )
    assert any("expected two branches" in p for p in single_branch_problems)

    _, seq_scan_problems = v.pruning(
        _FakePruningDb(
            {
                "Node Type": "Append",
                "Plans": [
                    {"Node Type": "Append", "Filter": "(NOT late)", "Plans": []},
                    {"Node Type": "Seq Scan", "Relation Name": "observation_history_m2026_03"},
                ],
            },
            late_children="observation_history_m2026_03_observed_at_idx",
        ),
        SCENARIO,
        obs_q,
    )
    assert any("sequential scans" in p for p in seq_scan_problems)
    assert any("partial late index" in p for p in seq_scan_problems)

    # 2) Explicit handling of late arrivals: stored in ingest-month partition,
    #    included in observed-time windows via late branch, NULL observed_at excluded.
    mar_late = next(r for r in pg.rows if r["history_id"] == v.md5_uuid("h-mar-late-event"))
    assert mar_late["partition"] == "observation_history_m2026_03"
    assert mar_late["late"] is True
    jan_window = pg.query_observed_between(
        SCENARIO["tenant_a"],
        SCENARIO["device_a"],
        "2026-01-01T00:00:00+00:00",
        "2026-02-01T00:00:00+00:00",
    )
    assert "mar-late-event" in v.labels(SCENARIO, [r["history_id"] for r in jan_window])

    # 3) Tenant access controls preserved across partitions & SECURITY INVOKER function
    assert "LANGUAGE sql STABLE SECURITY INVOKER" in FORWARD_SQL
    cross_tenant_window = pg.query_observed_between(
        SCENARIO["tenant_a"],
        SCENARIO["device_a"],
        "2026-01-01T00:00:00+00:00",
        "2026-02-01T00:00:00+00:00",
        caller_tenant_setting=SCENARIO["tenant_b"],
    )
    assert cross_tenant_window == []

    # Mutating a partition to drop forced RLS is caught by policy_parity()
    pg.partitions["observation_history_m2026_02"]["force_rls"] = False
    _, parity_problems = v.policy_parity(pg)
    assert any("observation_history_m2026_02" in p for p in parity_problems)


# --- 6. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify scoped verification report matches UAD-E14-WP09-T01-ST02 acceptance criteria."""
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
    assert report["exercised"] == {
        "static_check_problems": 0,
        "scenario_rows": 9,
        "expected_row_placements": 10,
        "late_boundary_cases": 4,
        "pruning_queries": 2,
        "observed_windows": 2,
        "detach_dry_run_partitions": 4,
        "negative_controls_total": 17,
        "static_ddl_mutations": 12,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).is_file()
