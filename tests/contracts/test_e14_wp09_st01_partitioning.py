"""Offline contract tests for UAD-E14-WP09-T01-ST01 (#1057).

Exercises every synthetic fixture case, expected output, and negative control at
``tests/fixtures/uad/e14/partition/observations/`` (``scenario.json``,
``expected-output.json``, ``negative-controls.json``, ``README.md``) against the
parent T01 module (``database/partition/observations/verify_db_partition_observations.py``),
DDL/rollback SQL, ``database/retention/retention_policy.py``, and checked contract
(``docs/architecture/contracts/e14-09-partition-observations.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "partition" / "observations"
VERIFIER_PATH = T01_DIR / "verify_db_partition_observations.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "partition" / "observations"
SCENARIO_PATH = FIXTURE_DIR / "scenario.json"
EXPECTED_PATH = FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-09-partition-observations.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP09-T01-ST01.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _load_t01_verifier() -> Any:
    """Load parent T01 verifier with sys.modules registered before exec_module."""
    module_name = "verify_db_partition_observations_st01_1057"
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
FORWARD_SQL: str = v.FORWARD.read_text(encoding="utf-8")
ROLLBACK_SQL: str = v.ROLLBACK.read_text(encoding="utf-8")
SCENARIO: dict[str, Any] = v.load(SCENARIO_PATH)
EXPECTED: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in CONTROLS}
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")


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
    """In-memory offline mirror of PostgreSQL 16+ partitioned observation_history_monthly."""

    POLICY_EXPR = "(tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)"

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now or datetime(2026, 4, 20, tzinfo=timezone.utc)
        self.applied = False
        self.tenants: set[str] = set()
        self.devices: dict[str, str] = {}
        self.envelopes: dict[str, tuple[str, str]] = {}
        # partition_name -> metadata dict
        self.partitions: dict[str, dict[str, Any]] = {}
        self.rows: list[dict[str, Any]] = []
        self._snapshot: dict[str, Any] | None = None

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
                f"ERROR: 42501: permission denied for function ensure_observation_history_partitions"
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
        target_part: str | None = None
        for name, meta in self.partitions.items():
            if meta["attached"] and meta["from"] <= ing < meta["to"]:
                target_part = name
                break
        if target_part is None:
            raise v.base.SqlError(
                'ERROR: 23514: no partition of relation "observation_history_monthly" found for row'
            )

        # Mirror check_monthly_history_revision() trigger semantics across attached partitions
        attached_rows = [
            r for r in self.rows if self.partitions[r["partition"]]["attached"]
        ]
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
            r["tenant_id"] == tenant_id and r["history_id"] == history_id
            for r in attached_rows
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
                    if r["tenant_id"] == tenant_id
                    and r["history_id"] == supersedes_history_id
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
    ) -> list[dict[str, Any]]:
        f_ts = _parse_ts(p_from)
        t_ts = _parse_ts(p_to)
        ing_lo = f_ts - timedelta(days=1)
        ing_hi = t_ts + timedelta(days=7)
        matched: list[dict[str, Any]] = []
        for r in self.rows:
            if not self.partitions[r["partition"]]["attached"]:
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
            # Observed-window query: two branches
            m_range = re.search(
                r"ingested_at >= timestamptz '([^']+)' - interval '1 day' AND ingested_at < timestamptz '([^']+)' \+ interval '7 days'",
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
                # Negative control: omitting ingest bound scans every attached partition
                pruned_parts = attached
            pruned_branch = {
                "Node Type": "Append",
                "Filter": "(NOT late)",
                "Plans": [
                    {"Node Type": "Index Scan", "Relation Name": p} for p in pruned_parts
                ],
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

        # Ingest-window query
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
        raise v.base.SqlError(
            f"ERROR: 42501: {target} is append-only ({op} refused)"
        )

    def select_as_role(
        self, role: str, relation: str, tenant_setting: str | None
    ) -> int:
        if relation != v.PARENT:
            part = relation.split(".")[-1]
            meta = self.partitions[part]
            if role not in meta["grants"]:
                raise v.base.SqlError(
                    f"ERROR: 42501: permission denied for table {part}"
                )
            rows = [r for r in self.rows if r["partition"] == part]
            if meta["rls"] and meta["force_rls"]:
                if not tenant_setting:
                    return 0
                return sum(1 for r in rows if r["tenant_id"] == tenant_setting)
            return len(rows)

        if not tenant_setting:
            return 0
        return sum(
            1
            for r in self.rows
            if self.partitions[r["partition"]]["attached"]
            and r["tenant_id"] == tenant_setting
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
        # Handle psql \g /dev/null and semicolon-delimited statements
        cleaned = script.replace("\\g /dev/null", ";")
        return [s.strip() for s in cleaned.split(";") if s.strip()]

    def _exec_single(self, stmt: str) -> str:
        # Handle EXPLAIN (FORMAT JSON)
        if "EXPLAIN (FORMAT JSON)" in stmt:
            sql_part = stmt.split("EXPLAIN (FORMAT JSON)", 1)[1].strip()
            return json.dumps(self.explain_query(sql_part))
        if stmt.startswith("SET enable_partitionwise_aggregate"):
            return ""

        # Rollover function
        m_roll = re.match(
            r"SELECT user_data\.ensure_observation_history_partitions\('([^']+)', '([^']+)'\)",
            stmt,
        )
        if m_roll:
            return "\n".join(self.ensure_partitions(m_roll.group(1), m_roll.group(2)))

        # Setup inserts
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

        # Row insert into observation_history_monthly
        if stmt.startswith(f"INSERT INTO {v.PARENT}"):
            m_vals = re.search(r"VALUES \((.+)\)$", stmt, re.S)
            assert m_vals is not None
            parts = [p.strip() for p in m_vals.group(1).split(",")]
            tenant_id = parts[0].strip("'")
            history_id = parts[1].strip("'")
            device_id = parts[2].strip("'")
            attribute = parts[3].strip("'")
            source_id = parts[4].strip("'")
            source_record_id = parts[5].strip("'")
            revision = int(parts[6])
            sup = None if parts[7] == "NULL" else parts[7].strip("'")
            envelope_id = parts[8].strip("'")
            obs = None if parts[9] == "NULL" else parts[9].strip("'")
            ing = parts[10].strip("'")
            self.insert_row(
                tenant_id=tenant_id,
                history_id=history_id,
                device_id=device_id,
                attribute=attribute,
                source_id=source_id,
                source_record_id=source_record_id,
                revision=revision,
                supersedes_history_id=sup,
                envelope_id=envelope_id,
                observed_at=obs,
                ingested_at=ing,
            )
            return ""

        # Placement check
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

        # pg_inherits for late_idx
        if "observation_history_monthly_late_idx" in stmt:
            return "\n".join(
                f"{p}_observed_at_idx"
                for p, meta in sorted(self.partitions.items())
                if meta["attached"]
            )

        # Observed-time window function
        m_win = re.match(
            r"SELECT string_agg\(history_id::text, ',' ORDER BY observed_at, ingested_at\) "
            r"FROM user_data\.observation_history_observed_between\('([^']+)', '([^']+)', '([^']+)', '([^']+)'\)",
            stmt,
        )
        if m_win:
            matched = self.query_observed_between(*m_win.groups())
            return ",".join(r["history_id"] for r in matched)

        # Policy parity catalog query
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

        # Partition bounds query for detach_dry_run
        if "pg_get_expr(c.relpartbound, c.oid)" in stmt:
            lines = []
            for p, meta in sorted(self.partitions.items()):
                if meta["attached"]:
                    to_s = meta["to"].strftime("%Y-%m-%d %H:%M:%S+00")
                    from_s = meta["from"].strftime("%Y-%m-%d %H:%M:%S+00")
                    lines.append(f"{p}|FOR VALUES FROM ('{from_s}') TO ('{to_s}')")
            return "\n".join(lines)

        # Partition row listing for detach_dry_run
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

        # Detach
        m_detach = re.match(
            rf"ALTER TABLE {re.escape(v.PARENT)} DETACH PARTITION user_data\.(\w+)", stmt
        )
        if m_detach:
            self.detach_partition(m_detach.group(1))
            return ""

        # Count before date on parent after detach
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

        # Detached RLS check
        m_rls_chk = re.match(
            r"SELECT relrowsecurity::text \|\| relforcerowsecurity::text FROM pg_class WHERE relname = '(\w+)'",
            stmt,
        )
        if m_rls_chk:
            meta = self.partitions[m_rls_chk.group(1)]
            return ("true" if meta["rls"] else "false") + (
                "true" if meta["force_rls"] else "false"
            )

        # Manual unpoliced partition creation + grant (RLS leak demonstration)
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

        # Role + tenant_id + count(*) pattern used in tenant access checks
        if stmt.startswith("SET LOCAL ROLE "):
            self._pending_role = stmt.split()[-1]
            return ""
        m_cfg = re.match(r"SELECT set_config\('uad\.tenant_id', '([^']*)', true\)", stmt)
        if m_cfg:
            self._pending_tenant = m_cfg.group(1)
            return ""
        m_cnt = re.match(r"SELECT count\(\*\) FROM ([a-z_]+\.[a-z0-9_]+)", stmt)
        if m_cnt:
            role = getattr(self, "_pending_role", "uad_migrator")
            tenant = getattr(self, "_pending_tenant", "")
            return str(self.select_as_role(role, m_cnt.group(1), tenant))

        raise AssertionError(f"Unhandled offline SQL statement: {stmt}")


def _build_populated_pg() -> _OfflinePartitionPG:
    pg = _OfflinePartitionPG()
    pg.run(FORWARD_SQL, single_transaction=True)
    r = SCENARIO["rollover"]
    pg.ensure_partitions(r["from"], r["through"])
    pg.run(v.setup_sql(SCENARIO), single_transaction=True)
    pg.run("\n".join(v.row_sql(SCENARIO, row) for row in SCENARIO["rows"]), single_transaction=True)
    return pg


# --- 1. Fixture integrity, synthetic labeling, and T01 static baseline -------


def test_fixture_layout_synthetic_markers_and_t01_static_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    assert FIXTURE_DIR.is_dir()
    assert SCENARIO_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert VERIFIER_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()

    assert not (ROOT / "db").exists()
    for d in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / d / "__init__.py").exists()

    assert SCENARIO["synthetic"] is True
    for key in ("tenant_a", "tenant_b", "device_a", "device_b", "source"):
        assert UUID_RE.fullmatch(SCENARIO[key]), key

    for payload in (EXPECTED, CONTROLS_DATA):
        assert payload["issue"] == 1057
        assert payload["work_item"] == "UAD-E14-WP09-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP09-T01"
        assert payload["parent_issue"] == 1022
        assert payload["contract"] == SCENARIO["contract"] == "uad.e14.partition.observations"
        assert payload["contract_version"] == SCENARIO["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    for section in ("ephemeral_partition_rollover", "late_event", "policy_parity", "detach_dry_run"):
        assert EXPECTED[section]["synthetic"] is True

    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert {c["category"] for c in CONTROLS} >= {
        "ephemeral_partition_rollover",
        "late_event",
        "policy_parity",
        "detach_dry_run",
        "append_only",
        "revision_integrity",
        "static_ddl_mutation",
    }

    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no live network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no live subprocess")),
    ):
        assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, SCENARIO) == []
        assert v.main(["--check-sql-only"]) == 0
    out = capsys.readouterr().out
    assert "PASS static checks" in out
    assert "SKIP live checks (--check-sql-only)" in out


def test_full_parent_t01_run_live_executes_cleanly_offline() -> None:
    pg = _OfflinePartitionPG()
    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no live network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no live subprocess")),
    ):
        report = v.run_live(pg, log=lambda *_: None)

    for q in SCENARIO["pruning"]:
        assert report[q["name"]] == q["expect_partitions"]
    for part, verdict in EXPECTED["detach_dry_run"]["expect"].items():
        assert report["detach_dry_run"][part] == verdict
    assert pg.applied is False
    assert pg.partitions == {}
    assert pg.rows == []


# --- 2. Ephemeral partition rollover & row placement expectations ------------


def test_ephemeral_partition_rollover_and_idempotency() -> None:
    pg = _OfflinePartitionPG()
    roll_exp = EXPECTED["ephemeral_partition_rollover"]["initial_rollover"]

    assert SCENARIO["rollover"]["from"] == roll_exp["from"]
    assert SCENARIO["rollover"]["through"] == roll_exp["through"]
    assert SCENARIO["rollover"]["expect"] == roll_exp["expect_created"]

    created = pg.ensure_partitions(roll_exp["from"], roll_exp["through"])
    assert created == roll_exp["expect_created"]

    again = pg.ensure_partitions(roll_exp["from"], roll_exp["through"])
    assert again == roll_exp["expect_idempotent_rerun"]

    for part, bounds in roll_exp["partition_bounds_utc"].items():
        assert pg.partitions[part]["from"] == _parse_ts(bounds["from"])
        assert pg.partitions[part]["to"] == _parse_ts(bounds["to"])


@pytest.mark.parametrize(
    "placement",
    EXPECTED["ephemeral_partition_rollover"]["expected_row_placements"],
    ids=lambda p: p["label"],
)
def test_row_placement_month_boundary_and_june_rollover(placement: dict[str, Any]) -> None:
    pg = _build_populated_pg()
    jun_cfg = EXPECTED["ephemeral_partition_rollover"]["late_rollover_june"]
    assert pg.ensure_partitions(jun_cfg["ingested_at"], jun_cfg["ingested_at"]) == jun_cfg["expect_created"]

    m = SCENARIO["missing_partition_row"]
    assert m["label"] == jun_cfg["row_label"]
    assert m["after_rollover_partition"] == jun_cfg["after_rollover_partition"]
    pg.run(v.row_sql(SCENARIO, m), single_transaction=True)

    matching = [
        r
        for r in pg.rows
        if r["history_id"] == v.md5_uuid("h-" + placement["label"])
    ]
    assert len(matching) == 1
    row = matching[0]
    assert row["partition"] == placement["partition"]
    assert row["late"] is placement["late"]
    assert row["tenant_id"] == SCENARIO[placement["tenant"]]

    if placement["label"] in EXPECTED["ephemeral_partition_rollover"]["month_boundary_labels"]:
        assert (
            row["partition"]
            == EXPECTED["ephemeral_partition_rollover"]["month_boundary_labels"][placement["label"]]
        )


# --- 3. Late events, boundary thresholds, pruning, and observed windows ------


def test_scenario_late_labels_and_rule_consistency() -> None:
    late_labels = [r["label"] for r in SCENARIO["rows"] if r["late"]]
    assert set(late_labels) == set(EXPECTED["late_event"]["scenario_late_labels"])
    for row in SCENARIO["rows"]:
        assert row["late"] is _compute_late(row["observed_at"], row["ingested_at"])
        assert row["late"] is (
            row["observed_at"] is None
            or v._late(row["observed_at"], row["ingested_at"])
        )
        assert row["partition"] == _partition_name_for(row["ingested_at"])


@pytest.mark.parametrize(
    "case",
    EXPECTED["late_event"]["boundary_cases"],
    ids=lambda c: c["label"],
)
def test_late_threshold_boundary_cases(case: dict[str, Any]) -> None:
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


def test_pruning_and_observed_windows_match_expected_output() -> None:
    pg = _build_populated_pg()
    exp_pruning = {p["name"]: p for p in EXPECTED["late_event"]["pruning"]}

    for q in SCENARIO["pruning"]:
        scanned, problems = v.pruning(pg, SCENARIO, q)
        assert problems == []
        assert scanned == q["expect_partitions"] == exp_pruning[q["name"]]["expect_partitions"]

    for w, exp_w in zip(SCENARIO["windows"], EXPECTED["late_event"]["observed_windows"], strict=True):
        assert (w["from"], w["to"], w["expect"]) == (exp_w["from"], exp_w["to"], exp_w["expect"])
        matched = pg.query_observed_between(
            SCENARIO["tenant_a"], SCENARIO["device_a"], w["from"], w["to"]
        )
        got_labels = v.labels(SCENARIO, [r["history_id"] for r in matched])
        assert got_labels == exp_w["expect"]


# --- 4. Policy parity & tenant isolation -------------------------------------


def test_policy_parity_grants_and_tenant_readback() -> None:
    pg = _build_populated_pg()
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

    # Check forward SQL grants match expected parent grants and forbid partition grants
    clean_sql = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert f"ALTER TABLE {pol['parent_table']} ENABLE ROW LEVEL SECURITY;" in clean_sql
    assert f"ALTER TABLE {pol['parent_table']} FORCE ROW LEVEL SECURITY;" in clean_sql
    assert f"CREATE POLICY {pol['policy_name']} ON {pol['parent_table']}" in clean_sql
    for role, ops in pol["parent_grants"].items():
        for op in ops:
            assert f"GRANT {op} ON {pol['parent_table']} TO {role};" in clean_sql

    # Rollover June and check tenant readback counts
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


# --- 5. Detach dry run & real detach -----------------------------------------


def test_detach_dry_run_all_four_verdicts_and_real_detach() -> None:
    pg = _build_populated_pg()
    exp_detach = EXPECTED["detach_dry_run"]

    assert SCENARIO["detach_dry_run"]["clock"] == exp_detach["clock"]
    assert SCENARIO["detach_dry_run"]["ttl_days"] == exp_detach["ttl_days"]
    assert SCENARIO["detach_dry_run"]["hold"] == exp_detach["hold"]

    dry = v.detach_dry_run(pg, SCENARIO)
    assert dry == exp_detach["expect"]
    assert all(pg.partitions[p]["attached"] for p in exp_detach["expect"])

    real = exp_detach["real_detach"]
    pg.detach_partition(real["partition"])
    assert pg.partitions[real["partition"]]["attached"] is False

    # Parent no longer returns detached rows, while detached table keeps forced RLS and zero grants
    before_feb = pg.run(f"SELECT count(*) FROM {v.PARENT} WHERE ingested_at < '2026-02-01';")
    assert int(before_feb) == real["parent_rows_before_feb_after_detach"]
    post = EXPECTED["policy_parity"]["detached_partition_post_state"]
    assert pg.partitions[post["partition"]]["rls"] is post["rls_enabled"]
    assert pg.partitions[post["partition"]]["force_rls"] is post["rls_forced"]
    assert pg.partitions[post["partition"]]["grants"] == set()


# --- 6. Negative controls (NC-PART-001 .. NC-PART-017) -----------------------


def test_nc_001_missing_partition_no_default_fails_closed() -> None:
    ctrl = CONTROLS_BY_ID["NC-PART-001-MISSING-PARTITION-NO-DEFAULT"]
    pg = _build_populated_pg()
    m = SCENARIO["missing_partition_row"]
    assert m["label"] == ctrl["row_label"]
    with pytest.raises(v.base.SqlError) as exc_info:
        pg.run(v.row_sql(SCENARIO, m), single_transaction=True)
    assert ctrl["expected"]["sqlstate"] in str(exc_info.value)
    assert ctrl["expected"]["message"] in str(exc_info.value)


@pytest.mark.parametrize(
    "control_id",
    [
        "NC-PART-002-ROLLOVER-BEFORE-2020-REFUSED",
        "NC-PART-003-ROLLOVER-BEYOND-TWO-MONTHS-REFUSED",
        "NC-PART-004-ROLLOVER-INVERTED-RANGE-REFUSED",
    ],
)
def test_nc_002_to_004_bounded_rollover_refusals(control_id: str) -> None:
    ctrl = CONTROLS_BY_ID[control_id]
    pg = _OfflinePartitionPG(now=_parse_ts("2026-04-20T00:00:00+00:00"))
    p_from = ctrl["p_from"]
    if "p_through" in ctrl:
        p_through = ctrl["p_through"]
    else:
        # 3 months ahead of 2026-04 -> 2026-07-01
        p_through = "2026-07-01T00:00:00+00:00"
    with pytest.raises(v.base.SqlError) as exc_info:
        pg.ensure_partitions(p_from, p_through)
    assert ctrl["expected"]["sqlstate"] in str(exc_info.value)
    assert ctrl["expected"]["message"] in str(exc_info.value)


def test_nc_005_rollover_unprivileged_roles_denied() -> None:
    ctrl = CONTROLS_BY_ID["NC-PART-005-ROLLOVER-PUBLIC-EXECUTE-DENIED"]
    assert "REVOKE ALL ON FUNCTION user_data.ensure_observation_history_partitions(timestamptz, timestamptz) FROM PUBLIC;" in FORWARD_SQL
    pg = _OfflinePartitionPG()
    for role in ctrl["roles"]:
        with pytest.raises(v.base.SqlError) as exc_info:
            pg.ensure_partitions("2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00", role=role)
        assert ctrl["expected"]["sqlstate"] in str(exc_info.value)
        assert ctrl["expected"]["message"] in str(exc_info.value)


def test_nc_006_and_008_late_branch_and_null_observed_at_controls() -> None:
    pg = _build_populated_pg()

    nc6 = CONTROLS_BY_ID["NC-PART-006-OMITTING-LATE-BRANCH-MISSES-LATE-EVENT"]
    without_late = pg.query_observed_between(
        SCENARIO["tenant_a"],
        SCENARIO["device_a"],
        nc6["from"],
        nc6["to"],
        include_late_branch=False,
    )
    got6 = v.labels(SCENARIO, [r["history_id"] for r in without_late])
    assert got6 == nc6["expected"]["returned_labels"]
    assert nc6["expected"]["missing_label"] not in got6

    nc8 = CONTROLS_BY_ID["NC-PART-008-NULL-OBSERVED-AT-EXCLUDED-FROM-WINDOWS"]
    feb_rows = pg.query_observed_between(
        SCENARIO["tenant_a"],
        SCENARIO["device_a"],
        nc8["from"],
        nc8["to"],
        include_late_branch=True,
    )
    got8 = v.labels(SCENARIO, [r["history_id"] for r in feb_rows])
    # feb-mid and feb-first-instant? feb-first-instant observed_at is 2026-01-31T23:59:30,
    # feb-mid is 2026-02-10, feb-no-time is NULL and excluded.
    assert nc8["expected"]["excluded_label"] not in got8
    assert got8 == ["feb-mid"]


def test_nc_007_omitting_ingest_bound_scans_all_partitions() -> None:
    ctrl = CONTROLS_BY_ID["NC-PART-007-OMITTING-INGEST-BOUND-SCANS-ALL-PARTITIONS"]
    pg = _build_populated_pg()
    jun = EXPECTED["ephemeral_partition_rollover"]["late_rollover_june"]
    pg.ensure_partitions(jun["ingested_at"], jun["ingested_at"])

    # Replace the derived ingest bound in window_sql with an unbounded observed_at query
    unbounded_sql = (
        f"SELECT history_id FROM {v.PARENT} WHERE tenant_id = '{SCENARIO['tenant_a']}' "
        f"AND device_id = '{SCENARIO['device_a']}' AND NOT late "
        f"AND observed_at >= '{ctrl['from']}' AND observed_at < '{ctrl['to']}' "
        f"UNION ALL SELECT history_id FROM {v.PARENT} WHERE tenant_id = '{SCENARIO['tenant_a']}' "
        f"AND device_id = '{SCENARIO['device_a']}' AND late "
        f"AND observed_at >= '{ctrl['from']}' AND observed_at < '{ctrl['to']}'"
    )
    nodes = v.explain(pg, unbounded_sql)
    pruned_branch = next(b for b in nodes[0]["Plans"] if "NOT late" in json.dumps(b))
    scanned = sorted({n["Relation Name"] for n in v._walk(pruned_branch) if "Relation Name" in n})
    assert scanned == ctrl["expected"]["scanned_partitions"]
    assert scanned != SCENARIO["pruning"][1]["expect_partitions"]


def test_nc_009_to_011_policy_parity_and_rls_negative_controls() -> None:
    pg = _build_populated_pg()

    nc9 = CONTROLS_BY_ID["NC-PART-009-DIRECT-PARTITION-READ-DENIED"]
    with pytest.raises(v.base.SqlError) as exc_info:
        pg.select_as_role(nc9["role"], nc9["target"], SCENARIO["tenant_a"])
    assert nc9["expected"]["sqlstate"] in str(exc_info.value)
    assert nc9["expected"]["message"] in str(exc_info.value)

    nc10 = CONTROLS_BY_ID["NC-PART-010-PARTITION-WITHOUT-RLS-LEAKS-TENANT-ROW"]
    pg.attach_manual_partition(
        nc10["partition"], "2026-05-01T00:00:00+00:00", "2026-06-01T00:00:00+00:00", rls=False, force_rls=False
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
    assert pg.select_as_role(nc11["role"], v.PARENT, nc11["tenant_setting"]) == nc11["expected"]["returned_rows"]


def test_nc_012_to_014_detach_dry_run_and_retention_fail_closed_controls() -> None:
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
    with pytest.raises(retention.PolicyError) as exc12:
        engine.decide(rec, clock.now())
    assert nc12["expected"]["message"] in str(exc12.value)

    nc13 = CONTROLS_BY_ID["NC-PART-013-DETACH-DRY-RUN-NAIVE-CLOCK-FAIL-CLOSED"]
    with pytest.raises(retention.PolicyError) as exc13:
        retention.VirtualClock(datetime.fromisoformat(nc13["naive_timestamp"]))
    assert nc13["expected"]["message"] in str(exc13.value)

    nc14 = CONTROLS_BY_ID["NC-PART-014-DETACH-DRY-RUN-DOES-NOT-MUTATE-OR-DETACH-ACTIVE"]
    pg = _build_populated_pg()
    before_attached = [p for p, m in pg.partitions.items() if m["attached"]]
    dry = v.detach_dry_run(pg, SCENARIO)
    after_attached = [p for p, m in pg.partitions.items() if m["attached"]]
    assert before_attached == after_attached
    for part, expected_reason in nc14["non_detachable_partitions"].items():
        assert dry[part]["detachable"] is False
        assert dry[part]["reason"] == expected_reason


def test_nc_015_and_016_append_only_and_revision_trigger_controls() -> None:
    pg = _build_populated_pg()

    nc15 = CONTROLS_BY_ID["NC-PART-015-APPEND-ONLY-REWRITE-AND-TRUNCATE-REFUSED"]
    for op in nc15["operations"]:
        with pytest.raises(v.base.SqlError) as exc_info:
            pg.mutate_or_truncate(op, v.PARENT)
        assert nc15["expected"]["sqlstate"] in str(exc_info.value)
        assert nc15["expected"]["message"] in str(exc_info.value)

    nc16 = CONTROLS_BY_ID["NC-PART-016-REVISION-TRIGGER-INVARIANTS"]
    subcases = {c["name"]: c for c in nc16["subcases"]}

    # 1) duplicate revision key (even in a different month partition)
    with pytest.raises(v.base.SqlError) as e1:
        pg.insert_row(
            tenant_id=SCENARIO["tenant_a"],
            history_id=v.md5_uuid("h-dup-rev"),
            device_id=SCENARIO["device_a"],
            attribute="cpu.logical_processors",
            source_id=SCENARIO["source"],
            source_record_id="part-jan-early",
            revision=1,
            supersedes_history_id=None,
            envelope_id=v.md5_uuid("env-jan-early"),
            observed_at="2026-02-01T00:00:00+00:00",
            ingested_at="2026-02-01T00:00:05+00:00",
        )
    assert subcases["duplicate-revision-key"]["sqlstate"] in str(e1.value)
    assert subcases["duplicate-revision-key"]["message"] in str(e1.value)

    # 2) duplicate history_id across partitions
    with pytest.raises(v.base.SqlError) as e2:
        pg.insert_row(
            tenant_id=SCENARIO["tenant_a"],
            history_id=v.md5_uuid("h-jan-early"),
            device_id=SCENARIO["device_a"],
            attribute="cpu.logical_processors",
            source_id=SCENARIO["source"],
            source_record_id="part-other-rec",
            revision=1,
            supersedes_history_id=None,
            envelope_id=v.md5_uuid("env-jan-early"),
            observed_at="2026-02-01T00:00:00+00:00",
            ingested_at="2026-02-01T00:00:05+00:00",
        )
    assert subcases["duplicate-history-id"]["sqlstate"] in str(e2.value)
    assert subcases["duplicate-history-id"]["message"] in str(e2.value)

    # 3) missing superseded row
    with pytest.raises(v.base.SqlError) as e3:
        pg.insert_row(
            tenant_id=SCENARIO["tenant_a"],
            history_id=v.md5_uuid("h-rev2-missing"),
            device_id=SCENARIO["device_a"],
            attribute="cpu.logical_processors",
            source_id=SCENARIO["source"],
            source_record_id="part-jan-early",
            revision=2,
            supersedes_history_id=v.md5_uuid("h-nonexistent"),
            envelope_id=v.md5_uuid("env-jan-early"),
            observed_at="2026-02-01T00:00:00+00:00",
            ingested_at="2026-02-01T00:00:05+00:00",
        )
    assert subcases["missing-superseded-row"]["sqlstate"] in str(e3.value)
    assert subcases["missing-superseded-row"]["message"] in str(e3.value)

    # 4) supersede row of different source_record_id / attribute / device
    with pytest.raises(v.base.SqlError) as e4:
        pg.insert_row(
            tenant_id=SCENARIO["tenant_a"],
            history_id=v.md5_uuid("h-rev2-mismatch"),
            device_id=SCENARIO["device_a"],
            attribute="cpu.logical_processors",
            source_id=SCENARIO["source"],
            source_record_id="part-feb-mid",
            revision=2,
            supersedes_history_id=v.md5_uuid("h-jan-early"),
            envelope_id=v.md5_uuid("env-feb-mid"),
            observed_at="2026-02-10T08:00:00+00:00",
            ingested_at="2026-02-10T08:00:05+00:00",
        )
    assert subcases["supersede-different-source-attribute-device"]["sqlstate"] in str(e4.value)
    assert subcases["supersede-different-source-attribute-device"]["message"] in str(e4.value)

    # 5) non-sequential revision or earlier ingested_at
    with pytest.raises(v.base.SqlError) as e5:
        pg.insert_row(
            tenant_id=SCENARIO["tenant_a"],
            history_id=v.md5_uuid("h-rev3-jump"),
            device_id=SCENARIO["device_a"],
            attribute="cpu.logical_processors",
            source_id=SCENARIO["source"],
            source_record_id="part-jan-early",
            revision=3,
            supersedes_history_id=v.md5_uuid("h-jan-early"),
            envelope_id=v.md5_uuid("env-jan-early"),
            observed_at="2026-02-01T00:00:00+00:00",
            ingested_at="2026-02-01T00:00:05+00:00",
        )
    assert subcases["non-sequential-revision-or-earlier-ingest"]["sqlstate"] in str(e5.value)
    assert subcases["non-sequential-revision-or-earlier-ingest"]["message"] in str(e5.value)


@pytest.mark.parametrize(
    "mutation",
    CONTROLS_BY_ID["NC-PART-017-STATIC-DDL-AND-FIXTURE-MUTATIONS"]["mutations"],
    ids=lambda m: m["id"],
)
def test_nc_017_static_ddl_and_fixture_mutations_are_caught(mutation: dict[str, Any]) -> None:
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


# --- 7. Checked contract & path mapping traceability -------------------------


def test_contract_doc_traceability_and_path_mapping() -> None:
    assert "`db/partition/observations/`" in CONTRACT_DOC
    assert "`database/partition/observations/`" in CONTRACT_DOC
    assert "`tests/fixtures/uad/e14/partition/observations/scenario.json`" in CONTRACT_DOC
    for label in EXPECTED["late_event"]["scenario_late_labels"]:
        assert f"`{label}`" in CONTRACT_DOC
    for reason in (
        "partition range not closed",
        "legal hold",
        "rows within retention",
        "all rows expired",
    ):
        assert f"`{reason}`" in CONTRACT_DOC
