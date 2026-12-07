"""Offline contract tests for UAD-E14-WP08-T01-ST01 (#1055).

Exercises every synthetic fixture scenario, tie-breaking rule, bitemporal
as-of query, and negative control at
``tests/fixtures/uad/e14/history/records/timeline.json`` against the parent
T01 verifier (``database/history/records/verify_db_history_records.py``),
DDL (``history_records.sql`` / ``history_records_rollback.sql``), and checked
contract (``docs/architecture/contracts/e14-08-history-records.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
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
T01_DIR = ROOT / "database" / "history" / "records"
VERIFIER_PATH = T01_DIR / "verify_db_history_records.py"
FORWARD_SQL_PATH = T01_DIR / "history_records.sql"
ROLLBACK_SQL_PATH = T01_DIR / "history_records_rollback.sql"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "history" / "records"
TIMELINE_PATH = FIXTURE_DIR / "timeline.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-08-history-records.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP08-T01-ST01.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXPECTED_NEGATIVE_CASES = [
    ("revision-skips-a-number", "23514", "message", "does not follow"),
    ("supersedes-another-source-record", "23514", "message", "same source record"),
    ("supersedes-on-another-device", "23514", "message", "same source record, attribute and device"),
    ("second-revision-2-of-the-same-record", "23505", "constraint", "observation_history_revision_key"),
    ("revision-2-without-supersedes", "23514", "constraint", "observation_history_first_revision_supersedes_nothing"),
    ("correction-ingested-before-the-original", "23514", "message", "ingested before"),
    ("infinite-observed-time", "23514", "constraint", "observation_history_observed_at_finite"),
    ("envelope-of-another-tenant", "23503", "constraint", "observation_history_envelope_id_tenant_id_fkey"),
    ("rewrite-of-history-is-refused", "42501", "message", "append-only"),
    ("delete-of-history-is-refused", "42501", "message", "append-only"),
]


def _load_t01_verifier(name: str = "verify_db_history_records_st01_1055") -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()
TIMELINE_RAW = TIMELINE_PATH.read_bytes()
TIMELINE: dict[str, Any] = json.loads(TIMELINE_RAW.decode("utf-8"))
FORWARD_SQL = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Offline PostgreSQL contract simulator for history_records.sql
# ---------------------------------------------------------------------------


def _split_sql_statements(script: str) -> list[str]:
    """Split SQL text into statements on ';' outside quotes, comments, and $$ blocks."""
    cleaned_lines = [
        re.sub(r"\\g\s+\S+", ";", line)
        for line in script.splitlines()
        if not line.lstrip().startswith("--")
    ]
    text = "\n".join(cleaned_lines)
    stmts: list[str] = []
    buf: list[str] = []
    in_quote = False
    in_dollar = False
    i = 0
    while i < len(text):
        if not in_quote and text.startswith("$$", i):
            in_dollar = not in_dollar
            buf.append("$$")
            i += 2
            continue
        ch = text[i]
        if not in_dollar and ch == "'" and not in_quote:
            in_quote = True
            buf.append(ch)
        elif not in_dollar and ch == "'" and in_quote:
            buf.append(ch)
            if i + 1 < len(text) and text[i + 1] == "'":
                buf.append("'")
                i += 1
            else:
                in_quote = False
        elif ch == ";" and not in_quote and not in_dollar:
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _split_args(raw: str) -> list[str]:
    """Split top-level comma-separated SQL expressions inside VALUES (...)."""
    args: list[str] = []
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
                args.append("".join(buf).strip())
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    if buf:
        args.append("".join(buf).strip())
    return args


def _split_tuples(values_clause: str) -> list[list[str]]:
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
                    tuples.append(_split_args(values_clause[start:i]))
                    start = -1
        i += 1
    return tuples


def _parse_ts(val: str | None) -> datetime | None:
    if val is None or val == "infinity":
        return None
    return datetime.fromisoformat(val.replace("Z", "+00:00")).astimezone(timezone.utc)


def _eval_sql_token(tok: str) -> Any:
    if tok == "NULL":
        return None
    if tok.startswith("'") and tok.endswith("'"):
        return tok[1:-1].replace("''", "'")
    if tok.startswith("jsonb_build_object("):
        return tok
    if tok.startswith("md5("):
        parts = re.findall(r"md5\('([^']+)'\)", tok)
        return "".join(hashlib.md5(p.encode()).hexdigest() for p in parts)
    if re.fullmatch(r"-?\d+", tok):
        return int(tok)
    return tok


class _OfflineHistoryDb:
    """Offline transactional PostgreSQL simulator for user_data.observation_history."""

    def __init__(self) -> None:
        self.installed = False
        self.tables: dict[str, list[dict[str, Any]]] = {
            "tenants": [],
            "devices": [],
            "raw_envelopes": [],
            "observation_history": [],
        }
        self._role = "postgres"
        self._tenant_setting: str | None = None
        self._no_index_scans = False

    def _raise(self, sqlstate: str, detail: str) -> None:
        raise v.base.SqlError(f"ERROR:  {sqlstate}: {detail}")

    def _visible_history(self) -> list[dict[str, Any]]:
        rows = list(self.tables["observation_history"])
        if self._no_index_scans:
            rows.reverse()
        if self._role == "uad_tenant_reader":
            if not self._tenant_setting:
                return []
            rows = [r for r in rows if r["tenant_id"] == self._tenant_setting]
        return rows

    def _ordered_rows(self, tenant_id: str | None = None, device_id: str | None = None) -> list[dict[str, Any]]:
        rows = self._visible_history()
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        if device_id is not None:
            rows = [r for r in rows if r["device_id"] == device_id]

        def sort_key(r: dict[str, Any]) -> tuple[Any, ...]:
            obs = _parse_ts(r["observed_at"])
            ing = _parse_ts(r["ingested_at"])
            return (
                obs is None,
                obs or datetime.max.replace(tzinfo=timezone.utc),
                ing,
                r["source_id"],
                r["source_record_id"],
                r["attribute"],
                r["revision"],
            )

        return sorted(rows, key=sort_key)

    def _insert_observation_history(self, cols: list[str] | None, vals: list[Any]) -> None:
        default_cols = [
            "tenant_id",
            "history_id",
            "device_id",
            "attribute",
            "source_id",
            "source_record_id",
            "revision",
            "supersedes_history_id",
            "envelope_id",
            "observed_at",
            "ingested_at",
            "value",
            "collector_version",
            "schema_version",
        ]
        row = dict(zip(cols or default_cols, vals, strict=True))
        hist = self.tables["observation_history"]

        # Check constraints defined on user_data.observation_history
        if row["revision"] < 1:
            self._raise("23514", 'violates check constraint "observation_history_revision_check"')
        if (row["revision"] == 1) != (row["supersedes_history_id"] is None):
            self._raise(
                "23514",
                'new row for relation "observation_history" violates check constraint '
                '"observation_history_first_revision_supersedes_nothing"',
            )
        if row["observed_at"] == "infinity":
            self._raise(
                "23514",
                'new row for relation "observation_history" violates check constraint '
                '"observation_history_observed_at_finite"',
            )
        if row["ingested_at"] == "infinity":
            self._raise(
                "23514",
                'new row for relation "observation_history" violates check constraint '
                '"observation_history_ingested_at_finite"',
            )

        # BEFORE INSERT trigger: user_data.check_history_supersession()
        if row["supersedes_history_id"] is not None:
            prior = next(
                (
                    r
                    for r in hist
                    if r["tenant_id"] == row["tenant_id"] and r["history_id"] == row["supersedes_history_id"]
                ),
                None,
            )
            if prior is not None:
                if (
                    prior["source_id"],
                    prior["source_record_id"],
                    prior["attribute"],
                    prior["device_id"],
                ) != (
                    row["source_id"],
                    row["source_record_id"],
                    row["attribute"],
                    row["device_id"],
                ):
                    self._raise(
                        "23514",
                        "history: a revision may only supersede the same source record, attribute and device",
                    )
                if row["revision"] != prior["revision"] + 1:
                    self._raise(
                        "23514",
                        f"history: revision {row['revision']} does not follow revision {prior['revision']}",
                    )
                if _parse_ts(row["ingested_at"]) < _parse_ts(prior["ingested_at"]):  # type: ignore[operator]
                    self._raise(
                        "23514",
                        f"history: revision {row['revision']} was ingested before the revision it supersedes",
                    )

        # Unique constraints
        if any((r["tenant_id"], r["history_id"]) == (row["tenant_id"], row["history_id"]) for r in hist):
            self._raise("23505", 'duplicate key value violates unique constraint "observation_history_pkey"')
        rev_key = (
            row["tenant_id"],
            row["source_id"],
            row["source_record_id"],
            row["attribute"],
            row["revision"],
        )
        if any(
            (r["tenant_id"], r["source_id"], r["source_record_id"], r["attribute"], r["revision"]) == rev_key
            for r in hist
        ):
            self._raise(
                "23505",
                'duplicate key value violates unique constraint "observation_history_revision_key"',
            )

        # Foreign keys
        if not any((r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"]) for r in self.tables["devices"]):
            self._raise(
                "23503",
                'insert or update on table "observation_history" violates foreign key constraint '
                '"observation_history_device_id_tenant_id_fkey"',
            )
        if not any(
            (r["envelope_id"], r["tenant_id"]) == (row["envelope_id"], row["tenant_id"])
            for r in self.tables["raw_envelopes"]
        ):
            self._raise(
                "23503",
                'insert or update on table "observation_history" violates foreign key constraint '
                '"observation_history_envelope_id_tenant_id_fkey"',
            )
        if row["supersedes_history_id"] is not None and not any(
            (r["tenant_id"], r["history_id"]) == (row["tenant_id"], row["supersedes_history_id"]) for r in hist
        ):
            self._raise(
                "23503",
                'insert or update on table "observation_history" violates foreign key constraint '
                '"observation_history_tenant_id_supersedes_history_id_fkey"',
            )

        hist.append(row)

    def _exec_stmt(self, stmt: str) -> str | None:
        if "CREATE TABLE user_data.observation_history" in stmt:
            self.installed = True
            return ""
        if "DROP TABLE IF EXISTS user_data.observation_history" in stmt:
            self.installed = False
            self.tables["observation_history"].clear()
            return ""
        if stmt.startswith(("CREATE ", "ALTER ", "GRANT ", "REVOKE ", "DROP ", "RESET ", "DO ", "COMMENT ")):
            return ""

        if stmt == "SET LOCAL ROLE uad_tenant_reader":
            self._role = "uad_tenant_reader"
            return ""
        if stmt.startswith("SET LOCAL ROLE "):
            self._role = stmt.split()[-1]
            return ""
        if stmt in (
            "SET LOCAL enable_indexscan = off",
            "SET LOCAL enable_bitmapscan = off",
            "SET LOCAL enable_indexonlyscan = off",
        ):
            self._no_index_scans = True
            return ""
        if m := re.match(r"SELECT set_config\('uad\.tenant_id',\s*'([^']*)',\s*true\)", stmt):
            self._tenant_setting = m.group(1)
            return ""

        if re.match(r"^(UPDATE|DELETE\s+FROM|TRUNCATE)\s+user_data\.observation_history\b", stmt, re.I):
            self._raise("42501", "user_data.observation_history is append-only")

        if m := re.match(
            r"^INSERT INTO\s+user_data\.(\w+)\s*(?:\(([^)]+)\))?\s*VALUES\s*(.+)$",
            stmt,
            re.IGNORECASE | re.DOTALL,
        ):
            table = m.group(1)
            cols = [c.strip() for c in m.group(2).split(",")] if m.group(2) else None
            for raw_vals in _split_tuples(m.group(3)):
                vals = [_eval_sql_token(tok) for tok in raw_vals]
                if table == "tenants":
                    self.tables["tenants"].append({"tenant_id": vals[0]})
                elif table == "devices":
                    self.tables["devices"].append({"device_id": vals[0], "tenant_id": vals[1]})
                elif table == "raw_envelopes":
                    env_cols = cols or [
                        "envelope_id",
                        "tenant_id",
                        "device_id",
                        "source_id",
                        "source_record_id",
                        "observed_at",
                        "ingested_at",
                        "collector_version",
                        "schema_version",
                        "raw_value",
                        "payload_sha256",
                    ]
                    self.tables["raw_envelopes"].append(dict(zip(env_cols, vals, strict=True)))
                elif table == "observation_history":
                    self._insert_observation_history(cols, vals)
                else:
                    raise AssertionError(f"Unexpected table insert: {table}")
            return ""

        return self._exec_select(stmt)

    def _exec_select(self, stmt: str) -> str:
        if "FROM pg_tables WHERE schemaname = 'user_data' AND tablename = 'observation_history'" in stmt:
            return "1" if self.installed else "0"
        if "public.uad_inv_foreign_key_violations()" in stmt:
            return "0"
        if "pg_trigger WHERE tgname = 'observation_history_ingested_at_bounds'" in stmt:
            return "1" if self.installed else "0"
        if stmt == "SELECT count(*) FROM user_data.observation_history_ordered":
            return str(len(self._visible_history()))

        if m := re.match(
            r"SELECT 'history\|'.*WHERE tenant_id = '([^']+)' AND device_id = '([^']+)'$",
            stmt,
        ):
            ordered = self._ordered_rows(m.group(1), m.group(2))
            return "history|" + ",".join(r["history_id"] for r in ordered)

        if m := re.match(
            r"SELECT 'current\|'.*WHERE tenant_id = '([^']+)' AND device_id = '([^']+)' AND is_current$",
            stmt,
        ):
            ordered = self._ordered_rows(m.group(1), m.group(2))
            superseded_ids = {
                r["supersedes_history_id"]
                for r in self.tables["observation_history"]
                if r["tenant_id"] == m.group(1) and r["supersedes_history_id"] is not None
            }
            current = [r for r in ordered if r["history_id"] not in superseded_ids]
            return "current|" + ",".join(r["history_id"] for r in current)

        if m := re.match(
            r"SELECT 'ties\|'.*WHERE tenant_id = '([^']+)' AND device_id = '([^']+)'$",
            stmt,
        ):
            ordered = self._ordered_rows(m.group(1), m.group(2))
            return "ties|" + ",".join(r["history_id"] for r in ordered)

        if m := re.match(
            r"SELECT '(as_of\d+)\|'.*observation_history_as_of\('([^']+)', '([^']+)', '([^']+)', '([^']+)'\)",
            stmt,
        ):
            tag, tenant, device, valid_s, known_s = m.groups()
            valid_ts = _parse_ts(valid_s)
            known_ts = _parse_ts(known_s)
            assert valid_ts is not None and known_ts is not None
            candidates = [
                r
                for r in self._visible_history()
                if r["tenant_id"] == tenant
                and r["device_id"] == device
                and _parse_ts(r["ingested_at"]) <= known_ts  # type: ignore[operator]
            ]
            latest: dict[tuple[str, str, str], dict[str, Any]] = {}
            for r in candidates:
                k = (r["source_id"], r["source_record_id"], r["attribute"])
                if k not in latest or r["revision"] > latest[k]["revision"]:
                    latest[k] = r
            matching = [
                r
                for r in latest.values()
                if r["observed_at"] is not None and _parse_ts(r["observed_at"]) <= valid_ts  # type: ignore[operator]
            ]
            matching.sort(
                key=lambda r: (
                    _parse_ts(r["observed_at"]),  # type: ignore[arg-type]
                    _parse_ts(r["ingested_at"]),  # type: ignore[arg-type]
                    r["source_id"],
                    r["source_record_id"],
                    r["attribute"],
                    r["revision"],
                )
            )
            return f"{tag}|" + ",".join(r["history_id"] for r in matching)

        if m := re.match(
            r"SELECT 'provenance\|'.*WHERE history_id = '([^']+)'$",
            stmt,
        ):
            target = next(r for r in self.tables["observation_history"] if r["history_id"] == m.group(1))
            ing = _parse_ts(target["ingested_at"])
            assert ing is not None
            return f"provenance|{target['value']},{ing.strftime('%H:%M')},{target['revision']},{target['envelope_id']}"

        raise AssertionError(f"Unhandled query in _OfflineHistoryDb: {stmt}")

    def run(self, sql: str, single_transaction: bool = False, **_: Any) -> str:
        stmts = _split_sql_statements(sql)
        if stmts and stmts[0] == "BEGIN" and stmts[-1] == "ROLLBACK":
            snapshot = copy.deepcopy(self.tables)
            role_snap = self._role
            tenant_snap = self._tenant_setting
            scan_snap = self._no_index_scans
            outputs: list[str] = []
            try:
                for stmt in stmts[1:-1]:
                    out = self._exec_stmt(stmt)
                    if out:
                        outputs.append(out)
                return "\n".join(outputs)
            finally:
                self.tables = snapshot
                self._role = role_snap
                self._tenant_setting = tenant_snap
                self._no_index_scans = scan_snap

        outputs = []
        for stmt in stmts:
            out = self._exec_stmt(stmt)
            if out:
                outputs.append(out)
        return "\n".join(outputs)


class _OfflineAdmin:
    """Offline PostgreSQL admin stub for exercising verify_db_history_records.run_live."""

    def __init__(self) -> None:
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []
        self.db = _OfflineHistoryDb()

    def on(self, database: str) -> _OfflineHistoryDb:
        return self.db

    def run(self, sql: str, single_transaction: bool = False, **_: Any) -> str:
        s = sql.strip()
        if s == "SHOW server_version_num;":
            return "160004"
        if m := re.match(r'^CREATE DATABASE "([^"]+)";$', s):
            self.created_dbs.append(m.group(1))
            return ""
        if m := re.match(r'^DROP DATABASE IF EXISTS "([^"]+)";$', s):
            self.dropped_dbs.append(m.group(1))
            return ""
        if "DROP ROLE" in s:
            return ""
        raise AssertionError(f"Unhandled admin SQL: {s}")


# ---------------------------------------------------------------------------
# 1. Fixture metadata, synthetic labeling, timeline, ties & negative controls
# ---------------------------------------------------------------------------


def test_fixture_exists_is_labelled_synthetic_and_free_of_real_credentials() -> None:
    assert FIXTURE_DIR.is_dir()
    assert sorted(p.name for p in FIXTURE_DIR.iterdir()) == ["timeline.json"]
    digest_a = hashlib.sha256(TIMELINE_RAW).hexdigest()
    digest_b = hashlib.sha256(TIMELINE_PATH.read_bytes()).hexdigest()
    assert len(digest_a) == 64 and digest_a == digest_b

    assert TIMELINE["contract"] == "uad.e14.history.records"
    assert TIMELINE["contract_version"] == "1.0.0"
    assert TIMELINE["synthetic"] is True
    assert "synthetic" in TIMELINE["note"].lower()
    assert TIMELINE["attribute"] == "cpu.logical_processors"

    uuids = [
        TIMELINE["tenant_a"],
        TIMELINE["tenant_b"],
        TIMELINE["device"],
        TIMELINE["device_other"],
        TIMELINE["device_b"],
        *TIMELINE["sources"].values(),
    ]
    for uid in uuids:
        assert UUID_RE.fullmatch(uid), uid
    assert len(set(uuids)) == len(uuids)
    assert set(TIMELINE["sources"]) == {"boinc", "fah"}
    assert TIMELINE["sources"]["boinc"] < TIMELINE["sources"]["fah"]


def test_fixture_events_cover_bitemporal_timeline_and_two_source_ties() -> None:
    events = {e["label"]: e for e in TIMELINE["events"]}
    assert list(events) == [f"e{i}" for i in range(1, 10)]

    # Equal observed_at across two sources decided by ingested_at
    assert events["e1"]["source"] == "boinc" and events["e2"]["source"] == "fah"
    assert events["e1"]["observed_at"] == events["e2"]["observed_at"] == "10:00"
    assert events["e1"]["ingested_at"] < events["e2"]["ingested_at"]

    # Late arrival placed earlier in valid time without altering prior rows
    assert events["e4"]["observed_at"] == "09:00"
    assert events["e4"]["ingested_at"] == "13:00"
    assert events["e4"]["value"] == 4

    # Supersession correction preserves superseded provenance of e3
    assert events["e5"]["supersedes"] == "e3"
    assert events["e5"]["revision"] == 2
    assert events["e5"]["source"] == events["e3"]["source"] == "boinc"
    assert events["e5"]["record"] == events["e3"]["record"] == "boinc-r2"
    assert events["e5"]["ingested_at"] >= events["e3"]["ingested_at"]
    assert events["e3"]["value"] == 16 and events["e5"]["value"] == 12

    # Unknown observed_at (NULL) and unknown JSON null value stored explicitly
    assert events["e6"]["observed_at"] is None
    assert events["e6"]["ingested_at"] == "15:00"
    assert events["e9"]["observed_at"] == "17:00"
    assert events["e9"]["value"] is None

    # Full tie on both observed_at and ingested_at across two sources
    assert events["e7"]["observed_at"] == events["e8"]["observed_at"] == "16:00"
    assert events["e7"]["ingested_at"] == events["e8"]["ingested_at"] == "16:01"
    assert events["e7"]["source"] == "boinc" and events["e8"]["source"] == "fah"


def test_fixture_expected_outputs_tie_block_and_negative_controls() -> None:
    exp = TIMELINE["expected"]
    assert exp["history_order"] == ["e4", "e1", "e2", "e3", "e5", "e7", "e8", "e9", "e6"]
    assert exp["current_order"] == ["e4", "e1", "e2", "e5", "e7", "e8", "e9", "e6"]
    assert exp["history_order"] == v.expected_order_from_key(TIMELINE)

    assert len(exp["as_of"]) == 5
    assert [(q["known_at"], q["valid_at"], q["rows"]) for q in exp["as_of"]] == [
        ("12:30", "23:59", ["e1", "e2", "e3"]),
        ("14:30", "23:59", ["e4", "e1", "e2", "e5"]),
        ("14:30", "09:30", ["e4"]),
        ("12:30", "09:30", []),
        ("23:59", "23:59", ["e4", "e1", "e2", "e5", "e7", "e8", "e9"]),
    ]
    assert exp["superseded_provenance"] == {
        "label": "e3",
        "value": "16",
        "ingested_at": "12:01",
        "revision": 1,
    }

    assert set(TIMELINE["insertion_orders"]) == {"arrival", "shuffled"}
    assert TIMELINE["tie_block"] == {
        "note": TIMELINE["tie_block"]["note"],
        "count": 30,
        "observed_at": "18:00",
        "ingested_at": "18:01",
    }
    tie_rows = v.tie_rows(TIMELINE)
    assert len(tie_rows) == 30
    tie_exp = v.tie_expected(TIMELINE)
    assert tie_exp[:15] == [label for label, src, _ in tie_rows if src == "boinc"]
    assert tie_exp[15:] == [label for label, src, _ in tie_rows if src == "fah"]

    actual_neg = []
    for case in TIMELINE["negative_cases"]:
        expect = case["expect"]
        kind = "constraint" if "constraint" in expect else "message"
        actual_neg.append((case["name"], expect["sqlstate"], kind, expect[kind]))
    assert actual_neg == EXPECTED_NEGATIVE_CASES


def test_parent_verifier_deterministic_helper_functions() -> None:
    assert v.load() == TIMELINE
    assert v.history_id("e1") == v.md5_uuid("h-e1")
    assert UUID_RE.fullmatch(v.history_id("e1"))
    assert v.ts(None) is None
    assert v.ts("infinity") == "infinity"
    assert v.ts("10:00") == "2026-02-01T10:00:00Z"
    assert v._lit(None) == "NULL"
    assert v._lit("a'b") == "'a''b'"
    assert v.labels_of(f"{v.history_id('e1')},{v.history_id('e2')}", TIMELINE) == ["e1", "e2"]


# ---------------------------------------------------------------------------
# 2. Parent T01 DDL static verification, rollback, and doc traceability
# ---------------------------------------------------------------------------


def test_parent_verifier_static_checks_and_cli_check_sql_only_pass() -> None:
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, TIMELINE) == []

    stdout = io.StringIO()
    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch("sys.stdout", stdout),
    ):
        rc = v.main(["--check-sql-only"])
    assert rc == 0
    assert "PASS static checks" in stdout.getvalue()
    assert "SKIP live checks (--check-sql-only)" in stdout.getvalue()


def test_ddl_structure_constraints_triggers_rls_grants_and_rollback() -> None:
    fwd = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert "SET LOCAL ROLE uad_migrator;" in fwd
    assert "RESET ROLE;" in fwd

    expected_cols = [
        "tenant_id",
        "history_id",
        "device_id",
        "attribute",
        "source_id",
        "source_record_id",
        "revision",
        "supersedes_history_id",
        "envelope_id",
        "observed_at",
        "ingested_at",
        "value",
        "collector_version",
        "schema_version",
    ]
    m = re.search(r"CREATE TABLE user_data\.observation_history \((.*?)\n\);", fwd, re.S)
    assert m is not None
    cols = [
        c
        for c in re.findall(r"^\s{4}(\w+) ", m.group(1), re.M)
        if c not in ("PRIMARY", "CONSTRAINT", "FOREIGN")
    ]
    assert cols == expected_cols

    for symbol in (
        "PRIMARY KEY (tenant_id, history_id)",
        "CONSTRAINT observation_history_revision_key UNIQUE (tenant_id, source_id, source_record_id, attribute, revision)",
        "CONSTRAINT observation_history_first_revision_supersedes_nothing",
        "CONSTRAINT observation_history_observed_at_finite CHECK (observed_at IS NULL OR isfinite(observed_at))",
        "CONSTRAINT observation_history_ingested_at_finite CHECK (isfinite(ingested_at))",
        "FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)",
        "FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)",
        "FOREIGN KEY (tenant_id, supersedes_history_id) REFERENCES user_data.observation_history (tenant_id, history_id)",
        "CREATE TRIGGER observation_history_supersession BEFORE INSERT ON user_data.observation_history",
        "CREATE TRIGGER observation_history_append_only BEFORE UPDATE OR DELETE ON user_data.observation_history",
        "CREATE TRIGGER observation_history_no_truncate BEFORE TRUNCATE ON user_data.observation_history",
        "CREATE TRIGGER observation_history_ingested_at_bounds",
        "CREATE INDEX observation_history_device_order_idx ON user_data.observation_history",
        "ALTER TABLE user_data.observation_history ENABLE ROW LEVEL SECURITY;",
        "ALTER TABLE user_data.observation_history FORCE ROW LEVEL SECURITY;",
        "CREATE POLICY tenant_isolation ON user_data.observation_history",
        "CREATE VIEW user_data.observation_history_ordered WITH (security_invoker = true) AS",
        "CREATE FUNCTION user_data.observation_history_as_of",
        "LANGUAGE sql STABLE SECURITY INVOKER",
        "GRANT INSERT ON user_data.observation_history TO uad_ingest_writer;",
        "GRANT SELECT ON user_data.observation_history, user_data.observation_history_ordered TO uad_tenant_reader;",
        "GRANT EXECUTE ON FUNCTION user_data.observation_history_as_of(uuid, uuid, timestamptz, timestamptz) TO uad_tenant_reader;",
    ):
        assert symbol in fwd, symbol

    assert "DROP FUNCTION IF EXISTS user_data.observation_history_as_of(uuid, uuid, timestamptz, timestamptz);" in ROLLBACK_SQL
    assert "DROP VIEW IF EXISTS user_data.observation_history_ordered;" in ROLLBACK_SQL
    assert "DROP TABLE IF EXISTS user_data.observation_history;" in ROLLBACK_SQL
    assert "DROP FUNCTION IF EXISTS user_data.check_history_supersession();" in ROLLBACK_SQL
    assert "reject_history_rewrite" not in re.sub(r"--[^\n]*", "", ROLLBACK_SQL)


def test_contract_and_work_item_traceability() -> None:
    work_item = WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/uad/e14/history/records/" in work_item
    assert "synthetic" in work_item.lower()
    assert "bitemporal timeline and ties across two sources" in work_item.lower()

    assert "tests/fixtures/uad/e14/history/records/timeline.json" in CONTRACT_DOC
    assert "`db/history/records/`" in CONTRACT_DOC and "`database/history/records/`" in CONTRACT_DOC
    for case in TIMELINE["negative_cases"]:
        assert f"`{case['name']}`" in CONTRACT_DOC, case["name"]
    for event in TIMELINE["events"]:
        assert f"`{event['label']}`" in CONTRACT_DOC, event["label"]


# ---------------------------------------------------------------------------
# 3. Exercise every fixture order, as-of query, tie block, and negative control
# ---------------------------------------------------------------------------


def _seeded_offline_db() -> _OfflineHistoryDb:
    db = _OfflineHistoryDb()
    db.installed = True
    db.run(v.seed_sql(TIMELINE), single_transaction=True)
    return db


@pytest.mark.parametrize("order_name", ["arrival", "shuffled"])
def test_insertion_orders_produce_identical_expected_results_offline(order_name: str) -> None:
    db = _seeded_offline_db()
    before = copy.deepcopy(db.tables)
    got = v.run_order(db, TIMELINE, TIMELINE["insertion_orders"][order_name])

    assert got["history"] == TIMELINE["expected"]["history_order"]
    assert got["current"] == TIMELINE["expected"]["current_order"]
    assert got["as_of"] == [q["rows"] for q in TIMELINE["expected"]["as_of"]]
    assert got["ties"] == v.tie_expected(TIMELINE)

    p = TIMELINE["expected"]["superseded_provenance"]
    assert got["provenance"] == [p["value"], p["ingested_at"], str(p["revision"]), v.md5_uuid("env-" + p["label"])]
    assert db.tables == before, "run_order leaked state across ROLLBACK"


@pytest.mark.parametrize("case", TIMELINE["negative_cases"], ids=lambda c: c["name"])
def test_each_negative_control_fails_with_expected_sqlstate_offline(case: dict[str, Any]) -> None:
    db = _seeded_offline_db()
    before = copy.deepcopy(db.tables)
    problem = v.run_negative(db, TIMELINE, case)
    assert problem is None, f"{case['name']}: {problem}"
    assert db.tables == before, f"{case['name']} leaked state across ROLLBACK"


def test_full_run_live_flow_executes_end_to_end_offline() -> None:
    admin = _OfflineAdmin()
    logs: list[str] = []
    results = v.run_live(admin, log=logs.append)
    assert results["arrival"] == results["shuffled"]
    assert results["arrival"]["history"] == TIMELINE["expected"]["history_order"]
    assert len(admin.created_dbs) == 1
    assert admin.dropped_dbs == admin.created_dbs
    assert any("PASS RLS:" in line for line in logs)
    assert sum(1 for line in logs if line.startswith("PASS negative ")) == len(TIMELINE["negative_cases"])


# ---------------------------------------------------------------------------
# 4. Negative controls on the parent T01 verifier harness itself
# ---------------------------------------------------------------------------


def test_parent_check_static_catches_fixture_and_sql_regressions() -> None:
    non_synth = copy.deepcopy(TIMELINE)
    non_synth["synthetic"] = False
    assert "fixture is not labelled synthetic" in v.check_static(FORWARD_SQL, ROLLBACK_SQL, non_synth)

    bad_current = copy.deepcopy(TIMELINE)
    bad_current["expected"]["current_order"] = list(bad_current["expected"]["history_order"])
    assert any("current order" in p for p in v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad_current))

    bad_as_of = copy.deepcopy(TIMELINE)
    bad_as_of["expected"]["as_of"][0]["rows"].append("e99")
    assert any("names unknown events" in p for p in v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad_as_of))

    missing_event = copy.deepcopy(TIMELINE)
    missing_event["insertion_orders"]["arrival"].pop()
    assert any("every event exactly once" in p for p in v.check_static(FORWARD_SQL, ROLLBACK_SQL, missing_event))

    bad_sqlstate = copy.deepcopy(TIMELINE)
    bad_sqlstate["negative_cases"][0]["expect"]["sqlstate"] = "bad"
    assert any("needs a SQLSTATE" in p for p in v.check_static(FORWARD_SQL, ROLLBACK_SQL, bad_sqlstate))

    bad_grant = FORWARD_SQL + "\nGRANT UPDATE ON user_data.observation_history TO uad_tenant_reader;\n"
    assert any("no UPDATE, DELETE or ALL grants" in p for p in v.check_static(bad_grant, ROLLBACK_SQL, TIMELINE))

    no_finite = FORWARD_SQL.replace("CHECK (isfinite(ingested_at))", "CHECK (ingested_at IS NOT NULL)")
    assert any("finite ingested_at" in p for p in v.check_static(no_finite, ROLLBACK_SQL, TIMELINE))

    missing_drop = ROLLBACK_SQL.replace("DROP VIEW IF EXISTS user_data.observation_history_ordered;\n", "")
    assert any("rollback lacks" in p for p in v.check_static(FORWARD_SQL, missing_drop, TIMELINE))


def test_parent_run_negative_and_run_order_mismatch_detection() -> None:
    class _OkDb:
        def run(self, script: str) -> str:
            return ""

    class _ErrDb:
        def __init__(self, msg: str) -> None:
            self.msg = msg

        def run(self, script: str) -> str:
            raise v.base.SqlError(self.msg)

    neg_constraint = next(c for c in TIMELINE["negative_cases"] if "constraint" in c["expect"])
    neg_message = next(c for c in TIMELINE["negative_cases"] if "message" in c["expect"])

    assert "but it succeeded" in v.run_negative(_OkDb(), TIMELINE, neg_constraint)
    assert "expected SQLSTATE" in v.run_negative(_ErrDb("ERROR:  42501: wrong"), TIMELINE, neg_constraint)
    assert "expected constraint" in v.run_negative(
        _ErrDb(f'ERROR:  {neg_constraint["expect"]["sqlstate"]}: "other_constraint"'),
        TIMELINE,
        neg_constraint,
    )
    assert "expected message" in v.run_negative(
        _ErrDb(f'ERROR:  {neg_message["expect"]["sqlstate"]}: unrelated'),
        TIMELINE,
        neg_message,
    )

    class _PlanSensitiveDb:
        def run(self, script: str) -> str:
            seq = "enable_indexscan = off" in script
            ids = [v.history_id("e4")] if seq else [v.history_id("e1")]
            return "\n".join([
                "history|" + ",".join(ids),
                "current|" + ",".join(ids),
                *[f"as_of{i}|" for i in range(len(TIMELINE["expected"]["as_of"]))],
                "provenance|16,12:01,1," + v.md5_uuid("env-e3"),
                "ties|" + v.history_id("tie00"),
            ])

    with pytest.raises(AssertionError, match="the plan changed the result"):
        v.run_order(_PlanSensitiveDb(), TIMELINE, TIMELINE["insertion_orders"]["arrival"])


def test_parent_cli_error_paths_offline() -> None:
    with (
        unittest.mock.patch.dict("os.environ", {}, clear=True),
        unittest.mock.patch("sys.stderr", io.StringIO()),
        unittest.mock.patch("sys.stdout", io.StringIO()),
    ):
        assert v.main([]) == 2

    broken = copy.deepcopy(TIMELINE)
    broken["synthetic"] = False
    with (
        unittest.mock.patch.object(v, "load", return_value=broken),
        unittest.mock.patch("sys.stdout", io.StringIO()) as out,
    ):
        rc = v.main(["--check-sql-only"])
    assert rc == 1
    assert "FAIL static:" in out.getvalue()
