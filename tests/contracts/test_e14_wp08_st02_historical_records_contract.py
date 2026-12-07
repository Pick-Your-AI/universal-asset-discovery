"""Offline stdlib-only contract verification suite for UAD-E14-WP08-T01-ST02 (#1056).

Verifies the time-versioned observation history contract
(``docs/architecture/contracts/e14-08-history-records.md``) and parent T01
deliverables (``database/history/records/verify_db_history_records.py``,
``history_records.sql``, ``history_records_rollback.sql``, #1021) against the
sibling ST01 synthetic timeline fixture
(``tests/fixtures/uad/e14/history/records/timeline.json``, #1055).

Package-specific invariant verified:
    Late arrival and supersession preserve original provenance; history uses
    stable ordering.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E14-WP08-T01-ST02"
ISSUE_NUMBER = 1056
PARENT_WORK_ITEM_ID = "UAD-E14-WP08-T01"
PARENT_ISSUE_NUMBER = 1021
SIBLING_WORK_ITEM_ID = "UAD-E14-WP08-T01-ST01"
SIBLING_ISSUE_NUMBER = 1055

PACKAGE_INVARIANT = (
    "Late arrival and supersession preserve original provenance; "
    "history uses stable ordering."
)

PARENT_DIR = ROOT / "database" / "history" / "records"
VERIFIER_PATH = PARENT_DIR / "verify_db_history_records.py"
STORAGE_VERIFIER_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"
FORWARD_SQL_PATH = PARENT_DIR / "history_records.sql"
ROLLBACK_SQL_PATH = PARENT_DIR / "history_records_rollback.sql"
PARENT_TESTS_PATH = PARENT_DIR / "test_db_history_records.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "history" / "records"
ST01_TIMELINE_PATH = ST01_FIXTURE_DIR / "timeline.json"
ST01_CONTRACT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp08_st01_historical_records.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-08-history-records.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP08-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP08-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP08-T01-ST02.md"

STACK_SQL_PATHS: tuple[Path, ...] = (
    ROOT / "database" / "architecture" / "storage" / "storage.sql",
    ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql",
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql",
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql",
    ROOT / "database" / "constraints" / "invariants" / "invariants.sql",
)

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
        "sqlalchemy",
        "sqlite3",
        "ssl",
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL-16-EXECUTION",
        "area": "Live PostgreSQL 16+ server execution of stack DDL, history_records.sql, and rollback",
        "reason": (
            "Contract suite executes 100% offline with zero subprocess or network I/O "
            "using static DDL assertions and an offline transactional PostgreSQL "
            "contract simulator; live PostgreSQL 16+ execution requires "
            "UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN."
        ),
        "contract_keyword": "uad_test_pg_container",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PG-QUERY-PLANNER-EXPLAIN",
        "area": "Live PostgreSQL planner scan toggle and observation_history_device_order_idx usage",
        "reason": (
            "Offline simulator models reverse-scan row order when enable_indexscan=off "
            "is set, but live PostgreSQL physical heap ordering and EXPLAIN plan choice "
            "are not exercised without a running PostgreSQL 16+ instance."
        ),
        "contract_keyword": "plan independence",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-1019-INGESTED-AT-BOUNDS-TRIGGER",
        "area": "Live #1019 public.uad_inv_check_ingested_at() bounds trigger and FK audit",
        "reason": (
            "Trigger attachment and #1019 invariant compatibility are verified statically "
            "against history_records.sql, while live runtime evaluation of the "
            "2020-01-01 to now() + 5 minutes ingested_at bound is deferred to live PG runs."
        ),
        "contract_keyword": "bounded by #1019",
    },
    {
        "capability_id": "UNEXERCISED-CORRECTED-RESEND-ENVELOPE-RECONCILIATION",
        "area": "Reconciliation of raw_envelopes uniqueness with #853 corrected re-sends",
        "reason": (
            "user_data.raw_envelopes (#1014) is unique on (tenant_id, source_id, "
            "source_record_id); the fixture uses revision-qualified envelope record IDs "
            "(;rev=2), leaving #853 pipeline reconciliation open."
        ),
        "contract_keyword": "corrected re-sends",
    },
    {
        "capability_id": "UNEXERCISED-OBSERVATION-CURRENT-VALUE-PROJECTION",
        "area": "Projection from user_data.observation_history into user_data.observations",
        "reason": (
            "Projecting current revisions from observation_history into "
            "user_data.observations belongs to the ingest pipeline and is out of scope."
        ),
        "contract_keyword": "projections",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "Nested tests/contracts/uad/e14/history/records/ deliverable path layout",
        "reason": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e14_wp08_st02_historical_records_contract.py with zero "
            "__init__.py files added under tests/contracts/."
        ),
        "contract_keyword": "tests/contracts/uad/e14/history/records/",
    },
)


def _load_t01_verifier(module_name: str = "verify_db_history_records_st02_1056") -> Any:
    """Load parent T01 verify_db_history_records.py, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VERIFIER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to create module spec for {VERIFIER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()

FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
TIMELINE_RAW: bytes = ST01_TIMELINE_PATH.read_bytes()
TIMELINE: dict[str, Any] = json.loads(TIMELINE_RAW.decode("utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract test remains 100% offline with zero subprocesses."""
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
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocesses"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocesses"),
        ),
    ):
        yield


# ---------------------------------------------------------------------------
# Offline transactional PostgreSQL 16 contract simulator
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


class _ContractHistoryDb:
    """Offline transactional PostgreSQL 16 simulator for user_data.observation_history."""

    DEFAULT_HISTORY_COLS = [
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
        if self._role == "uad_ingest_writer":
            self._raise("42501", "permission denied for table observation_history")
        rows = list(self.tables["observation_history"])
        if self._no_index_scans:
            rows.reverse()
        if self._role == "uad_tenant_reader":
            if not self._tenant_setting:
                return []
            rows = [r for r in rows if r["tenant_id"] == self._tenant_setting]
        return rows

    def ordered_rows(
        self, tenant_id: str | None = None, device_id: str | None = None
    ) -> list[dict[str, Any]]:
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

    def _superseded_ids(self, tenant_id: str | None = None) -> set[str]:
        return {
            r["supersedes_history_id"]
            for r in self.tables["observation_history"]
            if r["supersedes_history_id"] is not None
            and (tenant_id is None or r["tenant_id"] == tenant_id)
        }

    def as_of_rows(
        self, tenant_id: str, device_id: str, valid_s: str, known_s: str
    ) -> list[dict[str, Any]]:
        valid_ts = _parse_ts(valid_s)
        known_ts = _parse_ts(known_s)
        assert valid_ts is not None and known_ts is not None
        candidates = [
            r
            for r in self._visible_history()
            if r["tenant_id"] == tenant_id
            and r["device_id"] == device_id
            and _parse_ts(r["ingested_at"]) <= known_ts  # type: ignore[operator]
        ]
        latest: dict[tuple[str, str, str], dict[str, Any]] = {}
        for r in candidates:
            key = (r["source_id"], r["source_record_id"], r["attribute"])
            if key not in latest or r["revision"] > latest[key]["revision"]:
                latest[key] = r
        matching = [
            r
            for r in latest.values()
            if r["observed_at"] is not None
            and _parse_ts(r["observed_at"]) <= valid_ts  # type: ignore[operator]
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
        return matching

    def _insert_observation_history(self, cols: list[str] | None, vals: list[Any]) -> None:
        if self._role == "uad_tenant_reader":
            self._raise("42501", "permission denied for table observation_history")
        row = dict(zip(cols or self.DEFAULT_HISTORY_COLS, vals, strict=True))
        hist = self.tables["observation_history"]

        # NOT NULL & column CHECK constraints
        if row["value"] is None:
            self._raise("23502", 'null value in column "value" violates not-null constraint')
        if row["ingested_at"] is None:
            self._raise("23502", 'null value in column "ingested_at" violates not-null constraint')
        if not re.fullmatch(r"[a-z][a-z0-9_.]{0,127}", str(row["attribute"])):
            self._raise("23514", 'violates check constraint "observation_history_attribute_check"')
        if not (1 <= len(str(row["source_record_id"])) <= 256):
            self._raise("23514", 'violates check constraint "observation_history_source_record_id_check"')
        if len(str(row["collector_version"])) < 1:
            self._raise("23514", 'violates check constraint "observation_history_collector_version_check"')
        if len(str(row["schema_version"])) < 1:
            self._raise("23514", 'violates check constraint "observation_history_schema_version_check"')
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
                    if r["tenant_id"] == row["tenant_id"]
                    and r["history_id"] == row["supersedes_history_id"]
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

        # Tenant-qualified foreign keys
        if not any(
            (r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"])
            for r in self.tables["devices"]
        ):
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
            (r["tenant_id"], r["history_id"]) == (row["tenant_id"], row["supersedes_history_id"])
            for r in hist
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
            ordered = self.ordered_rows(m.group(1), m.group(2))
            return "history|" + ",".join(r["history_id"] for r in ordered)

        if m := re.match(
            r"SELECT 'current\|'.*WHERE tenant_id = '([^']+)' AND device_id = '([^']+)' AND is_current$",
            stmt,
        ):
            ordered = self.ordered_rows(m.group(1), m.group(2))
            superseded = self._superseded_ids(m.group(1))
            current = [r for r in ordered if r["history_id"] not in superseded]
            return "current|" + ",".join(r["history_id"] for r in current)

        if m := re.match(
            r"SELECT 'ties\|'.*WHERE tenant_id = '([^']+)' AND device_id = '([^']+)'$",
            stmt,
        ):
            ordered = self.ordered_rows(m.group(1), m.group(2))
            return "ties|" + ",".join(r["history_id"] for r in ordered)

        if m := re.match(
            r"SELECT '(as_of\d+)\|'.*observation_history_as_of\('([^']+)', '([^']+)', '([^']+)', '([^']+)'\)",
            stmt,
        ):
            tag, tenant, device, valid_s, known_s = m.groups()
            matching = self.as_of_rows(tenant, device, valid_s, known_s)
            return f"{tag}|" + ",".join(r["history_id"] for r in matching)

        if m := re.match(
            r"SELECT 'provenance\|'.*WHERE history_id = '([^']+)'$",
            stmt,
        ):
            target = next(
                r for r in self.tables["observation_history"] if r["history_id"] == m.group(1)
            )
            ing = _parse_ts(target["ingested_at"])
            assert ing is not None
            return (
                f"provenance|{target['value']},{ing.strftime('%H:%M')},"
                f"{target['revision']},{target['envelope_id']}"
            )

        raise AssertionError(f"Unhandled query in _ContractHistoryDb: {stmt}")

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


class _ContractPgAdmin:
    """Offline PostgreSQL 16 admin stub for exercising verify_db_history_records.run_live."""

    def __init__(self) -> None:
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []
        self.db = _ContractHistoryDb()

    def on(self, database: str) -> _ContractHistoryDb:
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


def _seeded_db() -> _ContractHistoryDb:
    db = _ContractHistoryDb()
    db.installed = True
    db.run(v.seed_sql(TIMELINE), single_transaction=True)
    return db


def _assert_stdlib_only_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert alias.name not in FORBIDDEN_RUNTIME_IMPORTS and top not in FORBIDDEN_RUNTIME_IMPORTS, (
                    f"{path.name} imports forbidden module {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert node.module not in FORBIDDEN_RUNTIME_IMPORTS and top not in FORBIDDEN_RUNTIME_IMPORTS, (
                f"{path.name} imports from forbidden module {node.module}"
            )


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP08-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "contract": TIMELINE["contract"],
        "contract_version": TIMELINE["contract_version"],
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "st01_events": len(TIMELINE["events"]),
            "st01_insertion_orders": len(TIMELINE["insertion_orders"]),
            "st01_as_of_queries": len(TIMELINE["expected"]["as_of"]),
            "st01_tie_block_rows": TIMELINE["tie_block"]["count"],
            "st01_negative_cases": len(TIMELINE["negative_cases"]),
            "contract_extra_negative_controls": 8,
            "static_mutation_controls": 12,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# ---------------------------------------------------------------------------
# 1. Contract layout, stdlib purity, three-collections & secret hygiene
# ---------------------------------------------------------------------------


def test_contract_deliverables_layout_prompts_and_traceability() -> None:
    for required_path in (
        VERIFIER_PATH,
        STORAGE_VERIFIER_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        PARENT_TESTS_PATH,
        ST01_TIMELINE_PATH,
        ST01_CONTRACT_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        *STACK_SQL_PATHS,
    ):
        assert required_path.is_file(), f"Missing expected file: {required_path}"

    # Repo layout rules: no top-level db/, zero __init__.py in contracts/fixtures/history dirs.
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (PARENT_DIR / "__init__.py").exists()
    assert sorted(p.name for p in ST01_FIXTURE_DIR.iterdir()) == ["timeline.json"]

    # Prompt and contract doc alignment on the exact package-specific invariant.
    assert PACKAGE_INVARIANT in ST02_PROMPT_DOC
    assert "Late arrival and supersession preserve original provenance" in CONTRACT_DOC
    assert "Stable ordering" in CONTRACT_DOC
    assert "`db/history/records/`" in CONTRACT_DOC and "`database/history/records/`" in CONTRACT_DOC
    assert "tests/fixtures/uad/e14/history/records/timeline.json" in CONTRACT_DOC
    for event in TIMELINE["events"]:
        assert f"`{event['label']}`" in CONTRACT_DOC, event["label"]
    for case in TIMELINE["negative_cases"]:
        assert f"`{case['name']}`" in CONTRACT_DOC, case["name"]


def test_stdlib_purity_three_collections_boundaries_and_secret_hygiene() -> None:
    _assert_stdlib_only_imports(VERIFIER_PATH)
    _assert_stdlib_only_imports(STORAGE_VERIFIER_PATH)

    # Three-collections isolation: observation_history stays strictly in user_data.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    fwd_no_comments = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert "hardware_catalog" not in fwd_no_comments
    assert "software_catalog" not in fwd_no_comments
    assert "CREATE TABLE user_data.observation_history" in fwd_no_comments

    # Synthetic marker and secret-scan hygiene across fixture & SQL files.
    assert TIMELINE["synthetic"] is True
    assert "synthetic" in TIMELINE["note"].lower()
    for path in (ST01_TIMELINE_PATH, FORWARD_SQL_PATH, ROLLBACK_SQL_PATH):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, f"{path.name} matched {rx.pattern}"

    # Verify all fixture UUIDs are valid and distinct.
    uuids = [
        TIMELINE["tenant_a"],
        TIMELINE["tenant_b"],
        TIMELINE["device"],
        TIMELINE["device_other"],
        TIMELINE["device_b"],
        *TIMELINE["sources"].values(),
    ]
    assert all(UUID_RE.fullmatch(u) for u in uuids)
    assert len(set(uuids)) == len(uuids)


# ---------------------------------------------------------------------------
# 2. Parent T01 DDL, rollback, grants, RLS & static verifier checks
# ---------------------------------------------------------------------------


def test_parent_static_verifier_and_cli_check_sql_only() -> None:
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, TIMELINE) == []

    stdout = io.StringIO()
    with unittest.mock.patch("sys.stdout", stdout):
        rc = v.main(["--check-sql-only"])
    assert rc == 0
    assert "PASS static checks" in stdout.getvalue()
    assert "SKIP live checks (--check-sql-only)" in stdout.getvalue()


def test_ddl_constraints_triggers_view_as_of_function_and_least_privilege() -> None:
    fwd = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert "SET LOCAL ROLE uad_migrator;" in fwd
    assert "RESET ROLE;" in fwd

    required_fragments = (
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
        "ALTER TABLE user_data.observation_history ENABLE ROW LEVEL SECURITY;",
        "ALTER TABLE user_data.observation_history FORCE ROW LEVEL SECURITY;",
        "CREATE VIEW user_data.observation_history_ordered WITH (security_invoker = true) AS",
        "CREATE FUNCTION user_data.observation_history_as_of",
        "LANGUAGE sql STABLE SECURITY INVOKER",
        "GRANT INSERT ON user_data.observation_history TO uad_ingest_writer;",
        "GRANT SELECT ON user_data.observation_history, user_data.observation_history_ordered TO uad_tenant_reader;",
        "GRANT EXECUTE ON FUNCTION user_data.observation_history_as_of(uuid, uuid, timestamptz, timestamptz) TO uad_tenant_reader;",
    )
    for fragment in required_fragments:
        assert fragment in fwd, fragment

    # Least privilege: no UPDATE/DELETE/TRUNCATE/ALL/BYPASSRLS granted in history_records.sql.
    assert not re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|TRUNCATE|ALL)\b", fwd, re.I)
    assert "BYPASSRLS" not in fwd
    assert "SECURITY DEFINER" not in fwd

    # Rollback removes only #1021 objects and preserves #1015 reject_history_rewrite().
    for drop_stmt in (
        "DROP FUNCTION IF EXISTS user_data.observation_history_as_of(uuid, uuid, timestamptz, timestamptz);",
        "DROP VIEW IF EXISTS user_data.observation_history_ordered;",
        "DROP TABLE IF EXISTS user_data.observation_history;",
        "DROP FUNCTION IF EXISTS user_data.check_history_supersession();",
    ):
        assert drop_stmt in ROLLBACK_SQL
    assert "reject_history_rewrite" not in re.sub(r"--[^\n]*", "", ROLLBACK_SQL)


# ---------------------------------------------------------------------------
# 3. Positive cases: ST01 timeline, insertion orders, ties, as-of & run_live
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("order_name", ["arrival", "shuffled"])
def test_st01_insertion_orders_match_expected_outputs_offline(order_name: str) -> None:
    db = _seeded_db()
    before = copy.deepcopy(db.tables)
    got = v.run_order(db, TIMELINE, TIMELINE["insertion_orders"][order_name])

    assert got["history"] == TIMELINE["expected"]["history_order"]
    assert got["history"] == v.expected_order_from_key(TIMELINE)
    assert got["current"] == TIMELINE["expected"]["current_order"]
    assert got["as_of"] == [q["rows"] for q in TIMELINE["expected"]["as_of"]]
    assert got["ties"] == v.tie_expected(TIMELINE)

    prov = TIMELINE["expected"]["superseded_provenance"]
    assert got["provenance"] == [
        prov["value"],
        prov["ingested_at"],
        str(prov["revision"]),
        v.md5_uuid("env-" + prov["label"]),
    ]
    assert db.tables == before, "run_order leaked state across ROLLBACK"


def test_parent_run_live_end_to_end_offline() -> None:
    admin = _ContractPgAdmin()
    logs: list[str] = []
    results = v.run_live(admin, log=logs.append)

    assert results["arrival"] == results["shuffled"]
    assert results["arrival"]["history"] == TIMELINE["expected"]["history_order"]
    assert len(admin.created_dbs) == 1
    assert admin.dropped_dbs == admin.created_dbs
    assert any("PASS stack on main" in line for line in logs)
    assert any("PASS #1019 compliance" in line for line in logs)
    assert any("PASS RLS:" in line for line in logs)
    assert sum(1 for line in logs if line.startswith("PASS negative ")) == len(
        TIMELINE["negative_cases"]
    )


# ---------------------------------------------------------------------------
# 4. Package-specific invariant verification
# ---------------------------------------------------------------------------


def test_invariant_late_arrival_preserves_prior_rows_and_known_at_truth() -> None:
    """Late arrival e4 (observed 09:00, ingested 13:00) never mutates prior rows."""
    db = _seeded_db()
    events = {e["label"]: e for e in TIMELINE["events"]}
    for label in ("e1", "e2", "e3"):
        db.run(v.row_sql(TIMELINE, events[label], label), single_transaction=True)

    prior_rows_snapshot = copy.deepcopy(db.tables["observation_history"])
    before_1230 = [
        r["history_id"]
        for r in db.as_of_rows(
            TIMELINE["tenant_a"],
            TIMELINE["device"],
            v.ts("23:59"),
            v.ts("12:30"),
        )
    ]
    assert v.labels_of(",".join(before_1230), TIMELINE) == ["e1", "e2", "e3"]

    # Insert late arrival e4
    db.run(v.row_sql(TIMELINE, events["e4"], "e4"), single_transaction=True)

    # All prior rows retain identical provenance, values, envelopes, and times.
    assert db.tables["observation_history"][:3] == prior_rows_snapshot

    # Time-travel at known_at=12:30 is unchanged; at known_at=14:30 e4 leads by valid time.
    after_1230 = [
        r["history_id"]
        for r in db.as_of_rows(
            TIMELINE["tenant_a"],
            TIMELINE["device"],
            v.ts("23:59"),
            v.ts("12:30"),
        )
    ]
    assert after_1230 == before_1230

    at_1430 = [
        r["history_id"]
        for r in db.as_of_rows(
            TIMELINE["tenant_a"],
            TIMELINE["device"],
            v.ts("23:59"),
            v.ts("14:30"),
        )
    ]
    assert v.labels_of(",".join(at_1430), TIMELINE) == ["e4", "e1", "e2", "e3"]


def test_invariant_supersession_preserves_original_provenance_and_lineage() -> None:
    """Correction e5 supersedes e3 without altering e3's value, envelope, or times."""
    db = _seeded_db()
    events = {e["label"]: e for e in TIMELINE["events"]}
    for label in ("e1", "e2", "e3", "e4"):
        db.run(v.row_sql(TIMELINE, events[label], label), single_transaction=True)

    e3_id = v.history_id("e3")
    e3_before = copy.deepcopy(
        next(r for r in db.tables["observation_history"] if r["history_id"] == e3_id)
    )
    assert e3_id not in db._superseded_ids(TIMELINE["tenant_a"])

    # Insert supersession correction e5
    db.run(v.row_sql(TIMELINE, events["e5"], "e5"), single_transaction=True)
    e3_after = next(r for r in db.tables["observation_history"] if r["history_id"] == e3_id)
    e5_row = next(
        r for r in db.tables["observation_history"] if r["history_id"] == v.history_id("e5")
    )

    # Original provenance of e3 is untouched.
    assert e3_after == e3_before
    assert e3_after["value"] == "16"
    assert e3_after["revision"] == 1
    assert e3_after["ingested_at"] == "2026-02-01T12:01:00Z"
    assert e3_after["envelope_id"] == v.md5_uuid("env-e3")

    # e5 links cleanly to e3 and owns a distinct envelope.
    assert e5_row["revision"] == 2
    assert e5_row["supersedes_history_id"] == e3_id
    assert e5_row["envelope_id"] == v.md5_uuid("env-e5")
    assert e5_row["envelope_id"] != e3_after["envelope_id"]
    assert e3_id in db._superseded_ids(TIMELINE["tenant_a"])
    assert v.history_id("e5") not in db._superseded_ids(TIMELINE["tenant_a"])

    # Bitemporal as-of transitions cleanly from e3 (known 12:30) to e5 (known 14:30).
    at_1230 = v.labels_of(
        ",".join(
            r["history_id"]
            for r in db.as_of_rows(
                TIMELINE["tenant_a"], TIMELINE["device"], v.ts("23:59"), v.ts("12:30")
            )
        ),
        TIMELINE,
    )
    at_1430 = v.labels_of(
        ",".join(
            r["history_id"]
            for r in db.as_of_rows(
                TIMELINE["tenant_a"], TIMELINE["device"], v.ts("23:59"), v.ts("14:30")
            )
        ),
        TIMELINE,
    )
    assert at_1230 == ["e1", "e2", "e3"]
    assert at_1430 == ["e4", "e1", "e2", "e5"]


def test_invariant_stable_ordering_ties_null_observed_at_and_json_null_value() -> None:
    """Stable order is permutation-invariant across two sources; unknown time sorts last."""
    db = _seeded_db()
    # Custom reverse-friendly topological order (e9..e5..e1) distinct from arrival & shuffled.
    custom_order = ["e9", "e8", "e7", "e6", "e3", "e5", "e4", "e2", "e1"]
    got_custom = v.run_order(db, TIMELINE, custom_order)
    assert got_custom["history"] == TIMELINE["expected"]["history_order"]
    assert got_custom["current"] == TIMELINE["expected"]["current_order"]
    assert got_custom["ties"] == v.tie_expected(TIMELINE)

    # Load full timeline + ties to inspect NULL observed_at (e6), JSON null value (e9), and ties.
    db.run(v.load_sql(TIMELINE, TIMELINE["insertion_orders"]["shuffled"]), single_transaction=True)
    db.run(v.tie_load_sql(TIMELINE), single_transaction=True)

    ordered_labels = v.labels_of(
        ",".join(
            r["history_id"]
            for r in db.ordered_rows(TIMELINE["tenant_a"], TIMELINE["device"])
        ),
        TIMELINE,
    )
    # e1/e2 share observed_at=10:00 -> ingested_at decides (10:01 < 10:02).
    assert ordered_labels.index("e1") < ordered_labels.index("e2")
    # e7/e8 share observed_at=16:00 and ingested_at=16:01 -> source_id decides (boinc < fah).
    assert ordered_labels.index("e7") < ordered_labels.index("e8")
    # e6 has observed_at=None -> sorted last in history_order, omitted in as_of.
    assert ordered_labels[-1] == "e6"
    e6_row = next(
        r for r in db.tables["observation_history"] if r["history_id"] == v.history_id("e6")
    )
    assert e6_row["observed_at"] is None
    as_of_end = v.labels_of(
        ",".join(
            r["history_id"]
            for r in db.as_of_rows(
                TIMELINE["tenant_a"], TIMELINE["device"], v.ts("23:59"), v.ts("23:59")
            )
        ),
        TIMELINE,
    )
    assert "e6" not in as_of_end
    assert "e9" in as_of_end

    # e9 stores explicit JSON null value as a real fact.
    e9_row = next(
        r for r in db.tables["observation_history"] if r["history_id"] == v.history_id("e9")
    )
    assert e9_row["value"] == "null"

    # 30-row reverse-inserted tie block on device_other orders deterministically by source_id, record.
    tie_labels = v.labels_of(
        ",".join(
            r["history_id"]
            for r in db.ordered_rows(TIMELINE["tenant_a"], TIMELINE["device_other"])
        ),
        TIMELINE,
    )
    assert tie_labels == v.tie_expected(TIMELINE)
    assert len(tie_labels) == 30
    assert tie_labels[:15] == [f"tie{i:02d}" for i in range(0, 30, 2)]
    assert tie_labels[15:] == [f"tie{i:02d}" for i in range(1, 30, 2)]


# ---------------------------------------------------------------------------
# 5. Negative controls: ST01 controls + contract boundaries + verifier checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", TIMELINE["negative_cases"], ids=lambda c: c["name"])
def test_st01_negative_controls_fail_with_expected_sqlstate_offline(case: dict[str, Any]) -> None:
    db = _seeded_db()
    before = copy.deepcopy(db.tables)
    problem = v.run_negative(db, TIMELINE, case)
    assert problem is None, f"{case['name']}: {problem}"
    assert db.tables == before, f"{case['name']} leaked state across ROLLBACK"


def test_additional_contract_negative_controls_rls_truncate_bounds_and_fks() -> None:
    db = _seeded_db()
    base_load = v.load_sql(TIMELINE, TIMELINE["insertion_orders"]["arrival"])

    extra_cases: list[dict[str, Any]] = [
        {
            "name": "truncate-history-is-refused",
            "sql": "TRUNCATE user_data.observation_history;",
            "expect": {"sqlstate": "42501", "message": "append-only"},
        },
        {
            "name": "revision-zero-rejected",
            "row": {
                "source": "boinc",
                "record": "boinc-neg-rev0",
                "revision": 0,
                "supersedes": None,
                "observed_at": "18:00",
                "ingested_at": "18:01",
                "value": 8,
            },
            "expect": {"sqlstate": "23514", "constraint": "observation_history_revision_check"},
        },
        {
            "name": "revision-1-with-supersedes-rejected",
            "row": {
                "source": "boinc",
                "record": "boinc-neg-rev1-sup",
                "revision": 1,
                "supersedes": "e1",
                "observed_at": "18:00",
                "ingested_at": "18:01",
                "value": 8,
            },
            "expect": {
                "sqlstate": "23514",
                "constraint": "observation_history_first_revision_supersedes_nothing",
            },
        },
        {
            "name": "infinite-ingested-time-rejected",
            "row": {
                "source": "boinc",
                "record": "boinc-neg-inf-ing",
                "revision": 1,
                "supersedes": None,
                "observed_at": "18:00",
                "ingested_at": "infinity",
                "value": 8,
            },
            "expect": {
                "sqlstate": "23514",
                "constraint": "observation_history_ingested_at_finite",
            },
        },
        {
            "name": "cross-tenant-device-fk-rejected",
            "row": {
                "source": "boinc",
                "record": "boinc-neg-dev-fk",
                "revision": 1,
                "supersedes": None,
                "observed_at": "18:00",
                "ingested_at": "18:01",
                "value": 8,
                "tenant": "tenant_b",
                "device": "device",
            },
            "expect": {
                "sqlstate": "23503",
                "constraint": "observation_history_device_id_tenant_id_fkey",
            },
        },
        {
            "name": "cross-tenant-supersedes-fk-rejected",
            "row": {
                "source": "boinc",
                "record": "boinc-neg-sup-fk",
                "revision": 2,
                "supersedes": "e1",
                "observed_at": "18:00",
                "ingested_at": "18:01",
                "value": 8,
                "tenant": "tenant_b",
                "device": "device_b",
            },
            "expect": {
                "sqlstate": "23503",
                "constraint": "observation_history_tenant_id_supersedes_history_id_fkey",
            },
        },
        {
            "name": "tenant-reader-insert-denied",
            "sql": (
                "SET LOCAL ROLE uad_tenant_reader;\n"
                + v.row_sql(
                    TIMELINE,
                    {
                        "source": "boinc",
                        "record": "boinc-neg-role-ins",
                        "revision": 1,
                        "supersedes": None,
                        "observed_at": "18:00",
                        "ingested_at": "18:01",
                        "value": 8,
                    },
                    "neg-role-ins",
                )
            ),
            "expect": {"sqlstate": "42501", "message": "permission denied"},
        },
        {
            "name": "ingest-writer-select-denied",
            "sql": (
                "SET LOCAL ROLE uad_ingest_writer;\n"
                "SELECT count(*) FROM user_data.observation_history_ordered;"
            ),
            "expect": {"sqlstate": "42501", "message": "permission denied"},
        },
    ]

    for case in extra_cases:
        before = copy.deepcopy(db.tables)
        problem = v.run_negative(db, TIMELINE, case)
        assert problem is None, f"{case['name']}: {problem}"
        assert db.tables == before

    # RLS: unset tenant_id and tenant_b both read 0 rows from tenant_a's seeded events.
    rls_out = db.run(
        "BEGIN;\n"
        + base_load
        + "\nSET LOCAL ROLE uad_tenant_reader;\n"
        "SELECT count(*) FROM user_data.observation_history_ordered;\n"
        f"SELECT set_config('uad.tenant_id', '{TIMELINE['tenant_a']}', true) \\g /dev/null\n"
        "SELECT count(*) FROM user_data.observation_history_ordered;\n"
        f"SELECT set_config('uad.tenant_id', '{TIMELINE['tenant_b']}', true) \\g /dev/null\n"
        "SELECT count(*) FROM user_data.observation_history_ordered;\nROLLBACK;"
    )
    assert rls_out.splitlines() == ["0", str(len(TIMELINE["events"])), "0"]


@pytest.mark.parametrize(
    "kind, old, new, expected_fragment",
    [
        ("sql_all", "EXECUTE FUNCTION user_data.reject_history_rewrite()", "EXECUTE FUNCTION user_data.noop()", "append-only trigger"),
        ("sql", "BEFORE TRUNCATE ON user_data.observation_history", "AFTER TRUNCATE ON user_data.observation_history", "truncate guard"),
        ("sql", "CREATE TRIGGER observation_history_supersession", "CREATE TRIGGER observation_history_noop", "supersession trigger"),
        ("sql", "UNIQUE (tenant_id, source_id, source_record_id, attribute, revision)", "UNIQUE (tenant_id, history_id)", "revision key"),
        ("sql", "FOREIGN KEY (tenant_id, supersedes_history_id) REFERENCES user_data.observation_history (tenant_id, history_id)", "FOREIGN KEY (supersedes_history_id) REFERENCES user_data.observation_history (history_id)", "tenant-qualified supersedes"),
        ("sql", "FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)", "FOREIGN KEY (envelope_id) REFERENCES user_data.raw_envelopes (envelope_id)", "tenant-qualified envelope"),
        ("sql", "ORDER BY h.observed_at ASC NULLS LAST, h.ingested_at, h.source_id, h.source_record_id, h.attribute, h.revision", "ORDER BY h.ingested_at", "stable order key"),
        ("sql", "ALTER TABLE user_data.observation_history FORCE ROW LEVEL SECURITY", "ALTER TABLE user_data.observation_history NO FORCE ROW LEVEL SECURITY", "forced RLS"),
        ("sql", "    observed_at timestamptz NULL,", "    observed_at timestamptz NOT NULL,", "nullable without a default"),
        ("sql", "GRANT INSERT ON user_data.observation_history TO uad_ingest_writer;", "GRANT UPDATE ON user_data.observation_history TO uad_ingest_writer;", "no UPDATE, DELETE or ALL grants"),
        ("rollback", "DROP TABLE IF EXISTS user_data.observation_history;\n", "", "rollback lacks"),
        ("rollback_extra", "", "DROP FUNCTION IF EXISTS user_data.reject_history_rewrite();\n", "must not drop the #1015 function"),
    ],
)
def test_static_verifier_mutation_negative_controls(
    kind: str, old: str, new: str, expected_fragment: str
) -> None:
    fwd = FORWARD_SQL
    back = ROLLBACK_SQL
    if kind == "sql":
        assert fwd.count(old) == 1
        fwd = fwd.replace(old, new, 1)
    elif kind == "sql_all":
        assert fwd.count(old) >= 1
        fwd = fwd.replace(old, new)
    elif kind == "rollback":
        assert back.count(old) == 1
        back = back.replace(old, new, 1)
    elif kind == "rollback_extra":
        back = back + new
    problems = v.check_static(fwd, back, TIMELINE)
    assert any(expected_fragment in p for p in problems), problems


# ---------------------------------------------------------------------------
# 6. Scoped verification report & explicit unexercised capabilities
# ---------------------------------------------------------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e14.history.records"
    assert report["contract_version"] == "1.0.0"
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_events": 9,
        "st01_insertion_orders": 2,
        "st01_as_of_queries": 5,
        "st01_tie_block_rows": 30,
        "st01_negative_cases": 10,
        "contract_extra_negative_controls": 8,
        "static_mutation_controls": 12,
    }

    combined_docs = (CONTRACT_DOC + "\n" + ST02_PROMPT_DOC).lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 6
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["reason"]
        assert item["contract_keyword"] in combined_docs, item["capability_id"]
