"""Offline contract tests for UAD-E14-WP02-T01-ST01 (#1043).

Exercises every synthetic fixture case and negative control under
``tests/fixtures/uad/e14/user_data/tables/`` against the parent T01 verifier
(``database/user_data/tables/verify_user_data_tables.py``), DDL, rollback, and
checked contract (``docs/architecture/contracts/e14-02-user_data-tables.md``).

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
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
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "user_data" / "tables"
CASES_PATH = FIXTURE_DIR / "cases.json"
T01_DIR = ROOT / "database" / "user_data" / "tables"
VERIFIER_PATH = T01_DIR / "verify_user_data_tables.py"
STORAGE_SQL_PATH = ROOT / "database" / "architecture" / "storage" / "storage.sql"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-02-user_data-tables.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXPECTED_CASE_GROUPS: dict[str, list[str]] = {
    "duplicate_uuid_namespace": [
        "duplicate-device-uuid-in-other-tenant",
        "duplicate-identifier-in-same-tenant-namespace",
        "same-identifier-in-other-tenant-is-allowed",
        "same-identifier-in-other-namespace-is-allowed",
    ],
    "wrong_tenant_fk": [
        "association-to-device-of-other-tenant",
        "association-to-member-of-other-tenant",
        "installation-from-envelope-of-other-tenant",
        "variable-for-device-of-other-tenant",
        "consent-superseding-event-of-other-tenant",
    ],
    "revocation_keeps_history": [
        "consent-revocation-is-a-new-event",
        "consent-update-is-refused",
        "consent-delete-is-refused",
        "device-credential-revocation-keeps-prior-facts",
        "device-delete-with-history-is-refused",
        "lifecycle-event-update-is-refused",
    ],
    "lineage_and_history": [
        "installation-rewrite-is-refused",
        "installations-truncate-is-refused",
        "variable-change-is-a-new-row",
        "installation-catalog-id-without-confidence",
        "installation-lineage-reads-back",
    ],
}

EXPECTED_TABLES = (
    "tenant_members",
    "device_associations",
    "device_lifecycle_events",
    "device_identifiers",
    "device_variables",
    "software_installations",
    "consent_events",
)


def _load_t01_verifier() -> Any:
    module_name = "verify_user_data_tables_st01_1043"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()
CASES_DATA: dict[str, Any] = v.load_cases(CASES_PATH)
FORWARD_SQL: str = v.FORWARD.read_text(encoding="utf-8")
ROLLBACK_SQL: str = v.ROLLBACK.read_text(encoding="utf-8")
STORAGE_SQL: str = STORAGE_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
KNOWN_TABLES: set[str] = set(v.tables_in(FORWARD_SQL)) | set(v.BASE_TABLES)


def _split_sql_args(raw: str) -> list[str]:
    """Split a top-level comma-separated SQL VALUES tuple into raw tokens."""
    items: list[str] = []
    current: list[str] = []
    in_quote = False
    depth = 0
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "'" and not in_quote:
            in_quote = True
            current.append(ch)
        elif ch == "'" and in_quote:
            current.append(ch)
            if i + 1 < len(raw) and raw[i + 1] == "'":
                current.append("'")
                i += 1
            else:
                in_quote = False
        elif not in_quote:
            if ch == "(":
                depth += 1
                current.append(ch)
            elif ch == ")":
                depth -= 1
                current.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(current).strip())
                current = []
                i += 1
                continue
            else:
                current.append(ch)
        else:
            current.append(ch)
        i += 1
    if current:
        items.append("".join(current).strip())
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


class _OfflineUserDataPG:
    """Offline transactional PostgreSQL contract simulator for user_data tables.

    Enforces the #1014/#1015 schema rules offline (PK uniqueness, tenant-qualified
    FKs, append-only triggers, catalog-pair CHECK, and BEGIN/ROLLBACK isolation)
    so ``verify_user_data_tables.run_case`` can exercise every fixture case.
    """

    def __init__(self, seed_statements: list[str], ids: dict[str, str]) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {
            "tenants": [],
            "devices": [],
            "tenant_members": [],
            "raw_envelopes": [],
            "device_associations": [],
            "device_lifecycle_events": [],
            "device_identifiers": [],
            "device_variables": [],
            "software_installations": [],
            "consent_events": [],
        }
        self._seq = 0
        for raw_stmt in seed_statements:
            self._exec_statement(v.substitute(raw_stmt, ids))

    def _next_uuid(self) -> str:
        self._seq += 1
        return f"99999999-0000-4000-8000-{self._seq:012d}"

    def _eval_token(self, token: str) -> Any:
        if token == "NULL":
            return None
        if token == "gen_random_uuid()":
            return self._next_uuid()
        if token == "repeat('a', 64)":
            return "a" * 64
        if token.startswith("'") and token.endswith("'"):
            return token[1:-1].replace("''", "'")
        return token

    def _raise(self, sqlstate: str, message: str, constraint: str | None = None) -> None:
        parts = [f"ERROR:  {sqlstate}: {message}"]
        if constraint:
            parts.append(f'DETAIL/CONSTRAINT: "{constraint}"')
        raise v.base.SqlError("\n".join(parts))

    def _exec_statement(self, stmt: str) -> str:
        stmt = stmt.strip().rstrip(";")
        if not stmt or stmt == "SELECT 1":
            return "1"

        if m := re.match(
            r"^(UPDATE|DELETE FROM|TRUNCATE)\s+user_data\.(\w+)(.*)$",
            stmt,
            re.IGNORECASE | re.DOTALL,
        ):
            op_raw, table, rest = m.group(1).upper(), m.group(2), m.group(3)
            op = op_raw.split()[0]
            if table in v.APPEND_ONLY:
                self._raise("42501", f"user_data.{table} is append-only: {op} refused")
            if op == "DELETE" and table == "devices":
                wm = re.search(r"WHERE\s+device_id\s*=\s*'([^']+)'", rest, re.IGNORECASE)
                if wm:
                    target_device = wm.group(1)
                    for child in (
                        "device_associations",
                        "device_lifecycle_events",
                        "device_identifiers",
                        "device_variables",
                        "software_installations",
                    ):
                        if any(r["device_id"] == target_device for r in self.tables[child]):
                            self._raise(
                                "23503",
                                f'update or delete on table "devices" violates foreign key constraint on table "{child}"',
                                constraint=f"{child}_device_id_tenant_id_fkey",
                            )
                    self.tables["devices"] = [
                        r for r in self.tables["devices"] if r["device_id"] != target_device
                    ]
                return ""
            raise AssertionError(f"Unhandled DML in offline simulator: {stmt}")

        if m := re.match(
            r"^INSERT INTO\s+user_data\.(\w+)\s*(?:\(([^)]+)\))?\s*VALUES\s*(.+)$",
            stmt,
            re.IGNORECASE | re.DOTALL,
        ):
            table = m.group(1)
            cols = [c.strip() for c in m.group(2).split(",")] if m.group(2) else None
            for raw_vals in _split_value_tuples(m.group(3)):
                vals = [self._eval_token(tok) for tok in raw_vals]
                self._insert(table, cols, vals)
            return ""

        return self._exec_then_query(stmt)

    def _insert(self, table: str, cols: list[str] | None, vals: list[Any]) -> None:
        default_cols: dict[str, list[str]] = {
            "tenants": ["tenant_id"],
            "devices": ["device_id", "tenant_id"],
            "tenant_members": ["tenant_id", "member_id", "role", "effective_from", "effective_to"],
            "raw_envelopes": [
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
            ],
            "device_associations": [
                "tenant_id",
                "association_id",
                "member_id",
                "device_id",
                "role",
                "effective_from",
                "effective_to",
            ],
            "device_lifecycle_events": [
                "tenant_id",
                "event_id",
                "device_id",
                "event",
                "occurred_at",
                "reason",
            ],
            "device_identifiers": [
                "tenant_id",
                "device_id",
                "namespace",
                "identifier",
                "source_id",
                "first_seen_at",
            ],
            "device_variables": [
                "tenant_id",
                "variable_event_id",
                "device_id",
                "name",
                "value",
                "envelope_id",
                "observed_at",
                "ingested_at",
            ],
            "software_installations": [
                "tenant_id",
                "installation_id",
                "device_id",
                "envelope_id",
                "source_id",
                "source_record_id",
                "observed_at",
                "ingested_at",
                "collector_version",
                "schema_version",
                "normalized_value",
                "software_catalog_id",
                "match_confidence",
            ],
            "consent_events": [
                "tenant_id",
                "consent_event_id",
                "member_id",
                "purpose",
                "decision",
                "recorded_at",
                "supersedes_event_id",
            ],
        }
        col_names = cols or default_cols[table]
        row = dict(zip(col_names, vals, strict=True))

        if table == "devices":
            if any(r["device_id"] == row["device_id"] for r in self.tables["devices"]):
                self._raise(
                    "23505",
                    'duplicate key value violates unique constraint "devices_pkey"',
                    constraint="devices_pkey",
                )
            if not any(r["tenant_id"] == row["tenant_id"] for r in self.tables["tenants"]):
                self._raise("23503", "missing tenant", constraint="devices_tenant_id_fkey")

        elif table == "device_identifiers":
            key = (row["tenant_id"], row["namespace"], row["identifier"])
            if any(
                (r["tenant_id"], r["namespace"], r["identifier"]) == key
                for r in self.tables["device_identifiers"]
            ):
                self._raise(
                    "23505",
                    'duplicate key value violates unique constraint "device_identifiers_pkey"',
                    constraint="device_identifiers_pkey",
                )
            if not any(
                (r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"])
                for r in self.tables["devices"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    constraint="device_identifiers_device_id_tenant_id_fkey",
                )

        elif table == "device_associations":
            if not any(
                (r["tenant_id"], r["member_id"]) == (row["tenant_id"], row["member_id"])
                for r in self.tables["tenant_members"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified member",
                    constraint="device_associations_tenant_id_member_id_fkey",
                )
            if not any(
                (r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"])
                for r in self.tables["devices"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    constraint="device_associations_device_id_tenant_id_fkey",
                )

        elif table == "device_lifecycle_events":
            if not any(
                (r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"])
                for r in self.tables["devices"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    constraint="device_lifecycle_events_device_id_tenant_id_fkey",
                )

        elif table == "device_variables":
            if not any(
                (r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"])
                for r in self.tables["devices"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    constraint="device_variables_device_id_tenant_id_fkey",
                )
            if not any(
                (r["envelope_id"], r["tenant_id"]) == (row["envelope_id"], row["tenant_id"])
                for r in self.tables["raw_envelopes"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified envelope",
                    constraint="device_variables_envelope_id_tenant_id_fkey",
                )

        elif table == "software_installations":
            if (row["software_catalog_id"] is None) != (row["match_confidence"] is None):
                self._raise(
                    "23514",
                    'new row for relation "software_installations" violates check constraint "software_installations_catalog_pair"',
                    constraint="software_installations_catalog_pair",
                )
            if not any(
                (r["device_id"], r["tenant_id"]) == (row["device_id"], row["tenant_id"])
                for r in self.tables["devices"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified device",
                    constraint="software_installations_device_id_tenant_id_fkey",
                )
            if not any(
                (r["envelope_id"], r["tenant_id"]) == (row["envelope_id"], row["tenant_id"])
                for r in self.tables["raw_envelopes"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified envelope",
                    constraint="software_installations_envelope_id_tenant_id_fkey",
                )

        elif table == "consent_events":
            if not any(
                (r["tenant_id"], r["member_id"]) == (row["tenant_id"], row["member_id"])
                for r in self.tables["tenant_members"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified member",
                    constraint="consent_events_tenant_id_member_id_fkey",
                )
            sup = row.get("supersedes_event_id")
            if sup is not None and not any(
                (r["tenant_id"], r["consent_event_id"]) == (row["tenant_id"], sup)
                for r in self.tables["consent_events"]
            ):
                self._raise(
                    "23503",
                    "missing tenant-qualified superseded consent event",
                    constraint="consent_events_tenant_id_supersedes_event_id_fkey",
                )

        self.tables[table].append(row)

    def _exec_then_query(self, stmt: str) -> str:
        if "FROM user_data.consent_events WHERE tenant_id = " in stmt:
            tenant = re.search(r"tenant_id = '([^']+)'", stmt).group(1)
            rows = sorted(
                (r for r in self.tables["consent_events"] if r["tenant_id"] == tenant),
                key=lambda r: r["recorded_at"],
            )
            return ",".join(r["decision"] for r in rows)

        if "FROM user_data.device_lifecycle_events" in stmt and "software_installations" in stmt:
            device = re.search(r"device_id = '([^']+)'", stmt).group(1)
            inst_n = sum(1 for r in self.tables["software_installations"] if r["device_id"] == device)
            var_n = sum(1 for r in self.tables["device_variables"] if r["device_id"] == device)
            ident_n = sum(1 for r in self.tables["device_identifiers"] if r["device_id"] == device)
            events = sorted(
                (r for r in self.tables["device_lifecycle_events"] if r["device_id"] == device),
                key=lambda r: r["occurred_at"],
            )
            return f"{inst_n},{var_n},{ident_n}," + ",".join(r["event"] for r in events)

        if "FROM user_data.device_variables WHERE name = " in stmt:
            name = re.search(r"name = '([^']+)'", stmt).group(1)
            device = re.search(r"device_id = '([^']+)'", stmt).group(1)
            rows = sorted(
                (
                    r
                    for r in self.tables["device_variables"]
                    if r["name"] == name and r["device_id"] == device
                ),
                key=lambda r: r["observed_at"],
            )
            return ",".join(str(r["value"]) for r in rows)

        if "FROM user_data.software_installations i JOIN user_data.raw_envelopes e" in stmt:
            device = re.search(r"i\.device_id = '([^']+)'", stmt).group(1)
            env_by_key = {
                (r["envelope_id"], r["tenant_id"]): r for r in self.tables["raw_envelopes"]
            }
            out: list[str] = []
            for inst in self.tables["software_installations"]:
                if inst["device_id"] == device:
                    env = env_by_key[(inst["envelope_id"], inst["tenant_id"])]
                    out.append(
                        f"{inst['source_record_id']},{env['source_record_id']},{inst['collector_version']}"
                    )
            return "\n".join(out)

        raise AssertionError(f"Unhandled query in offline simulator: {stmt}")

    def run(self, script: str) -> str:
        lines = [line.strip() for line in script.splitlines() if line.strip()]
        assert lines[0] == "BEGIN;" and lines[-1] == "ROLLBACK;"
        snapshot = copy.deepcopy(self.tables)
        seq_snapshot = self._seq
        last_output = ""
        try:
            for stmt in lines[1:-1]:
                out = self._exec_statement(stmt)
                if out:
                    last_output = out
            return last_output
        finally:
            self.tables = snapshot
            self._seq = seq_snapshot


# --- 1. Fixture inventory, synthetic labeling & schema alignment -------------


def test_fixture_inventory_and_synthetic_labeling() -> None:
    discovered = sorted(p.name for p in FIXTURE_DIR.iterdir())
    assert discovered == ["cases.json"]

    assert CASES_DATA.get("synthetic") is True
    assert "synthetic" in str(CASES_DATA.get("note", "")).lower()
    assert CASES_DATA.get("contract") == "uad.e14.user_data.tables"
    assert CASES_DATA.get("contract_version") == "1.0.0"

    ids = CASES_DATA["ids"]
    assert set(ids) == {
        "tenant_a",
        "tenant_b",
        "device_a",
        "device_b",
        "member_a",
        "member_b",
        "envelope_a",
        "consent_a1",
        "source_boinc",
    }
    for key, val in ids.items():
        assert UUID_RE.fullmatch(val), f"{key} must be a lowercase UUID: {val!r}"
    assert len(set(ids.values())) == len(ids), "synthetic UUIDs must be distinct"


def test_fixture_seed_substitutes_cleanly_and_covers_all_user_data_tables() -> None:
    seed = CASES_DATA["seed"]
    assert len(seed) == 9
    joined = "\n".join(v.substitute(stmt, CASES_DATA["ids"]) for stmt in seed)
    assert not re.search(r"\{[a-z0-9_]+\}", joined), "unsubstituted placeholder in seed"

    for table in (
        "tenants",
        "devices",
        "tenant_members",
        "raw_envelopes",
        "device_lifecycle_events",
        "device_identifiers",
        "device_variables",
        "software_installations",
        "consent_events",
    ):
        assert f"INSERT INTO user_data.{table}" in joined

    assert "synthetic-" in joined
    assert "Example CPU A" in joined
    assert "Example BOINC client" in joined


def test_fixture_cases_cover_all_required_groups_and_explicit_outcomes() -> None:
    assert v.check_cases(CASES_DATA, KNOWN_TABLES) == []

    by_group: dict[str, list[str]] = {}
    for case in CASES_DATA["cases"]:
        by_group.setdefault(case["group"], []).append(case["name"])
        sub_sql = v.substitute(case["sql"], CASES_DATA["ids"])
        sub_then = v.substitute(case.get("then", ""), CASES_DATA["ids"])
        assert not re.search(r"\{[a-z0-9_]+\}", sub_sql), f"unresolved placeholder in {case['name']}"
        assert not re.search(r"\{[a-z0-9_]+\}", sub_then), f"unresolved placeholder in {case['name']} then"

    assert by_group == EXPECTED_CASE_GROUPS


# --- 2. Parent T01 DDL, rollback & contract alignment -----------------------


def test_parent_t01_sql_and_rollback_pass_static_checks() -> None:
    assert v.check_sql(FORWARD_SQL, ROLLBACK_SQL) == []
    assert tuple(v.tables_in(FORWARD_SQL)) == EXPECTED_TABLES
    assert FORWARD_SQL.rstrip().endswith("RESET ROLE;")

    for purpose in ("passive_discovery", "compute_participation"):
        assert f"'{purpose}'" in FORWARD_SQL

    assert "software_installations_catalog_pair" in FORWARD_SQL
    assert "ERRCODE = 'insufficient_privilege'" in FORWARD_SQL
    assert "DROP FUNCTION IF EXISTS user_data.reject_history_rewrite();" in ROLLBACK_SQL


def test_fixture_constraints_match_sql_definitions() -> None:
    combined_sql = STORAGE_SQL + "\n" + FORWARD_SQL
    expected_constraints = {
        case["expect"]["constraint"]
        for case in CASES_DATA["cases"]
        if "constraint" in case["expect"]
    }
    assert expected_constraints == {
        "devices_pkey",
        "device_identifiers_pkey",
        "device_associations_device_id_tenant_id_fkey",
        "device_associations_tenant_id_member_id_fkey",
        "software_installations_envelope_id_tenant_id_fkey",
        "device_variables_device_id_tenant_id_fkey",
        "consent_events_tenant_id_supersedes_event_id_fkey",
        "software_installations_catalog_pair",
    }
    assert "CONSTRAINT software_installations_catalog_pair" in combined_sql
    assert "device_id uuid PRIMARY KEY" in STORAGE_SQL
    assert "PRIMARY KEY (tenant_id, namespace, identifier)" in FORWARD_SQL
    assert "FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)" in FORWARD_SQL
    assert "FOREIGN KEY (tenant_id, member_id) REFERENCES user_data.tenant_members (tenant_id, member_id)" in FORWARD_SQL
    assert "FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)" in FORWARD_SQL
    assert "FOREIGN KEY (tenant_id, supersedes_event_id) REFERENCES user_data.consent_events (tenant_id, consent_event_id)" in FORWARD_SQL


def test_contract_doc_lists_every_fixture_case_and_rules() -> None:
    assert "`tests/fixtures/uad/e14/user_data/tables/cases.json`" in CONTRACT_DOC
    assert "`db/user_data/tables/`" in CONTRACT_DOC
    assert "`database/user_data/tables/`" in CONTRACT_DOC
    for case in CASES_DATA["cases"]:
        assert f"`{case['name']}`" in CONTRACT_DOC, f"contract missing case {case['name']}"


# --- 3. Exercise every fixture case & negative control against T01 ----------


_SHARED_SIM = _OfflineUserDataPG(CASES_DATA["seed"], CASES_DATA["ids"])


@pytest.mark.parametrize("case", CASES_DATA["cases"], ids=lambda c: c["name"])
def test_each_fixture_case_and_negative_control_executes_against_t01_harness(
    case: dict[str, Any],
) -> None:
    before = copy.deepcopy(_SHARED_SIM.tables)
    problem = v.run_case(_SHARED_SIM, case, CASES_DATA["ids"])
    assert problem is None, f"{case['name']}: {problem}"
    assert _SHARED_SIM.tables == before, f"{case['name']} leaked state across ROLLBACK"


# --- 4. Negative controls for T01 verifier harness --------------------------


def test_t01_run_case_negative_controls_detect_mismatches() -> None:
    class _StubDB:
        def __init__(self, result: str = "", exc: Exception | None = None) -> None:
            self._result = result
            self._exc = exc

        def run(self, script: str) -> str:
            if self._exc is not None:
                raise self._exc
            return self._result

    ok_case = {"name": "ok-case", "sql": "SELECT 1;", "then": "SELECT 2;", "expect": {"ok": True, "then": "2"}}
    err_case = {
        "name": "err-case",
        "sql": "INSERT INTO user_data.devices VALUES ('x', 'y');",
        "expect": {"sqlstate": "23505", "constraint": "devices_pkey", "message": "duplicate key"},
    }

    assert "expected success" in v.run_case(_StubDB(exc=v.base.SqlError("ERROR: 42501: denied")), ok_case, {})
    assert "then: expected '2', got '9'" in v.run_case(_StubDB(result="9"), ok_case, {})
    assert "expected SQLSTATE 23505, but it succeeded" in v.run_case(_StubDB(result=""), err_case, {})
    assert "expected SQLSTATE 23505, got" in v.run_case(
        _StubDB(exc=v.base.SqlError("ERROR: 23503: fk")), err_case, {}
    )
    assert "expected constraint devices_pkey" in v.run_case(
        _StubDB(exc=v.base.SqlError('ERROR: 23505: duplicate key "other_pkey"')), err_case, {}
    )
    assert "expected message 'duplicate key'" in v.run_case(
        _StubDB(exc=v.base.SqlError('ERROR: 23505: conflict on "devices_pkey"')), err_case, {}
    )


def test_t01_check_cases_negative_controls() -> None:
    non_synth = copy.deepcopy(CASES_DATA)
    non_synth["synthetic"] = False
    assert any("not labelled synthetic" in p for p in v.check_cases(non_synth, KNOWN_TABLES))

    dup_names = copy.deepcopy(CASES_DATA)
    dup_names["cases"][1]["name"] = dup_names["cases"][0]["name"]
    assert any("duplicate case names" in p for p in v.check_cases(dup_names, KNOWN_TABLES))

    bad_expect = copy.deepcopy(CASES_DATA)
    bad_expect["cases"][0]["expect"] = {"sqlstate": "bad"}
    assert any("expect needs ok" in p for p in v.check_cases(bad_expect, KNOWN_TABLES))

    dangling_then = copy.deepcopy(CASES_DATA)
    dangling_then["cases"][0]["then"] = "SELECT 1;"
    assert any("then query" in p for p in v.check_cases(dangling_then, KNOWN_TABLES))

    unknown_tbl = copy.deepcopy(CASES_DATA)
    unknown_tbl["cases"][0]["sql"] = "SELECT * FROM user_data.ghost_table;"
    assert any("unknown table user_data.ghost_table" in p for p in v.check_cases(unknown_tbl, KNOWN_TABLES))

    for required_group in ("duplicate_uuid_namespace", "wrong_tenant_fk", "revocation_keeps_history"):
        dropped = copy.deepcopy(CASES_DATA)
        dropped["cases"] = [c for c in dropped["cases"] if c["group"] != required_group]
        assert any(f"no case in group {required_group}" in p for p in v.check_cases(dropped, KNOWN_TABLES))


def test_t01_check_sql_negative_controls() -> None:
    no_role = FORWARD_SQL.replace("SET LOCAL ROLE uad_migrator;", "-- skipped role")
    assert any("uad_migrator" in p for p in v.check_sql(no_role, ROLLBACK_SQL))

    bad_grant = FORWARD_SQL + "\nGRANT UPDATE ON user_data.consent_events TO uad_tenant_reader;\n"
    assert any("no UPDATE, DELETE or ALL grants" in p for p in v.check_sql(bad_grant, ROLLBACK_SQL))

    no_force_rls = FORWARD_SQL.replace("FORCE ROW LEVEL SECURITY", "NO FORCE")
    assert any("force RLS" in p for p in v.check_sql(no_force_rls, ROLLBACK_SQL))

    no_truncate_trig = FORWARD_SQL.replace("BEFORE TRUNCATE", "AFTER INSERT")
    assert any("UPDATE, DELETE and TRUNCATE" in p for p in v.check_sql(no_truncate_trig, ROLLBACK_SQL))


def test_t01_cli_check_sql_only_runs_offline_and_returns_zero() -> None:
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
