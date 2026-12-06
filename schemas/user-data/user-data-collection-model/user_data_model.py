"""Check the user_data collection model (UAD-E02-WP03-T01, #237).

Standard library only; compatible with Python 3.12+.

``user_data.sql`` is PostgreSQL 16 DDL. Its table section (outside the ``pg-only`` blocks)
is also valid SQLite, so this module loads it into an in-memory SQLite database to:

* compare the real primary keys, unique keys and foreign keys with ``model.json``;
* run the synthetic SQL cases in the fixture and confirm each is accepted or rejected.

SQLite has no PL/pgSQL, so append-only relations get an equivalent SQLite trigger here.
The PostgreSQL trigger itself is only checked statically (it must exist for each
append-only relation). No PostgreSQL server is used.
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODEL_PATH = HERE / "model.json"
SQL_PATH = HERE / "user_data.sql"
PG_BLOCK = re.compile(r"-- pg-only:begin\n(.*?)-- pg-only:end\n", re.DOTALL)


def load_model(path: Path = MODEL_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def split_sql(sql: str) -> tuple[str, str]:
    """Return (portable table section, joined pg-only blocks)."""
    return PG_BLOCK.sub("", sql), "".join(PG_BLOCK.findall(sql))


def connect(model: dict, sql: str) -> sqlite3.Connection:
    portable, _ = split_sql(sql)
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(portable)
    for name, relation in model["relations"].items():
        if relation["append_only"]:
            for op in ("UPDATE", "DELETE"):
                db.execute(f"CREATE TRIGGER {name}_no_{op.lower()} BEFORE {op} ON {name} "
                           f"BEGIN SELECT RAISE(ABORT, '{name} is append-only'); END")
    return db


def _primary_key(db, table):
    rows = [r for r in db.execute(f"PRAGMA table_info({table})") if r[5]]
    return [r[1] for r in sorted(rows, key=lambda r: r[5])]


def _foreign_keys(db, table):
    groups: dict[int, dict] = {}
    for fk_id, seq, ref, col, ref_col, *_ in db.execute(f"PRAGMA foreign_key_list({table})"):
        group = groups.setdefault(fk_id, {"references": ref, "pairs": []})
        group["pairs"].append((seq, col, ref_col))
    result = []
    for group in groups.values():
        pairs = sorted(group["pairs"])
        result.append({"columns": [p[1] for p in pairs], "references": group["references"],
                       "ref_columns": [p[2] for p in pairs]})
    return sorted(result, key=lambda fk: (fk["references"], fk["columns"]))


def _unique_keys(db, table):
    keys = []
    for _, index, unique, origin, _ in db.execute(f"PRAGMA index_list({table})"):
        if unique and origin == "u":
            keys.append([r[2] for r in db.execute(f"PRAGMA index_info({index})")])
    return sorted(keys)


def check_model(model: dict | None = None, sql: str | None = None) -> list[str]:
    """Return every difference between model.json and the SQL, plus tenant and boundary rules."""
    model = model or load_model()
    sql = sql if sql is not None else SQL_PATH.read_text(encoding="utf-8")
    problems = []
    if re.search(r"\b(hardware_catalog|software_catalog)\s*\.", sql):
        problems.append("SQL names a catalog schema; user_data must not reference catalogs by foreign key")
    try:
        db = connect(model, sql)
    except sqlite3.DatabaseError as error:
        return problems + [f"table section does not load: {error}"]
    _, pg_only = split_sql(sql)
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if tables != set(model["relations"]):
        problems.append(f"tables {sorted(tables)} differ from model {sorted(model['relations'])}")
    for name, rel in model["relations"].items():
        if name not in tables:
            continue
        for field in ("purpose", "visibility"):
            if not rel.get(field):
                problems.append(f"{name}: no {field}")
        if _primary_key(db, name) != rel["primary_key"]:
            problems.append(f"{name}: primary key {_primary_key(db, name)} != {rel['primary_key']}")
        if rel["primary_key"][0] != "tenant_id":
            problems.append(f"{name}: primary key does not start with tenant_id")
        expected_fks = sorted(rel["foreign_keys"], key=lambda fk: (fk["references"], fk["columns"]))
        if _foreign_keys(db, name) != expected_fks:
            problems.append(f"{name}: foreign keys {_foreign_keys(db, name)} != {expected_fks}")
        for fk in rel["foreign_keys"]:
            if fk["columns"][0] != "tenant_id" or fk["ref_columns"][0] != "tenant_id":
                problems.append(f"{name}: foreign key to {fk['references']} is not tenant-qualified")
        if _unique_keys(db, name) != sorted(rel.get("unique", [])):
            problems.append(f"{name}: unique keys {_unique_keys(db, name)} != {rel.get('unique', [])}")
        if rel["append_only"]:
            for pattern in (rf"BEFORE UPDATE OR DELETE ON {name}\b", rf"BEFORE TRUNCATE ON {name}\b"):
                if not re.search(pattern, pg_only):
                    problems.append(f"{name}: append-only but no PostgreSQL trigger matching '{pattern}'")
    return problems


def run_case(model: dict, sql: str, seed: list[str], statements: list[str]) -> str | None:
    """Run seed then statements in a fresh database. Return the error text, or None if accepted."""
    db = connect(model, sql)
    for statement in seed:
        db.execute(statement)
    try:
        for statement in statements:
            db.execute(statement)
    except sqlite3.DatabaseError as error:
        return str(error)
    return None


def run_fixture(path: Path, model: dict | None = None, sql: str | None = None) -> list[str]:
    model = model or load_model()
    sql = sql if sql is not None else SQL_PATH.read_text(encoding="utf-8")
    fixture = json.loads(path.read_text(encoding="utf-8"))
    failures = []
    for case in fixture["cases"]:
        error = run_case(model, sql, fixture["seed"], case["sql"])
        if case["expect"] == "accept" and error:
            failures.append(f"{case['name']}: expected accept, got '{error}'")
        if case["expect"] == "reject":
            if error is None:
                failures.append(f"{case['name']}: expected reject, was accepted")
            elif case["error_contains"] not in error:
                failures.append(f"{case['name']}: expected '{case['error_contains']}', got '{error}'")
    return failures


if __name__ == "__main__":
    fixture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tests/fixtures/planning/e02/user-data.json")
    problems = check_model() + run_fixture(fixture)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: model matches SQL; {fixture} cases behave as declared")
    sys.exit(1 if problems else 0)
