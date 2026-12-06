"""Organization and tenant model checks (UAD-E07-WP02-T01, #496). Standard library, Python 3.12+.

Two parts:

1. ``check_sql()`` loads the table section of ``organization_and_tenant.sql`` into in-memory
   SQLite, compares the real keys with ``model.json``, and checks statically that every
   relation has PostgreSQL row-level security enabled and forced, with the tenant policy.
2. A reference model of that row policy and of a connection pool (``Connection``, ``Pool``).
   It applies the same rules as the PostgreSQL policy: rows are visible and writable only
   when ``tenant_id`` equals the transaction's tenant context, and no context means no rows.
   ``run_fixture()`` runs the cases in the fixture against it.

The reference model shows the contract; it is not PostgreSQL. No server is used.
"""
from __future__ import annotations

import copy
import json
import re
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODEL_PATH = HERE / "model.json"
SQL_PATH = HERE / "organization_and_tenant.sql"
PG_BLOCK = re.compile(r"-- pg-only:begin\n(.*?)-- pg-only:end\n", re.DOTALL)
TENANT_EXPR = "tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid"


def load_model(path: Path = MODEL_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# -- part 1: SQL checks --------------------------------------------------------------------

def _keys(db, table):
    info = [r for r in db.execute(f"PRAGMA table_info({table})") if r[5]]
    primary = [r[1] for r in sorted(info, key=lambda r: r[5])]
    groups: dict[int, dict] = {}
    for fk_id, seq, ref, col, ref_col, *_ in db.execute(f"PRAGMA foreign_key_list({table})"):
        groups.setdefault(fk_id, {"references": ref, "pairs": []})["pairs"].append((seq, col, ref_col))
    foreign = sorted(({"columns": [p[1] for p in sorted(g["pairs"])], "references": g["references"],
                       "ref_columns": [p[2] for p in sorted(g["pairs"])]} for g in groups.values()),
                     key=lambda fk: (fk["references"], fk["columns"]))
    unique = sorted([r[2] for r in db.execute(f"PRAGMA index_info({idx[1]})")]
                    for idx in db.execute(f"PRAGMA index_list({table})") if idx[2] and idx[3] == "u")
    return primary, foreign, unique


def check_sql(model: dict | None = None, sql: str | None = None) -> list[str]:
    model = model or load_model()
    sql = sql if sql is not None else SQL_PATH.read_text(encoding="utf-8")
    pg_only = "".join(PG_BLOCK.findall(sql))
    problems = []
    try:
        db = sqlite3.connect(":memory:")
        db.executescript(PG_BLOCK.sub("", sql))
    except sqlite3.DatabaseError as error:
        return [f"table section does not load: {error}"]
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if tables != set(model["relations"]):
        problems.append(f"tables {sorted(tables)} differ from model {sorted(model['relations'])}")
    for name, rel in model["relations"].items():
        if name not in tables:
            continue
        primary, foreign, unique = _keys(db, name)
        expected_fks = sorted(rel["foreign_keys"], key=lambda fk: (fk["references"], fk["columns"]))
        if primary != rel["primary_key"] or primary[0] != "tenant_id":
            problems.append(f"{name}: primary key {primary} (model {rel['primary_key']}, must start with tenant_id)")
        if foreign != expected_fks:
            problems.append(f"{name}: foreign keys {foreign} != {expected_fks}")
        if any(fk["columns"][0] != "tenant_id" or fk["ref_columns"][0] != "tenant_id" for fk in foreign):
            problems.append(f"{name}: foreign key not tenant-qualified")
        if unique != sorted(rel.get("unique", [])):
            problems.append(f"{name}: unique keys {unique} != {rel.get('unique', [])}")
        if rel["owner_service"] not in rel["writers"]:
            problems.append(f"{name}: owner service is not a writer")
        for needed in (f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;",
                       f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY;"):
            if needed not in pg_only:
                problems.append(f"{name}: missing '{needed}'")
        policy = re.search(rf"CREATE POLICY tenant_isolation ON {name}\s+USING \((.*?)\)\s+WITH CHECK \((.*?)\);",
                           pg_only, re.DOTALL)
        if not policy or policy.group(1) != TENANT_EXPR or policy.group(2) != TENANT_EXPR:
            problems.append(f"{name}: tenant_isolation policy missing or not '{TENANT_EXPR}' in USING and WITH CHECK")
    return problems


# -- part 2: reference model of the row policy and pooled sessions --------------------------

class RowPolicyViolation(Exception):
    """A write whose row fails the WITH CHECK tenant condition."""


class Connection:
    def __init__(self, store: dict, name: str):
        self.store, self.name = store, name
        self.session_tenant: str | None = None   # SET without LOCAL: survives commit (unsafe)
        self.local_tenant: str | None = None     # set_config(..., true): ends with the transaction
        self.in_transaction = False

    def begin(self):
        self.in_transaction = True

    def commit(self):
        self.in_transaction, self.local_tenant = False, None

    def set_local(self, tenant_id: str):
        if not self.in_transaction:
            raise RuntimeError("SET LOCAL outside a transaction has no effect")
        self.local_tenant = tenant_id

    def set_session(self, tenant_id: str):
        self.session_tenant = tenant_id

    def discard_all(self):
        self.commit()
        self.session_tenant = None

    def tenant(self) -> str | None:
        return self.local_tenant or self.session_tenant or None

    def _visible(self, relation, where):
        current = self.tenant()
        return [r for r in self.store[relation]
                if current is not None and r["tenant_id"] == current
                and all(r.get(k) == v for k, v in where.items())]

    def select(self, relation, where=None):
        return [dict(r) for r in self._visible(relation, where or {})]

    def insert(self, relation, row):
        if self.tenant() is None or row.get("tenant_id") != self.tenant():
            raise RowPolicyViolation(f"insert into {relation} fails tenant check")
        self.store[relation].append(dict(row))

    def update(self, relation, where, changes):
        rows = self._visible(relation, where)
        for row in rows:
            if {**row, **changes}["tenant_id"] != self.tenant():
                raise RowPolicyViolation(f"update of {relation} fails tenant check")
        for row in rows:
            row.update(changes)
        return len(rows)

    def delete(self, relation, where):
        rows = self._visible(relation, where)
        self.store[relation] = [r for r in self.store[relation] if r not in rows]
        return len(rows)


class Pool:
    """A pool that hands out the same physical connections; resets them on check-in when asked."""

    def __init__(self, store: dict, size: int, reset_on_checkin: bool):
        self.idle = [Connection(store, f"pooled-{i}") for i in range(size)]
        self.reset_on_checkin = reset_on_checkin

    def checkout(self) -> Connection:
        return self.idle.pop(0)

    def checkin(self, connection: Connection):
        if self.reset_on_checkin:
            connection.discard_all()
        self.idle.append(connection)


def _sorted(rows):
    return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True))


def run_case(case: dict, seed: dict, pool_size: int, reset_on_checkin: bool) -> list[str]:
    store = {relation: copy.deepcopy(rows) for relation, rows in seed.items()}
    pool = Pool(store, pool_size, reset_on_checkin)
    connections: dict[str, Connection] = {}
    failures = []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        conn = connections.get(step.get("conn"))
        try:
            op = step["op"]
            if op == "checkout":
                connections[step["as"]] = pool.checkout()
                continue
            if op == "checkin":
                pool.checkin(conn)
                continue
            if op in ("begin", "commit"):
                getattr(conn, op)()
                continue
            if op == "set_local":
                conn.set_local(step["tenant"])
                continue
            if op == "set_session":
                conn.set_session(step["tenant"])
                continue
            if op == "select":
                result = _sorted(conn.select(step["relation"], step.get("where")))
                if "expect_rows" in step and result != _sorted(step["expect_rows"]):
                    failures.append(f"{where}: rows {result} != {step['expect_rows']}")
                continue
            if op == "insert":
                conn.insert(step["relation"], step["row"])
                result = None
            elif op == "update":
                result = conn.update(step["relation"], step["where"], step["set"])
            elif op == "delete":
                result = conn.delete(step["relation"], step["where"])
            else:
                failures.append(f"{where}: unknown op")
                continue
        except RowPolicyViolation as error:
            if step.get("expect_error") != "RowPolicyViolation":
                failures.append(f"{where}: unexpected violation: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
        elif "expect_count" in step and result != step["expect_count"]:
            failures.append(f"{where}: count {result} != {step['expect_count']}")
    if "expect_final" in case:
        for relation, rows in case["expect_final"].items():
            if _sorted(store[relation]) != _sorted(rows):
                failures.append(f"{case['name']}: final {relation} {store[relation]} != {rows}")
    return failures


def run_fixture(path: Path | str, reset_on_checkin: bool | None = None) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    pool = fixture["pool"]
    reset = pool["reset_on_checkin"] if reset_on_checkin is None else reset_on_checkin
    return [f for case in fixture["cases"] for f in run_case(case, fixture["seed"], pool["size"], reset)]


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/uad/tenant-device/organization-and-tenant-model.json"
    problems = check_sql() + run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: SQL matches model; {target} cases behave as declared")
    sys.exit(1 if problems else 0)
