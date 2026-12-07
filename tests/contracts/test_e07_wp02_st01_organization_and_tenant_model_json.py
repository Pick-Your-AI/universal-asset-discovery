"""Offline contract tests for UAD-E07-WP02-T01-ST01 (#539) and parent #496.

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/organization-and-tenant-model.json`` against
the reference row-policy and connection-pool module
(``schemas/user-data/organization-and-tenant-model/tenant_model.py``) and
verifies exact expected outcomes, refusals, SQL/model alignment, and
deterministic fixture digest:

- ``same-logical-and-entity-ids-two-tenants``: two tenants share identical
  ``device_id`` and ``logical_device_id``; each reads, updates, and deletes
  only its own rows while the other tenant's rows remain unchanged.
- ``cross-tenant-write-rejected``: cross-tenant ``insert`` and ``update``
  fail closed with ``RowPolicyViolation`` and leave all rows unchanged.
- ``no-tenant-context-fails-closed``: a connection without tenant context
  reads zero rows and rejects writes with ``RowPolicyViolation``.
- ``transaction-local-context-ends-at-commit``: ``set_local`` exposes rows
  inside the transaction and clears automatically at ``commit``.
- ``pooled-session-reset``: pool ``DISCARD ALL`` on check-in clears unsafe
  session-level ``set_session`` context before the next checkout on the same
  physical connection.
- ``membership-change-keeps-observations``: ending membership in tenant A and
  joining tenant B does not transfer observations; observations remain owned
  by the tenant.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "organization-and-tenant-model.json"
)
SCHEMA_DIR = ROOT / "schemas" / "user-data" / "organization-and-tenant-model"
MODULE_PATH = SCHEMA_DIR / "tenant_model.py"
MODEL_PATH = SCHEMA_DIR / "model.json"
SQL_PATH = SCHEMA_DIR / "organization_and_tenant.sql"
README_PATH = SCHEMA_DIR / "README.md"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "organization-and-tenant-model.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASES: tuple[tuple[str, str], ...] = (
    ("same-logical-and-entity-ids-two-tenants", "isolated"),
    ("cross-tenant-write-rejected", "rejected"),
    ("no-tenant-context-fails-closed", "fail closed"),
    ("transaction-local-context-ends-at-commit", "context cleared"),
    ("pooled-session-reset", "reset on check-in"),
    ("membership-change-keeps-observations", "observations stay in tenant"),
)
EXPECTED_CASE_NAMES: tuple[str, ...] = tuple(name for name, _ in EXPECTED_CASES)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "passkey",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "user_email",
    }
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tm = _load_module("uad_e07_wp02_st01_tenant_model", MODULE_PATH)


def _load_fixture() -> tuple[dict[str, Any], str]:
    raw = FIXTURE_PATH.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def _sorted_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True))


def _walk_keys(obj: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            keys.append(str(key))
            keys.extend(_walk_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def _replay_case_direct(case: dict[str, Any], fixture: dict[str, Any]) -> dict[str, Any]:
    """Independently step-replay a fixture case against tm.Pool / tm.Connection."""
    store: dict[str, list[dict[str, Any]]] = copy.deepcopy(fixture["seed"])
    pool = tm.Pool(store, fixture["pool"]["size"], fixture["pool"]["reset_on_checkin"])
    connections: dict[str, Any] = {}
    step_events: list[dict[str, Any]] = []

    for index, step in enumerate(case["steps"]):
        op = step["op"]
        conn = connections.get(step.get("conn"))

        if op == "checkout":
            connections[step["as"]] = pool.checkout()
            step_events.append({"step": index, "op": op, "status": "ok"})
            continue
        if op == "checkin":
            pool.checkin(conn)
            step_events.append({"step": index, "op": op, "status": "ok"})
            continue
        if op in ("begin", "commit"):
            getattr(conn, op)()
            step_events.append({"step": index, "op": op, "status": "ok"})
            continue
        if op == "set_local":
            conn.set_local(step["tenant"])
            step_events.append({"step": index, "op": op, "status": "ok"})
            continue
        if op == "set_session":
            conn.set_session(step["tenant"])
            step_events.append({"step": index, "op": op, "status": "ok"})
            continue
        if op == "select":
            rows = _sorted_rows(conn.select(step["relation"], step.get("where")))
            assert rows == _sorted_rows(step["expect_rows"]), f"{case['name']} step {index}"
            step_events.append({"step": index, "op": op, "status": "ok", "rows": len(rows)})
            continue

        if "expect_error" in step:
            assert step["expect_error"] == "RowPolicyViolation"
            with pytest.raises(tm.RowPolicyViolation):
                if op == "insert":
                    conn.insert(step["relation"], step["row"])
                elif op == "update":
                    conn.update(step["relation"], step["where"], step["set"])
                elif op == "delete":
                    conn.delete(step["relation"], step["where"])
                else:
                    pytest.fail(f"unsupported op {op}")
            step_events.append({"step": index, "op": op, "status": "refused"})
            continue

        if op == "insert":
            conn.insert(step["relation"], step["row"])
            count = None
        elif op == "update":
            count = conn.update(step["relation"], step["where"], step["set"])
        elif op == "delete":
            count = conn.delete(step["relation"], step["where"])
        else:
            pytest.fail(f"unknown op {op}")

        if "expect_count" in step:
            assert count == step["expect_count"], f"{case['name']} step {index}"
        step_events.append({"step": index, "op": op, "status": "ok", "count": count})

    for relation, expected_rows in case.get("expect_final", {}).items():
        assert _sorted_rows(store[relation]) == _sorted_rows(expected_rows), (
            f"{case['name']} final {relation} mismatch"
        )

    return {
        "name": case["name"],
        "disposition": case["disposition"],
        "store": store,
        "connections": connections,
        "step_events": step_events,
    }


def test_fixture_exists_digest_is_deterministic_and_cases_complete() -> None:
    assert FIXTURE_PATH.is_file()
    fixture, digest_a = _load_fixture()
    _, digest_b = _load_fixture()
    assert re.fullmatch(r"[0-9a-f]{64}", digest_a)
    assert digest_a == digest_b

    names = [(case["name"], case["disposition"]) for case in fixture["cases"]]
    assert len(names) == len({name for name, _ in names}), "duplicate case name in fixture"
    assert tuple(names) == EXPECTED_CASES

    for case in fixture["cases"]:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and len(case["steps"]) > 0


def test_fixture_metadata_synthetic_seed_and_secret_hygiene() -> None:
    fixture, _ = _load_fixture()
    model = tm.load_model()

    assert fixture["contract"] == "uad.organization-and-tenant-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert "seed" in fixture["input_contract"] and "steps" in fixture["input_contract"]
    assert set(fixture["output_shape"]) == {"select", "insert/update/delete", "expect_final"}
    assert fixture["pool"] == {"size": 1, "reset_on_checkin": True}

    seed = fixture["seed"]
    assert set(seed) == set(model["relations"])
    for relation, rows in seed.items():
        assert len(rows) >= 1, f"empty seed relation {relation}"
        for row in rows:
            assert UUID_RE.match(row["tenant_id"]), f"invalid tenant_id in {relation}: {row}"

    devices = seed["device"]
    assert len(devices) == 2
    assert len({d["tenant_id"] for d in devices}) == 2
    assert len({d["device_id"] for d in devices}) == 1
    assert len({d["logical_device_id"] for d in devices}) == 1

    observations = seed["observation"]
    assert len(observations) == 3
    assert len({o["tenant_id"] for o in observations}) == 2
    assert {o["device_id"] for o in observations} == {devices[0]["device_id"]}

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "Synthetic" in raw_text
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, f"forbidden pattern matched: {pattern.pattern}"

    all_keys = {k.lower() for k in _walk_keys(fixture)}
    assert all_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"forbidden credential/telemetry keys present: {all_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_offline_stdlib_module_and_no_init_in_protected_dirs() -> None:
    assert "uad_e07_wp02_st01_tenant_model" in sys.modules
    for rel_dir in (
        "tests/contracts",
        "docs",
        "schemas",
        "collectors",
        "apps",
        "tests/integration",
    ):
        assert not (ROOT / rel_dir / "__init__.py").exists(), f"unexpected __init__.py in {rel_dir}"

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS)


def test_sql_ddl_and_model_contract_alignment() -> None:
    model = tm.load_model()
    sql = SQL_PATH.read_text(encoding="utf-8")
    assert tm.check_sql(model, sql) == []
    assert model["schema"] == "user_data"
    assert model["tenant_setting"] == "uad.tenant_id"

    for name, rel in model["relations"].items():
        assert rel["primary_key"][0] == "tenant_id", name
        assert rel["owner_service"] in rel["writers"], name
        for fk in rel["foreign_keys"]:
            assert fk["columns"][0] == "tenant_id"
            assert fk["ref_columns"][0] == "tenant_id"

    drifts = {
        "missing_enable_rls": sql.replace("ALTER TABLE tenant ENABLE ROW LEVEL SECURITY;\n", ""),
        "missing_force_rls": sql.replace("ALTER TABLE device FORCE ROW LEVEL SECURITY;\n", ""),
        "missing_nullif": sql.replace(
            "ON observation\n    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)",
            "ON observation\n    USING (tenant_id = current_setting('uad.tenant_id')::uuid)",
        ),
        "untenanted_fk": sql.replace(
            "FOREIGN KEY (tenant_id, device_id) REFERENCES device (tenant_id, device_id)",
            "FOREIGN KEY (device_id) REFERENCES device (device_id)",
        ),
    }
    for label, mutated_sql in drifts.items():
        assert mutated_sql != sql, label
        assert tm.check_sql(model, mutated_sql), f"drift not detected: {label}"


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_planned_fixture_case_replay(case_name: str) -> None:
    fixture, _ = _load_fixture()
    case = next(c for c in fixture["cases"] if c["name"] == case_name)

    assert tm.run_case(
        case,
        fixture["seed"],
        fixture["pool"]["size"],
        fixture["pool"]["reset_on_checkin"],
    ) == []

    result = _replay_case_direct(case, fixture)
    store = result["store"]
    tenant_a = fixture["seed"]["tenant"][0]["tenant_id"]
    tenant_b = fixture["seed"]["tenant"][1]["tenant_id"]

    if case_name == "same-logical-and-entity-ids-two-tenants":
        by_tenant = {row["tenant_id"]: row for row in store["device"]}
        assert by_tenant[tenant_a]["logical_device_id"] == "asset-0001-renamed"
        assert by_tenant[tenant_b]["logical_device_id"] == "asset-0001"
        assert [row["tenant_id"] for row in store["observation"]] == [tenant_b]

    elif case_name == "cross-tenant-write-rejected":
        refused_steps = [e for e in result["step_events"] if e["status"] == "refused"]
        assert [(e["op"], e["status"]) for e in refused_steps] == [
            ("insert", "refused"),
            ("update", "refused"),
        ]
        assert store == fixture["seed"]

    elif case_name == "no-tenant-context-fails-closed":
        assert [e for e in result["step_events"] if e["status"] == "refused"][0]["op"] == "insert"
        assert store == fixture["seed"]

    elif case_name == "transaction-local-context-ends-at-commit":
        select_counts = [e["rows"] for e in result["step_events"] if e["op"] == "select"]
        assert select_counts == [1, 0]
        conn = result["connections"]["c"]
        assert conn.local_tenant is None
        assert conn.tenant() is None

    elif case_name == "pooled-session-reset":
        conns = result["connections"]
        assert conns["request1"] is conns["request2"]
        assert conns["request2"].session_tenant is None
        assert [e["status"] for e in result["step_events"] if e["op"] == "insert"] == ["refused"]
        assert store == fixture["seed"]

    elif case_name == "membership-change-keeps-observations":
        obs_by_tenant = {
            t: [row for row in store["observation"] if row["tenant_id"] == t]
            for t in (tenant_a, tenant_b)
        }
        assert len(obs_by_tenant[tenant_a]) == 2
        assert len(obs_by_tenant[tenant_b]) == 1
        memberships = {row["tenant_id"]: row for row in store["tenant_membership"]}
        assert memberships[tenant_a]["effective_to"] == "2026-02-01T00:00:00Z"
        assert memberships[tenant_b]["effective_to"] is None


def test_edge_cases_and_negative_controls() -> None:
    fixture, _ = _load_fixture()
    seed = fixture["seed"]
    tenant_a = seed["tenant"][0]["tenant_id"]
    tenant_b = seed["tenant"][1]["tenant_id"]
    shared_device_id = seed["device"][0]["device_id"]
    tenant_a_obs_id = seed["observation"][0]["observation_id"]

    # 1. Pool without reset_on_checkin leaks session context and must fail the fixture case.
    reset_case = next(c for c in fixture["cases"] if c["name"] == "pooled-session-reset")
    leaked_failures = tm.run_case(reset_case, seed, fixture["pool"]["size"], False)
    assert leaked_failures

    # 2. SET LOCAL outside a transaction raises RuntimeError and sets no tenant context.
    store = copy.deepcopy(seed)
    pool = tm.Pool(store, size=1, reset_on_checkin=True)
    conn = pool.checkout()
    with pytest.raises(RuntimeError, match="SET LOCAL outside a transaction"):
        conn.set_local(tenant_a)
    assert conn.local_tenant is None
    assert conn.tenant() is None

    # 3. Uncommitted transaction + local/session context is still cleared on checkin.
    conn.begin()
    conn.set_local(tenant_a)
    conn.set_session(tenant_a)
    pool.checkin(conn)
    reused = pool.checkout()
    assert reused is conn
    assert not reused.in_transaction
    assert reused.local_tenant is None
    assert reused.session_tenant is None
    assert reused.select("device") == []

    # 4. Cross-tenant update/delete and no-context update/delete affect 0 rows; clearing tenant_id raises.
    assert reused.update("device", {"device_id": shared_device_id}, {"logical_device_id": "x"}) == 0
    assert reused.delete("observation", {"device_id": shared_device_id}) == 0

    reused.begin()
    reused.set_local(tenant_b)
    assert reused.select("tenant_organization") == []
    assert reused.update("observation", {"observation_id": tenant_a_obs_id}, {"device_id": "00000000-0000-4000-8000-000000000000"}) == 0
    assert reused.delete("observation", {"observation_id": tenant_a_obs_id}) == 0
    for bad_tenant in ("", None):
        with pytest.raises(tm.RowPolicyViolation):
            reused.update("device", {"device_id": shared_device_id}, {"tenant_id": bad_tenant})
    reused.commit()
    pool.checkin(reused)
    assert store == seed

    # 5. Tenant-blind _visible implementation fails isolation case.
    isolated_case = next(
        c for c in fixture["cases"] if c["name"] == "same-logical-and-entity-ids-two-tenants"
    )
    original_visible = tm.Connection._visible
    tm.Connection._visible = lambda self, relation, where: [
        r for r in self.store[relation] if all(r.get(k) == v for k, v in where.items())
    ]
    try:
        blind_failures = tm.run_case(
            isolated_case, seed, fixture["pool"]["size"], fixture["pool"]["reset_on_checkin"]
        )
    finally:
        tm.Connection._visible = original_visible
    assert blind_failures


def test_full_fixture_replay_ledger_and_docs_alignment() -> None:
    fixture, digest = _load_fixture()
    problems_first = tm.run_fixture(FIXTURE_PATH)
    problems_second = tm.run_fixture(FIXTURE_PATH)
    assert problems_first == []
    assert problems_second == []

    ledger = [
        {
            "case_id": case["name"],
            "disposition": case["disposition"],
            "state": "refused"
            if any("expect_error" in step for step in case["steps"])
            else "pass",
        }
        for case in fixture["cases"]
    ]
    assert len(digest) == 64
    assert [(item["case_id"], item["disposition"]) for item in ledger] == list(EXPECTED_CASES)
    assert {item["state"] for item in ledger} == {"pass", "refused"}

    readme_text = README_PATH.read_text(encoding="utf-8")
    planning_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    three_collections_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections_text
    assert "user_data" in readme_text
    for case_name, _ in EXPECTED_CASES:
        assert case_name in readme_text
        assert case_name in planning_text
