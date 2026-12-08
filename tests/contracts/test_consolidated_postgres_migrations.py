"""Contract tests for consolidated Phase B PostgreSQL 16 migrations.

Verifies static ordering (0000..0012), SET LOCAL ROLE uad_migrator,
FORCE ROW LEVEL SECURITY + tenant_isolation on every user_data table,
zero cross-schema FKs, zero unit keys/columns in catalog tables,
user_data.outbox constraints, failure-injection negative cases, and
live PG skip/run behavior cleanly without network or real secrets.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
CONSOLIDATED_DIR = ROOT / "database" / "migrations" / "consolidated"
VERIFIER_PATH = CONSOLIDATED_DIR / "verify_consolidated.py"


def _load_verifier() -> Any:
    name = "verify_consolidated_phase_b"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()


def _copy_consolidated(tmp_path: Path) -> Path:
    dest = tmp_path / "consolidated"
    shutil.copytree(CONSOLIDATED_DIR, dest)
    return dest


def test_consolidated_migrations_pass_static_verification(capsys: pytest.CaptureFixture[str]) -> None:
    assert v.validate_directory(CONSOLIDATED_DIR) == []
    rc = v.main(["--dir", str(CONSOLIDATED_DIR)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"status": "ok", "mode": "static", "files": 13}


def test_all_13_roles_and_runtime_tables_present() -> None:
    bootstrap = (CONSOLIDATED_DIR / "0000_bootstrap.sql").read_text(encoding="utf-8")
    for role in v.ALL_13_ROLES:
        assert role in bootstrap

    sql_0006 = (CONSOLIDATED_DIR / "0006_expand_runtime_and_outbox.sql").read_text(encoding="utf-8")
    for table in v.RUNTIME_TABLES_0006:
        assert f"CREATE TABLE user_data.{table}" in sql_0006
    assert "catalog_subject_id text NULL" in sql_0006
    assert "catalog_kind text NULL" in sql_0006


@pytest.mark.parametrize(
    "filename",
    [name for name in v.EXPECTED_FILES if name != "0000_bootstrap.sql"],
)
def test_missing_set_local_role_fails(tmp_path: Path, filename: str) -> None:
    dest = _copy_consolidated(tmp_path)
    target = dest / filename
    text = target.read_text(encoding="utf-8").replace("SET LOCAL ROLE uad_migrator;", "-- removed role")
    target.write_text(text, encoding="utf-8")
    problems = v.validate_directory(dest)
    assert any(filename in p and "SET LOCAL ROLE uad_migrator" in p for p in problems), problems


def test_ordering_rejects_missing_and_extra_files(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    (dest / "0011_expand_search_indexes.sql").unlink()
    problems = v.validate_directory(dest)
    assert any("ordering mismatch" in p for p in problems), problems

    dest2 = _copy_consolidated(tmp_path / "extra")
    (dest2 / "0099_unexpected.sql").write_text("SELECT 1;\n", encoding="utf-8")
    problems2 = v.validate_directory(dest2)
    assert any("ordering mismatch" in p for p in problems2), problems2


def test_negative_missing_force_rls_and_policy_on_user_data_table(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    f0006 = dest / "0006_expand_runtime_and_outbox.sql"
    text = f0006.read_text(encoding="utf-8")
    text = text.replace("ALTER TABLE user_data.outbox FORCE ROW LEVEL SECURITY;", "")
    text = text.replace("CREATE POLICY tenant_isolation ON user_data.dead_letters", "CREATE POLICY other ON user_data.dead_letters")
    f0006.write_text(text, encoding="utf-8")

    problems = v.validate_directory(dest)
    assert any("user_data.outbox lacks FORCE ROW LEVEL SECURITY" in p for p in problems), problems
    assert any("user_data.dead_letters lacks tenant_isolation policy" in p for p in problems), problems


def test_negative_cross_schema_and_unqualified_user_data_fks(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    f0006 = dest / "0006_expand_runtime_and_outbox.sql"
    text = f0006.read_text(encoding="utf-8").replace(
        "PRIMARY KEY (tenant_id, principal_id)",
        "PRIMARY KEY (tenant_id, principal_id),\n    FOREIGN KEY (principal_id) REFERENCES hardware_catalog.products (product_id)",
    )
    f0006.write_text(text, encoding="utf-8")
    problems = v.validate_directory(dest)
    assert any("cross-schema FK user_data.user_profiles -> hardware_catalog.products" in p for p in problems), problems

    dest2 = _copy_consolidated(tmp_path / "unqualified")
    f0005 = dest2 / "0005_expand_raw_and_retention.sql"
    f0005.write_text(
        f0005.read_text(encoding="utf-8").replace(
            "FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)",
            "FOREIGN KEY (device_id) REFERENCES user_data.devices (device_id)",
        ),
        encoding="utf-8",
    )
    problems2 = v.validate_directory(dest2)
    assert any("missing tenant_id on both sides" in p or "missing device_id/tenant_id FK" in p for p in problems2), problems2


def test_negative_catalog_unit_column_and_forbidden_grants(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    f0003 = dest / "0003_expand_hardware_catalog.sql"
    f0003.write_text(
        f0003.read_text(encoding="utf-8").replace(
            "name text NOT NULL UNIQUE CHECK (length(name) >= 1),",
            "name text NOT NULL UNIQUE CHECK (length(name) >= 1),\n    serial_number text NULL,",
        ),
        encoding="utf-8",
    )
    problems = v.validate_directory(dest)
    assert any("forbidden unit column hardware_catalog.vendors.serial_number" in p for p in problems), problems

    dest2 = _copy_consolidated(tmp_path / "grants")
    f0001 = dest2 / "0001_expand_core_storage.sql"
    f0001.write_text(
        f0001.read_text(encoding="utf-8") + "\nGRANT SELECT ON user_data.observations TO uad_catalog_reader;\n",
        encoding="utf-8",
    )
    problems2 = v.validate_directory(dest2)
    assert any("catalog role granted user_data access" in p for p in problems2), problems2


def test_negative_outbox_constraints_and_enumeration_drift(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    f0006 = dest / "0006_expand_runtime_and_outbox.sql"
    f0006.write_text(
        f0006.read_text(encoding="utf-8").replace(
            "kind text NOT NULL CHECK (kind = 'observation')",
            "kind text NOT NULL",
        ),
        encoding="utf-8",
    )
    problems = v.validate_directory(dest)
    assert any("user_data.outbox missing kind = 'observation'" in p for p in problems), problems

    dest2 = _copy_consolidated(tmp_path / "enum_drift")
    reg = dest2 / "enumerations.json"
    data = json.loads(reg.read_text(encoding="utf-8"))
    data["enumerations"]["user_data.observations.quality_state"]["unknown"] = "missing_token"
    reg.write_text(json.dumps(data), encoding="utf-8")
    problems2 = v.validate_directory(dest2)
    assert any("lacks unknown token" in p for p in problems2), problems2


def test_negative_intermediate_drop_index_and_enum_type(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    f0010 = dest / "0010_expand_access_and_covering_indexes.sql"
    f0010.write_text(
        "DROP INDEX IF EXISTS user_data.observation_history_device_order_idx;\n"
        + f0010.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    problems = v.validate_directory(dest)
    assert any("without DROP INDEX" in p for p in problems), problems

    dest2 = _copy_consolidated(tmp_path / "pg_enum")
    f0002 = dest2 / "0002_expand_user_data_tables.sql"
    f0002.write_text(
        f0002.read_text(encoding="utf-8") + "\nCREATE TYPE user_data.bad_enum AS ENUM ('a', 'b');\n",
        encoding="utf-8",
    )
    problems2 = v.validate_directory(dest2)
    assert any("ENUM type" in p for p in problems2), problems2


def test_live_mode_missing_env_returns_exit_2(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    rc = v.main(["--dir", str(CONSOLIDATED_DIR), "--live"])
    assert rc == 2
    assert "UAD_TEST_PG_DSN" in capsys.readouterr().err


def test_live_mode_mocked_executes_0000_to_0012_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("UAD_TEST_PG_DSN", "postgresql://postgres:throwaway@127.0.0.1:5432/postgres")
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)

    calls: list[tuple[list[str], str]] = []
    probe_states = iter(["42501", "23514", "23505"] * 2)

    def fake_run(cmd: list[str], *, input: str, capture_output: bool, text: bool, timeout: int) -> Any:
        calls.append((cmd, input))
        if "SELECT count(*) FROM pg_class c JOIN pg_namespace n" in input and "NOT c.relispartition" in input:
            stdout = "29\n"
        elif "SELECT count(*) FROM user_data.observation_history" in input:
            stdout = "2\n"
        elif "SELECT count(*) FROM" in input:
            stdout = "0\n"
        elif "\\echo SQLSTATE :SQLSTATE" in input:
            stdout = f"SQLSTATE {next(probe_states)}\n"
        else:
            stdout = ""
        return mock.Mock(returncode=0, stdout=stdout, stderr="")

    with mock.patch.object(v.subprocess, "run", side_effect=fake_run):
        rc = v.main(["--dir", str(CONSOLIDATED_DIR), "--live"])

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ok"
    assert out["mode"] == "live"
    assert out["applied_files"] == 13
    assert out["tables"] == 29
    assert "throwaway" not in json.dumps(out)
    assert calls[0][1].startswith("CREATE DATABASE uad_consolidated_")
    assert calls[-1][1].startswith("DROP DATABASE IF EXISTS uad_consolidated_")
    applied_txs = [c for c in calls if "--single-transaction" in c[0]]
    assert len(applied_txs) == 13
    assert any("SET LOCAL ROLE uad_ingest_writer;" in c[1] for c in calls)


def test_every_security_definer_function_revokes_public() -> None:
    sql_0007 = (CONSOLIDATED_DIR / "0007_expand_history_records.sql").read_text(encoding="utf-8")
    sql_0008 = (CONSOLIDATED_DIR / "0008_expand_partitioned_history.sql").read_text(encoding="utf-8")
    assert "REVOKE ALL ON FUNCTION user_data.check_history_supersession() FROM PUBLIC;" in sql_0007
    assert "REVOKE ALL ON FUNCTION user_data.check_monthly_history_revision() FROM PUBLIC;" in sql_0008


def test_negative_security_definer_without_revoke_fails(tmp_path: Path) -> None:
    dest = _copy_consolidated(tmp_path)
    target = dest / "0007_expand_history_records.sql"
    text = target.read_text(encoding="utf-8").replace(
        "REVOKE ALL ON FUNCTION user_data.check_history_supersession() FROM PUBLIC;", ""
    )
    target.write_text(text, encoding="utf-8")
    problems = v.validate_directory(dest)
    assert any("check_history_supersession" in p and "FROM PUBLIC" in p for p in problems), problems


def test_security_definer_check_sees_tagged_bodies_and_skips_comments() -> None:
    problems: list[str] = []
    v._check_security_definer_revokes(
        "probe.sql",
        "/* SECURITY DEFINER in a block comment */\n"
        "CREATE FUNCTION user_data.f(a integer) RETURNS void LANGUAGE plpgsql SECURITY DEFINER "
        "AS $body$ BEGIN NULL; END $body$;",
        problems,
    )
    assert any("user_data.f(a integer)" in p for p in problems), problems


def test_history_insert_path_runs_as_ingest_writer_with_tenant_rls() -> None:
    """The live insert path sets the ingest role and tenant context before inserting."""
    scripts: list[str] = []
    expected = iter(["42501", "23514", "23505"] * 2)

    def run_raw(sql: str) -> str:
        scripts.append(sql)
        return f"SQLSTATE {next(expected)}\n" if "\\echo SQLSTATE :SQLSTATE" in sql else ""

    db = mock.Mock(run=lambda sql, **_: "2" if "SELECT count(*)" in sql else "", run_raw=run_raw)
    v._verify_history_inserts_as_ingest_writer(db)
    inserts = [s for s in scripts if "INSERT INTO user_data.observation_history" in s and "\\echo" not in s]
    assert len(inserts) == 2, inserts
    for script in inserts:
        assert "SET LOCAL ROLE uad_ingest_writer;" in script
        assert f"SET LOCAL uad.tenant_id = '{v.HISTORY_TENANT}';" in script
    probes = [s for s in scripts if "\\echo SQLSTATE :SQLSTATE" in s]
    assert len(probes) == 6, probes


@pytest.mark.skipif(
    not (os.environ.get("UAD_TEST_PG_DSN") or os.environ.get("UAD_TEST_PG_CONTAINER")),
    reason="live PostgreSQL 16 environment variable not configured",
)
def test_live_postgres_16_consolidated_migrations() -> None:
    summary = v.run_live(
        CONSOLIDATED_DIR,
        container=os.environ.get("UAD_TEST_PG_CONTAINER"),
        dsn=os.environ.get("UAD_TEST_PG_DSN"),
    )
    assert summary["applied_files"] == 13
    assert summary["tables"] >= 29
    assert summary["history_inserts"]["inserted"] == 2
    assert summary["history_inserts"]["rejected"] == 3
