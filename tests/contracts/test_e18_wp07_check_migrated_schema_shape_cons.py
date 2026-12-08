"""Offline contract suite for UAD-E18-WP07-T01 (#1349): migrated schema shape, constraints, and ownership boundaries.

Exercises all three PostgreSQL schema contracts (``user_data``, ``hardware_catalog``,
``software_catalog``) against disposable DB migrations and repository DDL artifacts
independently of application logic.

Work-item deliverable mapping:
    ``tests/schema/test_schema_contract.py`` ->
    ``tests/contracts/test_e18_wp07_check_migrated_schema_shape_cons.py``
    (unique ``e18_wp07_`` basename prevents full-repo pytest filename collisions
    while integrating with ``scripts/test-all --suite contracts``).

Python 3.12+ standard library + pytest only, 100% offline by default, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import unittest.mock
import urllib.request
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER_PATH = ROOT / "tests" / "contracts" / "e18_wp07_check_migrated_schema_shape_cons.py"
FIXTURES_PATH = ROOT / "tests" / "fixtures" / "uad" / "e18" / "wp07" / "schema-contract-fixtures.json"
HW_MODEL_PATH = ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model" / "contract.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


c = _load_module("e18_wp07_check_migrated_schema_shape_cons", HELPER_PATH)
FIXTURES: dict[str, Any] = c.load_fixtures(FIXTURES_PATH)
HW_MODEL: dict[str, Any] = json.loads(HW_MODEL_PATH.read_text(encoding="utf-8"))
STACK_SQLS: list[str] = [p.read_text(encoding="utf-8") for p in c.DEPLOYABLE_STACK_PATHS]
NEGATIVE_CONTROLS: list[dict[str, Any]] = FIXTURES["negative_controls"]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
        ),
    ):
        yield


# ---------------------------------------------------------------------------
# 1. Repo layout, deliverable hygiene, and fixture invariants
# ---------------------------------------------------------------------------


def test_deliverables_layout_synthetic_hygiene_and_no_init_files() -> None:
    assert HELPER_PATH.is_file()
    assert FIXTURES_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert not (ROOT / "db").exists()

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "e18" / "wp07",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if no_init_dir.exists():
            assert not (no_init_dir / "__init__.py").exists(), no_init_dir

    assert FIXTURES["work_item"] == "UAD-E18-WP07-T01"
    assert FIXTURES["issue"] == 1349
    assert FIXTURES["synthetic"] is True
    assert FIXTURES["synthetic_only"] is True
    assert FIXTURES["contains_real_pii_or_serials"] is False
    assert FIXTURES["operational_approval_granted"] is False
    assert FIXTURES["passive_discovery_only"] is True
    assert FIXTURES["compute_opt_in_granted"] is False

    # Align forbidden hardware catalog columns and substrings with #239 model contract
    assert FIXTURES["forbidden_catalog_columns"] == HW_MODEL["forbidden_fields"]
    assert FIXTURES["forbidden_catalog_substrings"] == HW_MODEL["forbidden_substrings"]

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in c.THREE_SCHEMAS:
        assert schema in three_collections


# ---------------------------------------------------------------------------
# 2. Full-stack PostgreSQL DDL introspection and existing repo verifiers
# ---------------------------------------------------------------------------


def test_full_deployable_stack_passes_schema_shape_constraints_and_boundaries() -> None:
    report = c.run_full_contract_audit(STACK_SQLS, FIXTURES)
    assert report["passed"] is True, report["violations"]
    assert report["violation_count"] == 0
    assert report["schemas"] == sorted(c.THREE_SCHEMAS)
    assert report["table_count"] == 28  # 12 user_data + 7 hardware_catalog + 9 software_catalog
    assert set(FIXTURES["roles"]) <= set(report["roles"])

    # Documented open item from e14-06 section 8: software_catalog_tables.sql omits SET LOCAL ROLE uad_migrator
    assert any(note.startswith("software_catalog.") for note in report["ownership_notes"])
    # Every user_data and hardware_catalog table is explicitly created under SET LOCAL ROLE uad_migrator
    non_sw_notes = [n for n in report["ownership_notes"] if not n.startswith("software_catalog.")]
    assert non_sw_notes == [], non_sw_notes


def test_migration_0001_and_repo_static_verifiers_align() -> None:
    vp = _load_module("verify_postgres_e18_wp07", ROOT / "database" / "verify_postgres.py")
    assert vp.check_sql(c.MIGRATION_0001_PATH.read_text(encoding="utf-8"), c.MIGRATION_0001_ROLLBACK_PATH.read_text(encoding="utf-8")) == []

    vs = _load_module("verify_storage_e18_wp07", ROOT / "database" / "architecture" / "storage" / "verify_storage.py")
    assert vs.check_sql(vs.FORWARD.read_text(encoding="utf-8"), vs.ROLLBACK.read_text(encoding="utf-8")) == []
    assert vs.check_matrix(vs.FORWARD.read_text(encoding="utf-8"), vs.load_matrix()) == []

    vud = _load_module("verify_user_data_e18_wp07", ROOT / "database" / "user_data" / "tables" / "verify_user_data_tables.py")
    assert vud.check_sql(vud.FORWARD.read_text(encoding="utf-8"), vud.ROLLBACK.read_text(encoding="utf-8")) == []

    vhw = _load_module("verify_hw_e18_wp07", ROOT / "database" / "hardware_catalog" / "tables" / "verify_hardware_catalog_tables.py")
    assert vhw.check_sql(vhw.FORWARD.read_text(encoding="utf-8"), vhw.ROLLBACK.read_text(encoding="utf-8"), vhw.load_model()) == []

    vsw = _load_module("verify_sw_e18_wp07", ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.py")
    assert vsw.static_checks(vsw.load_sql(), vsw.load_rollback()) == []

    vinv = _load_module("verify_inv_e18_wp07", ROOT / "database" / "constraints" / "invariants" / "verify_db_invariants.py")
    assert vinv.check_sql(vinv.FORWARD.read_text(encoding="utf-8"), vinv.ROLLBACK.read_text(encoding="utf-8")) == []
    assert vinv.check_registry(vinv.load(vinv.REGISTRY), vinv.stack_enumerations()) == []


# ---------------------------------------------------------------------------
# 3. Typed IDs, times, non-nullability, composite uniqueness, and tenant FKs
# ---------------------------------------------------------------------------


def test_typed_ids_times_and_nullable_boundaries() -> None:
    catalog = c.introspect_ddl_bundle(STACK_SQLS)
    ud = FIXTURES["user_data_contract"]

    assert (
        c.check_typed_ids_and_times(
            catalog,
            uuid_columns=ud["uuid_columns"],
            time_columns=ud["time_columns"],
            non_nullable_columns=ud["non_nullable_columns"],
            explicit_nullable_columns=ud["explicit_nullable_columns"],
        )
        == []
    )

    # Boundary: observational timestamps in history/variables/installations stay nullable (never fabricated),
    # whereas raw_envelopes/observations observed_at and all ingested_at are strictly NOT NULL.
    assert catalog.tables["user_data.raw_envelopes"].columns["observed_at"].nullable is False
    assert catalog.tables["user_data.observations"].columns["observed_at"].nullable is False
    assert catalog.tables["user_data.device_variables"].columns["observed_at"].nullable is True
    assert catalog.tables["user_data.software_installations"].columns["observed_at"].nullable is True
    assert catalog.tables["user_data.observation_history"].columns["observed_at"].nullable is True

    # Boundary: invariants.sql enforces finite dates/times across all three schemas and bounds ingested_at only.
    inv_sql = c.strip_sql_comments((ROOT / "database" / "constraints" / "invariants" / "invariants.sql").read_text(encoding="utf-8"))
    assert "isfinite(%I)" in inv_sql
    assert "NEW.ingested_at < timestamptz '2020-01-01T00:00:00Z'" in inv_sql
    assert "NEW.ingested_at > now() + interval '5 minutes'" in inv_sql
    assert not re.search(r"observed_at\s*[<>]", inv_sql)


def test_composite_uniqueness_tenant_fks_and_zero_cross_schema_fks() -> None:
    catalog = c.introspect_ddl_bundle(STACK_SQLS)
    ud = FIXTURES["user_data_contract"]

    assert c.check_composite_uniqueness_and_tenant_fks(catalog, ud["composite_uniques"]) == []

    # Verify partial unique index for unknown hardware revision (at most one unresolved per product)
    rev_table = catalog.tables["hardware_catalog.revisions"]
    assert ("product_id",) in rev_table.unique_indexes
    # Verify case-insensitive alias uniqueness per vendor and single spec per subject
    assert len(catalog.tables["hardware_catalog.aliases"].unique_indexes) == 1
    assert len(catalog.tables["hardware_catalog.specifications"].unique_indexes) == 1

    # Verify every user_data table with FKs carries tenant_id on both sides and zero FKs cross schemas
    fk_count = sum(len(t.foreign_keys) for t in catalog.tables.values())
    assert fk_count >= 18
    for fq_table, tdef in catalog.tables.items():
        for fk in tdef.foreign_keys:
            assert fk.dst_table.split(".", 1)[0] == tdef.schema, fq_table
            if tdef.schema == "user_data":
                assert "tenant_id" in fk.src_columns and "tenant_id" in fk.dst_columns, fk


# ---------------------------------------------------------------------------
# 4. Catalog column allowlists, unit-data prohibition, and ownership/RLS
# ---------------------------------------------------------------------------


def test_catalog_allowlists_unit_data_checks_and_extended_catalog_updates() -> None:
    catalog = c.introspect_ddl_bundle(STACK_SQLS)
    assert (
        c.check_catalog_allowlists_and_no_unit_ids(
            catalog,
            allowlists=FIXTURES["catalog_column_allowlists"],
            forbidden_cols=FIXTURES["forbidden_catalog_columns"],
            forbidden_substrings=FIXTURES["forbidden_catalog_substrings"],
        )
        == []
    )

    # Catalog JSON payload check accepts clean product specs and rejects unit keys at any depth
    clean_specs = {"logical_processors": 8, "architecture": "x86_64", "synthetic": True}
    assert c.check_catalog_json_no_unit_keys(clean_specs, FIXTURES["forbidden_catalog_json_keys"]) == []

    # Extended stack check: database/catalog/updates/catalog_updates.sql must also have 0 unit columns and 0 cross FKs
    updates_sql = (ROOT / "database" / "catalog" / "updates" / "catalog_updates.sql").read_text(encoding="utf-8")
    extended_catalog = c.introspect_ddl_bundle([*STACK_SQLS, updates_sql])
    forbidden_set = set(FIXTURES["forbidden_catalog_columns"])
    for fq_table, tdef in extended_catalog.tables.items():
        if tdef.schema in ("hardware_catalog", "software_catalog"):
            for col in tdef.columns:
                assert col not in forbidden_set, (fq_table, col)
                assert "serial" not in col.lower(), (fq_table, col)
            for fk in tdef.foreign_keys:
                assert fk.dst_table.split(".", 1)[0] == tdef.schema


def test_ownership_rls_append_only_and_grant_isolation() -> None:
    catalog = c.introspect_ddl_bundle(STACK_SQLS)
    assert (
        c.check_ownership_rls_and_grants(
            catalog,
            expected_owner=FIXTURES["schema_owner"],
            expected_bypassrls=tuple(FIXTURES["bypassrls_roles"]),
        )
        == []
    )

    # All 12 user_data tables have RLS enabled, forced, and tenant_isolation policy
    user_tables = [t for t in catalog.tables.values() if t.schema == "user_data"]
    assert len(user_tables) == 12
    for tdef in user_tables:
        assert tdef.rls_enabled is True, tdef.fq_name
        assert tdef.rls_forced is True, tdef.fq_name
        assert "tenant_isolation" in tdef.policy_names, tdef.fq_name

    # Append-only history tables carry BEFORE UPDATE OR DELETE + BEFORE TRUNCATE triggers
    for fq_table in FIXTURES["user_data_contract"]["append_only_tables"]:
        assert catalog.tables[fq_table].triggers, f"{fq_table} missing append-only trigger"


def test_rollback_stack_covers_every_created_table_and_object() -> None:
    rollback_combined = "\n".join(p.read_text(encoding="utf-8") for p in c.DEPLOYABLE_ROLLBACK_PATHS)
    catalog = c.introspect_ddl_bundle(STACK_SQLS)
    for fq_table, tdef in catalog.tables.items():
        if fq_table in (
            "user_data.tenants",
            "user_data.devices",
            "user_data.raw_envelopes",
            "user_data.observations",
            "hardware_catalog.hardware_products",
            "software_catalog.software_releases",
        ):
            # Dropped via DROP SCHEMA ... CASCADE in storage_rollback.sql
            assert f"DROP SCHEMA IF EXISTS {tdef.schema} CASCADE;" in rollback_combined
        else:
            assert f"DROP TABLE IF EXISTS {fq_table}" in rollback_combined, fq_table


# ---------------------------------------------------------------------------
# 5. Disposable SQLite clean rebuild vs. prior-version upgrade introspection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("contract_key", ["synthetic_releases", "checks_releases"])
def test_clean_rebuild_vs_prior_version_upgrade_introspection_and_diff(contract_key: str) -> None:
    spec = FIXTURES["migration_upgrade_contracts"][contract_key]
    releases_dir = ROOT / spec["releases_dir"]
    seed_sql = (ROOT / spec["seed_sql"]).read_text(encoding="utf-8") if "seed_sql" in spec else None

    if seed_sql is None and "n_minus_1_snapshot" in spec:
        snap = json.loads((ROOT / spec["n_minus_1_snapshot"]).read_text(encoding="utf-8"))
        # Build deterministic synthetic SQL inserts from n_minus_1_snapshot.json
        inserts: list[str] = []
        for t in snap["tenants"]:
            inserts.append(f"INSERT INTO user_data.tenants (tenant_id) VALUES ('{t['tenant_id']}');")
        for d in snap["devices"]:
            inserts.append(
                f"INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{d['device_id']}', '{d['tenant_id']}');"
            )
            inserts.append(
                f"INSERT INTO user_data.device_labels (device_id, tenant_id, label) "
                f"VALUES ('{d['device_id']}', '{d['tenant_id']}', '{d['label']}');"
            )
        seed_sql = "\n".join(inserts)

    result = c.run_disposable_sqlite_migration_and_diff(releases_dir, seed_sql_text=seed_sql)
    expected = spec["expected_upgrade_diff"]

    # Clean rebuild vs. upgraded schema has zero unexplained differences
    assert result["diff"]["matched"] is True, result["diff"]
    assert result["diff"]["unexplained"] == []

    # Added archive table is explicitly explained
    added = [d["target"] for d in result["diff"]["differences"] if d["kind"] == "added_table_on_upgrade"]
    assert added == expected["added_tables_on_upgrade"]

    # Final device_labels shape matches clean target: label removed, display_name NOT NULL, rows preserved
    final_cols = result["upgraded_final"]["user_data.device_labels"]["columns"]
    assert list(final_cols) == expected["final_device_labels_columns"]
    assert final_cols["display_name"]["nullable"] is False
    assert "label" not in final_cols
    assert result["upgraded_final"]["user_data.device_labels"]["row_count"] == expected["expected_row_count"]
    assert result["upgraded_final"]["user_data.archive_0003_device_labels_label"]["row_count"] == expected["expected_row_count"]

    # Rollback from 0003 -> 0002 restores legacy label column and keeps row count intact
    rolled_cols = result["rolled_back"]["user_data.device_labels"]["columns"]
    assert "label" in rolled_cols
    assert rolled_cols["label"]["nullable"] is False
    assert result["rolled_back"]["user_data.device_labels"]["row_count"] == expected["expected_row_count"]


# ---------------------------------------------------------------------------
# 6. Negative controls (every schema, constraint, boundary, and diff failure)
# ---------------------------------------------------------------------------


def _apply_sql_mutation(control: dict[str, Any]) -> list[str]:
    if "synthetic_sql_override" in control:
        return [*STACK_SQLS, control["synthetic_sql_override"]]
    mut = control["mutation"]
    if mut["kind"] == "sql_append":
        return [*STACK_SQLS, mut["sql"]]
    if mut["kind"] == "sql_replace":
        target = ROOT / mut["target_file"]
        idx = c.DEPLOYABLE_STACK_PATHS.index(target)
        mutated_texts = list(STACK_SQLS)
        assert mutated_texts[idx].count(mut["old"]) == 1, f"anchor not unique for {control['id']}"
        mutated_texts[idx] = mutated_texts[idx].replace(mut["old"], mut["new"])
        return mutated_texts
    raise AssertionError(f"unsupported mutation kind: {mut['kind']}")


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS,
    ids=[nc["id"] for nc in NEGATIVE_CONTROLS],
)
def test_negative_controls_fail_closed_with_expected_code(control: dict[str, Any]) -> None:
    expected_code = control["expected_code"]

    if control["id"] == "NC-SCHEMA-12-CATALOG-JSON-UNIT-KEY":
        violations = c.check_catalog_json_no_unit_keys(
            control["payload"], FIXTURES["forbidden_catalog_json_keys"]
        )
        assert any(v.code == expected_code for v in violations), violations
        return

    if control["id"] == "NC-SCHEMA-13-UNEXPLAINED-UPGRADE-DIFF":
        clean_snap = {
            "user_data.device_labels": {
                "columns": {
                    "device_id": {"type": "text", "nullable": False, "pk": True},
                    "tenant_id": {"type": "text", "nullable": False, "pk": False},
                    "display_name": {"type": "text", "nullable": False, "pk": False},
                }
            }
        }
        drifted_snap = copy.deepcopy(clean_snap)
        drifted_snap["user_data.device_labels"]["columns"]["unexpected_drift"] = {
            "type": "text",
            "nullable": True,
            "pk": False,
        }
        diff = c.diff_schema_snapshots(clean_snap, drifted_snap)
        assert diff["matched"] is False
        assert any(item["kind"] == "unexpected_added_column_on_upgrade" for item in diff["unexplained"])
        return

    mutated_sqls = _apply_sql_mutation(control)
    report = c.run_full_contract_audit(mutated_sqls, FIXTURES)
    assert report["passed"] is False, f"{control['id']} unexpectedly passed"
    codes = {v["code"] for v in report["violations"]}
    assert expected_code in codes, f"{control['id']}: expected {expected_code}, got {codes}"


# ---------------------------------------------------------------------------
# 7. Unsupported inputs, credential redaction, and offline live-PG guard
# ---------------------------------------------------------------------------


def test_unsupported_inputs_recorded_explicitly_and_never_marked_pass() -> None:
    assert c.evaluate_unsupported_inputs(FIXTURES["unsupported_inputs"]) == []

    bad_records = copy.deepcopy(FIXTURES["unsupported_inputs"])
    bad_records[0]["status"] = "pass"
    bad_records[1]["reason"] = ""
    bad_records[2]["next_action"] = "   "
    violations = c.evaluate_unsupported_inputs(bad_records)
    codes = {v.code for v in violations}
    assert codes == {
        "UNSUPPORTED_MARKED_AS_PASS",
        "UNSUPPORTED_MISSING_REASON",
        "UNSUPPORTED_MISSING_NEXT_ACTION",
    }

    with pytest.raises(ValueError, match="UNSUPPORTED_SQL_DIALECT"):
        c.validate_sql_dialect("mysql_8_0")
    c.validate_sql_dialect("postgresql-16+")


def test_offline_live_pg_guard_and_connection_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert c.admin_from_env() is None

    report = c.run_full_contract_audit(STACK_SQLS, FIXTURES)
    assert report["live_postgres"]["status"] == "not_run"

    monkeypatch.setenv("UAD_TEST_PG_DSN", "postgresql://synthetic_user:example_pw@127.0.0.1:5432/uad")
    env_cfg = c.admin_from_env()
    assert env_cfg == {"mode": "dsn", "target": "<redacted-dsn>"}

    redacted = c.redact_connection_strings("Error connecting to postgresql://user:example_pw@localhost:5432/uad")
    assert "example_pw" not in redacted
    assert "<redacted-connection-string>" in redacted


@pytest.mark.skipif(
    c.admin_from_env() is None,
    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN",
)
def test_live_postgresql_schema_introspection() -> None:
    vinv = _load_module("verify_inv_live_e18_wp07", ROOT / "database" / "constraints" / "invariants" / "verify_db_invariants.py")
    admin = vinv.base.admin_from_env()
    assert admin is not None
    vinv.run_live(admin)
