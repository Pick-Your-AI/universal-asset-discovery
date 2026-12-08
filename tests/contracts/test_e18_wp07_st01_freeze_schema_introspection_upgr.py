"""Offline ST01 contract tests for freezing schema introspection and upgrade diff (UAD-E18-WP07-T01-ST01, #1371).

Exercises the parent T01 schema shape & migration introspection checker
(`tests/contracts/e18_wp07_check_migrated_schema_shape_cons.py`) and fixture
catalog (`tests/fixtures/uad/e18/wp07/schema-contract-fixtures.json`) against
the ST01 frozen contract fixture in
`tests/fixtures/quality/e18-wp07-st01/freeze_schema_introspection_upgr.json`:
  - Binds expected schemas, table/column shapes, NOT NULL/PK constraints, and
    removed fields (`user_data.device_labels.label` at contract version 0003)
    to each migration version (`0001`, `0002`, `0003`) across both
    `synthetic_releases` and `checks_releases`.
  - Freezes the canonical sorted JSON SHA-256 of the full 28-table PostgreSQL
    deployable DDL stack (`user_data`, `hardware_catalog`, `software_catalog`)
    and of every per-version SQLite introspection snapshot.
  - Compares introspection output after clean rebuild vs. seeded prior-version
    upgrade, ensuring zero unexplained diffs and explicit explanation of
    `user_data.archive_0003_device_labels_label` plus rollback restoration.
  - Uses injected frozen UTC clocks (`2026-01-15T12:00:00Z`), fixed integer PRNG
    seeds (`137101`), logical tick counters, canonical sorted JSON, and mocked
    `socket`/`subprocess` spies (never `time.sleep()` or wall-clock checks).
  - Binds security-relevant definitions, not just their presence: RLS policy
    predicates (`qual`/`with_check`), CHECK constraint text, and table grants.
  - Enforces fail-closed negative controls for schema drift, unbound version
    changes, premature expand-phase field drops, unexplained upgrade diffs,
    hygiene/three-collection violations, permissive or predicate-less tenant
    policies, and unsupported inputs marked pass.

100% offline, Python 3.12+ standard library + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
from typing import Any, Callable, Mapping

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_HELPER_PATH = ROOT / "tests" / "contracts" / "e18_wp07_check_migrated_schema_shape_cons.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "e18" / "wp07" / "schema-contract-fixtures.json"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp07-st01" / "freeze_schema_introspection_upgr.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP07-T01-ST01.md"
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_parent_helper() -> Any:
    """Load parent T01 checker, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp07_st01_parent_checker"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_HELPER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


C = _load_parent_helper()
PARENT_FIXTURE: dict[str, Any] = C.load_fixtures(PARENT_FIXTURE_PATH)
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
STACK_SQLS: list[str] = [p.read_text(encoding="utf-8") for p in C.DEPLOYABLE_STACK_PATHS]


def _canonical_json(payload: Any) -> str:
    """Serialize payload deterministically as canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_sha256(payload: Any) -> str:
    """Return SHA-256 hex digest of canonical sorted JSON."""
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _serialize_ddl_catalog(catalog: Any) -> dict[str, Any]:
    """Convert an introspected SchemaCatalog into a canonical sorted dictionary."""
    return {
        "schemas": {k: dict(v) for k, v in sorted(catalog.schemas.items())},
        "roles": {k: dict(v) for k, v in sorted(catalog.roles.items())},
        "enum_types": sorted(catalog.enum_types),
        "event_triggers": sorted(catalog.event_triggers),
        "tables": {
            fq: {
                "schema": t.schema,
                "name": t.name,
                "owner": t.owner,
                "primary_key": list(t.primary_key),
                "unique_constraints": sorted([list(u) for u in t.unique_constraints]),
                "unique_indexes": sorted([list(u) for u in t.unique_indexes]),
                "foreign_keys": sorted(
                    [
                        {
                            "src_columns": list(fk.src_columns),
                            "dst_table": fk.dst_table,
                            "dst_columns": list(fk.dst_columns),
                        }
                        for fk in t.foreign_keys
                    ],
                    key=lambda item: (item["dst_table"], item["src_columns"]),
                ),
                "check_constraints": sorted(t.check_constraints),
                "rls_enabled": t.rls_enabled,
                "rls_forced": t.rls_forced,
                "rls_policies": sorted(
                    [
                        {
                            "name": policy.name,
                            "command": policy.command,
                            "permissive": policy.permissive,
                            "roles": list(policy.roles),
                            "qual": policy.qual,
                            "with_check": policy.with_check,
                        }
                        for policy in t.rls_policies
                    ],
                    key=lambda item: (item["name"], item["command"], item["roles"]),
                ),
                "triggers": sorted(t.triggers),
                "columns": {
                    cname: {
                        "data_type": cd.data_type,
                        "nullable": cd.nullable,
                        "is_primary_key": cd.is_primary_key,
                        "is_unique": cd.is_unique,
                        "has_default": cd.has_default,
                    }
                    for cname, cd in t.columns.items()
                },
            }
            for fq, t in sorted(catalog.tables.items())
        },
        "table_grants": sorted(
            catalog.table_grants,
            key=lambda grant: (grant["tables"], grant["roles"], grant["privileges"]),
        ),
    }


def _schema_only_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Extract sorted table/column metadata (type, nullable, pk) from a SQLite snapshot."""
    return {
        tbl: {
            "columns": {
                cname: {
                    "type": cinfo["type"],
                    "nullable": cinfo["nullable"],
                    "pk": cinfo["pk"],
                }
                for cname, cinfo in sorted(tinfo["columns"].items())
            }
        }
        for tbl, tinfo in sorted(snapshot.items())
    }


def _build_seed_sql(track_spec: Mapping[str, Any]) -> str | None:
    """Build deterministic synthetic SQL seed text for a release track."""
    if "seed_sql" in track_spec:
        return (ROOT / track_spec["seed_sql"]).read_text(encoding="utf-8")
    if "n_minus_1_snapshot" in track_spec:
        snap = json.loads((ROOT / track_spec["n_minus_1_snapshot"]).read_text(encoding="utf-8"))
        inserts: list[str] = []
        for tenant in snap["tenants"]:
            inserts.append(f"INSERT INTO user_data.tenants (tenant_id) VALUES ('{tenant['tenant_id']}');")
        for device in snap["devices"]:
            inserts.append(
                f"INSERT INTO user_data.devices (device_id, tenant_id) "
                f"VALUES ('{device['device_id']}', '{device['tenant_id']}');"
            )
            inserts.append(
                f"INSERT INTO user_data.device_labels (device_id, tenant_id, label) "
                f"VALUES ('{device['device_id']}', '{device['tenant_id']}', '{device['label']}');"
            )
        return "\n".join(inserts)
    return None


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Verify synthetic/non-prod/non-PII/passive-only hygiene flags on an ST01 fixture."""
    errors: list[str] = []
    if fixture.get("synthetic") is not True:
        errors.append("HYGIENE_SYNTHETIC_REQUIRED")
    if fixture.get("synthetic_only") is not True:
        errors.append("HYGIENE_SYNTHETIC_ONLY_REQUIRED")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("HYGIENE_CONTAINS_REAL_PII_OR_SERIALS")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("HYGIENE_OPERATIONAL_APPROVAL_GRANTED")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("HYGIENE_PASSIVE_DISCOVERY_REQUIRED")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("HYGIENE_COMPUTE_OPT_IN_GRANTED")
    return errors


def _validate_version_binding(
    version: str,
    version_spec: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    *,
    schema_sha_key: str = "schema_sha256",
    tables_key: str = "expected_tables",
    row_counts_key: str = "expected_row_counts",
    clock_provider: Callable[[], str] = lambda: FROZEN_CLOCK_UTC,
) -> list[str]:
    """Validate an introspected snapshot against frozen migration-version expectations."""
    errors: list[str] = []
    _ = clock_provider()
    expected_tables = sorted(version_spec[tables_key])
    expected_table_set = set(expected_tables)
    actual_tables = sorted(snapshot.keys())
    if actual_tables != expected_tables:
        errors.append(
            f"VERSION_TABLE_SET_MISMATCH:{version}:expected={expected_tables}:actual={actual_tables}"
        )

    for tbl, expected_cols in version_spec.get("expected_columns", {}).items():
        if tbl not in expected_table_set:
            continue
        tinfo = snapshot.get(tbl)
        if tinfo is None:
            errors.append(f"MISSING_BOUND_TABLE:{version}:{tbl}")
            continue
        actual_cols = list(tinfo["columns"].keys())
        if actual_cols != expected_cols:
            errors.append(
                f"VERSION_COLUMN_LIST_MISMATCH:{version}:{tbl}:expected={expected_cols}:actual={actual_cols}"
            )

    for tbl, nn_cols in version_spec.get("non_nullable_columns", {}).items():
        if tbl not in expected_table_set:
            continue
        tinfo = snapshot.get(tbl)
        if tinfo is None:
            continue
        for col in nn_cols:
            cinfo = tinfo["columns"].get(col)
            if cinfo is None:
                errors.append(f"MISSING_NON_NULLABLE_COLUMN:{version}:{tbl}.{col}")
            elif cinfo["nullable"] is not False:
                errors.append(f"VIOLATED_NOT_NULL_BINDING:{version}:{tbl}.{col}")

    for fq_col in version_spec.get("retained_legacy_columns", []):
        tbl, col = fq_col.rsplit(".", 1)
        tinfo = snapshot.get(tbl)
        if tinfo is None or col not in tinfo["columns"]:
            if version_spec.get("phase") == "expand":
                errors.append("PREMATURE_FIELD_REMOVAL_IN_EXPAND_PHASE")
            else:
                errors.append(f"MISSING_RETAINED_COLUMN:{version}:{fq_col}")

    for fq_col in version_spec.get("removed_fields", []):
        tbl, col = fq_col.rsplit(".", 1)
        tinfo = snapshot.get(tbl)
        if tinfo is not None and col in tinfo["columns"]:
            errors.append(f"REMOVED_FIELD_STILL_PRESENT:{version}:{fq_col}")

    expected_rows = version_spec.get(row_counts_key, {})
    actual_rows = {tbl: snapshot[tbl]["row_count"] for tbl in sorted(snapshot)}
    if expected_rows and actual_rows != expected_rows:
        errors.append(
            f"VERSION_ROW_COUNT_MISMATCH:{version}:expected={expected_rows}:actual={actual_rows}"
        )

    actual_sha = _canonical_sha256(_schema_only_snapshot(snapshot))
    expected_sha = version_spec[schema_sha_key]
    if actual_sha != expected_sha:
        errors.append("VERSION_BINDING_DIGEST_MISMATCH")

    return errors


def _build_logical_tick_trace(
    clock_provider: Callable[[], str],
    template: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Stamp logical tick checkpoints using the injected frozen clock provider."""
    trace: list[dict[str, Any]] = []
    for idx, item in enumerate(template):
        trace.append(
            {
                "tick": idx,
                "step": item["step"],
                "migration_version": item["migration_version"],
                "clock_utc": clock_provider(),
            }
        )
    return trace


@pytest.fixture(autouse=True)
def offline_socket_process_spy(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process spy guaranteeing 100% offline execution with zero external calls."""
    attempted: list[str] = []

    def _trap(label: str) -> Callable[..., Any]:
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, and pinned source artifact verification
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_pinned_source_artifacts(
    offline_socket_process_spy: list[str],
) -> None:
    assert ST01_FIXTURE_PATH.is_file()
    assert PARENT_HELPER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    # Verify zero local home paths appear in ST01 deliverables
    for artifact in (ST01_FIXTURE_PATH, Path(__file__)):
        text = artifact.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(text), f"local path leaked in {artifact}"

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP07-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP07-T01"
    assert ST01_FIXTURE["issue"] == 1371
    assert ST01_FIXTURE["parent_issue"] == 1349
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    # Verify pinned source artifact digests match repository files
    for rel_path, meta in ST01_FIXTURE["pinned_source_artifacts"].items():
        actual = hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == meta["sha256"], f"pinned source artifact drifted: {rel_path}"

    assert offline_socket_process_spy == []


# ---------------------------------------------------------------------------
# 2. Frozen deployable PostgreSQL DDL stack introspection
# ---------------------------------------------------------------------------


def test_frozen_deployable_ddl_stack_introspection_and_audit(
    offline_socket_process_spy: list[str],
) -> None:
    frozen = ST01_FIXTURE["frozen_deployable_stack_contract"]
    catalog = C.introspect_ddl_bundle(STACK_SQLS)
    serialized = _serialize_ddl_catalog(catalog)
    actual_sha = _canonical_sha256(serialized)

    assert actual_sha == frozen["canonical_catalog_sha256"]
    assert sorted(serialized["schemas"]) == frozen["expected_schemas"]
    assert len(serialized["tables"]) == frozen["expected_table_count"]
    assert sorted(serialized["roles"]) == frozen["expected_roles"]
    assert serialized["event_triggers"] == frozen["expected_event_triggers"]
    assert serialized["enum_types"] == frozen["expected_enum_types"]

    for schema_name, expected_count in frozen["expected_schema_table_counts"].items():
        actual_count = sum(1 for t in serialized["tables"].values() if t["schema"] == schema_name)
        assert actual_count == expected_count, (schema_name, actual_count)

    # The digest binds security-relevant definitions, not just their presence.
    policies = [p for t in serialized["tables"].values() for p in t["rls_policies"]]
    security_counts = frozen["security_relevant_definitions"]
    assert len(policies) == security_counts["rls_policies"]
    assert sum(1 for p in policies if p["qual"] == C.TENANT_SCOPE_PREDICATE) == (
        security_counts["tenant_scoped_rls_policies"]
    )
    assert sum(len(t["check_constraints"]) for t in serialized["tables"].values()) == (
        security_counts["check_constraints"]
    )
    assert len(serialized["table_grants"]) == security_counts["table_grant_records"]
    for table in serialized["tables"].values():
        for policy in table["rls_policies"]:
            assert policy["with_check"] == policy["qual"], (table["name"], policy["name"])

    report = C.run_full_contract_audit(STACK_SQLS, PARENT_FIXTURE)
    assert report["passed"] is True, report["violations"]
    assert report["violation_count"] == 0
    assert report["live_postgres"]["status"] == "not_run"
    assert offline_socket_process_spy == []


# ---------------------------------------------------------------------------
# 3. Per-version schema/constraint/removed-field bindings and upgrade diffs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("track_name", ["synthetic_releases", "checks_releases"])
def test_migration_version_bindings_clean_vs_upgraded_diff_and_rollback(
    track_name: str,
    offline_socket_process_spy: list[str],
) -> None:
    track_spec = ST01_FIXTURE["migration_version_bindings"][track_name]
    releases_dir = ROOT / track_spec["releases_dir"]
    seed_sql = _build_seed_sql(track_spec)
    result = C.run_disposable_sqlite_migration_and_diff(releases_dir, seed_sql_text=seed_sql)

    versions = track_spec["versions"]
    clock_fn = lambda: FROZEN_CLOCK_UTC

    # Validate 0001 baseline and 0002 expand bindings (label still retained for reader 1)
    assert _validate_version_binding("0001", versions["0001"], result["snap_0001"], clock_provider=clock_fn) == []
    assert _validate_version_binding("0002", versions["0002"], result["snap_0002"], clock_provider=clock_fn) == []

    # Validate 0003 contract bindings on both clean rebuild and seeded upgrade
    assert (
        _validate_version_binding(
            "0003-clean",
            versions["0003"],
            result["clean_final"],
            schema_sha_key="clean_schema_sha256",
            tables_key="clean_expected_tables",
            row_counts_key="clean_row_counts",
            clock_provider=clock_fn,
        )
        == []
    )
    assert (
        _validate_version_binding(
            "0003-upgraded",
            versions["0003"],
            result["upgraded_final"],
            schema_sha_key="upgraded_schema_sha256",
            tables_key="upgraded_expected_tables",
            row_counts_key="upgraded_row_counts",
            clock_provider=clock_fn,
        )
        == []
    )

    # Validate rollback 0003 -> 0002 restores legacy label column and preserves row counts
    rolled_sha = _canonical_sha256(_schema_only_snapshot(result["rolled_back"]))
    assert rolled_sha == versions["0003"]["rolled_back_schema_sha256"]
    for tbl, expected_cols in versions["0003"]["rolled_back_columns"].items():
        assert list(result["rolled_back"][tbl]["columns"].keys()) == expected_cols
    actual_rb_rows = {tbl: info["row_count"] for tbl, info in sorted(result["rolled_back"].items())}
    assert actual_rb_rows == versions["0003"]["rolled_back_row_counts"]

    # Compare clean rebuild vs. seeded upgrade diff and ensure every difference is explained
    diff_contract = track_spec["clean_vs_upgraded_diff_contract"]
    diff = result["diff"]
    assert diff["matched"] is diff_contract["matched"]
    assert len(diff["unexplained"]) == diff_contract["unexplained_count"]

    expected_diffs = {(d["kind"], d["target"], d["status"]) for d in diff_contract["expected_differences"]}
    actual_diffs = {(d["kind"], d["target"], d["status"]) for d in diff["differences"]}
    assert actual_diffs == expected_diffs
    for entry in diff_contract["expected_differences"]:
        assert entry["explanation"].strip()

    assert result["upgraded_final"]["user_data.device_labels"]["row_count"] == diff_contract["preserved_row_count"]
    assert (
        result["upgraded_final"]["user_data.archive_0003_device_labels_label"]["row_count"]
        == diff_contract["preserved_row_count"]
    )
    assert offline_socket_process_spy == []


# ---------------------------------------------------------------------------
# 4. Deterministic fixed-seed PRNG, logical ticks, and three-collection lineage
# ---------------------------------------------------------------------------


def test_deterministic_prng_logical_ticks_and_canonical_json_reproducibility(
    offline_socket_process_spy: list[str],
) -> None:
    track_spec = ST01_FIXTURE["migration_version_bindings"]["checks_releases"]
    res_a = C.run_disposable_sqlite_migration_and_diff(
        ROOT / track_spec["releases_dir"], seed_sql_text=_build_seed_sql(track_spec)
    )
    res_b = C.run_disposable_sqlite_migration_and_diff(
        ROOT / track_spec["releases_dir"], seed_sql_text=_build_seed_sql(track_spec)
    )

    assert _canonical_sha256(_schema_only_snapshot(res_a["upgraded_final"])) == _canonical_sha256(
        _schema_only_snapshot(res_b["upgraded_final"])
    )
    assert _canonical_json(res_a["diff"]) == _canonical_json(res_b["diff"])

    # Fixed-seed PRNG table shuffle always yields identical canonical digest
    seed = ST01_FIXTURE["prng_seed"]
    tables_a = sorted(res_a["upgraded_final"].keys())
    tables_b = sorted(res_b["upgraded_final"].keys())
    rng_a = random.Random(seed)
    rng_b = random.Random(seed)
    rng_a.shuffle(tables_a)
    rng_b.shuffle(tables_b)
    assert tables_a == tables_b

    trace_a = _build_logical_tick_trace(lambda: FROZEN_CLOCK_UTC, ST01_FIXTURE["logical_tick_trace_template"])
    trace_b = _build_logical_tick_trace(lambda: FROZEN_CLOCK_UTC, ST01_FIXTURE["logical_tick_trace_template"])
    assert trace_a == ST01_FIXTURE["logical_tick_trace_template"]
    assert _canonical_sha256(trace_a) == _canonical_sha256(trace_b)
    assert [entry["tick"] for entry in trace_a] == list(range(len(trace_a)))
    assert offline_socket_process_spy == []


def test_three_collections_lineage_unverified_fields_and_passive_opt_in_boundary(
    offline_socket_process_spy: list[str],
) -> None:
    boundaries = ST01_FIXTURE["collection_boundaries"]
    assert ST01_FIXTURE["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["unit_records_schema"] == "user_data"
    assert boundaries["hardware_catalog_accepts_unit_records"] is False
    assert boundaries["software_catalog_accepts_unit_records"] is False
    assert boundaries["source_payload_lineage_preserved"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_requires_separate_compute_opt_in"] is True

    n_minus_1 = json.loads((ROOT / "migrations" / "checks" / "fixtures" / "n_minus_1_snapshot.json").read_text("utf-8"))
    assert n_minus_1["compute_participation_opt_in"] is False
    for obs in n_minus_1["observations"]:
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] in ("partial", "unknown")
        assert obs["source_id"] and obs["source_record_id"] and obs["payload_sha256"]

    # Verify positive control IDs are explicit and match fixture contract
    pc_ids = [pc["id"] for pc in ST01_FIXTURE["positive_controls"]]
    assert pc_ids == [
        "PC-ST01-01-DEPLOYABLE-STACK-FREEZE",
        "PC-ST01-02-SYNTHETIC-RELEASES-UPGRADE-DIFF",
        "PC-ST01-03-CHECKS-RELEASES-UPGRADE-DIFF",
        "PC-ST01-04-DETERMINISTIC-PRNG-CANONICAL",
        "PC-ST01-05-THREE-COLLECTION-LINEAGE-BOUNDARY",
    ]
    assert offline_socket_process_spy == []


# ---------------------------------------------------------------------------
# 5. Fail-closed ST01 negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[nc["id"] for nc in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(
    control: Mapping[str, Any],
    offline_socket_process_spy: list[str],
) -> None:
    if "diff_mutation" in control:
        track_spec = ST01_FIXTURE["migration_version_bindings"]["synthetic_releases"]
        res = C.run_disposable_sqlite_migration_and_diff(
            ROOT / track_spec["releases_dir"], seed_sql_text=_build_seed_sql(track_spec)
        )
        clean_snap = copy.deepcopy(res["clean_final"])
        upgraded_snap = copy.deepcopy(res["upgraded_final"])
        explained = set(track_spec["clean_vs_upgraded_diff_contract"]["explained_added_tables"])

        mut = control["diff_mutation"]
        kind = mut["kind"]
        if kind == "add_upgraded_table":
            upgraded_snap[mut["table"]] = {"columns": mut["columns"], "row_count": 0}
        elif kind == "drop_upgraded_table":
            del upgraded_snap[mut["table"]]
        elif kind == "add_upgraded_column":
            upgraded_snap[mut["table"]]["columns"][mut["column"]] = mut["meta"]
        elif kind == "drop_upgraded_column":
            del upgraded_snap[mut["table"]]["columns"][mut["column"]]
        elif kind == "mutate_upgraded_column":
            upgraded_snap[mut["table"]]["columns"][mut["column"]] = mut["meta"]
        elif kind == "clear_explained_tables":
            explained = set()
        else:
            raise AssertionError(f"unsupported diff_mutation kind: {kind}")

        diff = C.diff_schema_snapshots(clean_snap, upgraded_snap, explained_added_tables=explained)
        assert diff["matched"] is control["expected_matched"] is False
        assert any(
            item["kind"] == control["expected_unexplained_kind"]
            and item["target"] == control["expected_target"]
            and item["status"] == "unexplained"
            for item in diff["unexplained"]
        ), diff
        assert offline_socket_process_spy == []
        return

    if "version_mutation" in control:
        vm = control["version_mutation"]
        track_spec = ST01_FIXTURE["migration_version_bindings"][vm["track"]]
        res = C.run_disposable_sqlite_migration_and_diff(
            ROOT / track_spec["releases_dir"], seed_sql_text=_build_seed_sql(track_spec)
        )
        snap_0002 = copy.deepcopy(res["snap_0002"])
        if "extra_column" in vm:
            snap_0002["user_data.device_labels"]["columns"][vm["extra_column"]] = {
                "type": "text",
                "nullable": True,
                "pk": False,
            }
        if "drop_column" in vm:
            del snap_0002["user_data.device_labels"]["columns"][vm["drop_column"]]
        errors = _validate_version_binding("0002", track_spec["versions"]["0002"], snap_0002)
        assert control["expected_code"] in errors, errors
        assert offline_socket_process_spy == []
        return

    if "hygiene_mutation" in control:
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated.update(control["hygiene_mutation"])
        errors = _verify_st01_hygiene(mutated)
        for code in control["expected_codes"]:
            assert code in errors, errors
        assert offline_socket_process_spy == []
        return

    if "synthetic_sql" in control:
        report = C.run_full_contract_audit([*STACK_SQLS, control["synthetic_sql"]], PARENT_FIXTURE)
        assert report["passed"] is False
        codes = {v["code"] for v in report["violations"]}
        assert control["expected_code"] in codes, codes
        assert offline_socket_process_spy == []
        return

    if "unsupported_override" in control:
        violations = C.evaluate_unsupported_inputs([control["unsupported_override"]])
        codes = {v.code for v in violations}
        assert control["expected_code"] in codes, codes
        assert offline_socket_process_spy == []
        return

    if "replace_policy_sql" in control:
        # Swapping a tenant predicate for a permissive one must change the frozen
        # digest even though the policy name is untouched.
        replacement = control["replace_policy_sql"]
        mutated_sqls = [
            sql.replace(replacement["find"], replacement["replace"]) for sql in STACK_SQLS
        ]
        assert any(mutated != original for mutated, original in zip(mutated_sqls, STACK_SQLS)), (
            f"replacement target not found: {replacement['find']!r}"
        )
        mutated_sha = _canonical_sha256(
            _serialize_ddl_catalog(C.introspect_ddl_bundle(mutated_sqls))
        )
        frozen_sha = ST01_FIXTURE["frozen_deployable_stack_contract"]["canonical_catalog_sha256"]
        assert (mutated_sha != frozen_sha) is control["expected_digest_changed"]
        report = C.run_full_contract_audit(mutated_sqls, PARENT_FIXTURE)
        codes = {v["code"] for v in report["violations"]}
        assert control["expected_code"] in codes, codes
        assert offline_socket_process_spy == []
        return

    raise AssertionError(f"unhandled negative control structure: {control['id']}")
