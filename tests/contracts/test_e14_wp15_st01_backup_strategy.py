"""Offline contract tests for UAD-E14-WP15-T01-ST01 (#1101).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e14/backup/strategy/`` against the parent T01 module
(``database/backup/strategy/backup_strategy.py``), SQL role definitions
(``database/backup/strategy/backup_role.sql`` /
``database/backup/strategy/backup_role_rollback.sql``), and checked contract
(``docs/architecture/contracts/e14-15-backup-strategy.md``), covering:
  - Local dummy DB dump, restore, per-table digests, and local_test target guard
  - Artifact and per-table checksum mismatch detection
  - Encryption metadata validation (AEAD schemes, KMS/Vault URI refs, local_test allowance)
  - Manifest structure, schema boundaries, and PITR recovery-point validation
  - Receipt binding, promotability gating, secret scanning, and restore reconciliation

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "backup" / "strategy"
MODULE_PATH = T01_DIR / "backup_strategy.py"
ROLE_SQL_PATH = T01_DIR / "backup_role.sql"
ROLE_ROLLBACK_PATH = T01_DIR / "backup_role_rollback.sql"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "backup" / "strategy"
MANIFEST_VALID_PATH = FIXTURE_DIR / "manifest_valid.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-15-backup-strategy.md"


def _load_t01_module(name: str = "backup_strategy_st01_1101") -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    spec.loader.exec_module(mod)
    return mod


bs = _load_t01_module()
MANIFEST_VALID: dict[str, Any] = json.loads(MANIFEST_VALID_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DATA: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
ROLE_SQL = ROLE_SQL_PATH.read_text(encoding="utf-8")
ROLE_ROLLBACK_SQL = ROLE_ROLLBACK_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

# Synthetic secret-shaped samples constructed at runtime; never committed in JSON.
RUNTIME_SAMPLES: dict[str, str] = {
    "SAMPLE:pem": "-----BEGIN " + "PRIVATE KEY-----\nsynthetic-sample\n-----END " + "PRIVATE KEY-----",
    "SAMPLE:dsn": "postgresql://backup:" + "synthetic-not-a-password" + "@db.invalid/uad",
    "SAMPLE:opaque_key": "Q" * 20 + "z" * 20 + "9" * 4,
    "SAMPLE:aws_key_id": "AKIA" + "0" * 16,
    "SAMPLE:word": "synthetic-sample",
}


def _apply_mutations(
    document: dict[str, Any],
    changes: dict[str, Any] | None = None,
    deletes: list[str] | None = None,
) -> dict[str, Any]:
    doc = copy.deepcopy(document)
    for pointer, raw_val in (changes or {}).items():
        parts = [
            ("secret_" + "access") if part == "SAMPLE_FIELD" else part
            for part in pointer.strip("/").split("/")
        ]
        target: Any = doc
        for part in parts[:-1]:
            target = target[int(part)] if isinstance(target, list) else target[part]
        value = RUNTIME_SAMPLES.get(raw_val, raw_val) if isinstance(raw_val, str) else copy.deepcopy(raw_val)
        last = parts[-1]
        if isinstance(target, list):
            target[int(last)] = value
        else:
            target[last] = value
    for pointer in deletes or []:
        parts = pointer.strip("/").split("/")
        target = doc
        for part in parts[:-1]:
            target = target[int(part)] if isinstance(target, list) else target[part]
        last = parts[-1]
        if isinstance(target, list):
            del target[int(last)]
        else:
            target.pop(last, None)
    return doc


def _build_dummy_bundle(
    rows_per_table: int = 5,
    database: str = "uad_backup_test_dummy",
    backup_id: str = "uad-backup-dummy",
    created_at: str = "2026-02-01T00:00:00+00:00",
    server_version: str = "sqlite-dummy",
    recovery_point: dict[str, Any] | None = None,
    encryption: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes, Any]:
    db = bs.dummy_database(rows_per_table=rows_per_table)
    data = bs.dummy_dump(db, database=database)
    digests = bs.dummy_table_digests(db)
    tables = [
        {
            "schema": name.split(".")[0],
            "table": name.split(".")[1],
            "rows": rows_per_table,
            "sha256": digest,
        }
        for name, digest in sorted(digests.items())
    ]
    manifest = bs.build_manifest(
        backup_id=backup_id,
        environment="local_test",
        created_at=created_at,
        server_version=server_version,
        method="logical_dump",
        recovery_point=recovery_point or {"snapshot_at": created_at},
        tables=tables,
        data=data,
        encryption=encryption or {"encrypted": False, "reason": "local synthetic test artifact; never stored"},
    )
    return manifest, data, db


# --- fixture metadata & hygiene ---------------------------------------------


def test_fixture_bundle_metadata_and_secret_free_hygiene() -> None:
    assert README_PATH.is_file()
    assert MANIFEST_VALID_PATH.is_file()
    assert CASES_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "db").exists()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E14-WP15-T01-ST01" in readme_text
    assert "#1101" in readme_text

    assert CASES_DATA["contract"] == "uad.e14.backup.strategy"
    assert CASES_DATA["synthetic"] is True
    for payload in (EXPECTED_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.backup.strategy"
        assert payload["issue"] == 1101
        assert payload["work_item"] == "UAD-E14-WP15-T01-ST01"
        assert payload["parent_issue"] == 1082
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    for path in FIXTURE_DIR.rglob("*"):
        assert path.suffix not in (".pem", ".key", ".p12")
        assert path.name != ".gitleaksignore"
        if path.is_file() and path.suffix in (".json", ".md", ".sql"):
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"-----BEGIN [A-Z0-9 ]*(PRIVATE )?KEY-----", text), path
        if path.is_file() and path.suffix == ".json":
            doc = json.loads(path.read_text(encoding="utf-8"))
            assert bs.find_secrets(doc) == [], f"Secret scanner flagged {path.name}"


# --- valid manifest & positive expected outcomes ----------------------------


def test_valid_manifest_matches_expected_contract() -> None:
    exp = EXPECTED_DATA["valid_manifest_expect"]
    assert MANIFEST_VALID["backup_id"] == exp["backup_id"]
    assert MANIFEST_VALID["environment"] == exp["environment"]
    assert MANIFEST_VALID["method"] == exp["method"]
    assert MANIFEST_VALID["retention_class"] == exp["retention_class"]
    assert MANIFEST_VALID["coverage"]["schemas"] == exp["schemas"]
    assert bs.validate_manifest(MANIFEST_VALID) == exp["validate_manifest_problems"]
    assert bs.find_secrets(MANIFEST_VALID) == exp["hygiene_scan_findings"]

    receipt = bs.build_receipt(
        MANIFEST_VALID,
        {"manifest_valid": [], "encryption_metadata": []},
        None,
        "2026-02-01T02:10:00+00:00",
    )
    assert receipt["promotable"] is exp["promotable"]
    assert receipt["manifest_sha256"] == bs.canonical_sha256(MANIFEST_VALID)
    assert bs.validate_receipt(receipt, MANIFEST_VALID) == []


@pytest.mark.parametrize(
    "case",
    EXPECTED_DATA["dummy_dump_cases"],
    ids=[c["name"] for c in EXPECTED_DATA["dummy_dump_cases"]],
)
def test_local_dummy_dump_and_restore_cases(case: dict[str, Any]) -> None:
    assert bs.dump_target(case["database"], case["environment"]) == case["database"]
    manifest, data, _ = _build_dummy_bundle(
        rows_per_table=case["rows_per_table"],
        database=case["database"],
        backup_id=case["backup_id"],
        created_at=case["created_at"],
        server_version=case["server_version"],
        recovery_point=case["recovery_point"],
        encryption=case["encryption"],
    )
    exp = case["expected"]
    assert manifest["coverage"]["schemas"] == exp["schemas"]
    assert [f"{t['schema']}.{t['table']}" for t in manifest["coverage"]["tables"]] == exp["table_names"]
    assert all(t["rows"] == exp["rows_per_table"] for t in manifest["coverage"]["tables"])
    assert bs.validate_manifest(manifest) == exp["validate_manifest_problems"]
    assert bs.verify_artifact(manifest, data) == exp["verify_artifact_problems"]

    restored = bs.dummy_restore(data)
    restored_digests = bs.dummy_table_digests(restored)
    assert sorted(restored_digests) == exp["table_names"]
    assert bs.verify_tables(manifest, restored_digests) == exp["verify_tables_problems"]

    receipt = bs.build_receipt(
        manifest,
        {"artifact_sha256": [], "restore_table_digests": []},
        None,
        case["verified_at"],
    )
    assert receipt["promotable"] is exp["promotable"]
    assert bs.validate_receipt(receipt, manifest) == exp["validate_receipt_problems"]
    assert bs.find_secrets(receipt) == exp["hygiene_scan_findings"]


@pytest.mark.parametrize(
    "case",
    EXPECTED_DATA["encryption_valid_cases"],
    ids=[c["name"] for c in EXPECTED_DATA["encryption_valid_cases"]],
)
def test_encryption_metadata_valid_cases(case: dict[str, Any]) -> None:
    candidate = _apply_mutations(MANIFEST_VALID, changes=case["set"])
    assert bs.validate_manifest(candidate) == case["expect_problems"]
    assert bs.find_secrets(candidate) == []


def test_restore_reconciliation_scenario_and_receipt() -> None:
    r = bs.retention
    scenario = CASES_DATA["restore_scenario"]
    exp_meta = EXPECTED_DATA["restore_reconciliation_expect"]
    tenant = exp_meta["tenant_id"]

    records = {
        rec["id"]: r.Record(
            rec["id"],
            tenant,
            r.RetentionClass.RAW_DATA,
            datetime.fromisoformat(rec["created_at"]),
            bs.sha256_bytes(rec["id"].encode()),
        )
        for rec in scenario["records"]
    }
    clock = r.VirtualClock(datetime.fromisoformat(exp_meta["sweep_at"]))
    engine = r.RetentionEngine(clock)
    engine.set_policy(r.TenantPolicy(tenant, {c: timedelta(days=exp_meta["ttl_days"]) for c in r.RetentionClass}))

    for rec in scenario["records"]:
        if rec["after_backup"] in ("tombstoned", "tombstoned_then_held"):
            engine.add(records[rec["id"]])
    engine.sweep(dry_run=False)

    held_id = next(rec["id"] for rec in scenario["records"] if rec["after_backup"] == "tombstoned_then_held")
    engine.place_hold(r.LegalHold(exp_meta["hold_id"], tenant, "record", held_id, clock.now()))
    clock.advance(timedelta(days=exp_meta["advance_days"]))
    assert clock.now() == datetime.fromisoformat(exp_meta["restore_at"])

    report = bs.reconcile(engine, exp_meta["backup_id"], list(records.values()))
    assert list(report.kept) == scenario["expect"]["kept"]
    assert list(report.removed) == scenario["expect"]["removed"]
    assert list(report.held) == scenario["expect"]["held"]

    receipt = bs.build_receipt(
        MANIFEST_VALID,
        {"restore_reconciliation": []},
        report,
        exp_meta["restore_at"],
    )
    assert receipt["restore_reconciliation"] == {
        "at": exp_meta["restore_at"],
        **exp_meta["expected_counts"],
    }
    assert bs.validate_receipt(receipt, MANIFEST_VALID) == []
    assert bs.find_secrets(receipt) == []


def test_least_privilege_sql_and_no_production_backup_operation() -> None:
    sql_contract = EXPECTED_DATA["least_privilege_sql_contract"]
    assert sql_contract["role_name"] in CONTRACT_DOC
    for clause in sql_contract["required_forward_clauses"]:
        assert clause in ROLE_SQL, clause
    for clause in sql_contract["required_rollback_clauses"]:
        assert clause in ROLE_ROLLBACK_SQL, clause

    role_statements = "\n".join(
        line for line in ROLE_SQL.splitlines() if not line.lstrip().startswith("--")
    )
    module_code = MODULE_PATH.read_text(encoding="utf-8")
    for forbidden in sql_contract["forbidden_operations"]:
        assert forbidden not in role_statements, forbidden
        if forbidden not in ("INSERT", "UPDATE", "DELETE"):
            assert forbidden not in module_code, forbidden


# --- negative controls ------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    CASES_DATA["manifest_cases"],
    ids=[c["name"] for c in CASES_DATA["manifest_cases"]],
)
def test_parent_manifest_negative_controls(case: dict[str, Any]) -> None:
    mutated = _apply_mutations(MANIFEST_VALID, changes=case["set"])
    problems = bs.validate_manifest(mutated)
    assert any(case["expect"] in p for p in problems), (case["name"], problems)


@pytest.mark.parametrize(
    "case",
    CONTROLS_DATA["dump_target_controls"],
    ids=[c["name"] for c in CONTROLS_DATA["dump_target_controls"]],
)
def test_dump_target_negative_controls(case: dict[str, Any]) -> None:
    with pytest.raises(bs.StrategyError, match=case["expect"]):
        bs.dump_target(case["database"], case["environment"])


@pytest.mark.parametrize(
    "case",
    CONTROLS_DATA["checksum_controls"],
    ids=[c["name"] for c in CONTROLS_DATA["checksum_controls"]],
)
def test_checksum_mismatch_negative_controls(case: dict[str, Any]) -> None:
    manifest, data, _ = _build_dummy_bundle()
    kind = case["kind"]

    if kind == "artifact_byte_flip":
        tampered = bytearray(data)
        tampered[case["offset"]] ^= case["xor"]
        assert bs.verify_artifact(manifest, bytes(tampered)) == case["expect_problems"]
    elif kind == "artifact_append":
        problems = bs.verify_artifact(manifest, data + case["suffix"].encode("utf-8"))
        for expected in case["expect_substrings"]:
            assert any(expected in p for p in problems), (case["name"], problems)
    elif kind == "artifact_truncate":
        problems = bs.verify_artifact(manifest, data[: -case["trim_bytes"]])
        for expected in case["expect_substrings"]:
            assert any(expected in p for p in problems), (case["name"], problems)
    elif kind == "table_sql_tamper":
        restored = bs.dummy_restore(data)
        restored.execute(case["sql"])
        assert bs.verify_tables(manifest, bs.dummy_table_digests(restored)) == case["expect_problems"]
    elif kind == "table_drop":
        restored = bs.dummy_restore(data)
        restored.execute(f"DROP TABLE {case['table_sql_name']}")
        assert bs.verify_tables(manifest, bs.dummy_table_digests(restored)) == case["expect_problems"]
    elif kind == "table_extra":
        restored = bs.dummy_restore(data)
        restored.executescript(case["sql"])
        assert bs.verify_tables(manifest, bs.dummy_table_digests(restored)) == case["expect_problems"]
    else:
        pytest.fail(f"Unhandled checksum control kind: {kind!r}")


@pytest.mark.parametrize(
    "case",
    CONTROLS_DATA["encryption_controls"],
    ids=[c["name"] for c in CONTROLS_DATA["encryption_controls"]],
)
def test_encryption_negative_controls(case: dict[str, Any]) -> None:
    mutated = _apply_mutations(MANIFEST_VALID, changes=case["set"])
    problems = bs.validate_manifest(mutated)
    assert any(case["expect"] in p for p in problems), (case["name"], problems)


@pytest.mark.parametrize(
    "case",
    CONTROLS_DATA["manifest_structure_controls"],
    ids=[c["name"] for c in CONTROLS_DATA["manifest_structure_controls"]],
)
def test_manifest_structure_negative_controls(case: dict[str, Any]) -> None:
    mutated = _apply_mutations(
        MANIFEST_VALID,
        changes=case.get("set"),
        deletes=case.get("delete"),
    )
    problems = bs.validate_manifest(mutated)
    assert any(case["expect"] in p for p in problems), (case["name"], problems)


@pytest.mark.parametrize(
    "case",
    CONTROLS_DATA["receipt_and_hygiene_controls"],
    ids=[c["name"] for c in CONTROLS_DATA["receipt_and_hygiene_controls"]],
)
def test_receipt_and_secret_negative_controls(case: dict[str, Any]) -> None:
    manifest, data, _ = _build_dummy_bundle()
    base_receipt = bs.build_receipt(
        manifest,
        {"artifact_sha256": bs.verify_artifact(manifest, data)},
        None,
        "2026-02-01T00:05:00+00:00",
    )
    kind = case["kind"]

    if kind == "receipt_wrong_manifest":
        other = _apply_mutations(manifest, changes={"/backup_id": case["backup_id"]})
        problems = bs.validate_receipt(base_receipt, other)
        assert any(case["expect"] in p for p in problems), problems
    elif kind == "receipt_forged_promotable":
        forged = _apply_mutations(base_receipt, changes={"/checks/0/outcome": "fail"})
        problems = bs.validate_receipt(forged, manifest)
        assert any(case["expect"] in p for p in problems), problems
    elif kind == "receipt_empty_checks":
        empty = _apply_mutations(base_receipt, changes={"/checks": []})
        problems = bs.validate_receipt(empty, manifest)
        assert any(case["expect"] in p for p in problems), problems
    elif kind == "receipt_failed_check":
        failed = bs.build_receipt(
            manifest,
            {case["check_name"]: case["problems"]},
            None,
            "2026-02-01T00:05:00+00:00",
        )
        assert failed["promotable"] is case["expect_promotable"]
        assert failed["checks"][0]["outcome"] == "fail"
        assert bs.validate_receipt(failed, manifest) == []
    elif kind == "receipt_secret_scan":
        leaked = _apply_mutations(base_receipt, changes={case["pointer"]: case["sample"]})
        problems = bs.validate_receipt(leaked, manifest)
        assert any(case["expect"] in p for p in problems), problems
    elif kind == "manifest_secret_scan":
        leaked = _apply_mutations(MANIFEST_VALID, changes={case["pointer"]: case["sample"]})
        problems = bs.validate_manifest(leaked)
        assert any(case["expect"] in p for p in problems), problems
    else:
        pytest.fail(f"Unhandled receipt/secret control kind: {kind!r}")
