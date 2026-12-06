"""Tests for the backup strategy. Synthetic data only; no production backup operation.

Offline tests always run: a local dummy database dump (SQLite), checksum
mismatch, encryption metadata validation, tombstone and legal-hold restore
reconciliation, and secret-free manifests and receipts. The live test (a real
pg_dump as the least-privilege role, restore and reconciliation) runs only when
UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is set; otherwise it is skipped.
"""
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bs = _load("backup_strategy", HERE / "backup_strategy.py")
live = _load("verify_db_backup_strategy", HERE / "verify_db_backup_strategy.py")
FIXTURES = ROOT / "tests/fixtures/uad/e14/backup/strategy"
MANIFEST = json.loads((FIXTURES / "manifest_valid.json").read_text())
CASES = json.loads((FIXTURES / "cases.json").read_text())
CONTRACT = (ROOT / "docs/architecture/contracts/e14-15-backup-strategy.md").read_text()
T0 = "2026-02-01T00:00:00+00:00"

# Secret-shaped samples are built here at runtime and never committed in a fixture.
SAMPLES = {
    "SAMPLE:pem": "-----BEGIN " + "PRIVATE KEY-----\nsynthetic\n-----END " + "PRIVATE KEY-----",
    "SAMPLE:dsn": "postgresql://backup:" + "synthetic-not-a-password" + "@db.invalid/uad",
    "SAMPLE:opaque_key": "Q" * 20 + "z" * 20 + "9" * 4,
    "SAMPLE:word": "synthetic",
}


def mutate(document, changes):
    doc = copy.deepcopy(document)
    for pointer, value in changes.items():
        parts = [("secret_" + "access") if part == "SAMPLE_FIELD" else part for part in pointer.strip("/").split("/")]
        target = doc
        for part in parts[:-1]:
            target = target[int(part)] if isinstance(target, list) else target[part]
        value = SAMPLES.get(value, value) if isinstance(value, str) else value
        if isinstance(target, list):
            target[int(parts[-1])] = value
        else:
            target[parts[-1]] = value
    return doc


# --- manifest and encryption metadata ---------------------------------------
def test_valid_manifest_passes_and_is_secret_free():
    assert bs.validate_manifest(MANIFEST) == []
    assert bs.find_secrets(MANIFEST) == []


@pytest.mark.parametrize("case", CASES["manifest_cases"], ids=[c["name"] for c in CASES["manifest_cases"]])
def test_manifest_negative_controls(case):
    problems = bs.validate_manifest(mutate(MANIFEST, case["set"]))
    assert any(case["expect"] in p for p in problems), problems


def test_unencrypted_backup_is_allowed_only_for_local_tests_with_a_reason():
    local = mutate(MANIFEST, {"/environment": "local_test", "/encryption": {"encrypted": False, "reason": "synthetic"}})
    assert bs.validate_manifest(local) == []
    no_reason = mutate(local, {"/encryption": {"encrypted": False}})
    assert any("needs a reason" in p for p in bs.validate_manifest(no_reason))
    staging = mutate(local, {"/environment": "staging"})
    assert any("staging backups must be encrypted" in p for p in bs.validate_manifest(staging))


# --- local dummy database dump and checksum mismatch ------------------------------
def dummy_manifest():
    db = bs.dummy_database()
    data = bs.dummy_dump(db)
    tables = [{"schema": n.split(".")[0], "table": n.split(".")[1], "rows": 5, "sha256": d}
              for n, d in sorted(bs.dummy_table_digests(db).items())]
    manifest = bs.build_manifest("uad-backup-dummy", "local_test", T0, "sqlite-dummy", "logical_dump",
                                 {"snapshot_at": T0}, tables, data,
                                 {"encrypted": False, "reason": "local synthetic test artifact; never stored"})
    return manifest, data


def test_local_dummy_dump_restores_with_matching_digests():
    manifest, data = dummy_manifest()
    assert bs.validate_manifest(manifest) == []
    assert bs.verify_artifact(manifest, data) == []
    restored = bs.dummy_restore(data)
    assert bs.verify_tables(manifest, bs.dummy_table_digests(restored)) == []


def test_checksum_mismatch_is_detected():
    manifest, data = dummy_manifest()
    flipped = bytearray(data)
    flipped[10] ^= 1
    assert bs.verify_artifact(manifest, bytes(flipped)) == ["artifact sha256 mismatch"]
    assert "artifact size" in bs.verify_artifact(manifest, data + b"\n")[0]
    restored = bs.dummy_restore(data)
    restored.execute("UPDATE user_data__devices SET tenant_id = 'changed' WHERE device_id = 'devices-0'")
    assert bs.verify_tables(manifest, bs.dummy_table_digests(restored)) == ["user_data.devices: sha256 mismatch after restore"]


def test_dump_refuses_anything_but_a_local_test_database():
    for database, environment in (("uad", "local_test"), ("uad_backup_test_x", "production"), ("postgres", "staging")):
        with pytest.raises(bs.StrategyError, match="refused"):
            bs.dump_target(database, environment)
    assert bs.dump_target("uad_backup_test_x", "local_test") == "uad_backup_test_x"


# --- tombstone and legal-hold restore reconciliation (#1081 engine) --------------
def test_restore_reconciliation_with_tombstones_and_legal_hold():
    r = bs.retention
    scenario = CASES["restore_scenario"]
    tenant = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001"
    records = {s["id"]: r.Record(s["id"], tenant, r.RetentionClass.RAW_DATA, datetime.fromisoformat(s["created_at"]),
                                 bs.sha256_bytes(s["id"].encode())) for s in scenario["records"]}
    clock = r.VirtualClock(datetime(2026, 2, 25, tzinfo=timezone.utc))
    engine = r.RetentionEngine(clock)
    engine.set_policy(r.TenantPolicy(tenant, {c: timedelta(days=30) for c in r.RetentionClass}))
    for s in scenario["records"]:
        if s["after_backup"] in ("tombstoned", "tombstoned_then_held"):
            engine.add(records[s["id"]])
    engine.sweep(dry_run=False)  # 2026-02-25: both are past 30 days and get tombstones
    held = next(s["id"] for s in scenario["records"] if s["after_backup"] == "tombstoned_then_held")
    engine.place_hold(r.LegalHold("hold-synthetic", tenant, "record", held, clock.now()))
    clock.advance(timedelta(days=18))  # restore on 2026-03-15
    report = bs.reconcile(engine, "uad-backup-synthetic-2026-02-01", list(records.values()))
    assert (list(report.kept), list(report.removed), list(report.held)) == \
           (scenario["expect"]["kept"], scenario["expect"]["removed"], scenario["expect"]["held"])


# --- receipts --------------------------------------------------------------------------
def test_receipt_is_secret_free_and_bound_to_its_manifest():
    manifest, data = dummy_manifest()
    receipt = bs.build_receipt(manifest, {"artifact_sha256": bs.verify_artifact(manifest, data)}, None, T0)
    assert receipt["promotable"] and bs.validate_receipt(receipt, manifest) == []
    assert bs.find_secrets(receipt) == []
    other = mutate(manifest, {"/backup_id": "another"})
    assert any("does not belong" in p for p in bs.validate_receipt(receipt, other))
    leaked = mutate(receipt, {"/note": "SAMPLE:dsn"})
    assert any("connection string" in p for p in bs.validate_receipt(leaked, manifest))
    forged = mutate(receipt, {"/checks/0/outcome": "fail"})
    assert any("cannot be promotable" in p for p in bs.validate_receipt(forged, manifest))


def test_failed_check_makes_a_receipt_not_promotable():
    manifest, data = dummy_manifest()
    receipt = bs.build_receipt(manifest, {"artifact_sha256": ["artifact sha256 mismatch"]}, None, T0)
    assert receipt["promotable"] is False and receipt["checks"][0]["outcome"] == "fail"


# --- no production operation, no committed secrets ------------------------------------
def test_no_production_backup_operation_and_no_committed_key_material():
    code = "\n".join(p.read_text() for p in HERE.glob("*.py") if p.name != Path(__file__).name)
    code += "\n".join(p.read_text() for p in HERE.glob("*.sql"))
    for forbidden in ("pg_basebackup", "archive_command", "aws s3", "gsutil", "boto3", "azcopy", "restic", "ALTER SYSTEM"):
        assert forbidden not in code, forbidden
    for path in [*HERE.rglob("*"), *FIXTURES.rglob("*")]:
        assert path.suffix not in (".pem", ".key", ".p12") and path.name != ".gitleaksignore", path
        if path.is_file() and path.suffix in (".json", ".sql", ".md"):
            text = path.read_text()
            assert not re.search(r"-----BEGIN [A-Z ]*KEY-----", text), path
    for fixture in FIXTURES.glob("*.json"):
        document = json.loads(fixture.read_text())
        assert bs.find_secrets(document) == [], fixture.name


def test_contract_states_mapping_and_boundaries():
    assert "`db/backup/strategy/`" in CONTRACT and "`database/backup/strategy/`" in CONTRACT
    for word in ("uad_backup_reader", "BYPASSRLS", "kms://", "start_lsn", "reconcile_restore", "no production backup"):
        assert word in CONTRACT, word


def test_no_duplicate_bare_module_names_and_no_db_directory():
    assert not (ROOT / "db").exists()
    for name in ("backup_strategy.py", "verify_db_backup_strategy.py", "test_db_backup_strategy.py"):
        found = [p for p in ROOT.rglob(name) if ".git" not in p.parts]
        assert found == [HERE / name], found


@pytest.mark.skipif(live.base.admin_from_env() is None,
                    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_pg_dump_restore_and_reconciliation():
    report = live.run_live(live.base.admin_from_env(), log=lambda *_: None)
    assert report["receipt"]["promotable"] and bs.validate_manifest(report["manifest"]) == []
