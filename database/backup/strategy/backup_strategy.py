"""Backup coverage, manifests, receipts and restore checks (UAD-E14-WP15-T01, #1082).

Contract: docs/architecture/contracts/e14-15-backup-strategy.md.
Standard library only (Python 3.12+).

This module never performs a production backup. It builds and validates
manifests and receipts, verifies checksums, validates encryption metadata
(references to KMS keys only, never key material), makes a local dummy dump
for tests, and reconciles a restored snapshot with the #1081 retention engine
(tombstones and legal holds) before promotion. dump_target() refuses any
target that is not an explicitly local test database.
"""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sqlite3

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")
MANIFEST_VERSION = "1.0.0"
AEAD_SCHEMES = ("aes-256-gcm", "chacha20-poly1305", "age-x25519")
ENVIRONMENTS = ("local_test", "staging", "production")
KEY_REF = re.compile(r"^(kms|vault)://[a-z0-9][a-z0-9-]*/[A-Za-z0-9/_.:-]+$")
LSN = re.compile(r"^[0-9A-F]{1,8}/[0-9A-F]{1,8}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
TEST_DATABASE = re.compile(r"^uad_backup_test_[a-z0-9_]+$")

# Field names that would carry secrets. Matched case-insensitively, at any depth.
SECRET_KEYS = re.compile(r"(password|passphrase|secret|private_?key|access_?key|api_?key|token|"
                         r"^dek$|data_?key|key_?material|plaintext_?key|credential)", re.I)
# Values that look like secrets wherever they appear.
SECRET_VALUES = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*(PRIVATE )?KEY-----"), "PEM key block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "cloud access key id"),
    (re.compile(r"postgres(ql)?://[^\s/:@]+:[^\s@]+@"), "connection string with a password"),
    (re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}"), "long opaque string (possible key material)"),
)
# Fields whose values are expected to be long hex digests or references.
DIGEST_FIELDS = re.compile(r"(sha256|_lsn|^lsn$|_ref)$", re.I)


class StrategyError(ValueError):
    pass


def _load_retention():
    spec = importlib.util.spec_from_file_location("retention_policy", ROOT / "database/retention/retention_policy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


retention = _load_retention()


def canonical_sha256(document):
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Secret scanning
# ---------------------------------------------------------------------------
def find_secrets(document, path="$"):
    """Return findings like '$.encryption.kms.secret: secret-like field name'."""
    findings = []
    if isinstance(document, dict):
        for key, value in document.items():
            child = f"{path}.{key}"
            if SECRET_KEYS.search(str(key)):
                findings.append(f"{child}: secret-like field name")
            if isinstance(value, str) and not DIGEST_FIELDS.search(str(key)):
                findings += _scan_value(child, value)
            elif isinstance(value, str) and DIGEST_FIELDS.search(str(key)):
                findings += [f"{child}: {label}" for rx, label in SECRET_VALUES[:3] if rx.search(value)]
            else:
                findings += find_secrets(value, child)
    elif isinstance(document, list):
        for i, item in enumerate(document):
            findings += find_secrets(item, f"{path}[{i}]")
    elif isinstance(document, str):
        findings += _scan_value(path, document)
    return findings


def _scan_value(path, value):
    return [f"{path}: {label}" for rx, label in SECRET_VALUES if rx.search(value)]


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------
def validate_encryption(encryption, environment):
    problems = []
    if not isinstance(encryption, dict):
        return ["encryption must be an object"]
    if environment == "local_test" and encryption.get("encrypted") is False:
        if not encryption.get("reason"):
            problems.append("an unencrypted local_test backup needs a reason")
        if set(encryption) - {"encrypted", "reason"}:
            problems.append("an unencrypted backup carries no key references")
        return problems
    if encryption.get("encrypted") is not True:
        return [f"{environment} backups must be encrypted"]
    if encryption.get("scheme") not in AEAD_SCHEMES:
        problems.append(f"scheme must be an AEAD scheme {list(AEAD_SCHEMES)}")
    kms = encryption.get("kms")
    if not isinstance(kms, dict):
        return problems + ["kms reference is required"]
    if not KEY_REF.fullmatch(str(kms.get("key_ref", ""))):
        problems.append("kms.key_ref must be a reference like kms://<provider>/<alias>, never key material")
    if not kms.get("key_version"):
        problems.append("kms.key_version is required")
    if "wrapped_key_ref" in kms and not KEY_REF.fullmatch(str(kms["wrapped_key_ref"])):
        problems.append("kms.wrapped_key_ref must be a reference")
    if set(kms) - {"provider", "key_ref", "key_version", "wrapped_key_ref"}:
        problems.append(f"unexpected kms fields {sorted(set(kms) - {'provider', 'key_ref', 'key_version', 'wrapped_key_ref'})}")
    if not SHA256.fullmatch(str(encryption.get("ciphertext_sha256", ""))):
        problems.append("ciphertext_sha256 is required for an encrypted artifact")
    return problems


def validate_manifest(manifest):
    """Return a list of problems (empty means the manifest is valid)."""
    problems = [f"secret: {f}" for f in find_secrets(manifest)]
    required = {"manifest_version", "backup_id", "environment", "created_at", "server_version", "method",
                "retention_class", "recovery_point", "coverage", "artifact", "encryption"}
    missing = required - set(manifest)
    if missing:
        return problems + [f"missing fields {sorted(missing)}"]
    if manifest["manifest_version"] != MANIFEST_VERSION:
        problems.append(f"manifest_version must be {MANIFEST_VERSION}")
    if manifest["environment"] not in ENVIRONMENTS:
        problems.append(f"environment must be one of {list(ENVIRONMENTS)}")
    if manifest["method"] not in ("logical_dump", "base_backup_with_wal"):
        problems.append("method must be logical_dump or base_backup_with_wal")
    if manifest["retention_class"] != "platform_backups":
        problems.append("retention_class must be platform_backups (#1081)")
    rp = manifest["recovery_point"]
    if manifest["method"] == "base_backup_with_wal":
        if not (LSN.fullmatch(str(rp.get("start_lsn", ""))) and LSN.fullmatch(str(rp.get("stop_lsn", "")))):
            problems.append("a base backup needs start_lsn and stop_lsn (X/X)")
        elif _lsn(rp["stop_lsn"]) < _lsn(rp["start_lsn"]):
            problems.append("stop_lsn is before start_lsn")
        if not rp.get("wal_archive_ref"):
            problems.append("a base backup needs wal_archive_ref for point-in-time recovery")
    elif not rp.get("snapshot_at"):
        problems.append("a logical dump needs recovery_point.snapshot_at")
    coverage = manifest["coverage"]
    if tuple(coverage.get("schemas", ())) != SCHEMAS:
        problems.append(f"coverage.schemas must be exactly {list(SCHEMAS)}")
    for table in coverage.get("tables", []):
        if table.get("schema") not in SCHEMAS:
            problems.append(f"table {table.get('schema')}.{table.get('table')} is outside the three schemas")
        if not SHA256.fullmatch(str(table.get("sha256", ""))):
            problems.append(f"table {table.get('table')}: sha256 required")
    if not coverage.get("tables"):
        problems.append("coverage.tables must list every table")
    artifact = manifest["artifact"]
    if not SHA256.fullmatch(str(artifact.get("sha256", ""))) or not isinstance(artifact.get("bytes"), int):
        problems.append("artifact needs sha256 and bytes")
    problems += validate_encryption(manifest["encryption"], manifest["environment"])
    return problems


def _lsn(value):
    high, low = value.split("/")
    return (int(high, 16) << 32) + int(low, 16)


def verify_artifact(manifest, data):
    """Checksum check of the stored bytes against the manifest."""
    problems = []
    if len(data) != manifest["artifact"]["bytes"]:
        problems.append(f"artifact size {len(data)} != manifest {manifest['artifact']['bytes']}")
    if sha256_bytes(data) != manifest["artifact"]["sha256"]:
        problems.append("artifact sha256 mismatch")
    return problems


def verify_tables(manifest, restored_digests):
    """Compare per-table digests of a restored copy with the manifest."""
    expected = {f"{t['schema']}.{t['table']}": t["sha256"] for t in manifest["coverage"]["tables"]}
    problems = [f"{name}: missing after restore" for name in sorted(set(expected) - set(restored_digests))]
    problems += [f"{name}: sha256 mismatch after restore" for name in sorted(expected)
                 if name in restored_digests and restored_digests[name] != expected[name]]
    problems += [f"{name}: not in the manifest" for name in sorted(set(restored_digests) - set(expected))]
    return problems


def build_manifest(backup_id, environment, created_at, server_version, method, recovery_point, tables, data,
                   encryption):
    return {
        "manifest_version": MANIFEST_VERSION, "backup_id": backup_id, "environment": environment,
        "created_at": created_at, "server_version": server_version, "method": method,
        "retention_class": "platform_backups", "recovery_point": recovery_point,
        "coverage": {"schemas": list(SCHEMAS), "tables": tables},
        "artifact": {"bytes": len(data), "sha256": sha256_bytes(data)},
        "encryption": encryption,
    }


# ---------------------------------------------------------------------------
# Receipt
# ---------------------------------------------------------------------------
def build_receipt(manifest, checks, reconciliation, verified_at):
    """checks: {name: problems list}. reconciliation: a retention RestoreReport or None."""
    receipt = {
        "receipt_version": MANIFEST_VERSION, "backup_id": manifest["backup_id"],
        "manifest_sha256": canonical_sha256(manifest), "verified_at": verified_at,
        "checks": [{"name": name, "outcome": "pass" if not problems else "fail", "problems": problems}
                   for name, problems in checks.items()],
        "promotable": all(not p for p in checks.values()),
    }
    if reconciliation is not None:
        receipt["restore_reconciliation"] = {
            "at": reconciliation.at.isoformat(), "kept": len(reconciliation.kept),
            "removed": len(reconciliation.removed), "held": len(reconciliation.held)}
    return receipt


def validate_receipt(receipt, manifest):
    problems = [f"secret: {f}" for f in find_secrets(receipt)]
    if receipt.get("manifest_sha256") != canonical_sha256(manifest):
        problems.append("receipt does not belong to this manifest (manifest_sha256 differs)")
    if receipt.get("promotable") and any(c["outcome"] != "pass" for c in receipt.get("checks", [])):
        problems.append("a receipt with a failed check cannot be promotable")
    if not receipt.get("checks"):
        problems.append("a receipt needs checks")
    return problems


# ---------------------------------------------------------------------------
# Restore reconciliation (#1081 retention engine)
# ---------------------------------------------------------------------------
def reconcile(engine, backup_id, snapshot_records):
    """Return the retention RestoreReport: removed records are never promoted; held ones stay."""
    return engine.reconcile_restore(backup_id, snapshot_records)


# ---------------------------------------------------------------------------
# Local dummy dump (tests only)
# ---------------------------------------------------------------------------
def dump_target(database, environment):
    """Guard: this module only dumps explicitly local test databases."""
    if environment != "local_test" or not TEST_DATABASE.fullmatch(database):
        raise StrategyError("refused: only local_test databases named uad_backup_test_* may be dumped here")
    return database


def dummy_database(rows_per_table=5):
    """A synthetic SQLite stand-in with one table per schema: <schema>__<table>."""
    db = sqlite3.connect(":memory:")
    for schema, table, columns in (("user_data", "devices", "device_id TEXT PRIMARY KEY, tenant_id TEXT"),
                                   ("hardware_catalog", "products", "product_id TEXT PRIMARY KEY, title TEXT"),
                                   ("software_catalog", "software_products", "product_id TEXT PRIMARY KEY, name TEXT")):
        db.execute(f"CREATE TABLE {schema}__{table} ({columns})")
        db.executemany(f"INSERT INTO {schema}__{table} VALUES (?, ?)",
                       [(f"{table}-{i}", f"synthetic-{table}-{i}") for i in range(rows_per_table)])
    db.commit()
    return db


def dummy_table_digests(db):
    digests = {}
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"):
        rows = db.execute(f"SELECT * FROM {name} ORDER BY 1").fetchall()
        schema, table = name.split("__")
        digests[f"{schema}.{table}"] = hashlib.sha256(json.dumps(rows).encode()).hexdigest()
    return digests


def dummy_dump(db, database="uad_backup_test_dummy"):
    dump_target(database, "local_test")
    return "\n".join(db.iterdump()).encode()


def dummy_restore(data):
    db = sqlite3.connect(":memory:")
    db.executescript(data.decode())
    return db


def now_iso():
    return datetime.now(timezone.utc).isoformat()
