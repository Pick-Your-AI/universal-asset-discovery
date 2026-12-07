"""Offline stdlib-only contract verification suite for UAD-E14-WP15-T01-ST02 (#1102).

Verifies the Backup Strategy contract
(``docs/architecture/contracts/e14-15-backup-strategy.md``) and parent T01
implementation (``database/backup/strategy/backup_strategy.py``,
``verify_db_backup_strategy.py``, ``backup_role.sql``,
``backup_role_rollback.sql``, #1082) against the sibling ST01 synthetic
fixtures under ``tests/fixtures/uad/e14/backup/strategy/`` (#1101) and the
#1081 retention engine (``database/retention/retention_policy.py``).

Package-specific invariant verified:
    Document storage boundaries, recovery points and manifest; exclude secrets
    from receipts; no production backup operation.

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
zero live network, synthetic data only. Records explicit unexercised
capabilities without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

ISSUE_NUMBER = 1102
WORK_ITEM_ID = "UAD-E14-WP15-T01-ST02"
PARENT_ISSUE_NUMBER = 1082
PARENT_WORK_ITEM_ID = "UAD-E14-WP15-T01"
SIBLING_ISSUE_NUMBER = 1101
SIBLING_WORK_ITEM_ID = "UAD-E14-WP15-T01-ST01"
CONTRACT_NAME = "uad.e14.backup.strategy"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Document storage boundaries, recovery points and manifest; exclude secrets "
    "from receipts; no production backup operation."
)

T01_DIR = ROOT / "database" / "backup" / "strategy"
STRATEGY_MODULE_PATH = T01_DIR / "backup_strategy.py"
VERIFIER_PATH = T01_DIR / "verify_db_backup_strategy.py"
PARENT_TEST_PATH = T01_DIR / "test_db_backup_strategy.py"
ROLE_SQL_PATH = T01_DIR / "backup_role.sql"
ROLE_ROLLBACK_SQL_PATH = T01_DIR / "backup_role_rollback.sql"
RETENTION_MODULE_PATH = ROOT / "database" / "retention" / "retention_policy.py"
STORAGE_VERIFIER_PATH = ROOT / "database" / "architecture" / "storage" / "verify_storage.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "backup" / "strategy"
MANIFEST_VALID_PATH = FIXTURE_DIR / "manifest_valid.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected-output.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp15_st01_backup_strategy.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-15-backup-strategy.md"
BACKUP_OPS_DOC_PATH = ROOT / "docs" / "operations" / "backup-and-recovery.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP15-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP15-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP15-T01-ST02.md"

STACK_SQL_PATHS: tuple[Path, ...] = (
    ROOT / "database" / "architecture" / "storage" / "storage.sql",
    ROOT / "database" / "user_data" / "tables" / "user_data_tables.sql",
    ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql",
    ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql",
    ROLE_SQL_PATH,
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "boto3",
        "botocore",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "ssl",
        "urllib3",
    }
)

FORBIDDEN_PROD_BACKUP_TOKENS: tuple[str, ...] = (
    "pg_basebackup",
    "archive_command",
    "pg_receivewal",
    "aws s3",
    "gsutil",
    "boto3",
    "azcopy",
    "restic",
    "ALTER SYSTEM",
    "CREATE SUBSCRIPTION",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-PG16-DUMP-AND-RLS-BACKUP",
        "area": "Live PostgreSQL 16+ pg_dump as uad_backup_reader and cluster role DDL",
        "detail": (
            "UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset in offline mode, so "
            "live PostgreSQL 16+ execution of storage.sql, table migrations, backup_role.sql "
            "(BYPASSRLS / NOLOGIN), pg_dump --role=uad_backup_reader, uad_tenant_reader "
            "denial, and pg_current_wal_lsn() is exercised via static checks and an offline "
            "PG16 mirror rather than a running PostgreSQL server."
        ),
        "evidence_ref": "database/backup/strategy/verify_db_backup_strategy.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-BACKUP-JOB-AND-WAL-ARCHIVING",
        "area": "Production base backup, WAL archiving, backup login role, and object storage",
        "detail": (
            "Per Contract Sections 1 and 8, there is no production backup operation in T01/ST02: "
            "scheduled pg_basebackup, continuous WAL archiving (wal_archive_ref), backup host "
            "login role provisioning, and remote object storage uploads are intentionally absent."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "There is no production backup operation in this work.",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-KMS-OR-VAULT-ENCRYPTION",
        "area": "Live KMS/Vault key wrapping, AEAD encryption, and ciphertext digest verification",
        "detail": (
            "backup_strategy.py validates AEAD scheme names, kms:// and vault:// reference URIs, "
            "wrapped_key_ref format, and ciphertext_sha256 shape offline without calling a live "
            "KMS/Vault service or decrypting encrypted backup byte streams."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "Encryption metadata holds references only",
    },
    {
        "capability_id": "UNEXERCISED-EVENT-TRIGGERS-AND-EXTENSIONS-RESTORE",
        "area": "Database-wide event triggers (#1016, #1019) and btree_gist extension restore",
        "detail": (
            "pg_dump --schema omits database-wide event triggers and extensions such as btree_gist; "
            "Contract Section 8 notes a full restore applies those migrations before loading data."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "btree_gist",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-BACKUPS-TTL-VALUE",
        "area": "Numeric TTL configuration for RetentionClass.PLATFORM_BACKUPS (ADR 0003)",
        "detail": (
            "Concrete numeric retention duration for platform_backups is undecided in ADR 0003 "
            "and Contract Section 8; offline reconciliation tests inject explicit TenantPolicy TTLs."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "ADR 0003",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "Nested tests/contracts/uad/e14/backup/strategy/ deliverable directory layout",
        "detail": (
            "Work-item prompt names tests/contracts/uad/e14/backup/strategy/, while this suite is "
            "delivered at the globally unique flat contract path "
            "tests/contracts/test_e14_wp15_st02_backup_strategy_contract.py with zero __init__.py "
            "files added under tests/contracts/."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP15-T01-ST02.md",
        "contract_keyword": "tests/contracts/uad/e14/backup/strategy/",
    },
)


def _load_module(module_name: str, path: Path) -> Any:
    """Load a Python module from path, registering sys.modules before exec_module."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot build module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


bs = _load_module("backup_strategy_st02_1102", STRATEGY_MODULE_PATH)
live = _load_module("verify_db_backup_strategy_st02_1102", VERIFIER_PATH)
retention = _load_module("retention_policy_st02_1102", RETENTION_MODULE_PATH)

MANIFEST_VALID: dict[str, Any] = json.loads(MANIFEST_VALID_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DATA: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
ROLE_SQL: str = ROLE_SQL_PATH.read_text(encoding="utf-8")
ROLE_ROLLBACK_SQL: str = ROLE_ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
BACKUP_OPS_DOC: str = BACKUP_OPS_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

# Synthetic secret-shaped samples constructed at runtime; never committed in JSON.
RUNTIME_SAMPLES: dict[str, str] = {
    "SAMPLE:pem": "-----BEGIN " + "PRIVATE KEY-----\nsynthetic-sample\n-----END " + "PRIVATE KEY-----",
    "SAMPLE:dsn": "postgresql://backup:" + "synthetic-not-a-password" + "@db.invalid/uad",
    "SAMPLE:opaque_key": "Q" * 20 + "z" * 20 + "9" * 4,
    "SAMPLE:aws_key_id": "AKIA" + "0" * 16,
    "SAMPLE:word": "synthetic-sample",
}


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capabilities outside offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract test executes 100% offline with zero network/subprocesses."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: socket.create_connection forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urllib.request.urlopen forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess.run forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess.Popen forbidden"),
        ),
    ):
        yield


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
) -> tuple[dict[str, Any], bytes, sqlite3.Connection]:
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


def _md5_uuid(tag: str) -> str:
    digest = hashlib.md5(tag.encode("utf-8")).hexdigest()
    return f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


class _OfflinePgBackupDb:
    """Offline PostgreSQL 16+ mirror for verify_db_backup_strategy.run_live()."""

    def __init__(self, state: dict[str, Any], dbname: str) -> None:
        self.state = state
        self.dbname = dbname

    def _tables(self) -> dict[str, list[tuple[Any, ...]]]:
        return self.state["databases"].setdefault(self.dbname, {})

    def run(self, sql: str, single_transaction: bool = False) -> str:
        stripped = sql.strip()
        if "SET ROLE uad_backup_reader;" in stripped and "INSERT INTO user_data.tenants" in stripped:
            raise live.base.SqlError("ERROR:  42501: permission denied for table tenants")

        if stripped.startswith("-- Least-privilege backup role"):
            self.state["roles"].add("uad_backup_reader")
            return ""

        if "CREATE SCHEMA IF NOT EXISTS user_data" in stripped or "CREATE SCHEMA user_data" in stripped:
            tables = self._tables()
            for name in (
                "user_data.tenants",
                "user_data.devices",
                "user_data.raw_envelopes",
                "hardware_catalog.vendors",
                "software_catalog.software_products",
            ):
                tables.setdefault(name, [])
            return ""

        if "CREATE TABLE" in stripped and "user_data." in stripped:
            return ""
        if "CREATE TABLE" in stripped and ("hardware_catalog." in stripped or "software_catalog." in stripped):
            return ""

        if "INSERT INTO user_data.tenants" in stripped and "generate_series(1, 6)" in stripped:
            tables = self._tables()
            tables["user_data.tenants"] = [(live.TENANT,)]
            tables["user_data.devices"] = [(_md5_uuid(f"bd{d}"), live.TENANT) for d in range(1, 4)]
            base_ts = datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
            tables["user_data.raw_envelopes"] = [
                (
                    _md5_uuid(f"be{i}"),
                    live.TENANT,
                    _md5_uuid(f"bd{1 + i % 3}"),
                    _md5_uuid("s"),
                    f"backup-r{i}",
                    (base_ts + timedelta(days=10 * i) - timedelta(seconds=1)).isoformat(),
                    (base_ts + timedelta(days=10 * i)).isoformat(),
                    "fixture-1",
                    "1.0.0",
                    json.dumps({"i": i}),
                    hashlib.md5(f"bp{i}".encode("utf-8")).hexdigest()
                    + hashlib.md5(f"bq{i}".encode("utf-8")).hexdigest(),
                )
                for i in range(1, 7)
            ]
            tables["hardware_catalog.vendors"] = [("uad-hw-ven:example", "Example Manufacturer")]
            tables["software_catalog.software_products"] = [
                (_md5_uuid("bsp"), "Example Publisher", "Example App", "synthetic", "prod-1")
            ]
            return ""

        if stripped == "SELECT pg_current_wal_lsn();":
            return "0/3000028"

        if "FROM pg_class c JOIN pg_namespace n" in stripped and "relkind = 'r'" in stripped:
            return "\n".join(sorted(self._tables()))

        m_digest = re.search(r"FROM ([a-z_]+\.[a-z_]+) t;$", stripped)
        if m_digest:
            tname = m_digest.group(1)
            rows = self._tables()[tname]
            canonical = "\n".join(sorted(str(row) for row in rows))
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            return f"{len(rows)} {digest}"

        if stripped.startswith("-- offline-synthetic-pg-dump"):
            payload = json.loads(stripped.splitlines()[1])
            self.state["databases"][self.dbname] = {
                k: [tuple(r) for r in v] for k, v in payload.items()
            }
            return ""

        if "FROM user_data.raw_envelopes ORDER BY ingested_at;" in stripped:
            rows = sorted(self._tables()["user_data.raw_envelopes"], key=lambda r: r[6])
            lines = []
            for r in rows:
                ing = datetime.fromisoformat(r[6]).strftime("%Y-%m-%dT%H:%M:%S")
                lines.append(f"{r[0]} {ing} {r[10]}")
            return "\n".join(lines)

        raise AssertionError(f"Unhandled SQL in _OfflinePgBackupDb: {stripped[:120]}")


class _OfflinePgBackupAdmin:
    """Offline PostgreSQL 16+ admin adapter compatible with verify_db_backup_strategy."""

    def __init__(self, *, server_version_num: int = 160016, container: str = "uad-pg-test") -> None:
        self.container = container
        self.user = "postgres"
        self.dsn = ""
        self.server_version_num = server_version_num
        self.commands: list[str] = []
        self.created_dbs: list[str] = []
        self.dropped_dbs: list[str] = []
        self.state: dict[str, Any] = {"databases": {}, "roles": {"uad_tenant_reader"}}

    def run(self, sql: str, single_transaction: bool = False) -> str:
        stripped = sql.strip()
        self.commands.append(stripped)
        if stripped == "SHOW server_version_num;":
            return str(self.server_version_num)
        if stripped == "SHOW server_version;":
            return "16.16 (synthetic)"
        m_create = re.match(r'^CREATE DATABASE "([^"]+)";$', stripped)
        if m_create:
            dbname = m_create.group(1)
            self.created_dbs.append(dbname)
            self.state["databases"][dbname] = {}
            return ""
        m_drop = re.match(r'^DROP DATABASE IF EXISTS "([^"]+)";$', stripped)
        if m_drop:
            dbname = m_drop.group(1)
            self.dropped_dbs.append(dbname)
            self.state["databases"].pop(dbname, None)
            return ""
        if "DROP ROLE" in stripped:
            self.state["roles"].clear()
            return ""
        raise AssertionError(f"Unhandled admin SQL: {stripped}")

    def on(self, database: str) -> _OfflinePgBackupDb:
        return _OfflinePgBackupDb(self.state, database)

    def make_pg_dump_mock(self) -> Any:
        def _fake_subprocess_run(cmd: list[str], capture_output: bool = True, timeout: int = 300) -> Any:
            assert cmd[:3] == ["docker", "exec", self.container]
            role_arg = next(arg for arg in cmd if arg.startswith("--role="))
            role = role_arg.split("=", 1)[1]
            dbname = cmd[cmd.index("-d") + 1]
            assert "--schema=user_data" in cmd
            assert "--schema=hardware_catalog" in cmd
            assert "--schema=software_catalog" in cmd
            if role == "uad_tenant_reader":
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    stdout=b"",
                    stderr=b"pg_dump: error: query failed: ERROR:  permission denied for table raw_envelopes\n",
                )
            if role == "uad_backup_reader":
                dump_body = (
                    "-- offline-synthetic-pg-dump\n"
                    + json.dumps(self.state["databases"][dbname], sort_keys=True)
                ).encode("utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout=dump_body, stderr=b"")
            raise AssertionError(f"Unexpected pg_dump role: {role!r}")

        return _fake_subprocess_run


# --- 1. Layout, stdlib-only / offline / synthetic gates --------------------


def test_layout_no_db_dir_no_init_and_synthetic_hygiene() -> None:
    """Verify deliverables, path mapping, absence of db/__init__.py, and hygiene."""
    required = (
        STRATEGY_MODULE_PATH,
        VERIFIER_PATH,
        PARENT_TEST_PATH,
        ROLE_SQL_PATH,
        ROLE_ROLLBACK_SQL_PATH,
        RETENTION_MODULE_PATH,
        STORAGE_VERIFIER_PATH,
        MANIFEST_VALID_PATH,
        CASES_PATH,
        EXPECTED_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        BACKUP_OPS_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required:
        assert path.is_file(), f"Missing required path: {path}"

    assert not (ROOT / "db").exists()
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if no_init_dir.exists():
            assert not (no_init_dir / "__init__.py").exists(), no_init_dir

    for fname in ("backup_strategy.py", "verify_db_backup_strategy.py", "test_db_backup_strategy.py"):
        matches = [p for p in ROOT.rglob(fname) if ".git" not in p.parts]
        assert matches == [T01_DIR / fname], matches

    assert CASES_DATA["contract"] == CONTRACT_NAME
    assert CASES_DATA["contract_version"] == CONTRACT_VERSION
    assert CASES_DATA["synthetic"] is True
    for payload in (EXPECTED_DATA, CONTROLS_DATA):
        assert payload["contract"] == CONTRACT_NAME
        assert payload["contract_version"] == CONTRACT_VERSION
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    for path in [*T01_DIR.rglob("*"), *FIXTURE_DIR.rglob("*")]:
        assert path.suffix not in (".pem", ".key", ".p12"), path
        assert path.name != ".gitleaksignore", path
        if path.is_file() and path.suffix in (".json", ".md", ".sql"):
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"-----BEGIN [A-Z0-9 ]*(PRIVATE )?KEY-----", text), path
        if path.is_file() and path.suffix == ".json":
            doc = json.loads(path.read_text(encoding="utf-8"))
            assert bs.find_secrets(doc) == [], f"Secret scanner flagged {path.name}"


def test_stdlib_only_imports_and_sys_modules_registration() -> None:
    """Verify parent modules and this suite use stdlib-only imports and register sys.modules."""
    stdlib_names = set(sys.stdlib_module_names)
    for mod_path in (STRATEGY_MODULE_PATH, VERIFIER_PATH, RETENTION_MODULE_PATH):
        tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=mod_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib_names and top not in FORBIDDEN_RUNTIME_IMPORTS, alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib_names and top not in FORBIDDEN_RUNTIME_IMPORTS, node.module

    suite_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=Path(__file__).name)
    allowed_non_stdlib = {"pytest"}
    for node in ast.walk(suite_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names or top in allowed_non_stdlib, top
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names or top in allowed_non_stdlib, top

    assert sys.modules["backup_strategy_st02_1102"] is bs
    assert sys.modules["verify_db_backup_strategy_st02_1102"] is live
    assert sys.modules["retention_policy_st02_1102"] is retention


# --- 2. Package invariant & documentation contract traceability -------------


def test_contract_and_ops_docs_enforce_package_invariant() -> None:
    """Verify docs specify storage boundaries, recovery points, manifest, secrets, no prod op."""
    assert PACKAGE_INVARIANT in ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "`db/backup/strategy/`" in CONTRACT_DOC and "`database/backup/strategy/`" in CONTRACT_DOC
    for required_term in (
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "platform_backups",
        "uad_backup_reader",
        "NOLOGIN",
        "BYPASSRLS",
        "REPLICATION",
        "base_backup_with_wal",
        "start_lsn",
        "stop_lsn",
        "wal_archive_ref",
        "logical_dump",
        "snapshot_at",
        "lsn_at_start",
        "aes-256-gcm",
        "chacha20-poly1305",
        "age-x25519",
        "kms://",
        "vault://",
        "wrapped_key_ref",
        "ciphertext_sha256",
        "find_secrets()",
        "validate_receipt()",
        "reconcile_restore",
        "There is no production backup operation in this work.",
    ):
        assert required_term in CONTRACT_DOC, f"Missing term in contract doc: {required_term!r}"

    for ops_term in ("Encrypt", "isolated environment", "expired/deleted record", "recovery point"):
        assert ops_term in BACKUP_OPS_DOC, ops_term

    for schema_name in bs.SCHEMAS:
        assert schema_name in THREE_COLLECTIONS_DOC, schema_name


# --- 3. Storage boundaries & least-privilege SQL role contract --------------


def test_storage_boundaries_and_least_privilege_sql_contract() -> None:
    """Verify backup_role.sql/rollback, schema coverage, and retention_class boundaries."""
    sql_contract = EXPECTED_DATA["least_privilege_sql_contract"]
    assert sql_contract["role_name"] == "uad_backup_reader"
    for clause in sql_contract["required_forward_clauses"]:
        assert clause in ROLE_SQL, clause
    for clause in sql_contract["required_rollback_clauses"]:
        assert clause in ROLE_ROLLBACK_SQL, clause

    role_statements = "\n".join(
        line for line in ROLE_SQL.splitlines() if not line.lstrip().startswith("--")
    )
    for forbidden in sql_contract["forbidden_operations"]:
        assert forbidden not in role_statements, forbidden
    for extra_forbidden in ("TRUNCATE", "GRANT ALL", "SUPERUSER", "CREATE TABLE", "ALTER TABLE"):
        assert extra_forbidden not in role_statements, extra_forbidden
    assert "NOLOGIN" in role_statements and "BYPASSRLS" in role_statements

    reordered_schemas = _apply_mutations(
        MANIFEST_VALID,
        changes={"/coverage/schemas": ["hardware_catalog", "user_data", "software_catalog"]},
    )
    assert any("coverage.schemas must be exactly" in p for p in bs.validate_manifest(reordered_schemas))

    subset_schemas = _apply_mutations(
        MANIFEST_VALID,
        changes={"/coverage/schemas": ["user_data", "hardware_catalog"]},
    )
    assert any("coverage.schemas must be exactly" in p for p in bs.validate_manifest(subset_schemas))

    for bad_class in ("raw_data", "projected_history", "audit_logs"):
        bad_manifest = _apply_mutations(MANIFEST_VALID, changes={"/retention_class": bad_class})
        assert any("platform_backups" in p for p in bs.validate_manifest(bad_manifest))

    assert list(live.STACK) == list(STACK_SQL_PATHS)


# --- 4. Recovery points validation (positive + edge negative controls) ------


def test_recovery_points_base_backup_and_logical_dump_boundaries() -> None:
    """Verify PITR LSN ordering/format, wal_archive_ref, and logical_dump snapshot_at."""
    equal_lsn = _apply_mutations(
        MANIFEST_VALID,
        changes={"/recovery_point/start_lsn": "1/A0000000", "/recovery_point/stop_lsn": "1/A0000000"},
    )
    assert bs.validate_manifest(equal_lsn) == []

    high_word_lt = _apply_mutations(
        MANIFEST_VALID,
        changes={"/recovery_point/start_lsn": "2/0", "/recovery_point/stop_lsn": "1/FFFFFFFF"},
    )
    assert any("stop_lsn is before start_lsn" in p for p in bs.validate_manifest(high_word_lt))

    lowercase_lsn = _apply_mutations(
        MANIFEST_VALID,
        changes={"/recovery_point/stop_lsn": "0/3000028a"},
    )
    assert any("start_lsn and stop_lsn" in p for p in bs.validate_manifest(lowercase_lsn))

    missing_wal = _apply_mutations(MANIFEST_VALID, deletes=["/recovery_point/wal_archive_ref"])
    assert any("wal_archive_ref" in p for p in bs.validate_manifest(missing_wal))

    logical_valid = _apply_mutations(
        MANIFEST_VALID,
        changes={
            "/method": "logical_dump",
            "/recovery_point": {"snapshot_at": "2026-02-01T02:00:00+00:00"},
        },
    )
    assert bs.validate_manifest(logical_valid) == []

    logical_empty_snapshot = _apply_mutations(
        MANIFEST_VALID,
        changes={"/method": "logical_dump", "/recovery_point": {"snapshot_at": ""}},
    )
    assert any("snapshot_at" in p for p in bs.validate_manifest(logical_empty_snapshot))


# --- 5. Manifest, encryption metadata & secret scanning ---------------------


def test_valid_manifest_matches_expected_contract() -> None:
    """Verify manifest_valid.json against expected-output.json and bind a valid receipt."""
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
    assert bs.find_secrets(receipt) == []


@pytest.mark.parametrize(
    "case",
    EXPECTED_DATA["encryption_valid_cases"],
    ids=[c["name"] for c in EXPECTED_DATA["encryption_valid_cases"]],
)
def test_encryption_metadata_valid_cases(case: dict[str, Any]) -> None:
    candidate = _apply_mutations(MANIFEST_VALID, changes=case["set"])
    assert bs.validate_manifest(candidate) == case["expect_problems"]
    assert bs.find_secrets(candidate) == []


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


def test_secret_scanner_coverage_and_digest_field_exemption() -> None:
    """Verify find_secrets catches secret-named keys and secret patterns at any depth."""
    for key_name in (
        "password",
        "passphrase",
        "secret",
        "private_key",
        "privateKey",
        "access_key",
        "api_key",
        "token",
        "dek",
        "data_key",
        "key_material",
        "plaintext_key",
        "credential",
    ):
        findings = bs.find_secrets({"nested": [{"item": {key_name: "synthetic"}}]})
        assert findings and "secret-like field name" in findings[0], (key_name, findings)

    # Digest/LSN/ref fields allow >=40-char opaque strings (e.g., sha256 or long KMS refs),
    # while still catching PEM blocks, AWS key IDs, and password-bearing DSNs.
    clean_ref = {
        "ciphertext_sha256": "a" * 64,
        "custom_ref": "kms://synthetic-kms/" + "a" * 44,
        "start_lsn": "0/3000028",
    }
    assert bs.find_secrets(clean_ref) == []
    assert any("cloud access key id" in f for f in bs.find_secrets({"custom_ref": RUNTIME_SAMPLES["SAMPLE:aws_key_id"]}))
    assert any("PEM key block" in f for f in bs.find_secrets({"custom_ref": RUNTIME_SAMPLES["SAMPLE:pem"]}))
    assert any("connection string" in f for f in bs.find_secrets({"custom_ref": RUNTIME_SAMPLES["SAMPLE:dsn"]}))


# --- 6. Local dummy DB dump, checksum mismatch & no-prod guard --------------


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


def test_no_production_backup_operation_in_module_sql_or_pg_dump_guard() -> None:
    """Confirm zero production backup tooling exists and live.pg_dump enforces dump_target."""
    module_and_sql = "\n".join(
        p.read_text(encoding="utf-8")
        for p in (*T01_DIR.glob("*.py"), *T01_DIR.glob("*.sql"))
        if p.name != PARENT_TEST_PATH.name
    )
    for forbidden in FORBIDDEN_PROD_BACKUP_TOKENS:
        assert forbidden not in module_and_sql, forbidden

    admin = _OfflinePgBackupAdmin()
    with pytest.raises(live.bs.StrategyError, match="refused"):
        live.pg_dump(admin, "uad_production", "uad_backup_reader")


# --- 7. Receipts & restore reconciliation (#1081 engine) --------------------


def test_restore_reconciliation_scenario_and_fail_closed_policy() -> None:
    """Verify tombstone/expiry/legal-hold precedence and fail-closed missing policy."""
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
            bs.sha256_bytes(rec["id"].encode("utf-8")),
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

    # Fail-closed control: missing tenant policy must raise PolicyError during reconcile.
    empty_engine = r.RetentionEngine(clock)
    with pytest.raises(r.PolicyError, match="no retention policy"):
        bs.reconcile(empty_engine, exp_meta["backup_id"], list(records.values()))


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


# --- 8. Offline end-to-end exercise of verify_db_backup_strategy.run_live() -


def test_verify_db_backup_strategy_run_live_and_main_offline() -> None:
    """Exercise verify_db_backup_strategy.run_live() and main() against an offline PG16 mirror."""
    admin = _OfflinePgBackupAdmin()
    logs: list[str] = []
    with unittest.mock.patch.object(subprocess, "run", side_effect=admin.make_pg_dump_mock()):
        report = live.run_live(admin, log=logs.append)

    manifest = report["manifest"]
    receipt = report["receipt"]
    assert manifest["environment"] == "local_test"
    assert manifest["method"] == "logical_dump"
    assert manifest["recovery_point"]["lsn_at_start"] == "0/3000028"
    assert bs.validate_manifest(manifest) == []
    assert bs.validate_receipt(receipt, manifest) == []
    assert receipt["promotable"] is True
    assert receipt["restore_reconciliation"]["kept"] == 4
    assert receipt["restore_reconciliation"]["removed"] == 1
    assert receipt["restore_reconciliation"]["held"] == 1
    assert len(logs) == 5
    assert len(admin.created_dbs) == 2
    assert set(admin.dropped_dbs) == set(admin.created_dbs)
    assert all(name.startswith("uad_backup_test_") for name in admin.created_dbs)

    # PostgreSQL version < 16 fails closed and still drops roles/cleanup.
    old_admin = _OfflinePgBackupAdmin(server_version_num=150008)
    with pytest.raises(AssertionError, match="PostgreSQL 16 or later required"):
        live.run_live(old_admin, log=lambda *_: None)

    # Verify CLI entrypoints: SKIP when unconfigured, PASS when configured, FAIL on SqlError.
    with unittest.mock.patch.object(live.base, "admin_from_env", return_value=None):
        assert live.main() == 2

    admin_ok = _OfflinePgBackupAdmin()
    with (
        unittest.mock.patch.object(live.base, "admin_from_env", return_value=admin_ok),
        unittest.mock.patch.object(subprocess, "run", side_effect=admin_ok.make_pg_dump_mock()),
    ):
        assert live.main() == 0

    with (
        unittest.mock.patch.object(live.base, "admin_from_env", return_value=admin_ok),
        unittest.mock.patch.object(live, "run_live", side_effect=live.base.SqlError("synthetic sql failure")),
    ):
        assert live.main() == 1


# --- 9. Scoped verification report & explicit unexercised capabilities ----


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP15-T01-ST02."""
    manifest, data, _ = _build_dummy_bundle()
    admin = _OfflinePgBackupAdmin()
    live_logs: list[str] = []
    with unittest.mock.patch.object(subprocess, "run", side_effect=admin.make_pg_dump_mock()):
        live_report = live.run_live(admin, log=live_logs.append)

    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e14_wp15_st02_backup_strategy_contract.py"
        ),
        "expected_exit_code": 0,
        "offline_only": True,
        "live_network_used": False,
        "live_postgresql_used": False,
        "valid_manifest_problems": bs.validate_manifest(MANIFEST_VALID),
        "dummy_artifact_problems": bs.verify_artifact(manifest, data),
        "dummy_table_problems": bs.verify_tables(manifest, bs.dummy_table_digests(bs.dummy_restore(data))),
        "live_mirror_promotable": live_report["receipt"]["promotable"],
        "live_mirror_logs": live_logs,
        "manifest_negative_controls_count": len(CASES_DATA["manifest_cases"]),
        "dummy_dump_cases_count": len(EXPECTED_DATA["dummy_dump_cases"]),
        "encryption_valid_cases_count": len(EXPECTED_DATA["encryption_valid_cases"]),
        "dump_target_controls_count": len(CONTROLS_DATA["dump_target_controls"]),
        "checksum_controls_count": len(CONTROLS_DATA["checksum_controls"]),
        "encryption_controls_count": len(CONTROLS_DATA["encryption_controls"]),
        "manifest_structure_controls_count": len(CONTROLS_DATA["manifest_structure_controls"]),
        "receipt_and_hygiene_controls_count": len(CONTROLS_DATA["receipt_and_hygiene_controls"]),
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify scoped report, assertions, and explicit unexercised capability traceability."""
    report = build_contract_verification_report()

    assert report["issue"] == 1102
    assert report["work_item"] == "UAD-E14-WP15-T01-ST02"
    assert report["parent_issue"] == 1082
    assert report["sibling_issue"] == 1101
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["expected_exit_code"] == 0
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_postgresql_used"] is False
    assert report["valid_manifest_problems"] == []
    assert report["dummy_artifact_problems"] == []
    assert report["dummy_table_problems"] == []
    assert report["live_mirror_promotable"] is True
    assert report["manifest_negative_controls_count"] == 14
    assert report["dummy_dump_cases_count"] == 3
    assert report["encryption_valid_cases_count"] == 6
    assert report["dump_target_controls_count"] == 7
    assert report["checksum_controls_count"] == 8
    assert report["encryption_controls_count"] == 10
    assert report["manifest_structure_controls_count"] == 8
    assert report["receipt_and_hygiene_controls_count"] == 9

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        ref_path = ROOT / item["evidence_ref"]
        assert ref_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in ref_path.read_text(encoding="utf-8"), item["capability_id"]
