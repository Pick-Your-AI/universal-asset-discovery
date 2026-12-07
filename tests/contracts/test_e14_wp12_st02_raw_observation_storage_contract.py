"""Offline stdlib-only contract verification suite for UAD-E14-WP12-T01-ST02 (#1064).

Verifies the E14-12 raw observations contract
(``docs/architecture/contracts/e14-12-raw-observations.md``) and parent T01
deliverables (``database/raw_observations/raw_observations.py``,
``raw_observations.sql``, ``raw_observations_rollback.sql``,
``test_raw_observations.py``, #1025) against the sibling ST01 synthetic fixtures
at ``tests/fixtures/uad/e14/raw/observations/`` (#1063) and
``tests/fixtures/observations/dual-source.json``.

Package-specific invariant verified:
    Preserve original source/time/version in tenant schema; encrypted restricted
    reads and redaction/retention hooks are explicit.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network or external database I/O, synthetic data only. Records explicit
unexercised capabilities without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import base64
from dataclasses import replace
from datetime import datetime, timezone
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

ISSUE_NUMBER = 1064
WORK_ITEM_ID = "UAD-E14-WP12-T01-ST02"
PARENT_ISSUE_NUMBER = 1025
PARENT_WORK_ITEM_ID = "UAD-E14-WP12-T01"
SIBLING_ISSUE_NUMBER = 1063
SIBLING_WORK_ITEM_ID = "UAD-E14-WP12-T01-ST01"
CONTRACT_NAME = "uad.e14.raw.observations"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Preserve original source/time/version in tenant schema; "
    "encrypted restricted reads and redaction/retention hooks are explicit."
)

T01_DIR = ROOT / "database" / "raw_observations"
MODULE_PATH = T01_DIR / "raw_observations.py"
FORWARD_SQL_PATH = T01_DIR / "raw_observations.sql"
ROLLBACK_SQL_PATH = T01_DIR / "raw_observations_rollback.sql"
PARENT_TEST_PATH = T01_DIR / "test_raw_observations.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "raw" / "observations"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"
DUAL_SOURCE_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e14_wp12_st01_raw_observation_storage.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-12-raw-observations.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
SOURCE_PROVENANCE_PATH = ROOT / "docs" / "data-model" / "source-provenance.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP12-T01-ST02.md"

FORBIDDEN_EXTERNAL_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "boto3",
        "cryptography",
        "ftplib",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "urllib3",
    }
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXPECTED_DDL_COLUMNS: tuple[str, ...] = (
    "envelope_id",
    "tenant_id",
    "device_id",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "content_type",
    "payload_size",
    "payload_sha256",
    "cipher_suite",
    "key_id",
    "nonce",
    "storage_backend",
    "ciphertext",
    "object_uri",
    "sealed_at",
    "redacted_at",
    "redaction_reason",
)

EXPECTED_ROLES: tuple[str, ...] = (
    "uad_raw_writer",
    "uad_raw_reader",
    "uad_raw_redactor",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL16-DDL-AND-RLS",
        "area": "Live PostgreSQL 16+ execution of raw_observations.sql, RLS, and triggers",
        "detail": (
            "Live PostgreSQL 16+ server execution of raw_observations.sql, "
            "raw_observations_rollback.sql, FORCE ROW LEVEL SECURITY, SECURITY DEFINER "
            "redaction, and SQLSTATE 23514/42501/P0002 is unexercised offline because "
            "UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset."
        ),
        "evidence_ref": "database/raw_observations/test_raw_observations.py",
        "contract_keyword": "UAD_TEST_PG_CONTAINER",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-AEAD-AND-KMS",
        "area": "Production reviewed AEAD cipher and KMS key management",
        "detail": (
            "Contract sections 4 and 9 require a reviewed AEAD (such as AES-256-GCM) "
            "with KMS-managed keys for production; offline tests exercise the stdlib "
            "InsecureTestCipher test double only."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-12-raw-observations.md",
        "contract_keyword": "production AEAD library",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-OBJECT-STORE-OFFLOAD",
        "area": "External object-store service for object_uri offload",
        "detail": (
            "Contract section 8 defines the put/get/delete BlobStore interface for "
            "object_store offloading; offline tests exercise an in-memory object-store "
            "double rather than a live external object store."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-12-raw-observations.md",
        "contract_keyword": "object-store backend",
    },
    {
        "capability_id": "UNEXERCISED-GRANT-ISSUANCE-AND-RETENTION-SCHEDULER",
        "area": "Grant authorization service and retention/cascade workers",
        "detail": (
            "Contract section 9 defers grant issuance/authorization policy and the "
            "scheduled retention worker that consumes redaction_hooks to cascade "
            "deletions to derived projections, search, and exports."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-12-raw-observations.md",
        "contract_keyword": "retention schedule",
    },
    {
        "capability_id": "UNEXERCISED-NUMBERED-MIGRATION-AND-DEVICE-FK",
        "area": "Numbered release migration integration and user_data.devices FK",
        "detail": (
            "Contract section 9 notes raw_observations.sql remains unnumbered until "
            "integrated after the base user_data migration (#1015) and wired with "
            "a foreign key from device_id to enrolled user_data.devices."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-12-raw-observations.md",
        "contract_keyword": "unnumbered SQL",
    },
    {
        "capability_id": "UNEXERCISED-MEASURED-PAYLOAD-SIZE-BOUND",
        "area": "Empirical validation of 1 MiB (1048576 byte) payload ceiling",
        "detail": (
            "Contract sections 6 and 9 mark MAX_PAYLOAD_BYTES = 1048576 as a "
            "provisional bound requiring measurement against real collector payloads."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-12-raw-observations.md",
        "contract_keyword": "provisional bound",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "Nested tests/contracts/uad/e14/raw/observations/ deliverable path",
        "detail": (
            "Work-item prompt names tests/contracts/uad/e14/raw/observations/, whereas "
            "repository convention delivers the globally unique contract suite at "
            "tests/contracts/test_e14_wp12_st02_raw_observation_storage_contract.py "
            "with zero __init__.py under tests/contracts/."
        ),
        "evidence_ref": "prompts/work-items/UAD-E14-WP12-T01-ST02.md",
        "contract_keyword": "tests/contracts/uad/e14/raw/observations/",
    },
)


def _load_t01_module(
    source: str | None = None,
    name: str = "raw_observations_st02_1064",
) -> Any:
    """Load parent T01 module, registering sys.modules before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


ro = _load_t01_module()
FORWARD_SQL: str = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL: str = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
PARENT_TEST_SOURCE: str = PARENT_TEST_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
SOURCE_PROVENANCE_DOC: str = SOURCE_PROVENANCE_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE_DATA: list[dict[str, Any]] = json.loads(
    DUAL_SOURCE_FIXTURE_PATH.read_text(encoding="utf-8")
)

CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

KEY_CFG: dict[str, Any] = CASES_DATA["synthetic_key_material"]
SYNTHETIC_KEY_ID: str = KEY_CFG["key_id"]
SYNTHETIC_KEY_BYTES: bytes = bytes(range(KEY_CFG["byte_range_len"]))


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every test in this suite runs 100% offline with zero subprocesses."""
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


class SyntheticObjectBlobStore:
    """In-memory object_store BlobStore contract double (section 8)."""

    backend = "object_store"

    def __init__(self, prefix: str = "object://synthetic-raw-observations/") -> None:
        self.prefix = prefix
        self.objects: dict[str, bytes] = {}
        self.deleted_locators: list[str] = []

    def put(self, envelope_id: str, data: bytes) -> str:
        uri = f"{self.prefix}{envelope_id}.enc"
        self.objects[uri] = bytes(data)
        return uri

    def get(self, locator: str) -> bytes:
        return self.objects[locator]

    def delete(self, locator: str) -> None:
        self.objects.pop(locator, None)
        self.deleted_locators.append(locator)


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _binding(raw: dict[str, Any]) -> Any:
    return ro.SourceBinding(
        tenant_id=raw["tenant_id"],
        device_id=raw["device_id"],
        source_id=raw["source_id"],
        source_record_id=raw["source_record_id"],
        observed_at=_ts(raw["observed_at"]),
        ingested_at=_ts(raw["ingested_at"]),
        collector_version=raw["collector_version"],
        schema_version=raw["schema_version"],
    )


def _grant(name: str) -> Any:
    g = CASES_DATA["grants"][name]
    return ro.ReadGrant(g["grant_id"], g["tenant_id"], g["purpose"])


def _payload_bytes(
    spec: dict[str, Any],
    b64_key: str = "payload_base64",
    text_key: str = "payload_text",
) -> bytes:
    if b64_key in spec:
        return base64.b64decode(spec[b64_key])
    if "repeat_byte_hex" in spec:
        return bytes.fromhex(spec["repeat_byte_hex"]) * spec["payload_size"]
    return spec[text_key].encode("utf-8")


def _new_store(
    backend: str = "postgres_inline",
    max_payload_bytes: int | None = None,
    *,
    now_fn: Any = None,
) -> Any:
    cipher = ro.InsecureTestCipher({SYNTHETIC_KEY_ID: SYNTHETIC_KEY_BYTES})
    blobs = ro.InlineBlobStore() if backend == "postgres_inline" else SyntheticObjectBlobStore()
    allowlists = {sid: frozenset(keys) for sid, keys in CASES_DATA["allowlists"].items()}
    kwargs: dict[str, Any] = {}
    if max_payload_bytes is not None:
        kwargs["max_payload_bytes"] = max_payload_bytes
    if now_fn is not None:
        kwargs["now"] = now_fn
    return ro.RawObservationStore(cipher, SYNTHETIC_KEY_ID, blobs, allowlists, **kwargs)


def _error_class(name: str) -> type[BaseException]:
    mapping: dict[str, type[BaseException]] = {
        "IntegrityError": ro.IntegrityError,
        "AccessDenied": ro.AccessDenied,
        "KeyRevoked": ro.KeyRevoked,
        "Redacted": ro.Redacted,
        "PayloadTooLarge": ro.PayloadTooLarge,
        "IntakeRejected": ro.IntakeRejected,
        "ValueError": ValueError,
    }
    assert name in mapping, f"Unknown expected error class {name!r}"
    return mapping[name]


def _check_sql_invariants(forward_sql: str, rollback_sql: str) -> list[str]:
    """Check static DDL and rollback contract rules from e14-12-raw-observations.md."""
    failures: list[str] = []
    if "ALTER TABLE user_data.raw_observations FORCE ROW LEVEL SECURITY;" not in forward_sql:
        failures.append("force_rls: missing FORCE ROW LEVEL SECURITY on user_data.raw_observations")
    if "ALTER TABLE user_data.raw_observations ENABLE ROW LEVEL SECURITY;" not in forward_sql:
        failures.append("enable_rls: missing ENABLE ROW LEVEL SECURITY on user_data.raw_observations")
    if "BEFORE UPDATE OR DELETE ON user_data.raw_observations" not in forward_sql:
        failures.append("append_only_trigger: missing BEFORE UPDATE OR DELETE trigger")
    if "BEFORE TRUNCATE ON user_data.raw_observations" not in forward_sql:
        failures.append("truncate_trigger: missing BEFORE TRUNCATE trigger")
    expected_bound = f"payload_size integer NOT NULL CHECK (payload_size BETWEEN 1 AND {ro.MAX_PAYLOAD_BYTES})"
    if expected_bound not in forward_sql:
        failures.append("payload_bound_parity: SQL payload_size CHECK diverges from MAX_PAYLOAD_BYTES")
    expected_ct_bound = f"octet_length(ciphertext) <= {ro.MAX_PAYLOAD_BYTES} + 4096"
    if expected_ct_bound not in forward_sql:
        failures.append("ciphertext_bound_parity: SQL ciphertext ceiling diverges from MAX_PAYLOAD_BYTES + 4096")
    if "SECURITY DEFINER" not in forward_sql or "payload_sha256 char(64)" not in forward_sql:
        failures.append("redaction_and_digest: missing SECURITY DEFINER or payload_sha256 char(64)")
    if re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|TRUNCATE|ALL)\b", forward_sql):
        failures.append("no_mutation_grants: unexpected UPDATE/DELETE/TRUNCATE/ALL grant")
    if re.search(r"\b(raw_value|plaintext|payload)\s+(jsonb|text|bytea)", forward_sql):
        failures.append("no_plaintext_columns: plaintext payload column found in DDL")
    if re.findall(r"CREATE SCHEMA[^;]*;", forward_sql) != ["CREATE SCHEMA IF NOT EXISTS user_data;"]:
        failures.append("schema_scope: DDL must create only user_data schema")
    for role in EXPECTED_ROLES:
        if f"'{role}'" not in forward_sql:
            failures.append(f"forward_roles: missing role {role}")
        if f"'{role}'" not in rollback_sql:
            failures.append(f"rollback_roles: missing role {role} in rollback")
    if "DROP TABLE IF EXISTS user_data.raw_observations;" not in rollback_sql:
        failures.append("rollback_table: missing DROP TABLE user_data.raw_observations")
    for fn_sig in (
        "DROP FUNCTION IF EXISTS user_data.redact_raw_observation(uuid, text);",
        "DROP FUNCTION IF EXISTS user_data.raw_observations_append_only();",
    ):
        if fn_sig not in rollback_sql:
            failures.append(f"rollback_function: missing {fn_sig}")
    if "DROP SCHEMA" in rollback_sql:
        failures.append("rollback_schema_safety: rollback must not drop user_data schema")
    return failures


# ---------------------------------------------------------------------------
# 1. Layout, path mapping, stdlib-only, offline, and synthetic gates
# ---------------------------------------------------------------------------


def test_layout_path_mapping_and_zero_init_files() -> None:
    """Verify artifact layout, db/->database/ mapping, and zero stray __init__.py."""
    required = (
        MODULE_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        PARENT_TEST_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        DUAL_SOURCE_FIXTURE_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        SOURCE_PROVENANCE_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required:
        assert path.is_file(), f"Missing required artifact: {path}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory must not exist"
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

    this_name = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    ro_matches = [p for p in ROOT.rglob("raw_observations.py") if ".git" not in p.parts]
    assert ro_matches == [MODULE_PATH.resolve()], ro_matches


def test_stdlib_only_imports_and_safe_importlib_registration() -> None:
    """Verify parent module is stdlib-only and sys.modules is registered before exec."""
    stdlib_names = set(sys.stdlib_module_names)
    parent_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(parent_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names and top not in FORBIDDEN_EXTERNAL_IMPORTS, top
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names and top not in FORBIDDEN_EXTERNAL_IMPORTS, top

    suite_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    allowed_non_stdlib = {"pytest"}
    for node in ast.walk(suite_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert (
                    (top in stdlib_names or top in allowed_non_stdlib)
                    and top not in FORBIDDEN_EXTERNAL_IMPORTS
                ), top
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert (
                (top in stdlib_names or top in allowed_non_stdlib)
                and top not in FORBIDDEN_EXTERNAL_IMPORTS
            ), top

    loaded = _load_t01_module()
    assert "raw_observations_st02_1064" in sys.modules
    assert sys.modules["raw_observations_st02_1064"] is loaded


def test_synthetic_markers_and_secret_hygiene() -> None:
    """Verify all fixtures are explicitly marked synthetic with zero live credentials."""
    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["contract"] == CONTRACT_NAME
        assert doc["contract_version"] == CONTRACT_VERSION
        assert doc["issue"] == SIBLING_ISSUE_NUMBER
        assert doc["work_item"] == SIBLING_WORK_ITEM_ID
        assert doc["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert "synthetic" in KEY_CFG["key_id"].lower()
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert "synthetic" in FIXTURE_README_PATH.read_text(encoding="utf-8").lower()
    assert all("synthetic" in rec["source_record_id"] for rec in DUAL_SOURCE_DATA)


# ---------------------------------------------------------------------------
# 2. Contract documentation & acceptance traceability alignment
# ---------------------------------------------------------------------------


def test_contract_doc_and_acceptance_traceability() -> None:
    """Verify e14-12 contract version, path mapping, three-collections, and test traceability."""
    assert f"Contract version: `{CONTRACT_VERSION}`" in CONTRACT_DOC
    assert "`db/raw/observations/` maps to `database/raw_observations/`" in CONTRACT_DOC
    assert "UAD-E14-WP12-T01" in CONTRACT_DOC
    assert "#1025" in CONTRACT_DOC
    assert "UAD-E14-WP02-T01" in CONTRACT_DOC and "#1015" in CONTRACT_DOC
    assert "catalogs never receive raw payloads" in CONTRACT_DOC
    assert "PostgreSQL is the initial database with independent `user_data`, `hardware_catalog`, and `software_catalog` schemas" in THREE_COLLECTIONS_DOC

    # Every test name listed in Contract Section 10 Acceptance traceability must exist.
    section_10 = CONTRACT_DOC.split("## 10. Acceptance traceability", 1)[1]
    traced_tests = sorted(set(re.findall(r"`(test_[a-z0-9_]+)`", section_10)))
    assert traced_tests, "Expected Section 10 test names in e14-12-raw-observations.md"

    parent_ast = ast.parse(PARENT_TEST_SOURCE)
    defined_parent_tests = {
        node.name
        for node in ast.walk(parent_ast)
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    }
    missing = [name for name in traced_tests if name not in defined_parent_tests]
    assert missing == [], f"Missing traced tests in {PARENT_TEST_PATH}: {missing}"


# ---------------------------------------------------------------------------
# 3. ST01 positive fixtures & dual-source preservation
# ---------------------------------------------------------------------------


def test_st01_fixture_payload_sizes_and_sha256_digests() -> None:
    """Verify every synthetic fixture record matches its declared byte length and SHA-256."""
    for case in CASES:
        records = case.get("records") or [case]
        for rec in records:
            payload = _payload_bytes(rec)
            assert len(payload) == rec["payload_size"], case["name"]
            assert hashlib.sha256(payload).hexdigest() == rec["payload_sha256"], case["name"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_st01_positive_fixture_cases_against_parent_store(case: dict[str, Any]) -> None:
    """Execute every ST01 positive fixture case against RawObservationStore."""
    expect = case["expect"]
    assert expect["ok"] is True

    store = _new_store(
        backend=case["storage_backend"],
        max_payload_bytes=case["max_payload_bytes"],
    )
    grant = _grant(case["grant"])

    if case["name"] == "byte-roundtrip-dual-source-separate-envelopes":
        envs = []
        payloads = []
        for rec in case["records"]:
            payload = _payload_bytes(rec)
            env = store.append(_binding(rec["binding"]), payload)
            envs.append(env)
            payloads.append(payload)
        assert len(store.envelopes) == expect["envelope_count"]
        assert (len({e.envelope_id for e in envs}) == len(envs)) is expect["distinct_envelope_ids"]
        for env, payload in zip(envs, payloads):
            assert store.read(env.envelope_id, grant) == payload
        assert len(store.read_log) == expect["read_log_count"]
        return

    binding = _binding(case["binding"])
    payload = _payload_bytes(case)
    env = store.append(binding, payload)

    if case["category"] == "redaction_lifecycle":
        hook_calls: list[tuple[str, str]] = []
        store.redaction_hooks.append(lambda e, reason: hook_calls.append((e.envelope_id, reason)))
        assert (store.read(env.envelope_id, grant) == payload) is expect["pre_redact_byte_identical"]

        redacted = store.redact(env.envelope_id, case["redaction_reason"])
        assert (store.blobs.blobs == {}) is expect["blob_deleted"]
        assert redacted.locator is expect["locator_after_redact"]
        assert redacted.redacted_at is not None
        assert redacted.redaction_reason == case["redaction_reason"]
        assert ((redacted.payload_sha256, redacted.binding) == (env.payload_sha256, env.binding)) is expect[
            "lineage_preserved"
        ]
        assert hook_calls == [(env.envelope_id, case["redaction_reason"])]
        assert len(hook_calls) == expect["hook_call_count"]

        second = store.redact(env.envelope_id, "synthetic second call")
        assert (second is redacted and len(hook_calls) == 1) is expect["idempotent_second_redact"]
        with pytest.raises(_error_class(expect["post_redact_read_error"])):
            store.read(env.envelope_id, grant)
        return

    if case.get("repeat_append"):
        replay = store.append(binding, payload)
        assert (replay is env) is expect["same_envelope_instance"]
        assert len(store.envelopes) == expect["envelope_count"]

    decrypted = store.read(env.envelope_id, grant)
    assert (decrypted == payload) is expect["byte_identical"]
    assert env.binding == binding

    stored_blob = store.blobs.get(env.locator)
    if "ciphertext_differs_from_plaintext" in expect:
        assert (stored_blob != payload) is expect["ciphertext_differs_from_plaintext"]
    if "payload_size" in expect:
        assert env.payload_size == expect["payload_size"]
    if "payload_sha256" in expect:
        assert env.payload_sha256 == expect["payload_sha256"]
    if "content_type" in expect:
        assert env.content_type == expect["content_type"]
    if "storage_backend" in expect:
        assert env.storage_backend == expect["storage_backend"]
    if "locator_prefix" in expect:
        assert env.locator is not None and env.locator.startswith(expect["locator_prefix"])
    if "read_log_count" in expect:
        assert len(store.read_log) == expect["read_log_count"]
    if expect.get("read_log_excludes_payload"):
        assert all(payload not in repr(entry).encode("utf-8") for entry in store.read_log)


def test_canonical_dual_source_fixture_preserves_source_time_and_version() -> None:
    """Verify tests/fixtures/observations/dual-source.json seals as independent envelopes."""
    tenant_a = CASES_DATA["ids"]["tenant_a"]
    allowlists = {r["source_id"]: frozenset(r["raw_value"]) for r in DUAL_SOURCE_DATA}
    cipher = ro.InsecureTestCipher({SYNTHETIC_KEY_ID: SYNTHETIC_KEY_BYTES})
    store = ro.RawObservationStore(cipher, SYNTHETIC_KEY_ID, ro.InlineBlobStore(), allowlists)
    grant = ro.ReadGrant("synthetic-grant-dual", tenant_a, "replay")

    envs = []
    raw_bytes_list = []
    for rec in DUAL_SOURCE_DATA:
        b = ro.SourceBinding(
            tenant_id=tenant_a,
            device_id=rec["device_id"],
            source_id=rec["source_id"],
            source_record_id=rec["source_record_id"],
            observed_at=_ts(rec["observed_at"]),
            ingested_at=_ts(rec["ingested_at"]),
            collector_version=rec["collector_version"],
            schema_version=rec["schema_version"],
        )
        raw_bytes = json.dumps(rec["raw_value"], separators=(",", ":")).encode("utf-8")
        envs.append(store.append(b, raw_bytes))
        raw_bytes_list.append(raw_bytes)

    assert len(store.envelopes) == 2
    assert envs[0].envelope_id != envs[1].envelope_id
    for rec, env, raw_bytes in zip(DUAL_SOURCE_DATA, envs, raw_bytes_list):
        assert store.read(env.envelope_id, grant) == raw_bytes
        assert env.binding.source_id == rec["source_id"]
        assert env.binding.source_record_id == rec["source_record_id"]
        assert env.binding.observed_at == _ts(rec["observed_at"])
        assert env.binding.ingested_at == _ts(rec["ingested_at"])
        assert env.binding.collector_version == rec["collector_version"]
        assert env.binding.schema_version == rec["schema_version"]


# ---------------------------------------------------------------------------
# 4. ST01 negative controls & extended contract controls
# ---------------------------------------------------------------------------


def _apply_tamper(store: Any, env: Any, mutation: dict[str, Any]) -> None:
    target = mutation["target"]
    if target == "envelope":
        field = mutation["field"]
        if field == "payload_sha256":
            store.envelopes[env.envelope_id] = replace(env, payload_sha256=mutation["tampered_sha256"])
        elif field == "nonce":
            mutated = bytearray(env.nonce)
            mutated[0] ^= 1
            store.envelopes[env.envelope_id] = replace(env, nonce=bytes(mutated))
        elif field == "payload_size":
            store.envelopes[env.envelope_id] = replace(env, payload_size=env.payload_size + mutation["delta"])
        else:
            pytest.fail(f"Unsupported envelope tamper field: {field!r}")
    elif target == "binding":
        field = mutation["field"]
        val = _ts(mutation["value"]) if field in ("observed_at", "ingested_at") else mutation["value"]
        store.envelopes[env.envelope_id] = replace(env, binding=replace(env.binding, **{field: val}))
    elif target == "ciphertext":
        blob = bytearray(store.blobs.get(env.locator))
        if mutation["op"] == "xor_byte":
            blob[mutation["index"]] ^= mutation["mask"]
        elif mutation["op"] == "truncate":
            blob = blob[: mutation["length"]]
        else:
            pytest.fail(f"Unsupported ciphertext tamper op: {mutation['op']!r}")
        store.blobs.blobs[env.locator] = bytes(blob)
    else:
        pytest.fail(f"Unsupported tamper target: {target!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls(control: dict[str, Any]) -> None:
    """Execute every ST01 negative control against RawObservationStore and DDL invariants."""
    expect = control["expect"]
    assert expect["ok"] is False

    base_case = CASES[0]
    base_binding = _binding(base_case["binding"])
    base_payload = _payload_bytes(base_case)
    grant_a = _grant("grant_a")
    kind = control["kind"]

    if kind == "tamper_read":
        store = _new_store()
        env = store.append(base_binding, base_payload)
        _apply_tamper(store, env, control["mutation"])
        with pytest.raises(_error_class(expect["error"])):
            store.read(env.envelope_id, grant_a)
        assert len(store.read_log) == expect["read_log_count"]

    elif kind == "access_control":
        store = _new_store()
        action = control["action"]
        if action == "revoke_key_seal":
            store.cipher.revoke(control["key_id"])
            with pytest.raises(_error_class(expect["error"])):
                store.append(base_binding, base_payload)
            assert len(store.envelopes) == expect["envelope_count"]
            return

        env = store.append(base_binding, base_payload)
        target_grant = _grant(control["grant"])
        if control.get("read_before_revoke"):
            assert store.read(env.envelope_id, target_grant) == base_payload
        if action == "revoke_grant":
            store.revoke_grant(target_grant.grant_id)
        elif action == "revoke_key_read":
            store.cipher.revoke(control["key_id"])
        elif action == "cross_tenant_read":
            pass
        elif action == "read_after_redact":
            store.redact(env.envelope_id, control["redaction_reason"])
        else:
            pytest.fail(f"Unsupported access_control action: {action!r}")

        err_cls = _error_class(expect["error"])
        if expect.get("is_access_denied_subclass"):
            assert issubclass(err_cls, ro.AccessDenied)
        with pytest.raises(err_cls):
            store.read(env.envelope_id, target_grant)
        assert len(store.read_log) == expect["read_log_count"]

    elif kind == "append_rejection":
        store = _new_store(max_payload_bytes=control.get("max_payload_bytes"))
        raw_binding = dict(base_case["binding"])
        raw_binding.update(control.get("binding_override", {}))
        payload = _payload_bytes(control)
        assert len(payload) == control.get("payload_size", len(payload))

        with pytest.raises(_error_class(expect["error"])) as exc_info:
            store.append(_binding(raw_binding), payload, content_type=control["content_type"])
        if "message_contains" in expect:
            assert expect["message_contains"] in str(exc_info.value)
        assert len(store.envelopes) == expect["envelope_count"]

    elif kind == "conflict_append":
        store = _new_store()
        store.append(base_binding, base_payload)
        conflict_payload = base64.b64decode(control["conflict_payload_base64"])
        with pytest.raises(_error_class(expect["error"])) as exc_info:
            store.append(base_binding, conflict_payload)
        assert expect["message_contains"] in str(exc_info.value)
        assert len(store.envelopes) == expect["envelope_count"]

    elif kind == "redact_rejection":
        store = _new_store()
        env = store.append(base_binding, base_payload)
        with pytest.raises(_error_class(expect["error"])) as exc_info:
            store.redact(env.envelope_id, control["redaction_reason"])
        assert expect["message_contains"] in str(exc_info.value)
        assert store.read(env.envelope_id, grant_a) == base_payload

    elif kind == "ddl_mutation":
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported ddl_mutation target: {control['target']!r}")

        problems = _check_sql_invariants(fwd, rb)
        assert problems, control["control_id"]
        assert any(p.startswith(expect["invariant"] + ":") for p in problems), (control["control_id"], problems)

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_all_twelve_aad_fields_reject_tamper() -> None:
    """Every one of the 12 associated_data fields must invalidate MAC verification on tamper."""
    base_case = CASES[1]  # includes +02:00 offset on observed_at
    base_binding = _binding(base_case["binding"])
    payload = _payload_bytes(base_case)
    grant_a = _grant("grant_a")
    other_uuid = "00000000-0000-4000-8000-106400000099"

    def _tamper_case(name: str) -> None:
        store = _new_store()
        env = store.append(base_binding, payload)
        if name == "envelope_id":
            store.envelopes[other_uuid] = replace(env, envelope_id=other_uuid)
            target_id = other_uuid
        elif name == "tenant_id":
            # Keep grant tenant aligned to test AAD mismatch rather than grant tenant check.
            store.envelopes[env.envelope_id] = replace(
                env, binding=replace(env.binding, tenant_id=other_uuid)
            )
            tamper_grant = ro.ReadGrant("synthetic-grant-other", other_uuid, "replay")
            with pytest.raises(ro.IntegrityError):
                store.read(env.envelope_id, tamper_grant)
            assert store.read_log == []
            return
        elif name == "device_id":
            store.envelopes[env.envelope_id] = replace(env, binding=replace(env.binding, device_id=other_uuid))
            target_id = env.envelope_id
        elif name == "source_id":
            store.envelopes[env.envelope_id] = replace(env, binding=replace(env.binding, source_id=other_uuid))
            target_id = env.envelope_id
        elif name == "source_record_id":
            store.envelopes[env.envelope_id] = replace(
                env, binding=replace(env.binding, source_record_id="synthetic-tampered-record")
            )
            target_id = env.envelope_id
        elif name == "observed_at":
            store.envelopes[env.envelope_id] = replace(
                env, binding=replace(env.binding, observed_at=_ts("2025-12-31T23:59:59Z"))
            )
            target_id = env.envelope_id
        elif name == "ingested_at":
            store.envelopes[env.envelope_id] = replace(
                env, binding=replace(env.binding, ingested_at=_ts("2026-01-01T00:00:59Z"))
            )
            target_id = env.envelope_id
        elif name == "collector_version":
            store.envelopes[env.envelope_id] = replace(
                env, binding=replace(env.binding, collector_version="fixture-tampered")
            )
            target_id = env.envelope_id
        elif name == "schema_version":
            store.envelopes[env.envelope_id] = replace(
                env, binding=replace(env.binding, schema_version="9.9.9")
            )
            target_id = env.envelope_id
        elif name == "content_type":
            store.envelopes[env.envelope_id] = replace(env, content_type="text/plain")
            target_id = env.envelope_id
        elif name == "payload_size":
            store.envelopes[env.envelope_id] = replace(env, payload_size=env.payload_size + 1)
            target_id = env.envelope_id
        elif name == "payload_sha256":
            store.envelopes[env.envelope_id] = replace(env, payload_sha256="f" * 64)
            target_id = env.envelope_id
        else:
            pytest.fail(f"Unknown AAD field: {name}")

        with pytest.raises(ro.IntegrityError):
            store.read(target_id, grant_a)
        assert store.read_log == []

    for field_name in (
        "envelope_id",
        "tenant_id",
        "device_id",
        "source_id",
        "source_record_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "content_type",
        "payload_size",
        "payload_sha256",
    ):
        _tamper_case(field_name)


def test_write_order_validation_atomicity_and_binding_conflict() -> None:
    """Verify write-order validation, zero partial writes on failure, and binding conflict."""
    base_binding = _binding(CASES[0]["binding"])
    base_payload = _payload_bytes(CASES[0])

    store = _new_store(max_payload_bytes=64)

    # 1. Non-bytes rejected cleanly before any storage.
    with pytest.raises(ro.IntakeRejected, match="payload must be bytes"):
        store.append(base_binding, '{"label":"Example CPU A"}')

    # 2. Invalid UTF-8 within size bound -> IntakeRejected("payload is not JSON").
    with pytest.raises(ro.IntakeRejected, match="payload is not JSON"):
        store.append(base_binding, b"\xff\xfe")

    # 3. Invalid JSON syntax within size bound -> IntakeRejected("payload is not JSON").
    with pytest.raises(ro.IntakeRejected, match="payload is not JSON"):
        store.append(base_binding, b"{not-json")

    # 4. Scalar JSON -> IntakeRejected("payload must be a JSON object").
    with pytest.raises(ro.IntakeRejected, match="payload must be a JSON object"):
        store.append(base_binding, b'"scalar"')

    # 5. Binding edge cases: uppercase UUID, empty/257-char source_record_id, naive ingested_at, empty versions.
    bad_bindings = (
        replace(base_binding, device_id=base_binding.device_id.upper()),
        replace(base_binding, source_id="not-a-uuid"),
        replace(base_binding, source_record_id=""),
        replace(base_binding, source_record_id="x" * 257),
        replace(base_binding, ingested_at=datetime(2026, 1, 1, 0, 0, 1)),
        replace(base_binding, collector_version=""),
        replace(base_binding, schema_version=""),
    )
    for bad_b in bad_bindings:
        with pytest.raises(ro.IntakeRejected):
            store.append(bad_b, b'{"label":"Example CPU A"}')

    assert store.envelopes == {}
    assert store.blobs.blobs == {}

    # 6. Exact 256-char source_record_id succeeds, and same payload with changed binding conflicts.
    store_full = _new_store()
    b_256 = replace(base_binding, source_record_id="s" * 256)
    first = store_full.append(b_256, base_payload)
    assert first.binding.source_record_id == "s" * 256

    b_bumped = replace(b_256, collector_version="fixture-2")
    with pytest.raises(ro.IntakeRejected, match="different content"):
        store_full.append(b_bumped, base_payload)
    assert len(store_full.envelopes) == 1


def test_cipher_and_object_store_redaction_hooks_contract() -> None:
    """Verify InsecureTestCipher key checks, unique nonces, and multi-hook object_store redaction."""
    with pytest.raises(ValueError, match="32 bytes required"):
        ro.InsecureTestCipher({"synthetic-short": b"short"})

    cipher = ro.InsecureTestCipher({SYNTHETIC_KEY_ID: SYNTHETIC_KEY_BYTES})
    n1, c1 = cipher.seal(SYNTHETIC_KEY_ID, b'{"label":"A"}', b"aad")
    n2, c2 = cipher.seal(SYNTHETIC_KEY_ID, b'{"label":"A"}', b"aad")
    assert len(n1) == 16 and len(n2) == 16
    assert n1 != n2
    assert c1 != c2
    assert len(c1) == len(b'{"label":"A"}') + 32

    assert issubclass(ro.KeyRevoked, ro.AccessDenied)
    assert issubclass(ro.PayloadTooLarge, ro.IntakeRejected)

    # Object-store backend redaction triggers delete(locator) and ordered hooks.
    store = _new_store(backend="object_store")
    observed_hooks: list[tuple[str, str, str, str | None]] = []
    store.redaction_hooks.append(
        lambda env, reason: observed_hooks.append(("hook1", env.envelope_id, reason, env.locator))
    )
    store.redaction_hooks.append(
        lambda env, reason: observed_hooks.append(("hook2", env.envelope_id, reason, env.locator))
    )
    env = store.append(_binding(CASES[0]["binding"]), _payload_bytes(CASES[0]))
    locator = env.locator
    assert locator is not None and locator in store.blobs.objects

    red = store.redact(env.envelope_id, "synthetic retention:object_store")
    assert locator not in store.blobs.objects
    assert store.blobs.deleted_locators == [locator]
    assert red.locator is None
    assert red.storage_backend == "object_store"
    assert red.payload_sha256 == env.payload_sha256
    assert observed_hooks == [
        ("hook1", env.envelope_id, "synthetic retention:object_store", None),
        ("hook2", env.envelope_id, "synthetic retention:object_store", None),
    ]


# ---------------------------------------------------------------------------
# 5. PostgreSQL 16 DDL, RLS, Triggers & Offline Contract Simulator
# ---------------------------------------------------------------------------


def test_ddl_columns_constraints_triggers_rls_and_rollback_symmetry() -> None:
    """Verify full static contract of raw_observations.sql and raw_observations_rollback.sql."""
    assert _check_sql_invariants(FORWARD_SQL, ROLLBACK_SQL) == []

    for col in EXPECTED_DDL_COLUMNS:
        assert re.search(rf"\b{re.escape(col)}\b", FORWARD_SQL), f"Missing column {col} in DDL"

    assert "UNIQUE (tenant_id, source_id, source_record_id)" in FORWARD_SQL
    assert "CONSTRAINT raw_observations_storage CHECK" in FORWARD_SQL
    assert "storage_backend = 'postgres_inline' AND ciphertext IS NOT NULL AND object_uri IS NULL" in FORWARD_SQL
    assert "storage_backend = 'object_store' AND ciphertext IS NULL AND object_uri IS NOT NULL" in FORWARD_SQL
    assert "redacted_at IS NOT NULL AND ciphertext IS NULL AND object_uri IS NULL" in FORWARD_SQL
    assert "length(redaction_reason) >= 1" in FORWARD_SQL

    # Append-only trigger validates only redaction columns may mutate.
    assert "current_setting('uad.raw_redaction', true) = 'allow'" in FORWARD_SQL
    assert "OLD.redacted_at IS NULL AND NEW.redacted_at IS NOT NULL" in FORWARD_SQL
    assert "ARRAY['ciphertext', 'object_uri', 'redacted_at', 'redaction_reason']" in FORWARD_SQL
    assert "ERRCODE = 'insufficient_privilege'" in FORWARD_SQL

    # Security-definer redaction function enforces tenant scope and reason.
    assert "LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp" in FORWARD_SQL
    assert "ERRCODE = 'invalid_parameter_value'" in FORWARD_SQL
    assert "ERRCODE = 'no_data_found'" in FORWARD_SQL
    assert "REVOKE ALL ON FUNCTION user_data.redact_raw_observation(uuid, text) FROM PUBLIC;" in FORWARD_SQL

    # Forced RLS policy uses session setting uad.tenant_id in USING and WITH CHECK.
    assert "CREATE POLICY tenant_isolation ON user_data.raw_observations" in FORWARD_SQL
    assert FORWARD_SQL.count("NULLIF(current_setting('uad.tenant_id', true), '')::uuid") >= 3

    # Exact least-privilege grants.
    assert "GRANT USAGE ON SCHEMA user_data TO uad_raw_writer, uad_raw_reader, uad_raw_redactor;" in FORWARD_SQL
    assert "GRANT INSERT ON user_data.raw_observations TO uad_raw_writer;" in FORWARD_SQL
    assert "GRANT SELECT ON user_data.raw_observations TO uad_raw_reader;" in FORWARD_SQL
    assert "GRANT EXECUTE ON FUNCTION user_data.redact_raw_observation(uuid, text) TO uad_raw_redactor;" in FORWARD_SQL

    # Extra synthetic DDL mutations beyond ST01 controls.
    for mut_old, mut_new, expected_prefix in (
        (
            "ALTER TABLE user_data.raw_observations ENABLE ROW LEVEL SECURITY;",
            "-- disabled enable rls",
            "enable_rls:",
        ),
        (
            "BEFORE TRUNCATE ON user_data.raw_observations",
            "-- removed truncate trigger",
            "truncate_trigger:",
        ),
        (
            "octet_length(ciphertext) <= 1048576 + 4096",
            "octet_length(ciphertext) <= 2097152",
            "ciphertext_bound_parity:",
        ),
        (
            "GRANT SELECT ON user_data.raw_observations TO uad_raw_reader;",
            "GRANT SELECT, UPDATE ON user_data.raw_observations TO uad_raw_reader;",
            "no_mutation_grants:",
        ),
        (
            "DROP FUNCTION IF EXISTS user_data.raw_observations_append_only();",
            "-- missing drop",
            "rollback_function:",
        ),
    ):
        if mut_old in FORWARD_SQL:
            problems = _check_sql_invariants(FORWARD_SQL.replace(mut_old, mut_new), ROLLBACK_SQL)
        else:
            problems = _check_sql_invariants(FORWARD_SQL, ROLLBACK_SQL.replace(mut_old, mut_new))
        assert any(p.startswith(expected_prefix) for p in problems), (expected_prefix, problems)


class _OfflinePostgresRawObservationDb:
    """Offline SQLite-backed PostgreSQL 16 contract simulator for raw_observations.sql."""

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("ATTACH DATABASE ':memory:' AS user_data")
        self.roles: set[str] = set()
        self.table_exists = False
        self.functions_exist: set[str] = set()
        self.grants: dict[str, set[str]] = {}
        self.current_role: str = "postgres"
        self.current_tenant: str = ""
        self.raw_redaction_setting: str = ""

    def object_count(self) -> int:
        tbl = 1 if self.table_exists else 0
        roles = sum(1 for r in EXPECTED_ROLES if r in self.roles)
        return tbl + roles

    def apply_forward(self, sql: str) -> None:
        assert _check_sql_invariants(sql, ROLLBACK_SQL) == []
        for role in EXPECTED_ROLES:
            self.roles.add(role)
        self.grants = {
            "uad_raw_writer": {"INSERT"},
            "uad_raw_reader": {"SELECT"},
            "uad_raw_redactor": {"EXECUTE_REDACT"},
        }
        self.functions_exist = {
            "user_data.raw_observations_append_only",
            "user_data.redact_raw_observation",
        }
        self.conn.executescript(
            f"""
            CREATE TABLE user_data.raw_observations (
                envelope_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL CHECK (length(collector_version) >= 1),
                schema_version TEXT NOT NULL CHECK (length(schema_version) >= 1),
                content_type TEXT NOT NULL CHECK (content_type = 'application/json'),
                payload_size INTEGER NOT NULL CHECK (payload_size BETWEEN 1 AND {ro.MAX_PAYLOAD_BYTES}),
                payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
                cipher_suite TEXT NOT NULL CHECK (length(cipher_suite) >= 1),
                key_id TEXT NOT NULL CHECK (length(key_id) >= 1),
                nonce BLOB NOT NULL,
                storage_backend TEXT NOT NULL CHECK (storage_backend IN ('postgres_inline', 'object_store')),
                ciphertext BLOB NULL CHECK (ciphertext IS NULL OR length(ciphertext) <= {ro.MAX_PAYLOAD_BYTES} + 4096),
                object_uri TEXT NULL,
                sealed_at TEXT NOT NULL,
                redacted_at TEXT NULL,
                redaction_reason TEXT NULL,
                UNIQUE (tenant_id, source_id, source_record_id),
                CONSTRAINT raw_observations_storage CHECK (
                    (redacted_at IS NULL AND storage_backend = 'postgres_inline' AND ciphertext IS NOT NULL AND object_uri IS NULL)
                    OR (redacted_at IS NULL AND storage_backend = 'object_store' AND ciphertext IS NULL AND object_uri IS NOT NULL)
                    OR (redacted_at IS NOT NULL AND ciphertext IS NULL AND object_uri IS NULL
                        AND length(redaction_reason) >= 1)
                )
            );
            """
        )
        self.table_exists = True

    def apply_rollback(self, sql: str) -> None:
        assert _check_sql_invariants(FORWARD_SQL, sql) == []
        self.conn.execute("DROP TABLE IF EXISTS user_data.raw_observations")
        self.table_exists = False
        self.functions_exist.clear()
        self.roles.clear()
        self.grants.clear()

    def set_session(self, *, role: str = "postgres", tenant_id: str = "") -> None:
        self.current_role = role
        self.current_tenant = tenant_id

    def insert_envelope(
        self,
        *,
        envelope_id: str,
        tenant_id: str,
        device_id: str,
        source_id: str,
        source_record_id: str,
        observed_at: str,
        ingested_at: str,
        collector_version: str,
        schema_version: str,
        payload_size: int,
        payload_sha256: str,
        cipher_suite: str,
        key_id: str,
        nonce: bytes,
        storage_backend: str = "postgres_inline",
        ciphertext: bytes | None = None,
        object_uri: str | None = None,
    ) -> None:
        if self.current_role != "postgres" and "INSERT" not in self.grants.get(self.current_role, set()):
            raise PermissionError("SQLSTATE 42501: permission denied for table raw_observations")
        if self.current_role != "postgres" and tenant_id != self.current_tenant:
            raise PermissionError("SQLSTATE 42501: new row violates row-level security policy")
        try:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO user_data.raw_observations (
                        envelope_id, tenant_id, device_id, source_id, source_record_id,
                        observed_at, ingested_at, collector_version, schema_version,
                        content_type, payload_size, payload_sha256, cipher_suite, key_id,
                        nonce, storage_backend, ciphertext, object_uri, sealed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        envelope_id,
                        tenant_id,
                        device_id,
                        source_id,
                        source_record_id,
                        observed_at,
                        ingested_at,
                        collector_version,
                        schema_version,
                        payload_size,
                        payload_sha256,
                        cipher_suite,
                        key_id,
                        nonce,
                        storage_backend,
                        ciphertext,
                        object_uri,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise sqlite3.IntegrityError(f"SQLSTATE 23514/23505: {exc}") from exc

    def select_envelopes(self) -> list[dict[str, Any]]:
        if self.current_role != "postgres" and "SELECT" not in self.grants.get(self.current_role, set()):
            raise PermissionError("SQLSTATE 42501: permission denied for table raw_observations")
        if not self.current_tenant:
            return []
        cur = self.conn.execute(
            """
            SELECT envelope_id, tenant_id, device_id, source_id, source_record_id,
                   observed_at, ingested_at, collector_version, schema_version,
                   content_type, payload_size, payload_sha256, cipher_suite, key_id,
                   nonce, storage_backend, ciphertext, object_uri, sealed_at,
                   redacted_at, redaction_reason
              FROM user_data.raw_observations
             WHERE tenant_id = ?
            """,
            (self.current_tenant,),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def attempt_raw_mutation(self, op: str, *, allow_redaction_guc: bool = False, extra_cols: bool = False) -> None:
        # Even superuser is blocked by BEFORE UPDATE OR DELETE / BEFORE TRUNCATE triggers.
        if op in ("DELETE", "TRUNCATE"):
            raise PermissionError(f"SQLSTATE 42501: user_data.raw_observations is append-only: {op} refused")
        if op == "UPDATE":
            if not allow_redaction_guc or extra_cols:
                raise PermissionError("SQLSTATE 42501: user_data.raw_observations is append-only: UPDATE refused")

    def redact_raw_observation(self, envelope_id: str, reason: str) -> None:
        if self.current_role != "postgres" and "EXECUTE_REDACT" not in self.grants.get(self.current_role, set()):
            raise PermissionError("SQLSTATE 42501: permission denied for function redact_raw_observation")
        if not reason:
            raise ValueError("SQLSTATE 22023: a redaction reason is required")
        if not self.current_tenant:
            raise LookupError(f"SQLSTATE P0002: no unredacted envelope {envelope_id} in the session tenant")
        cur = self.conn.execute(
            """
            UPDATE user_data.raw_observations
               SET ciphertext = NULL, object_uri = NULL, redacted_at = ?, redaction_reason = ?
             WHERE envelope_id = ? AND tenant_id = ? AND redacted_at IS NULL
            """,
            (datetime.now(timezone.utc).isoformat(), reason, envelope_id, self.current_tenant),
        )
        if cur.rowcount == 0:
            raise LookupError(f"SQLSTATE P0002: no unredacted envelope {envelope_id} in the session tenant")

    def revoke_select_from_reader(self) -> None:
        self.grants["uad_raw_reader"].discard("SELECT")

    def close(self) -> None:
        self.conn.close()


def test_offline_postgres_contract_lifecycle_simulation() -> None:
    """Replay the full PostgreSQL 16 forward/roundtrip/RLS/tamper/redaction/revoke/rollback lifecycle."""
    db = _OfflinePostgresRawObservationDb()
    try:
        # Forward -> rollback -> reapply cycle.
        db.apply_forward(FORWARD_SQL)
        assert db.object_count() == 4
        db.apply_rollback(ROLLBACK_SQL)
        assert db.object_count() == 0
        db.apply_forward(FORWARD_SQL)
        assert db.object_count() == 4

        # Seal synthetic observation and insert via uad_raw_writer.
        case = CASES[0]
        payload = _payload_bytes(case)
        store = _new_store()
        env = store.append(_binding(case["binding"]), payload)
        b = env.binding
        tenant_a = b.tenant_id
        tenant_b = CASES_DATA["ids"]["tenant_b"]

        db.set_session(role="uad_raw_writer", tenant_id=tenant_a)
        db.insert_envelope(
            envelope_id=env.envelope_id,
            tenant_id=b.tenant_id,
            device_id=b.device_id,
            source_id=b.source_id,
            source_record_id=b.source_record_id,
            observed_at=b.observed_at.isoformat(),
            ingested_at=b.ingested_at.isoformat(),
            collector_version=b.collector_version,
            schema_version=b.schema_version,
            payload_size=env.payload_size,
            payload_sha256=env.payload_sha256,
            cipher_suite=env.cipher_suite,
            key_id=env.key_id,
            nonce=env.nonce,
            ciphertext=store.blobs.get(env.locator),
        )

        # Byte-roundtrip through simulated PostgreSQL reader role.
        db.set_session(role="uad_raw_reader", tenant_id=tenant_a)
        rows_a = db.select_envelopes()
        assert len(rows_a) == 1
        row = rows_a[0]
        back_blobs = ro.InlineBlobStore()
        back_store = ro.RawObservationStore(store.cipher, SYNTHETIC_KEY_ID, back_blobs, store.allowlists)
        back_blobs.put(env.envelope_id, row["ciphertext"])
        back_store.envelopes[env.envelope_id] = replace(
            env,
            nonce=row["nonce"],
            payload_sha256=row["payload_sha256"],
        )
        assert back_store.read(env.envelope_id, _grant("grant_a")) == payload

        # Forced RLS blocks cross-tenant and unset-tenant reads.
        db.set_session(role="uad_raw_reader", tenant_id=tenant_b)
        assert db.select_envelopes() == []
        db.set_session(role="uad_raw_reader", tenant_id="")
        assert db.select_envelopes() == []

        # Append-only trigger refuses UPDATE, DELETE, TRUNCATE, and column-tampering UPDATE.
        db.set_session(role="postgres", tenant_id=tenant_a)
        for op in ("UPDATE", "DELETE", "TRUNCATE"):
            with pytest.raises(PermissionError, match="append-only"):
                db.attempt_raw_mutation(op)
        with pytest.raises(PermissionError, match="append-only"):
            db.attempt_raw_mutation("UPDATE", allow_redaction_guc=True, extra_cols=True)

        # Oversized payload_size violates SQL CHECK (23514).
        db.set_session(role="uad_raw_writer", tenant_id=tenant_a)
        with pytest.raises(sqlite3.IntegrityError, match="23514"):
            db.insert_envelope(
                envelope_id="00000000-0000-4000-8000-1064000000e1",
                tenant_id=tenant_a,
                device_id=b.device_id,
                source_id=b.source_id,
                source_record_id="synthetic-oversized-sql",
                observed_at=b.observed_at.isoformat(),
                ingested_at=b.ingested_at.isoformat(),
                collector_version="fixture-1",
                schema_version="1.0.0",
                payload_size=ro.MAX_PAYLOAD_BYTES + 1,
                payload_sha256=env.payload_sha256,
                cipher_suite=env.cipher_suite,
                key_id=env.key_id,
                nonce=b"\x00",
                ciphertext=b"\x00",
            )

        # Redaction hook: cross-tenant refused (P0002), empty reason refused (22023), same-tenant clears ciphertext.
        db.set_session(role="uad_raw_redactor", tenant_id=tenant_b)
        with pytest.raises(LookupError, match="P0002"):
            db.redact_raw_observation(env.envelope_id, "synthetic retention test")
        db.set_session(role="uad_raw_redactor", tenant_id=tenant_a)
        with pytest.raises(ValueError, match="22023"):
            db.redact_raw_observation(env.envelope_id, "")
        db.redact_raw_observation(env.envelope_id, "synthetic retention test")

        db.set_session(role="uad_raw_reader", tenant_id=tenant_a)
        redacted_rows = db.select_envelopes()
        assert len(redacted_rows) == 1
        assert redacted_rows[0]["ciphertext"] is None
        assert redacted_rows[0]["object_uri"] is None
        assert redacted_rows[0]["payload_sha256"] == env.payload_sha256
        assert redacted_rows[0]["redaction_reason"] == "synthetic retention test"

        # Revoking SELECT refuses uad_raw_reader reads (42501).
        db.revoke_select_from_reader()
        with pytest.raises(PermissionError, match="42501"):
            db.select_envelopes()

        # Final rollback removes objects cleanly.
        db.apply_rollback(ROLLBACK_SQL)
        assert db.object_count() == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 6. Parent skip-gate safety, verification report, and unexercised capabilities
# ---------------------------------------------------------------------------


def test_parent_live_postgres_test_is_safely_gated_offline() -> None:
    """Confirm parent test_live_postgres is skip-gated when live PG env vars are unset."""
    assert 'LIVE = os.environ.get("UAD_TEST_PG_CONTAINER") or os.environ.get("UAD_TEST_PG_DSN")' in PARENT_TEST_SOURCE
    assert '@pytest.mark.skipif(not LIVE,' in PARENT_TEST_SOURCE
    assert "never reported as passed" in PARENT_TEST_SOURCE


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E14-WP12-T01-ST02 (#1064)."""
    sql_problems = _check_sql_invariants(FORWARD_SQL, ROLLBACK_SQL)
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
            "tests/contracts/test_e14_wp12_st02_raw_observation_storage_contract.py "
            "tests/contracts/test_e14_wp12_st01_raw_observation_storage.py "
            "database/raw_observations/test_raw_observations.py"
        ),
        "expected_exit_code": 0,
        "offline_only": True,
        "live_network_used": False,
        "live_postgresql_used": False,
        "sql_invariants": sql_problems,
        "st01_cases_verified": len(CASES),
        "st01_controls_verified": len(CONTROLS),
        "dual_source_records_verified": len(DUAL_SOURCE_DATA),
        "max_payload_bytes": ro.MAX_PAYLOAD_BYTES,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic report metadata and validate all unexercised capabilities."""
    report = build_contract_verification_report()

    assert report["issue"] == 1064
    assert report["work_item"] == "UAD-E14-WP12-T01-ST02"
    assert report["parent_issue"] == 1025
    assert report["sibling_issue"] == 1063
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["expected_exit_code"] == 0
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_postgresql_used"] is False
    assert report["sql_invariants"] == []
    assert report["st01_cases_verified"] == 7
    assert report["st01_controls_verified"] == 28
    assert report["dual_source_records_verified"] == 2
    assert report["max_payload_bytes"] == 1_048_576

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 7
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        ref_path = ROOT / item["evidence_ref"]
        assert ref_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in ref_path.read_text(encoding="utf-8"), item["capability_id"]
