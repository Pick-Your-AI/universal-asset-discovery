"""Offline contract tests for UAD-E10-WP18-T01-ST01 (#748).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/software-deduplication.json`` against the
real software deduplication module at
``packages/uad_software_deduplication/software_deduplication.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, zero Python files under the pointer directory
  ``packages/software-matching/software-deduplication/``, stdlib-only offline
  imports, zero real secrets, legacy ``products`` compatibility, and
  deterministic SHA-256 fixture digest.
- Replays all 29 planned fixture cases (``SD-001`` through ``SD-029``)
  sequentially and in isolated prerequisite-seeded runs under mocked offline
  socket, subprocess, and file-open guards, checking exact expected
  dispositions, refusal reasons, forbidden fields, merge state, redirects,
  undo history, and canonical resolution.
- Verifies ST01 invariants and edge cases against ``SoftwareDeduplicator``,
  ``ProductRecord``, and ``find_forbidden_keys``:
  * Exact duplicate imports are idempotent across repeated replays; differing
    content on the same ``product_id`` refuses with ``product_id_conflict``.
  * Forks, repacks, differing publishers, and unrelated editions are never
    collapsed by normalized name.
  * Evidence-backed merges remain ``staged`` with ``version_id`` and
    ``build_id`` retained; contradictory publishers are refused unless
    authorized by ``publisher_acquisition`` or ``fork_of``.
  * Multi-hop redirects resolve cleanly while direct and transitive redirect
    cycles are refused with ``redirect_cycle``.
  * Reverse merge (``undo``) reverts the merge, appends undo history, restores
    the source product identity, and keeps dependent observation references
    valid.
  * Claim origins (``submitted``, ``observed``, ``inferred``) stay distinct,
    ``software_catalog`` collection boundaries are enforced, and device,
    installation, serial, and tenant keys are refused at any depth.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

PKG_DIR = ROOT / "packages" / "uad_software_deduplication"
POINTER_DIR = ROOT / "packages" / "software-matching" / "software-deduplication"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "software-deduplication.json"
MODULE_PATH = PKG_DIR / "software_deduplication.py"
PKG_INIT_PATH = PKG_DIR / "__init__.py"
PKG_README_PATH = PKG_DIR / "README.md"
POINTER_README_PATH = POINTER_DIR / "README.md"
PARENT_TEST_PATH = PKG_DIR / "tests" / "test_software_deduplication.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "software-deduplication.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP18-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP18-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
MODEL_CONTRACT_PATH = (
    ROOT / "schemas" / "software-catalog" / "universal-software-catalog-model" / "contract.json"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_SD_MOD = _load_module("uad_e10_wp18_st01_software_deduplication", MODULE_PATH)

COLLECTION: str = _SD_MOD.COLLECTION
CONTRACT_VERSION: str = _SD_MOD.CONTRACT_VERSION
EVIDENCE_KINDS: set[str] = _SD_MOD.EVIDENCE_KINDS
FORBIDDEN_KEYS: set[str] = _SD_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _SD_MOD.FORBIDDEN_KEY_SUBSTRINGS
MATCH_REVISION: str = _SD_MOD.MATCH_REVISION
VALID_CLAIM_ORIGINS: set[str] = _SD_MOD.VALID_CLAIM_ORIGINS
ProductRecord = _SD_MOD.ProductRecord
SoftwareDeduplicator = _SD_MOD.SoftwareDeduplicator
find_forbidden_keys = _SD_MOD.find_forbidden_keys

EXPECTED_FIXTURE_SHA256 = "d39617f267cabe23b993f10b6fc61fd2164fb0c67623b0710db03de59627bca3"

EXPECTED_CASE_IDS = (
    "SD-001-IMPORT-PRIMARY-SUBMITTED",
    "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
    "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
    "SD-004-IMPORT-FORK-INFERRED",
    "SD-005-REPLAY-DUPLICATE-FEED-FIRST",
    "SD-006-REPLAY-DUPLICATE-FEED-SECOND",
    "SD-007-UNRELATED-EDITION-NOT-COLLAPSED",
    "SD-008-CONTRADICTORY-PUBLISHER-REFUSED",
    "SD-009-STAGE-FORK-MERGE-RETAINS-IDENTITY",
    "SD-010-REDIRECT-DEPENDENT-OBSERVATION-RESOLVES",
    "SD-011-REVERSE-MERGE-UNDO-RESTORES-SOURCE",
    "SD-012-PUBLISHER-ACQUISITION-AUTHORIZED-MERGE",
    "SD-013-REDIRECT-HOP-ONE",
    "SD-014-REDIRECT-HOP-TWO-TRANSITIVE",
    "SD-015-REDIRECT-TRANSITIVE-CYCLE-REFUSED",
    "SD-016-REDIRECT-DIRECT-CYCLE-REFUSED",
    "SD-017-PRODUCT-ID-CONFLICT-REFUSED",
    "SD-018-INVALID-RECORD-SHAPE-REFUSED",
    "SD-019-INVALID-CLAIM-ORIGIN-REFUSED",
    "SD-020-STAGE-MERGE-MISSING-EVIDENCE-REFUSED",
    "SD-021-STAGE-MERGE-UNKNOWN-PRODUCT-REFUSED",
    "SD-022-STAGE-MERGE-SELF-REFUSED",
    "SD-023-REDIRECT-SELF-REFUSED",
    "SD-024-REDIRECT-UNKNOWN-PRODUCT-REFUSED",
    "SD-025-UNDO-UNKNOWN-MERGE-REFUSED",
    "SD-026-WRONG-COLLECTION-USER-DATA-REFUSED",
    "SD-027-TOP-LEVEL-DEVICE-KEY-REFUSED",
    "SD-028-NESTED-INSTALLATION-TENANT-SERIAL-REFUSED",
    "SD-029-UNKNOWN-OPERATION-REFUSED",
)

CASE_PREREQUISITES: dict[str, tuple[str, ...]] = {
    "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED": ("SD-001-IMPORT-PRIMARY-SUBMITTED",),
    "SD-003-IMPORT-REPACK-DISTINCT-BUILD": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
    ),
    "SD-004-IMPORT-FORK-INFERRED": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
    ),
    "SD-005-REPLAY-DUPLICATE-FEED-FIRST": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
        "SD-004-IMPORT-FORK-INFERRED",
    ),
    "SD-006-REPLAY-DUPLICATE-FEED-SECOND": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
        "SD-004-IMPORT-FORK-INFERRED",
        "SD-005-REPLAY-DUPLICATE-FEED-FIRST",
    ),
    "SD-007-UNRELATED-EDITION-NOT-COLLAPSED": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
        "SD-004-IMPORT-FORK-INFERRED",
    ),
    "SD-008-CONTRADICTORY-PUBLISHER-REFUSED": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
    ),
    "SD-009-STAGE-FORK-MERGE-RETAINS-IDENTITY": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-004-IMPORT-FORK-INFERRED",
    ),
    "SD-010-REDIRECT-DEPENDENT-OBSERVATION-RESOLVES": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-004-IMPORT-FORK-INFERRED",
        "SD-009-STAGE-FORK-MERGE-RETAINS-IDENTITY",
    ),
    "SD-011-REVERSE-MERGE-UNDO-RESTORES-SOURCE": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-004-IMPORT-FORK-INFERRED",
        "SD-009-STAGE-FORK-MERGE-RETAINS-IDENTITY",
        "SD-010-REDIRECT-DEPENDENT-OBSERVATION-RESOLVES",
    ),
    "SD-012-PUBLISHER-ACQUISITION-AUTHORIZED-MERGE": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
    ),
    "SD-013-REDIRECT-HOP-ONE": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
    ),
    "SD-014-REDIRECT-HOP-TWO-TRANSITIVE": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
        "SD-013-REDIRECT-HOP-ONE",
    ),
    "SD-015-REDIRECT-TRANSITIVE-CYCLE-REFUSED": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
        "SD-013-REDIRECT-HOP-ONE",
        "SD-014-REDIRECT-HOP-TWO-TRANSITIVE",
    ),
    "SD-016-REDIRECT-DIRECT-CYCLE-REFUSED": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-002-IMPORT-SECOND-PUBLISHER-OBSERVED",
        "SD-013-REDIRECT-HOP-ONE",
    ),
    "SD-017-PRODUCT-ID-CONFLICT-REFUSED": ("SD-001-IMPORT-PRIMARY-SUBMITTED",),
    "SD-020-STAGE-MERGE-MISSING-EVIDENCE-REFUSED": (
        "SD-001-IMPORT-PRIMARY-SUBMITTED",
        "SD-003-IMPORT-REPACK-DISTINCT-BUILD",
    ),
    "SD-021-STAGE-MERGE-UNKNOWN-PRODUCT-REFUSED": ("SD-001-IMPORT-PRIMARY-SUBMITTED",),
    "SD-022-STAGE-MERGE-SELF-REFUSED": ("SD-001-IMPORT-PRIMARY-SUBMITTED",),
    "SD-023-REDIRECT-SELF-REFUSED": ("SD-001-IMPORT-PRIMARY-SUBMITTED",),
    "SD-024-REDIRECT-UNKNOWN-PRODUCT-REFUSED": ("SD-001-IMPORT-PRIMARY-SUBMITTED",),
}

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl", "smtplib"}
)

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
    }
)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke SoftwareDeduplicator.apply with network, subprocess, and file open blocked."""
    payload = copy.deepcopy(operation)
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        result = store.apply(payload)
    assert payload == operation, "store.apply mutated caller payload"
    return result


def _replay_fixture_sequence() -> tuple[Any, dict[str, dict[str, Any]]]:
    """Replay every planned fixture case sequentially through a fresh store offline."""
    store = SoftwareDeduplicator()
    results: dict[str, dict[str, Any]] = {}
    for case in CASES:
        results[case["case_id"]] = _apply_offline(store, case["input"])
    return store, results


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    return imported


def _import_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "import_record",
        "product_id": "prod-synthetic-example",
        "name": "Synthetic Example App",
        "publisher_id": "pub-synthetic-example",
        "ecosystem": "deb",
        "version_id": "v1.0.0",
        "build_id": None,
        "claim_origin": "submitted",
    }
    op.update(overrides)
    return op


def _assert_case_result(
    store: Any, case: dict[str, Any], result: dict[str, Any], case_id: str
) -> None:
    """Assert exact expected disposition, reason, state, and invariants for a fixture case."""
    payload = case["input"]
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        assert "merge_id" not in result, case_id
        assert "canonical_id" not in result, case_id
        assert "restored" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    assert result["disposition"] == "accepted", case_id
    op = payload.get("operation", "import_record")

    if op == "import_record":
        rec = result["record"]
        assert isinstance(rec, ProductRecord), case_id
        assert rec.product_id == payload["product_id"], case_id
        assert rec.name == payload["name"], case_id
        assert rec.publisher_id == payload["publisher_id"], case_id
        assert rec.ecosystem == payload["ecosystem"], case_id
        assert rec.version_id == payload["version_id"], case_id
        assert rec.build_id == payload.get("build_id"), case_id
        assert rec.claim_origin == payload["claim_origin"], case_id
        assert store.records[payload["product_id"]] == rec, case_id
    elif op == "stage_merge":
        assert result["status"] == expected["status"] == "staged", case_id
        assert result["merge_id"].startswith("merge-"), case_id
        if "merge_id" in expected:
            assert result["merge_id"] == expected["merge_id"], case_id
        if expected.get("merge_id_present"):
            assert result["merge_id"], case_id
        staged = next(m for m in store.merges if m["merge_id"] == result["merge_id"])
        assert staged["source_id"] == payload["source_id"], case_id
        assert staged["target_id"] == payload["target_id"], case_id
        assert staged["status"] == "staged", case_id
        if "retained" in expected:
            assert staged["retained"] == expected["retained"], case_id
    elif op == "apply_redirect":
        assert result["canonical_id"] == expected["canonical_id"] == payload["target_id"], case_id
        assert store.redirects[payload["source_id"]] == payload["target_id"], case_id
    elif op == "undo":
        assert result["restored"] == expected["restored"], case_id
        target_merge = next(m for m in store.merges if m["merge_id"] == payload["merge_id"])
        if "merge_status" in expected:
            assert target_merge["status"] == expected["merge_status"], case_id
        if "undo_count" in expected:
            assert len(store.undo_history) == expected["undo_count"], case_id

    if "record_count" in expected:
        assert len(store.records) == expected["record_count"], case_id

    for pid, expected_canonical in expected.get("canonical_checks", {}).items():
        assert store.canonical(pid) == expected_canonical, f"{case_id}: canonical({pid})"


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PKG_INIT_PATH,
        PKG_README_PATH,
        POINTER_README_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
        MODEL_CONTRACT_PATH,
    ):
        assert required_path.is_file(), f"missing expected file: {required_path}"

    assert list(POINTER_DIR.rglob("*.py")) == [], (
        f"unexpected Python file under pointer dir {POINTER_DIR}"
    )

    this_file = Path(__file__).resolve()
    matches = [p for p in ROOT.rglob(this_file.name) if ".git" not in p.parts]
    assert matches == [this_file], f"basename {this_file.name} is not globally unique: {matches}"

    for guarded_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if guarded_dir.is_dir():
            assert list(guarded_dir.rglob("__init__.py")) == [], (
                f"unexpected __init__.py under {guarded_dir}"
            )


def test_offline_stdlib_only_imports_and_no_secrets_in_deliverables() -> None:
    mod_imports = _imported_top_level_modules(MODULE_PATH)
    assert mod_imports.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden offline imports in {MODULE_PATH}: {mod_imports & FORBIDDEN_OFFLINE_IMPORTS}"
    )

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert (test_imports - {"socket", "subprocess"}).isdisjoint(FORBIDDEN_OFFLINE_IMPORTS)

    for text_path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, Path(__file__).resolve()):
        raw = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(raw) is None, f"secret-like pattern matched in {text_path}"

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    walked_keys = _walk_keys(FIXTURE)
    assert walked_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"unexpected credential keys in fixture: {walked_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_fixture_metadata_legacy_products_digest_and_doc_alignment() -> None:
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["fixture_id"] == "uad.software-deduplication.v1"
    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"

    # Legacy products list consumed by packages/uad_software_deduplication/tests/test_software_deduplication.py
    assert FIXTURE["products"] == [
        {
            "product_id": "p1",
            "name": "Example App",
            "publisher_id": "pub-a",
            "ecosystem": "deb",
            "version_id": "v1",
            "build_id": None,
            "claim_origin": "submitted",
        },
        {
            "product_id": "p2",
            "name": "Example App",
            "publisher_id": "pub-b",
            "ecosystem": "deb",
            "version_id": "v1",
            "build_id": None,
            "claim_origin": "observed",
        },
        {
            "product_id": "p3",
            "name": "Example App",
            "publisher_id": "pub-a",
            "ecosystem": "deb",
            "version_id": "v1",
            "build_id": "b1",
            "claim_origin": "submitted",
        },
        {
            "product_id": "p4",
            "name": "Example App Fork",
            "publisher_id": "pub-a",
            "ecosystem": "deb",
            "version_id": "v2",
            "build_id": None,
            "claim_origin": "inferred",
        },
    ]

    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(actual_ids) == len(set(actual_ids)) == 29

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    model_contract = json.loads(MODEL_CONTRACT_PATH.read_text(encoding="utf-8"))

    assert "software-deduplication.json" in prompt_text
    assert "software-deduplication.json" in parent_prompt_text
    assert "software-deduplication.json" in doc_text
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    assert set(FORBIDDEN_KEY_SUBSTRINGS) == set(model_contract["forbidden_substrings"])
    for key in (
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "installation_id",
        "hostname",
        "raw_value",
        "raw_payload",
    ):
        assert key in FORBIDDEN_KEYS
        assert key in model_contract["forbidden_fields"]

    store1, run1 = _replay_fixture_sequence()
    store2, run2 = _replay_fixture_sequence()
    assert run1 == run2
    assert store1.records == store2.records
    assert store1.merges == store2.merges
    assert store1.redirects == store2.redirects
    assert store1.undo_history == store2.undo_history


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_sequential_fixture_replay_exact_expectations(case_id: str) -> None:
    store = SoftwareDeduplicator()
    target_idx = EXPECTED_CASE_IDS.index(case_id)
    res: dict[str, Any] = {}
    for idx in range(target_idx + 1):
        res = _apply_offline(store, CASES[idx]["input"])
    _assert_case_result(store, CASES[target_idx], res, case_id)


def test_sequential_replay_final_store_state() -> None:
    store, results = _replay_fixture_sequence()

    assert len(store.records) == 5
    assert set(store.records) == {"p1", "p2", "p3", "p4", "p5-edition"}

    assert results["SD-005-REPLAY-DUPLICATE-FEED-FIRST"]["reason"] == "duplicate"
    assert results["SD-006-REPLAY-DUPLICATE-FEED-SECOND"]["reason"] == "duplicate"
    assert results["SD-009-STAGE-FORK-MERGE-RETAINS-IDENTITY"]["merge_id"] == "merge-1"
    assert results["SD-012-PUBLISHER-ACQUISITION-AUTHORIZED-MERGE"]["merge_id"] == "merge-2"

    assert len(store.merges) == 2
    assert store.merges[0] == {
        "merge_id": "merge-1",
        "source_id": "p4",
        "target_id": "p1",
        "evidence": {
            "kind": "fork_of",
            "source_id": "synthetic:curation-1",
            "recorded_at": "2026-01-10T00:00:00Z",
        },
        "status": "reverted",
        "retained": {"version_id": "v2", "build_id": None},
    }
    assert store.merges[1] == {
        "merge_id": "merge-2",
        "source_id": "p2",
        "target_id": "p1",
        "evidence": {
            "kind": "publisher_acquisition",
            "source_id": "synthetic:publisher-registry",
            "recorded_at": "2026-01-11T00:00:00Z",
        },
        "status": "staged",
        "retained": {"version_id": "v1", "build_id": None},
    }

    assert store.redirects == {"p1": "p2", "p2": "p3"}
    assert store.canonical("p1") == "p3"
    assert store.canonical("p2") == "p3"
    assert store.canonical("p3") == "p3"
    assert store.canonical("p4") == "p4"
    assert store.canonical("p5-edition") == "p5-edition"

    assert store.undo_history == [
        {
            "undo_id": "undo-1",
            "merge_id": "merge-1",
            "source_id": "p4",
            "target_id": "p1",
        }
    ]


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_isolated_fixture_case_replay(case_id: str) -> None:
    """Replay every fixture case in an isolated store with minimal prerequisites."""
    store = SoftwareDeduplicator()
    for prereq_id in CASE_PREREQUISITES.get(case_id, ()):
        prereq_res = _apply_offline(store, CASES_BY_ID[prereq_id]["input"])
        assert prereq_res["disposition"] == "accepted", prereq_id

    case = CASES_BY_ID[case_id]
    before_records = dict(store.records)
    before_merges = copy.deepcopy(store.merges)
    before_redirects = dict(store.redirects)
    before_undo = copy.deepcopy(store.undo_history)

    result = _apply_offline(store, case["input"])
    _assert_case_result(store, case, result, case_id)

    if case["expected"]["disposition"] == "refused":
        assert store.records == before_records, case_id
        assert store.merges == before_merges, case_id
        assert store.redirects == before_redirects, case_id
        assert store.undo_history == before_undo, case_id


# ------------------------------------------------------------------ ST01 invariants


def test_duplicate_import_idempotency_and_field_conflict_detection() -> None:
    store = SoftwareDeduplicator()
    base = _import_op(product_id="p-synth-1", name="Synthetic Suite", version_id="1.0.0", build_id="b10")

    first = _apply_offline(store, base)
    second = _apply_offline(store, base)
    third = _apply_offline(store, base)
    assert first["disposition"] == "accepted" and first["reason"] == "ok"
    assert second["disposition"] == "accepted" and second["reason"] == "duplicate"
    assert third["disposition"] == "accepted" and third["reason"] == "duplicate"
    assert len(store.records) == 1

    # Changing any content field on the same product_id is refused as product_id_conflict.
    for field_name, changed_value in (
        ("name", "Synthetic Suite Renamed"),
        ("publisher_id", "pub-synthetic-other"),
        ("ecosystem", "rpm"),
        ("version_id", "2.0.0"),
        ("build_id", "b11"),
        ("build_id", None),
        ("claim_origin", "observed"),
    ):
        conflict_res = _apply_offline(store, _import_op(**{
            "product_id": "p-synth-1",
            "name": "Synthetic Suite",
            "version_id": "1.0.0",
            "build_id": "b10",
            field_name: changed_value,
        }))
        assert conflict_res == {"disposition": "refused", "reason": "product_id_conflict"}
    assert len(store.records) == 1


def test_fork_repack_edition_and_normalized_name_non_collapse() -> None:
    store = SoftwareDeduplicator()
    variants = [
        _import_op(product_id="p-base", name="Example App", publisher_id="pub-a", ecosystem="deb", version_id="v1", build_id=None),
        _import_op(product_id="p-ws-case", name="  example   app ", publisher_id="pub-a", ecosystem="deb", version_id="v1", build_id=None),
        _import_op(product_id="p-repack", name="Example App", publisher_id="pub-a", ecosystem="deb", version_id="v1", build_id="repack-2"),
        _import_op(product_id="p-fork", name="Example App Fork", publisher_id="pub-a", ecosystem="deb", version_id="v1", build_id=None),
        _import_op(product_id="p-edition", name="Example App Community", publisher_id="pub-a", ecosystem="deb", version_id="v1", build_id=None),
        _import_op(product_id="p-other-pub", name="Example App", publisher_id="pub-b", ecosystem="deb", version_id="v1", build_id=None),
        _import_op(product_id="p-other-eco", name="Example App", publisher_id="pub-a", ecosystem="rpm", version_id="v1", build_id=None),
    ]
    for op in variants:
        res = _apply_offline(store, op)
        assert res["disposition"] == "accepted" and res["reason"] == "ok"

    assert len(store.records) == len(variants)
    for op in variants:
        pid = op["product_id"]
        assert store.canonical(pid) == pid


def test_evidence_kinds_publisher_rules_redirects_and_undo_semantics() -> None:
    store = SoftwareDeduplicator()
    _apply_offline(store, _import_op(product_id="p-a1", publisher_id="pub-1", version_id="1.0", build_id="b1"))
    _apply_offline(store, _import_op(product_id="p-a2", publisher_id="pub-1", version_id="1.1", build_id="b2"))
    _apply_offline(store, _import_op(product_id="p-b1", publisher_id="pub-2", version_id="1.0", build_id="b9"))

    # Same publisher allows all three evidence kinds; merges remain staged without auto-redirect.
    for kind in sorted(EVIDENCE_KINDS):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "stage_merge",
                "source_id": "p-a2",
                "target_id": "p-a1",
                "evidence": {"kind": kind, "source_id": "synthetic:feed", "recorded_at": "2026-02-01T00:00:00Z"},
            },
        )
        assert res["disposition"] == "accepted"
        assert res["status"] == "staged"
    assert store.redirects == {}
    assert store.canonical("p-a2") == "p-a2"

    # Cross-publisher duplicate_feed is refused, while publisher_acquisition and fork_of succeed.
    assert _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "stage_merge",
            "source_id": "p-b1",
            "target_id": "p-a1",
            "evidence": {"kind": "duplicate_feed", "source_id": "synthetic:feed", "recorded_at": "2026-02-01T00:00:00Z"},
        },
    ) == {"disposition": "refused", "reason": "contradictory_publisher"}

    acq = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "stage_merge",
            "source_id": "p-b1",
            "target_id": "p-a1",
            "evidence": {"kind": "publisher_acquisition", "source_id": "synthetic:registry", "recorded_at": "2026-02-01T00:00:00Z"},
        },
    )
    assert acq["disposition"] == "accepted" and acq["status"] == "staged"

    # Dependent observation resolves through redirect, then undo reverts and keeps observation valid.
    assert _apply_offline(
        store,
        {"target_collection": "software_catalog", "operation": "apply_redirect", "source_id": "p-b1", "target_id": "p-a1"},
    ) == {"disposition": "accepted", "reason": "ok", "canonical_id": "p-a1"}
    dependent_observation = {"observation_id": "obs-synthetic-1", "product_id": "p-b1"}
    assert store.canonical(dependent_observation["product_id"]) == "p-a1"

    undo_res = _apply_offline(
        store,
        {"target_collection": "software_catalog", "operation": "undo", "merge_id": acq["merge_id"]},
    )
    assert undo_res == {"disposition": "accepted", "reason": "ok", "restored": "p-b1"}
    assert store.canonical(dependent_observation["product_id"]) == "p-b1"
    assert dependent_observation["product_id"] in store.records

    # Undo only clears a redirect matching (source_id -> target_id); unrelated redirects stay intact.
    _apply_offline(
        store,
        {"target_collection": "software_catalog", "operation": "apply_redirect", "source_id": "p-a2", "target_id": "p-b1"},
    )
    first_merge_id = store.merges[0]["merge_id"]  # p-a2 -> p-a1
    _apply_offline(store, {"target_collection": "software_catalog", "operation": "undo", "merge_id": first_merge_id})
    assert store.redirects.get("p-a2") == "p-b1"


def test_claim_origins_and_validation_refusals() -> None:
    store = SoftwareDeduplicator()

    for idx, origin in enumerate(sorted(VALID_CLAIM_ORIGINS), start=1):
        res = _apply_offline(store, _import_op(product_id=f"p-origin-{idx}", claim_origin=origin))
        assert res["disposition"] == "accepted"
        assert res["record"].claim_origin == origin

    for bad_origin in ("guessed", "", None, "verified"):
        assert _apply_offline(store, _import_op(product_id="p-bad-origin", claim_origin=bad_origin)) == {
            "disposition": "refused",
            "reason": "invalid_claim_origin",
        }

    # Omitted operation defaults to import_record.
    defaulted_op = _import_op(product_id="p-defaulted-op")
    defaulted_op.pop("operation")
    assert _apply_offline(store, defaulted_op)["disposition"] == "accepted"

    for bad_record in (
        _import_op(product_id=""),
        _import_op(product_id=None),
        _import_op(name="   "),
        _import_op(name=123),
        _import_op(publisher_id=""),
        _import_op(ecosystem=""),
        _import_op(version_id=""),
    ):
        assert _apply_offline(store, bad_record) == {
            "disposition": "refused",
            "reason": "invalid_record_shape",
        }

    for bad_merge in (
        {"target_collection": "software_catalog", "operation": "stage_merge", "source_id": "", "target_id": "p-origin-1"},
        {"target_collection": "software_catalog", "operation": "stage_merge", "source_id": "p-origin-1", "target_id": ""},
        {"target_collection": "software_catalog", "operation": "stage_merge", "source_id": "p-origin-1", "target_id": "p-origin-1"},
    ):
        assert _apply_offline(store, bad_merge) == {
            "disposition": "refused",
            "reason": "invalid_merge_shape",
        }

    for bad_evidence in (None, "duplicate_feed", {}, {"kind": "unknown_kind"}):
        assert _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "stage_merge",
                "source_id": "p-origin-1",
                "target_id": "p-origin-2",
                "evidence": bad_evidence,
            },
        ) == {"disposition": "refused", "reason": "missing_evidence"}

    for bad_redirect in (
        {"target_collection": "software_catalog", "operation": "apply_redirect", "source_id": "", "target_id": "p-origin-1"},
        {"target_collection": "software_catalog", "operation": "apply_redirect", "source_id": "p-origin-1", "target_id": ""},
        {"target_collection": "software_catalog", "operation": "apply_redirect", "source_id": "p-origin-1", "target_id": "p-origin-1"},
    ):
        assert _apply_offline(store, bad_redirect) == {
            "disposition": "refused",
            "reason": "invalid_redirect_shape",
        }

    for unknown_op in ("auto_merge", "delete_product", "", None):
        assert _apply_offline(store, _import_op(operation=unknown_op)) == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_KEYS))
def test_every_forbidden_key_refused_top_level_and_nested(forbidden_key: str) -> None:
    store = SoftwareDeduplicator()

    top_res = _apply_offline(store, _import_op(**{forbidden_key: "synthetic-placeholder"}))
    assert top_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    nested_res = _apply_offline(
        store,
        _import_op(meta={"items": [{forbidden_key: "synthetic-placeholder"}]}),
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }
    assert len(store.records) == 0


def test_forbidden_substrings_null_handling_collection_boundary_and_exports() -> None:
    assert find_forbidden_keys({"install_path": "/opt/synth"}) == ["install_path"]
    assert find_forbidden_keys({"SerialTag": "SYNTH-TEST-1"}) == ["SerialTag"]
    assert find_forbidden_keys({"preinstalled_flag": True}) == ["preinstalled_flag"]
    assert find_forbidden_keys({"device_id": None, "installed_at": None}) == []
    assert find_forbidden_keys({"installed_count": 0}) == ["installed_count"]
    assert find_forbidden_keys({"device_id": ""}) == ["device_id"]
    assert find_forbidden_keys({"is_installed": False}) == ["is_installed"]

    store = SoftwareDeduplicator()
    for bad_collection in ("user_data", "hardware_catalog", "", None, "other"):
        assert _apply_offline(store, _import_op(target_collection=bad_collection)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    no_col = _import_op(product_id="p-no-col")
    no_col.pop("target_collection")
    assert _apply_offline(store, no_col)["disposition"] == "accepted"

    pkg_init_text = PKG_INIT_PATH.read_text(encoding="utf-8")
    for symbol in (
        "COLLECTION",
        "CONTRACT_VERSION",
        "MATCH_REVISION",
        "ProductRecord",
        "SoftwareDeduplicator",
        "find_forbidden_keys",
    ):
        assert symbol in pkg_init_text
    assert MATCH_REVISION == "1.0.0"
