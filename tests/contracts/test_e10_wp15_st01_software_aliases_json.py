"""Offline contract tests for UAD-E10-WP15-T01-ST01 (#745).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/software-aliases.json`` against the real
software aliases registry module at
``packages/uad_software_aliases/software_aliases.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, zero Python files under the pointer directory
  ``packages/software-matching/software-aliases/``, stdlib-only offline imports,
  zero real secrets, and deterministic SHA-256 fixture digest.
- Replays all 19 planned fixture cases (``SA-001`` through ``SA-019``)
  sequentially and in isolated prerequisite-seeded runs under mocked offline
  socket, subprocess, and file-open guards, checking exact dispositions,
  refusal reasons, forbidden fields, alias records, and match outcomes.
- Verifies ST01 invariants and edge cases against ``SoftwareAliasRegistry``,
  ``normalize_display_name``, and ``find_forbidden_keys``:
  * Whitespace and case normalization only (punctuation preserved; raw alias
    string preserved verbatim).
  * Vendor renames resolve to one product without conflict.
  * Identical package display names from conflicting publishers and forks with
    identical package names return candidate products with ``conflict: true``
    and never create an automatic link.
  * Scope (``product`` / ``release`` / ``package``) and ecosystem qualify
    matches without cross-leaking; ``language`` metadata is preserved.
  * Claim origins (``submitted`` / ``observed`` / ``inferred``) stay distinct.
  * ``software_catalog`` collection boundary and deep recursive refusal of
    device, installation, serial, and tenant keys at any depth.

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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

PKG_DIR = ROOT / "packages" / "uad_software_aliases"
POINTER_DIR = ROOT / "packages" / "software-matching" / "software-aliases"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "software-aliases.json"
MODULE_PATH = PKG_DIR / "software_aliases.py"
PKG_INIT_PATH = PKG_DIR / "__init__.py"
PKG_README_PATH = PKG_DIR / "README.md"
POINTER_README_PATH = POINTER_DIR / "README.md"
PARENT_TEST_PATH = PKG_DIR / "tests" / "test_software_aliases.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "software-aliases.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP15-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP15-T01.md"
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


_SA_MOD = _load_module("uad_e10_wp15_st01_software_aliases", MODULE_PATH)

ALIAS_NAMESPACE: uuid.UUID = _SA_MOD.ALIAS_NAMESPACE
COLLECTION: str = _SA_MOD.COLLECTION
CONTRACT_VERSION: str = _SA_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: set[str] = _SA_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _SA_MOD.FORBIDDEN_KEY_SUBSTRINGS
VALID_CLAIM_ORIGINS: set[str] = _SA_MOD.VALID_CLAIM_ORIGINS
VALID_SCOPES: set[str] = _SA_MOD.VALID_SCOPES
SoftwareAliasRegistry = _SA_MOD.SoftwareAliasRegistry
find_forbidden_keys = _SA_MOD.find_forbidden_keys
normalize_display_name = _SA_MOD.normalize_display_name

EXPECTED_FIXTURE_SHA256 = "0cbc2beceafb8eea4f1419ee1628594740f5774fdd7f0023ed906087e3838ee8"

EXPECTED_CASE_IDS = (
    "SA-001-REGISTER-QUALIFIED-ALIAS",
    "SA-002-WHITESPACE-CASE-NORMALIZED-MATCH",
    "SA-003-VENDOR-RENAME-SAME-PRODUCT",
    "SA-004-IDENTICAL-DISPLAY-NAMES-CONFLICTING-PUBLISHERS",
    "SA-005-ALIAS-ONLY-MATCH-RETURNS-CANDIDATES-NO-LINK",
    "SA-006-FORKS-IDENTICAL-PACKAGE-NAMES-AMBIGUOUS",
    "SA-007-FORKS-AMBIGUOUS-MATCH",
    "SA-008-FORKS-MATCH-CANDIDATES",
    "SA-009-SCOPE-QUALIFIES-MATCH",
    "SA-010-SCOPE-MISMATCH-UNMATCHED",
    "SA-011-SCOPE-MATCH-RELEASE",
    "SA-012-ECOSYSTEM-QUALIFIES-MATCH",
    "SA-013-UNMATCHED-EMPTY",
    "SA-014-INVALID-CLAIM-ORIGIN-REFUSED",
    "SA-015-DUPLICATE-ALIAS-REFUSED",
    "SA-016-INSTALL-STATE-REFUSED",
    "SA-017-NESTED-INSTALL-REFUSED",
    "SA-018-WRONG-COLLECTION-REFUSED",
    "SA-019-INVALID-SCOPE-REFUSED",
)

CASE_PREREQUISITES: dict[str, tuple[str, ...]] = {
    "SA-002-WHITESPACE-CASE-NORMALIZED-MATCH": ("SA-001-REGISTER-QUALIFIED-ALIAS",),
    "SA-005-ALIAS-ONLY-MATCH-RETURNS-CANDIDATES-NO-LINK": (
        "SA-001-REGISTER-QUALIFIED-ALIAS",
        "SA-004-IDENTICAL-DISPLAY-NAMES-CONFLICTING-PUBLISHERS",
    ),
    "SA-008-FORKS-MATCH-CANDIDATES": (
        "SA-006-FORKS-IDENTICAL-PACKAGE-NAMES-AMBIGUOUS",
        "SA-007-FORKS-AMBIGUOUS-MATCH",
    ),
    "SA-010-SCOPE-MISMATCH-UNMATCHED": ("SA-009-SCOPE-QUALIFIES-MATCH",),
    "SA-011-SCOPE-MATCH-RELEASE": ("SA-009-SCOPE-QUALIFIES-MATCH",),
    "SA-012-ECOSYSTEM-QUALIFIES-MATCH": (
        "SA-001-REGISTER-QUALIFIED-ALIAS",
        "SA-004-IDENTICAL-DISPLAY-NAMES-CONFLICTING-PUBLISHERS",
    ),
    "SA-015-DUPLICATE-ALIAS-REFUSED": ("SA-001-REGISTER-QUALIFIED-ALIAS",),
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _apply_offline(registry: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke SoftwareAliasRegistry.apply with network, subprocess, and file open blocked."""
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
        return registry.apply(operation)


def _replay_fixture_sequence() -> tuple[Any, dict[str, dict[str, Any]]]:
    """Replay every planned fixture case sequentially through a fresh registry offline."""
    registry = SoftwareAliasRegistry()
    results: dict[str, dict[str, Any]] = {}
    for case in CASES:
        results[case["case_id"]] = _apply_offline(registry, copy.deepcopy(case["input"]))
    return registry, results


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


def _register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_alias",
        "product_id": "product-synth-example",
        "alias": "Synthetic Example Tool",
        "ecosystem": "deb",
        "publisher_id": "pub-synth-example",
        "language": "en",
        "scope": "product",
        "claim_origin": "observed",
        "source_id": "synthetic:package-index",
        "recorded_at": "2026-02-01T00:00:00Z",
    }
    op.update(overrides)
    return op


def _assert_alias_record_shape(
    record: dict[str, Any], payload: dict[str, Any], case_id: str
) -> None:
    """Validate an accepted register_alias output record against the ST01/T01 contract."""
    assert set(record.keys()) == {"contract_version", "collection", "alias"}, case_id
    assert record["contract_version"] == CONTRACT_VERSION == "1.0.0", case_id
    assert record["collection"] == COLLECTION == "software_catalog", case_id

    alias_rec = record["alias"]
    expected_keys = {
        "alias_id",
        "product_id",
        "alias",
        "normalized_name",
        "ecosystem",
        "publisher_id",
        "language",
        "scope",
        "claim_origin",
        "source_id",
        "recorded_at",
    }
    assert set(alias_rec.keys()) == expected_keys, case_id

    expected_scope = payload.get("scope", "product")
    expected_id = str(
        uuid.uuid5(
            ALIAS_NAMESPACE,
            f"{payload['product_id']}\x1f{payload['alias']}\x1f{expected_scope}",
        )
    )
    assert UUID_RE.fullmatch(alias_rec["alias_id"]), case_id
    assert alias_rec["alias_id"] == expected_id, case_id
    assert alias_rec["product_id"] == payload["product_id"], case_id
    assert alias_rec["alias"] == payload["alias"], case_id
    assert alias_rec["normalized_name"] == normalize_display_name(payload["alias"]), case_id
    assert alias_rec["ecosystem"] == payload.get("ecosystem"), case_id
    assert alias_rec["publisher_id"] == payload.get("publisher_id"), case_id
    assert alias_rec["language"] == payload.get("language"), case_id
    assert alias_rec["scope"] == expected_scope, case_id
    assert alias_rec["claim_origin"] == payload["claim_origin"], case_id
    assert alias_rec["source_id"] == payload["source_id"].strip(), case_id
    assert ISO_UTC_RE.fullmatch(alias_rec["recorded_at"]), case_id
    assert alias_rec["recorded_at"] == payload["recorded_at"], case_id


def _assert_case_result(
    case: dict[str, Any], result: dict[str, Any], case_id: str
) -> None:
    """Assert exact expected disposition, reason, record/match shape, and invariants."""
    payload = case["input"]
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        assert "match" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    assert result["disposition"] == "accepted", case_id
    assert result["reason"] == "ok", case_id

    op = payload.get("operation", "register_alias")
    if op == "register_alias":
        assert "record" in result and "match" not in result, case_id
        _assert_alias_record_shape(result["record"], payload, case_id)
        alias_rec = result["record"]["alias"]
        if expected.get("alias_id_present"):
            assert alias_rec["alias_id"], case_id
        if "normalized_name" in expected:
            assert alias_rec["normalized_name"] == expected["normalized_name"], case_id
        if "scope" in expected:
            assert alias_rec["scope"] == expected["scope"], case_id
    elif op == "match_alias":
        assert "match" in result and "record" not in result, case_id
        match = result["match"]
        assert "link" not in match, case_id
        assert match["outcome"] == expected["outcome"], case_id
        if expected["outcome"] == "matched":
            assert match["product_id"] == expected["product_id"], case_id
            assert match["candidates"] == [expected["product_id"]], case_id
            assert match["conflict"] is False, case_id
        elif expected["outcome"] == "candidates":
            assert "product_id" not in match, case_id
            assert match["candidates"] == expected["candidates"], case_id
            assert match["conflict"] is expected["conflict"], case_id
        elif expected["outcome"] == "unmatched":
            assert "product_id" not in match, case_id
            assert match["candidates"] == expected["candidates"] == [], case_id
        else:
            raise AssertionError(f"unexpected outcome {match['outcome']!r} in {case_id}")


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


def test_fixture_metadata_digest_docs_and_replay_determinism() -> None:
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["fixture_id"] == "uad.software-aliases.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"

    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(actual_ids) == len(set(actual_ids)) == 19

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    model_contract = json.loads(MODEL_CONTRACT_PATH.read_text(encoding="utf-8"))

    assert "software-aliases.json" in prompt_text
    assert "software-aliases.json" in doc_text
    assert "`SA-009`..`SA-011`" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        short_id = "-".join(case_id.split("-")[:2])
        if short_id == "SA-010":
            continue
        assert short_id in doc_text, f"{short_id} missing from {DOC_PATH}"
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

    reg1, run1 = _replay_fixture_sequence()
    reg2, run2 = _replay_fixture_sequence()
    assert run1 == run2
    assert reg1.aliases == reg2.aliases


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_sequential_fixture_replay_exact_expectations(case_id: str) -> None:
    _, results = _replay_fixture_sequence()
    _assert_case_result(CASES_BY_ID[case_id], results[case_id], case_id)


def test_sequential_replay_final_registry_state() -> None:
    registry, _ = _replay_fixture_sequence()
    # Only the 6 valid register_alias cases (SA-001, SA-003, SA-004, SA-006, SA-007, SA-009)
    # are stored; match queries and refused operations never mutate registry.aliases.
    assert len(registry.aliases) == 6
    stored_triples = sorted(
        (rec["alias"]["product_id"], rec["alias"]["alias"], rec["alias"]["scope"])
        for rec in registry.aliases.values()
    )
    assert stored_triples == sorted(
        [
            ("product-synth-a", "ACME Editor", "product"),
            ("product-synth-a", "acme corp editor", "product"),
            ("product-synth-b", "ACME Editor", "product"),
            ("product-synth-fork1", "shared-editor", "package"),
            ("product-synth-fork2", "shared-editor", "package"),
            ("product-synth-a", "7.0", "release"),
        ]
    )


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_isolated_fixture_case_replay(case_id: str) -> None:
    """Replay every fixture case in an isolated registry with minimal prerequisites."""
    registry = SoftwareAliasRegistry()
    for prereq_id in CASE_PREREQUISITES.get(case_id, ()):
        prereq_res = _apply_offline(registry, copy.deepcopy(CASES_BY_ID[prereq_id]["input"]))
        assert prereq_res["disposition"] == "accepted", prereq_id

    case = CASES_BY_ID[case_id]
    before_count = len(registry.aliases)
    result = _apply_offline(registry, copy.deepcopy(case["input"]))
    _assert_case_result(case, result, case_id)
    if case["expected"]["disposition"] == "refused":
        assert len(registry.aliases) == before_count, case_id


# ------------------------------------------------------------------ ST01 invariants


def test_normalization_is_whitespace_and_case_only_and_preserves_raw_string() -> None:
    assert normalize_display_name("  ACME   Editor ") == "acme editor"
    assert normalize_display_name("acme\t\neditor") == "acme editor"
    assert normalize_display_name("Acme-Editor") == "acme-editor"
    assert normalize_display_name("Acme.Editor") == "acme.editor"
    assert normalize_display_name("Acme_Editor/Pro") == "acme_editor/pro"

    registry = SoftwareAliasRegistry()
    raw_alias = "  ACME-Tool\tV2  "
    reg = _apply_offline(registry, _register_op(alias=raw_alias))
    assert reg["disposition"] == "accepted"
    assert reg["record"]["alias"]["alias"] == raw_alias
    assert reg["record"]["alias"]["normalized_name"] == "acme-tool v2"

    exact_Punct = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "acme-tool   V2",
            "scope": "product",
        },
    )
    assert exact_Punct["match"] == {
        "outcome": "matched",
        "product_id": "product-synth-example",
        "candidates": ["product-synth-example"],
        "conflict": False,
    }

    # Punctuation is never stripped or normalized away.
    missing_hyphen = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "acme tool v2",
            "scope": "product",
        },
    )
    assert missing_hyphen["match"] == {"outcome": "unmatched", "candidates": []}


def test_vendor_rename_conflicting_publishers_forks_and_dedup() -> None:
    registry = SoftwareAliasRegistry()
    # Vendor rename on the same product stays matched cleanly under both names.
    _apply_offline(
        registry,
        _register_op(product_id="prod-synth-vendor", alias="OldVendor Suite", publisher_id="pub-1"),
    )
    _apply_offline(
        registry,
        _register_op(
            product_id="prod-synth-vendor",
            alias="NewVendor Suite",
            publisher_id="pub-1",
            claim_origin="submitted",
        ),
    )
    for query in ("oldvendor suite", "NEWVENDOR   SUITE"):
        m = _apply_offline(
            registry,
            {"target_collection": "software_catalog", "operation": "match_alias", "alias": query},
        )
        assert m["match"] == {
            "outcome": "matched",
            "product_id": "prod-synth-vendor",
            "candidates": ["prod-synth-vendor"],
            "conflict": False,
        }

    # Same product registered with two case variants in different ecosystems still deduplicates.
    _apply_offline(
        registry,
        _register_op(product_id="prod-synth-multi", alias="Shared-Same-Prod", ecosystem="deb"),
    )
    _apply_offline(
        registry,
        _register_op(product_id="prod-synth-multi", alias="shared-same-prod", ecosystem="rpm"),
    )
    dedup_match = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "SHARED-SAME-PROD",
        },
    )
    assert dedup_match["match"] == {
        "outcome": "matched",
        "product_id": "prod-synth-multi",
        "candidates": ["prod-synth-multi"],
        "conflict": False,
    }

    # Conflicting publishers and forks with identical package names return candidates, never link.
    _apply_offline(
        registry,
        _register_op(
            product_id="prod-synth-fork-a",
            alias="forked-pkg",
            publisher_id="pub-synth-fork-a",
            scope="package",
        ),
    )
    _apply_offline(
        registry,
        _register_op(
            product_id="prod-synth-fork-b",
            alias="Forked-Pkg",
            publisher_id="pub-synth-fork-b",
            scope="package",
        ),
    )
    conflict_match = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "  forked-pkg  ",
            "scope": "package",
        },
    )
    assert conflict_match["match"] == {
        "outcome": "candidates",
        "candidates": ["prod-synth-fork-a", "prod-synth-fork-b"],
        "conflict": True,
    }
    assert "product_id" not in conflict_match["match"]
    assert "link" not in conflict_match["match"]


def test_scope_ecosystem_language_and_claim_origins() -> None:
    registry = SoftwareAliasRegistry()

    for idx, origin in enumerate(sorted(VALID_CLAIM_ORIGINS), start=1):
        res = _apply_offline(
            registry,
            _register_op(
                product_id=f"prod-synth-origin-{idx}",
                alias=f"Origin Tool {origin}",
                claim_origin=origin,
                language="ja" if idx == 1 else "en",
                scope="product" if idx == 1 else ("release" if idx == 2 else "package"),
                ecosystem="pypi" if idx == 1 else "npm",
            ),
        )
        assert res["disposition"] == "accepted"
        assert res["record"]["alias"]["claim_origin"] == origin

    # Scope isolation across all three VALID_SCOPES
    _apply_offline(
        registry,
        _register_op(product_id="prod-synth-scope", alias="ScopeProbe", scope="package"),
    )
    for wrong_scope in ("product", "release"):
        res = _apply_offline(
            registry,
            {
                "target_collection": "software_catalog",
                "operation": "match_alias",
                "alias": "ScopeProbe",
                "scope": wrong_scope,
            },
        )
        assert res["match"] == {"outcome": "unmatched", "candidates": []}

    right_scope = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "ScopeProbe",
            "scope": "package",
        },
    )
    assert right_scope["match"]["outcome"] == "matched"
    assert right_scope["match"]["product_id"] == "prod-synth-scope"

    # Ecosystem filter: unmatched on different ecosystem, matched on matching or None
    wrong_eco = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "Origin Tool inferred",
            "ecosystem": "cargo",
        },
    )
    assert wrong_eco["match"] == {"outcome": "unmatched", "candidates": []}

    for bad_origin in ("guessed", "", None, "verified"):
        res = _apply_offline(registry, _register_op(claim_origin=bad_origin))
        assert res == {"disposition": "refused", "reason": "invalid_claim_origin"}


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_KEYS))
def test_every_forbidden_key_refused_top_level_and_nested(forbidden_key: str) -> None:
    registry = SoftwareAliasRegistry()

    top_res = _apply_offline(registry, _register_op(**{forbidden_key: "synthetic-placeholder"}))
    assert top_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    nested_res = _apply_offline(
        registry,
        _register_op(meta={"items": [{forbidden_key: "synthetic-placeholder"}]}),
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    match_res = _apply_offline(
        registry,
        {
            "target_collection": "software_catalog",
            "operation": "match_alias",
            "alias": "Synthetic Example Tool",
            forbidden_key: "synthetic-placeholder",
        },
    )
    assert match_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }
    assert len(registry.aliases) == 0


def test_forbidden_substrings_null_handling_and_collection_boundary() -> None:
    assert find_forbidden_keys({"install_path": "/opt/synth"}) == ["install_path"]
    assert find_forbidden_keys({"SerialTag": "SYNTH-TEST-1"}) == ["SerialTag"]
    assert find_forbidden_keys({"preinstalled_flag": True}) == ["preinstalled_flag"]
    assert find_forbidden_keys({"device_id": None, "installed_at": None}) == []
    # Falsy non-None values still trigger refusal
    assert find_forbidden_keys({"installed_count": 0}) == ["installed_count"]
    assert find_forbidden_keys({"device_id": ""}) == ["device_id"]
    assert find_forbidden_keys({"is_installed": False}) == ["is_installed"]

    registry = SoftwareAliasRegistry()
    for bad_collection in ("user_data", "hardware_catalog", "", None, "other"):
        res = _apply_offline(registry, _register_op(target_collection=bad_collection))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Omitted target_collection defaults to software_catalog
    no_col = _register_op()
    no_col.pop("target_collection")
    assert _apply_offline(registry, no_col)["disposition"] == "accepted"


def test_register_match_operation_refusal_edge_cases_and_package_exports() -> None:
    registry = SoftwareAliasRegistry()

    # Omitted operation defaults to register_alias; omitted scope defaults to product
    defaulted = _register_op(alias="Defaulted Op Alias")
    defaulted.pop("operation")
    defaulted.pop("scope")
    res_def = _apply_offline(registry, defaulted)
    assert res_def["disposition"] == "accepted"
    assert res_def["record"]["alias"]["scope"] == "product"

    # Same (product_id, alias) under different scope is distinct and accepted
    res_rel = _apply_offline(registry, _register_op(alias="Defaulted Op Alias", scope="release"))
    assert res_rel["disposition"] == "accepted"
    assert res_rel["record"]["alias"]["alias_id"] != res_def["record"]["alias"]["alias_id"]

    # Duplicate (product_id, alias, scope) is refused
    assert _apply_offline(registry, _register_op(alias="Defaulted Op Alias", scope="product")) == {
        "disposition": "refused",
        "reason": "duplicate_alias",
    }

    bad_register_shapes = (
        _register_op(product_id=""),
        _register_op(product_id=None),
        _register_op(alias="   "),
        _register_op(alias=123),
        _register_op(source_id="  "),
        _register_op(recorded_at="2026-02-01"),
        _register_op(recorded_at="2026-02-01T00:00:00+00:00"),
        _register_op(recorded_at=None),
        _register_op(ecosystem=""),
        _register_op(ecosystem=42),
        _register_op(language="   "),
        _register_op(language=[]),
        _register_op(publisher_id=""),
        _register_op(publisher_id=False),
    )
    for bad_op in bad_register_shapes:
        assert _apply_offline(registry, bad_op) == {
            "disposition": "refused",
            "reason": "invalid_alias_shape",
        }

    for bad_scope in ("installed", "device", "", None):
        assert _apply_offline(registry, _register_op(scope=bad_scope)) == {
            "disposition": "refused",
            "reason": "invalid_alias_scope",
        }
        assert _apply_offline(
            registry,
            {
                "target_collection": "software_catalog",
                "operation": "match_alias",
                "alias": "Defaulted Op Alias",
                "scope": bad_scope,
            },
        ) == {"disposition": "refused", "reason": "invalid_alias_scope"}

    for bad_alias in ("", "  \t ", None, 999):
        assert _apply_offline(
            registry,
            {
                "target_collection": "software_catalog",
                "operation": "match_alias",
                "alias": bad_alias,
            },
        ) == {"disposition": "refused", "reason": "invalid_alias_shape"}

    for unknown_op in ("auto_link_alias", "delete_alias", "", None):
        assert _apply_offline(registry, _register_op(operation=unknown_op)) == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }

    # Verify package __init__.py exports match software_aliases.py
    pkg_init_text = PKG_INIT_PATH.read_text(encoding="utf-8")
    for symbol in (
        "CONTRACT_VERSION",
        "COLLECTION",
        "VALID_CLAIM_ORIGINS",
        "VALID_SCOPES",
        "SoftwareAliasRegistry",
        "find_forbidden_keys",
        "normalize_display_name",
    ):
        assert symbol in pkg_init_text
