"""Offline contract tests for UAD-E10-WP16-T01-ST01 (#746).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/product-matching.json`` against the real
software product matching module at
``packages/uad_software_product_matching/software_product_matching.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, zero Python files under the pointer directory
  ``packages/software-matching/product-matching/``, stdlib-only offline imports,
  zero real secrets, and deterministic SHA-256 fixture digest.
- Replays all 15 planned fixture cases (``PM-001`` through ``PM-015``)
  sequentially and in isolated fresh-matcher runs under mocked offline socket,
  subprocess, and file-open guards, checking exact dispositions, refusal
  reasons, forbidden fields, match outcomes, candidates, alternatives,
  confidence levels, match revisions, and stable explanations.
- Verifies ST01/T01 invariants and edge cases against ``SoftwareProductMatcher``,
  ``CONFIDENCE_BY_METHOD``, and ``find_forbidden_keys``:
  * Deterministic resolution order (exact identity -> verified publisher +
    normalized name -> curated cross-ecosystem mapping -> scoped aliases ->
    unmatched) without ever mutating catalog, publisher, mapping, or alias state.
  * Cross-ecosystem identity keys require curated mapping with ``source_id``;
    unmapped cross-ecosystem keys yield ``cross_ecosystem_unmapped``.
  * Ambiguous exact-key, verified-publisher-name, and alias outcomes preserve
    all candidates with stable explanations.
  * Spoofed publisher claims never auto-link and return
    ``spoofed_name_mismatch`` with ``product_id: null``; unverified publishers
    are never trusted.
  * ``software_catalog`` collection boundary, deep recursive refusal of
    device/installation/tenant/serial keys, and every spec refusal code.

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

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

PKG_DIR = PACKAGES_DIR / "uad_software_product_matching"
POINTER_DIR = PACKAGES_DIR / "software-matching" / "product-matching"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "product-matching.json"
MODULE_PATH = PKG_DIR / "software_product_matching.py"
PKG_INIT_PATH = PKG_DIR / "__init__.py"
PKG_README_PATH = PKG_DIR / "README.md"
POINTER_README_PATH = POINTER_DIR / "README.md"
PARENT_TEST_PATH = PKG_DIR / "tests" / "test_software_product_matching.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "product-matching.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP16-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP16-T01.md"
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


_PM_MOD = _load_module("uad_e10_wp16_st01_product_matching", MODULE_PATH)

COLLECTION: str = _PM_MOD.COLLECTION
CONFIDENCE_BY_METHOD: dict[str, str] = _PM_MOD.CONFIDENCE_BY_METHOD
CONTRACT_VERSION: str = _PM_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: set[str] = _PM_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _PM_MOD.FORBIDDEN_KEY_SUBSTRINGS
MATCH_REVISION: str = _PM_MOD.MATCH_REVISION
STRUCTURAL_KEY_EXEMPTIONS: frozenset[str] = _PM_MOD.STRUCTURAL_KEY_EXEMPTIONS
VALID_ECOSYSTEMS: set[str] = _PM_MOD.VALID_ECOSYSTEMS
SoftwareProductMatcher = _PM_MOD.SoftwareProductMatcher
find_forbidden_keys = _PM_MOD.find_forbidden_keys

EXPECTED_FIXTURE_SHA256 = "d8db10ecc6128424c5936089998542bf873159048a74ed5dec3dac74581b5dd1"

EXPECTED_CASE_IDS = (
    "PM-001-IDENTITY-EXACT-NPM",
    "PM-002-IDENTITY-AMBIGUOUS",
    "PM-003-PUBLISHER-VERIFIED-NAME",
    "PM-004-BARE-COMMON-NAME-UNVERIFIED-PUBLISHER",
    "PM-005-SCOPED-NPM-ALIAS-VS-DEB",
    "PM-006-CROSS-ECOSYSTEM-UNMAPPED",
    "PM-007-CROSS-ECOSYSTEM-CURATED-MAPPING",
    "PM-008-MULTI-PLATFORM-BUNDLE",
    "PM-009-FORK-AMBIGUOUS-VIA-ALIAS",
    "PM-010-SPOOFED-NAME-MISMATCH",
    "PM-011-INSTALLED-PACKAGE-NO-CATALOG-PRODUCT",
    "PM-012-INSTALL-STATE-REFUSED",
    "PM-013-WRONG-COLLECTION-REFUSED",
    "PM-014-UNKNOWN-OPERATION-REFUSED",
    "PM-015-UNVERIFIED-PUBLISHER-CLAIM-FALLS-THROUGH",
)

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
CASES_BY_ID: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _apply_offline(matcher: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke SoftwareProductMatcher.apply with network, subprocess, and file open blocked."""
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
        return matcher.apply(operation)


def _replay_case(matcher: Any, case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay every operation in a single fixture case offline."""
    assert len(case["ops"]) == len(case["expects"]), case["name"]
    return [_apply_offline(matcher, copy.deepcopy(op)) for op in case["ops"]]


def _replay_fixture_sequence() -> tuple[Any, dict[str, list[dict[str, Any]]]]:
    """Replay all 15 fixture cases sequentially through a fresh matcher offline."""
    matcher = SoftwareProductMatcher()
    results: dict[str, list[dict[str, Any]]] = {}
    for case in CASES:
        results[case["name"]] = _replay_case(matcher, case)
    return matcher, results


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


def _register_product_op(
    product_id: str,
    *,
    publisher_id: str = "pub-synth-example",
    title: str = "Synthetic Example Tool",
    identity_keys: list[dict[str, str]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    product: dict[str, Any] = {
        "product_id": product_id,
        "publisher_id": publisher_id,
        "title": title,
    }
    if identity_keys is not None:
        product["identity_keys"] = identity_keys
    product.update(extra)
    return {
        "target_collection": "software_catalog",
        "operation": "register_product",
        "product": product,
    }


def _register_publisher_op(publisher_id: str, *, verified: bool = True) -> dict[str, Any]:
    return {
        "target_collection": "software_catalog",
        "operation": "register_publisher",
        "publisher_id": publisher_id,
        "verified": verified,
    }


def _register_alias_op(
    product_id: str,
    alias: str,
    *,
    ecosystem: str | None = None,
    scope: str = "product",
    claim_origin: str = "observed",
) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_alias",
        "product_id": product_id,
        "alias": alias,
        "scope": scope,
        "claim_origin": claim_origin,
        "source_id": "synthetic:package-index",
        "recorded_at": "2026-02-01T00:00:00Z",
    }
    if ecosystem is not None:
        op["ecosystem"] = ecosystem
    return op


def _resolve_op(
    title: str,
    *,
    ecosystem: str | None = None,
    publisher_claim: str | None = None,
    identity_keys: list[dict[str, str]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    installation: dict[str, Any] = {"title": title}
    if ecosystem is not None:
        installation["ecosystem"] = ecosystem
    if publisher_claim is not None:
        installation["publisher_claim"] = publisher_claim
    if identity_keys is not None:
        installation["identity_keys"] = identity_keys
    installation.update(extra)
    return {
        "target_collection": "software_catalog",
        "operation": "resolve_installation",
        "installation": installation,
    }


def _assert_match_shape(match: dict[str, Any], label: str) -> None:
    """Validate the resolved match payload structure against the ST01/T01 contract."""
    expected_keys = {
        "outcome",
        "product_id",
        "candidates",
        "alternatives",
        "confidence",
        "match_revision",
        "explanation",
    }
    assert set(match.keys()) == expected_keys, label
    assert match["match_revision"] == MATCH_REVISION == "1.0.0", label
    assert isinstance(match["explanation"], str) and match["explanation"].strip(), label
    assert isinstance(match["candidates"], list), label
    assert isinstance(match["alternatives"], list), label
    for alt in match["alternatives"]:
        assert set(alt.keys()) == {"product_id", "method", "confidence"}, label
        assert alt["method"] in CONFIDENCE_BY_METHOD, label
        assert alt["confidence"] == CONFIDENCE_BY_METHOD[alt["method"]], label


def _assert_case_results(
    case: dict[str, Any], results: list[dict[str, Any]], case_id: str
) -> None:
    """Assert exact disposition, reason, match shape, and expected fields for every op."""
    assert len(results) == len(case["expects"]), case_id
    for idx, (op, expect, result) in enumerate(zip(case["ops"], case["expects"], results)):
        label = f"{case_id} op[{idx}]"
        assert result["disposition"] == expect["disposition"], label
        assert result["reason"] == expect.get("reason", "ok"), label

        if expect["disposition"] == "refused":
            assert "match" not in result, label
            assert "product" not in result, label
            assert "publisher" not in result, label
            if case_id == "PM-012-INSTALL-STATE-REFUSED":
                assert result.get("forbidden_fields") == ["device_id", "installed_at"], label
            continue

        assert result["disposition"] == "accepted", label
        assert result["reason"] == "ok", label
        op_type = op.get("operation", "resolve_installation")

        if op_type == "register_product":
            assert set(result.keys()) == {"disposition", "reason", "product"}, label
            assert result["product"]["product_id"] == op["product"]["product_id"], label
            assert result["product"]["publisher_id"] == op["product"]["publisher_id"], label
        elif op_type == "register_publisher":
            assert set(result.keys()) == {"disposition", "reason", "publisher"}, label
            assert result["publisher"]["publisher_id"] == op["publisher_id"], label
            assert result["publisher"]["verified"] is (op.get("verified") is True), label
        elif op_type == "register_curated_mapping":
            assert set(result.keys()) == {"disposition", "reason"}, label
        elif op_type == "register_alias":
            assert set(result.keys()) == {"disposition", "reason", "record"}, label
            assert result["record"]["alias"]["product_id"] == op["product_id"], label
        elif op_type == "resolve_installation":
            assert set(result.keys()) == {"disposition", "reason", "match"}, label
            match = result["match"]
            _assert_match_shape(match, label)

            if "outcome" in expect:
                assert match["outcome"] == expect["outcome"], label
            if "product_id" in expect:
                assert match["product_id"] == expect["product_id"], label
            if "candidates" in expect:
                assert match["candidates"] == expect["candidates"], label
            if "confidence" in expect:
                assert match["confidence"] == expect["confidence"], label
            if "method" in expect:
                assert match["alternatives"], label
                assert match["alternatives"][0]["method"] == expect["method"], label
                assert match["confidence"] == CONFIDENCE_BY_METHOD[expect["method"]], label

            if match["outcome"] == "matched":
                assert match["product_id"] is not None, label
                assert match["candidates"] == [match["product_id"]], label
                assert len(match["alternatives"]) == 1, label
            elif match["outcome"] in ("ambiguous", "spoofed_name_mismatch"):
                assert match["product_id"] is None, label
                assert len(match["candidates"]) >= 1, label
            elif match["outcome"] in ("unmatched", "cross_ecosystem_unmapped"):
                assert match["product_id"] is None, label
                assert match["candidates"] == [], label
                assert match["alternatives"] == [], label
                assert match["confidence"] == "none", label
            else:
                raise AssertionError(f"unexpected outcome {match['outcome']!r} in {label}")
        else:
            raise AssertionError(f"unexpected accepted operation {op_type!r} in {label}")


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

    assert FIXTURE["fixture_id"] == "uad.software-product-matching.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"

    actual_ids = tuple(case["name"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(actual_ids) == len(set(actual_ids)) == 15

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    model_contract = json.loads(MODEL_CONTRACT_PATH.read_text(encoding="utf-8"))

    assert "product-matching.json" in prompt_text
    assert "product-matching.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        short_id = "-".join(case_id.split("-")[:2])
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

    m1, run1 = _replay_fixture_sequence()
    m2, run2 = _replay_fixture_sequence()
    assert run1 == run2
    assert m1.products == m2.products
    assert m1.publishers == m2.publishers
    assert m1.curated_mappings == m2.curated_mappings
    assert m1.alias_registry.aliases == m2.alias_registry.aliases


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_sequential_fixture_replay_exact_expectations(case_id: str) -> None:
    _, results = _replay_fixture_sequence()
    _assert_case_results(CASES_BY_ID[case_id], results[case_id], case_id)


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_isolated_fixture_case_replay(case_id: str) -> None:
    """Replay each fixture case in its own fresh matcher instance offline."""
    matcher = SoftwareProductMatcher()
    case = CASES_BY_ID[case_id]
    results = _replay_case(matcher, case)
    _assert_case_results(case, results, case_id)


def test_sequential_replay_final_state_and_explanations() -> None:
    matcher, results = _replay_fixture_sequence()
    assert len(matcher.products) == 13
    assert len(matcher.publishers) == 3
    assert matcher.curated_mappings == {("npm", "deb", "mapped-tool"): "prod-synth-g"}
    assert len(matcher.alias_registry.aliases) == 5

    # Exact, ambiguous, cross-ecosystem, spoofed, and unmatched outcomes have stable explanations.
    pm001_exp = results["PM-001-IDENTITY-EXACT-NPM"][1]["match"]["explanation"]
    pm002_exp = results["PM-002-IDENTITY-AMBIGUOUS"][2]["match"]["explanation"]
    pm006_exp = results["PM-006-CROSS-ECOSYSTEM-UNMAPPED"][1]["match"]["explanation"]
    pm007_exp = results["PM-007-CROSS-ECOSYSTEM-CURATED-MAPPING"][2]["match"]["explanation"]
    pm010_exp = results["PM-010-SPOOFED-NAME-MISMATCH"][3]["match"]["explanation"]
    pm011_exp = results["PM-011-INSTALLED-PACKAGE-NO-CATALOG-PRODUCT"][0]["match"]["explanation"]
    assert pm001_exp.startswith("identity_exact:")
    assert pm002_exp.startswith("identity_ambiguous:")
    assert pm006_exp == "cross_ecosystem_unmapped:npm->deb:cross-eco"
    assert pm007_exp == "curated_mapping:npm->deb:mapped-tool"
    assert pm010_exp == "spoofed_name_mismatch:claimed=pub-synth-spoofer,actual=pub-synth-real"
    assert pm011_exp == "unmatched:unlisted tool"


# ------------------------------------------------------------------ ST01 invariants


def test_deterministic_resolution_order_and_read_only_matcher() -> None:
    matcher = SoftwareProductMatcher()
    _apply_offline(
        matcher,
        _register_product_op(
            "prod-synth-exact",
            publisher_id="pub-synth-exact",
            title="Shared Priority Tool",
            identity_keys=[{"ecosystem": "npm", "key": "priority-pkg"}],
        ),
    )
    _apply_offline(
        matcher,
        _register_product_op(
            "prod-synth-pub",
            publisher_id="pub-synth-verified",
            title="Different Name Tool",
        ),
    )
    _apply_offline(matcher, _register_publisher_op("pub-synth-verified", verified=True))
    _apply_offline(
        matcher,
        _register_product_op(
            "prod-synth-alias",
            publisher_id="pub-synth-alias",
            title="Alias Target Tool",
        ),
    )
    _apply_offline(
        matcher,
        _register_alias_op(
            "prod-synth-alias",
            "Different Name Tool",
            ecosystem="npm",
            scope="product",
        ),
    )

    products_snapshot = copy.deepcopy(matcher.products)
    publishers_snapshot = copy.deepcopy(matcher.publishers)
    mappings_snapshot = dict(matcher.curated_mappings)
    aliases_snapshot = copy.deepcopy(matcher.alias_registry.aliases)

    # 1. Exact ecosystem identity key takes precedence over verified publisher + name and alias.
    exact_res = _apply_offline(
        matcher,
        _resolve_op(
            "Different Name Tool",
            ecosystem="npm",
            publisher_claim="pub-synth-verified",
            identity_keys=[{"ecosystem": "npm", "key": "priority-pkg"}],
        ),
    )
    assert exact_res["match"]["outcome"] == "matched"
    assert exact_res["match"]["product_id"] == "prod-synth-exact"
    assert exact_res["match"]["alternatives"][0]["method"] == "identity_exact"
    assert exact_res["match"]["confidence"] == "high"

    # 2. Verified publisher + normalized name takes precedence over scoped alias.
    pub_res = _apply_offline(
        matcher,
        _resolve_op(
            "  different   name tool ",
            ecosystem="npm",
            publisher_claim="pub-synth-verified",
        ),
    )
    assert pub_res["match"]["outcome"] == "matched"
    assert pub_res["match"]["product_id"] == "prod-synth-pub"
    assert pub_res["match"]["alternatives"][0]["method"] == "publisher_verified_name"
    assert pub_res["match"]["confidence"] == "medium"

    # 3. Without verified publisher claim, scoped alias resolves.
    alias_res = _apply_offline(
        matcher,
        _resolve_op("Different Name Tool", ecosystem="npm"),
    )
    assert alias_res["match"]["outcome"] == "matched"
    assert alias_res["match"]["product_id"] == "prod-synth-alias"
    assert alias_res["match"]["alternatives"][0]["method"] == "alias"
    assert alias_res["match"]["confidence"] == "low"

    # Read-only guarantee: none of the resolutions modified any catalog state.
    assert matcher.products == products_snapshot
    assert matcher.publishers == publishers_snapshot
    assert matcher.curated_mappings == mappings_snapshot
    assert matcher.alias_registry.aliases == aliases_snapshot


def test_cross_ecosystem_curation_and_ambiguity_invariants() -> None:
    matcher = SoftwareProductMatcher()
    reg_cur = _apply_offline(
        matcher,
        _register_product_op(
            "prod-synth-curated",
            publisher_id="pub-synth-cur",
            title="Curated Tool",
            identity_keys=[{"ecosystem": "pep440", "key": "curated-pkg"}],
        ),
    )
    assert reg_cur["disposition"] == "accepted"

    # Missing source_id is refused with curation_required.
    no_source = _apply_offline(
        matcher,
        {
            "target_collection": "software_catalog",
            "operation": "register_curated_mapping",
            "from_ecosystem": "pep440",
            "to_ecosystem": "deb",
            "key": "curated-pkg",
            "product_id": "prod-synth-curated",
            "source_id": "   ",
        },
    )
    assert no_source == {"disposition": "refused", "reason": "curation_required"}

    # Unmapped cross-ecosystem key stays cross_ecosystem_unmapped with product_id None.
    unmapped = _apply_offline(
        matcher,
        _resolve_op(
            "Curated Tool",
            ecosystem="deb",
            identity_keys=[{"ecosystem": "pep440", "key": "curated-pkg"}],
        ),
    )
    assert unmapped["match"]["outcome"] == "cross_ecosystem_unmapped"
    assert unmapped["match"]["product_id"] is None
    assert unmapped["match"]["candidates"] == []
    assert unmapped["match"]["confidence"] == "none"

    # Register curated mapping with source_id -> resolves via curated_mapping.
    mapped_op = _apply_offline(
        matcher,
        {
            "target_collection": "software_catalog",
            "operation": "register_curated_mapping",
            "from_ecosystem": "pep440",
            "to_ecosystem": "deb",
            "key": "curated-pkg",
            "product_id": "prod-synth-curated",
            "source_id": "synthetic:curator-team",
        },
    )
    assert mapped_op == {"disposition": "accepted", "reason": "ok"}
    mapped = _apply_offline(
        matcher,
        _resolve_op(
            "Curated Tool",
            ecosystem="deb",
            identity_keys=[{"ecosystem": "pep440", "key": "curated-pkg"}],
        ),
    )
    assert mapped["match"]["outcome"] == "matched"
    assert mapped["match"]["product_id"] == "prod-synth-curated"
    assert mapped["match"]["alternatives"] == [
        {"product_id": "prod-synth-curated", "method": "curated_mapping", "confidence": "medium"}
    ]

    # Verified publisher + shared normalized name across two products remains ambiguous.
    _apply_offline(matcher, _register_publisher_op("pub-synth-ambig", verified=True))
    _apply_offline(
        matcher,
        _register_product_op("prod-synth-amb1", publisher_id="pub-synth-ambig", title="Dup Title"),
    )
    _apply_offline(
        matcher,
        _register_product_op("prod-synth-amb2", publisher_id="pub-synth-ambig", title="DUP   title"),
    )
    amb = _apply_offline(
        matcher,
        _resolve_op("dup title", publisher_claim="pub-synth-ambig"),
    )
    assert amb["match"]["outcome"] == "ambiguous"
    assert amb["match"]["product_id"] is None
    assert amb["match"]["candidates"] == ["prod-synth-amb1", "prod-synth-amb2"]
    assert amb["match"]["explanation"] == "publisher_verified_name_ambiguous:pub-synth-ambig"


def test_spoofed_multi_candidate_and_refusal_edge_cases() -> None:
    matcher = SoftwareProductMatcher()
    _apply_offline(
        matcher,
        _register_product_op("prod-synth-legit1", publisher_id="pub-synth-legit1", title="Legit App"),
    )
    _apply_offline(
        matcher,
        _register_product_op("prod-synth-legit2", publisher_id="pub-synth-legit2", title="Legit App"),
    )
    _apply_offline(matcher, _register_publisher_op("pub-synth-imposter", verified=False))
    _apply_offline(matcher, _register_alias_op("prod-synth-legit1", "Legit App"))
    _apply_offline(matcher, _register_alias_op("prod-synth-legit2", "Legit App"))

    # Known unverified publisher claiming a name owned by other publishers reports spoofed_name_mismatch.
    spoofed_multi = _apply_offline(
        matcher,
        _resolve_op("Legit App", publisher_claim="pub-synth-imposter"),
    )
    assert spoofed_multi["match"]["outcome"] == "spoofed_name_mismatch"
    assert spoofed_multi["match"]["product_id"] is None
    assert spoofed_multi["match"]["candidates"] == ["prod-synth-legit1", "prod-synth-legit2"]
    assert spoofed_multi["match"]["explanation"] == "spoofed_name_mismatch:claimed=pub-synth-imposter"

    # Duplicate product refused.
    assert _apply_offline(
        matcher,
        _register_product_op("prod-synth-legit1", publisher_id="pub-synth-legit1", title="Legit App"),
    ) == {"disposition": "refused", "reason": "duplicate_product"}

    # Invalid shapes across all operations.
    for bad_product_op in (
        {"target_collection": "software_catalog", "operation": "register_product", "product": "bad"},
        _register_product_op("", publisher_id="pub-x", title="X"),
        _register_product_op("prod-x", publisher_id="", title="X"),
        _register_product_op("prod-x", publisher_id="pub-x", title="   "),
        _register_product_op("prod-x", publisher_id="pub-x", title="X", identity_keys="not-list"),
        _register_product_op(
            "prod-x",
            publisher_id="pub-x",
            title="X",
            identity_keys=[{"ecosystem": "unknown_eco", "key": "k"}],
        ),
        _register_product_op(
            "prod-x",
            publisher_id="pub-x",
            title="X",
            identity_keys=[{"ecosystem": "npm", "key": "  "}],
        ),
    ):
        assert _apply_offline(matcher, bad_product_op) == {
            "disposition": "refused",
            "reason": "invalid_product_shape",
        }

    assert _apply_offline(
        matcher,
        {"target_collection": "software_catalog", "operation": "register_publisher", "publisher_id": ""},
    ) == {"disposition": "refused", "reason": "invalid_publisher_shape"}

    for bad_mapping_op in (
        {
            "target_collection": "software_catalog",
            "operation": "register_curated_mapping",
            "from_ecosystem": "invalid",
            "to_ecosystem": "deb",
            "key": "k",
            "product_id": "prod-synth-legit1",
            "source_id": "synthetic:curator",
        },
        {
            "target_collection": "software_catalog",
            "operation": "register_curated_mapping",
            "from_ecosystem": "npm",
            "to_ecosystem": "deb",
            "key": "",
            "product_id": "prod-synth-legit1",
            "source_id": "synthetic:curator",
        },
        {
            "target_collection": "software_catalog",
            "operation": "register_curated_mapping",
            "from_ecosystem": "npm",
            "to_ecosystem": "deb",
            "key": "k",
            "product_id": "prod-missing",
            "source_id": "synthetic:curator",
        },
    ):
        assert _apply_offline(matcher, bad_mapping_op) == {
            "disposition": "refused",
            "reason": "invalid_mapping_shape",
        }

    for bad_install_op in (
        {"target_collection": "software_catalog", "operation": "resolve_installation", "installation": []},
        _resolve_op("   "),
        _resolve_op("Valid Title", ecosystem="cargo"),
        _resolve_op("Valid Title", identity_keys="not-list"),
    ):
        assert _apply_offline(matcher, bad_install_op) == {
            "disposition": "refused",
            "reason": "invalid_installation_shape",
        }

    # Wrong collection & unknown operation.
    for bad_col in ("user_data", "hardware_catalog", "", None):
        assert _apply_offline(
            matcher,
            {"target_collection": bad_col, "operation": "resolve_installation", "installation": {"title": "X"}},
        ) == {"disposition": "refused", "reason": "forbidden_target_collection"}

    for unknown_op in ("auto_link_product", "delete_product", "", None):
        assert _apply_offline(
            matcher,
            {"target_collection": "software_catalog", "operation": unknown_op},
        ) == {"disposition": "refused", "reason": "unknown_operation"}


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_KEYS))
def test_every_forbidden_key_refused_at_any_depth(forbidden_key: str) -> None:
    matcher = SoftwareProductMatcher()

    top_res = _apply_offline(
        matcher,
        {
            "target_collection": "software_catalog",
            "operation": "resolve_installation",
            "installation": {"title": "Synthetic Probe"},
            forbidden_key: "synthetic-placeholder",
        },
    )
    assert top_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    nested_res = _apply_offline(
        matcher,
        _resolve_op(
            "Synthetic Probe",
            meta={"nested": [{forbidden_key: "synthetic-placeholder"}]},
        ),
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }
    assert matcher.products == {}


def test_structural_exemption_null_handling_and_package_exports() -> None:
    assert "installation" in STRUCTURAL_KEY_EXEMPTIONS
    assert find_forbidden_keys({"installation": {"title": "Safe Tool"}}) == []
    assert find_forbidden_keys({"installation": {"install_path": "/opt/synth"}}) == ["install_path"]
    assert find_forbidden_keys({"SerialTag": "SYNTH-TEST-1"}) == ["SerialTag"]
    assert find_forbidden_keys({"device_id": None, "installed_at": None}) == []
    # Falsy non-None values still trigger refusal.
    assert find_forbidden_keys({"installed_count": 0}) == ["installed_count"]
    assert find_forbidden_keys({"device_id": ""}) == ["device_id"]
    assert find_forbidden_keys({"is_installed": False}) == ["is_installed"]

    assert VALID_ECOSYSTEMS == {
        "npm",
        "deb",
        "rpm",
        "pep440",
        "semver",
        "msi",
        "brew",
        "macos_bundle",
    }

    pkg_init_text = PKG_INIT_PATH.read_text(encoding="utf-8")
    for symbol in (
        "CONFIDENCE_BY_METHOD",
        "CONTRACT_VERSION",
        "COLLECTION",
        "MATCH_REVISION",
        "SoftwareProductMatcher",
        "find_forbidden_keys",
    ):
        assert symbol in pkg_init_text
