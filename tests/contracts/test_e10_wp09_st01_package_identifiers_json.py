"""Offline contract tests for UAD-E10-WP09-T01-ST01 (#739).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/package-identifiers.json`` against the
reference validator and purl/version modules in
``schemas/software-catalog/package-identifiers/``:

- Verifies deliverable paths, globally unique test basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, synthetic-only fixture
  hygiene, deterministic SHA-256 fixture digest, and JSON schema conformance.
- Replays all 42 planned fixture cases (``PKG-001``..``PKG-012``,
  ``VER-001``..``VER-023``, ``PKG-013``..``PKG-019``) under offline socket
  guards and asserts exact expected dispositions, refusal reasons, forbidden
  fields, parsed purl components, canonical round-trip invariants, version
  states, comparison results, and claim origins.
- Verifies case preservation on significant purl components, strict isolation
  so missing qualifiers stay unknown (never copied from another package),
  pinned per-type required versions (``deb``, ``rpm``), every documented purl
  and store refusal reason, and strict ``software_catalog`` collection
  isolation.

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
import sys
from typing import Any
import unittest.mock
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

PKG_ID_DIR = ROOT / "schemas" / "software-catalog" / "package-identifiers"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "package-identifiers.json"
VALIDATOR_PATH = PKG_ID_DIR / "validator.py"
PURL_PATH = PKG_ID_DIR / "purl.py"
VERSIONS_PATH = PKG_ID_DIR / "versions.py"
SCHEMA_PATH = PKG_ID_DIR / "schema.v1.json"
PARENT_TEST_PATH = PKG_ID_DIR / "test_package_identifiers.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "package-identifiers.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP09-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP09-T01.md"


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


def _load_package_identifier_modules() -> tuple[Any, Any, Any]:
    purl_mod = _load_module("uad_e10_wp09_st01_purl", PURL_PATH)
    versions_mod = _load_module("uad_e10_wp09_st01_versions", VERSIONS_PATH)
    prev_purl = sys.modules.get("purl")
    prev_versions = sys.modules.get("versions")
    sys.modules["purl"] = purl_mod
    sys.modules["versions"] = versions_mod
    try:
        validator_mod = _load_module("uad_e10_wp09_st01_validator", VALIDATOR_PATH)
    finally:
        if prev_purl is None:
            sys.modules.pop("purl", None)
        else:
            sys.modules["purl"] = prev_purl
        if prev_versions is None:
            sys.modules.pop("versions", None)
        else:
            sys.modules["versions"] = prev_versions
    return purl_mod, versions_mod, validator_mod


_PURL_MOD, _VERSIONS_MOD, _VAL_MOD = _load_package_identifier_modules()

PURL_SPEC_PIN: str = _PURL_MOD.PURL_SPEC_PIN
REQUIRED_VERSION_TYPES: set[str] = _PURL_MOD.REQUIRED_VERSION_TYPES
PurlError = _PURL_MOD.PurlError
canonical_purl = _PURL_MOD.canonical_purl
parse_purl = _PURL_MOD.parse_purl

VALID_ECOSYSTEMS: set[str] = _VERSIONS_MOD.VALID_ECOSYSTEMS
OPAQUE_ECOSYSTEMS: set[str] = _VERSIONS_MOD.OPAQUE_ECOSYSTEMS
compare_versions = _VERSIONS_MOD.compare_versions
version_state = _VERSIONS_MOD.version_state

COLLECTION: str = _VAL_MOD.COLLECTION
CONTRACT_VERSION: str = _VAL_MOD.CONTRACT_VERSION
PACKAGE_NAMESPACE: uuid.UUID = _VAL_MOD.PACKAGE_NAMESPACE
TYPE_TO_ECOSYSTEM: dict[str, str] = _VAL_MOD.TYPE_TO_ECOSYSTEM
VALID_CLAIM_ORIGINS: set[str] = _VAL_MOD.VALID_CLAIM_ORIGINS
FORBIDDEN_PRIVATE_KEYS: set[str] = _VAL_MOD.FORBIDDEN_PRIVATE_KEYS
PackageIdentifierStore = _VAL_MOD.PackageIdentifierStore
find_forbidden_keys = _VAL_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "PKG-001-NPM-SCOPED-CANONICAL",
    "PKG-002-DEB-NAMESPACE-EPOCH",
    "PKG-003-RPM-NAMESPACE",
    "PKG-004-QUALIFIER-ORDER-CANONICALIZED",
    "PKG-005-CASE-PRESERVED",
    "PKG-006-SUBPATH",
    "PKG-007-MISSING-QUALIFIERS-STAY-UNKNOWN",
    "PKG-008-INVALID-ESCAPE-QUALIFIER-REFUSED",
    "PKG-009-INVALID-ESCAPE-NAME-REFUSED",
    "PKG-010-MISSING-NAME-REFUSED",
    "PKG-011-EMPTY-TYPE-REFUSED",
    "PKG-012-MISSING-REQUIRED-VERSION-REFUSED",
    "VER-001-DEB-TILDE",
    "VER-002-DEB-EPOCH",
    "VER-003-DEB-REVISION",
    "VER-004-DEB-LETTER-SUFFIX",
    "VER-005-RPM-TILDE",
    "VER-006-RPM-CARET",
    "VER-007-RPM-NUMERIC-SEGMENTS",
    "VER-008-PEP440-DEV-PRE",
    "VER-009-PEP440-POST",
    "VER-010-PEP440-LOCAL",
    "VER-011-PEP440-EPOCH",
    "VER-012-SEMVER-PRERELEASE-CHAIN",
    "VER-013-SEMVER-NUMERIC-VS-ALPHA",
    "VER-014-SEMVER-BUILD-IGNORED",
    "VER-015-SEMVER-RELEASE-GT-PRERELEASE",
    "VER-016-MSI-NUMERIC",
    "VER-017-MSI-CAP-UNPARSEABLE",
    "VER-018-NO-SEMVER-COERCION",
    "VER-019-DEB-INVALID-REVISION",
    "VER-020-BREW-OPAQUE-EQUAL",
    "VER-021-BREW-OPAQUE-UNORDERED",
    "VER-022-MACOS-BUNDLE-OPAQUE",
    "VER-023-UNKNOWN-ECOSYSTEM-REFUSED",
    "PKG-013-STORE-DEB-COMPARABLE",
    "PKG-014-STORE-UNPARSEABLE-EXPLICIT",
    "PKG-015-STORE-OPAQUE",
    "PKG-016-STORE-DERIVED-ECOSYSTEM",
    "PKG-017-STORE-MISSING-ECOSYSTEM-REFUSED",
    "PKG-018-STORE-SERIAL-TENANT-REFUSED",
    "PKG-019-STORE-INVALID-PURL-REFUSED",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {
        "socket",
        "http",
        "urllib.request",
        "urllib.error",
        "requests",
        "httpx",
        "subprocess",
        "ftplib",
        "ssl",
    }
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

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_store_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "store_package",
        "purl": "pkg:pypi/synthetic-example-lib@1.0.0",
        "ecosystem_qualifier": "pep440",
        "raw_version": "1.0.0",
        "claims": [],
    }
    op.update(overrides)
    return op


def _assert_package_record_conforms_to_schema(record: dict[str, Any]) -> None:
    """Validate an accepted store_package record against schema.v1.json."""
    assert set(record.keys()) == set(SCHEMA["required"])
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"]

    pkg = record["package"]
    pkg_schema = SCHEMA["properties"]["package"]
    pkg_props = pkg_schema["properties"]
    assert set(pkg_schema["required"]) <= set(pkg.keys())
    assert set(pkg.keys()) <= set(pkg_props.keys())

    parsed_uuid = uuid.UUID(pkg["package_id"])
    assert str(parsed_uuid) == pkg["package_id"]
    assert uuid.UUID(pkg["package_id"]) == uuid.uuid5(PACKAGE_NAMESPACE, pkg["canonical_purl"])

    assert isinstance(pkg["purl"], str) and len(pkg["purl"]) >= 1
    assert isinstance(pkg["canonical_purl"], str) and len(pkg["canonical_purl"]) >= 1
    assert isinstance(pkg["type"], str) and 1 <= len(pkg["type"]) <= 64
    assert pkg["namespace"] is None or (
        isinstance(pkg["namespace"], list)
        and all(isinstance(seg, str) and len(seg) >= 1 for seg in pkg["namespace"])
    )
    assert isinstance(pkg["name"], str) and 1 <= len(pkg["name"]) <= 256
    assert pkg["version"] is None or isinstance(pkg["version"], str)
    assert isinstance(pkg["qualifiers"], dict)
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in pkg["qualifiers"].items())
    assert pkg["subpath"] is None or (
        isinstance(pkg["subpath"], list)
        and all(isinstance(seg, str) and len(seg) >= 1 for seg in pkg["subpath"])
    )
    assert pkg["ecosystem_qualifier"] in pkg_props["ecosystem_qualifier"]["enum"]
    assert isinstance(pkg["raw_version"], str) and len(pkg["raw_version"]) >= 1
    assert pkg["version_state"] in pkg_props["version_state"]["enum"]

    claim_schema = pkg_props["claims"]["items"]
    claim_req = set(claim_schema["required"])
    allowed_origins = set(claim_schema["properties"]["claim_origin"]["enum"])
    assert isinstance(pkg["claims"], list)
    for claim in pkg["claims"]:
        assert set(claim.keys()) == claim_req
        assert isinstance(claim["claim_id"], str) and len(claim["claim_id"]) >= 1
        assert isinstance(claim["field"], str) and len(claim["field"]) >= 1
        assert claim["claim_origin"] in allowed_origins
        assert isinstance(claim["source_id"], str) and len(claim["source_id"]) >= 1
        assert ISO_DT_RE.fullmatch(claim["recorded_at"])

    assert find_forbidden_keys(record) == []


def _assert_case_outcome(case: dict[str, Any], result: dict[str, Any]) -> None:
    case_id = case["case_id"]
    expected = case["expected"]
    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    rec = result["record"]
    assert result["collection"] == "software_catalog", case_id
    assert rec["collection"] == "software_catalog", case_id
    assert rec["contract_version"] == CONTRACT_VERSION, case_id

    op_type = case["input"].get("operation", "validate_purl")
    if op_type == "store_package":
        _assert_package_record_conforms_to_schema(rec)

    if "purl_type" in expected:
        assert rec["type"] == expected["purl_type"], case_id
    if "namespace" in expected:
        assert rec["namespace"] == expected["namespace"], case_id
    if "name" in expected:
        assert rec["name"] == expected["name"], case_id
    if "version" in expected:
        assert rec["version"] == expected["version"], case_id
    if "qualifiers" in expected:
        assert rec["qualifiers"] == expected["qualifiers"], case_id
    if "subpath" in expected:
        assert rec["subpath"] == expected["subpath"], case_id
    if "canonical_purl" in expected:
        actual_canon = rec["canonical_purl"] if "canonical_purl" in rec else rec["package"]["canonical_purl"]
        assert actual_canon == expected["canonical_purl"], case_id
    if expected.get("round_trip"):
        assert rec["round_trip"] is True, case_id
        reparsed = parse_purl(rec["canonical_purl"])
        original = parse_purl(case["input"]["purl"])
        assert reparsed["type"] == original["type"], case_id
        assert reparsed["namespace_raw"] == original["namespace_raw"], case_id
        assert reparsed["name_raw"] == original["name_raw"], case_id
        assert reparsed["version_raw"] == original["version_raw"], case_id
        assert reparsed["qualifiers_raw"] == original["qualifiers_raw"], case_id
        assert reparsed["subpath_raw"] == original["subpath_raw"], case_id
    if "version_state" in expected:
        actual_state = rec["version_state"] if "version_state" in rec else rec["package"]["version_state"]
        assert actual_state == expected["version_state"], case_id
    if "result" in expected:
        assert rec["result"] == expected["result"], case_id
        assert rec["ecosystem"] == case["input"]["ecosystem"], case_id
        assert rec["version_a"] == case["input"]["version_a"], case_id
        assert rec["version_b"] == case["input"]["version_b"], case_id
    if "ecosystem_qualifier" in expected:
        assert rec["package"]["ecosystem_qualifier"] == expected["ecosystem_qualifier"], case_id
    if "claim_origins" in expected:
        origins = [c["claim_origin"] for c in rec["package"]["claims"]]
        assert origins == expected["claim_origins"], case_id


def _apply_offline(store: PackageIdentifierStore, operation: dict[str, Any]) -> dict[str, Any]:
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected network socket call")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network create_connection call"),
        ),
    ):
        return store.apply(copy.deepcopy(operation))


# ---------------------------------------------------------------------------
# 1. Deliverable structure, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_structure_and_unique_test_basename() -> None:
    for path in (
        FIXTURE_PATH,
        VALIDATOR_PATH,
        PURL_PATH,
        VERSIONS_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    matches = list(ROOT.rglob(Path(__file__).name))
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_no_network_imports() -> None:
    allowed_non_stdlib = {
        PURL_PATH: set(),
        VERSIONS_PATH: set(),
        VALIDATOR_PATH: {"purl", "versions"},
    }
    stdlib_names = sys.stdlib_module_names
    for path in (PURL_PATH, VERSIONS_PATH, VALIDATOR_PATH):
        allowed = stdlib_names | allowed_non_stdlib[path]
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"non-stdlib import {alias.name} in {path}"
                    assert alias.name not in FORBIDDEN_NETWORK_IMPORTS
                    assert top not in FORBIDDEN_NETWORK_IMPORTS - {"urllib.request", "urllib.error"}
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in allowed, f"non-stdlib import {node.module} in {path}"
                assert node.module not in FORBIDDEN_NETWORK_IMPORTS
                assert top not in FORBIDDEN_NETWORK_IMPORTS - {"urllib.request", "urllib.error"}


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(text), f"secret-like pattern {pattern.pattern} matched fixture"

    assert FIXTURE["fixture_id"] == "uad.package-identifiers.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["pinned_purl_spec_commit"] == PURL_SPEC_PIN == "18fd3e395dda53c00bc8b11fe481666dc7b3807a"

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"

    pkg_props = SCHEMA["properties"]["package"]["properties"]
    assert pkg_props["version_state"]["enum"] == ["comparable", "opaque", "unparseable"]
    assert set(pkg_props["ecosystem_qualifier"]["enum"]) == VALID_ECOSYSTEMS
    assert set(pkg_props["claims"]["items"]["properties"]["claim_origin"]["enum"]) == VALID_CLAIM_ORIGINS


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS) == 42


def test_fixture_replay_all_cases_offline_with_state_invariants() -> None:
    store = PackageIdentifierStore()
    results_by_case: dict[str, dict[str, Any]] = {}

    for case in CASES:
        case_id = case["case_id"]
        before_packages = copy.deepcopy(store.packages)
        result = _apply_offline(store, case["input"])
        _assert_case_outcome(case, result)

        if case["expected"]["disposition"] == "refused":
            assert store.packages == before_packages, f"{case_id}: refused op mutated store"
        elif case["input"].get("operation") == "store_package":
            assert len(store.packages) == len(before_packages) + 1, case_id
        else:
            assert store.packages == before_packages, f"{case_id}: read-only op mutated store"

        results_by_case[case_id] = result

    assert len(results_by_case) == 42
    accepted = [cid for cid, res in results_by_case.items() if res["disposition"] == "accepted"]
    refused = [cid for cid, res in results_by_case.items() if res["disposition"] == "refused"]
    assert len(accepted) == 33
    assert len(refused) == 9

    # Missing qualifiers stay unknown: parsed after qualified packages, PKG-007
    # still reports empty qualifiers and no copied namespace.
    plain = results_by_case["PKG-007-MISSING-QUALIFIERS-STAY-UNKNOWN"]["record"]
    assert plain["qualifiers"] == {}
    assert plain["namespace"] is None
    assert results_by_case["PKG-002-DEB-NAMESPACE-EPOCH"]["record"]["qualifiers"] == {"arch": "amd64"}
    assert results_by_case["PKG-003-RPM-NAMESPACE"]["record"]["qualifiers"] == {
        "arch": "x86_64",
        "dist": "fc38",
    }


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    store = PackageIdentifierStore()
    case = CASES_BY_ID[case_id]
    before_packages = copy.deepcopy(store.packages)
    result = _apply_offline(store, case["input"])
    _assert_case_outcome(case, result)

    if case["expected"]["disposition"] == "refused":
        assert store.packages == before_packages


# ---------------------------------------------------------------------------
# 3. ST01 PURL parsing, canonicalization, case preservation & refusal codes
# ---------------------------------------------------------------------------


def test_purl_case_preservation_qualifier_isolation_and_round_trip() -> None:
    store = PackageIdentifierStore()

    # Scheme and type normalize to lowercase; namespace, name, version,
    # qualifier values, and subpath preserve significant case.
    mixed = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "validate_purl",
            "purl": "pkg:NPM/%40SynthScope/Cool-Lib@1.2.3-Beta.1+Build.5?z=9&a=ValOne#SubDir/File",
        },
    )
    assert mixed["disposition"] == "accepted"
    rec = mixed["record"]
    assert rec["type"] == "npm"
    assert rec["namespace"] == ["@SynthScope"]
    assert rec["name"] == "Cool-Lib"
    assert rec["version"] == "1.2.3-Beta.1+Build.5"
    assert rec["qualifiers"] == {"z": "9", "a": "ValOne"}
    assert rec["subpath"] == ["SubDir", "File"]
    assert rec["canonical_purl"] == "pkg:npm/%40SynthScope/Cool-Lib@1.2.3-Beta.1+Build.5?a=ValOne&z=9#SubDir/File"
    assert rec["round_trip"] is True

    # Follow-up purl without qualifiers must keep qualifiers empty and subpath None.
    plain = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "validate_purl",
            "purl": "pkg:npm/plain-pkg@1.0.0",
        },
    )
    assert plain["disposition"] == "accepted"
    assert plain["record"]["qualifiers"] == {}
    assert plain["record"]["subpath"] is None
    assert plain["record"]["namespace"] is None

    # Empty subpath fragment '#' vs omitted subpath preserves raw distinction.
    assert canonical_purl("pkg:pypi/example-lib@1.0?b=2&a=1") == "pkg:pypi/example-lib@1.0?a=1&b=2"


def test_purl_all_refusal_reasons_and_required_version_types() -> None:
    store = PackageIdentifierStore()

    assert REQUIRED_VERSION_TYPES == {"deb", "rpm"}

    # Missing purl
    for missing in (None, "", 123):
        res = _apply_offline(
            store,
            {"target_collection": "software_catalog", "operation": "validate_purl", "purl": missing},
        )
        assert res == {"disposition": "refused", "reason": "missing_purl"}

    invalid_cases = (
        ("http://example.invalid/pkg", "invalid_purl_invalid_scheme"),
        ("pkg:/name", "invalid_purl_invalid_type"),
        ("pkg:-bad/name", "invalid_purl_invalid_type"),
        ("pkg:bad$type/name", "invalid_purl_invalid_type"),
        ("pkg:deb/", "invalid_purl_missing_name"),
        ("pkg:pypi", "invalid_purl_missing_name"),
        ("pkg:deb//curl@1.0", "invalid_purl_invalid_namespace"),
        ("pkg:deb/deb%2zian/curl@1.0", "invalid_purl_invalid_percent_escape_in_namespace"),
        ("pkg:pypi/na%2me", "invalid_purl_invalid_percent_escape_in_name"),
        ("pkg:pypi/name@1.0%zz", "invalid_purl_invalid_percent_escape_in_version"),
        ("pkg:pypi/name@1.0?key=%zz", "invalid_purl_invalid_percent_escape_in_qualifier"),
        ("pkg:golang/github.com/synth/xyz@v1.0#sub/%zz", "invalid_purl_invalid_percent_escape_in_subpath"),
        ("pkg:pypi/name@1.0?novalue", "invalid_purl_invalid_qualifier"),
        ("pkg:pypi/name@1.0?BadKey=1", "invalid_purl_invalid_qualifier_key"),
        ("pkg:deb/debian/curl", "invalid_purl_missing_required_version"),
        ("pkg:rpm/fedora/example-lib", "invalid_purl_missing_required_version"),
    )
    for bad_purl, expected_reason in invalid_cases:
        res = _apply_offline(
            store,
            {"target_collection": "software_catalog", "operation": "validate_purl", "purl": bad_purl},
        )
        assert res == {"disposition": "refused", "reason": expected_reason}, bad_purl

    with pytest.raises(PurlError) as exc_info:
        parse_purl("pkg:rpm/fedora/example-lib")
    assert exc_info.value.reason == "missing_required_version"


# ---------------------------------------------------------------------------
# 4. Ecosystem version invariants, store_package & boundary controls
# ---------------------------------------------------------------------------


def test_ecosystem_derivation_unparseable_preservation_and_claims() -> None:
    store = PackageIdentifierStore()

    expected_derivations = {
        "deb": ("pkg:deb/debian/example@1.0-1", "1.0-1", "deb"),
        "rpm": ("pkg:rpm/fedora/example@1.0-1.fc38", "1.0-1.fc38", "rpm"),
        "pypi": ("pkg:pypi/example@1.0.post1", "1.0.post1", "pep440"),
        "npm": ("pkg:npm/%40synth/example@1.0.0-alpha.1", "1.0.0-alpha.1", "semver"),
        "brew": ("pkg:brew/example@1.2.3", "1.2.3", "brew"),
        "winget": ("pkg:winget/Example.App@1.2.3", "1.2.3", "msi"),
    }
    assert set(expected_derivations) == set(TYPE_TO_ECOSYSTEM)

    for purl_type, (purl, raw_ver, expected_eco) in expected_derivations.items():
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "store_package",
                "purl": purl,
                "raw_version": raw_ver,
                "claims": [
                    {
                        "claim_id": f"clm-{purl_type}-{origin}",
                        "field": "license_expression",
                        "value": "MIT",
                        "claim_origin": origin,
                        "source_id": f"synthetic:{origin}-src",
                        "recorded_at": "2026-02-10T10:00:00Z",
                    }
                    for origin in ("submitted", "observed", "inferred")
                ],
            },
        )
        assert res["disposition"] == "accepted", purl_type
        rec = res["record"]
        _assert_package_record_conforms_to_schema(rec)
        pkg = rec["package"]
        assert pkg["ecosystem_qualifier"] == expected_eco
        assert pkg["raw_version"] == raw_ver
        assert pkg["version_state"] == version_state(expected_eco, raw_ver)
        assert [c["claim_origin"] for c in pkg["claims"]] == ["submitted", "observed", "inferred"]

    # Unparseable versions stay explicit and are never coerced across ecosystems.
    assert compare_versions("semver", "1.0-1", "1.0.0") == {"state": "unparseable", "result": None}
    assert compare_versions("msi", "256.0.0", "1.0.0") == {"state": "unparseable", "result": None}
    assert compare_versions("deb", "x:1.0", "1.0") == {"state": "unparseable", "result": None}
    for eco in sorted(OPAQUE_ECOSYSTEMS):
        assert compare_versions(eco, "1.2.3", "1.2.3") == {"state": "opaque", "result": 0}
        assert compare_versions(eco, "1.2.3", "1.2.4") == {"state": "opaque", "result": None}


def test_store_and_collection_boundary_refusals() -> None:
    store = PackageIdentifierStore()

    # Forbidden target collection
    for target in ("user_data", "hardware_catalog", "other"):
        res = _apply_offline(store, _make_store_op(target_collection=target))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Forbidden unit/device/tenant/install keys (top-level and nested; None allowed)
    for key in sorted(FORBIDDEN_PRIVATE_KEYS):
        res = _apply_offline(store, _make_store_op(**{key: "synthetic-forbidden-value"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    nested_res = _apply_offline(
        store,
        _make_store_op(
            claims=[
                {
                    "claim_id": "clm-nested-neg",
                    "field": "notes",
                    "value": {"nested": {"installation_id": "synthetic-inst-1"}},
                    "claim_origin": "observed",
                    "source_id": "synthetic:test",
                    "recorded_at": "2026-02-10T10:00:00Z",
                }
            ]
        ),
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["installation_id"],
    }

    allowed_none = _apply_offline(store, _make_store_op(device_id=None, tenant_id=None))
    assert allowed_none["disposition"] == "accepted"

    # store_package input refusals
    assert _apply_offline(store, _make_store_op(purl="")) == {
        "disposition": "refused",
        "reason": "missing_purl",
    }
    assert _apply_offline(store, _make_store_op(purl="pkg:generic/thing@1.0", ecosystem_qualifier="")) == {
        "disposition": "refused",
        "reason": "missing_ecosystem_qualifier",
    }
    assert _apply_offline(store, _make_store_op(raw_version="")) == {
        "disposition": "refused",
        "reason": "missing_raw_version",
    }
    assert _apply_offline(store, _make_store_op(claims="not-a-list")) == {
        "disposition": "refused",
        "reason": "invalid_claims_shape",
    }
    assert _apply_offline(
        store,
        _make_store_op(
            claims=[
                {
                    "field": "license_expression",
                    "value": "MIT",
                    "claim_origin": "guessed",
                    "source_id": "synthetic:test",
                    "recorded_at": "2026-02-10T10:00:00Z",
                }
            ]
        ),
    ) == {"disposition": "refused", "reason": "invalid_claim_origin"}
    assert _apply_offline(
        store,
        _make_store_op(
            claims=[
                {
                    "field": "license_expression",
                    "value": "MIT",
                    "claim_origin": "submitted",
                    "source_id": "synthetic:test",
                    "recorded_at": "2026-02-10",
                }
            ]
        ),
    ) == {"disposition": "refused", "reason": "invalid_claim_timestamp"}

    # compare_versions and unknown operation refusals
    assert _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "compare_versions",
            "ecosystem": "semver",
            "version_a": 1,
            "version_b": "1.0.0",
        },
    ) == {"disposition": "refused", "reason": "missing_version_strings"}
    assert _apply_offline(
        store,
        {"target_collection": "software_catalog", "operation": "record_install"},
    ) == {"disposition": "refused", "reason": "unknown_operation"}
