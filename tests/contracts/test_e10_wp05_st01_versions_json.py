"""Offline contract tests for UAD-E10-WP05-T01-ST01 (#735).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/versions.json`` against the real
software versions catalog module at
``schemas/software-catalog/versions/software_versions.py`` and its merged sibling
comparator at ``schemas/software-catalog/package-identifiers/versions.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, synthetic-only fixture
  hygiene, deterministic SHA-256 fixture digest, and JSON schema conformance.
- Replays all 20 planned ST01/T01 fixture cases (``SV-001`` through ``SV-020``)
  under offline socket guards and asserts exact expected dispositions, refusal
  reasons, forbidden fields, version states, preserved raw strings, comparison
  outcomes, classification states, and claim origins.
- Verifies SemVer build metadata and prereleases, Debian epochs and tilde
  sorting, PEP 440 dev/pre/post/local ordering, RPM snapshots, MSI leading-zero
  numeric equality and field caps, opaque ecosystems (``brew``,
  ``macos_bundle``), unparseable non-coercion, single-source comparator
  delegation, three-collection isolation, and every documented refusal code.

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

VERSIONS_DIR = ROOT / "schemas" / "software-catalog" / "versions"
PKG_ID_DIR = ROOT / "schemas" / "software-catalog" / "package-identifiers"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "versions.json"
MODULE_PATH = VERSIONS_DIR / "software_versions.py"
SCHEMA_PATH = VERSIONS_DIR / "software-versions.schema.json"
PARENT_TEST_PATH = VERSIONS_DIR / "test_software_versions.py"
COMPARATOR_PATH = PKG_ID_DIR / "versions.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "versions.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP05-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP05-T01.md"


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


_SV_MOD = _load_module("uad_e10_wp05_software_versions", MODULE_PATH)
_CMP_MOD = _load_module("uad_e10_wp05_pkg_id_versions", COMPARATOR_PATH)

COLLECTION: str = _SV_MOD.COLLECTION
CONTRACT_VERSION: str = _SV_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: set[str] = _SV_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _SV_MOD.FORBIDDEN_KEY_SUBSTRINGS
VALID_CLAIM_ORIGINS: set[str] = _SV_MOD.VALID_CLAIM_ORIGINS
SoftwareVersionsStore = _SV_MOD.SoftwareVersionsStore
find_forbidden_keys = _SV_MOD.find_forbidden_keys

VALID_ECOSYSTEMS: set[str] = _CMP_MOD.VALID_ECOSYSTEMS
OPAQUE_ECOSYSTEMS: set[str] = _CMP_MOD.OPAQUE_ECOSYSTEMS
sibling_compare_versions = _CMP_MOD.compare_versions
sibling_version_state = _CMP_MOD.version_state

EXPECTED_CASE_IDS = (
    "SV-001-REGISTER-SEMVER-WITH-BUILD-METADATA",
    "SV-002-SEMVER-BUILD-METADATA-IGNORED-IN-PRECEDENCE",
    "SV-003-SEMVER-PRERELEASE-ORDERS-BELOW-RELEASE",
    "SV-004-SEMVER-ALPHA-BELOW-BETA",
    "SV-005-SEMVER-LEADING-ZERO-UNPARSEABLE-NOT-COERCED",
    "SV-006-DEBIAN-EPOCH-ORDERS-FIRST",
    "SV-007-DEBIAN-EPOCH-SAME-UPSTREAM-COMPARES",
    "SV-008-DEBIAN-INVALID-EPOCH-UNPARSEABLE",
    "SV-009-PEP440-POSTRELEASE-ORDERS-ABOVE-RELEASE",
    "SV-010-PEP440-PRERELEASE-ORDERS-BELOW-RELEASE",
    "SV-011-OPAQUE-BREW-EQUALITY-ONLY",
    "SV-012-OPAQUE-BREW-EQUAL-STRINGS-EQUAL",
    "SV-013-INVALID-OPAQUE-VERSION-UNPARSEABLE",
    "SV-014-MSI-LEADING-ZERO-VENDOR-SEMANTICALLY-CORRECT",
    "SV-015-DUPLICATE-VERSION-REFUSED",
    "SV-016-INSTALL-STATE-REFUSED",
    "SV-017-NESTED-INSTALL-REFUSED",
    "SV-018-WRONG-COLLECTION-REFUSED",
    "SV-019-INVALID-ECOSYSTEM-REFUSED",
    "SV-020-CLAIMS-DISTINCT-ORIGINS",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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


def _make_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_version",
        "product_id": "product-synth-example",
        "raw_version": "1.0.0",
        "ecosystem": "semver",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [
            {
                "source_id": "synthetic:version-registry",
                "recorded_at": "2026-01-10T00:00:00Z",
            }
        ],
    }
    op.update(overrides)
    return op


def _assert_record_conforms_to_schema(record: dict[str, Any]) -> None:
    """Validate an accepted software version record against software-versions.schema.json."""
    top_req = set(SCHEMA["required"])
    assert set(record.keys()) == top_req
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"]

    ver = record["version"]
    ver_schema = SCHEMA["properties"]["version"]
    ver_props = ver_schema["properties"]
    assert set(ver.keys()) == set(ver_schema["required"])

    parsed_uuid = uuid.UUID(ver["version_id"])
    assert str(parsed_uuid) == ver["version_id"]
    assert isinstance(ver["product_id"], str) and len(ver["product_id"]) >= 1
    assert isinstance(ver["raw_version"], str) and len(ver["raw_version"]) >= 1
    assert ver["ecosystem"] in ver_props["ecosystem"]["enum"]
    assert ver["version_state"] in ver_props["version_state"]["enum"]
    assert ISO_DT_RE.fullmatch(ver["registered_at"])
    assert ver["release_metadata"] is None or isinstance(ver["release_metadata"], dict)

    claim_schema = ver_props["claims"]["items"]
    claim_req = set(claim_schema["required"])
    allowed_origins = set(claim_schema["properties"]["claim_origin"]["enum"])
    assert isinstance(ver["claims"], list)
    for claim in ver["claims"]:
        assert set(claim.keys()) == claim_req
        assert isinstance(claim["claim_id"], str) and len(claim["claim_id"]) >= 1
        assert isinstance(claim["field"], str) and len(claim["field"]) >= 1
        assert claim["claim_origin"] in allowed_origins
        assert isinstance(claim["source_id"], str) and len(claim["source_id"]) >= 1
        assert ISO_DT_RE.fullmatch(claim["recorded_at"])

    ev_schema = ver_props["evidence"]["items"]
    ev_req = set(ev_schema["required"])
    assert isinstance(ver["evidence"], list)
    assert len(ver["evidence"]) >= ver_props["evidence"]["minItems"]
    for ev in ver["evidence"]:
        assert set(ev.keys()) == ev_req
        assert isinstance(ev["source_id"], str) and len(ev["source_id"]) >= 1
        assert isinstance(ev["source_type"], str) and len(ev["source_type"]) >= 1
        assert ISO_DT_RE.fullmatch(ev["recorded_at"])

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

    if "version_id_present" in expected:
        assert expected["version_id_present"] is True, case_id
        _assert_record_conforms_to_schema(result["record"])

    if "record" in result:
        _assert_record_conforms_to_schema(result["record"])

    if "version_state" in expected:
        assert result["record"]["version"]["version_state"] == expected["version_state"], case_id

    if "raw_version" in expected:
        assert result["record"]["version"]["raw_version"] == expected["raw_version"], case_id
        assert result["record"]["version"]["raw_version"] == case["input"]["raw_version"], case_id

    if "comparison_state" in expected:
        assert result["comparison"]["state"] == expected["comparison_state"], case_id

    if "result" in expected:
        assert result["comparison"]["result"] == expected["result"], case_id
        assert result["comparison"]["ecosystem"] == case["input"]["ecosystem"], case_id
        assert result["comparison"]["version_a"] == case["input"]["version_a"], case_id
        assert result["comparison"]["version_b"] == case["input"]["version_b"], case_id

    if "classification_state" in expected:
        assert result["classification"]["version_state"] == expected["classification_state"], case_id
        assert result["classification"]["ecosystem"] == case["input"]["ecosystem"], case_id
        assert result["classification"]["version"] == case["input"]["version"], case_id

    if "claim_origins" in expected:
        origins = [c["claim_origin"] for c in result["record"]["version"]["claims"]]
        assert origins == expected["claim_origins"], case_id


def _apply_offline(store: SoftwareVersionsStore, operation: dict[str, Any]) -> dict[str, Any]:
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
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        COMPARATOR_PATH,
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
        MODULE_PATH: {"versions"},
        COMPARATOR_PATH: set(),
    }
    stdlib_names = sys.stdlib_module_names
    for path in (MODULE_PATH, COMPARATOR_PATH):
        allowed = stdlib_names | allowed_non_stdlib[path]
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"non-stdlib import {alias.name} in {path}"
                    assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in allowed, f"non-stdlib import {node.module} in {path}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {node.module}"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(text), f"secret-like pattern {pattern.pattern} matched fixture"

    assert FIXTURE["fixture_id"] == "uad.software-versions.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"

    ver_props = SCHEMA["properties"]["version"]["properties"]
    assert ver_props["version_state"]["enum"] == ["comparable", "opaque", "unparseable"]
    assert set(ver_props["ecosystem"]["enum"]) == VALID_ECOSYSTEMS
    assert set(ver_props["claims"]["items"]["properties"]["claim_origin"]["enum"]) == VALID_CLAIM_ORIGINS
    assert ver_props["evidence"]["minItems"] == 1


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS)


def test_fixture_replay_all_cases_offline_with_state_invariants() -> None:
    store = SoftwareVersionsStore()
    replayed_states: dict[str, tuple[str, str]] = {}

    for case in CASES:
        case_id = case["case_id"]
        before_versions = copy.deepcopy(store.versions)
        result = _apply_offline(store, case["input"])
        _assert_case_outcome(case, result)

        if case["expected"]["disposition"] == "refused":
            assert store.versions == before_versions, f"{case_id}: refused op mutated store"
        elif case["input"].get("operation", "register_version") == "register_version":
            assert len(store.versions) == len(before_versions) + 1, case_id

        replayed_states[case_id] = (result["disposition"], result["reason"])

    assert len(replayed_states) == 20
    accepted = [cid for cid, (disp, _) in replayed_states.items() if disp == "accepted"]
    refused = [cid for cid, (disp, _) in replayed_states.items() if disp == "refused"]
    assert len(accepted) == 15
    assert len(refused) == 5


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    store = SoftwareVersionsStore()
    if case_id == "SV-015-DUPLICATE-VERSION-REFUSED":
        seed_res = _apply_offline(store, CASES_BY_ID["SV-001-REGISTER-SEMVER-WITH-BUILD-METADATA"]["input"])
        assert seed_res["disposition"] == "accepted"

    case = CASES_BY_ID[case_id]
    before_versions = copy.deepcopy(store.versions)
    result = _apply_offline(store, case["input"])
    _assert_case_outcome(case, result)

    if case["expected"]["disposition"] == "refused":
        assert store.versions == before_versions


# ---------------------------------------------------------------------------
# 3. ST01 semantic version invariants & single-source comparator delegation
# ---------------------------------------------------------------------------


def test_semver_build_metadata_prerelease_and_leading_zero_semantics() -> None:
    store = SoftwareVersionsStore()

    # Build metadata does not affect precedence regardless of metadata content.
    cmp_meta = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "compare_versions",
            "ecosystem": "semver",
            "version_a": "1.2.3+build.5",
            "version_b": "1.2.3+exp.sha.synthetic",
        },
    )
    assert cmp_meta["comparison"] == {
        "ecosystem": "semver",
        "version_a": "1.2.3+build.5",
        "version_b": "1.2.3+exp.sha.synthetic",
        "state": "comparable",
        "result": 0,
    }

    # SemVer prerelease ordering: numeric < alphanumeric < longer < release.
    ordered = [
        "1.2.3-1",
        "1.2.3-alpha",
        "1.2.3-alpha.1",
        "1.2.3-alpha.beta",
        "1.2.3-beta",
        "1.2.3-rc.1",
        "1.2.3",
    ]
    for idx in range(len(ordered) - 1):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": "semver",
                "version_a": ordered[idx],
                "version_b": ordered[idx + 1],
            },
        )
        assert res["comparison"]["state"] == "comparable"
        assert res["comparison"]["result"] == -1, f"{ordered[idx]} < {ordered[idx + 1]}"

    # Leading zeros stay unparseable in SemVer and are never coerced.
    for bad in ("01.2.3", "1.02.3", "1.2.03", "2024.07.01-alpha-7e3f9c1"):
        cls_res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "classify_version",
                "ecosystem": "semver",
                "version": bad,
            },
        )
        assert cls_res["classification"]["version_state"] == "unparseable", bad
        reg_res = _apply_offline(
            store,
            _make_register_op(product_id="product-synth-lz", raw_version=bad, ecosystem="semver"),
        )
        assert reg_res["disposition"] == "accepted", bad
        assert reg_res["record"]["version"]["raw_version"] == bad
        assert reg_res["record"]["version"]["version_state"] == "unparseable"


def test_debian_epoch_tilde_and_invalid_epoch_semantics() -> None:
    store = SoftwareVersionsStore()

    pairs = (
        ("1:1.2.3", "2.0", 1),
        ("0:1.2.3", "1.2.3", 0),
        ("2:0.1", "1:99.0", 1),
        ("1.2.3~rc1", "1.2.3", -1),
        ("1.2.3~rc1", "1.2.3~rc2", -1),
        ("1:1.2.3-1", "1:1.2.3-2", -1),
    )
    for a, b, expected_cmp in pairs:
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": "deb",
                "version_a": a,
                "version_b": b,
            },
        )
        assert res["comparison"]["state"] == "comparable", (a, b)
        assert res["comparison"]["result"] == expected_cmp, (a, b)

    for invalid_deb in ("x:1.2.3", ":1.2.3", "1:", "1.2-3-4"):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "classify_version",
                "ecosystem": "deb",
                "version": invalid_deb,
            },
        )
        assert res["classification"]["version_state"] == "unparseable", invalid_deb


def test_pep440_rpm_msi_and_opaque_ecosystems_without_global_coercion() -> None:
    store = SoftwareVersionsStore()

    # PEP 440: epoch!release with dev < pre < release < post < local.
    pep_ordered = ["1.0.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.0.post1+local.1", "1!0.1"]
    for idx in range(len(pep_ordered) - 1):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": "pep440",
                "version_a": pep_ordered[idx],
                "version_b": pep_ordered[idx + 1],
            },
        )
        assert res["comparison"]["state"] == "comparable"
        assert res["comparison"]["result"] == -1, f"{pep_ordered[idx]} < {pep_ordered[idx + 1]}"

    # RPM: '~' sorts before release, '^' sorts after release.
    for a, b, expected_cmp in (("1.2.3~rc1", "1.2.3", -1), ("1.2.3^git1", "1.2.3", 1)):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": "rpm",
                "version_a": a,
                "version_b": b,
            },
        )
        assert res["comparison"]["state"] == "comparable"
        assert res["comparison"]["result"] == expected_cmp

    # MSI: leading zeros compare numerically and field caps (255.255.65535) are enforced.
    msi_eq = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "compare_versions",
            "ecosystem": "msi",
            "version_a": "1.02.003",
            "version_b": "1.2.3",
        },
    )
    assert msi_eq["comparison"] == {
        "ecosystem": "msi",
        "version_a": "1.02.003",
        "version_b": "1.2.3",
        "state": "comparable",
        "result": 0,
    }
    for bad_msi in ("256.0.0", "1.2.3.4", "1.2"):
        cls_res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "classify_version",
                "ecosystem": "msi",
                "version": bad_msi,
            },
        )
        assert cls_res["classification"]["version_state"] == "unparseable", bad_msi

    # Opaque ecosystems: equality only, never coerced to SemVer.
    for eco in sorted(OPAQUE_ECOSYSTEMS):
        same = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": eco,
                "version_a": "2024.07.01-alpha",
                "version_b": "2024.07.01-alpha",
            },
        )
        diff = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": eco,
                "version_a": "1.0.0",
                "version_b": "2.0.0",
            },
        )
        assert same["comparison"]["state"] == "opaque"
        assert same["comparison"]["result"] == 0
        assert diff["comparison"]["state"] == "opaque"
        assert diff["comparison"]["result"] is None


def test_single_source_delegation_to_sibling_comparator() -> None:
    store = SoftwareVersionsStore()
    sample_pairs = (
        ("semver", "1.2.3+build.5", "1.2.3"),
        ("semver", "1.2.3-alpha.1", "1.2.3"),
        ("semver", "01.2.3", "1.2.3"),
        ("deb", "1:1.2.3", "2.0"),
        ("deb", "x:1.2.3", "1.2.3"),
        ("pep440", "1.0.post1", "1.0"),
        ("rpm", "1.2.3^git1", "1.2.3"),
        ("msi", "1.02.3", "1.2.3"),
        ("brew", "1.2.3-a", "1.2.3-b"),
        ("macos_bundle", "100", "100"),
    )
    for eco, a, b in sample_pairs:
        res = store.compare_versions(
            {
                "target_collection": "software_catalog",
                "operation": "compare_versions",
                "ecosystem": eco,
                "version_a": a,
                "version_b": b,
            }
        )
        direct = sibling_compare_versions(eco, a, b)
        assert res["comparison"]["state"] == direct["state"]
        assert res["comparison"]["result"] == direct["result"]

        cls_res = store.classify_version(
            {
                "target_collection": "software_catalog",
                "operation": "classify_version",
                "ecosystem": eco,
                "version": a,
            }
        )
        assert cls_res["classification"]["version_state"] == sibling_version_state(eco, a)


# ---------------------------------------------------------------------------
# 4. Refusal invariants, identity separation & claims
# ---------------------------------------------------------------------------


def test_refusal_reasons_and_boundary_controls() -> None:
    store = SoftwareVersionsStore()

    # forbidden_target_collection
    for target in ("user_data", "hardware_catalog", "other_collection"):
        res = _apply_offline(store, _make_register_op(target_collection=target))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # forbidden_installation_or_tenant_data (top-level and nested; None values allowed)
    for key in sorted(FORBIDDEN_KEYS):
        res = _apply_offline(store, _make_register_op(**{key: "synthetic-forbidden-val"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    for nested_key in ("custom_install_dir", "host_serial_tag"):
        res = _apply_offline(
            store,
            _make_register_op(release_metadata={"nested": {nested_key: "synthetic-val"}}),
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_installation_or_tenant_data"
        assert nested_key in res["forbidden_fields"]

    null_forbidden = _apply_offline(
        store, _make_register_op(raw_version="1.0.1", device_id=None)
    )
    assert null_forbidden["disposition"] == "accepted"

    # invalid_version_shape
    for bad_op in (
        _make_register_op(product_id=""),
        _make_register_op(raw_version="   "),
        _make_register_op(raw_version=123),
        _make_register_op(registered_at="2026-01-10"),
        {"target_collection": "software_catalog", "operation": "compare_versions", "ecosystem": "semver", "version_a": 1, "version_b": "1.0.0"},
        {"target_collection": "software_catalog", "operation": "classify_version", "ecosystem": "semver", "version": None},
    ):
        res = _apply_offline(store, bad_op)
        assert res == {"disposition": "refused", "reason": "invalid_version_shape"}

    # invalid_ecosystem across all operations
    for bad_op in (
        _make_register_op(ecosystem="nuget"),
        {"target_collection": "software_catalog", "operation": "compare_versions", "ecosystem": "nuget", "version_a": "1.0.0", "version_b": "1.0.0"},
        {"target_collection": "software_catalog", "operation": "classify_version", "ecosystem": "nuget", "version": "1.0.0"},
    ):
        res = _apply_offline(store, bad_op)
        assert res == {"disposition": "refused", "reason": "invalid_ecosystem"}

    # missing_evidence & invalid_evidence_shape
    assert _apply_offline(store, _make_register_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    for bad_ev in (
        ["not-a-dict"],
        [{"source_id": "", "recorded_at": "2026-01-10T00:00:00Z"}],
        [{"source_id": "synthetic:src", "recorded_at": "invalid-date"}],
    ):
        res = _apply_offline(store, _make_register_op(evidence=bad_ev))
        assert res == {"disposition": "refused", "reason": "invalid_evidence_shape"}

    # invalid_claim_shape & invalid_claim_origin
    assert _apply_offline(store, _make_register_op(claims="bad")) == {
        "disposition": "refused",
        "reason": "invalid_claim_shape",
    }
    assert _apply_offline(store, _make_register_op(claims=["bad"])) == {
        "disposition": "refused",
        "reason": "invalid_claim_shape",
    }
    assert _apply_offline(
        store,
        _make_register_op(
            claims=[
                {
                    "field": "release_date",
                    "value": "2026-01-10",
                    "claim_origin": "guessed",
                    "source_id": "synthetic:src",
                    "recorded_at": "2026-01-10T00:00:00Z",
                }
            ]
        ),
    ) == {"disposition": "refused", "reason": "invalid_claim_origin"}

    # unknown_operation
    assert _apply_offline(
        store,
        {"target_collection": "software_catalog", "operation": "record_installation"},
    ) == {"disposition": "refused", "reason": "unknown_operation"}


def test_distinct_raw_versions_and_all_claim_origins_accepted() -> None:
    store = SoftwareVersionsStore()
    claims = [
        {
            "claim_id": f"clm-{origin}",
            "field": "support_status",
            "value": "active",
            "claim_origin": origin,
            "source_id": f"synthetic:{origin}-source",
            "recorded_at": "2026-01-10T00:00:00Z",
        }
        for origin in ("submitted", "observed", "inferred")
    ]
    r1 = _apply_offline(
        store,
        _make_register_op(raw_version="1.2.3+build.5", claims=claims),
    )
    r2 = _apply_offline(
        store,
        _make_register_op(raw_version="1.2.3+build.6"),
    )
    assert r1["disposition"] == "accepted"
    assert r2["disposition"] == "accepted"
    assert r1["record"]["version"]["version_id"] != r2["record"]["version"]["version_id"]
    assert [c["claim_origin"] for c in r1["record"]["version"]["claims"]] == [
        "submitted",
        "observed",
        "inferred",
    ]
