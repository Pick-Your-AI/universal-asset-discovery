"""Offline contract tests for UAD-E10-WP12-T01-ST01 (#742).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/version-constraints.json`` against the real
version constraints module at
``schemas/software-catalog/version-constraints/version_constraints.py`` and its
sibling comparator at ``schemas/software-catalog/package-identifiers/versions.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, synthetic-only fixture
  hygiene, deterministic SHA-256 fixture digest, and JSON schema conformance.
- Replays all 10 planned ST01/T01 fixture cases under offline socket guards and
  asserts exact expected outcomes, dispositions, refusal reasons, retained input
  syntax, pinned term comparators/versions, prerelease status, and explicit
  ``unknown_operators`` reporting.
- Verifies npm/SemVer caret/tilde/wildcard/multi-term evaluation, PyPI/PEP 440
  exclusion/compatible-release/arbitrary-equality, RPM epochs and ``~``/``^``
  markers, Debian epoch/tilde and operator refusals, MSI caps, opaque ecosystem
  equality-only semantics, and all three-collection boundary refusals.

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

VC_DIR = ROOT / "schemas" / "software-catalog" / "version-constraints"
PKG_ID_DIR = ROOT / "schemas" / "software-catalog" / "package-identifiers"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "version-constraints.json"
MODULE_PATH = VC_DIR / "version_constraints.py"
SCHEMA_PATH = VC_DIR / "version-constraints.schema.json"
PARENT_TEST_PATH = VC_DIR / "test_version_constraints.py"
COMPARATOR_PATH = PKG_ID_DIR / "versions.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "version-constraints.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP12-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP12-T01.md"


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


_VC_MOD = _load_module("uad_e10_wp12_version_constraints", MODULE_PATH)
_CMP_MOD = _load_module("uad_e10_wp12_pkg_id_versions", COMPARATOR_PATH)

COLLECTION: str = _VC_MOD.COLLECTION
CONTRACT_VERSION: str = _VC_MOD.CONTRACT_VERSION
ECOSYSTEM_OPERATORS: dict[str, set[str]] = _VC_MOD.ECOSYSTEM_OPERATORS
FORBIDDEN_KEYS: set[str] = _VC_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _VC_MOD.FORBIDDEN_KEY_SUBSTRINGS
VersionConstraintStore = _VC_MOD.VersionConstraintStore
find_forbidden_keys = _VC_MOD.find_forbidden_keys

VALID_ECOSYSTEMS: set[str] = _CMP_MOD.VALID_ECOSYSTEMS
OPAQUE_ECOSYSTEMS: set[str] = _CMP_MOD.OPAQUE_ECOSYSTEMS
sibling_compare_versions = _CMP_MOD.compare_versions

EXPECTED_CASE_IDS = (
    "npm_caret_satisfied",
    "npm_caret_upper_bound",
    "pypi_exclusion",
    "pypi_exclusion_other",
    "rpm_epoch_satisfied",
    "rpm_epoch_not",
    "prerelease_boundary_inclusive",
    "prerelease_below_release",
    "unsupported_ecosystem",
    "unknown_operator",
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_eval_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "evaluate",
        "ecosystem": "semver",
        "constraint": "^1.2.3",
        "candidate_version": "1.9.9",
    }
    op.update(overrides)
    return op


def _apply_offline(store: VersionConstraintStore, operation: dict[str, Any]) -> dict[str, Any]:
    payload = copy.deepcopy(operation)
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
        result = store.apply(payload)
    assert payload == operation, "store.apply mutated caller payload"
    return result


def _assert_input_conforms_to_schema(case: dict[str, Any]) -> None:
    """Validate positive/non-refused case inputs against version-constraints.schema.json."""
    envelope = {
        "contract_version": CONTRACT_VERSION,
        "collection": COLLECTION,
        "constraint": {
            "ecosystem": case["ecosystem"],
            "constraint": case["constraint"],
            "candidate_version": case["candidate_version"],
        },
    }
    assert set(envelope.keys()) == set(SCHEMA["required"])
    assert envelope["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert envelope["collection"] == SCHEMA["properties"]["collection"]["const"]
    c_schema = SCHEMA["properties"]["constraint"]
    c_props = c_schema["properties"]
    c_obj = envelope["constraint"]
    assert set(c_obj.keys()) == set(c_schema["required"])
    assert c_obj["ecosystem"] in c_props["ecosystem"]["enum"]
    assert isinstance(c_obj["constraint"], str) and len(c_obj["constraint"]) >= c_props["constraint"]["minLength"]
    assert (
        isinstance(c_obj["candidate_version"], str)
        and len(c_obj["candidate_version"]) >= c_props["candidate_version"]["minLength"]
    )


def _assert_case_outcome(case: dict[str, Any], result: dict[str, Any]) -> None:
    case_id = case["case_id"]
    expected = case["expected"]

    for key, value in expected.items():
        assert result.get(key) == value, f"{case_id}: {key} {result.get(key)!r} != {value!r}"

    if expected.get("disposition") == "refused":
        assert set(result.keys()) == {"disposition", "reason"}, case_id
        assert "terms" not in result, case_id
        return

    assert result["disposition"] == "accepted", case_id
    assert result["constraint"] == case["constraint"], case_id
    assert result["candidate"] == case["candidate_version"], case_id
    assert result["ecosystem"] == case["ecosystem"], case_id
    assert isinstance(result["prerelease"], bool), case_id
    assert isinstance(result["terms"], list), case_id
    assert isinstance(result["unknown_operators"], list), case_id

    if expected.get("reason") == "unknown_operator":
        assert result["satisfies"] is False, case_id
        assert len(result["unknown_operators"]) >= 1, case_id
    else:
        assert result["reason"] == "ok", case_id
        assert result["unknown_operators"] == [], case_id
        assert len(result["terms"]) >= 1, case_id
        for term in result["terms"]:
            assert set(term.keys()) == {"operator", "version", "satisfied", "comparison_state"}, case_id
            assert isinstance(term["satisfied"], bool), case_id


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


def test_stdlib_only_and_no_network_or_eval_execution() -> None:
    allowed_non_stdlib = {
        MODULE_PATH: {"versions"},
        COMPARATOR_PATH: set(),
    }
    stdlib_names = sys.stdlib_module_names
    for path in (MODULE_PATH, COMPARATOR_PATH):
        source = path.read_text(encoding="utf-8")
        assert "eval(" not in source
        assert "exec(" not in source
        allowed = stdlib_names | allowed_non_stdlib[path]
        tree = ast.parse(source, filename=str(path))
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

    assert FIXTURE["contract_version"] == "1.0.0"
    assert find_forbidden_keys(FIXTURE) == []

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"

    constraint_props = SCHEMA["properties"]["constraint"]["properties"]
    assert set(constraint_props["ecosystem"]["enum"]) == VALID_ECOSYSTEMS == set(ECOSYSTEM_OPERATORS.keys())
    assert constraint_props["constraint"]["minLength"] == 1
    assert constraint_props["candidate_version"]["minLength"] == 1


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS) == 10


def test_fixture_replay_all_cases_offline() -> None:
    store = VersionConstraintStore()
    summary: dict[str, tuple[str, str, bool | None]] = {}

    for case in CASES:
        case_id = case["case_id"]
        op = _make_eval_op(
            ecosystem=case["ecosystem"],
            constraint=case["constraint"],
            candidate_version=case["candidate_version"],
        )
        result = _apply_offline(store, op)
        _assert_case_outcome(case, result)

        if case["expected"].get("disposition") != "refused":
            _assert_input_conforms_to_schema(case)

        summary[case_id] = (result["disposition"], result["reason"], result.get("satisfies"))

    assert len(summary) == 10
    accepted = [cid for cid, (disp, _, _) in summary.items() if disp == "accepted"]
    refused = [cid for cid, (disp, _, _) in summary.items() if disp == "refused"]
    assert len(accepted) == 9
    assert len(refused) == 1
    assert refused == ["unsupported_ecosystem"]
    assert summary["unknown_operator"] == ("accepted", "unknown_operator", False)


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    store = VersionConstraintStore()
    case = CASES_BY_ID[case_id]
    op = _make_eval_op(
        ecosystem=case["ecosystem"],
        constraint=case["constraint"],
        candidate_version=case["candidate_version"],
    )
    result = _apply_offline(store, op)
    _assert_case_outcome(case, result)


# ---------------------------------------------------------------------------
# 3. Ecosystem operators, prerelease boundaries & comparator delegation
# ---------------------------------------------------------------------------


def test_semver_caret_tilde_wildcard_and_multi_term_semantics() -> None:
    store = VersionConstraintStore()

    # Major >= 1 caret: [1.2.3, 2.0.0)
    for cand, expected in (("1.2.2", False), ("1.2.3", True), ("1.9.9", True), ("2.0.0", False)):
        res = _apply_offline(store, _make_eval_op(ecosystem="semver", constraint="^1.2.3", candidate_version=cand))
        assert res["disposition"] == "accepted"
        assert res["reason"] == "ok"
        assert res["satisfies"] is expected, cand
        assert res["terms"] == [
            {"operator": "^", "version": "1.2.3", "satisfied": expected, "comparison_state": "comparable"}
        ]

    # Zero-major and zero-minor caret bounds
    for constraint, cand, expected in (
        ("^0.2.3", "0.2.3", True),
        ("^0.2.3", "0.2.9", True),
        ("^0.2.3", "0.3.0", False),
        ("^0.0.3", "0.0.3", True),
        ("^0.0.3", "0.0.4", False),
        ("~1.2.3", "1.2.9", True),
        ("~1.2.3", "1.3.0", False),
    ):
        res = _apply_offline(store, _make_eval_op(ecosystem="semver", constraint=constraint, candidate_version=cand))
        assert res["satisfies"] is expected, (constraint, cand)

    # Wildcards and multi-term intersection
    for wildcard in ("*", "x"):
        res = _apply_offline(store, _make_eval_op(ecosystem="semver", constraint=wildcard, candidate_version="3.4.5"))
        assert res["satisfies"] is True
        assert res["terms"][0]["operator"] == wildcard

    multi = _apply_offline(
        store,
        _make_eval_op(ecosystem="semver", constraint=">=1.2.0, <2.0.0", candidate_version="1.5.0"),
    )
    assert multi["satisfies"] is True
    assert multi["constraint"] == ">=1.2.0, <2.0.0"
    assert [t["operator"] for t in multi["terms"]] == [">=", "<"]
    assert [t["version"] for t in multi["terms"]] == ["1.2.0", "2.0.0"]
    assert all(t["satisfied"] for t in multi["terms"])

    multi_fail = _apply_offline(
        store,
        _make_eval_op(ecosystem="semver", constraint=">=1.2.0, <2.0.0", candidate_version="2.0.0"),
    )
    assert multi_fail["satisfies"] is False
    assert [t["satisfied"] for t in multi_fail["terms"]] == [True, False]


def test_pep440_rpm_deb_msi_and_opaque_ecosystem_operators() -> None:
    store = VersionConstraintStore()

    # PEP 440: !=, ==, ===, >=, <=, >, <, epochs
    pep_cases = (
        ("!=1.0.0, >=1.0.0", "1.0.0", False),
        ("!=1.0.0, >=1.0.0", "1.0.1", True),
        ("==1.4.2", "1.4.2", True),
        ("<=1.4.2", "1.4.9", False),
        ("===1.0.0+local.synth", "1.0.0+local.synth", True),
        ("===1.0.0+local.synth", "1.0.0", False),
        (">=1!0.1", "1!0.2", True),
    )
    for constraint, cand, expected in pep_cases:
        res = _apply_offline(store, _make_eval_op(ecosystem="pep440", constraint=constraint, candidate_version=cand))
        assert res["reason"] == "ok"
        assert res["satisfies"] is expected, (constraint, cand)

    # RPM: epochs, '~' snapshot prerelease, '^' post-release
    for constraint, cand, expected, is_pre in (
        (">=1:1.2.3", "1:1.2.4", True, False),
        (">=1:1.2.3", "1:1.2.2", False, False),
        (">=1.2.3", "1.2.3~rc1", False, True),
        ("<1.2.3", "1.2.3~rc1", True, True),
        (">1.2.3", "1.2.3^git1", True, False),
    ):
        res = _apply_offline(store, _make_eval_op(ecosystem="rpm", constraint=constraint, candidate_version=cand))
        assert res["reason"] == "ok"
        assert res["satisfies"] is expected, (constraint, cand)
        assert res["prerelease"] is is_pre, (constraint, cand)

    # Debian: epoch and '~' prerelease
    deb_ok = _apply_offline(store, _make_eval_op(ecosystem="deb", constraint=">=1:1.2.3", candidate_version="1:1.2.3"))
    assert deb_ok["satisfies"] is True
    deb_pre = _apply_offline(store, _make_eval_op(ecosystem="deb", constraint=">=1.2.3", candidate_version="1.2.3~rc1"))
    assert deb_pre["satisfies"] is False
    assert deb_pre["prerelease"] is True

    # MSI: numeric equality and field-cap unparseable propagation
    msi_eq = _apply_offline(store, _make_eval_op(ecosystem="msi", constraint="==1.2.3", candidate_version="1.02.003"))
    assert msi_eq["satisfies"] is True
    msi_cap = _apply_offline(store, _make_eval_op(ecosystem="msi", constraint=">=1.0.0", candidate_version="256.0.0"))
    assert msi_cap["satisfies"] is False
    assert msi_cap["terms"][0]["comparison_state"] == "unparseable"

    # Opaque ecosystems: equality only
    for eco in sorted(OPAQUE_ECOSYSTEMS):
        same = _apply_offline(store, _make_eval_op(ecosystem=eco, constraint="=2026.01.synthetic", candidate_version="2026.01.synthetic"))
        diff = _apply_offline(store, _make_eval_op(ecosystem=eco, constraint="==2026.01.synthetic", candidate_version="2026.02.synthetic"))
        bare = _apply_offline(store, _make_eval_op(ecosystem=eco, constraint="2026.01.synthetic", candidate_version="2026.01.synthetic"))
        assert same["satisfies"] is True and same["terms"][0]["comparison_state"] == "opaque"
        assert diff["satisfies"] is False and diff["terms"][0]["comparison_state"] == "opaque"
        assert bare["satisfies"] is True and bare["terms"][0]["operator"] == "="


def test_prerelease_detection_and_exact_syntax_retention() -> None:
    store = VersionConstraintStore()

    # Prerelease upper bound: 2.0.0-alpha is < 2.0.0 so ^1.2.3 includes it unless explicitly bounded;
    # >=1.0.0 excludes 1.0.0-alpha and flags prerelease=True.
    below = _apply_offline(
        store,
        _make_eval_op(ecosystem="semver", constraint=" >= 1.0.0 ", candidate_version="1.0.0-alpha.1"),
    )
    assert below["constraint"] == " >= 1.0.0 "
    assert below["candidate"] == "1.0.0-alpha.1"
    assert below["satisfies"] is False
    assert below["prerelease"] is True
    assert below["terms"][0]["operator"] == ">="
    assert below["terms"][0]["version"] == "1.0.0"

    pep_dev = _apply_offline(
        store,
        _make_eval_op(ecosystem="pep440", constraint=">=1.0.0", candidate_version="1.0.0.dev1"),
    )
    assert pep_dev["satisfies"] is False
    assert pep_dev["prerelease"] is True

    # Cross-check comparator delegation matches sibling package-identifiers/versions.py
    for eco, ver_a, ver_b in (
        ("semver", "1.9.9", "1.2.3"),
        ("pep440", "1.0.1", "1.0.0"),
        ("rpm", "1:1.2.4", "1:1.2.3"),
        ("deb", "1:1.0", "2.0"),
    ):
        res = _apply_offline(store, _make_eval_op(ecosystem=eco, constraint=f"=={ver_b}", candidate_version=ver_a))
        direct = sibling_compare_versions(eco, ver_a, ver_b)
        assert res["terms"][0]["comparison_state"] == direct["state"]
        assert res["satisfies"] is (direct["result"] == 0)


def test_unknown_operators_are_reported_explicitly_and_never_dropped() -> None:
    store = VersionConstraintStore()

    invalid_cases = (
        ("deb", "~1.2.3", "1.2.3", ["~1.2.3"], []),
        ("deb", "^1.2.3", "1.2.3", ["^1.2.3"], []),
        ("rpm", "~1.2.3", "1.2.3", ["~1.2.3"], []),
        ("pep440", "^1.2.3", "1.2.3", ["^1.2.3"], []),
        ("semver", "!=1.2.3", "1.2.3", ["!=1.2.3"], []),
        ("msi", "===1.2.3", "1.2.3", ["===1.2.3"], []),
        ("brew", ">=1.0.0", "1.0.0", [">=1.0.0"], []),
        ("macos_bundle", "<2.0.0", "1.0.0", ["<2.0.0"], []),
        ("semver", ">=", "1.0.0", [">="], []),
        ("deb", ">=1.0.0, ~1.2.0", "1.2.0", ["~1.2.0"], [">="]),
    )
    for eco, constraint, cand, expected_unknown, expected_term_ops in invalid_cases:
        res = _apply_offline(store, _make_eval_op(ecosystem=eco, constraint=constraint, candidate_version=cand))
        assert res["disposition"] == "accepted", (eco, constraint)
        assert res["satisfies"] is False, (eco, constraint)
        assert res["reason"] == "unknown_operator", (eco, constraint)
        assert res["unknown_operators"] == expected_unknown, (eco, constraint)
        assert [t["operator"] for t in res["terms"]] == expected_term_ops, (eco, constraint)
        assert res["constraint"] == constraint


# ---------------------------------------------------------------------------
# 4. Refusal invariants & three-collection boundary isolation
# ---------------------------------------------------------------------------


def test_refusal_reasons_and_three_collection_isolation() -> None:
    store = VersionConstraintStore()

    # Unsupported ecosystem
    for bad_eco in ("flatpak", "nuget", "cargo", "", None, 123):
        res = _apply_offline(store, _make_eval_op(ecosystem=bad_eco))
        assert res == {"disposition": "refused", "reason": "unsupported_ecosystem"}, bad_eco

    # Invalid constraint / invalid candidate
    for bad_constraint in ("", "   ", None, 42):
        res = _apply_offline(store, _make_eval_op(constraint=bad_constraint))
        assert res == {"disposition": "refused", "reason": "invalid_constraint"}, bad_constraint

    for bad_candidate in ("", "   ", None, 42):
        res = _apply_offline(store, _make_eval_op(candidate_version=bad_candidate))
        assert res == {"disposition": "refused", "reason": "invalid_candidate"}, bad_candidate

    # Target collection isolation
    for target in ("user_data", "hardware_catalog", "other_collection"):
        res = _apply_offline(store, _make_eval_op(target_collection=target))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}, target

    # Forbidden installation/device/tenant/serial keys at top-level and nested
    for key in sorted(FORBIDDEN_KEYS):
        res = _apply_offline(store, _make_eval_op(**{key: "synthetic-placeholder-value"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    for nested_key in ("unit_serial_tag", "custom_install_path"):
        res = _apply_offline(
            store,
            _make_eval_op(context={"nested": [{nested_key: "synthetic-placeholder"}]}),
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_installation_or_tenant_data"
        assert nested_key in res["forbidden_fields"]

    # None-valued forbidden keys are ignored per contract
    null_forbidden = _apply_offline(store, _make_eval_op(device_id=None, serial_number=None))
    assert null_forbidden["disposition"] == "accepted"
    assert null_forbidden["satisfies"] is True

    # Unknown operation
    unknown_op = _apply_offline(store, _make_eval_op(operation="record_installation"))
    assert unknown_op == {"disposition": "refused", "reason": "unknown_operation"}
