"""Offline contract tests for UAD-E10-WP21-T01-ST01 (#751).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/security-advisory-references.json``
against the real security advisory references contract at
``schemas/software-catalog/security-advisory-references/security_advisory_references.py``
and its #721 version-constraint dependency at
``schemas/software-catalog/version-constraints/version_constraints.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, ``sys.modules``
  pre-registration before ``exec_module``, synthetic-only fixture hygiene,
  deterministic SHA-256 fixture digest, and JSON schema conformance against
  ``security-advisory-references.schema.json``.
- Replays all 15 planned ST01/T01 fixture cases (``SAR-001`` through
  ``SAR-015``) sequentially and individually under offline socket, subprocess,
  and file-open guards and asserts exact expected dispositions, refusal
  reasons, statuses, matched range indices, aliases, evidence timestamps, and
  historic record preservation.
- Verifies ST01/T01 domain invariants and edge cases: pinned OSV schema revision
  (``1.6.2``), disjoint ranges and ``introduced``/``fixed``/``last_affected``
  boundaries, ``ECOSYSTEM`` ranges via #721 comparators, opaque-ecosystem
  ``range_comparator_unsupported``, alias preservation across ingest/update/match,
  multi-step withdrawal and update history preservation, unknown/inapplicable
  non-inference, distinct claim sources (``submitted``/``observed``/``inferred``),
  no live probing or vulnerability reproduction, deep forbidden-key refusal, and
  duplicate/shape refusals.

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

SAR_DIR = ROOT / "schemas" / "software-catalog" / "security-advisory-references"
VCS_DIR = ROOT / "schemas" / "software-catalog" / "version-constraints"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "security-advisory-references.json"
)
MODULE_PATH = SAR_DIR / "security_advisory_references.py"
SCHEMA_PATH = SAR_DIR / "security-advisory-references.schema.json"
PARENT_TEST_PATH = SAR_DIR / "test_security_advisory_references.py"
README_PATH = SAR_DIR / "README.md"
VCS_PATH = VCS_DIR / "version_constraints.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "security-advisory-references.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP21-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP21-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


_SAR_MOD = _load_module("uad_e10_wp21_st01_security_advisory_references", MODULE_PATH)

COLLECTION: str = _SAR_MOD.COLLECTION
CONTRACT_VERSION: str = _SAR_MOD.CONTRACT_VERSION
OSV_SCHEMA_REVISION: str = _SAR_MOD.OSV_SCHEMA_REVISION
VALID_SOURCES: tuple[str, ...] = _SAR_MOD.VALID_SOURCES
VALID_RANGE_TYPES: tuple[str, ...] = _SAR_MOD.VALID_RANGE_TYPES
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _SAR_MOD.FORBIDDEN_KEY_SUBSTRINGS
AdvisoryReferenceStore = _SAR_MOD.AdvisoryReferenceStore
find_forbidden_keys = _SAR_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "SAR-001-OSV-STYLE-INGEST",
    "SAR-002-MATCH-AFFECTED",
    "SAR-003-MATCH-FIXED-OUTSIDE",
    "SAR-004-DISJOINT-RANGES",
    "SAR-005-ALIASES-RESOLVE",
    "SAR-006-WITHDRAWAL-PRESERVES-HISTORY",
    "SAR-007-UPDATE-PRESERVES-HISTORY",
    "SAR-008-INAPPLICABLE-PACKAGE",
    "SAR-009-UNSUPPORTED-RANGE-TYPE",
    "SAR-010-UNSUPPORTED-OSV-SCHEMA",
    "SAR-011-FORBIDDEN-KEYS",
    "SAR-012-INVALID-SOURCE",
    "SAR-013-UNKNOWN-ADVISORY-MATCH",
    "SAR-014-NO-LIVE-PROBING",
    "SAR-015-EVIDENCE-TIMESTAMP-CARRIED",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke AdvisoryReferenceStore.apply with network, subprocess, and file open blocked."""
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
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        result = store.apply(payload)
    assert payload == operation, "store.apply mutated caller operation payload"
    return result


def _make_ingest_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "ingest",
        "advisory_id": "SA-SYN-TEST-1",
        "aliases": ["CVE-SYN-TEST-1"],
        "source": "observed",
        "ecosystem": "semver",
        "package_name": "pkg-syn-example",
        "schema_version": OSV_SCHEMA_REVISION,
        "evidence_timestamp": "2026-04-01T00:00:00Z",
        "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.5.0"}}],
    }
    op.update(overrides)
    return op


def _assert_ingest_conforms_to_schema(operation: dict[str, Any]) -> None:
    """Validate an accepted ingest payload against security-advisory-references.schema.json."""
    payload = {k: v for k, v in operation.items() if k != "operation"}
    req = set(SCHEMA["required"])
    allowed_props = set(SCHEMA["properties"])
    assert req <= set(payload.keys()), f"missing required schema keys: {req - set(payload.keys())}"
    assert set(payload.keys()) <= allowed_props, (
        f"unexpected schema keys: {set(payload.keys()) - allowed_props}"
    )

    props = SCHEMA["properties"]
    assert isinstance(payload["advisory_id"], str) and payload["advisory_id"]
    if "aliases" in payload:
        assert isinstance(payload["aliases"], list)
        assert all(isinstance(alias, str) for alias in payload["aliases"])
    assert payload["source"] in props["source"]["enum"]
    assert isinstance(payload["ecosystem"], str)
    assert isinstance(payload["package_name"], str)
    assert payload["schema_version"] in props["schema_version"]["enum"]
    assert isinstance(payload["evidence_timestamp"], str)

    range_schema = props["ranges"]["items"]
    range_req = set(range_schema["required"])
    range_props = range_schema["properties"]
    event_props = set(range_props["events"]["properties"])
    assert isinstance(payload["ranges"], list) and len(payload["ranges"]) >= 1
    for entry in payload["ranges"]:
        assert set(entry.keys()) == range_req
        assert entry["type"] in range_props["type"]["enum"]
        events = entry["events"]
        assert isinstance(events, dict)
        assert set(events.keys()) <= event_props
        assert all(isinstance(val, str) for val in events.values())


def _assert_op_expectation(
    case_id: str, position: int, operation: dict[str, Any], result: dict[str, Any], expect: dict[str, Any]
) -> None:
    label = f"{case_id} op[{position}]"
    assert result["disposition"] == expect["disposition"], label
    assert result["reason"] == expect.get("reason", "ok"), label

    if expect["disposition"] == "refused":
        assert "advisory" not in result, label
        if "keys" in expect:
            assert result.get("keys") == expect["keys"], label
        return

    if operation.get("operation") == "ingest":
        _assert_ingest_conforms_to_schema(operation)

    if "status" in expect:
        actual_status = result.get("status")
        if actual_status is None and "advisory" in result:
            actual_status = result["advisory"].get("status")
        assert actual_status == expect["status"], label

    advisory = result.get("advisory") or {}
    if "history_count" in expect:
        assert len(advisory.get("history", [])) == expect["history_count"], label
    if expect.get("original_preserved"):
        history = advisory.get("history", [])
        assert len(history) >= 2, label
        assert history[0]["status"] in ("active", "withdrawn"), label
    if "matched_range" in expect:
        assert result.get("matched_range") == expect["matched_range"], label
    if "evidence_timestamp" in expect:
        assert result.get("evidence_timestamp") == expect["evidence_timestamp"], label
    if "aliases" in expect:
        actual_aliases = result.get("aliases") if "aliases" in result else advisory.get("aliases")
        assert actual_aliases == expect["aliases"], label
    if expect.get("no_affected_or_safe"):
        assert result.get("status") == "inapplicable", label
        assert "affected" not in result, label
        assert "safe" not in result, label


# ---------------------------------------------------------------------------
# 1. Deliverable structure, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_structure_and_unique_test_basename() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        VCS_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    matches = list(ROOT.rglob(Path(__file__).name))
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_sys_modules_importlib_registration() -> None:
    allowed_non_stdlib = {
        MODULE_PATH: set(),
        VCS_PATH: {"versions"},
    }
    stdlib_names = sys.stdlib_module_names
    for path, extra_allowed in allowed_non_stdlib.items():
        source = path.read_text(encoding="utf-8")
        allowed = stdlib_names | extra_allowed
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

    sar_source = MODULE_PATH.read_text(encoding="utf-8")
    reg_idx = sar_source.index("sys.modules[_spec.name] = _module")
    exec_idx = sar_source.index("_spec.loader.exec_module(_module)")
    assert reg_idx < exec_idx, "sys.modules registration must precede exec_module"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(text), f"secret-like pattern {pattern.pattern} matched fixture"

    assert FIXTURE["fixture_id"] == "uad.security-advisory-references.v1"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert SCHEMA["osv_schema_revision"] == OSV_SCHEMA_REVISION == "1.6.2"
    assert COLLECTION == "software_catalog"

    props = SCHEMA["properties"]
    assert tuple(props["source"]["enum"]) == VALID_SOURCES
    assert props["schema_version"]["enum"] == [OSV_SCHEMA_REVISION]
    assert tuple(props["ranges"]["items"]["properties"]["type"]["enum"]) == VALID_RANGE_TYPES


# ---------------------------------------------------------------------------
# 2. Full ST01 fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_cases() -> None:
    actual_ids = tuple(case["name"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == 15


def test_fixture_replay_all_cases_sequentially_offline() -> None:
    store = AdvisoryReferenceStore()
    replayed: dict[str, list[tuple[str, str]]] = {}

    for case in CASES:
        case_id = case["name"]
        assert len(case["ops"]) == len(case["expects"]) >= 1, case_id
        outcomes: list[tuple[str, str]] = []
        for pos, (operation, expect) in enumerate(zip(case["ops"], case["expects"])):
            before_ids = set(store.advisories.keys())
            result = _apply_offline(store, operation)
            _assert_op_expectation(case_id, pos, operation, result, expect)

            if expect["disposition"] == "refused":
                assert set(store.advisories.keys()) == before_ids, f"{case_id} op[{pos}] mutated keys"
            elif operation.get("operation") == "ingest":
                assert len(store.advisories) == len(before_ids) + 1, f"{case_id} op[{pos}]"
            outcomes.append((result["disposition"], result["reason"]))
        replayed[case_id] = outcomes

    assert len(replayed) == 15
    assert len(store.advisories) == 9


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay_offline(case_id: str) -> None:
    store = AdvisoryReferenceStore()
    case = CASES_BY_ID[case_id]
    assert len(case["ops"]) == len(case["expects"]) >= 1, case_id

    for pos, (operation, expect) in enumerate(zip(case["ops"], case["expects"])):
        before_snapshot = copy.deepcopy(store.advisories)
        result = _apply_offline(store, operation)
        _assert_op_expectation(case_id, pos, operation, result, expect)
        if expect["disposition"] == "refused":
            assert store.advisories == before_snapshot, f"{case_id} op[{pos}] mutated store"


# ---------------------------------------------------------------------------
# 3. ST01/T01 domain invariants & edge cases
# ---------------------------------------------------------------------------


def test_osv_schema_revision_pinned_to_1_6_2() -> None:
    store = AdvisoryReferenceStore()
    accepted = _apply_offline(store, _make_ingest_op(advisory_id="SA-SYN-SCHEMA-OK"))
    assert accepted["disposition"] == "accepted"
    assert accepted["advisory"]["schema_version"] == "1.6.2"

    for bad_schema in ("1.5.0", "1.6.0", "1.6.1", "1.7.0", "2.0.0", "", None):
        res = _apply_offline(
            store,
            _make_ingest_op(advisory_id="SA-SYN-SCHEMA-BAD", schema_version=bad_schema),
        )
        assert res == {"disposition": "refused", "reason": "unsupported_osv_schema"}
    assert "SA-SYN-SCHEMA-BAD" not in store.advisories


def test_disjoint_ranges_and_event_boundary_semantics() -> None:
    store = AdvisoryReferenceStore()
    ing = _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-BOUNDS",
            ranges=[
                {"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.2.0"}},
                {"type": "SEMVER", "events": {"introduced": "2.0.0", "last_affected": "2.3.0"}},
                {"type": "SEMVER", "events": {"introduced": "3.0.0"}},
            ],
        ),
    )
    assert ing["disposition"] == "accepted"

    expectations = (
        ("0.9.9", "outside_recorded_ranges", None),
        ("1.0.0", "affected", 0),
        ("1.1.9", "affected", 0),
        ("1.2.0", "outside_recorded_ranges", None),
        ("1.9.0", "outside_recorded_ranges", None),
        ("2.0.0", "affected", 1),
        ("2.3.0", "affected", 1),
        ("2.3.1", "outside_recorded_ranges", None),
        ("3.0.0", "affected", 2),
        ("9.9.9", "affected", 2),
    )
    for version, expected_status, expected_range in expectations:
        res = _apply_offline(
            store,
            {
                "operation": "match",
                "advisory_id": "SA-SYN-BOUNDS",
                "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": version},
            },
        )
        assert res["disposition"] == "accepted", version
        assert res["status"] == expected_status, version
        if expected_range is not None:
            assert res["matched_range"] == expected_range, version
        else:
            assert "matched_range" not in res, version

    # SemVer explicit "0.0.0" introduced boundary matches from 0.0.0 up to < fixed.
    _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-FROM-ZERO-SEMVER",
            ranges=[{"type": "SEMVER", "events": {"introduced": "0.0.0", "fixed": "0.5.0"}}],
        ),
    )
    zero_semver = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-FROM-ZERO-SEMVER",
            "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": "0.1.0"},
        },
    )
    assert zero_semver["status"] == "affected"
    assert zero_semver["matched_range"] == 0

    # Omitted introduced event translates to ">=0": valid in PEP 440, non-coerced in SemVer.
    _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-FROM-ZERO-PEP440",
            ecosystem="pep440",
            ranges=[{"type": "ECOSYSTEM", "events": {"fixed": "0.5.0"}}],
        ),
    )
    zero_pep = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-FROM-ZERO-PEP440",
            "candidate": {"ecosystem": "pep440", "package_name": "pkg-syn-example", "version": "0.1.0"},
        },
    )
    assert zero_pep["status"] == "affected"
    assert zero_pep["matched_range"] == 0

    _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-OMIT-INTRO-SEMVER",
            ranges=[{"type": "SEMVER", "events": {"fixed": "0.5.0"}}],
        ),
    )
    omit_semver = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-OMIT-INTRO-SEMVER",
            "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": "0.1.0"},
        },
    )
    assert omit_semver["status"] == "outside_recorded_ranges"


def test_ecosystem_comparator_delegation_and_unsupported_comparator_reporting() -> None:
    store = AdvisoryReferenceStore()

    # PEP 440 ECOSYSTEM range evaluated via #721 comparator.
    _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-PEP440",
            ecosystem="pep440",
            package_name="pkg-syn-py",
            ranges=[{"type": "ECOSYSTEM", "events": {"introduced": "1.0.0", "fixed": "1.2.0"}}],
        ),
    )
    pep_hit = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-PEP440",
            "candidate": {"ecosystem": "pep440", "package_name": "pkg-syn-py", "version": "1.1.0rc1"},
        },
    )
    assert pep_hit["status"] == "affected"
    assert pep_hit["matched_range"] == 0

    pep_fixed = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-PEP440",
            "candidate": {"ecosystem": "pep440", "package_name": "pkg-syn-py", "version": "1.2.0"},
        },
    )
    assert pep_fixed["status"] == "outside_recorded_ranges"

    # Debian epoch ECOSYSTEM range evaluated via #721 comparator.
    _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-DEB",
            ecosystem="deb",
            package_name="pkg-syn-deb",
            ranges=[{"type": "ECOSYSTEM", "events": {"introduced": "1:1.0-1", "fixed": "1:2.0-1"}}],
        ),
    )
    deb_hit = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-DEB",
            "candidate": {"ecosystem": "deb", "package_name": "pkg-syn-deb", "version": "1:1.5-1"},
        },
    )
    assert deb_hit["status"] == "affected"

    # Opaque ecosystem ("brew") only permits equality in #721 -> explicit range_comparator_unsupported.
    _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-BREW-OPAQUE",
            ecosystem="brew",
            package_name="pkg-syn-brew",
            ranges=[{"type": "ECOSYSTEM", "events": {"introduced": "1.0.0", "fixed": "1.2.0"}}],
        ),
    )
    opaque_res = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-BREW-OPAQUE",
            "candidate": {"ecosystem": "brew", "package_name": "pkg-syn-brew", "version": "1.1.0"},
        },
    )
    assert opaque_res == {
        "disposition": "accepted",
        "reason": "ok",
        "status": "range_comparator_unsupported",
        "advisory_id": "SA-SYN-BREW-OPAQUE",
    }

    # Unsupported range types (e.g., GIT) refuse on both ingest and update without guessing.
    for bad_type in ("GIT", "RPM_RANGE", "", None):
        refused = _apply_offline(
            store,
            _make_ingest_op(
                advisory_id="SA-SYN-BAD-RANGE",
                ranges=[{"type": bad_type, "events": {"introduced": "0"}}],
            ),
        )
        assert refused == {"disposition": "refused", "reason": "unsupported_range_type"}


def test_aliases_withdrawal_and_update_preserve_historic_record() -> None:
    store = AdvisoryReferenceStore()
    ing = _apply_offline(
        store,
        _make_ingest_op(
            advisory_id="SA-SYN-HIST",
            aliases=["CVE-SYN-100"],
            evidence_timestamp="2026-04-01T00:00:00Z",
            ranges=[{"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.2.0"}}],
        ),
    )
    assert ing["advisory"]["history"] == [
        {
            "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.2.0"}}],
            "status": "active",
            "evidence_timestamp": "2026-04-01T00:00:00Z",
            "aliases": ["CVE-SYN-100"],
        }
    ]

    # Failed update with unsupported range type must not alter advisory or history.
    bad_upd = _apply_offline(
        store,
        {
            "operation": "update",
            "advisory_id": "SA-SYN-HIST",
            "replacement": {"ranges": [{"type": "GIT", "events": {"introduced": "deadbeef"}}]},
        },
    )
    assert bad_upd == {"disposition": "refused", "reason": "unsupported_range_type"}
    assert len(store.advisories["SA-SYN-HIST"]["history"]) == 1

    # Valid update records new ranges/aliases/timestamp while keeping historic snapshot intact.
    upd = _apply_offline(
        store,
        {
            "operation": "update",
            "advisory_id": "SA-SYN-HIST",
            "replacement": {
                "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.6.0"}}],
                "aliases": ["CVE-SYN-100", "GHSA-SYN-100"],
                "evidence_timestamp": "2026-04-05T00:00:00Z",
            },
        },
    )
    assert upd["disposition"] == "accepted"
    assert upd["advisory"]["status"] == "updated"
    assert len(upd["advisory"]["history"]) == 2
    assert upd["advisory"]["history"][0]["aliases"] == ["CVE-SYN-100"]
    assert upd["advisory"]["history"][0]["ranges"][0]["events"]["fixed"] == "1.2.0"
    assert upd["advisory"]["history"][1]["aliases"] == ["CVE-SYN-100", "GHSA-SYN-100"]
    assert upd["advisory"]["history"][1]["evidence_timestamp"] == "2026-04-05T00:00:00Z"

    # Match after update uses updated range and carries updated aliases and timestamp.
    hit = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-HIST",
            "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": "1.4.0"},
        },
    )
    assert hit["status"] == "affected"
    assert hit["aliases"] == ["CVE-SYN-100", "GHSA-SYN-100"]
    assert hit["evidence_timestamp"] == "2026-04-05T00:00:00Z"

    # Withdraw preserves both prior snapshots and adds a third historic entry.
    wd = _apply_offline(store, {"operation": "withdraw", "advisory_id": "SA-SYN-HIST"})
    assert wd["disposition"] == "accepted"
    assert wd["advisory"]["status"] == "withdrawn"
    assert [entry["status"] for entry in wd["advisory"]["history"]] == [
        "active",
        "updated",
        "withdrawn",
    ]
    assert wd["advisory"]["history"][0]["ranges"][0]["events"]["fixed"] == "1.2.0"
    assert wd["advisory"]["history"][1]["ranges"][0]["events"]["fixed"] == "1.6.0"

    # Matching a withdrawn advisory returns withdrawn (never affected/safe), while
    # inapplicable package/ecosystem stays inapplicable.
    wd_match = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-HIST",
            "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": "1.4.0"},
        },
    )
    assert wd_match["status"] == "withdrawn"
    assert "affected" not in wd_match and "safe" not in wd_match

    wd_other = _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-HIST",
            "candidate": {"ecosystem": "semver", "package_name": "other-pkg", "version": "1.4.0"},
        },
    )
    assert wd_other["status"] == "inapplicable"
    assert "affected" not in wd_other and "safe" not in wd_other


def test_unknown_inapplicable_sources_and_no_live_probing() -> None:
    store = AdvisoryReferenceStore()

    # Unknown advisory refuses on match, withdraw, and update.
    assert _apply_offline(
        store,
        {
            "operation": "match",
            "advisory_id": "SA-SYN-MISSING",
            "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": "1.0.0"},
        },
    ) == {"disposition": "refused", "reason": "unknown_advisory"}
    assert _apply_offline(store, {"operation": "withdraw", "advisory_id": "SA-SYN-MISSING"}) == {
        "disposition": "refused",
        "reason": "unknown_advisory",
    }
    assert _apply_offline(
        store,
        {
            "operation": "update",
            "advisory_id": "SA-SYN-MISSING",
            "replacement": {"ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0"}}]},
        },
    ) == {"disposition": "refused", "reason": "unknown_advisory"}

    # All three valid sources stay distinct; invalid sources refuse.
    for idx, src in enumerate(VALID_SOURCES):
        res = _apply_offline(
            store,
            _make_ingest_op(advisory_id=f"SA-SYN-SRC-{idx}", source=src),
        )
        assert res["disposition"] == "accepted"
        assert res["advisory"]["source"] == src

    for bad_src in ("guessed", "fabricated", "unknown", "", None):
        res = _apply_offline(
            store,
            _make_ingest_op(advisory_id="SA-SYN-BAD-SRC", source=bad_src),
        )
        assert res == {"disposition": "refused", "reason": "invalid_source"}

    # No live probing or vulnerability reproduction operations exist.
    for op_name in ("probe", "reproduce", "scan", "execute", "exploit", "verify_live", "", None):
        res = _apply_offline(store, {"operation": op_name, "advisory_id": "SA-SYN-SRC-0"})
        assert res == {"disposition": "refused", "reason": "unknown_operation"}


def test_three_collection_forbidden_keys_duplicate_and_shape_refusals() -> None:
    store = AdvisoryReferenceStore()

    # Forbidden substrings detected at any depth (dicts and lists, '-' or '_', case-insensitive).
    for token in FORBIDDEN_KEY_SUBSTRINGS:
        assert token in find_forbidden_keys({token: "synthetic-val"})
    assert find_forbidden_keys(
        {
            "meta": {"device_id": "dev-synth-1"},
            "nested": [{"unit-serial": "SN-SYNTH-1", "TenantID": "t-synth-1"}],
            "user_email": "placeholder@example.invalid",
            "installed_at": "2026-04-01T00:00:00Z",
        }
    ) == ["TenantID", "device_id", "installed_at", "unit-serial", "user_email"]

    for forbidden_payload in (
        {"meta": {"device_id": "dev-synth-1"}},
        {"ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0"}, "installed_on": "host-1"}]},
        {"tenant_id": "tenant-synth-1"},
        {"unit_serial": "SN-SYNTH-9"},
        {"user_handle": "synthetic-user"},
    ):
        res = _apply_offline(
            store,
            _make_ingest_op(advisory_id="SA-SYN-FORBIDDEN", **forbidden_payload),
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_keys_found"
        assert len(res["keys"]) >= 1
    assert "SA-SYN-FORBIDDEN" not in store.advisories

    # Duplicate advisory ID refused.
    assert _apply_offline(store, _make_ingest_op(advisory_id="SA-SYN-DUP"))["disposition"] == "accepted"
    assert _apply_offline(store, _make_ingest_op(advisory_id="SA-SYN-DUP")) == {
        "disposition": "refused",
        "reason": "duplicate_advisory",
    }

    # Invalid shape cases refused cleanly across ingest, update, and match.
    for bad_ingest in (
        _make_ingest_op(advisory_id=""),
        _make_ingest_op(package_name=""),
        _make_ingest_op(package_name=123),
        _make_ingest_op(ranges=[]),
        _make_ingest_op(ranges="not-a-list"),
        _make_ingest_op(ranges=["not-a-dict"]),
        _make_ingest_op(ranges=[{"type": "SEMVER", "events": "not-a-dict"}]),
    ):
        assert _apply_offline(store, bad_ingest) == {"disposition": "refused", "reason": "invalid_shape"}

    for bad_update in (
        {"operation": "update", "advisory_id": "SA-SYN-DUP", "replacement": "bad"},
        {"operation": "update", "advisory_id": "SA-SYN-DUP", "replacement": {"ranges": []}},
    ):
        assert _apply_offline(store, bad_update) == {"disposition": "refused", "reason": "invalid_shape"}

    for bad_match in (
        {"operation": "match", "advisory_id": "SA-SYN-DUP", "candidate": "bad"},
        {
            "operation": "match",
            "advisory_id": "SA-SYN-DUP",
            "candidate": {"ecosystem": "semver", "package_name": "pkg-syn-example", "version": ""},
        },
    ):
        assert _apply_offline(store, bad_match) == {"disposition": "refused", "reason": "invalid_shape"}
