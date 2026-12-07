"""Offline contract tests for UAD-E10-WP08-T01-ST01 (#738).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/platform-compatibility.json`` against the
real platform compatibility module at
``schemas/software-catalog/platform-compatibility/platform_compatibility.py``:

- Verifies deliverable paths, globally unique test basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero secrets, synthetic
  hygiene, deterministic SHA-256 fixture digest, and JSON schema conformance.
- Replays all 9 planned ST01/T01 fixture cases (``COMPAT-001`` through
  ``COMPAT-009``) under offline socket guards and asserts exact expected
  outcomes, reasons, stale-evidence flags, claim origins, evidence-linked
  sources, and forbidden-key refusals.
- Verifies inclusive vs. exclusive minimum OS bounds, OS family/variant
  matching, architecture scoping, unknown minimum OS non-coercion, untested
  platform explicit unknowns, declared-only non-promotion, stale tested claim
  qualification, conflicting tested evidence linking, recursive forbidden-key
  scanning at any depth, and zero state mutation on refused admissions.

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

COMPAT_DIR = ROOT / "schemas" / "software-catalog" / "platform-compatibility"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "platform-compatibility.json"
MODULE_PATH = COMPAT_DIR / "platform_compatibility.py"
SCHEMA_PATH = COMPAT_DIR / "platform-compatibility.schema.json"
PARENT_TEST_PATH = COMPAT_DIR / "test_platform_compatibility.py"
README_PATH = COMPAT_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "platform-compatibility.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP08-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP08-T01.md"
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


_COMPAT_MOD = _load_module("uad_e10_wp08_platform_compatibility", MODULE_PATH)

BOUNDS: tuple[str, ...] = _COMPAT_MOD.BOUNDS
CLAIM_KINDS: tuple[str, ...] = _COMPAT_MOD.CLAIM_KINDS
CLAIM_ORIGINS: tuple[str, ...] = _COMPAT_MOD.CLAIM_ORIGINS
COLLECTION: str = _COMPAT_MOD.COLLECTION
CONTRACT_VERSION: str = _COMPAT_MOD.CONTRACT_VERSION
FORBIDDEN_KEY_TOKENS: tuple[str, ...] = _COMPAT_MOD.FORBIDDEN_KEY_TOKENS
REQUIRED_CLAIM_FIELDS: tuple[str, ...] = _COMPAT_MOD.REQUIRED_CLAIM_FIELDS
CompatibilityError = _COMPAT_MOD.CompatibilityError
CompatibilityStore = _COMPAT_MOD.CompatibilityStore
check_fixture_metadata = _COMPAT_MOD.check_fixture_metadata
scan_forbidden_keys = _COMPAT_MOD.scan_forbidden_keys

EXPECTED_CASE_IDS = (
    "COMPAT-001-MINIMUM-INCLUSIVE-BOUNDARY",
    "COMPAT-002-UNSUPPORTED-OS-VARIANT-EXPLICIT",
    "COMPAT-003-STALE-TEST-QUALIFIED",
    "COMPAT-004-CONFLICTING-VENDOR-DOCS-EVIDENCE-LINKED",
    "COMPAT-005-DECLARED-NEVER-PROMOTED",
    "COMPAT-006-UNKNOWN-MINIMUM-OS-EXPLICIT",
    "COMPAT-007-UNTESTED-PLATFORM-EXPLICIT-UNKNOWN",
    "COMPAT-008-EXCLUSIVE-BOUND-REJECTS-BOUNDARY",
    "COMPAT-009-FORBIDDEN-KEYS-REFUSED-ANY-DEPTH",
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


def _assert_claim_conforms_to_schema(claim: dict[str, Any]) -> None:
    """Validate an admitted synthetic claim against $defs.claim in schema."""
    claim_schema = SCHEMA["$defs"]["claim"]
    props = claim_schema["properties"]
    required = set(claim_schema["required"])
    assert required <= set(claim.keys()), f"missing required claim fields: {required - set(claim.keys())}"
    assert set(claim.keys()) <= set(props.keys()), f"unexpected claim fields: {set(claim.keys()) - set(props.keys())}"

    for str_field in ("product", "release", "os", "source", "as_of"):
        assert isinstance(claim[str_field], str) and len(claim[str_field]) >= 1, str_field
    assert claim["kind"] in props["kind"]["enum"]
    assert claim["claim_origin"] in props["claim_origin"]["enum"]
    assert claim["min_os"] is None or isinstance(claim["min_os"], str)
    if "max_os" in claim:
        assert claim["max_os"] is None or isinstance(claim["max_os"], str)
    if "bound" in claim:
        assert claim["bound"] in props["bound"]["enum"]
    if "variants" in claim:
        assert isinstance(claim["variants"], list)
        assert all(isinstance(v, str) for v in claim["variants"])
    if "architecture" in claim:
        assert claim["architecture"] is None or isinstance(claim["architecture"], str)
    if "build" in claim:
        assert claim["build"] is None or isinstance(claim["build"], str)
    assert scan_forbidden_keys(claim) == []


def _assert_resolution_conforms_to_schema(resolution: dict[str, Any]) -> None:
    """Validate a resolved output against $defs.resolution in schema."""
    res_schema = SCHEMA["$defs"]["resolution"]
    props = res_schema["properties"]
    required = set(res_schema["required"])
    assert required <= set(resolution.keys()), f"missing resolution fields: {required - set(resolution.keys())}"
    assert set(resolution.keys()) <= set(props.keys()), (
        f"unexpected resolution fields: {set(resolution.keys()) - set(props.keys())}"
    )

    assert resolution["outcome"] in props["outcome"]["enum"]
    assert isinstance(resolution["reason"], str) and len(resolution["reason"]) >= 1
    if "claim_origin" in resolution:
        assert resolution["claim_origin"] in props["claim_origin"]["enum"]
    if "stale_evidence" in resolution:
        assert isinstance(resolution["stale_evidence"], bool)
    assert isinstance(resolution["evidence"], list)
    assert all(isinstance(ev, dict) for ev in resolution["evidence"])


def _admit_and_resolve_offline(case: dict[str, Any]) -> tuple[CompatibilityStore, dict[str, Any]]:
    """Admit case claims and resolve query with socket calls blocked."""
    store = CompatibilityStore()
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
        for claim in case["claims"]:
            store.admit(copy.deepcopy(claim))
        query = case["query"]
        first = case["claims"][0]
        resolution = store.resolve(
            str(first["product"]),
            str(first["release"]),
            str(query["os_family"]),
            str(query["os_version"]),
            architecture=query.get("architecture"),
        )
    return store, resolution


def _assert_case_expected(case: dict[str, Any], resolution: dict[str, Any]) -> None:
    case_id = case["case_id"]
    expected = case["expected"]
    _assert_resolution_conforms_to_schema(resolution)

    if "outcome" in expected:
        assert resolution["outcome"] == expected["outcome"], case_id
    if "reason" in expected:
        assert resolution["reason"] == expected["reason"], case_id
    if "stale_evidence" in expected:
        assert resolution["stale_evidence"] == expected["stale_evidence"], case_id
    if "claim_origin" in expected:
        assert resolution["claim_origin"] == expected["claim_origin"], case_id
    if "evidence_sources" in expected:
        sources = [ev["source"] for ev in resolution["evidence"]]
        assert sources == expected["evidence_sources"], case_id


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


def test_stdlib_only_and_no_network_imports() -> None:
    stdlib_names = sys.stdlib_module_names
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"non-stdlib import {alias.name} in {MODULE_PATH}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"non-stdlib import {node.module} in {MODULE_PATH}"
            assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {node.module}"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    for text_path in (FIXTURE_PATH, SCHEMA_PATH, DOC_PATH, Path(__file__)):
        content = text_path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(content), f"secret-like pattern {pattern.pattern} in {text_path}"

    check_fixture_metadata(FIXTURE)
    assert FIXTURE["fixture_id"] == "platform-compatibility.v1"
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
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"

    claim_defs = SCHEMA["$defs"]["claim"]
    assert tuple(claim_defs["required"]) == REQUIRED_CLAIM_FIELDS
    assert tuple(claim_defs["properties"]["kind"]["enum"]) == CLAIM_KINDS
    assert tuple(claim_defs["properties"]["claim_origin"]["enum"]) == CLAIM_ORIGINS
    assert tuple(claim_defs["properties"]["bound"]["enum"]) == BOUNDS

    res_defs = SCHEMA["$defs"]["resolution"]
    assert res_defs["properties"]["outcome"]["enum"] == [
        "observed_supported",
        "declared_supported",
        "unsupported",
        "unknown",
        "unknown_min_os",
        "contradictory",
    ]
    assert tuple(res_defs["properties"]["claim_origin"]["enum"]) == CLAIM_ORIGINS


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS)


def test_fixture_replay_all_cases_offline_with_state_invariants() -> None:
    positive_count = 0
    negative_count = 0
    refused_count = 0

    for case in CASES:
        case_id = case["case_id"]
        expected = case["expected"]
        if case["kind"] == "positive":
            positive_count += 1
        elif case["kind"] == "negative":
            negative_count += 1
        else:
            raise AssertionError(f"unexpected case kind {case['kind']!r} in {case_id}")

        if expected.get("disposition") == "forbidden_keys":
            refused_count += 1
            store = CompatibilityStore()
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
                with pytest.raises(CompatibilityError) as exc_info:
                    for claim in case["claims"]:
                        store.admit(copy.deepcopy(claim))
            assert exc_info.value.disposition == "forbidden_keys", case_id
            assert "nested.device_count" in exc_info.value.audit_reason, case_id
            assert store.claims == {}, f"{case_id}: refused admission must not mutate store"
            continue

        for claim in case["claims"]:
            _assert_claim_conforms_to_schema(claim)

        store, resolution = _admit_and_resolve_offline(case)
        assert len(store.claims) == 1, case_id
        _assert_case_expected(case, resolution)

    assert positive_count == 1
    assert negative_count == 8
    assert refused_count == 1


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    if expected.get("disposition") == "forbidden_keys":
        store = CompatibilityStore()
        with pytest.raises(CompatibilityError) as exc_info:
            for claim in case["claims"]:
                store.admit(copy.deepcopy(claim))
        assert exc_info.value.disposition == "forbidden_keys"
        assert store.claims == {}
        return

    for claim in case["claims"]:
        _assert_claim_conforms_to_schema(claim)
    _, resolution = _admit_and_resolve_offline(case)
    _assert_case_expected(case, resolution)


# ---------------------------------------------------------------------------
# 3. ST01 boundary, OS variant, stale test, conflict & origin invariants
# ---------------------------------------------------------------------------


def test_minimum_inclusive_and_exclusive_boundary_semantics() -> None:
    # Default bound is inclusive; boundary OS itself and higher versions succeed,
    # while lower versions are unsupported.
    inclusive_store = CompatibilityStore()
    inclusive_store.admit(
        {
            "product": "synthetic-boundary-app",
            "release": "1.0.0",
            "kind": "tested",
            "os": "ubuntu",
            "min_os": "22.04",
            "source": "synthetic-test-harness",
            "claim_origin": "observed",
            "as_of": "2026-06-01T09:00:00Z",
        }
    )
    assert inclusive_store.resolve("synthetic-boundary-app", "1.0.0", "ubuntu", "20.04")["outcome"] == "unsupported"
    assert inclusive_store.resolve("synthetic-boundary-app", "1.0.0", "ubuntu", "22.04")["outcome"] == "observed_supported"
    assert inclusive_store.resolve("synthetic-boundary-app", "1.0.0", "ubuntu", "24.04")["outcome"] == "observed_supported"

    # Exclusive bound rejects the boundary OS itself while accepting strictly higher versions.
    exclusive_store = CompatibilityStore()
    exclusive_store.admit(
        {
            "product": "synthetic-boundary-app",
            "release": "1.0.0",
            "kind": "tested",
            "os": "ubuntu",
            "min_os": "22.04",
            "bound": "exclusive",
            "source": "synthetic-test-harness",
            "claim_origin": "observed",
            "as_of": "2026-06-01T09:00:00Z",
        }
    )
    assert exclusive_store.resolve("synthetic-boundary-app", "1.0.0", "ubuntu", "22.04")["outcome"] == "unsupported"
    assert exclusive_store.resolve("synthetic-boundary-app", "1.0.0", "ubuntu", "22.04.1")["outcome"] == "observed_supported"
    assert exclusive_store.resolve("synthetic-boundary-app", "1.0.0", "ubuntu", "24.04")["outcome"] == "observed_supported"


def test_os_variants_architecture_and_untested_platforms() -> None:
    store = CompatibilityStore()
    store.admit(
        {
            "product": "synthetic-variant-app",
            "release": "2.1.0",
            "kind": "tested",
            "os": "linux",
            "variants": ["ubuntu", "debian"],
            "min_os": "22.04",
            "architecture": "arm64",
            "build": "build-synthetic-42",
            "source": "synthetic-test-harness",
            "claim_origin": "observed",
            "as_of": "2026-06-01T09:00:00Z",
        }
    )

    # Matching variant + matching architecture resolves observed_supported.
    ok_res = store.resolve(
        "synthetic-variant-app", "2.1.0", "debian", "22.04", architecture="arm64"
    )
    assert ok_res["outcome"] == "observed_supported"
    assert ok_res["reason"] == "tested_evidence"

    # Unsupported OS variant stays explicit unknown / untested_platform.
    unsupported_variant = store.resolve(
        "synthetic-variant-app", "2.1.0", "alpine", "3.19", architecture="arm64"
    )
    assert unsupported_variant == {"outcome": "unknown", "reason": "untested_platform", "evidence": []}

    # Mismatched or omitted architecture against an architecture-scoped claim stays untested_platform.
    wrong_arch = store.resolve(
        "synthetic-variant-app", "2.1.0", "ubuntu", "24.04", architecture="x86_64"
    )
    assert wrong_arch == {"outcome": "unknown", "reason": "untested_platform", "evidence": []}
    no_arch = store.resolve("synthetic-variant-app", "2.1.0", "ubuntu", "24.04")
    assert no_arch == {"outcome": "unknown", "reason": "untested_platform", "evidence": []}

    # Product/release with no claims returns explicit no_claims.
    no_claims = store.resolve("synthetic-unknown-app", "9.9.9", "ubuntu", "24.04")
    assert no_claims == {"outcome": "unknown", "reason": "no_claims", "evidence": []}


def test_stale_test_declared_non_promotion_unknown_min_and_conflicts() -> None:
    # Fresh tested claim vs older declared claim is NOT stale.
    fresh_store = CompatibilityStore()
    fresh_store.admit(
        {
            "product": "synthetic-fresh",
            "release": "1.0.0",
            "kind": "declared",
            "os": "ubuntu",
            "min_os": "20.04",
            "source": "synthetic-vendor-docs",
            "claim_origin": "submitted",
            "as_of": "2026-05-01T09:00:00Z",
        }
    )
    fresh_store.admit(
        {
            "product": "synthetic-fresh",
            "release": "1.0.0",
            "kind": "tested",
            "os": "ubuntu",
            "min_os": "22.04",
            "source": "synthetic-test-harness",
            "claim_origin": "observed",
            "as_of": "2026-06-01T09:00:00Z",
        }
    )
    fresh_res = fresh_store.resolve("synthetic-fresh", "1.0.0", "ubuntu", "22.04")
    assert fresh_res["outcome"] == "observed_supported"
    assert fresh_res["stale_evidence"] is False
    assert fresh_res["claim_origin"] == "observed"

    # Declared-only claims across valid origins never promote to observed_supported.
    for origin in CLAIM_ORIGINS:
        decl_store = CompatibilityStore()
        decl_store.admit(
            {
                "product": "synthetic-decl",
                "release": "1.0.0",
                "kind": "declared",
                "os": "windows",
                "min_os": "10",
                "source": "synthetic-vendor-docs",
                "claim_origin": origin,
                "as_of": "2026-06-01T09:00:00Z",
            }
        )
        decl_res = decl_store.resolve("synthetic-decl", "1.0.0", "windows", "11")
        assert decl_res["outcome"] == "declared_supported"
        assert decl_res["reason"] == "declared_only"
        assert decl_res["claim_origin"] == origin

    # Unknown minimum OS (None or empty string) stays explicit unknown_min_os.
    for unknown_val in (None, ""):
        unk_store = CompatibilityStore()
        unk_store.admit(
            {
                "product": "synthetic-unk",
                "release": "1.0.0",
                "kind": "tested",
                "os": "ubuntu",
                "min_os": unknown_val,
                "source": "synthetic-test-harness",
                "claim_origin": "observed",
                "as_of": "2026-06-01T09:00:00Z",
            }
        )
        assert unk_store.resolve("synthetic-unk", "1.0.0", "ubuntu", "24.04")["outcome"] == "unknown_min_os"

    # Conflicting tested claims (including tested vs unknown_min_os) link all sources.
    conflict_store = CompatibilityStore()
    conflict_store.admit(
        {
            "product": "synthetic-conflict",
            "release": "1.0.0",
            "kind": "tested",
            "os": "ubuntu",
            "min_os": "20.04",
            "source": "synthetic-doc-alpha",
            "claim_origin": "observed",
            "as_of": "2026-06-01T09:00:00Z",
        }
    )
    conflict_store.admit(
        {
            "product": "synthetic-conflict",
            "release": "1.0.0",
            "kind": "tested",
            "os": "ubuntu",
            "min_os": None,
            "source": "synthetic-doc-beta",
            "claim_origin": "inferred",
            "as_of": "2026-06-02T09:00:00Z",
        }
    )
    conflict_res = conflict_store.resolve("synthetic-conflict", "1.0.0", "ubuntu", "22.04")
    assert conflict_res["outcome"] == "contradictory"
    assert conflict_res["reason"] == "conflicting_tested_claims"
    assert [ev["source"] for ev in conflict_res["evidence"]] == [
        "synthetic-doc-alpha",
        "synthetic-doc-beta",
    ]
    assert [ev["claim_origin"] for ev in conflict_res["evidence"]] == ["observed", "inferred"]


# ---------------------------------------------------------------------------
# 4. Forbidden-key refusals, claim validation & zero-mutation invariants
# ---------------------------------------------------------------------------


def test_forbidden_keys_and_invalid_claims_refused_without_mutation() -> None:
    def _base_claim() -> dict[str, Any]:
        return {
            "product": "synthetic-valid-app",
            "release": "1.0.0",
            "kind": "tested",
            "os": "ubuntu",
            "min_os": "22.04",
            "source": "synthetic-test-harness",
            "claim_origin": "observed",
            "as_of": "2026-06-01T09:00:00Z",
        }

    # Forbidden tokens detected at top level, nested dict, and nested list elements.
    for token in FORBIDDEN_KEY_TOKENS:
        store = CompatibilityStore()
        top_claim = _base_claim()
        top_claim[f"example_{token}_field"] = "synthetic-placeholder-value"
        with pytest.raises(CompatibilityError) as exc_top:
            store.admit(top_claim)
        assert exc_top.value.disposition == "forbidden_keys"
        assert store.claims == {}

        nested_claim = _base_claim()
        nested_claim["variants"] = ["ubuntu", {f"synthetic_{token}_id": "fake-id"}]
        with pytest.raises(CompatibilityError) as exc_nested:
            store.admit(nested_claim)
        assert exc_nested.value.disposition == "forbidden_keys"
        assert "variants[1]." in exc_nested.value.audit_reason
        assert store.claims == {}

    # Missing required fields are refused cleanly without mutating state.
    for req_field in REQUIRED_CLAIM_FIELDS:
        store = CompatibilityStore()
        bad_claim = _base_claim()
        del bad_claim[req_field]
        with pytest.raises(CompatibilityError) as exc_missing:
            store.admit(bad_claim)
        assert exc_missing.value.disposition == "invalid_claim"
        assert exc_missing.value.audit_reason == f"missing:{req_field}"
        assert store.claims == {}

    # Empty/None required fields (except min_os) are refused.
    for req_field in REQUIRED_CLAIM_FIELDS:
        if req_field == "min_os":
            continue
        for empty_val in ("", None):
            store = CompatibilityStore()
            bad_claim = _base_claim()
            bad_claim[req_field] = empty_val
            with pytest.raises(CompatibilityError) as exc_empty:
                store.admit(bad_claim)
            assert exc_empty.value.disposition == "invalid_claim"
            assert exc_empty.value.audit_reason == f"empty:{req_field}"
            assert store.claims == {}

    # Invalid kind, claim_origin, and bound are refused without mutating state.
    invalid_enum_cases = (
        ({"kind": "inferred"}, "invalid_kind"),
        ({"claim_origin": "guessed"}, "invalid_claim_origin"),
        ({"bound": "open"}, "invalid_bound"),
    )
    for patch, expected_disp in invalid_enum_cases:
        store = CompatibilityStore()
        bad_claim = _base_claim()
        bad_claim.update(patch)
        with pytest.raises(CompatibilityError) as exc_enum:
            store.admit(bad_claim)
        assert exc_enum.value.disposition == expected_disp
        assert store.claims == {}
