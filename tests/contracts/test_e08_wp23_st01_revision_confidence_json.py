"""Offline contract tests for UAD-E08-WP23-T01-ST01 (#623).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/revision-confidence.json`` against
``packages/uad_hardware_revision_confidence/e08_wp23_revision_confidence.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 18 documented ST01/T01 cases (``RC-001-EXACT-BOARD-REVISION-VERIFIED``
  through ``RC-018-DETERMINISTIC-REPLAY``) replayed in order and verified
  against expected outcomes, confidence scores, tiers, rationale, and refusals
- Table-driven verification of exact board revision, two tied provenance
  sources, and unknown stepping (missing, placeholder, and ``-?`` tokens)
- Weak model-only facts (``name_only``, ``alias_only``, ``unresolved_unknown``,
  ``ambiguous_model``) never qualify a revision while high-confidence model
  resolution may leave revision ``unknown_revision``
- Dependent provenance exclusion (``derived_from`` / same ``source_id``),
  in-place source correction resolving ties, scope isolation
  (``board`` / ``stepping`` / ``silicon``), validity window boundaries,
  uncertain provenance withholding, and read-only evaluation
- ``hardware_catalog`` collection boundary, recursive unit-serial/tenant/device
  exclusion, unapproved source-byte refusals, and input shape/enum refusals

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
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "docs" / "planning" / "hardware-catalog").is_dir(), (
    "docs/planning/hardware-catalog marker missing"
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "revision-confidence.json"
)
MODULE_PATH = (
    ROOT / "packages" / "uad_hardware_revision_confidence" / "e08_wp23_revision_confidence.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_hardware_revision_confidence"
    / "tests"
    / "test_e08_wp23_revision_confidence.py"
)
POINTER_README_PATH = (
    ROOT / "packages" / "hardware-matching" / "revision-confidence" / "README.md"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "revision-confidence.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP23-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP23-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "RC-001-EXACT-BOARD-REVISION-VERIFIED",
    "RC-002-EXACT-BOARD-REVISION-UNVERIFIED-SINGLE",
    "RC-003-TWO-TIED-PROVENANCE-SOURCES",
    "RC-004-UNKNOWN-STEPPING-HIGH-MODEL-CONFIDENCE",
    "RC-005-UNKNOWN-STEPPING-UNCERTAIN-TOKEN",
    "RC-006-WEAK-MODEL-ONLY-NAME-NEVER-QUALIFIES",
    "RC-007-WEAK-MODEL-ONLY-ALIAS-NEVER-QUALIFIES",
    "RC-008-DEPENDENT-PROVENANCE-NO-BOOST",
    "RC-009-UNVERIFIED-LICENSE-CAPS-BELOW-VERIFIED",
    "RC-010-SCOPE-ISOLATION-BOARD-VS-STEPPING",
    "RC-011-VALIDITY-WINDOW-EXPIRATION",
    "RC-012-SOURCE-CORRECTION-RESOLVES-TIE",
    "RC-013-UNCERTAIN-PROVENANCE-WITHHOLDS",
    "RC-014-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "RC-015-FORBIDDEN-UNIT-SERIAL-REFUSED",
    "RC-016-WRONG-COLLECTION-REFUSED",
    "RC-017-UNKNOWN-OPERATION-REFUSED",
    "RC-018-DETERMINISTIC-REPLAY",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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

REQUIRED_REVISION_MATCH_KEYS = frozenset(
    {
        "scope",
        "outcome",
        "revision_id",
        "revision_label",
        "confidence",
        "confidence_tier",
        "granularity",
        "verification_state",
        "license_state",
        "qualified",
        "needs_review",
        "auto_merge_allowed",
        "tied_candidates",
        "provenance_sources",
        "contradicting_evidence",
        "thresholds",
        "algorithm_revision",
        "rationale",
    }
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


_RC_MOD = _load_module("uad_e08_wp23_st01_revision_confidence", MODULE_PATH)

ALGORITHM_REVISION: str = _RC_MOD.ALGORITHM_REVISION
COLLECTION: str = _RC_MOD.COLLECTION
CONTRACT_VERSION: str = _RC_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _RC_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _RC_MOD.FORBIDDEN_KEY_SUBSTRINGS
RAW_BYTE_KEYS: frozenset[str] = _RC_MOD.RAW_BYTE_KEYS
THRESHOLDS: dict[str, float] = _RC_MOD.THRESHOLDS
UNKNOWN_REVISION_TOKENS: frozenset[str] = _RC_MOD.UNKNOWN_REVISION_TOKENS
VALID_LICENSE_STATES: tuple[str, ...] = _RC_MOD.VALID_LICENSE_STATES
VALID_MODEL_IDENTIFIER_TYPES: tuple[str, ...] = _RC_MOD.VALID_MODEL_IDENTIFIER_TYPES
VALID_REVISION_IDENTIFIER_TYPES: tuple[str, ...] = _RC_MOD.VALID_REVISION_IDENTIFIER_TYPES
VALID_SCOPES: tuple[str, ...] = _RC_MOD.VALID_SCOPES
VALID_VERIFICATION_STATES: tuple[str, ...] = _RC_MOD.VALID_VERIFICATION_STATES
RevisionConfidenceEngine = _RC_MOD.RevisionConfidenceEngine
find_forbidden_keys = _RC_MOD.find_forbidden_keys
has_unapproved_source_bytes = _RC_MOD.has_unapproved_source_bytes

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _assert_revision_match_shape(rm: dict[str, Any]) -> None:
    """Verify full revision_match contract shape and threshold invariants."""
    assert set(rm.keys()) == REQUIRED_REVISION_MATCH_KEYS
    assert rm["scope"] in VALID_SCOPES
    assert rm["algorithm_revision"] == ALGORITHM_REVISION
    assert rm["thresholds"] == THRESHOLDS
    assert isinstance(rm["confidence"], float)
    assert 0.0 <= rm["confidence"] <= 1.0
    assert rm["verification_state"] in VALID_VERIFICATION_STATES
    assert rm["license_state"] in VALID_LICENSE_STATES
    assert isinstance(rm["qualified"], bool)
    assert isinstance(rm["needs_review"], bool)
    assert isinstance(rm["auto_merge_allowed"], bool)
    assert isinstance(rm["tied_candidates"], list)
    assert isinstance(rm["provenance_sources"], list)
    assert isinstance(rm["contradicting_evidence"], list)
    assert isinstance(rm["rationale"], list) and len(rm["rationale"]) >= 1
    if rm["auto_merge_allowed"]:
        assert rm["qualified"] is True
        assert rm["needs_review"] is False
        assert rm["confidence_tier"] == "verified"
        assert rm["verification_state"] == "verified"
    if not rm["qualified"]:
        assert rm["auto_merge_allowed"] is False


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay all ops in a fixture case on a fresh RevisionConfidenceEngine."""
    engine = RevisionConfidenceEngine()
    results: list[dict[str, Any]] = []
    for op in case["ops"]:
        results.append(engine.apply(copy.deepcopy(op)))
    return results


def _assert_case_results(case: dict[str, Any], results: list[dict[str, Any]]) -> None:
    """Assert every op outcome in a fixture case matches its expected contract."""
    case_id = case["name"]
    ops = case["ops"]
    expects = case["expects"]
    assert len(ops) == len(expects) == len(results), case_id

    evaluated: list[dict[str, Any] | None] = []
    for pos, (op, expect, result) in enumerate(zip(ops, expects, results, strict=True)):
        label = f"{case_id} op[{pos}] ({op.get('operation')})"
        assert result["disposition"] == expect["disposition"], label
        assert result["reason"] == expect.get("reason", "ok"), label

        if result["disposition"] == "refused":
            assert "revision_match" not in result, label
            evaluated.append(None)
            continue

        if "revision_match" not in result:
            evaluated.append(None)
            continue

        mm = result["model_match"]
        rm = result["revision_match"]
        _assert_revision_match_shape(rm)
        assert set(mm.keys()) == {"model_id", "outcome", "granularity", "confidence"}, label

        if "model_outcome" in expect:
            assert mm["outcome"] == expect["model_outcome"], label
        if "model_confidence" in expect:
            assert mm["confidence"] == expect["model_confidence"], label
        if "revision_outcome" in expect:
            assert rm["outcome"] == expect["revision_outcome"], label
        if "revision_id" in expect:
            assert rm["revision_id"] == expect["revision_id"], label
        if "revision_label" in expect:
            assert rm["revision_label"] == expect["revision_label"], label
        if "revision_confidence" in expect:
            assert rm["confidence"] == expect["revision_confidence"], label
        if "confidence_tier" in expect:
            assert rm["confidence_tier"] == expect["confidence_tier"], label
        if "granularity" in expect:
            assert rm["granularity"] == expect["granularity"], label
        if "verification_state" in expect:
            assert rm["verification_state"] == expect["verification_state"], label
        if "license_state" in expect:
            assert rm["license_state"] == expect["license_state"], label
        if "qualified" in expect:
            assert rm["qualified"] is expect["qualified"], label
        if "needs_review" in expect:
            assert rm["needs_review"] is expect["needs_review"], label
        if "auto_merge_allowed" in expect:
            assert rm["auto_merge_allowed"] is expect["auto_merge_allowed"], label
        if "tied_revision_labels" in expect:
            labels = sorted(item["revision_label"] for item in rm["tied_candidates"])
            assert labels == expect["tied_revision_labels"], label
        if "min_contradictions" in expect:
            assert len(rm["contradicting_evidence"]) >= expect["min_contradictions"], label
        if "independent_source_count" in expect:
            ind = [src for src in rm["provenance_sources"] if src["independent"]]
            assert len(ind) == expect["independent_source_count"], label
        if "same_revision_match_as" in expect:
            prev = evaluated[expect["same_revision_match_as"]]
            assert prev is not None, label
            assert rm == prev["revision_match"], label
            assert mm == prev["model_match"], label

        evaluated.append({"model_match": mm, "revision_match": rm})


def _seed_engine(
    *,
    model_id: str = "model-synth-example",
    scope: str = "board",
    revision_label: str = "2.1",
    revision_ident: dict[str, Any] | None = None,
    claims: list[dict[str, Any]] | None = None,
) -> RevisionConfidenceEngine:
    """Create a RevisionConfidenceEngine seeded with synthetic model/revision/claims."""
    engine = RevisionConfidenceEngine()
    res_m = engine.apply(
        {
            "operation": "register_model",
            "target_collection": COLLECTION,
            "model": {
                "model_id": model_id,
                "name": "Synthetic Example Hardware Model",
                "identifiers": [
                    {
                        "type": "pci",
                        "vendor_id": "1022",
                        "device_id": "14d8",
                        "subsystem_vendor": "1022",
                        "subsystem_device": "14d8",
                    }
                ],
            },
        }
    )
    assert res_m["disposition"] == "accepted"

    if revision_ident is None:
        revision_ident = (
            {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard Inc",
                "product": "Example Board",
                "board_revision": revision_label,
            }
            if scope == "board"
            else {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": revision_label,
            }
        )

    res_r = engine.apply(
        {
            "operation": "register_revision",
            "target_collection": COLLECTION,
            "revision": {
                "revision_id": f"rev-synth-{scope}-{revision_label}",
                "model_id": model_id,
                "scope": scope,
                "revision_label": revision_label,
                "identifiers": [revision_ident],
            },
        }
    )
    assert res_r["disposition"] == "accepted"

    for claim in claims or []:
        res_c = engine.apply(
            {
                "operation": "record_provenance",
                "target_collection": COLLECTION,
                "claim": claim,
            }
        )
        assert res_c["disposition"] == "accepted"

    return engine


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        POINTER_README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    assert list(POINTER_README_PATH.parent.glob("*.py")) == []

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_imports_and_zero_secrets() -> None:
    for py_path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline import in {py_path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )

    for text_path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH, Path(__file__)):
        text = text_path.read_text(encoding="utf-8")
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret pattern {rx.pattern} matched in {text_path}"


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-revision-confidence.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    for case in CASES:
        if case["name"] == "RC-014-UNAPPROVED-SOURCE-BYTES-REFUSED":
            assert has_unapproved_source_bytes(case["ops"])
        elif case["name"] == "RC-015-FORBIDDEN-UNIT-SERIAL-REFUSED":
            assert find_forbidden_keys(case["ops"]) == ["tenant_id", "unit_serial"]
        else:
            assert find_forbidden_keys(case["ops"]) == [], case["name"]
            assert not has_unapproved_source_bytes(case["ops"]), case["name"]

    case_ids = [case["name"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case name in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["ops"], list) and len(case["ops"]) >= 1, case["name"]
        assert isinstance(case["expects"], list) and len(case["expects"]) == len(case["ops"]), (
            case["name"]
        )

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "revision-confidence.json" in prompt_text
    assert "revision-confidence.json" in parent_prompt_text
    assert "revision-confidence.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for phrase in (
        "Weak model-only facts never qualify a revision",
        "exact board revision",
        "two tied provenance sources",
        "unknown stepping",
    ):
        assert phrase.lower() in prompt_text.lower(), f"{phrase} missing from {PROMPT_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    first_replay = [_replay_case(c) for c in CASES]
    second_replay = [_replay_case(c) for c in CASES]
    assert first_replay == second_replay


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case(case_id: str) -> None:
    """Replay every planned fixture case against RevisionConfidenceEngine."""
    case = CASES_BY_ID[case_id]
    results = _replay_case(case)
    _assert_case_results(case, results)


# -------------------------------------------------------- ST01 table-driven scenarios


@pytest.mark.parametrize(
    "scenario,scope,claims,obs_rev_ident,expected_outcome,expected_conf,expected_tier,"
    "expected_qualified,expected_needs_review,expected_auto_merge",
    [
        (
            "exact_board_revision_two_verified_sources",
            "board",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:vendor-board-a",
                    "source_claim_id": "claim-board-a",
                    "evidence": "Synthetic vendor datasheet rev 2.1.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
                {
                    "model_id": "model-synth-example",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:vendor-board-b",
                    "source_claim_id": "claim-board-b",
                    "evidence": "Synthetic independent DMI confirmation rev 2.1.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard Inc",
                "product": "Example Board",
                "board_revision": "2.1",
            },
            "resolved",
            1.0,
            "verified",
            True,
            False,
            True,
        ),
        (
            "exact_board_revision_one_verified_source",
            "board",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:vendor-board-a",
                    "source_claim_id": "claim-board-single",
                    "evidence": "Synthetic single verified datasheet rev 2.1.",
                    "verification_state": "verified",
                    "license_state": "proprietary",
                },
            ],
            {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard Inc",
                "product": "Example Board",
                "board_revision": "2.1",
            },
            "resolved",
            0.9,
            "verified",
            True,
            False,
            True,
        ),
        (
            "exact_board_revision_single_unverified_source",
            "board",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:community-note",
                    "source_claim_id": "claim-board-unver",
                    "evidence": "Synthetic unverified board note.",
                    "verification_state": "unverified",
                    "license_state": "unverified",
                },
            ],
            {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard Inc",
                "product": "Example Board",
                "board_revision": "2.1",
            },
            "resolved_unverified",
            0.75,
            "provisional",
            True,
            True,
            False,
        ),
        (
            "exact_board_revision_two_verified_unlicensed_capped",
            "board",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:board-src-1",
                    "source_claim_id": "claim-board-unlic-1",
                    "evidence": "Synthetic verified spec with unverified license.",
                    "verification_state": "verified",
                    "license_state": "unverified",
                },
                {
                    "model_id": "model-synth-example",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:board-src-2",
                    "source_claim_id": "claim-board-unlic-2",
                    "evidence": "Synthetic corroboration with unverified license.",
                    "verification_state": "verified",
                    "license_state": "unverified",
                },
            ],
            {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard Inc",
                "product": "Example Board",
                "board_revision": "2.1",
            },
            "resolved_unverified",
            0.85,
            "provisional",
            True,
            True,
            False,
        ),
        (
            "two_tied_provenance_sources_stepping",
            "stepping",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "stepping",
                    "revision_label": "B0",
                    "source_id": "synthetic:source-alpha",
                    "source_claim_id": "claim-tie-a",
                    "evidence": "Synthetic product database stepping B0.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
                {
                    "model_id": "model-synth-example",
                    "scope": "stepping",
                    "revision_label": "B2",
                    "source_id": "synthetic:source-beta",
                    "source_claim_id": "claim-tie-b",
                    "evidence": "Synthetic vendor errata stepping B2.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "B0",
            },
            "ambiguous_contradiction",
            0.0,
            "conflicted",
            False,
            True,
            False,
        ),
        (
            "unknown_stepping_missing_identifier",
            "stepping",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "claim-unk-missing",
                    "evidence": "Synthetic stepping C0.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            None,
            "unknown_revision",
            0.0,
            "unknown",
            False,
            True,
            False,
        ),
        (
            "unknown_stepping_placeholder_token",
            "stepping",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "claim-unk-tok",
                    "evidence": "Synthetic stepping C0.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "To be filled by O.E.M.",
            },
            "unknown_revision",
            0.0,
            "unknown",
            False,
            True,
            False,
        ),
        (
            "unknown_stepping_question_mark_suffix",
            "stepping",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "claim-unk-q",
                    "evidence": "Synthetic stepping C0.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "C0-?",
            },
            "unknown_revision",
            0.0,
            "unknown",
            False,
            True,
            False,
        ),
        (
            "unknown_stepping_unregistered_identifier",
            "stepping",
            [
                {
                    "model_id": "model-synth-example",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "claim-unk-unreg",
                    "evidence": "Synthetic stepping C0.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "D0",
            },
            "unknown_revision",
            0.0,
            "unknown",
            False,
            True,
            False,
        ),
    ],
)
def test_st01_table_driven_board_tie_and_unknown_stepping(
    scenario: str,
    scope: str,
    claims: list[dict[str, Any]],
    obs_rev_ident: dict[str, Any] | None,
    expected_outcome: str,
    expected_conf: float,
    expected_tier: str,
    expected_qualified: bool,
    expected_needs_review: bool,
    expected_auto_merge: bool,
) -> None:
    engine = _seed_engine(
        scope=scope,
        revision_label=claims[0]["revision_label"],
        claims=claims,
    )
    obs: dict[str, Any] = {
        "observation_id": f"obs-synth-{scenario}",
        "scope": scope,
        "model_identifiers": [
            {
                "type": "pci",
                "vendor_id": "1022",
                "device_id": "14d8",
                "subsystem_vendor": "1022",
                "subsystem_device": "14d8",
            }
        ],
    }
    if obs_rev_ident is not None:
        obs["revision_identifier"] = obs_rev_ident

    res = engine.apply(
        {
            "operation": "evaluate_revision_confidence",
            "target_collection": COLLECTION,
            "observation": obs,
        }
    )
    assert res["disposition"] == "accepted", scenario
    assert res["model_match"]["outcome"] == "resolved", scenario
    assert res["model_match"]["confidence"] == 1.0, scenario
    rm = res["revision_match"]
    _assert_revision_match_shape(rm)
    assert rm["outcome"] == expected_outcome, scenario
    assert rm["confidence"] == expected_conf, scenario
    assert rm["confidence_tier"] == expected_tier, scenario
    assert rm["qualified"] is expected_qualified, scenario
    assert rm["needs_review"] is expected_needs_review, scenario
    assert rm["auto_merge_allowed"] is expected_auto_merge, scenario


# -------------------------------------------------------- domain invariants & edge cases


@pytest.mark.parametrize("token", sorted(UNKNOWN_REVISION_TOKENS - {""}))
def test_all_unknown_revision_placeholder_tokens_stay_unknown(token: str) -> None:
    engine = _seed_engine(
        scope="stepping",
        revision_label="A0",
        revision_ident={
            "type": "silicon_stepping",
            "vendor": "SynthSilicon",
            "part": "S900",
            "stepping": "A0",
        },
        claims=[
            {
                "model_id": "model-synth-example",
                "scope": "stepping",
                "revision_label": "A0",
                "source_id": "synthetic:vendor-sheet",
                "source_claim_id": "claim-tok-1",
                "evidence": "Synthetic stepping A0.",
                "verification_state": "verified",
                "license_state": "open",
            }
        ],
    )
    res = engine.apply(
        {
            "operation": "evaluate_revision_confidence",
            "target_collection": COLLECTION,
            "observation": {
                "observation_id": "obs-synth-token",
                "scope": "stepping",
                "model_identifiers": [
                    {
                        "type": "pci",
                        "vendor_id": "1022",
                        "device_id": "14d8",
                        "subsystem_vendor": "1022",
                        "subsystem_device": "14d8",
                    }
                ],
                "revision_identifier": {
                    "type": "silicon_stepping",
                    "vendor": "SynthSilicon",
                    "part": "S900",
                    "stepping": token,
                },
            },
        }
    )
    assert res["disposition"] == "accepted"
    assert res["model_match"]["outcome"] == "resolved"
    assert res["model_match"]["confidence"] == 1.0
    rm = res["revision_match"]
    assert rm["outcome"] == "unknown_revision"
    assert rm["confidence"] == THRESHOLDS["unknown_cap"] == 0.0
    assert rm["qualified"] is False


def test_weak_model_only_and_ambiguous_models_never_qualify_revision() -> None:
    engine = _seed_engine(
        model_id="model-synth-weak-a",
        scope="board",
        revision_label="2.1",
        claims=[
            {
                "model_id": "model-synth-weak-a",
                "scope": "board",
                "revision_label": "2.1",
                "source_id": "synthetic:vendor-sheet",
                "source_claim_id": "claim-weak-1",
                "evidence": "Synthetic verified board rev 2.1.",
                "verification_state": "verified",
                "license_state": "open",
            }
        ],
    )
    # Register a second model sharing the same PCI identifier to exercise ambiguous_model
    assert (
        engine.apply(
            {
                "operation": "register_model",
                "target_collection": COLLECTION,
                "model": {
                    "model_id": "model-synth-weak-b",
                    "name": "Synthetic Colliding Model",
                    "identifiers": [
                        {
                            "type": "pci",
                            "vendor_id": "1022",
                            "device_id": "14d8",
                            "subsystem_vendor": "1022",
                            "subsystem_device": "14d8",
                        }
                    ],
                },
            }
        )["disposition"]
        == "accepted"
    )

    weak_observations: list[tuple[dict[str, Any], str, float, str]] = [
        (
            {
                "observation_id": "obs-synth-name-only",
                "scope": "board",
                "name": "Synthetic Example Hardware Model",
                "revision_identifier": {
                    "type": "smbios_board_revision",
                    "manufacturer": "SynthBoard Inc",
                    "product": "Example Board",
                    "board_revision": "2.1",
                },
            },
            "weak_model_only",
            0.0,
            "weak_model_only",
        ),
        (
            {
                "observation_id": "obs-synth-alias-only",
                "scope": "board",
                "alias": "Example Board Legacy Alias",
                "claimed_revision_label": "2.1",
            },
            "weak_model_only",
            0.5,
            "weak_model_only",
        ),
        (
            {
                "observation_id": "obs-synth-unresolved",
                "scope": "board",
                "model_identifiers": [{"type": "usb", "vendor_id": "ffff", "product_id": "0001"}],
            },
            "unresolved_unknown",
            0.0,
            "none",
        ),
        (
            {
                "observation_id": "obs-synth-ambig-model",
                "scope": "board",
                "model_identifiers": [
                    {
                        "type": "pci",
                        "vendor_id": "1022",
                        "device_id": "14d8",
                        "subsystem_vendor": "1022",
                        "subsystem_device": "14d8",
                    }
                ],
            },
            "ambiguous_model",
            0.0,
            "none",
        ),
    ]
    for obs, expected_mm_outcome, expected_mm_conf, expected_rm_gran in weak_observations:
        res = engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "target_collection": COLLECTION,
                "observation": obs,
            }
        )
        assert res["disposition"] == "accepted"
        assert res["model_match"]["outcome"] == expected_mm_outcome
        assert res["model_match"]["confidence"] == expected_mm_conf
        rm = res["revision_match"]
        _assert_revision_match_shape(rm)
        assert rm["outcome"] == "disqualified_weak_model"
        assert rm["confidence"] == THRESHOLDS["weak_model_only_cap"] == 0.0
        assert rm["confidence_tier"] == "disqualified"
        assert rm["granularity"] == expected_rm_gran
        assert rm["qualified"] is False
        assert rm["needs_review"] is True
        assert rm["auto_merge_allowed"] is False


def test_dependent_provenance_same_source_and_claim_disagreement() -> None:
    engine = _seed_engine(
        scope="silicon",
        revision_label="B3",
        revision_ident={
            "type": "pci_revision_id",
            "vendor_id": "1022",
            "device_id": "14d8",
            "subsystem_vendor": "1022",
            "subsystem_device": "14d8",
            "revision_id": "b3",
        },
        claims=[
            {
                "model_id": "model-synth-example",
                "scope": "silicon",
                "revision_label": "B3",
                "source_id": "synthetic:primary-errata",
                "source_claim_id": "claim-p1",
                "evidence": "Synthetic primary silicon revision B3.",
                "verification_state": "verified",
                "license_state": "open",
            },
            # Second claim from the SAME source_id must not count as independent
            {
                "model_id": "model-synth-example",
                "scope": "silicon",
                "revision_label": "B3",
                "source_id": "synthetic:primary-errata",
                "source_claim_id": "claim-p2",
                "evidence": "Synthetic follow-up from same primary source.",
                "verification_state": "verified",
                "license_state": "open",
            },
            # Claim citing primary source_id via derived_from must not count as independent
            {
                "model_id": "model-synth-example",
                "scope": "silicon",
                "revision_label": "B3",
                "source_id": "synthetic:secondary-mirror",
                "source_claim_id": "claim-m1",
                "evidence": "Synthetic mirror citing source_id.",
                "verification_state": "verified",
                "license_state": "open",
                "derived_from": ["synthetic:primary-errata"],
            },
        ],
    )
    obs = {
        "observation_id": "obs-synth-dep",
        "scope": "silicon",
        "model_identifiers": [
            {
                "type": "pci",
                "vendor_id": "1022",
                "device_id": "14d8",
                "subsystem_vendor": "1022",
                "subsystem_device": "14d8",
            }
        ],
        "revision_identifier": {
            "type": "pci_revision_id",
            "vendor_id": "1022",
            "device_id": "14d8",
            "subsystem_vendor": "1022",
            "subsystem_device": "14d8",
            "revision_id": "b3",
        },
    }
    res = engine.apply({"operation": "evaluate_revision_confidence", "observation": obs})
    rm = res["revision_match"]
    assert rm["outcome"] == "resolved"
    assert rm["confidence"] == 0.9
    independent = [s for s in rm["provenance_sources"] if s["independent"]]
    assert len(independent) == 1

    # Single claim disagreeing with observed revision label triggers contradiction
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {
                    "model_id": "model-synth-example",
                    "scope": "silicon",
                    "revision_label": "B4",
                    "source_id": "synthetic:dissenting-source",
                    "source_claim_id": "claim-dissent",
                    "evidence": "Synthetic conflicting claim B4.",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            }
        )["disposition"]
        == "accepted"
    )
    conflict_res = engine.apply({"operation": "evaluate_revision_confidence", "observation": obs})
    conflict_rm = conflict_res["revision_match"]
    assert conflict_rm["outcome"] == "ambiguous_contradiction"
    assert conflict_rm["confidence"] == 0.0
    assert conflict_rm["qualified"] is False
    assert conflict_rm["auto_merge_allowed"] is False
    assert [c["revision_label"] for c in conflict_rm["tied_candidates"]] == ["B3", "B4"]


def test_validity_window_mixed_claims_and_read_only_evaluation() -> None:
    engine = _seed_engine(
        scope="silicon",
        revision_label="A0",
        revision_ident={
            "type": "silicon_stepping",
            "vendor": "SynthWin",
            "part": "W1",
            "stepping": "A0",
        },
        claims=[
            {
                "model_id": "model-synth-example",
                "scope": "silicon",
                "revision_label": "A0",
                "source_id": "synthetic:window-src",
                "source_claim_id": "claim-win-1",
                "evidence": "Synthetic valid 2025 claim.",
                "verification_state": "verified",
                "license_state": "open",
                "valid_from": "2025-01-01",
                "valid_until": "2025-12-31",
            }
        ],
    )
    obs_base = {
        "observation_id": "obs-synth-window",
        "scope": "silicon",
        "model_identifiers": [
            {
                "type": "pci",
                "vendor_id": "1022",
                "device_id": "14d8",
                "subsystem_vendor": "1022",
                "subsystem_device": "14d8",
            }
        ],
        "revision_identifier": {
            "type": "silicon_stepping",
            "vendor": "SynthWin",
            "part": "W1",
            "stepping": "A0",
        },
    }

    before_models = copy.deepcopy(engine.models)
    before_revs = copy.deepcopy(engine.revisions)
    before_prov = copy.deepcopy(engine.provenance)

    # Before valid_from -> unknown_revision
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {**obs_base, "now": "2024-12-31"},
            }
        )["revision_match"]["outcome"]
        == "unknown_revision"
    )
    # Inclusive valid_from -> resolved
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {**obs_base, "now": "2025-01-01"},
            }
        )["revision_match"]["outcome"]
        == "resolved"
    )
    # Exclusive valid_until -> unknown_revision
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {**obs_base, "now": "2025-12-31"},
            }
        )["revision_match"]["outcome"]
        == "unknown_revision"
    )
    # Omitted now -> active
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": obs_base,
            }
        )["revision_match"]["outcome"]
        == "resolved"
    )

    assert engine.models == before_models
    assert engine.revisions == before_revs
    assert engine.provenance == before_prov


def test_forbidden_keys_source_bytes_and_collection_refusals() -> None:
    engine = RevisionConfidenceEngine()

    for bad_collection in ("user_data", "software_catalog", "", None, 123):
        res = engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "target_collection": bad_collection,
                "observation": {"observation_id": "obs-synth-col", "scope": "board"},
            }
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_target_collection"

    # Every FORBIDDEN_KEYS entry refused at top-level and nested in model/observation
    for key in sorted(FORBIDDEN_KEYS):
        res_top = engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "target_collection": COLLECTION,
                "observation": {
                    "observation_id": "obs-synth-forbid",
                    "scope": "board",
                    key: "synthetic-placeholder-value",
                },
            }
        )
        assert res_top["disposition"] == "refused", key
        assert res_top["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res_top["forbidden_fields"], key

        res_nested = engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "target_collection": COLLECTION,
                "observation": {
                    "observation_id": "obs-synth-forbid-nested",
                    "scope": "board",
                    "nested": [{"inner": {key: "synthetic-placeholder-nested"}}],
                },
            }
        )
        assert res_nested["disposition"] == "refused", key
        assert res_nested["reason"] == "forbidden_unit_or_tenant_identifier", key

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        custom_key = f"custom_{sub}_tag"
        res_sub = engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "target_collection": COLLECTION,
                "observation": {
                    "observation_id": "obs-synth-forbid-sub",
                    "scope": "board",
                    custom_key: "synthetic-placeholder-sub",
                },
            }
        )
        assert res_sub["disposition"] == "refused", sub
        assert res_sub["reason"] == "forbidden_unit_or_tenant_identifier", sub

    # Structural PCI device_id allowed; non-PCI device_id refused
    assert (
        find_forbidden_keys(
            {
                "type": "pci_revision_id",
                "vendor_id": "8086",
                "device_id": "15f3",
                "revision_id": "03",
            }
        )
        == []
    )
    assert find_forbidden_keys({"observation_id": "obs-1", "device_id": "synth-unit-1"}) == [
        "device_id"
    ]

    # All RAW_BYTE_KEYS and publish_source_bytes refused without source_bytes_approved: true
    for raw_key in sorted(RAW_BYTE_KEYS):
        res_raw = engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "target_collection": COLLECTION,
                "observation": {
                    "observation_id": "obs-synth-raw",
                    "scope": "board",
                    raw_key: "synthetic-placeholder-bytes",
                },
            }
        )
        assert res_raw["disposition"] == "refused", raw_key
        assert res_raw["reason"] == "unapproved_source_bytes", raw_key

    assert has_unapproved_source_bytes({"publish_source_bytes": True}) is True
    assert (
        has_unapproved_source_bytes(
            {"raw_source_bytes": "synthetic-approved", "source_bytes_approved": True}
        )
        is False
    )


def test_all_shape_and_enum_validation_refusals() -> None:
    engine = RevisionConfidenceEngine()

    assert engine.apply(["not", "a", "dict"])["reason"] == "invalid_operation_shape"  # type: ignore[arg-type]
    assert engine.apply({"operation": "promote_all"})["reason"] == "unknown_operation"

    # register_model refusals
    for bad_op in (
        {"operation": "register_model", "model": "bad"},
        {"operation": "register_model", "model": {"model_id": "", "name": "Synth"}},
        {"operation": "register_model", "model": {"model_id": "m1", "name": "  "}},
        {
            "operation": "register_model",
            "model": {"model_id": "m1", "name": "Synth", "identifiers": "bad"},
        },
    ):
        assert engine.apply(bad_op)["reason"] == "invalid_model_shape"

    for bad_ident in (
        "bad",
        {"type": "unknown_type"},
        {"type": "pci", "vendor_id": "1022"},
        {"type": "pci", "vendor_id": "1022", "device_id": "14d8", "subsystem_vendor": "1022"},
        {"type": "usb", "vendor_id": "1234"},
        {"type": "smbios_product", "manufacturer": "Synth"},
    ):
        res = engine.apply(
            {
                "operation": "register_model",
                "model": {"model_id": "m1", "name": "Synth", "identifiers": [bad_ident]},
            }
        )
        assert res["reason"] == "invalid_identifier_shape", bad_ident

    assert (
        engine.apply(
            {
                "operation": "register_model",
                "model": {
                    "model_id": "m1",
                    "name": "Synth",
                    "identifiers": [{"type": "usb", "vendor_id": "1234", "product_id": "abcd"}],
                },
            }
        )["disposition"]
        == "accepted"
    )
    assert (
        engine.apply(
            {
                "operation": "register_model",
                "model": {"model_id": "m1", "name": "Synth"},
            }
        )["reason"]
        == "duplicate_model"
    )

    # register_revision refusals
    assert (
        engine.apply({"operation": "register_revision", "revision": "bad"})["reason"]
        == "invalid_revision_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "register_revision",
                "revision": {"revision_id": "r1", "model_id": "m1", "scope": "board"},
            }
        )["reason"]
        == "invalid_revision_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "register_revision",
                "revision": {
                    "revision_id": "r1",
                    "model_id": "m1",
                    "scope": "firmware",
                    "revision_label": "1.0",
                },
            }
        )["reason"]
        == "invalid_scope"
    )
    assert (
        engine.apply(
            {
                "operation": "register_revision",
                "revision": {
                    "revision_id": "r1",
                    "model_id": "missing-model",
                    "scope": "board",
                    "revision_label": "1.0",
                },
            }
        )["reason"]
        == "unknown_model"
    )
    for bad_rev_ident in (
        {"type": "smbios_board_revision", "manufacturer": "Synth", "product": "P1"},
        {"type": "pci_revision_id", "vendor_id": "8086", "device_id": "15f3"},
        {"type": "cpuid_stepping", "vendor": "Synth", "family": "06", "model": "97"},
        {"type": "silicon_stepping", "vendor": "Synth", "part": "P1"},
        {"type": "unsupported_rev_id"},
    ):
        res = engine.apply(
            {
                "operation": "register_revision",
                "revision": {
                    "revision_id": "r1",
                    "model_id": "m1",
                    "scope": "board",
                    "revision_label": "1.0",
                    "identifiers": [bad_rev_ident],
                },
            }
        )
        assert res["reason"] == "invalid_identifier_shape", bad_rev_ident

    assert (
        engine.apply(
            {
                "operation": "register_revision",
                "revision": {
                    "revision_id": "r1",
                    "model_id": "m1",
                    "scope": "board",
                    "revision_label": "1.0",
                    "identifiers": [],
                },
            }
        )["disposition"]
        == "accepted"
    )
    assert (
        engine.apply(
            {
                "operation": "register_revision",
                "revision": {
                    "revision_id": "r1",
                    "model_id": "m1",
                    "scope": "board",
                    "revision_label": "1.0",
                },
            }
        )["reason"]
        == "duplicate_revision"
    )

    # record_provenance refusals
    base_claim = {
        "model_id": "m1",
        "scope": "board",
        "revision_label": "1.0",
        "source_id": "synthetic:src",
        "source_claim_id": "c1",
        "evidence": "Synthetic evidence.",
    }
    assert (
        engine.apply({"operation": "record_provenance", "claim": "bad"})["reason"]
        == "invalid_claim_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "evidence": ""},
            }
        )["reason"]
        == "invalid_claim_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "uncertain": "yes"},
            }
        )["reason"]
        == "invalid_claim_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "derived_from": [""]},
            }
        )["reason"]
        == "invalid_claim_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "valid_from": 20250101},
            }
        )["reason"]
        == "invalid_claim_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "scope": "bios"},
            }
        )["reason"]
        == "invalid_scope"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "model_id": "missing-model"},
            }
        )["reason"]
        == "unknown_model"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "verification_state": "gold"},
            }
        )["reason"]
        == "invalid_verification_state"
    )
    assert (
        engine.apply(
            {
                "operation": "record_provenance",
                "claim": {**base_claim, "license_state": "wtfpl"},
            }
        )["reason"]
        == "invalid_license_state"
    )

    # evaluate_revision_confidence refusals
    assert (
        engine.apply({"operation": "evaluate_revision_confidence", "observation": "bad"})[
            "reason"
        ]
        == "invalid_observation_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {"observation_id": "", "scope": "board"},
            }
        )["reason"]
        == "invalid_observation_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {
                    "observation_id": "o1",
                    "scope": "board",
                    "model_identifiers": "bad",
                },
            }
        )["reason"]
        == "invalid_observation_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {"observation_id": "o1", "scope": "board", "now": 12345},
            }
        )["reason"]
        == "invalid_observation_shape"
    )
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {"observation_id": "o1", "scope": "rack"},
            }
        )["reason"]
        == "invalid_scope"
    )
    assert (
        engine.apply(
            {
                "operation": "evaluate_revision_confidence",
                "observation": {
                    "observation_id": "o1",
                    "scope": "board",
                    "revision_identifier": "bad",
                },
            }
        )["reason"]
        == "invalid_identifier_shape"
    )
