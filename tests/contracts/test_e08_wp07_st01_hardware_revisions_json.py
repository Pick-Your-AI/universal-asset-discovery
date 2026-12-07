"""Offline contract tests for UAD-E08-WP07-T01-ST01 (#564).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/hardware-revisions.json`` against the
hardware revision catalog module
(``schemas/hardware-catalog/hardware-revisions/hardware_revisions.py``) and
verifies every positive, negative/refusal, and boundary invariant:

- All 7 documented cases (``hr-01-two-steppings``, ``hr-02-unknown-suffix``,
  ``hr-03-board-versus-silicon``, ``hr-04-source-correction``,
  ``hr-05-validity-window``, ``hr-06-unknown-revision-model-facts``, and
  ``hr-07-forbidden-unit-serial``) replay deterministically with exact expected
  outcomes and refusals.
- No default revision is inferred from the first observed unit (insertion order
  never changes ``revisions()`` or ``consensus_revision()``).
- Parallel revision claims and conflicting sources survive side by side while
  withholding consensus; ``uncertain: true`` blocks consensus.
- Scopes (``board``, ``stepping``, ``silicon``) maintain independent consensus.
- Source corrections replace only the matching ``(source, source_claim_id)``
  claim in place without disturbing parallel claims.
- Validity windows (``valid_from <= at < valid_until``) and ``at=None`` filter
  claims accurately.
- Forbidden key substrings (unit serials, users, tenants, devices, owners,
  accounts, hostnames, MAC/IP addresses, emails) and malformed documents or
  claims fail closed.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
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

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-revisions.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "hardware-revisions" / "hardware_revisions.py"
)
SCHEMA_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "hardware-revisions"
    / "hardware-revisions.schema.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "hardware-revisions"
    / "test_hardware_revisions.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-revisions.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP07-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "hr-01-two-steppings",
    "hr-02-unknown-suffix",
    "hr-03-board-versus-silicon",
    "hr-04-source-correction",
    "hr-05-validity-window",
    "hr-06-unknown-revision-model-facts",
    "hr-07-forbidden-unit-serial",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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


_HR_MOD = _load_module("uad_e08_wp07_t01_hardware_revisions", MODULE_PATH)

CONTRACT_VERSION_STR: str = _HR_MOD.CONTRACT_VERSION_STR
SCOPES: tuple[str, ...] = _HR_MOD.SCOPES
VERIFICATION_STATES: tuple[str, ...] = _HR_MOD.VERIFICATION_STATES
LICENSE_STATES: tuple[str, ...] = _HR_MOD.LICENSE_STATES
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _HR_MOD.FORBIDDEN_KEY_SUBSTRINGS
HardwareRevisionLedger = _HR_MOD.HardwareRevisionLedger
RevisionClaim = _HR_MOD.RevisionClaim
RevisionError = _HR_MOD.RevisionError
find_forbidden_keys = _HR_MOD.find_forbidden_keys
load_document = _HR_MOD.load_document
validate_claim_dict = _HR_MOD.validate_claim_dict
validate_document = _HR_MOD.validate_document

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: "
        f"{sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _replay_case_into_ledger(case: dict[str, Any]) -> Any:
    ledger = HardwareRevisionLedger()
    for claim in case["revision_claims"]:
        ledger.add_claim(case["product_model"], copy.deepcopy(claim))
    if "correction" in case:
        ledger.add_claim(case["product_model"], copy.deepcopy(case["correction"]))
    return ledger


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert "synthetic" in FIXTURE_DATA["description"].lower()

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["product_model"], str) and case["product_model"]
        assert isinstance(case["revision_claims"], list)
        assert isinstance(case["expected"], dict) and case["expected"]

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {"schema_version", "product_model", "revision_claims"}
    assert schema["properties"]["schema_version"]["const"] == CONTRACT_VERSION_STR
    claim_schema = schema["properties"]["revision_claims"]["items"]
    assert claim_schema["additionalProperties"] is False
    assert tuple(claim_schema["properties"]["scope"]["enum"]) == SCOPES
    assert (
        tuple(claim_schema["properties"]["verification_state"]["enum"])
        == VERIFICATION_STATES
    )
    assert tuple(claim_schema["properties"]["license_state"]["enum"]) == LICENSE_STATES
    assert find_forbidden_keys(schema) == []

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "hardware-revisions.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "hardware-revisions.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    assert PARENT_TEST_PATH.is_file()


def test_offline_stdlib_only_no_secrets_and_fixture_digest() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))
    for path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        DOC_PATH,
        PROMPT_PATH,
        MODULE_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"

    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert re.fullmatch(r"[0-9a-f]{64}", digest_1)


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_passes(case: dict[str, Any]) -> None:
    expected = case["expected"]
    model = case["product_model"]

    if "error" in expected:
        assert find_forbidden_keys(case["revision_claims"]) != []
        with pytest.raises(RevisionError, match=re.escape(expected["error"])):
            _replay_case_into_ledger(case)
        return

    assert find_forbidden_keys(case) == []
    ledger = _replay_case_into_ledger(case)

    if "revisions_stepping" in expected:
        assert ledger.revisions(model, "stepping") == tuple(expected["revisions_stepping"])
    if "consensus_stepping" in expected:
        assert ledger.consensus_revision(model, "stepping") == expected["consensus_stepping"]
    if "revisions_board" in expected:
        assert ledger.revisions(model, "board") == tuple(expected["revisions_board"])
    if "consensus_board" in expected:
        assert ledger.consensus_revision(model, "board") == expected["consensus_board"]
    if "revisions_silicon" in expected:
        assert ledger.revisions(model, "silicon") == tuple(expected["revisions_silicon"])
    if "consensus_silicon" in expected:
        assert ledger.consensus_revision(model, "silicon") == expected["consensus_silicon"]
    if "revisions_any" in expected:
        assert ledger.revisions(model) == tuple(expected["revisions_any"])
    if "claim_count" in expected:
        assert len(ledger.claims(model)) == expected["claim_count"]
    if "revisions_inside_window" in expected:
        assert ledger.revisions(model, "silicon", at="2025-06-01") == tuple(
            expected["revisions_inside_window"]
        )
        assert (
            ledger.consensus_revision(model, "silicon", at="2025-06-01")
            == expected["consensus_inside_window"]
        )
    if "revisions_outside_window" in expected:
        assert ledger.revisions(model, "silicon", at="2026-06-01") == tuple(
            expected["revisions_outside_window"]
        )
        assert (
            ledger.consensus_revision(model, "silicon", at="2026-06-01")
            == expected["consensus_outside_window"]
        )
    if expected.get("document_has_model"):
        doc = ledger.to_document(model)
        assert doc["product_model"] == model
        assert validate_document(doc) == []


def test_hr01_two_steppings_order_independence_and_no_default_inferred() -> None:
    case = CASES_BY_ID["hr-01-two-steppings"]
    model = case["product_model"]

    forward = _replay_case_into_ledger(case)
    reversed_case = copy.deepcopy(case)
    reversed_case["revision_claims"].reverse()
    backward = _replay_case_into_ledger(reversed_case)

    assert forward.revisions(model, "stepping") == ("B0", "B2")
    assert backward.revisions(model, "stepping") == ("B0", "B2")
    assert forward.consensus_revision(model, "stepping") is None
    assert backward.consensus_revision(model, "stepping") is None
    assert len(forward.claims(model)) == 2
    assert {c.source for c in forward.claims(model)} == {
        "synthetic-product-database",
        "synthetic-vendor-sheet",
    }
    assert all(c.verification_state == "unverified" for c in forward.claims(model))
    assert all(c.license_state == "unverified" for c in forward.claims(model))


def test_hr02_unknown_suffix_uncertain_blocks_consensus_even_with_agreement() -> None:
    case = CASES_BY_ID["hr-02-unknown-suffix"]
    model = case["product_model"]
    ledger = _replay_case_into_ledger(case)

    assert ledger.revisions(model, "board") == ("A0-?",)
    assert ledger.consensus_revision(model, "board") is None

    # Adding a second non-uncertain source claiming the same revision still
    # withholds consensus while the uncertain claim remains in-window.
    ledger.add_claim(
        model,
        {
            "revision": "A0-?",
            "source": "synthetic-secondary-board-sheet",
            "source_claim_id": "sbs-4090-2",
            "scope": "board",
            "evidence": "Synthetic corroborating claim for tests.",
            "uncertain": False,
        },
    )
    assert ledger.revisions(model, "board") == ("A0-?",)
    assert ledger.consensus_revision(model, "board") is None


def test_hr03_board_versus_silicon_independent_scopes_and_cross_scope_isolation() -> None:
    case = CASES_BY_ID["hr-03-board-versus-silicon"]
    model = case["product_model"]
    ledger = _replay_case_into_ledger(case)

    assert ledger.revisions(model) == ("1.0", "C0")
    assert ledger.revisions(model, "stepping") == ()
    assert ledger.consensus_revision(model, "stepping") is None
    assert ledger.consensus_revision(model, "board") == "1.0"
    assert ledger.consensus_revision(model, "silicon") == "C0"

    # A conflicting board claim blocks board consensus without disturbing silicon.
    ledger.add_claim(
        model,
        {
            "revision": "2.0",
            "source": "synthetic-board-errata",
            "source_claim_id": "err-m3-3",
            "scope": "board",
            "evidence": "Synthetic conflicting board revision for tests.",
        },
    )
    assert ledger.revisions(model, "board") == ("1.0", "2.0")
    assert ledger.consensus_revision(model, "board") is None
    assert ledger.consensus_revision(model, "silicon") == "C0"


def test_hr04_source_correction_replaces_only_matching_claim_and_preserves_peers() -> None:
    case = CASES_BY_ID["hr-04-source-correction"]
    model = case["product_model"]

    ledger = HardwareRevisionLedger()
    ledger.add_claim(model, copy.deepcopy(case["revision_claims"][0]))
    assert ledger.revisions(model, "stepping") == ("S",)
    assert ledger.consensus_revision(model, "stepping") == "S"

    # Add an independent parallel claim from another source before correcting.
    ledger.add_claim(
        model,
        {
            "revision": "R",
            "source": "synthetic-independent-audit",
            "source_claim_id": "audit-14900k-1",
            "scope": "stepping",
            "evidence": "Synthetic parallel stepping claim for tests.",
        },
    )
    assert ledger.revisions(model, "stepping") == ("R", "S")
    assert ledger.consensus_revision(model, "stepping") is None

    ledger.add_claim(model, copy.deepcopy(case["correction"]))
    claims = ledger.claims(model)
    assert len(claims) == 2
    by_source = {(c.source, c.source_claim_id): c.revision for c in claims}
    assert by_source[("synthetic-cpu-info", "cpu-14900k-1")] == "T"
    assert by_source[("synthetic-independent-audit", "audit-14900k-1")] == "R"
    assert ledger.revisions(model, "stepping") == ("R", "T")
    assert ledger.consensus_revision(model, "stepping") is None


def test_hr05_validity_window_half_open_boundaries() -> None:
    case = CASES_BY_ID["hr-05-validity-window"]
    model = case["product_model"]
    ledger = _replay_case_into_ledger(case)

    # Half-open interval: [valid_from, valid_until)
    assert ledger.revisions(model, "silicon", at=None) == ("A0",)
    assert ledger.consensus_revision(model, "silicon", at=None) == "A0"

    assert ledger.revisions(model, "silicon", at="2024-12-31") == ()
    assert ledger.consensus_revision(model, "silicon", at="2024-12-31") is None

    assert ledger.revisions(model, "silicon", at="2025-01-01") == ("A0",)
    assert ledger.consensus_revision(model, "silicon", at="2025-01-01") == "A0"

    assert ledger.revisions(model, "silicon", at="2025-06-01") == ("A0",)
    assert ledger.consensus_revision(model, "silicon", at="2025-06-01") == "A0"

    assert ledger.revisions(model, "silicon", at="2025-12-31") == ()
    assert ledger.consensus_revision(model, "silicon", at="2025-12-31") is None


def test_hr06_and_positive_cases_round_trip_and_documents_sorted() -> None:
    ledger = HardwareRevisionLedger()
    expected_models: list[str] = []
    for case in CASES:
        if "error" in case["expected"]:
            continue
        model = case["product_model"]
        expected_models.append(model)
        single = _replay_case_into_ledger(case)
        doc = single.to_document(model)
        assert validate_document(doc) == [], case["case_id"]
        reloaded = load_document(copy.deepcopy(doc))
        assert reloaded.to_document(model) == doc, case["case_id"]

        for claim in case["revision_claims"]:
            ledger.add_claim(model, copy.deepcopy(claim))
        if "correction" in case:
            ledger.add_claim(model, copy.deepcopy(case["correction"]))

    # Empty-claims model (hr-06) has no entries in ledger._models unless
    # claims were added; verify single-model document explicitly.
    hr06_doc = _replay_case_into_ledger(
        CASES_BY_ID["hr-06-unknown-revision-model-facts"]
    ).to_document("samsung-990-pro-2tb")
    assert hr06_doc == {
        "schema_version": "1.0.0",
        "product_model": "samsung-990-pro-2tb",
        "revision_claims": [],
    }
    assert load_document(hr06_doc).to_document("samsung-990-pro-2tb") == hr06_doc

    docs = ledger.documents()
    assert list(docs.keys()) == sorted(docs.keys())
    assert set(docs.keys()) == set(expected_models) - {"samsung-990-pro-2tb"}


def test_hr07_and_all_forbidden_key_substrings_are_refused() -> None:
    hr07 = CASES_BY_ID["hr-07-forbidden-unit-serial"]
    bad_doc = {
        "schema_version": "1.0.0",
        "product_model": hr07["product_model"],
        "revision_claims": copy.deepcopy(hr07["revision_claims"]),
    }
    doc_problems = validate_document(bad_doc)
    assert any("forbidden keys: unit_serial" in msg for msg in doc_problems)
    with pytest.raises(RevisionError, match="forbidden keys"):
        load_document(bad_doc)

    ledger = HardwareRevisionLedger()
    for token in FORBIDDEN_KEY_SUBSTRINGS:
        bad_key = f"synthetic_{token}_ref"
        claim = {
            "revision": "A0",
            "source": "synthetic-source",
            "source_claim_id": f"synth-{token}-1",
            "scope": "board",
            "evidence": "Synthetic forbidden-key refusal test.",
            bad_key: "synthetic-placeholder-value",
        }
        assert bad_key in find_forbidden_keys(claim)
        assert any("forbidden keys" in msg for msg in validate_claim_dict(claim))
        with pytest.raises(RevisionError, match="forbidden keys"):
            ledger.add_claim("synthetic-model-alpha", claim)


def test_malformed_claims_and_documents_fail_closed() -> None:
    ledger = HardwareRevisionLedger()
    base_claim = {
        "revision": "A0",
        "source": "synthetic-source",
        "source_claim_id": "synth-valid-1",
        "scope": "board",
        "evidence": "Synthetic baseline claim for tests.",
    }
    added = ledger.add_claim(
        "synthetic-model-beta",
        RevisionClaim(**base_claim),
    )
    assert isinstance(added, RevisionClaim)

    assert validate_document("not-a-dict") == ["document must be an object"]
    assert validate_claim_dict(["not-a-dict"]) == ["revision claim must be an object"]

    # Unknown top-level document field
    doc = ledger.to_document("synthetic-model-beta")
    doc_extra = {**doc, "extra_field": "unexpected"}
    assert any("unknown document fields" in msg for msg in validate_document(doc_extra))

    # Wrong schema_version, empty product_model, non-list revision_claims
    assert any(
        "schema_version" in msg
        for msg in validate_document({**doc, "schema_version": "2.0.0"})
    )
    assert any(
        "product_model" in msg
        for msg in validate_document({**doc, "product_model": ""})
    )
    assert any(
        "revision_claims must be an array" in msg
        for msg in validate_document({**doc, "revision_claims": {}})
    )

    # Duplicate (source, source_claim_id) in a single document is rejected
    dup_doc = {
        **doc,
        "revision_claims": [copy.deepcopy(base_claim), copy.deepcopy(base_claim)],
    }
    assert any("duplicate source claim id" in msg for msg in validate_document(dup_doc))
    with pytest.raises(RevisionError, match="duplicate source claim id"):
        load_document(dup_doc)

    # Invalid claim fields
    for required_field in ("revision", "source", "source_claim_id", "scope", "evidence"):
        bad = {**base_claim, required_field: ""}
        with pytest.raises(RevisionError, match=required_field):
            ledger.add_claim("synthetic-model-beta", bad)

    for bad_enum in (
        {"scope": "package"},
        {"verification_state": "approved"},
        {"license_state": "gpl-v3"},
    ):
        with pytest.raises(RevisionError):
            ledger.add_claim("synthetic-model-beta", {**base_claim, **bad_enum})

    for date_field in ("observed_at", "valid_from", "valid_until"):
        with pytest.raises(RevisionError, match=f"{date_field} must be a string or null"):
            ledger.add_claim("synthetic-model-beta", {**base_claim, date_field: 12345})

    with pytest.raises(RevisionError, match="uncertain must be boolean"):
        ledger.add_claim("synthetic-model-beta", {**base_claim, "uncertain": 1})

    with pytest.raises(RevisionError, match="unknown claim fields"):
        ledger.add_claim("synthetic-model-beta", {**base_claim, "extra": "nope"})

    with pytest.raises(RevisionError, match="product_model must be"):
        ledger.add_claim("", base_claim)

    with pytest.raises(RevisionError, match="claim must be"):
        ledger.add_claim("synthetic-model-beta", 42)


def test_negative_controls_catch_weakened_invariants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control 1: if uncertain were ignored, hr-02 would falsely yield consensus "A0-?".
    hr02 = copy.deepcopy(CASES_BY_ID["hr-02-unknown-suffix"])
    hr02["revision_claims"][0]["uncertain"] = False
    assert _replay_case_into_ledger(hr02).consensus_revision(
        hr02["product_model"], "board"
    ) == "A0-?"

    # Control 2: if find_forbidden_keys returned empty, hr-07 would fail with
    # unknown claim fields instead of forbidden keys (or succeed if bypassed).
    hr07 = copy.deepcopy(CASES_BY_ID["hr-07-forbidden-unit-serial"])
    with monkeypatch.context() as mp:
        mp.setattr(_HR_MOD, "find_forbidden_keys", lambda _payload: [])
        problems = validate_claim_dict(hr07["revision_claims"][0])
        assert not any("forbidden keys" in msg for msg in problems)
