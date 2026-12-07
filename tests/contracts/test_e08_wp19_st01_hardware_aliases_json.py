"""Offline contract tests for UAD-E08-WP19-T01-ST01 (#619).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/hardware-aliases.json`` against
``schemas/hardware-catalog/hardware-aliases/hardware_aliases.py`` and verifies
positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, offline stdlib-only imports, zero secrets, schema conformance, and
  deterministic SHA-256 fixture digest
- All 10 documented ST01/T01 cases (``ALIAS-001-REGISTER-PRESERVES-RAW-AND-NORMALIZED``
  through ``ALIAS-010-DUPLICATE-ALIAS-ID-REFUSED``) covering raw/normalized
  separation, whitespace collapsing, punctuation distinction, same-name
  collisions across OEMs, documented-identifier non-override, expired alias
  exclusion, case-sensitive part codes, forbidden unit/tenant key refusal, and
  duplicate ``alias_id`` refusal
- Unicode NFC normalization, tab/newline whitespace collapse, punctuation and
  case sensitivity, validity boundary (``now >= effective_until``), mixed
  active/expired candidates, and recursive forbidden-key exclusion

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
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-aliases.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "hardware-aliases" / "hardware_aliases.py"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "hardware-aliases" / "hardware-aliases.schema.json"
)
PARENT_TEST_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "hardware-aliases" / "test_hardware_aliases.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-aliases.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP19-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "ALIAS-001-REGISTER-PRESERVES-RAW-AND-NORMALIZED",
    "ALIAS-002-WHITESPACE-COLLAPSES-ON-LOOKUP",
    "ALIAS-003-PUNCTUATION-IS-DISTINCT",
    "ALIAS-004-SAME-NAME-ACROSS-OEMS-SHOWS-MULTIPLE-CANDIDATES",
    "ALIAS-005-NO-SILENT-OVERRIDE-OF-DOCUMENTED-IDENTIFIER",
    "ALIAS-006-EXPIRED-ALIAS-EXCLUDED-FROM-RESOLUTION",
    "ALIAS-007-CASE-SENSITIVE-PART-CODE",
    "ALIAS-008-FORBIDDEN-UNIT-KEYS-REFUSED",
    "ALIAS-009-TENANT-KEY-REFUSED",
    "ALIAS-010-DUPLICATE-ALIAS-ID-REFUSED",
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


_ALIAS_MOD = _load_module("uad_e08_wp19_st01_hardware_aliases", MODULE_PATH)
_PMC_MOD = sys.modules["product_model_catalog"]

REQUIRED_KEYS: tuple[str, ...] = _ALIAS_MOD.REQUIRED_KEYS
VALID_ALIAS_TYPES: set[str] = set(_ALIAS_MOD.VALID_ALIAS_TYPES)
VALID_CURATION_STATUSES: frozenset[str] = _ALIAS_MOD.VALID_CURATION_STATUSES
VALID_TARGET_ENTITY_TYPES: frozenset[str] = _ALIAS_MOD.VALID_TARGET_ENTITY_TYPES
VALID_VERIFICATION_STATES: frozenset[str] = _ALIAS_MOD.VALID_VERIFICATION_STATES
VALID_LOCALE_RE = re.compile(_ALIAS_MOD.VALID_LOCALE_RE)
FORBIDDEN_KEYS: set[str] = set(_PMC_MOD.FORBIDDEN_KEYS)
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _PMC_MOD.FORBIDDEN_KEY_SUBSTRINGS
AliasRecord = _ALIAS_MOD.AliasRecord
AliasStore = _ALIAS_MOD.AliasStore
check_fixture_metadata = _ALIAS_MOD.check_fixture_metadata
normalize_form = _ALIAS_MOD.normalize_form

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _base_alias(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "alias_id": "alias-synthetic-example-01",
        "raw_form": "Synth GTX 7600 Example",
        "normalized_form": "Synth GTX 7600 Example",
        "locale": "en-US",
        "source": {
            "source_id": "synthetic:example-oem-sheet",
            "recorded_at": "2026-01-15T00:00:00Z",
        },
        "validity": {
            "effective_from": "2026-01-15T00:00:00Z",
            "effective_until": None,
        },
        "target": {
            "entity_type": "model",
            "target_id": "model-synthetic-example-01",
        },
        "alias_type": "oem",
        "curation_status": "curated",
        "verification_state": "verified",
    }
    payload.update(overrides)
    return payload


def _seeded_store() -> Any:
    store = AliasStore(documented_identifiers=copy.deepcopy(FIXTURE["documented_identifiers"]))
    for alias in FIXTURE["aliases"]:
        res = store.register(copy.deepcopy(alias))
        assert res.disposition == "accepted", (alias["alias_id"], res.reason)
        assert res.reason == "ok", alias["alias_id"]
        assert res.alias_id == alias["alias_id"]
    return store


def _assert_schema_record_conformance(record: dict[str, Any]) -> None:
    assert set(record.keys()) == set(REQUIRED_KEYS)
    assert isinstance(record["alias_id"], str) and record["alias_id"]
    assert isinstance(record["raw_form"], str) and record["raw_form"]
    assert isinstance(record["normalized_form"], str) and record["normalized_form"]
    assert isinstance(record["locale"], str) and VALID_LOCALE_RE.fullmatch(record["locale"])
    assert set(record["source"].keys()) >= {"source_id", "recorded_at"}
    assert record["source"]["source_id"] and record["source"]["recorded_at"]
    assert "effective_from" in record["validity"] and record["validity"]["effective_from"]
    assert set(record["target"].keys()) >= {"entity_type", "target_id"}
    assert record["target"]["entity_type"] in VALID_TARGET_ENTITY_TYPES
    assert record["target"]["target_id"]
    assert record["alias_type"] in VALID_ALIAS_TYPES
    assert record["curation_status"] in VALID_CURATION_STATUSES
    assert record["verification_state"] in VALID_VERIFICATION_STATES


def _execute_case(store: Any, case: dict[str, Any]) -> tuple[str, Any]:
    payload = copy.deepcopy(case["input"])
    if "alias_id" in payload:
        before_count = len(store.records())
        result = store.register(payload)
        return "register", (result, before_count)
    lookup = store.lookup(payload["form"], now=payload.get("now", ""))
    return "lookup", lookup


def _assert_case_outcome(
    store: Any, case: dict[str, Any], op_kind: str, outcome: Any
) -> None:
    case_id = case["case_id"]
    expected = case["expected"]

    if op_kind == "register":
        result, before_count = outcome
        assert result.disposition == expected["disposition"], case_id
        assert result.reason == expected["reason"], case_id
        if expected["disposition"] == "accepted":
            assert result.alias_id == case["input"]["alias_id"], case_id
            assert len(store.records()) == before_count + 1, case_id
            stored = next(r for r in store.records() if r.alias_id == case["input"]["alias_id"])
            assert stored.raw_form == expected["raw_preserved"], case_id
            assert stored.normalized_form == expected["normalized_stored"], case_id
            _assert_schema_record_conformance(stored.to_dict())
        else:
            assert result.alias_id is None, case_id
            assert len(store.records()) == before_count, case_id
            if expected["reason"] != "duplicate_or_missing_alias_id":
                assert all(
                    r.alias_id != case["input"]["alias_id"] for r in store.records()
                ), case_id
        return

    lookup = outcome
    assert lookup.disposition == expected["disposition"], case_id
    assert lookup.reason == expected["reason"], case_id
    assert len(lookup.candidates) == expected["candidate_count"], case_id
    assert lookup.ambiguous is (expected["candidate_count"] > 1), case_id
    if "targets" in expected:
        assert {r.target_id for r in lookup.candidates} == set(expected["targets"]), case_id
    if "expired_count" in expected:
        assert len(lookup.expired) == expected["expired_count"], case_id


def _replay_all_cases() -> tuple[Any, list[tuple[str, str, Any]]]:
    store = _seeded_store()
    outcomes: list[tuple[str, str, Any]] = []
    for case in CASES:
        op_kind, outcome = _execute_case(store, case)
        outcomes.append((case["case_id"], op_kind, outcome))
    return store, outcomes


_REPLAY_STORE, _REPLAY_OUTCOMES = _replay_all_cases()
_REPLAY_BY_ID: dict[str, tuple[str, Any]] = {
    case_id: (op_kind, outcome) for case_id, op_kind, outcome in _REPLAY_OUTCOMES
}


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "hardware-catalog",
        ROOT / "schemas" / "hardware-catalog" / "hardware-aliases",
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

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH, Path(__file__)):
        text = text_path.read_text(encoding="utf-8")
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret pattern {rx.pattern} matched in {text_path}"


def test_fixture_metadata_schema_digest_and_st01_coverage() -> None:
    check_fixture_metadata(FIXTURE)
    assert FIXTURE["fixture_id"] == "hardware-aliases.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    assert SCHEMA["type"] == "object"
    assert set(SCHEMA["required"]) == set(REQUIRED_KEYS)
    assert SCHEMA["additionalProperties"] is False
    for alias in FIXTURE["aliases"]:
        _assert_schema_record_conformance(alias)

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert case["kind"] in {"positive", "negative"}
        assert isinstance(case["input"], dict) and case["input"]
        assert isinstance(case["expected"], dict)
        assert isinstance(case["expected"]["disposition"], str)
        assert isinstance(case["expected"]["reason"], str) and case["expected"]["reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "hardware-aliases.json" in prompt_text
    assert "hardware-aliases.json" in doc_text
    for phrase in (
        "GTX-7600",
        "ZX-8000",
        "multiple_candidates",
        "would_override_documented_identifier",
        "duplicate_or_missing_alias_id",
        "alias_expired",
        "forbidden_unit_keys",
    ):
        assert phrase in doc_text, f"{phrase} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    _, second_outcomes = _replay_all_cases()
    assert second_outcomes == _REPLAY_OUTCOMES


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_sequential(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    op_kind, outcome = _REPLAY_BY_ID[case_id]
    _assert_case_outcome(_REPLAY_STORE, case, op_kind, outcome)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["case_id"])
def test_replay_fixture_case_standalone(case: dict[str, Any]) -> None:
    """Every fixture case replays identically in an isolated seeded store."""
    store = _seeded_store()
    op_kind, outcome = _execute_case(store, case)
    _assert_case_outcome(store, case, op_kind, outcome)


# -------------------------------------------------------- ST01 invariants & edge cases


def test_normalization_nfc_whitespace_punctuation_and_case_sensitivity() -> None:
    # NFC normalization collapses canonically equivalent decomposed characters
    decomposed = "  Synth\tCaf\u0065\u0301 \n 7600  "
    composed = "Synth Caf\u00e9 7600"
    assert normalize_form(decomposed) == composed

    store = AliasStore()
    reg_nfc = store.register(_base_alias(alias_id="alias-nfc-01", raw_form=decomposed))
    assert reg_nfc.disposition == "accepted"
    stored = store.records()[0]
    assert stored.raw_form == decomposed
    assert stored.normalized_form == composed
    assert store.lookup(composed).disposition == "resolved"

    # Punctuation variants stay distinct
    assert store.register(_base_alias(alias_id="alias-punct-space", raw_form="GTX 7600")).disposition == "accepted"
    assert store.register(_base_alias(alias_id="alias-punct-hyphen", raw_form="GTX-7600")).disposition == "accepted"
    assert store.register(_base_alias(alias_id="alias-punct-slash", raw_form="GTX/7600")).disposition == "accepted"
    for form, expected_id in (
        ("GTX   7600", "alias-punct-space"),
        ("GTX-7600", "alias-punct-hyphen"),
        ("GTX/7600", "alias-punct-slash"),
    ):
        res = store.lookup(form)
        assert res.disposition == "resolved"
        assert [r.alias_id for r in res.candidates] == [expected_id]
    assert store.lookup("GTX_7600").disposition == "empty"

    # Case-sensitive part codes stay distinct
    assert store.register(_base_alias(alias_id="alias-case-upper", raw_form="ZX-8000", target={"entity_type": "model", "target_id": "model-synth-upper"})).disposition == "accepted"
    assert store.register(_base_alias(alias_id="alias-case-lower", raw_form="zx-8000", target={"entity_type": "model", "target_id": "model-synth-lower"})).disposition == "accepted"
    assert [r.target_id for r in store.lookup("ZX-8000").candidates] == ["model-synth-upper"]
    assert [r.target_id for r in store.lookup("zx-8000").candidates] == ["model-synth-lower"]
    assert store.lookup("Zx-8000").disposition == "empty"


def test_documented_identifier_and_oem_collision_invariants() -> None:
    store = _seeded_store()
    # Registering a documented identifier via helper normalizes whitespace
    store.register_documented_identifier("  Synth   Documented   Model  ", "model-doc-owner")

    for colliding in ("Synth Documented Model", "Synth\tDocumented\nModel"):
        res = store.register(_base_alias(alias_id="alias-doc-collide", raw_form=colliding))
        assert res.disposition == "refused"
        assert res.reason == "would_override_documented_identifier"
        assert res.alias_id is None

    # Non-exact substring of a documented identifier does not collide
    non_exact = store.register(
        _base_alias(alias_id="alias-doc-partial", raw_form="NVIDIA GeForce GTX 7600")
    )
    assert non_exact.disposition == "accepted"

    # Adding a third OEM target under "RX 7900" returns all 3 candidates
    third = store.register(
        _base_alias(
            alias_id="alias-rx-oem-c",
            raw_form="RX  7900",
            target={"entity_type": "model", "target_id": "model-mfr-c-rx7900"},
        )
    )
    assert third.disposition == "accepted"
    lookup = store.lookup("RX 7900")
    assert lookup.ambiguous is True
    assert lookup.disposition == "ambiguous"
    assert lookup.reason == "multiple_candidates"
    assert {r.target_id for r in lookup.candidates} == {
        "model-mfr-a-rx7900",
        "model-mfr-b-rx7900",
        "model-mfr-c-rx7900",
    }


def test_validity_window_boundaries_and_mixed_active_expired() -> None:
    store = _seeded_store()
    # Strictly before effective_until (2024-12-31T23:59:59Z) -> resolved
    before = store.lookup("Legacy GTX 7600", now="2024-12-31T23:59:58Z")
    assert before.disposition == "resolved"
    assert before.reason == "ok"
    assert [r.alias_id for r in before.candidates] == ["alias-historical-01"]
    assert before.expired == ()

    # Exact effective_until boundary -> expired (now_dt >= effective_until)
    at_boundary = store.lookup("Legacy GTX 7600", now="2024-12-31T23:59:59Z")
    assert at_boundary.disposition == "expired"
    assert at_boundary.reason == "alias_expired"
    assert at_boundary.candidates == ()
    assert [r.alias_id for r in at_boundary.expired] == ["alias-historical-01"]

    # Omitted now -> active regardless of effective_until
    no_now = store.lookup("Legacy GTX 7600")
    assert no_now.disposition == "resolved"
    assert [r.alias_id for r in no_now.candidates] == ["alias-historical-01"]

    # Mixed active + expired candidates under the same normalized form
    active_reg = store.register(
        _base_alias(
            alias_id="alias-historical-replacement",
            raw_form="Legacy GTX 7600",
            target={"entity_type": "model", "target_id": "model-mfr-a-7600-v2"},
            alias_type="oem",
        )
    )
    assert active_reg.disposition == "accepted"
    mixed = store.lookup("Legacy GTX 7600", now="2026-06-01T12:00:00Z")
    assert mixed.disposition == "resolved"
    assert mixed.reason == "ok"
    assert mixed.ambiguous is False
    assert [r.alias_id for r in mixed.candidates] == ["alias-historical-replacement"]
    assert [r.alias_id for r in mixed.expired] == ["alias-historical-01"]


def test_required_fields_enum_validation_and_forbidden_keys_everywhere() -> None:
    store = AliasStore()

    # Missing or empty required keys fail closed
    for key in REQUIRED_KEYS:
        missing = _base_alias(alias_id=f"alias-missing-{key}")
        missing.pop(key)
        res_missing = store.register(missing)
        assert (res_missing.disposition, res_missing.reason) == ("refused", "missing_required_field"), key

        empty = _base_alias(alias_id=f"alias-empty-{key}")
        empty[key] = ""
        res_empty = store.register(empty)
        assert (res_empty.disposition, res_empty.reason) == ("refused", "missing_required_field"), key

    # Enum and sub-field refusals
    bad_cases = [
        (_base_alias(alias_id="alias-bad-type", alias_type="bogus"), "invalid_alias_type"),
        (_base_alias(alias_id="alias-bad-cur", curation_status="approved"), "invalid_curation_status"),
        (_base_alias(alias_id="alias-bad-ver", verification_state="plausible"), "invalid_verification_state"),
        (
            _base_alias(
                alias_id="alias-bad-target-type",
                target={"entity_type": "unit", "target_id": "unit-1"},
            ),
            "invalid_target_entity_type",
        ),
        (
            _base_alias(
                alias_id="alias-missing-target-id",
                target={"entity_type": "model", "target_id": ""},
            ),
            "missing_target_id",
        ),
        (
            _base_alias(
                alias_id="alias-missing-eff-from",
                validity={"effective_from": "", "effective_until": None},
            ),
            "missing_effective_from",
        ),
    ]
    for payload, expected_reason in bad_cases:
        res = store.register(payload)
        assert (res.disposition, res.reason, res.alias_id) == ("refused", expected_reason, None)

    # All forbidden keys refused at top-level and nested depths
    for key in sorted(FORBIDDEN_KEYS):
        top = _base_alias(alias_id=f"alias-forbid-top-{key}")
        top[key] = "synthetic-forbidden-value"
        res_top = store.register(top)
        assert (res_top.disposition, res_top.reason) == ("refused", "forbidden_unit_keys"), key

        nested = _base_alias(alias_id=f"alias-forbid-nested-{key}")
        nested["source"] = dict(nested["source"], **{key: "synthetic-nested-value"})
        res_nested = store.register(nested)
        assert (res_nested.disposition, res_nested.reason) == ("refused", "forbidden_unit_keys"), key

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        sub_payload = _base_alias(alias_id=f"alias-forbid-sub-{sub}")
        sub_payload["target"] = dict(
            sub_payload["target"], **{f"custom_{sub}_tag": "synthetic-sub-value"}
        )
        res_sub = store.register(sub_payload)
        assert (res_sub.disposition, res_sub.reason) == ("refused", "forbidden_unit_keys"), sub

    assert store.records() == []


def test_all_valid_enums_round_trip_and_fixture_metadata_guards() -> None:
    store = AliasStore()
    idx = 0
    for entity_type in sorted(VALID_TARGET_ENTITY_TYPES):
        for alias_type in sorted(VALID_ALIAS_TYPES):
            for curation in sorted(VALID_CURATION_STATUSES):
                for verification in sorted(VALID_VERIFICATION_STATES):
                    idx += 1
                    payload = _base_alias(
                        alias_id=f"alias-enum-{idx}",
                        raw_form=f"Synth {entity_type} {alias_type} {idx}",
                        normalized_form=f"Synth {entity_type} {alias_type} {idx}",
                        target={"entity_type": entity_type, "target_id": f"target-synth-{idx}"},
                        alias_type=alias_type,
                        curation_status=curation,
                        verification_state=verification,
                    )
                    res = store.register(payload)
                    assert res.disposition == "accepted"
                    rec = store.records()[-1]
                    assert isinstance(rec, AliasRecord)
                    _assert_schema_record_conformance(rec.to_dict())

    for bad_meta in (
        {"collection": "user_data", "synthetic_only": True, "contains_real_pii_or_serials": False},
        {"collection": "software_catalog", "synthetic_only": True, "contains_real_pii_or_serials": False},
        {"collection": "hardware_catalog", "synthetic_only": False, "contains_real_pii_or_serials": False},
        {"collection": "hardware_catalog", "synthetic_only": True, "contains_real_pii_or_serials": True},
    ):
        with pytest.raises(AssertionError):
            check_fixture_metadata(bad_meta)
