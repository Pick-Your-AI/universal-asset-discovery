"""Offline contract tests for UAD-E08-WP12-T01-ST01 (#612).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/motherboard-catalog.json`` against
``schemas/hardware-catalog/motherboard-catalog/e08_wp12_motherboard_catalog.py``
and verifies positive, negative/refusal, and edge/boundary invariants:

- Deliverable paths, globally unique test basename, zero unwanted ``__init__.py``
  files, synthetic-only fixture hygiene, and deterministic SHA-256 fixture digest
- All 18 documented ST01/T01 cases (``MB-001-REGISTER-BOARD-MODEL`` through
  ``MB-018-UNKNOWN-SPEC-AND-NO-REVISION-MODEL-FACTS``) replayed sequentially and
  verified for exact disposition, reason, record invariants, and refusal details
- Same board marketing name with two distinct PCB revisions (``1.0`` and ``2.0``)
  never inferring a default revision, plus model-level facts preserved when
  PCB revision is unknown
- Compatibility notes tied to explicit board (``pcb_revision``) and firmware
  (``firmware_vendor`` + concrete version bound) qualifiers; generic firmware
  support claims refused with ``missing_compatibility_qualifiers``
- Board serials (``board_serial``, ``baseboard_serial``, ``serial_number``),
  host asset tags (``host_asset_tag``, ``asset_tag``, ``chassis_asset_tag``),
  and tenant/device/telemetry keys rejected recursively at any depth inside
  ``hardware_catalog``
- Decision 5A licensing, evidence provenance, unverified/unknown spec discipline,
  and unapproved source bytes refusals
- Offline Python stdlib-only imports (>= 3.12) and zero secrets in artifacts

100% offline, synthetic data only.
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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "motherboard-catalog.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "motherboard-catalog"
    / "e08_wp12_motherboard_catalog.py"
)
SCHEMA_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "motherboard-catalog"
    / "motherboard-catalog.v1.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "motherboard-catalog"
    / "test_e08_wp12_motherboard_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "motherboard-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP12-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP12-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "MB-001-REGISTER-BOARD-MODEL",
    "MB-002-REGISTER-PCB-REV-1-0",
    "MB-003-REGISTER-PCB-REV-2-0",
    "MB-004-LOOKUP-MARKETING-NAME-AMBIGUOUS-REVISIONS",
    "MB-005-LOOKUP-MARKETING-NAME-EXPLICIT-REVISION",
    "MB-006-GENERIC-FIRMWARE-CLAIM-REFUSED",
    "MB-007-UNQUALIFIED-FIRMWARE-VERSION-REFUSED",
    "MB-008-COMPAT-NOTE-REV-1-WITH-EXPLICIT-FIRMWARE",
    "MB-009-COMPAT-NOTE-REV-2-UNVERIFIED-MEMORY",
    "MB-010-RESOLVE-COMPAT-REV-1-MATCHES",
    "MB-011-RESOLVE-COMPAT-REV-2-ISOLATED-AT-1-25",
    "MB-012-BOARD-SERIAL-REJECTED",
    "MB-013-HOST-ASSET-TAG-REJECTED",
    "MB-014-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "MB-015-UNAPPROVED-LICENSE-REFUSED",
    "MB-016-CLEARED-WITHOUT-TERMS-REFUSED",
    "MB-017-USER-DATA-COLLECTION-REFUSED",
    "MB-018-UNKNOWN-SPEC-AND-NO-REVISION-MODEL-FACTS",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "invalid_operation_shape",
        "forbidden_target_collection",
        "forbidden_unit_or_tenant_identifier",
        "unapproved_source_bytes_or_license",
        "missing_licensing",
        "missing_evidence",
        "invalid_evidence_shape",
        "cleared_rights_require_terms",
        "invalid_board_model_shape",
        "duplicate_board_model",
        "unknown_board_model",
        "invalid_pcb_revision",
        "invalid_pcb_revision_shape",
        "duplicate_pcb_revision",
        "missing_compatibility_qualifiers",
        "unknown_pcb_revision",
        "invalid_compatibility_note_shape",
        "duplicate_compatibility_note",
        "invalid_lookup_query",
        "unknown_operation",
    }
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AK" r"IA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AI" r"za[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MB_MOD = _load_module("uad_e08_wp12_st01_motherboard_catalog", MODULE_PATH)

APPROVED_LICENSE_STATES: frozenset[str] = _MB_MOD.APPROVED_LICENSE_STATES
COLLECTION: str = _MB_MOD.COLLECTION
CONTRACT_VERSION: str = _MB_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _MB_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _MB_MOD.FORBIDDEN_KEY_SUBSTRINGS
GENERIC_QUALIFIER_TOKENS: frozenset[str] = _MB_MOD.GENERIC_QUALIFIER_TOKENS
MOTHERBOARD_NAMESPACE: uuid.UUID = _MB_MOD.MOTHERBOARD_NAMESPACE
REJECTED_LICENSE_STATES: frozenset[str] = _MB_MOD.REJECTED_LICENSE_STATES
SOURCE_BYTES_KEYS: frozenset[str] = _MB_MOD.SOURCE_BYTES_KEYS
MotherboardCatalogStore = _MB_MOD.MotherboardCatalogStore
find_forbidden_keys = _MB_MOD.find_forbidden_keys
has_unapproved_source_bytes = _MB_MOD.has_unapproved_source_bytes
replay_fixture = _MB_MOD.replay_fixture

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _base_board_op(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_board_model",
        "manufacturer_id": "mfr-synth-example",
        "model_slug": "synth-board-example-x670e",
        "marketing_name": "Synth Board Example X670E",
        "form_factor": "ATX",
        "socket": {"value": "AM5", "verification_state": "verified"},
        "chipset": {"value": "Synth-X670E", "verification_state": "verified"},
        "supported_memory": {
            "memory_type": "DDR5",
            "max_capacity_gb": 128,
            "slots": 4,
            "channels": 2,
            "ecc_supported": True,
            "max_speed_mts": 6000,
            "verification_state": "verified",
        },
        "spec_claims": [],
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": "synthetic:example-datasheet",
                "source_type": "synthetic_datasheet",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-01-10T00:00:00Z",
            }
        ],
        "registered_at": "2026-01-10T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _base_revision_op(board_model_id: str, pcb_revision: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_pcb_revision",
        "board_model_id": board_model_id,
        "pcb_revision": pcb_revision,
        "revision_status": "documented",
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": f"synthetic:example-rev-{pcb_revision}",
                "source_type": "synthetic_manual",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-01-11T00:00:00Z",
            }
        ],
        "recorded_at": "2026-01-11T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _base_compat_op(board_model_id: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "record_compatibility_note",
        "board_model_id": board_model_id,
        "board_qualifier": {"pcb_revision": "1.0"},
        "firmware_qualifier": {
            "firmware_vendor": "Synthetic-AMI",
            "min_version": "1.00",
        },
        "target_component_class": "cpu",
        "target_identifier": "synth-cpu-example-9900x",
        "compatibility_status": "supported",
        "verification_state": "verified",
        "note": "Synthetic example compatibility note.",
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": "synthetic:example-qvl",
                "source_type": "synthetic_qvl",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-01-12T00:00:00Z",
            }
        ],
        "recorded_at": "2026-01-12T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _replay_all_cases() -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Replay every fixture case sequentially through a fresh MotherboardCatalogStore."""
    store = MotherboardCatalogStore()
    models_by_case: dict[str, str] = {}
    outcomes: dict[str, dict[str, Any]] = {}

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "board_model_id_case" in payload:
            ref_case_id = payload.pop("board_model_id_case")
            assert ref_case_id in models_by_case, (
                f"{case_id} references unknown prior case {ref_case_id}"
            )
            payload["board_model_id"] = models_by_case[ref_case_id]

        before_snapshot = copy.deepcopy(store.models)
        result = copy.deepcopy(store.apply(payload))
        after_snapshot = copy.deepcopy(store.models)

        if (
            result.get("disposition") == "accepted"
            and case["expected"].get("board_model_id_present")
        ):
            models_by_case[case_id] = result["record"]["board_model"]["board_model_id"]

        outcomes[case_id] = {
            "case": case,
            "result": result,
            "state_mutated": after_snapshot != before_snapshot,
            "model_count_after": len(after_snapshot),
        }

    return outcomes, models_by_case


def _assert_canonical_record_shape(record: dict[str, Any], case_id: str) -> None:
    """Verify structural conformance with motherboard-catalog.v1.json without external deps."""
    assert set(record.keys()) == {"contract_version", "collection", "board_model"}, case_id
    assert record["contract_version"] == CONTRACT_VERSION == "1.0.0", case_id
    assert record["collection"] == COLLECTION == "hardware_catalog", case_id
    assert find_forbidden_keys(record) == [], case_id
    assert has_unapproved_source_bytes(record) is False, case_id

    board = record["board_model"]
    expected_board_keys = {
        "board_model_id",
        "category",
        "manufacturer_id",
        "model_slug",
        "marketing_name",
        "form_factor",
        "socket",
        "chipset",
        "supported_memory",
        "spec_claims",
        "pcb_revisions",
        "compatibility_notes",
        "licensing",
        "evidence",
        "registered_at",
    }
    assert set(board.keys()) == expected_board_keys, case_id
    assert board["category"] == "motherboard", case_id

    expected_uuid = str(
        uuid.uuid5(
            MOTHERBOARD_NAMESPACE,
            f"{board['manufacturer_id']}\x1f{board['model_slug']}",
        )
    )
    assert board["board_model_id"] == expected_uuid, case_id

    licensing = board["licensing"]
    assert set(licensing.keys()) == {"license_state", "rights_cleared", "source_bytes_published"}
    assert licensing["license_state"] in APPROVED_LICENSE_STATES, case_id
    assert licensing["rights_cleared"] is True, case_id
    assert licensing["source_bytes_published"] is False, case_id
    assert isinstance(board["evidence"], list) and len(board["evidence"]) >= 1, case_id


def _assert_expected_outcome(
    case_id: str,
    expected: dict[str, Any],
    result: dict[str, Any],
    state_mutated: bool,
) -> None:
    assert result["disposition"] == expected["disposition"], f"{case_id}: {result}"
    assert result["reason"] == expected["reason"], f"{case_id}: {result}"

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        assert state_mutated is False, f"{case_id}: refused op must not mutate store"
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        if "missing_qualifiers" in expected:
            assert result.get("missing_qualifiers") == expected["missing_qualifiers"], case_id
        return

    assert result["reason"] == "ok", case_id
    assert result["collection"] == COLLECTION == "hardware_catalog", case_id

    if "record" in result:
        _assert_canonical_record_shape(result["record"], case_id)
        board = result["record"]["board_model"]
        if expected.get("board_model_id_present"):
            assert board["board_model_id"], case_id
        if "pcb_revisions_count" in expected:
            assert len(board["pcb_revisions"]) == expected["pcb_revisions_count"], case_id
        if "compatibility_notes_count" in expected:
            assert (
                len(board["compatibility_notes"]) == expected["compatibility_notes_count"]
            ), case_id
        if "supported_memory_verification_state" in expected:
            assert (
                board["supported_memory"]["verification_state"]
                == expected["supported_memory_verification_state"]
            ), case_id
        if "source_bytes_published" in expected:
            assert (
                board["licensing"]["source_bytes_published"] is expected["source_bytes_published"]
            ), case_id

    if "resolution_status" in expected:
        lookup = result["lookup"]
        assert state_mutated is False, f"{case_id}: lookup must not mutate store"
        assert lookup["resolution_status"] == expected["resolution_status"], case_id
        assert lookup["default_revision_inferred"] is expected["default_revision_inferred"], case_id
        actual_revs = [c["pcb_revision"] for c in lookup["candidates"]]
        assert actual_revs == expected["candidate_revisions"], case_id

    if "matched_note_count" in expected:
        resolution = result["resolution"]
        assert state_mutated is False, f"{case_id}: resolve_compatibility must not mutate store"
        assert len(resolution["matched_notes"]) == expected["matched_note_count"], case_id


_REPLAY_OUTCOMES, _REPLAY_MODELS_BY_CASE = _replay_all_cases()


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected deliverable/reference file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "hardware-catalog",
        ROOT / "schemas" / "hardware-catalog" / "motherboard-catalog",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_fixture_metadata_schema_docs_and_replay_digest() -> None:
    assert FIXTURE["fixture_id"] == "uad.motherboard-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in motherboard-catalog.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        expected = case["expected"]
        assert isinstance(expected, dict)
        assert expected["disposition"] in {"accepted", "refused"}, case["case_id"]
        if expected["disposition"] == "accepted":
            assert expected["reason"] == "ok", case["case_id"]
        else:
            assert expected["reason"] in EXPECTED_REFUSAL_REASONS, case["case_id"]

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert schema["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert schema["properties"]["collection"]["const"] == COLLECTION
    assert schema["properties"]["board_model"]["properties"]["category"]["const"] == "motherboard"
    assert schema["$defs"]["licensingState"]["properties"]["rights_cleared"]["const"] is True
    assert (
        schema["$defs"]["licensingState"]["properties"]["source_bytes_published"]["const"] is False
    )
    assert find_forbidden_keys(schema) == []
    assert has_unapproved_source_bytes(schema) is False

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "motherboard-catalog.json" in prompt_text
    assert "motherboard-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    expected_digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(expected_digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", expected_digest)

    summary_1 = replay_fixture(FIXTURE_PATH)
    summary_2 = replay_fixture(FIXTURE_PATH)
    assert summary_1 == summary_2
    assert summary_1["fixture_id"] == "uad.motherboard-catalog.v1"
    assert summary_1["fixture_sha256"] == expected_digest
    assert summary_1["case_count"] == len(EXPECTED_CASE_IDS) == 18
    assert summary_1["passed_count"] == 18
    assert summary_1["failed_count"] == 0
    assert summary_1["unexpected_outputs"] == []
    assert [c["case_id"] for c in summary_1["cases"]] == list(EXPECTED_CASE_IDS)
    assert all(c["passed"] is True for c in summary_1["cases"])

    second_outcomes, second_models = _replay_all_cases()
    assert second_outcomes == _REPLAY_OUTCOMES
    assert second_models == _REPLAY_MODELS_BY_CASE


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_every_planned_fixture_case(case_id: str) -> None:
    entry = _REPLAY_OUTCOMES[case_id]
    _assert_expected_outcome(
        case_id,
        entry["case"]["expected"],
        entry["result"],
        entry["state_mutated"],
    )


@pytest.mark.parametrize(
    "case",
    [
        c
        for c in CASES
        if "board_model_id_case" not in c["input"]
        and c["input"].get("operation") != "lookup_board_by_marketing_name"
    ],
    ids=lambda c: c["case_id"],
)
def test_replay_standalone_fixture_cases_in_fresh_store(case: dict[str, Any]) -> None:
    """Self-contained fixture cases produce identical outcomes in an isolated store."""
    store = MotherboardCatalogStore()
    result = store.apply(copy.deepcopy(case["input"]))
    expected = case["expected"]
    _assert_expected_outcome(
        case["case_id"],
        expected,
        result,
        state_mutated=bool(store.models),
    )
    if expected["disposition"] == "refused":
        assert store.models == {}, case["case_id"]
    else:
        assert len(store.models) == 1, case["case_id"]


# -------------------------------------------------------- ST01 invariant & boundary checks


def test_same_marketing_name_two_pcb_revisions_and_unknown_revision_model_facts() -> None:
    store = MotherboardCatalogStore()

    reg = store.apply(
        _base_board_op(
            model_slug="synthboard-dual-rev",
            marketing_name="SynthBoard DualRev Pro",
        )
    )
    assert reg["disposition"] == "accepted"
    model_id = reg["record"]["board_model"]["board_model_id"]
    assert reg["record"]["board_model"]["pcb_revisions"] == []

    # Model-level facts stay available when no PCB revision is documented yet
    model_only = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "SynthBoard DualRev Pro",
        }
    )
    assert model_only["disposition"] == "accepted"
    assert model_only["lookup"]["resolution_status"] == "model_only_revision_unknown"
    assert model_only["lookup"]["ambiguous"] is False
    assert model_only["lookup"]["default_revision_inferred"] is False
    assert len(model_only["lookup"]["candidates"]) == 1
    assert model_only["lookup"]["candidates"][0]["pcb_revision"] is None
    assert model_only["lookup"]["candidates"][0]["revision_id"] is None

    # Register PCB 1.0 and PCB 2.0 under the same marketing name
    rev1 = store.apply(
        _base_revision_op(
            model_id,
            "1.0",
            supported_memory={
                "memory_type": "DDR5",
                "max_capacity_gb": 128,
                "slots": 4,
                "channels": 2,
                "ecc_supported": True,
                "max_speed_mts": 5600,
                "verification_state": "verified",
            },
        )
    )
    assert rev1["disposition"] == "accepted"

    # Single documented revision lookup
    single_rev = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "SynthBoard DualRev Pro",
        }
    )
    assert single_rev["lookup"]["resolution_status"] == "single_documented_revision"
    assert single_rev["lookup"]["ambiguous"] is False
    assert single_rev["lookup"]["default_revision_inferred"] is False

    rev2 = store.apply(
        _base_revision_op(
            model_id,
            "2.0",
            supported_memory={
                "memory_type": "DDR5",
                "max_capacity_gb": 192,
                "slots": 4,
                "channels": 2,
                "ecc_supported": True,
                "max_speed_mts": 6400,
                "verification_state": "verified",
            },
        )
    )
    assert rev2["disposition"] == "accepted"
    assert rev1["revision_id"] != rev2["revision_id"]

    # Ambiguous lookup surfaces both revisions and never infers a default
    ambiguous = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "synthboard dualrev pro",
        }
    )
    assert ambiguous["lookup"]["resolution_status"] == "ambiguous_revision"
    assert ambiguous["lookup"]["ambiguous"] is True
    assert ambiguous["lookup"]["default_revision_inferred"] is False
    assert [c["pcb_revision"] for c in ambiguous["lookup"]["candidates"]] == ["1.0", "2.0"]

    # Explicit revision resolves cleanly
    resolved = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "SynthBoard DualRev Pro",
            "pcb_revision": "2.0",
        }
    )
    assert resolved["lookup"]["resolution_status"] == "resolved"
    assert resolved["lookup"]["ambiguous"] is False
    assert resolved["lookup"]["default_revision_inferred"] is False
    assert [c["pcb_revision"] for c in resolved["lookup"]["candidates"]] == ["2.0"]
    assert resolved["lookup"]["candidates"][0]["supported_memory"]["max_speed_mts"] == 6400

    # Non-existent marketing name and invalid lookup queries
    missing = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "SynthBoard Missing Model",
        }
    )
    assert missing["lookup"]["resolution_status"] == "not_found"
    assert missing["lookup"]["ambiguous"] is False
    assert missing["lookup"]["candidates"] == []

    assert store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "lookup_board_by_marketing_name",
            "marketing_name": "   ",
        }
    ) == {"disposition": "refused", "reason": "invalid_lookup_query"}

    # Duplicate and generic PCB revisions refuse cleanly
    assert store.apply(_base_revision_op(model_id, " 1.0 ")) == {
        "disposition": "refused",
        "reason": "duplicate_pcb_revision",
    }
    for generic_rev in ("", "any", "all", "generic", "latest", "unknown", None):
        assert store.apply(_base_revision_op(model_id, generic_rev)) == {  # type: ignore[arg-type]
            "disposition": "refused",
            "reason": "invalid_pcb_revision",
        }
        if generic_rev is not None:
            assert store.apply(
                {
                    "target_collection": "hardware_catalog",
                    "operation": "lookup_board_by_marketing_name",
                    "marketing_name": "SynthBoard DualRev Pro",
                    "pcb_revision": generic_rev,
                }
            ) == {"disposition": "refused", "reason": "invalid_pcb_revision"}


def test_generic_firmware_claims_and_revision_firmware_compatibility_resolution() -> None:
    store = MotherboardCatalogStore()
    reg = store.apply(_base_board_op())
    model_id = reg["record"]["board_model"]["board_model_id"]
    assert store.apply(_base_revision_op(model_id, "1.0"))["disposition"] == "accepted"
    assert store.apply(_base_revision_op(model_id, "2.0"))["disposition"] == "accepted"

    # Generic tokens for pcb_revision, firmware_vendor, and version bounds are all refused
    for token in sorted(GENERIC_QUALIFIER_TOKENS):
        bad_pcb = store.apply(_base_compat_op(model_id, board_qualifier={"pcb_revision": token}))
        assert bad_pcb["disposition"] == "refused"
        assert bad_pcb["reason"] == "missing_compatibility_qualifiers"
        assert "board_qualifier.pcb_revision" in bad_pcb["missing_qualifiers"]

        bad_fw = store.apply(
            _base_compat_op(
                model_id,
                firmware_qualifier={"firmware_vendor": token, "min_version": token},
            )
        )
        assert bad_fw["disposition"] == "refused"
        assert bad_fw["reason"] == "missing_compatibility_qualifiers"
        assert "firmware_qualifier.firmware_vendor" in bad_fw["missing_qualifiers"]
        assert "firmware_qualifier.min_version" in bad_fw["missing_qualifiers"]

    # Missing firmware_qualifier or missing version bounds refuse cleanly
    no_fw = _base_compat_op(model_id)
    del no_fw["firmware_qualifier"]
    assert store.apply(no_fw) == {
        "disposition": "refused",
        "reason": "missing_compatibility_qualifiers",
        "missing_qualifiers": ["firmware_qualifier"],
    }
    no_bounds = store.apply(
        _base_compat_op(model_id, firmware_qualifier={"firmware_vendor": "Synthetic-AMI"})
    )
    assert no_bounds == {
        "disposition": "refused",
        "reason": "missing_compatibility_qualifiers",
        "missing_qualifiers": ["firmware_qualifier.version_bound"],
    }

    # Note targeting undocumented PCB revision refuses with unknown_pcb_revision
    assert store.apply(
        _base_compat_op(model_id, board_qualifier={"pcb_revision": "9.9"})
    ) == {"disposition": "refused", "reason": "unknown_pcb_revision"}

    # Record distinct notes: exact_version on PCB 1.0 and min/max range on PCB 2.0
    n1 = store.apply(
        _base_compat_op(
            model_id,
            board_qualifier={"pcb_revision": "1.0"},
            firmware_qualifier={"firmware_vendor": "Synthetic-AMI", "exact_version": "1.20"},
            target_component_class="cpu",
            target_identifier="synth-cpu-14900k",
        )
    )
    assert n1["disposition"] == "accepted"

    # Duplicate note refuses cleanly
    dup_n1 = store.apply(
        _base_compat_op(
            model_id,
            board_qualifier={"pcb_revision": "1.0"},
            firmware_qualifier={"firmware_vendor": "Synthetic-AMI", "exact_version": "1.20"},
            target_component_class="cpu",
            target_identifier="synth-cpu-14900k",
        )
    )
    assert dup_n1 == {"disposition": "refused", "reason": "duplicate_compatibility_note"}

    n2 = store.apply(
        _base_compat_op(
            model_id,
            board_qualifier={"pcb_revision": "2.0"},
            firmware_qualifier={
                "firmware_vendor": "Synthetic-AMI",
                "min_version": "2.00",
                "max_version": "2.50",
            },
            target_component_class="pcie_device",
            target_identifier="synth-gpu-pcie5",
            compatibility_status="conditional",
        )
    )
    assert n2["disposition"] == "accepted"

    # Exact version match vs non-match
    res_exact_hit = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_compatibility",
            "board_model_id": model_id,
            "pcb_revision": "1.0",
            "firmware_version": "1.20",
            "firmware_vendor": "Synthetic-AMI",
        }
    )
    assert len(res_exact_hit["resolution"]["matched_notes"]) == 1
    assert res_exact_hit["resolution"]["unmatched_note_count"] == 1

    res_exact_miss = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_compatibility",
            "board_model_id": model_id,
            "pcb_revision": "1.0",
            "firmware_version": "1.21",
            "firmware_vendor": "Synthetic-AMI",
        }
    )
    assert len(res_exact_miss["resolution"]["matched_notes"]) == 0
    assert res_exact_miss["resolution"]["unmatched_note_count"] == 2

    # Range bounds and target filtering on PCB 2.0
    for fw_ver, expected_cnt in (("1.99", 0), ("2.00", 1), ("2.50", 1), ("2.51", 0)):
        res = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "resolve_compatibility",
                "board_model_id": model_id,
                "pcb_revision": "2.0",
                "firmware_version": fw_ver,
                "firmware_vendor": "Synthetic-AMI",
                "target_component_class": "pcie_device",
                "target_identifier": "SYNTH-GPU-PCIE5",
            }
        )
        assert len(res["resolution"]["matched_notes"]) == expected_cnt, fw_ver

    # Generic qualifiers on resolve_compatibility also fail closed
    res_generic = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_compatibility",
            "board_model_id": model_id,
            "pcb_revision": "any",
            "firmware_version": "latest",
            "firmware_vendor": "generic",
        }
    )
    assert res_generic == {
        "disposition": "refused",
        "reason": "missing_compatibility_qualifiers",
        "missing_qualifiers": ["pcb_revision", "firmware_version", "firmware_vendor"],
    }


def test_serials_asset_tags_collection_boundary_and_decision_5a_licensing() -> None:
    store = MotherboardCatalogStore()

    # Collection boundary
    for bad_collection in ("user_data", "software_catalog", "", None):
        assert store.apply(_base_board_op(target_collection=bad_collection)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    # Every forbidden key and substring rejected at top level and nested depth
    for idx, key in enumerate(sorted(FORBIDDEN_KEYS)):
        top = store.apply(
            _base_board_op(model_slug=f"synth-forbid-{idx}", **{key: f"synth-{key}-val"})
        )
        assert top["disposition"] == "refused", key
        assert top["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in top["forbidden_fields"], key

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        nested_key = f"custom_{sub}_field"
        nested = store.apply(
            _base_board_op(
                evidence=[
                    {
                        "source_id": "synthetic:nested-forbid",
                        "source_type": "synthetic_datasheet",
                        "rights": "synthetic",
                        "terms": None,
                        "retrieved_at": "2026-01-10T00:00:00Z",
                        "meta": {nested_key: "synthetic-value"},
                    }
                ]
            )
        )
        assert nested == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [nested_key],
        }

    # Unapproved source bytes keys & publish_source_bytes=True rejected recursively
    for key in sorted(SOURCE_BYTES_KEYS):
        assert store.apply(_base_board_op(**{key: "c3ludGhldGlj"})) == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }
    assert store.apply(
        _base_board_op(spec_claims=[{"field": "extra", "value": {"publish_source_bytes": True}}])
    ) == {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}

    # All approved license states accepted when rights_cleared=True
    for idx, lic_state in enumerate(sorted(APPROVED_LICENSE_STATES)):
        res = store.apply(
            _base_board_op(
                model_slug=f"synth-lic-ok-{idx}",
                licensing={"license_state": lic_state, "rights_cleared": True},
            )
        )
        assert res["disposition"] == "accepted", lic_state
        assert res["record"]["board_model"]["licensing"]["source_bytes_published"] is False

    # Rejected license states & rights_cleared=False refused
    for lic_state in sorted(REJECTED_LICENSE_STATES):
        res = store.apply(
            _base_board_op(
                model_slug="synth-lic-bad",
                licensing={"license_state": lic_state, "rights_cleared": True},
            )
        )
        assert res == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
            "license_state": lic_state,
        }
    assert store.apply(
        _base_board_op(
            model_slug="synth-lic-uncleared",
            licensing={"license_state": "rights_cleared_synthetic", "rights_cleared": False},
        )
    ) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes_or_license",
        "license_state": "rights_cleared_synthetic",
    }

    # Missing licensing / evidence / cleared without terms / bad shape
    no_lic = _base_board_op()
    del no_lic["licensing"]
    assert store.apply(no_lic) == {"disposition": "refused", "reason": "missing_licensing"}
    assert store.apply(_base_board_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    assert store.apply(
        _base_board_op(
            evidence=[
                {
                    "source_id": "synthetic:cleared-missing-terms",
                    "source_type": "synthetic_datasheet",
                    "rights": "cleared",
                    "terms": None,
                    "retrieved_at": "2026-01-10T00:00:00Z",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "cleared_rights_require_terms"}

    assert store.apply("not-a-dict") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "invalid_operation_shape",
    }
    assert store.apply({"target_collection": "hardware_catalog", "operation": "nope"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }


# ------------------------------------------------ offline / stdlib / no-secrets


def test_module_and_contract_tests_are_offline_stdlib_only() -> None:
    for path in (MODULE_PATH, Path(__file__)):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline import(s) in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )


def test_fixture_schema_docs_and_tests_contain_no_secrets() -> None:
    for path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        MODULE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), (
                f"secret-like pattern {pattern.pattern!r} in {path}"
            )
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
