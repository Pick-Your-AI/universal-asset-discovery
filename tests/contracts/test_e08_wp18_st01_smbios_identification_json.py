"""Offline contract tests for UAD-E08-WP18-T01-ST01 (#618).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/smbios-identification.json`` against the
real SMBIOS identification normalizer and validator
(``schemas/hardware-catalog/smbios-identification/smbios_ids.py`` and
``schemas/hardware-catalog/smbios-identification/smbios_validator.py``),
verifies accepted ``register_smbios_type`` records against
``schemas/hardware-catalog/smbios-identification/schema.v1.json``, and checks
alignment with ``docs/planning/hardware-catalog/smbios-identification.md``:

- Replays all 26 planned ST01 cases (``SMB-001-TYPE1-ALL-SENTINELS`` through
  ``SMB-026-UNEXPECTED-FIELD-REFUSED``) both individually and sequentially,
  verifying exact disposition, refusal reason, forbidden fields, identity
  status, canonical identifier, ``device_model_id`` stability/separation,
  UUID classification, claim origins, and read-error reporting.
- Verifies generic OEM placeholder suppression, empty/NUL/non-string handling,
  and that placeholders never resolve to a catalog identity.
- Verifies that SMBIOS type namespaces (Type 0/1/2/3/4/17) remain separate even
  when manufacturer and product names match across types, and that board
  revision strings remain explicit fields without splitting product identity.
- Exercises edge cases and fail-closed refusal invariants across collection
  boundaries, recursive forbidden unit/tenant/serial/SKU/UUID detection, raw
  evidence contradictions, Decision 5A rights-cleared provenance, claim
  epistemic origins, and non-escalating read error reporting.

Python >= 3.12 stdlib only (plus pytest); 100% offline; synthetic data only.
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
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), (
    "schemas/hardware-catalog marker missing"
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "smbios-identification.json"
)
MODULE_DIR = ROOT / "schemas" / "hardware-catalog" / "smbios-identification"
IDS_PATH = MODULE_DIR / "smbios_ids.py"
VALIDATOR_PATH = MODULE_DIR / "smbios_validator.py"
SCHEMA_PATH = MODULE_DIR / "schema.v1.json"
PARENT_TEST_PATH = MODULE_DIR / "test_smbios_identification.py"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "smbios-identification.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP18-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP18-T01.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# smbios_validator.py imports `from smbios_ids import ...`; ensure `smbios_ids`
# is registered in sys.modules before loading smbios_validator.
_IDS_MOD = _load_module("smbios_ids", IDS_PATH)
_VALIDATOR_MOD = _load_module("uad_e08_wp18_st01_smbios_validator", VALIDATOR_PATH)

COLLECTION: str = _VALIDATOR_MOD.COLLECTION
CONTRACT_VERSION: str = _VALIDATOR_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: set[str] = _VALIDATOR_MOD.FORBIDDEN_KEYS
SmbiosIdentifierStore = _VALIDATOR_MOD.SmbiosIdentifierStore
find_forbidden_keys = _VALIDATOR_MOD.find_forbidden_keys

SENTINEL_STRINGS: frozenset[str] = _IDS_MOD.SENTINEL_STRINGS
SUPPORTED_SMBIOS_TYPES: frozenset[str] = _IDS_MOD.SUPPORTED_SMBIOS_TYPES
TYPE_FIELDS: dict[str, dict[str, str]] = _IDS_MOD.TYPE_FIELDS
normalize_sentinel_string = _IDS_MOD.normalize_sentinel_string
normalize_uuid_status = _IDS_MOD.normalize_uuid_status
to_canonical_identifier = _IDS_MOD.to_canonical_identifier

EXPECTED_CASE_IDS = (
    "SMB-001-TYPE1-ALL-SENTINELS",
    "SMB-002-UUID-SERIAL-SKU-BAIT",
    "SMB-003-UUID-ALL-ZERO",
    "SMB-004-UUID-ALL-FF",
    "SMB-005-UUID-LEGACY-BYTEORDER",
    "SMB-006-UUID-VALID-EXCLUDED",
    "SMB-007-BASEBOARD-CANDIDATE",
    "SMB-008-CHASSIS-CANDIDATE-SEPARATE",
    "SMB-009-VALID-MODEL-TYPE2",
    "SMB-010-SAME-TUPLE-SAME-ID",
    "SMB-011-DIFFERENT-VERSION-SAME-PRODUCT",
    "SMB-012-TYPE17-MEMORY-VALID",
    "SMB-013-TYPE17-SERIAL-REFUSED",
    "SMB-014-TYPE4-PROCESSOR-VALID",
    "SMB-015-TYPE4-DIFFERENT-PART-DISTINCT",
    "SMB-016-TYPE0-BIOS-VALID",
    "SMB-017-NOT-CLEARED-EVIDENCE-REFUSED",
    "SMB-018-CLEARED-WITHOUT-TERMS-REFUSED",
    "SMB-019-CLAIMS-ORIGINS",
    "SMB-020-INVALID-TYPE-REFUSED",
    "SMB-021-MISSING-TYPE-REFUSED",
    "SMB-022-RAW-EVIDENCE-MISMATCH-REFUSED",
    "SMB-023-PARTIAL-MATCH",
    "SMB-024-EMPTY-STRING-UNKNOWN",
    "SMB-025-READ-ERROR-PERMISSION",
    "SMB-026-UNEXPECTED-FIELD-REFUSED",
)

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
CANONICAL_ID_RE = re.compile(r"^type[0-9]+:[^|]+\|[^|]+$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _synthetic_evidence(**overrides: Any) -> list[dict[str, Any]]:
    item: dict[str, Any] = {
        "kind": "smbios_table_snapshot",
        "source": "synthetic:smbios",
        "rights": "synthetic",
        "terms": None,
        "retrieved_at": "2026-02-01T00:00:00Z",
    }
    item.update(overrides)
    return [item]


def _base_register_type2(**overrides: Any) -> dict[str, Any]:
    req: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_smbios_type",
        "smbios_type": "2",
        "baseboard_manufacturer": "Synthetic Example Board Co.",
        "baseboard_product": "SynthBoard Example X1",
        "baseboard_version": "Rev 1.0",
        "evidence": _synthetic_evidence(),
        "claims": [],
    }
    req.update(overrides)
    return req


def _assert_register_record_matches_schema(
    record: dict[str, Any], schema: dict[str, Any]
) -> None:
    """Validate an accepted register_smbios_type record against schema.v1.json."""
    top_props = schema["properties"]
    assert set(schema["required"]) <= set(record.keys())
    assert set(record.keys()) <= set(top_props.keys())
    assert record["contract_version"] == top_props["contract_version"]["const"]
    assert record["collection"] == top_props["collection"]["const"]

    id_schema = top_props["smbios_identity"]
    ident = record["smbios_identity"]
    assert set(id_schema["required"]) <= set(ident.keys())
    assert set(ident.keys()) <= set(id_schema["properties"].keys())

    id_props = id_schema["properties"]
    assert ident["smbios_type"] in id_props["smbios_type"]["enum"]
    assert isinstance(ident["fields"], dict)
    for k, v in ident["fields"].items():
        assert isinstance(k, str)
        assert v is None or isinstance(v, str)

    allowed_unknown_reasons = set(
        id_props["unknown_fields"]["additionalProperties"]["enum"]
    )
    assert isinstance(ident["unknown_fields"], dict)
    for k, v in ident["unknown_fields"].items():
        assert isinstance(k, str)
        assert v in allowed_unknown_reasons

    assert ident["identity_status"] in id_props["identity_status"]["enum"]

    if ident["device_model_id"] is not None:
        assert isinstance(ident["device_model_id"], str)
        assert UUID_RE.fullmatch(ident["device_model_id"])
        assert str(uuid.UUID(ident["device_model_id"])) == ident["device_model_id"]

    if ident["canonical_identifier"] is not None:
        assert isinstance(ident["canonical_identifier"], str)
        assert CANONICAL_ID_RE.fullmatch(ident["canonical_identifier"])

    assert isinstance(ident["raw_evidence"], dict)
    for k, v in ident["raw_evidence"].items():
        assert isinstance(k, str)
        assert isinstance(v, str)

    ev_schema = id_props["evidence"]["items"]
    ev_props = ev_schema["properties"]
    assert len(ident["evidence"]) >= id_props["evidence"]["minItems"]
    for ev in ident["evidence"]:
        assert set(ev.keys()) == set(ev_schema["required"])
        assert isinstance(ev["kind"], str) and len(ev["kind"]) >= ev_props["kind"]["minLength"]
        assert isinstance(ev["source"], str) and len(ev["source"]) >= ev_props["source"]["minLength"]
        assert ev["rights"] in ev_props["rights"]["enum"]
        assert ev["terms"] is None or isinstance(ev["terms"], str)
        assert ISO_UTC_RE.fullmatch(ev["retrieved_at"])

    claim_schema = id_props["claims"]["items"]
    claim_props = claim_schema["properties"]
    assert isinstance(ident["claims"], list)
    for claim in ident["claims"]:
        assert set(claim.keys()) == set(claim_schema["required"])
        assert (
            isinstance(claim["claim_id"], str)
            and len(claim["claim_id"]) >= claim_props["claim_id"]["minLength"]
        )
        assert (
            isinstance(claim["field"], str)
            and len(claim["field"]) >= claim_props["field"]["minLength"]
        )
        assert claim["claim_origin"] in claim_props["claim_origin"]["enum"]
        assert (
            isinstance(claim["source_id"], str)
            and len(claim["source_id"]) >= claim_props["source_id"]["minLength"]
        )
        assert ISO_UTC_RE.fullmatch(claim["recorded_at"])


def _assert_no_forbidden_imports(path: Path, allowed_local: set[str] | None = None) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )
    allowed = set(sys.stdlib_module_names) | {"__future__", "typing"} | (allowed_local or set())
    assert imported <= allowed, f"non-stdlib import in {path}: {sorted(imported - allowed)}"


def test_deliverables_offline_hygiene_and_prompt_doc_alignment() -> None:
    """Verify deliverables, zero unwanted __init__.py, stdlib-only imports, digest, and doc/prompt parity."""
    for path in (
        FIXTURE_PATH,
        IDS_PATH,
        VALIDATOR_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing deliverable or spec file: {path}"

    for rel_dir in (
        "tests/contracts",
        "docs",
        "schemas",
        "collectors",
        "apps",
        "tests/integration",
    ):
        assert not (ROOT / rel_dir / "__init__.py").exists(), f"unexpected __init__.py in {rel_dir}"

    _assert_no_forbidden_imports(IDS_PATH)
    _assert_no_forbidden_imports(VALIDATOR_PATH, allowed_local={"smbios_ids"})
    _assert_no_forbidden_imports(Path(__file__), allowed_local={"pytest"})

    digest_before = _fixture_digest()
    assert len(digest_before) == 64

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"
    assert "synthetic" in raw_text.lower()

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.smbios-identification.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in fixture["cases"]:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        assert isinstance(case["expected"], dict) and case["expected"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")

    assert "smbios-identification.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/smbios-identification.json" in prompt_text
    assert "smbios-identification.json" in parent_prompt_text
    assert "tests/fixtures/uad/hardware-catalog/smbios-identification.json" in doc_text

    # Every documented case/range in smbios-identification.md is present.
    for marker in (
        "SMB-001",
        "SMB-002",
        "SMB-003`..`SMB-006",
        "SMB-007",
        "SMB-008",
        "SMB-009",
        "SMB-010",
        "SMB-011",
        "SMB-012",
        "SMB-013",
        "SMB-014",
        "SMB-015",
        "SMB-016",
        "SMB-017",
        "SMB-018",
        "SMB-019",
        "SMB-020",
        "SMB-021",
        "SMB-022",
        "SMB-023",
        "SMB-024",
        "SMB-025",
        "SMB-026",
    ):
        assert marker in doc_text, f"{marker} missing from {DOC_PATH}"

    assert _fixture_digest() == digest_before


def _assert_case_matches_expected(
    case: dict[str, Any],
    res: dict[str, Any],
    results_by_case: dict[str, dict[str, Any]],
    schema: dict[str, Any],
) -> None:
    case_id = case["case_id"]
    expected = case["expected"]

    assert res["disposition"] == expected["disposition"], case_id
    assert res["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in res, case_id
        if "forbidden_fields" in expected:
            assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
        if "field" in expected:
            assert res.get("field") == expected["field"], case_id
        return

    assert res["collection"] == COLLECTION, case_id
    record = res["record"]
    assert record["collection"] == COLLECTION, case_id
    assert record["contract_version"] == CONTRACT_VERSION, case_id

    if "uuid_classification" in expected:
        assert record["uuid_classification"] == expected["uuid_classification"], case_id
        return

    if "smbios_read_error" in expected:
        assert record["smbios_read_error"] == expected["smbios_read_error"], case_id
        return

    if case["input"].get("operation") == "register_smbios_type":
        _assert_register_record_matches_schema(record, schema)

    identity = record.get("smbios_identity", record)
    if "identity_status" in expected:
        assert identity["identity_status"] == expected["identity_status"], case_id
    if "canonical_identifier" in expected:
        assert identity["canonical_identifier"] == expected["canonical_identifier"], case_id
    if expected.get("canonical_identifier_null"):
        assert identity["canonical_identifier"] is None, case_id
    if expected.get("device_model_id_null"):
        assert identity["device_model_id"] is None, case_id
    if expected.get("device_model_id_set"):
        assert identity["device_model_id"] is not None, case_id
        assert UUID_RE.fullmatch(identity["device_model_id"]), case_id
    if "fields" in expected:
        for field_name, value in expected["fields"].items():
            assert identity["fields"][field_name] == value, case_id
    if "unknown_fields" in expected:
        assert identity["unknown_fields"] == expected["unknown_fields"], case_id
    if "claim_origins" in expected:
        assert [c["claim_origin"] for c in identity["claims"]] == expected["claim_origins"], (
            case_id
        )

    if "distinct_model_from_case" in expected:
        other = results_by_case[expected["distinct_model_from_case"]]["record"][
            "smbios_identity"
        ]
        assert identity["device_model_id"] != other["device_model_id"], case_id
    if "same_model_as_case" in expected:
        other = results_by_case[expected["same_model_as_case"]]["record"][
            "smbios_identity"
        ]
        assert identity["device_model_id"] == other["device_model_id"], case_id


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_st01_fixture_case_replay(case_id: str) -> None:
    """Replay the fixture up to each planned ST01 case_id and verify exact case expectations."""
    fixture = _load_fixture()
    schema = _load_schema()
    store = SmbiosIdentifierStore()
    results_by_case: dict[str, dict[str, Any]] = {}

    target_case: dict[str, Any] | None = None
    for case in fixture["cases"]:
        case_input = copy.deepcopy(case["input"])
        snapshot = copy.deepcopy(case_input)
        res = store.apply(case_input)
        assert case_input == snapshot, f"{case['case_id']}: store.apply mutated input"
        results_by_case[case["case_id"]] = res
        if case["case_id"] == case_id:
            target_case = case
            break

    assert target_case is not None
    _assert_case_matches_expected(target_case, results_by_case[case_id], results_by_case, schema)


def test_replay_all_st01_fixture_cases_and_determinism() -> None:
    """Replay all SMB-001..SMB-026 cases sequentially, verify invariants and deterministic output."""
    fixture = _load_fixture()
    schema = _load_schema()
    digest_before = _fixture_digest()

    store = SmbiosIdentifierStore()
    results_by_case: dict[str, dict[str, Any]] = {}
    replay_summary: list[dict[str, str]] = []

    for case in fixture["cases"]:
        case_id = case["case_id"]
        case_input = copy.deepcopy(case["input"])
        res = store.apply(case_input)
        results_by_case[case_id] = copy.deepcopy(res)
        replay_summary.append(
            {
                "case_id": case_id,
                "disposition": res["disposition"],
                "reason": res["reason"],
            }
        )
        _assert_case_matches_expected(case, res, results_by_case, schema)

    assert [item["case_id"] for item in replay_summary] == list(EXPECTED_CASE_IDS)

    # Verify Type 2 baseboard and Type 3 chassis remain separate catalog identities.
    t2_board = results_by_case["SMB-007-BASEBOARD-CANDIDATE"]["record"]["smbios_identity"]
    t3_chassis = results_by_case["SMB-008-CHASSIS-CANDIDATE-SEPARATE"]["record"][
        "smbios_identity"
    ]
    assert t2_board["canonical_identifier"] == "type2:ASUSTeK Synthetic|PRIME SYNTH-B660"
    assert t3_chassis["canonical_identifier"] == "type3:Synthetic Chassis OEM|Desktop"
    assert t2_board["device_model_id"] != t3_chassis["device_model_id"]

    # Verify SMB-009, SMB-010, SMB-011 resolve to one product ID while keeping revision explicit.
    id_009 = results_by_case["SMB-009-VALID-MODEL-TYPE2"]["record"]["smbios_identity"][
        "device_model_id"
    ]
    id_010 = results_by_case["SMB-010-SAME-TUPLE-SAME-ID"]["record"]["smbios_identity"][
        "device_model_id"
    ]
    ident_011 = results_by_case["SMB-011-DIFFERENT-VERSION-SAME-PRODUCT"]["record"][
        "smbios_identity"
    ]
    assert id_009 == id_010 == ident_011["device_model_id"]
    assert ident_011["fields"]["baseboard_version"] == "Rev 2.0"
    assert (
        results_by_case["SMB-009-VALID-MODEL-TYPE2"]["record"]["smbios_identity"]["fields"][
            "baseboard_version"
        ]
        == "Rev 1.0"
    )
    assert id_009 in store.identities

    # Verify Type 4 processor part_number splits identity even with same manufacturer/version.
    proc_v1 = results_by_case["SMB-014-TYPE4-PROCESSOR-VALID"]["record"]["smbios_identity"]
    proc_v2 = results_by_case["SMB-015-TYPE4-DIFFERENT-PART-DISTINCT"]["record"][
        "smbios_identity"
    ]
    assert proc_v1["device_model_id"] != proc_v2["device_model_id"]

    # Verify Type 17 memory and Type 0 BIOS identifiers.
    mem = results_by_case["SMB-012-TYPE17-MEMORY-VALID"]["record"]["smbios_identity"]
    bios = results_by_case["SMB-016-TYPE0-BIOS-VALID"]["record"]["smbios_identity"]
    assert mem["fields"]["memory_size_mb"] == "16384"
    assert mem["fields"]["memory_type"] == "DDR4"
    assert mem["fields"]["memory_speed_mts"] == "3200"
    assert bios["fields"]["bios_release_date"] == "07/14/2026"

    # Second replay on a clean store must be strictly deterministic.
    second_store = SmbiosIdentifierStore()
    second_results = {
        case["case_id"]: copy.deepcopy(second_store.apply(copy.deepcopy(case["input"])))
        for case in fixture["cases"]
    }
    assert second_results == results_by_case
    assert _fixture_digest() == digest_before


def test_sentinel_and_placeholder_normalization_rules() -> None:
    """All documented OEM placeholders, NUL-padded strings, empties, and non-strings normalize safely."""
    for sentinel in SENTINEL_STRINGS:
        assert normalize_sentinel_string(sentinel) == (None, "oem_placeholder")
        assert normalize_sentinel_string(f"  \x00{sentinel.upper()}\x00  ") == (
            None,
            "oem_placeholder",
        )

    for empty_val in ("", "   ", "\x00\x00", " \x00 \t "):
        assert normalize_sentinel_string(empty_val) == (None, "empty")

    for non_str in (None, 42, True, [], {}):
        assert normalize_sentinel_string(non_str) == (None, "not_a_string")

    assert normalize_sentinel_string("  \x00Synthetic Board Co.\x00 ") == (
        "Synthetic Board Co.",
        None,
    )
    assert to_canonical_identifier("1", "SynthOEM", "SynthBox") == "type1:SynthOEM|SynthBox"


def test_board_system_and_chassis_candidates_remain_separate_even_with_same_names() -> None:
    """Identical manufacturer/product strings across SMBIOS types never collide or overwrite."""
    store = SmbiosIdentifierStore()
    schema = _load_schema()
    shared_mfg = "Synthetic Unified Corp"
    shared_prod = "SynthModel Z9"

    res_type1 = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_smbios_type",
            "smbios_type": "1",
            "system_manufacturer": shared_mfg,
            "system_product_name": shared_prod,
            "system_version": "1.0",
            "system_family": "SynthFamily",
            "evidence": _synthetic_evidence(),
            "claims": [],
        }
    )
    res_type2 = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_smbios_type",
            "smbios_type": "2",
            "baseboard_manufacturer": shared_mfg,
            "baseboard_product": shared_prod,
            "baseboard_version": "1.0",
            "evidence": _synthetic_evidence(),
            "claims": [],
        }
    )
    res_type3 = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_smbios_type",
            "smbios_type": "3",
            "chassis_manufacturer": shared_mfg,
            "chassis_type": shared_prod,
            "chassis_version": "1.0",
            "evidence": _synthetic_evidence(),
            "claims": [],
        }
    )

    for res in (res_type1, res_type2, res_type3):
        assert res["disposition"] == "accepted"
        _assert_register_record_matches_schema(res["record"], schema)

    id1 = res_type1["record"]["smbios_identity"]
    id2 = res_type2["record"]["smbios_identity"]
    id3 = res_type3["record"]["smbios_identity"]

    assert id1["canonical_identifier"] == f"type1:{shared_mfg}|{shared_prod}"
    assert id2["canonical_identifier"] == f"type2:{shared_mfg}|{shared_prod}"
    assert id3["canonical_identifier"] == f"type3:{shared_mfg}|{shared_prod}"

    assert len({id1["device_model_id"], id2["device_model_id"], id3["device_model_id"]}) == 3
    assert len(store.identities) == 3

    # Changing Type 1 system_version / system_family keeps the same device_model_id.
    res_type1_v2 = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_smbios_type",
            "smbios_type": "1",
            "system_manufacturer": shared_mfg,
            "system_product_name": shared_prod,
            "system_version": "2.0",
            "system_family": "SynthFamily-Pro",
            "evidence": _synthetic_evidence(),
            "claims": [],
        }
    )
    assert res_type1_v2["disposition"] == "accepted"
    assert (
        res_type1_v2["record"]["smbios_identity"]["device_model_id"]
        == id1["device_model_id"]
    )
    assert res_type1_v2["record"]["smbios_identity"]["fields"]["system_version"] == "2.0"


def test_partial_and_unmatched_records_never_mint_identity_or_enter_store() -> None:
    """Placeholders on either manufacturer or product produce partial/unmatched with null IDs."""
    store = SmbiosIdentifierStore()
    schema = _load_schema()

    cases = [
        (
            {
                "baseboard_manufacturer": "Default string",
                "baseboard_product": "SynthBoard OnlyProduct",
            },
            "partial",
            {"baseboard_manufacturer": "oem_placeholder"},
        ),
        (
            {
                "baseboard_manufacturer": "Synthetic OnlyMfg",
                "baseboard_product": "System Product Name",
            },
            "partial",
            {"baseboard_product": "oem_placeholder"},
        ),
        (
            {
                "baseboard_manufacturer": "None",
                "baseboard_product": "",
            },
            "unmatched",
            {"baseboard_manufacturer": "oem_placeholder", "baseboard_product": "empty"},
        ),
    ]

    for overrides, expected_status, expected_unknowns in cases:
        res = store.apply(_base_register_type2(**overrides))
        assert res["disposition"] == "accepted"
        _assert_register_record_matches_schema(res["record"], schema)
        ident = res["record"]["smbios_identity"]
        assert ident["identity_status"] == expected_status
        assert ident["device_model_id"] is None
        assert ident["canonical_identifier"] is None
        assert ident["unknown_fields"] == expected_unknowns

    # Non-string input field in normalize_smbios_type reports explicit not_a_string unknown.
    non_str_res = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "normalize_smbios_type",
            "smbios_type": "2",
            "baseboard_manufacturer": "Synthetic OnlyMfg",
            "baseboard_product": 12345,
        }
    )
    assert non_str_res["disposition"] == "accepted"
    assert non_str_res["record"]["identity_status"] == "partial"
    assert non_str_res["record"]["device_model_id"] is None
    assert non_str_res["record"]["unknown_fields"] == {"baseboard_product": "not_a_string"}

    assert store.identities == {}


def test_uuid_classification_covers_all_variants_and_always_excludes_unit_telemetry() -> None:
    """Every UUID variant stays excluded from hardware_catalog, including invalid/non-string inputs."""
    store = SmbiosIdentifierStore()
    samples = [
        ("00000000-0000-0000-0000-000000000000", "unknown_zero"),
        ("ffffffff-ffff-ffff-ffff-ffffffffffff", "unknown_ff"),
        ("  03000000-aabb-ccdd-eeff-001122334455  ", "unknown_legacy_byteorder"),
        ("550e8400-e29b-41d4-a716-446655440000", "valid_unit_uuid"),
        ("not-a-valid-uuid", "invalid_uuid"),
        (None, "invalid_uuid"),
        (12345, "invalid_uuid"),
    ]
    for raw_uuid, expected_status in samples:
        assert normalize_uuid_status(raw_uuid) == {
            "status": expected_status,
            "unit_telemetry_excluded": True,
        }
        res = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "classify_smbios_uuid",
                "uuid": raw_uuid,
            }
        )
        assert res["disposition"] == "accepted"
        assert res["record"]["uuid_classification"] == {
            "status": expected_status,
            "unit_telemetry_excluded": True,
        }


def test_forbidden_keys_and_collection_boundaries_fail_closed() -> None:
    """Collection boundaries and recursive unit/tenant/serial/SKU/UUID key detection fail closed."""
    store = SmbiosIdentifierStore()

    for bad_collection in ("user_data", "software_catalog", "invalid_collection"):
        res = store.apply(_base_register_type2(target_collection=bad_collection))
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    # Verify every key in FORBIDDEN_KEYS plus serial-substring keys triggers refusal when non-None.
    for key in sorted(FORBIDDEN_KEYS | {"motherboard_serial_tag"}):
        res = store.apply(_base_register_type2(**{key: f"synthetic-placeholder-{key}"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    # Nested forbidden keys inside claims or evidence are also caught recursively.
    nested_in_evidence = store.apply(
        _base_register_type2(
            evidence=_synthetic_evidence(extra={"chassis_serial_number": "SYNTH-NESTED-SN"})
        )
    )
    assert nested_in_evidence == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["chassis_serial_number"],
    }

    # Explicit None for a forbidden key does not leak a value and is not flagged.
    assert find_forbidden_keys({"system_uuid": None, "claims": [{"value": {"sku": None}}]}) == []
    assert store.identities == {}


@pytest.mark.parametrize(
    ("request_payload", "expected_result"),
    [
        (
            {"target_collection": COLLECTION, "operation": "merge_smbios"},
            {"disposition": "refused", "reason": "unknown_operation"},
        ),
        (
            {"target_collection": COLLECTION, "operation": "register_smbios_type"},
            {"disposition": "refused", "reason": "missing_smbios_type"},
        ),
        (
            {
                "target_collection": COLLECTION,
                "operation": "register_smbios_type",
                "smbios_type": 2,
            },
            {"disposition": "refused", "reason": "unsupported_smbios_type"},
        ),
        (
            {
                "target_collection": COLLECTION,
                "operation": "register_smbios_type",
                "smbios_type": "99",
            },
            {"disposition": "refused", "reason": "unsupported_smbios_type"},
        ),
        (
            _base_register_type2(system_product_name="CrossTypeLeak"),
            {"disposition": "refused", "reason": "unexpected_smbios_field"},
        ),
        (
            _base_register_type2(raw_evidence="not-a-dict"),
            {
                "disposition": "refused",
                "reason": "normalization_contradiction",
                "field": "raw_evidence",
            },
        ),
        (
            _base_register_type2(raw_evidence={"unknown_key": "Synthetic"}),
            {
                "disposition": "refused",
                "reason": "normalization_contradiction",
                "field": "unknown_key",
            },
        ),
        (
            _base_register_type2(evidence=[]),
            {"disposition": "refused", "reason": "missing_rights_evidence"},
        ),
        (
            _base_register_type2(evidence=["not-a-dict"]),
            {"disposition": "refused", "reason": "invalid_rights_evidence"},
        ),
        (
            _base_register_type2(evidence=_synthetic_evidence(rights="unknown")),
            {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"},
        ),
        (
            _base_register_type2(evidence=_synthetic_evidence(rights="cleared", terms="   ")),
            {"disposition": "refused", "reason": "cleared_rights_require_terms"},
        ),
        (
            _base_register_type2(
                evidence=_synthetic_evidence(retrieved_at="2026-02-01 00:00:00")
            ),
            {"disposition": "refused", "reason": "invalid_rights_evidence"},
        ),
        (
            _base_register_type2(evidence=_synthetic_evidence(kind="  ")),
            {"disposition": "refused", "reason": "invalid_rights_evidence"},
        ),
        (
            _base_register_type2(claims="not-a-list"),
            {"disposition": "refused", "reason": "invalid_claims_shape"},
        ),
        (
            _base_register_type2(
                claims=[
                    {
                        "claim_id": "clm-bad-origin",
                        "field": "board_name",
                        "value": "SynthBoard",
                        "claim_origin": "guessed",
                        "source_id": "test-src",
                        "recorded_at": "2026-02-01T00:00:00Z",
                    }
                ]
            ),
            {"disposition": "refused", "reason": "invalid_claim_origin"},
        ),
        (
            _base_register_type2(
                claims=[
                    {
                        "claim_id": "clm-bad-ts",
                        "field": "board_name",
                        "value": "SynthBoard",
                        "claim_origin": "inferred",
                        "source_id": "test-src",
                        "recorded_at": "2026-02-01",
                    }
                ]
            ),
            {"disposition": "refused", "reason": "invalid_claim_timestamp"},
        ),
        (
            {
                "target_collection": COLLECTION,
                "operation": "report_smbios_read_error",
                "smbios_type": "1",
                "error_kind": "timeout",
            },
            {"disposition": "refused", "reason": "invalid_read_error_kind"},
        ),
        (
            {
                "target_collection": COLLECTION,
                "operation": "report_smbios_read_error",
                "smbios_type": "99",
                "error_kind": "unavailable",
            },
            {"disposition": "refused", "reason": "unsupported_smbios_type"},
        ),
    ],
)
def test_refusal_invariants_fail_closed_with_zero_side_effects(
    request_payload: dict[str, Any], expected_result: dict[str, Any]
) -> None:
    """Every malformed, unapproved, or contradictory SMBIOS operation fails closed."""
    store = SmbiosIdentifierStore()
    res = store.apply(request_payload)
    assert res == expected_result
    assert store.identities == {}


def test_cleared_rights_equivalent_raw_evidence_inferred_claims_and_unavailable_read_error() -> None:
    """Verify cleared rights with explicit terms, equivalent raw_evidence normalization, and unavailable read error."""
    store = SmbiosIdentifierStore()
    schema = _load_schema()

    res = store.apply(
        _base_register_type2(
            baseboard_manufacturer="Synthetic Example Board Co.",
            baseboard_product="To Be Filled By O.E.M.",
            raw_evidence={
                "baseboard_manufacturer": "  \x00Synthetic Example Board Co.\x00  ",
                "baseboard_product": "Not Specified",
            },
            evidence=_synthetic_evidence(
                rights="cleared",
                terms="CC0-1.0 synthetic hardware catalog test fixture",
            ),
            claims=[
                {
                    "field": "board_family",
                    "value": "Synth-B660",
                    "claim_origin": "inferred",
                    "source_id": "heuristic-test-source",
                    "recorded_at": "2026-02-06T12:00:00Z",
                }
            ],
        )
    )
    assert res["disposition"] == "accepted"
    _assert_register_record_matches_schema(res["record"], schema)
    ident = res["record"]["smbios_identity"]
    assert ident["identity_status"] == "partial"
    assert ident["unknown_fields"] == {"baseboard_product": "oem_placeholder"}
    assert ident["claims"][0]["claim_id"] == "claim-1"
    assert ident["claims"][0]["claim_origin"] == "inferred"

    # Unavailable read error across all supported SMBIOS types keeps fields unknown with no escalation.
    for smbios_type in sorted(SUPPORTED_SMBIOS_TYPES):
        assert smbios_type in TYPE_FIELDS
        err_res = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "report_smbios_read_error",
                "smbios_type": smbios_type,
                "error_kind": "unavailable",
            }
        )
        assert err_res["disposition"] == "accepted"
        assert err_res["record"]["smbios_read_error"] == {
            "smbios_type": smbios_type,
            "error_kind": "unavailable",
            "fields_unknown": True,
            "elevated_attempted": False,
        }
