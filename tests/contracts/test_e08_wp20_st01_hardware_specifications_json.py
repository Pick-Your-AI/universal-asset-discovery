"""Offline contract tests for UAD-E08-WP20-T01-ST01 (#620).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/hardware-specifications.json`` against
``schemas/hardware-catalog/hardware-specifications/e08_wp20_hardware_specifications.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 25 documented ST01/T01 cases (``HS-001-REGISTER-PRODUCT-WITH-POWER-AND-ENERGY``
  through ``HS-025-FORBIDDEN-TARGET-COLLECTION-REFUSED``) replayed sequentially
  and verified against ``schema.v1.json`` and exact expected outcomes/refusals
- Watts vs watt-hours (``power`` vs ``energy``) exact ``Decimal`` scaling,
  raw value/unit preservation, and ``incompatible_unit_dimension`` refusals
- Base vs boost clocks, canonical condition scoping, ``non_comparable_conditions``
  refusals, contradiction flagging without averaging, and in-place source
  correction resolution
- SI decimal vs IEC binary capacity normalization, ``ambiguous_unit_standard``
  refusals, and non-conflation of ``1 TB`` vs ``1 TiB``
- Explicit ``unknown`` claims with ``null`` values, zero family-average gap
  filling, and ``family_average_fill_forbidden`` refusals
- ``hardware_catalog`` collection boundary, recursive unit-serial/tenant/device
  exclusion, licensing/curation gates, and zero published source bytes

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import math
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
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-specifications.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "hardware-specifications"
    / "e08_wp20_hardware_specifications.py"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "hardware-specifications" / "schema.v1.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "hardware-specifications"
    / "test_e08_wp20_hardware_specifications.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-specifications.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP20-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "HS-001-REGISTER-PRODUCT-WITH-POWER-AND-ENERGY",
    "HS-002-WATTS-VS-WATT-HOURS-POWER-REFUSED",
    "HS-003-WATT-HOURS-VS-WATTS-ENERGY-REFUSED",
    "HS-004-RECORD-SUSTAINED-TDP-WATTS",
    "HS-005-COMPARE-WATTS-VS-WATT-HOURS-REFUSED",
    "HS-006-BASE-CLOCK-GHZ-NORMALIZATION",
    "HS-007-BASE-CLOCK-MHZ-AGREES-PRESERVES-RAW",
    "HS-008-BOOST-CLOCK-SEPARATE-CONDITION-NO-CONFLICT",
    "HS-009-COMPARE-BASE-VS-BOOST-NON-COMPARABLE-REFUSED",
    "HS-010-CONTRADICTORY-BOOST-CLOCK-FLAGGED-NOT-AVERAGED",
    "HS-011-SOURCE-CORRECTION-RESOLVES-CONTRADICTION",
    "HS-012-DECIMAL-CAPACITY-1TB-VS-1000GB-AGREE",
    "HS-013-BINARY-CAPACITY-1GIB-VS-1024MIB-AGREE",
    "HS-014-DECIMAL-TB-VS-BINARY-TIB-NOT-CONFLATED",
    "HS-015-AMBIGUOUS-CAPACITY-STANDARD-REFUSED",
    "HS-016-UNKNOWN-CLAIM-EXPLICIT-NO-FAMILY-AVERAGE",
    "HS-017-UNKNOWN-CLAIM-WITH-NUMERIC-VALUE-REFUSED",
    "HS-018-FAMILY-AVERAGE-FILL-ATTEMPT-REFUSED",
    "HS-019-UNPROVEN-SPEC-AND-UNAPPROVED-LICENSE-DRAFT",
    "HS-020-PUBLISH-UNAPPROVED-LICENSE-REFUSED",
    "HS-021-PUBLISH-CONTRADICTORY-CURATED-REFUSED",
    "HS-022-PUBLISH-CLEARED-SUBJECT-ACCEPTED",
    "HS-023-RAW-SOURCE-BYTES-REFUSED",
    "HS-024-FORBIDDEN-UNIT-SERIAL-TENANT-REFUSED",
    "HS-025-FORBIDDEN-TARGET-COLLECTION-REFUSED",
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


_HS_MOD = _load_module("uad_e08_wp20_st01_hardware_specifications", MODULE_PATH)

ALL_LICENSE_STATES: frozenset[str] = _HS_MOD.ALL_LICENSE_STATES
APPROVED_LICENSE_STATES: frozenset[str] = _HS_MOD.APPROVED_LICENSE_STATES
COLLECTION: str = _HS_MOD.COLLECTION
CONTRACT_VERSION: str = _HS_MOD.CONTRACT_VERSION
ENERGY_FACTORS: dict[str, Any] = _HS_MOD.ENERGY_FACTORS
FAMILY_AVG_TRUE_KEYS: frozenset[str] = _HS_MOD.FAMILY_AVG_TRUE_KEYS
FORBIDDEN_KEYS: frozenset[str] = _HS_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _HS_MOD.FORBIDDEN_KEY_SUBSTRINGS
FREQUENCY_FACTORS: dict[str, Any] = _HS_MOD.FREQUENCY_FACTORS
IEC_CAPACITY_FACTORS: dict[str, Any] = _HS_MOD.IEC_CAPACITY_FACTORS
POWER_FACTORS: dict[str, Any] = _HS_MOD.POWER_FACTORS
REJECTED_LICENSE_STATES: frozenset[str] = _HS_MOD.REJECTED_LICENSE_STATES
SI_CAPACITY_FACTORS: dict[str, Any] = _HS_MOD.SI_CAPACITY_FACTORS
SOURCE_BYTE_KEYS: frozenset[str] = _HS_MOD.SOURCE_BYTE_KEYS
SPEC_SUBJECT_NAMESPACE: uuid.UUID = _HS_MOD.SPEC_SUBJECT_NAMESPACE
VALID_CLAIM_STATUSES: frozenset[str] = _HS_MOD.VALID_CLAIM_STATUSES
VALID_SPEC_TYPES: frozenset[str] = _HS_MOD.VALID_SPEC_TYPES
HardwareSpecificationStore = _HS_MOD.HardwareSpecificationStore
find_forbidden_keys = _HS_MOD.find_forbidden_keys
find_unapproved_source_bytes = _HS_MOD.find_unapproved_source_bytes

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _assert_conforms_to_schema(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a hardware-specifications record against schema.v1.json."""
    assert set(record.keys()) == set(schema["required"])
    assert record["contract_version"] == CONTRACT_VERSION
    assert record["collection"] == COLLECTION == "hardware_catalog"

    subj_schema = schema["properties"]["subject"]
    subj = record["subject"]
    assert set(subj.keys()) == set(subj_schema["required"])
    assert isinstance(subj["subject_id"], str) and subj["subject_id"]
    assert UUID_RE.fullmatch(subj["subject_uuid"])
    expected_uuid = str(
        uuid.uuid5(SPEC_SUBJECT_NAMESPACE, f"{subj['subject_type']}:{subj['subject_id']}")
    )
    assert subj["subject_uuid"] == expected_uuid
    assert subj["subject_type"] in subj_schema["properties"]["subject_type"]["enum"]
    assert isinstance(subj["manufacturer_id"], str) and subj["manufacturer_id"]
    assert isinstance(subj["model_slug"], str) and subj["model_slug"]
    assert subj["source_bytes_published"] is False
    assert isinstance(subj["published"], bool)
    assert isinstance(subj["rights_cleared"], bool)
    assert isinstance(subj["has_contradictory_specs"], bool)

    defs = schema["$defs"]
    assert subj["license_state"] in defs["license_state"]["enum"]

    if subj["curation"] is not None:
        cur_schema = subj_schema["properties"]["curation"]
        assert set(subj["curation"].keys()) == set(cur_schema["required"])
        assert isinstance(subj["curation"]["curated_by"], str) and subj["curation"]["curated_by"]
        assert (
            subj["curation"]["curation_status"]
            in cur_schema["properties"]["curation_status"]["enum"]
        )
        assert isinstance(subj["curation"]["curated_at"], str) and subj["curation"]["curated_at"]

    ev_schema = defs["evidence_item"]
    assert isinstance(subj["evidence"], list) and len(subj["evidence"]) >= 1
    for ev in subj["evidence"]:
        assert set(ev.keys()) == set(ev_schema["required"])
        assert ev["rights"] in ev_schema["properties"]["rights"]["enum"]
        assert ev["license_state"] in defs["license_state"]["enum"]
        assert ev["source_bytes_published"] is False

    claim_schema = defs["spec_claim"]
    for claim in subj["spec_claims"]:
        assert set(claim.keys()) == set(claim_schema["required"])
        assert claim["spec_type"] in claim_schema["properties"]["spec_type"]["enum"]
        assert claim["status"] in claim_schema["properties"]["status"]["enum"]
        assert claim["unit_standard"] in claim_schema["properties"]["unit_standard"]["enum"]
        assert isinstance(claim["condition"], dict) and len(claim["condition"]) >= 1
        assert isinstance(claim["condition_key"], str) and claim["condition_key"]
        assert isinstance(claim["source_id"], str) and claim["source_id"]
        assert isinstance(claim["source_revision"], str) and claim["source_revision"]
        assert claim["license_state"] in defs["license_state"]["enum"]

    res_schema = defs["spec_resolution"]
    conf_schema = defs["conflicting_value"]
    raw_entry_schema = conf_schema["properties"]["raw_entries"]["items"]
    for res in subj["spec_resolutions"]:
        assert set(res.keys()) == set(res_schema["required"])
        assert res["spec_type"] in res_schema["properties"]["spec_type"]["enum"]
        assert res["consensus_status"] in res_schema["properties"]["consensus_status"]["enum"]
        assert res["family_average_used"] is False
        assert isinstance(res["contradiction_flagged"], bool)
        assert isinstance(res["claim_count"], int) and res["claim_count"] >= 1
        assert len(res["claim_ids"]) >= 1
        assert len(res["source_ids"]) >= 1
        for conf in res["conflicting_values"]:
            assert set(conf.keys()) == set(conf_schema["required"])
            assert conf["unit_standard"] in conf_schema["properties"]["unit_standard"]["enum"]
            assert isinstance(conf["raw_entries"], list) and len(conf["raw_entries"]) >= 1
            for entry in conf["raw_entries"]:
                assert set(entry.keys()) == set(raw_entry_schema["required"])
                assert entry["status"] in raw_entry_schema["properties"]["status"]["enum"]


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_subject",
        "subject_type": "product",
        "subject_id": "uad-hw-prod:synth-example-device",
        "manufacturer_id": "mfr-synth-example",
        "model_slug": "synth-example-device",
        "product_family_id": "fam-synth-example",
        "registered_at": "2026-02-01T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "evidence": [
            {
                "issuer_id": "issuer:synthetic-example",
                "kind": "synthetic_spec",
                "source": "synthetic:example/device-spec",
                "rights": "synthetic",
                "license_state": "rights_cleared_synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "spec_claims": [],
    }
    op.update(overrides)
    return op


def _replay_all_cases() -> list[dict[str, Any]]:
    """Replay all 25 fixture cases sequentially through a fresh store."""
    store = HardwareSpecificationStore()
    outcomes: list[dict[str, Any]] = []
    for case in CASES:
        before_subjects = copy.deepcopy(store.subjects)
        result = copy.deepcopy(store.apply(copy.deepcopy(case["input"])))
        outcomes.append(
            {
                "case_id": case["case_id"],
                "expected": case["expected"],
                "result": result,
                "state_mutated": store.subjects != before_subjects,
                "store_subjects_snapshot": copy.deepcopy(store.subjects),
            }
        )
    return outcomes


def _assert_case_outcome(
    case_id: str,
    expected: dict[str, Any],
    result: dict[str, Any],
    *,
    state_mutated: bool | None = None,
) -> None:
    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        if state_mutated is not None:
            assert state_mutated is False, f"{case_id}: refused op must not mutate store"
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    assert result["reason"] == "ok", case_id
    assert result["collection"] == COLLECTION, case_id

    if "record" in result:
        record = result["record"]
        _assert_conforms_to_schema(record, SCHEMA)
        assert find_forbidden_keys(record) == [], case_id
        assert find_unapproved_source_bytes(record) == [], case_id
        subj = record["subject"]

        if "claim_count" in expected:
            assert len(subj["spec_claims"]) == expected["claim_count"], case_id
        if "has_contradictory_specs" in expected:
            assert subj["has_contradictory_specs"] is expected["has_contradictory_specs"], case_id
        if "published" in expected:
            assert subj["published"] is expected["published"], case_id
        if "rights_cleared" in expected:
            assert subj["rights_cleared"] is expected["rights_cleared"], case_id
        if "license_state" in expected:
            assert subj["license_state"] == expected["license_state"], case_id
        if "source_bytes_published" in expected:
            assert subj["source_bytes_published"] is expected["source_bytes_published"], case_id
        if "curation_status" in expected:
            assert subj["curation"] is not None, case_id
            assert subj["curation"]["curation_status"] == expected["curation_status"], case_id

        if "claims_check" in expected:
            claims_by_id = {c["claim_id"]: c for c in subj["spec_claims"]}
            for check in expected["claims_check"]:
                actual = claims_by_id[check["claim_id"]]
                for key, val in check.items():
                    assert actual[key] == val, f"{case_id}:{check['claim_id']}:{key}"

        if "resolution_check" in expected:
            rc = expected["resolution_check"]
            cond_key = json.dumps(rc["condition"], sort_keys=True, separators=(",", ":"))
            matched = [
                r
                for r in subj["spec_resolutions"]
                if r["spec_name"] == rc["spec_name"] and r["condition_key"] == cond_key
            ]
            assert len(matched) == 1, case_id
            actual_res = matched[0]
            for key, val in rc.items():
                if key == "conflicting_normalized_values":
                    actual_vals = sorted(
                        cv["normalized_value"] for cv in actual_res["conflicting_values"]
                    )
                    assert actual_vals == sorted(val), case_id
                else:
                    assert actual_res[key] == val, f"{case_id}:res:{key}"

    if "claim_normalized_value" in expected:
        assert result["claim"]["normalized_value"] == expected["claim_normalized_value"], case_id
    if "claim_normalized_unit" in expected:
        assert result["claim"]["normalized_unit"] == expected["claim_normalized_unit"], case_id


_REPLAY_OUTCOMES = _replay_all_cases()
_REPLAY_BY_ID: dict[str, dict[str, Any]] = {
    entry["case_id"]: entry for entry in _REPLAY_OUTCOMES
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
        ROOT / "schemas" / "hardware-catalog" / "hardware-specifications",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_no_secrets_in_deliverables() -> None:
    for py_path in (MODULE_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    assert top_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_mod = node.module.split(".")[0]
                assert top_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
                )

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-specifications.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        expected = case["expected"]
        assert isinstance(expected, dict)
        assert expected["disposition"] in {"accepted", "refused"}
        assert isinstance(expected["reason"], str) and expected["reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "hardware-specifications.json" in prompt_text
    assert "hardware-specifications.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 digest and replay determinism across independent runs.
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    second_outcomes = _replay_all_cases()
    assert second_outcomes == _REPLAY_OUTCOMES


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_sequential(case_id: str) -> None:
    entry = _REPLAY_BY_ID[case_id]
    _assert_case_outcome(
        case_id,
        entry["expected"],
        entry["result"],
        state_mutated=entry["state_mutated"],
    )


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if c["input"].get("operation") == "register_subject"],
    ids=lambda c: c["case_id"],
)
def test_replay_register_cases_in_isolated_store(case: dict[str, Any]) -> None:
    """Every register_subject fixture case produces identical output in a fresh store."""
    store = HardwareSpecificationStore()
    result = store.apply(copy.deepcopy(case["input"]))
    _assert_case_outcome(case["case_id"], case["expected"], result)
    assert len(store.subjects) == 1


# -------------------------------------------------------- ST01 invariant & edge checks


def test_watts_vs_watt_hours_all_units_and_refusals() -> None:
    store = HardwareSpecificationStore()
    claims = [
        {
            "claim_id": f"c-pwr-{unit}",
            "spec_name": f"power_spec_{unit}",
            "spec_type": "power",
            "value": "2.5",
            "unit": unit,
            "condition": {"load": "test"},
            "source_id": "src-synth-a",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        }
        for unit in POWER_FACTORS
    ] + [
        {
            "claim_id": f"c-eng-{unit}",
            "spec_name": f"energy_spec_{unit}",
            "spec_type": "energy",
            "value": "2.5",
            "unit": unit,
            "condition": {"battery": "test"},
            "source_id": "src-synth-a",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        }
        for unit in ENERGY_FACTORS
    ]
    reg = store.apply(_base_register_op(spec_claims=claims))
    assert reg["disposition"] == "accepted"
    by_id = {c["claim_id"]: c for c in reg["record"]["subject"]["spec_claims"]}

    assert by_id["c-pwr-mW"]["normalized_value"] == "0.0025"
    assert by_id["c-pwr-mW"]["normalized_unit"] == "W"
    assert by_id["c-pwr-mW"]["raw_value"] == "2.5"
    assert by_id["c-pwr-mW"]["raw_unit"] == "mW"
    assert by_id["c-pwr-W"]["normalized_value"] == "2.5"
    assert by_id["c-pwr-kW"]["normalized_value"] == "2500"

    assert by_id["c-eng-mWh"]["normalized_value"] == "0.0025"
    assert by_id["c-eng-mWh"]["normalized_unit"] == "Wh"
    assert by_id["c-eng-Wh"]["normalized_value"] == "2.5"
    assert by_id["c-eng-kWh"]["normalized_value"] == "2500"

    # Cross-dimension recording & comparison refusals (all power vs energy combinations).
    for bad_spec_type, bad_unit in (
        ("power", "mWh"),
        ("power", "Wh"),
        ("power", "kWh"),
        ("energy", "mW"),
        ("energy", "W"),
        ("energy", "kW"),
        ("power", "GHz"),
        ("frequency", "W"),
        ("capacity", "MHz"),
    ):
        refused = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "subject_id": "uad-hw-prod:synth-example-device",
            "claim": {
                "claim_id": f"c-bad-{bad_spec_type}-{bad_unit}",
                "spec_name": "bad_dim_spec",
                "spec_type": bad_spec_type,
                "value": 10,
                "unit": bad_unit,
                "condition": {"scope": "test"},
                "source_id": "src-synth-a",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        })
        assert refused == {"disposition": "refused", "reason": "incompatible_unit_dimension"}

    cmp_refused = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-example-device",
        "claim_id_a": "c-pwr-W",
        "claim_id_b": "c-eng-Wh",
    })
    assert cmp_refused == {"disposition": "refused", "reason": "incompatible_unit_dimension"}


def test_base_vs_boost_clocks_conditions_contradiction_and_curation() -> None:
    store = HardwareSpecificationStore()
    reg = store.apply(_base_register_op(
        subject_id="uad-hw-prod:synth-clock-test",
        model_slug="synth-clock-test",
        spec_claims=[
            {
                "claim_id": "clk-base-hz",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": 3600000000,
                "unit": "Hz",
                "condition": {"clock_mode": "base", "rail": "core"},
                "source_id": "src-synth-1",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "clk-base-khz",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": 3600000,
                "unit": "kHz",
                "condition": {"rail": "core", "clock_mode": "base"},
                "source_id": "src-synth-2",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "clk-boost-1",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": "5.0",
                "unit": "GHz",
                "condition": {"clock_mode": "boost", "rail": "core"},
                "source_id": "src-synth-1",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "clk-boost-2",
                "spec_name": "clock_frequency",
                "spec_type": "frequency",
                "value": 5200,
                "unit": "MHz",
                "condition": {"clock_mode": "boost", "rail": "core"},
                "source_id": "src-synth-2",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
            {
                "claim_id": "mem-clk",
                "spec_name": "memory_clock",
                "spec_type": "frequency",
                "value": 2400,
                "unit": "MHz",
                "condition": {"clock_mode": "base", "rail": "core"},
                "source_id": "src-synth-1",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        ],
    ))
    assert reg["disposition"] == "accepted"
    assert reg["record"]["subject"]["has_contradictory_specs"] is True

    # Condition key insertion order is canonicalized so base Hz and kHz agree.
    eq = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "claim_id_a": "clk-base-hz",
        "claim_id_b": "clk-base-khz",
    })
    assert eq["disposition"] == "accepted"
    assert eq["comparison"]["outcome"] == "equivalent"
    assert eq["comparison"]["averaged"] is False

    # Distinct condition and distinct spec_name comparisons refuse cleanly.
    assert store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "claim_id_a": "clk-base-hz",
        "claim_id_b": "clk-boost-1",
    }) == {"disposition": "refused", "reason": "non_comparable_conditions"}

    assert store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "claim_id_a": "clk-base-hz",
        "claim_id_b": "mem-clk",
    }) == {"disposition": "refused", "reason": "non_comparable_spec_name"}

    # Filtered resolve_specifications returns only requested condition scope without averaging.
    filtered = store.apply({
        "operation": "resolve_specifications",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "spec_name": "clock_frequency",
        "condition": {"clock_mode": "boost", "rail": "core"},
    })
    assert filtered["disposition"] == "accepted"
    assert len(filtered["resolution"]["resolutions"]) == 1
    boost_res = filtered["resolution"]["resolutions"][0]
    assert boost_res["consensus_status"] == "contradictory"
    assert boost_res["resolved_value"] is None
    assert boost_res["contradiction_flagged"] is True
    assert len(boost_res["conflicting_values"]) == 2

    # Clean curated publish is blocked while contradictory, whereas disputed publish is allowed.
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_subject",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "curated_by": "curator:synthetic-tester",
        "curation_status": "curated",
        "curated_at": "2026-02-02T00:00:00Z",
    }) == {"disposition": "refused", "reason": "contradictory_spec_conflict"}

    disputed = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_subject",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "curated_by": "curator:synthetic-tester",
        "curation_status": "disputed",
        "curated_at": "2026-02-02T00:00:00Z",
    })
    assert disputed["disposition"] == "accepted"
    assert disputed["record"]["subject"]["published"] is True
    assert disputed["record"]["subject"]["curation"]["curation_status"] == "disputed"

    # In-place source correction resolves the contradiction cleanly.
    corrected = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-clock-test",
        "claim": {
            "claim_id": "clk-boost-2",
            "spec_name": "clock_frequency",
            "spec_type": "frequency",
            "value": 5000,
            "unit": "MHz",
            "condition": {"clock_mode": "boost", "rail": "core"},
            "source_id": "src-synth-2",
            "source_revision": "r2",
            "status": "verified",
            "recorded_at": "2026-02-03T00:00:00Z",
        },
    })
    assert corrected["disposition"] == "accepted"
    assert corrected["record"]["subject"]["has_contradictory_specs"] is False


def test_decimal_vs_binary_capacity_all_units_and_ambiguous_standard_refused() -> None:
    store = HardwareSpecificationStore()
    claims: list[dict[str, Any]] = []
    for unit, factor in SI_CAPACITY_FACTORS.items():
        claims.append({
            "claim_id": f"cap-si-{unit}",
            "spec_name": f"si_{unit}",
            "spec_type": "capacity",
            "value": 2,
            "unit": unit,
            "unit_standard": "si_decimal",
            "condition": {"scope": "decimal"},
            "source_id": "src-synth",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        })
        assert factor >= 1

    for unit, factor in IEC_CAPACITY_FACTORS.items():
        claims.append({
            "claim_id": f"cap-iec-{unit}",
            "spec_name": f"iec_{unit}",
            "spec_type": "capacity",
            "value": 2,
            "unit": unit,
            "unit_standard": "iec_binary",
            "condition": {"scope": "binary"},
            "source_id": "src-synth",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-01T00:00:00Z",
        })
        assert factor >= 1

    reg = store.apply(_base_register_op(
        subject_id="uad-hw-prod:synth-cap-matrix",
        model_slug="synth-cap-matrix",
        spec_claims=claims,
    ))
    assert reg["disposition"] == "accepted"
    by_id = {c["claim_id"]: c for c in reg["record"]["subject"]["spec_claims"]}
    for unit, factor in SI_CAPACITY_FACTORS.items():
        assert by_id[f"cap-si-{unit}"]["normalized_value"] == str(2 * int(factor))
        assert by_id[f"cap-si-{unit}"]["normalized_unit"] == "byte"
        assert by_id[f"cap-si-{unit}"]["unit_standard"] == "si_decimal"
    for unit, factor in IEC_CAPACITY_FACTORS.items():
        assert by_id[f"cap-iec-{unit}"]["normalized_value"] == str(2 * int(factor))
        assert by_id[f"cap-iec-{unit}"]["normalized_unit"] == "byte"
        assert by_id[f"cap-iec-{unit}"]["unit_standard"] == "iec_binary"

    # Cross-standard mismatches & invalid unit_standard values fail closed.
    for unit, std in (
        ("KB", "iec_binary"),
        ("MB", "iec_binary"),
        ("GB", "iec_binary"),
        ("TB", "iec_binary"),
        ("PB", "iec_binary"),
        ("KiB", "si_decimal"),
        ("MiB", "si_decimal"),
        ("GiB", "si_decimal"),
        ("TiB", "si_decimal"),
        ("PiB", "si_decimal"),
        ("GB", "jedec_hybrid"),
    ):
        bad = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "subject_id": "uad-hw-prod:synth-cap-matrix",
            "claim": {
                "claim_id": f"cap-bad-{unit}-{std}",
                "spec_name": "storage_capacity",
                "spec_type": "capacity",
                "value": 1,
                "unit": unit,
                "unit_standard": std,
                "condition": {"scope": "raw"},
                "source_id": "src-synth",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        })
        assert bad == {"disposition": "refused", "reason": "ambiguous_unit_standard"}


def test_unknown_claim_and_family_average_refusal_variants() -> None:
    store = HardwareSpecificationStore()
    store.apply(_base_register_op(
        subject_id="uad-hw-prod:synth-sib-1",
        model_slug="synth-sib-1",
        product_family_id="fam-synth-shared",
        spec_claims=[
            {
                "claim_id": "c-sib-1",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 45,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "source_id": "src-synth",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ],
    ))
    store.apply(_base_register_op(
        subject_id="uad-hw-prod:synth-sib-2",
        model_slug="synth-sib-2",
        product_family_id="fam-synth-shared",
        spec_claims=[
            {
                "claim_id": "c-sib-2",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": None,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "source_id": "src-synth",
                "source_revision": "r1",
                "status": "unknown",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ],
    ))

    # Unknown claim compared with known claim under same condition yields outcome="unknown".
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:synth-sib-2",
        "claim": {
            "claim_id": "c-sib-2-known",
            "spec_name": "tdp",
            "spec_type": "power",
            "value": 35,
            "unit": "W",
            "condition": {"power_profile": "sustained"},
            "source_id": "src-synth-2",
            "source_revision": "r1",
            "status": "verified",
            "recorded_at": "2026-02-02T00:00:00Z",
        },
    })
    cmp_unk = store.apply({
        "operation": "compare_spec_claims",
        "subject_id": "uad-hw-prod:synth-sib-2",
        "claim_id_a": "c-sib-2",
        "claim_id_b": "c-sib-2-known",
    })
    assert cmp_unk["disposition"] == "accepted"
    assert cmp_unk["comparison"]["outcome"] == "unknown"
    assert cmp_unk["comparison"]["averaged"] is False

    # Every family-average backfill flag or origin is refused.
    for key in sorted(FAMILY_AVG_TRUE_KEYS):
        assert store.apply({
            "operation": "resolve_specifications",
            "subject_id": "uad-hw-prod:synth-sib-2",
            key: True,
        }) == {"disposition": "refused", "reason": "family_average_fill_forbidden"}

    for origin in ("family_average", "inferred_from_family"):
        assert store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "subject_id": "uad-hw-prod:synth-sib-2",
            "claim": {
                "claim_id": "c-avg-bad",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 45,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "claim_origin": origin,
                "source_id": "src-synth-inferred",
                "source_revision": "r1",
                "status": "unverified",
                "recorded_at": "2026-02-02T00:00:00Z",
            },
        }) == {"disposition": "refused", "reason": "family_average_fill_forbidden"}


def test_boundary_security_licensing_and_validation_edges() -> None:
    store = HardwareSpecificationStore()
    store.apply(_base_register_op())

    # Every forbidden key and substring is refused at top level and nested depth.
    for key in sorted(FORBIDDEN_KEYS):
        payload = _base_register_op(
            subject_id=f"uad-hw-prod:synth-forbid-{key}",
            model_slug=f"synth-forbid-{key}",
        )
        payload[key] = "synthetic-forbidden-placeholder"
        res = store.apply(payload)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_unit_or_tenant_identifier"
        assert key in res["forbidden_fields"]

    nested = _base_register_op(
        subject_id="uad-hw-prod:synth-forbid-nested",
        model_slug="synth-forbid-nested",
    )
    nested["evidence"][0]["custom_Installation_Ref"] = "synthetic-nested-placeholder"
    assert store.apply(nested) == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["custom_Installation_Ref"],
    }
    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        assert any(sub in k.lower() for k in FORBIDDEN_KEYS)

    # Every source-byte key and publish flag is refused.
    for key in sorted(SOURCE_BYTE_KEYS):
        res = store.apply(_base_register_op(
            subject_id=f"uad-hw-prod:synth-bytes-{key}",
            model_slug=f"synth-bytes-{key}",
            **{key: "SYNTHETIC_PLACEHOLDER_BYTES"},
        ))
        assert res["disposition"] == "refused"
        assert res["reason"] == "unapproved_source_bytes_refused"
        assert key in res["forbidden_fields"]

    # Collection boundary enforced on every write/read operation.
    for wrong_col in ("user_data", "software_catalog", None):
        if wrong_col is not None:
            assert store.apply({
                "target_collection": wrong_col,
                "operation": "resolve_specifications",
                "subject_id": "uad-hw-prod:synth-example-device",
            }) == {"disposition": "refused", "reason": "forbidden_target_collection"}
        assert store.apply(_base_register_op(target_collection=wrong_col)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    # Licensing & curation guards.
    for bad_state in sorted(REJECTED_LICENSE_STATES):
        assert store.apply(_base_register_op(
            subject_id=f"uad-hw-prod:synth-lic-{bad_state}",
            model_slug=f"synth-lic-{bad_state}",
            license_state=bad_state,
        )) == {"disposition": "refused", "reason": "unapproved_license_state"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_subject",
        "subject_id": "uad-hw-prod:synth-example-device",
        "curated_by": "curator:synthetic-tester",
        "curation_status": "unknown",
        "curated_at": "2026-02-02T00:00:00Z",
    }) == {"disposition": "refused", "reason": "curation_required"}

    # Scalar & malformed numeric/operation edge refusals.
    for bad_num in (True, False, -1, float("nan"), math.inf, " 10", "abc"):
        assert store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_spec_claim",
            "subject_id": "uad-hw-prod:synth-example-device",
            "claim": {
                "claim_id": "c-bad-num",
                "spec_name": "tdp",
                "spec_type": "power",
                "value": bad_num,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "source_id": "src-synth",
                "source_revision": "r1",
                "status": "verified",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        }) == {"disposition": "refused", "reason": "invalid_spec_value"}

    assert store.apply("not-a-dict") == {"disposition": "refused", "reason": "invalid_operation"}  # type: ignore[arg-type]
    assert store.apply({"operation": "unknown_op"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply(_base_register_op()) == {
        "disposition": "refused",
        "reason": "duplicate_subject",
    }
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_spec_claim",
        "subject_id": "uad-hw-prod:does-not-exist",
        "claim": {},
    }) == {"disposition": "refused", "reason": "unknown_subject"}
