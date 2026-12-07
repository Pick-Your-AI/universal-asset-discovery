"""Offline contract tests for UAD-E08-WP10-T01-ST01 (#610).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/memory-catalog.json`` against
``schemas/hardware-catalog/memory-catalog/e08_wp10_memory_catalog.py`` and
verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, synthetic-only fixture hygiene, and deterministic SHA-256 digest
- All 20 documented ST01/T01 cases (``MC-001-DDR5-DIMM-VALID`` through
  ``MC-020-PUBLISH-QUARANTINED-LICENSE-REFUSED``) covering DDR DIMM, soldered
  memory, mislabelled MHz, incompatible capacity-unit, unknown ECC unasserted,
  evidence-backed part references, curation, licensing quarantine, stick
  serial/tenant exclusion, and ``hardware_catalog`` collection boundary
- MT/s vs MHz distinction, DDR/LPDDR 2:1 clock validation (including 1/3
  rounding), and ``mislabelled_mhz_speed`` refusals
- Explicit IEC binary and SI decimal byte-unit capacity calculation and
  ``incompatible_capacity_unit`` / ``invalid_capacity`` refusals
- Unknown ECC remaining unasserted and ``invalid_ecc_claim`` refusals
- Offline stdlib-only imports and zero secrets in deliverables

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
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "memory-catalog.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "memory-catalog" / "e08_wp10_memory_catalog.py"
)
SCHEMA_PATH = ROOT / "schemas" / "hardware-catalog" / "memory-catalog" / "schema.v1.json"
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "memory-catalog"
    / "test_e08_wp10_memory_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "memory-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP10-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "MC-001-DDR5-DIMM-VALID",
    "MC-002-DDR4-RDIMM-UNKNOWN-ECC-UNASSERTED",
    "MC-003-SOLDERED-LPDDR5X-VALID",
    "MC-004-SI-DECIMAL-BYTE-UNIT-EXPLICIT",
    "MC-005-PART-REFERENCE-EVIDENCE-BACKED",
    "MC-006-PUBLISH-REQUIRES-CURATION",
    "MC-007-PUBLISH-WITH-CURATED-SOURCE",
    "MC-008-MISLABELLED-MHZ-ON-TRANSFER-RATE-REFUSED",
    "MC-009-MISLABELLED-MHZ-EQUAL-TO-MTS-REFUSED",
    "MC-010-MTS-ON-CLOCK-FREQUENCY-REFUSED",
    "MC-011-INCOMPATIBLE-CAPACITY-BIT-UNIT-REFUSED",
    "MC-012-INCOMPATIBLE-CAPACITY-RATE-OR-MISSING-UNIT-REFUSED",
    "MC-013-INCOMPATIBLE-CAPACITY-STANDARD-MISMATCH-REFUSED",
    "MC-014-UNKNOWN-ECC-ASSERTED-REFUSED",
    "MC-015-SOLDERED-SOCKETED-CONTRADICTION-REFUSED",
    "MC-016-STICK-SERIAL-AND-TENANT-REFUSED",
    "MC-017-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "MC-018-WRONG-COLLECTION-REFUSED",
    "MC-019-QUARANTINED-UNKNOWN-LICENSE-EXPLICIT",
    "MC-020-PUBLISH-QUARANTINED-LICENSE-REFUSED",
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


_MC_MOD = _load_module("uad_e08_wp10_st01_memory_catalog", MODULE_PATH)

BYTE_UNIT_TABLE: dict[str, tuple[str, int, int]] = _MC_MOD.BYTE_UNIT_TABLE
CANONICAL_CLASS_ID: str = _MC_MOD.CANONICAL_CLASS_ID
COLLECTION: str = _MC_MOD.COLLECTION
CONTRACT_VERSION: str = _MC_MOD.CONTRACT_VERSION
ENTITY_ROLE: str = _MC_MOD.ENTITY_ROLE
FORBIDDEN_KEYS: frozenset[str] = _MC_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _MC_MOD.FORBIDDEN_KEY_SUBSTRINGS
MEMORY_NAMESPACE: uuid.UUID = _MC_MOD.MEMORY_NAMESPACE
SOCKETED_FORM_FACTORS: frozenset[str] = _MC_MOD.SOCKETED_FORM_FACTORS
SOLDERED_FORM_FACTORS: frozenset[str] = _MC_MOD.SOLDERED_FORM_FACTORS
MemoryCatalogStore = _MC_MOD.MemoryCatalogStore
find_forbidden_keys = _MC_MOD.find_forbidden_keys
validate_memory_record = _MC_MOD.validate_memory_record

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_memory_product",
        "manufacturer_id": "mfr-synth-example",
        "module_family": "synth-ddr5-example-family",
        "model_slug": "synth-ddr5-6000-32gib-example",
        "model_name": "Synth DDR5-6000 32GiB Example",
        "memory_technology": "DDR5",
        "form_factor": "UDIMM",
        "capacity": {
            "value": 32,
            "unit": "GiB",
            "verification_state": "verified",
        },
        "speed": {
            "transfer_rate": {
                "value": 6000,
                "unit": "MT/s",
                "verification_state": "verified",
            },
            "clock_frequency": {
                "value": 3000,
                "unit": "MHz",
                "verification_state": "verified",
            },
            "speed_grade_label": "DDR5-6000",
        },
        "evidence": [
            {
                "source_id": "synthetic:example-datasheet",
                "source_type": "vendor_datasheet",
                "recorded_at": "2026-01-10T00:00:00Z",
            }
        ],
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
            "provenance": {
                "source_id": "synthetic:example-datasheet",
                "source_type": "vendor_datasheet",
                "rights_basis": "synthetic_test_fixture",
                "recorded_at": "2026-01-10T00:00:00Z",
            },
        },
    }
    op.update(overrides)
    return op


def _replay_all_cases() -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Replay every fixture case sequentially through a fresh MemoryCatalogStore."""
    store = MemoryCatalogStore()
    products_by_case: dict[str, str] = {}
    outcomes: list[dict[str, Any]] = []

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "memory_product_id_case" in payload:
            ref_case_id = payload.pop("memory_product_id_case")
            assert ref_case_id in products_by_case, (
                f"{case_id} references unknown prior case {ref_case_id}"
            )
            payload["memory_product_id"] = products_by_case[ref_case_id]

        result = copy.deepcopy(store.apply(payload))
        if (
            result.get("disposition") == "accepted"
            and case["expected"].get("memory_product_id_present")
        ):
            products_by_case[case_id] = result["record"]["memory_product"]["memory_product_id"]
        outcomes.append(
            {
                "case_id": case_id,
                "expected": case["expected"],
                "result": result,
            }
        )
    return outcomes, products_by_case


def _assert_expected_outcome(
    case_id: str,
    expected: dict[str, Any],
    result: dict[str, Any],
    products_by_case: dict[str, str],
) -> None:
    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    assert result["reason"] == "ok", case_id
    record = result["record"]
    assert validate_memory_record(record) == [], case_id
    assert find_forbidden_keys(record) == [], case_id
    assert record["contract_version"] == CONTRACT_VERSION, case_id
    assert record["collection"] == COLLECTION, case_id

    product = record["memory_product"]
    assert product["canonical_class_id"] == CANONICAL_CLASS_ID, case_id
    assert product["entity_role"] == ENTITY_ROLE, case_id
    assert product["speed"]["clock_frequency"]["clock_domain"] == "io_bus_clock", case_id
    assert product["licensing"]["source_bytes_published"] is False, case_id

    expected_uuid = str(
        uuid.uuid5(
            MEMORY_NAMESPACE,
            f"{product['manufacturer_id']}\x1f{product['module_family']}\x1f{product['model_slug']}",
        )
    )
    assert product["memory_product_id"] == expected_uuid, case_id

    if expected.get("memory_product_id_present"):
        assert product["memory_product_id"], case_id
    if "same_product_id_as_case" in expected:
        assert (
            product["memory_product_id"]
            == products_by_case[expected["same_product_id_as_case"]]
        ), case_id
    if "canonical_class_id" in expected:
        assert product["canonical_class_id"] == expected["canonical_class_id"], case_id
    if "form_factor" in expected:
        assert product["form_factor"] == expected["form_factor"], case_id
    if "mounting_type" in expected:
        assert product["mounting_type"] == expected["mounting_type"], case_id
    if "revision_status" in expected:
        assert product["revision_status"] == expected["revision_status"], case_id
    if "capacity_bytes" in expected:
        assert product["capacity"]["capacity_bytes"] == expected["capacity_bytes"], case_id
    if "byte_base" in expected:
        assert product["capacity"]["byte_base"] == expected["byte_base"], case_id
    if "unit_standard" in expected:
        assert product["capacity"]["unit_standard"] == expected["unit_standard"], case_id
    if "transfer_rate_unit" in expected:
        assert product["speed"]["transfer_rate"]["unit"] == expected["transfer_rate_unit"], case_id
    if "clock_frequency_unit" in expected:
        assert product["speed"]["clock_frequency"]["unit"] == expected["clock_frequency_unit"], case_id
    if "clock_frequency_value" in expected:
        assert product["speed"]["clock_frequency"]["value"] == expected["clock_frequency_value"], case_id
    if "clock_frequency_verification_state" in expected:
        assert (
            product["speed"]["clock_frequency"]["verification_state"]
            == expected["clock_frequency_verification_state"]
        ), case_id
    if "ecc_support" in expected:
        assert product["ecc_claim"]["support"] == expected["ecc_support"], case_id
    if "ecc_asserted" in expected:
        assert product["ecc_claim"]["asserted"] == expected["ecc_asserted"], case_id
    if "ecc_verification_state" in expected:
        assert product["ecc_claim"]["verification_state"] == expected["ecc_verification_state"], case_id
    if "part_references_count" in expected:
        assert len(product["part_references"]) == expected["part_references_count"], case_id
    if "published" in expected:
        assert product["published"] is expected["published"], case_id
    if "curation_status" in expected:
        assert product["curation"]["curation_status"] == expected["curation_status"], case_id
    if "license_state" in expected:
        assert product["licensing"]["license_state"] == expected["license_state"], case_id
    if "rights_cleared" in expected:
        assert product["licensing"]["rights_cleared"] is expected["rights_cleared"], case_id


_REPLAY_OUTCOMES, _REPLAY_PRODUCTS_BY_CASE = _replay_all_cases()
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
        ROOT / "schemas" / "hardware-catalog" / "memory-catalog",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.memory-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict)
        assert isinstance(case["expected"], dict)
        assert case["expected"]["disposition"] in {"accepted", "refused"}
        assert isinstance(case["expected"]["reason"], str) and case["expected"]["reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "memory-catalog.json" in prompt_text
    assert "memory-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 fixture digest and replay determinism
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    second_outcomes, second_products = _replay_all_cases()
    assert second_outcomes == _REPLAY_OUTCOMES
    assert second_products == _REPLAY_PRODUCTS_BY_CASE


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_sequential(case_id: str) -> None:
    entry = _REPLAY_BY_ID[case_id]
    _assert_expected_outcome(
        case_id,
        entry["expected"],
        entry["result"],
        _REPLAY_PRODUCTS_BY_CASE,
    )


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if "memory_product_id_case" not in c["input"]],
    ids=lambda c: c["case_id"],
)
def test_replay_standalone_fixture_case_in_fresh_store(case: dict[str, Any]) -> None:
    """Each self-contained fixture case produces identical output in an isolated store."""
    store = MemoryCatalogStore()
    result = store.apply(copy.deepcopy(case["input"]))
    _assert_expected_outcome(case["case_id"], case["expected"], result, {})
    if case["expected"]["disposition"] == "refused":
        assert store.products == {}, case["case_id"]
    else:
        assert len(store.products) == 1, case["case_id"]


# -------------------------------------------------------- ST01 invariant & boundary checks


def test_mts_and_mhz_distinct_and_mislabelled_refused() -> None:
    store = MemoryCatalogStore()

    # Valid DDR/LPDDR 2:1 transfer_rate:clock_frequency ratios including 1/3 integer rounding
    for idx, (tech, tr, clk, label) in enumerate([
        ("DDR3", 1600, 800, "DDR3-1600"),
        ("DDR4", 2133, 1066, "DDR4-2133"),
        ("DDR4", 2666, 1333, "DDR4-2666"),
        ("LPDDR4X", 4266, 2133, "LPDDR4X-4266"),
        ("DDR5", 6400, 3200, "DDR5-6400"),
    ]):
        res = store.apply(_base_register_op(
            model_slug=f"synth-valid-speed-{idx}",
            memory_technology=tech,
            speed={
                "transfer_rate": {"value": tr, "unit": "MT/s", "verification_state": "verified"},
                "clock_frequency": {"value": clk, "unit": "MHz", "verification_state": "verified"},
                "speed_grade_label": label,
            },
        ))
        assert res["disposition"] == "accepted"
        speed = res["record"]["memory_product"]["speed"]
        assert speed["transfer_rate"] == {"value": tr, "unit": "MT/s", "verification_state": "verified"}
        assert speed["clock_frequency"] == {
            "value": clk,
            "unit": "MHz",
            "clock_domain": "io_bus_clock",
            "verification_state": "verified",
        }

    # Non-DDR technology (HBM3) allows distinct non-2:1 clock ratio
    hbm3 = store.apply(_base_register_op(
        model_slug="synth-hbm3-speed",
        memory_technology="HBM3",
        form_factor="soldered_on_package",
        speed={
            "transfer_rate": {"value": 6400, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 1600, "unit": "MHz", "verification_state": "verified"},
        },
    ))
    assert hbm3["disposition"] == "accepted"

    # Omitted clock_frequency keeps MHz explicit and verification_state="unknown"
    omitted_clk = store.apply(_base_register_op(
        model_slug="synth-omitted-clk",
        speed={"transfer_rate": {"value": 4800, "unit": "MT/s", "verification_state": "verified"}},
    ))
    assert omitted_clk["disposition"] == "accepted"
    assert omitted_clk["record"]["memory_product"]["speed"]["clock_frequency"] == {
        "value": None,
        "unit": "MHz",
        "clock_domain": "io_bus_clock",
        "verification_state": "unknown",
    }

    # Mislabelled MHz cases refused with mislabelled_mhz_speed
    for idx, bad_speed in enumerate([
        {"transfer_rate": {"value": 3200, "unit": "MHz", "verification_state": "unverified"}},
        {
            "transfer_rate": {"value": 4800, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 2400, "unit": "MT/s", "verification_state": "verified"},
        },
        {
            "transfer_rate": {"value": 5600, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 5600, "unit": "MHz", "verification_state": "unverified"},
        },
        {
            "transfer_rate": {"value": 5600, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 2800, "unit": "MHz", "verification_state": "verified"},
            "speed_grade_label": "DDR5-5600 MHz",
        },
        {
            "transfer_rate": {"value": 5600, "unit": "MT/s", "verification_state": "verified"},
            "raw_notation": "5600 MHz DDR5",
        },
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-bad-mhz-{idx}", speed=bad_speed))
        assert bad == {"disposition": "refused", "reason": "mislabelled_mhz_speed"}

    # Invalid speed notation (wrong unit other than MHz, missing transfer_rate, NaN/<=0, bad grade)
    for idx, bad_speed in enumerate([
        "DDR5-6000",
        {"transfer_rate": {"value": 6000, "unit": "Gbps", "verification_state": "verified"}},
        {"transfer_rate": {"value": 0, "unit": "MT/s", "verification_state": "verified"}},
        {"transfer_rate": {"value": float("nan"), "unit": "MT/s", "verification_state": "verified"}},
        {"transfer_rate": {"value": 6000, "unit": "MT/s", "verification_state": "plausible"}},
        {"transfer_rate": {"value": 6000, "unit": "MT/s", "verification_state": "unknown"}},
        {
            "transfer_rate": {"value": 6000, "unit": "MT/s", "verification_state": "verified"},
            "speed_grade_label": "   ",
        },
        {
            "transfer_rate": {"value": 6000, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": "3000",
        },
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-bad-spd-{idx}", speed=bad_speed))
        assert bad == {"disposition": "refused", "reason": "invalid_speed_notation"}


def test_explicit_byte_units_and_incompatible_capacity_units_refused() -> None:
    store = MemoryCatalogStore()

    # Every supported IEC binary & SI decimal byte unit computes exact capacity_bytes
    for idx, (unit, (std, base, mult)) in enumerate(BYTE_UNIT_TABLE.items()):
        res = store.apply(_base_register_op(
            model_slug=f"synth-cap-unit-{idx}",
            capacity={"value": 4, "unit": unit, "verification_state": "verified"},
        ))
        assert res["disposition"] == "accepted", unit
        cap = res["record"]["memory_product"]["capacity"]
        assert cap == {
            "value": 4,
            "unit": unit,
            "unit_standard": std,
            "byte_base": base,
            "capacity_bytes": 4 * mult,
            "verification_state": "verified",
        }

    # Unknown capacity allowed only when verification_state=="unknown" and value/unit are null
    unk = store.apply(_base_register_op(
        model_slug="synth-cap-unknown",
        capacity={"value": None, "unit": None, "verification_state": "unknown"},
    ))
    assert unk["disposition"] == "accepted"
    assert unk["record"]["memory_product"]["capacity"] == {
        "value": None,
        "unit": None,
        "unit_standard": "unknown",
        "byte_base": None,
        "capacity_bytes": None,
        "verification_state": "unknown",
    }

    # Incompatible capacity units: bit units, rate/freq units, missing unit, mismatched std/base/bytes
    for idx, bad_cap in enumerate([
        "32 GiB",
        {"value": 16, "unit": "Gb"},
        {"value": 8, "unit": "Gibit"},
        {"value": 512, "unit": "Mb"},
        {"value": 1024, "unit": "Kb"},
        {"value": 4800, "unit": "MT/s"},
        {"value": 3000, "unit": "MHz"},
        {"value": 32, "unit": None},
        {"value": 32},
        {"value": 32, "unit": "GiB", "unit_standard": "SI_decimal"},
        {"value": 32, "unit": "GB", "unit_standard": "IEC_binary"},
        {"value": 32, "unit": "GiB", "byte_base": 10},
        {"value": 32, "unit": "GiB", "byte_base": True},
        {"value": 32, "unit": "GiB", "capacity_bytes": 32000000000},
        {"value": 32, "unit": "GiB", "capacity_bytes": True},
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-cap-incompat-{idx}", capacity=bad_cap))
        assert bad == {"disposition": "refused", "reason": "incompatible_capacity_unit"}, bad_cap

    # Invalid numeric capacity or verification_state -> invalid_capacity
    for idx, bad_cap in enumerate([
        {"value": 0, "unit": "GiB", "verification_state": "verified"},
        {"value": -16, "unit": "GiB", "verification_state": "verified"},
        {"value": True, "unit": "GiB", "verification_state": "verified"},
        {"value": float("nan"), "unit": "GiB", "verification_state": "verified"},
        {"value": math.inf, "unit": "GiB", "verification_state": "verified"},
        {"value": 0.5, "unit": "B", "verification_state": "verified"},
        {"value": 16, "unit": "GiB", "verification_state": "plausible"},
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-cap-invalid-{idx}", capacity=bad_cap))
        assert bad == {"disposition": "refused", "reason": "invalid_capacity"}, bad_cap


def test_unknown_ecc_unasserted_and_soldered_vs_dimm_boundaries() -> None:
    store = MemoryCatalogStore()

    # Omitted or explicit unknown ecc_claim stays unasserted
    for idx, ecc_in in enumerate([None, {"support": "unknown"}]):
        op = _base_register_op(model_slug=f"synth-ecc-unk-{idx}")
        if ecc_in is None:
            op.pop("ecc_claim", None)
        else:
            op["ecc_claim"] = ecc_in
        res = store.apply(op)
        assert res["disposition"] == "accepted"
        assert res["record"]["memory_product"]["ecc_claim"] == {
            "support": "unknown",
            "asserted": False,
            "verification_state": "unknown",
        }

    # Known ECC claims record asserted=True with explicit verification_state
    for idx, (support, state) in enumerate([
        ("ecc", "verified"),
        ("non_ecc", "unverified"),
        ("on_die_ecc_only", "verified"),
    ]):
        res = store.apply(_base_register_op(
            model_slug=f"synth-ecc-ok-{idx}",
            ecc_claim={"support": support, "verification_state": state},
        ))
        assert res["disposition"] == "accepted"
        assert res["record"]["memory_product"]["ecc_claim"] == {
            "support": support,
            "asserted": True,
            "verification_state": state,
        }

    # Invalid ECC claims refused
    for idx, bad_ecc in enumerate([
        "ecc",
        {"support": "sideband_ecc"},
        {"support": "unknown", "asserted": True},
        {"support": "unknown", "verification_state": "verified"},
        {"support": "ecc", "asserted": False, "verification_state": "verified"},
        {"support": "ecc", "asserted": "yes", "verification_state": "verified"},
        {"support": "ecc", "verification_state": "unknown"},
        {"support": "ecc", "verification_state": "plausible"},
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-ecc-bad-{idx}", ecc_claim=bad_ecc))
        assert bad == {"disposition": "refused", "reason": "invalid_ecc_claim"}, bad_ecc

    # Socketed vs soldered form factor consistency
    for idx, ff in enumerate(sorted(SOCKETED_FORM_FACTORS)):
        res = store.apply(_base_register_op(model_slug=f"synth-ff-sock-{idx}", form_factor=ff))
        assert res["disposition"] == "accepted"
        assert res["record"]["memory_product"]["mounting_type"] == "socketed"
        bad = store.apply(_base_register_op(
            model_slug=f"synth-ff-sock-bad-{idx}",
            form_factor=ff,
            mounting_type="soldered",
        ))
        assert bad == {"disposition": "refused", "reason": "incompatible_form_factor_mounting"}

    for idx, ff in enumerate(sorted(SOLDERED_FORM_FACTORS)):
        res = store.apply(_base_register_op(
            model_slug=f"synth-ff-sold-{idx}",
            memory_technology="LPDDR5X",
            form_factor=ff,
            speed={
                "transfer_rate": {"value": 7500, "unit": "MT/s", "verification_state": "verified"},
                "clock_frequency": {"value": 3750, "unit": "MHz", "verification_state": "verified"},
            },
        ))
        assert res["disposition"] == "accepted"
        assert res["record"]["memory_product"]["mounting_type"] == "soldered"
        bad = store.apply(_base_register_op(
            model_slug=f"synth-ff-sold-bad-{idx}",
            memory_technology="LPDDR5X",
            form_factor=ff,
            mounting_type="socketed",
        ))
        assert bad == {"disposition": "refused", "reason": "incompatible_form_factor_mounting"}

    bad_ff = store.apply(_base_register_op(model_slug="synth-ff-invalid", form_factor="ISA_RAM"))
    assert bad_ff == {"disposition": "refused", "reason": "invalid_form_factor"}


def test_collection_boundary_serials_licensing_curation_and_tamper_edges() -> None:
    store = MemoryCatalogStore()

    # Every forbidden key and substring is refused at top level and nested depth
    for idx, key in enumerate(sorted(FORBIDDEN_KEYS)):
        top = _base_register_op(model_slug=f"synth-forbid-top-{idx}")
        top[key] = "synthetic-forbidden-value"
        res_top = store.apply(top)
        assert res_top["disposition"] == "refused"
        assert res_top["reason"] == "forbidden_unit_or_tenant_identifier"
        assert key in res_top["forbidden_fields"]

    nested = _base_register_op(model_slug="synth-forbid-nested")
    nested["evidence"][0]["custom_Device_Tag"] = "synthetic-nested-device"
    res_nested = store.apply(nested)
    assert res_nested == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["custom_Device_Tag"],
    }
    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        assert any(sub in k.lower() for k in FORBIDDEN_KEYS)

    # Collection boundary
    wrong_col = store.apply(_base_register_op(target_collection="software_catalog"))
    assert wrong_col == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Licensing and unapproved source bytes controls
    for idx, lic_override in enumerate([
        {"raw_source_bytes": "c3ludGhldGlj"},
        {"publish_source_bytes": True},
        {
            "licensing": {
                "license_state": "rights_cleared_synthetic",
                "rights_cleared": True,
                "source_bytes_published": True,
                "provenance": {
                    "source_id": "synthetic:s",
                    "source_type": "vendor_datasheet",
                    "rights_basis": "synthetic_test_fixture",
                    "recorded_at": "2026-01-10T00:00:00Z",
                },
            }
        },
        {
            "licensing": {
                "license_state": "restricted_scrape",
                "rights_cleared": False,
                "provenance": {
                    "source_id": "synthetic:s",
                    "source_type": "html",
                    "rights_basis": "restricted",
                    "recorded_at": "2026-01-10T00:00:00Z",
                },
            }
        },
        {
            "licensing": {
                "license_state": "rights_cleared_mit",
                "rights_cleared": False,
                "provenance": {
                    "source_id": "synthetic:s",
                    "source_type": "open_spec",
                    "rights_basis": "mit",
                    "recorded_at": "2026-01-10T00:00:00Z",
                },
            }
        },
        {
            "licensing": {
                "license_state": "unknown_license",
                "rights_cleared": True,
                "provenance": {
                    "source_id": "synthetic:s",
                    "source_type": "open_spec",
                    "rights_basis": "unknown",
                    "recorded_at": "2026-01-10T00:00:00Z",
                },
            }
        },
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-lic-bad-{idx}", **lic_override))
        assert bad == {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}

    # Duplicate product (case-insensitive slug normalization) and record validation tampering
    ok = store.apply(_base_register_op(model_slug="Synth-Case-Normalized"))
    assert ok["disposition"] == "accepted"
    product_id = ok["record"]["memory_product"]["memory_product_id"]
    dup = store.apply(_base_register_op(model_slug="synth-case-normalized"))
    assert dup == {"disposition": "refused", "reason": "duplicate_memory_product"}

    # Part reference & curation refusals + valid publish
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_part_reference",
        "memory_product_id": product_id,
        "part_number": "",
        "source_id": "synthetic:example-datasheet",
        "recorded_at": "2026-01-15T00:00:00Z",
    }) == {"disposition": "refused", "reason": "invalid_part_reference"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_memory_product",
        "memory_product_id": product_id,
        "curated_by": "synthetic:curator",
        "curation_status": "invalid_status",
        "curated_at": "2026-02-01T00:00:00Z",
    }) == {"disposition": "refused", "reason": "curation_required"}

    published = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_memory_product",
        "memory_product_id": product_id,
        "curated_by": "synthetic:curator",
        "curation_status": "disputed",
        "curated_at": "2026-02-01T00:00:00Z",
    })
    assert published["disposition"] == "accepted"
    assert published["record"]["memory_product"]["published"] is True
    assert published["record"]["memory_product"]["curation"]["curation_status"] == "disputed"

    # Direct validate_memory_record catches tampered published/licensing/revision/speed states
    tampered = copy.deepcopy(published["record"])
    tampered["memory_product"]["licensing"]["source_bytes_published"] = True
    assert "source_bytes_published must be false" in validate_memory_record(tampered)

    # Unknown operation and non-dict payload
    assert store.apply({"target_collection": "hardware_catalog", "operation": "unknown_op"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply("not-a-dict") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "invalid_memory_product_shape",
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
    for path in (FIXTURE_PATH, SCHEMA_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern!r} in {path}"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
