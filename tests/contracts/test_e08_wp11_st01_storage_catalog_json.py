"""Offline contract tests for UAD-E08-WP11-T01-ST01 (#611).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/storage-catalog.json`` against
``schemas/hardware-catalog/storage-catalog/e08_wp11_storage_catalog.py`` and
verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, synthetic-only fixture hygiene, and deterministic SHA-256 digest
- All 24 documented ST01/T01 cases (``SC-001-M2-NVME-1TB-REGISTER`` through
  ``SC-024-DUPLICATE-PRODUCT-REFUSED``) covering M.2 NVMe vs M.2 SATA in the
  same form factor, unknown protocol preservation, multiple capacities,
  exact SI decimal and IEC binary capacities, spreadsheet rounding/float/unit
  refusals, firmware-revision claims and source correction, curation gating,
  licensing quarantine, live SMART/health refusal, unit serial/tenant
  exclusion, and ``hardware_catalog`` collection boundary
- Offline stdlib-only imports and zero secrets in deliverables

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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "storage-catalog.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "storage-catalog" / "e08_wp11_storage_catalog.py"
)
SCHEMA_PATH = ROOT / "schemas" / "hardware-catalog" / "storage-catalog" / "schema.v1.json"
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "storage-catalog"
    / "test_e08_wp11_storage_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "storage-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP11-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP11-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "SC-001-M2-NVME-1TB-REGISTER",
    "SC-002-M2-SATA-1TB-SAME-FORM-FACTOR",
    "SC-003-U2-NVME-DECIMAL-1-92-TB",
    "SC-004-MULTIPLE-CAPACITIES-500GB",
    "SC-005-MULTIPLE-CAPACITIES-2TB",
    "SC-006-M2-UNKNOWN-PROTOCOL-NOT-INFERRED",
    "SC-007-SPREADSHEET-ROUNDED-TB-REFUSED",
    "SC-008-SPREADSHEET-GIB-AS-GB-REFUSED",
    "SC-009-FLOAT-CAPACITY-REFUSED",
    "SC-010-AMBIGUOUS-UNIT-STANDARD-REFUSED",
    "SC-011-FIRMWARE-CLAIM-FW-2B1Q",
    "SC-012-FIRMWARE-CLAIM-FW-3B2Q",
    "SC-013-FIRMWARE-CONFLICTING-CLAIM-SURVIVES",
    "SC-014-FIRMWARE-SOURCE-CORRECTION",
    "SC-015-PUBLISH-REQUIRES-CURATION",
    "SC-016-PUBLISH-WITH-CURATION",
    "SC-017-UNKNOWN-LICENSE-STAYS-UNPUBLISHED",
    "SC-018-PUBLISH-UNKNOWN-LICENSE-REFUSED",
    "SC-019-SOURCE-BYTES-REFUSED",
    "SC-020-LIVE-HEALTH-SMART-REFUSED",
    "SC-021-UNIT-SERIAL-TENANT-REFUSED",
    "SC-022-WRONG-COLLECTION-REFUSED",
    "SC-023-CONTRADICTORY-INTERFACE-REFUSED",
    "SC-024-DUPLICATE-PRODUCT-REFUSED",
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
    """Load a Python module with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_SC_MOD = _load_module("uad_e08_wp11_st01_storage_catalog", MODULE_PATH)

APPROVED_LICENSE_STATES: frozenset[str] = _SC_MOD.APPROVED_LICENSE_STATES
COLLECTION: str = _SC_MOD.COLLECTION
CONTRACT_VERSION: str = _SC_MOD.CONTRACT_VERSION
FORBIDDEN_UNIT_OR_TENANT_KEYS: frozenset[str] = _SC_MOD.FORBIDDEN_UNIT_OR_TENANT_KEYS
FORBIDDEN_UNIT_SUBSTRINGS: tuple[str, ...] = _SC_MOD.FORBIDDEN_UNIT_SUBSTRINGS
IEC_UNIT_MULTIPLIERS: dict[str, int] = _SC_MOD.IEC_UNIT_MULTIPLIERS
LIVE_HEALTH_KEYS: frozenset[str] = _SC_MOD.LIVE_HEALTH_KEYS
LIVE_HEALTH_SUBSTRINGS: tuple[str, ...] = _SC_MOD.LIVE_HEALTH_SUBSTRINGS
PROTOCOL_ALLOWED_BUSES: dict[str, frozenset[str]] = _SC_MOD.PROTOCOL_ALLOWED_BUSES
SI_UNIT_MULTIPLIERS: dict[str, int] = _SC_MOD.SI_UNIT_MULTIPLIERS
SOURCE_BYTES_KEYS: frozenset[str] = _SC_MOD.SOURCE_BYTES_KEYS
STORAGE_NAMESPACE: uuid.UUID = _SC_MOD.STORAGE_NAMESPACE
UNAPPROVED_LICENSE_STATES: frozenset[str] = _SC_MOD.UNAPPROVED_LICENSE_STATES
VALID_BUS_INTERFACES: frozenset[str] = _SC_MOD.VALID_BUS_INTERFACES
VALID_CLAIM_KINDS: frozenset[str] = _SC_MOD.VALID_CLAIM_KINDS
VALID_FORM_FACTORS: frozenset[str] = _SC_MOD.VALID_FORM_FACTORS
VALID_MEDIA_TYPES: frozenset[str] = _SC_MOD.VALID_MEDIA_TYPES
VALID_PROTOCOLS: frozenset[str] = _SC_MOD.VALID_PROTOCOLS
VALID_REVISION_SCOPES: frozenset[str] = _SC_MOD.VALID_REVISION_SCOPES
StorageCatalogStore = _SC_MOD.StorageCatalogStore
find_forbidden_keys = _SC_MOD.find_forbidden_keys
validate_capacity = _SC_MOD.validate_capacity
validate_record = _SC_MOD.validate_record

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "manufacturer_id": "mfr-synth-example",
        "family_id": "family-synth-nvme-example",
        "model_slug": "synthdrive-example-900",
        "effective_name": "SynthDrive Example 900 NVMe 1TB",
        "registered_at": "2026-01-10T00:00:00Z",
        "protocol": "nvme",
        "bus_interface": "pcie",
        "interface_spec": "PCIe 4.0 x4 / NVMe 2.0",
        "form_factor": "m2_2280",
        "media_type": "ssd_nand",
        "capacity": {
            "advertised_value": "1",
            "advertised_unit": "TB",
            "capacity_standard": "si_decimal",
            "advertised_bytes": 1_000_000_000_000,
        },
        "license_state": "rights_cleared_synthetic",
        "evidence": [
            {
                "source_id": "synthetic:example-datasheet",
                "source_type": "vendor_datasheet",
                "license_state": "rights_cleared_synthetic",
                "recorded_at": "2026-01-10T00:00:00Z",
            }
        ],
    }
    op.update(overrides)
    return op


def _replay_all_cases() -> tuple[list[dict[str, Any]], dict[str, str], StorageCatalogStore]:
    """Replay every fixture case sequentially through a fresh StorageCatalogStore."""
    store = StorageCatalogStore()
    products_by_case: dict[str, str] = {}
    outcomes: list[dict[str, Any]] = []

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "product_id_case" in payload:
            ref_case_id = payload.pop("product_id_case")
            assert ref_case_id in products_by_case, (
                f"{case_id} references unknown prior case {ref_case_id}"
            )
            payload["product_id"] = products_by_case[ref_case_id]

        before_state = copy.deepcopy(store.products)
        result = copy.deepcopy(store.apply(payload))
        state_mutated = store.products != before_state

        if result.get("disposition") == "accepted" and "record" in result:
            products_by_case[case_id] = result["record"]["product"]["product_id"]

        outcomes.append(
            {
                "case_id": case_id,
                "expected": case["expected"],
                "result": result,
                "state_mutated": state_mutated,
                "store_count": len(store.products),
            }
        )
    return outcomes, products_by_case, store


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
    assert validate_record(record) == [], case_id
    assert find_forbidden_keys(record) == [], case_id
    assert record["contract_version"] == CONTRACT_VERSION, case_id
    assert record["collection"] == COLLECTION, case_id

    prod = record["product"]
    expected_uuid = str(
        uuid.uuid5(
            STORAGE_NAMESPACE,
            "\x1f".join(
                (
                    prod["manufacturer_id"],
                    prod["model_slug"],
                    prod["interface"]["protocol"],
                    prod["interface"]["bus_interface"],
                    prod["form_factor"],
                    str(prod["capacity"]["advertised_bytes"]),
                )
            ),
        )
    )
    assert prod["product_id"] == expected_uuid, case_id

    if expected.get("product_id_present"):
        assert prod["product_id"], case_id
    if products_by_case and "distinct_product_from_case" in expected:
        assert prod["product_id"] != products_by_case[expected["distinct_product_from_case"]], (
            case_id
        )
    if products_by_case and "same_product_id_as_case" in expected:
        assert prod["product_id"] == products_by_case[expected["same_product_id_as_case"]], (
            case_id
        )
    if "protocol" in expected:
        assert prod["interface"]["protocol"] == expected["protocol"], case_id
    if "bus_interface" in expected:
        assert prod["interface"]["bus_interface"] == expected["bus_interface"], case_id
    if "form_factor" in expected:
        assert prod["form_factor"] == expected["form_factor"], case_id
    if "advertised_bytes" in expected:
        assert prod["capacity"]["advertised_bytes"] == expected["advertised_bytes"], case_id
    if "exact_label" in expected:
        assert prod["capacity"]["exact_label"] == expected["exact_label"], case_id
    if "revision_status" in expected:
        assert prod["revision_status"] == expected["revision_status"], case_id
    if "published" in expected:
        assert prod["published"] is expected["published"], case_id
    if "license_state" in expected:
        assert prod["license_state"] == expected["license_state"], case_id
    if "curation_status" in expected:
        assert prod["curation"]["curation_status"] == expected["curation_status"], case_id
    if "spec_verification_states" in expected:
        assert [c["verification_state"] for c in prod["spec_claims"]] == expected[
            "spec_verification_states"
        ], case_id
    if "revision_claims_count" in expected:
        assert len(prod["revision_claims"]) == expected["revision_claims_count"], case_id


_REPLAY_OUTCOMES, _REPLAY_PRODUCTS_BY_CASE, _REPLAY_STORE = _replay_all_cases()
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
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "hardware-catalog",
        ROOT / "schemas" / "hardware-catalog" / "storage-catalog",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.storage-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in storage-catalog.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        expected = case["expected"]
        assert isinstance(expected, dict)
        assert expected["disposition"] in {"accepted", "refused"}, case["case_id"]
        assert isinstance(expected["reason"], str) and expected["reason"], case["case_id"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "storage-catalog.json" in prompt_text
    assert "storage-catalog.json" in parent_prompt_text
    assert "storage-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 fixture digest and replay determinism
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    second_outcomes, second_products, _ = _replay_all_cases()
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
    if entry["expected"]["disposition"] == "refused":
        assert entry["state_mutated"] is False, f"{case_id} mutated store on refusal"


@pytest.mark.parametrize(
    "case",
    [
        c
        for c in CASES
        if "product_id_case" not in c["input"]
        and c["case_id"] != "SC-024-DUPLICATE-PRODUCT-REFUSED"
    ],
    ids=lambda c: c["case_id"],
)
def test_replay_standalone_fixture_case_in_fresh_store(case: dict[str, Any]) -> None:
    """Self-contained fixture cases produce identical outcomes in an isolated store."""
    store = StorageCatalogStore()
    result = store.apply(copy.deepcopy(case["input"]))
    _assert_expected_outcome(case["case_id"], case["expected"], result, {})
    if case["expected"]["disposition"] == "refused":
        assert store.products == {}, case["case_id"]
    else:
        assert len(store.products) == 1, case["case_id"]


def test_replay_cross_case_sku_distinctness_firmware_lineage_and_duplicate() -> None:
    # M.2 NVMe 1TB, M.2 SATA 1TB, U.2 NVMe 1.92TB, M.2 NVMe 500GB, M.2 NVMe 2TB,
    # M.2 unknown 512GB, and unlicensed HDD 4TB all have distinct product_ids.
    accepted_register_cases = (
        "SC-001-M2-NVME-1TB-REGISTER",
        "SC-002-M2-SATA-1TB-SAME-FORM-FACTOR",
        "SC-003-U2-NVME-DECIMAL-1-92-TB",
        "SC-004-MULTIPLE-CAPACITIES-500GB",
        "SC-005-MULTIPLE-CAPACITIES-2TB",
        "SC-006-M2-UNKNOWN-PROTOCOL-NOT-INFERRED",
        "SC-017-UNKNOWN-LICENSE-STAYS-UNPUBLISHED",
    )
    distinct_ids = [_REPLAY_PRODUCTS_BY_CASE[cid] for cid in accepted_register_cases]
    assert len(set(distinct_ids)) == len(accepted_register_cases)
    assert len(_REPLAY_STORE.products) == len(accepted_register_cases)

    # Firmware claims from SC-011..SC-014 survive on SC-001 and replace only (source_id, claim_id)
    sc001_final = _REPLAY_STORE.products[_REPLAY_PRODUCTS_BY_CASE["SC-001-M2-NVME-1TB-REGISTER"]]
    claims = sc001_final["product"]["revision_claims"]
    assert len(claims) == 3
    by_source_claim = {(c["source_id"], c["claim_id"]): c for c in claims}
    assert by_source_claim[("synthetic:vendor-errata", "claim-apst-2b1q-vendor")]["value"] is False
    assert by_source_claim[("synthetic:vendor-release-notes", "claim-apst-3b2q-vendor")]["value"] is True
    lab_claim = by_source_claim[("synthetic:community-lab", "claim-apst-2b1q-lab")]
    assert lab_claim["value"] is False
    assert lab_claim["verification_state"] == "verified"
    assert lab_claim["uncertain"] is False
    assert lab_claim["published_claim"] is True

    # SC-013 initially recorded uncertain=True, published_claim=False before SC-014 corrected it
    sc013_claims = _REPLAY_BY_ID["SC-013-FIRMWARE-CONFLICTING-CLAIM-SURVIVES"]["result"]["record"]["product"]["revision_claims"]
    sc013_lab = [c for c in sc013_claims if c["source_id"] == "synthetic:community-lab"][0]
    assert sc013_lab["value"] is True
    assert sc013_lab["uncertain"] is True
    assert sc013_lab["published_claim"] is False

    # SC-024 reproduces SC-001 duplicate refusal even in a minimal two-step store
    fresh = StorageCatalogStore()
    r1 = fresh.apply(copy.deepcopy(CASES_BY_ID["SC-001-M2-NVME-1TB-REGISTER"]["input"]))
    r2 = fresh.apply(copy.deepcopy(CASES_BY_ID["SC-024-DUPLICATE-PRODUCT-REFUSED"]["input"]))
    assert r1["disposition"] == "accepted"
    assert r2 == {"disposition": "refused", "reason": "duplicate_product"}
    assert len(fresh.products) == 1


# -------------------------------------------------------- ST01 invariant & boundary checks


def test_protocol_bus_and_form_factor_independence_and_validation() -> None:
    store = StorageCatalogStore()

    # Valid protocol + bus combinations share the same model_slug and form_factor
    combos = [
        ("nvme", "pcie", "m2_2280"),
        ("sata", "sata", "m2_2280"),
        ("sata", "sas", "2_5_inch"),
        ("sas", "sas", "3_5_inch"),
        ("scsi", "pcie", "aic_pcie"),
        ("usb_uas", "usb", "external_enclosure"),
        ("unknown", "unknown", "m2_2280"),
    ]
    seen_ids: set[str] = set()
    for protocol, bus, ff in combos:
        res = store.apply(_base_register_op(
            model_slug="synth-combo",
            protocol=protocol,
            bus_interface=bus,
            form_factor=ff,
        ))
        assert res["disposition"] == "accepted", (protocol, bus, ff)
        seen_ids.add(res["record"]["product"]["product_id"])
    assert len(seen_ids) == len(combos)
    assert len(store.find_products(form_factor="m2_2280")) == 3
    assert len(store.find_products(protocol="sata")) == 2
    assert len(store.find_products(advertised_bytes=1_000_000_000_000)) == len(combos)

    # Every disallowed protocol/bus pairing refuses with invalid_interface_combination
    for protocol in sorted(VALID_PROTOCOLS):
        for bus in sorted(VALID_BUS_INTERFACES):
            if bus in PROTOCOL_ALLOWED_BUSES[protocol]:
                continue
            bad = store.apply(_base_register_op(
                model_slug=f"synth-bad-iface-{protocol}-{bus}",
                protocol=protocol,
                bus_interface=bus,
            ))
            assert bad == {"disposition": "refused", "reason": "invalid_interface_combination"}

    # Invalid protocol, bus, form_factor, media_type, or empty interface_spec -> invalid_product_shape
    for idx, bad_overrides in enumerate([
        {"protocol": "ide"},
        {"bus_interface": "thunderbolt"},
        {"form_factor": "5_25_inch"},
        {"media_type": "tape"},
        {"interface_spec": "   "},
        {"registered_at": "2026-01-10"},
        {"hardware_revision": ""},
    ]):
        bad = store.apply(_base_register_op(model_slug=f"synth-bad-shape-{idx}", **bad_overrides))
        assert bad == {"disposition": "refused", "reason": "invalid_product_shape"}, bad_overrides

    assert VALID_FORM_FACTORS >= {"m2_2280", "2_5_inch", "3_5_inch", "u2", "aic_pcie", "unknown"}
    assert VALID_MEDIA_TYPES >= {"ssd_nand", "hdd_magnetic", "unknown"}


def test_exact_si_and_iec_capacities_and_rounding_refusals() -> None:
    store = StorageCatalogStore()

    # All SI decimal and IEC binary units retain exact integer bytes and exact_label
    for idx, (unit, mult) in enumerate(SI_UNIT_MULTIPLIERS.items()):
        res = store.apply(_base_register_op(
            model_slug=f"synth-si-{idx}",
            capacity={
                "advertised_value": "2",
                "advertised_unit": unit,
                "capacity_standard": "si_decimal",
                "advertised_bytes": 2 * mult,
            },
        ))
        assert res["disposition"] == "accepted", unit
        assert res["record"]["product"]["capacity"]["exact_label"] == f"2 {unit}"

    for idx, (unit, mult) in enumerate(IEC_UNIT_MULTIPLIERS.items()):
        res = store.apply(_base_register_op(
            model_slug=f"synth-iec-{idx}",
            capacity={
                "advertised_value": "4",
                "advertised_unit": unit,
                "capacity_standard": "iec_binary",
                "advertised_bytes": 4 * mult,
            },
        ))
        assert res["disposition"] == "accepted", unit
        assert res["record"]["product"]["capacity"]["exact_label"] == f"4 {unit}"

    # Enterprise decimal fractions and integer advertised_value work unambiguously
    for idx, (val, unit, std, total_bytes, label) in enumerate([
        (500, "GB", "si_decimal", 500_000_000_000, "500 GB"),
        ("1.92", "TB", "si_decimal", 1_920_000_000_000, "1.92 TB"),
        ("3.84", "TB", "si_decimal", 3_840_000_000_000, "3.84 TB"),
        ("7.68", "TB", "si_decimal", 7_680_000_000_000, "7.68 TB"),
        ("15.36", "TB", "si_decimal", 15_360_000_000_000, "15.36 TB"),
    ]):
        res = store.apply(_base_register_op(
            model_slug=f"synth-ent-{idx}",
            capacity={
                "advertised_value": val,
                "advertised_unit": unit,
                "capacity_standard": std,
                "advertised_bytes": total_bytes,
            },
        ))
        assert res["disposition"] == "accepted"
        assert res["record"]["product"]["capacity"]["exact_label"] == label

    # Negative / rounding / ambiguity cases via both validate_capacity and store.apply
    bad_cases: list[tuple[Any, str]] = [
        (None, "invalid_capacity_shape"),
        ({"advertised_value": 1.92, "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_920_000_000_000}, "float_capacity_rejected"),
        ({"advertised_value": True, "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "invalid_capacity_shape"),
        ({"advertised_value": 0, "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 0}, "invalid_capacity_shape"),
        ({"advertised_value": -1, "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "invalid_capacity_shape"),
        ({"advertised_value": "1e12", "advertised_unit": "B", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "invalid_capacity_shape"),
        ({"advertised_value": "1", "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": True}, "invalid_capacity_shape"),
        ({"advertised_value": "0.5", "advertised_unit": "B", "capacity_standard": "si_decimal", "advertised_bytes": 1}, "invalid_capacity_shape"),
        ({"advertised_value": "1", "advertised_unit": "Tb", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "invalid_capacity_shape"),
        ({"advertised_value": "1", "advertised_unit": "TB", "capacity_standard": "jedec"}, "invalid_capacity_shape"),
        ({"advertised_value": "1000", "advertised_unit": "GiB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "ambiguous_capacity_unit"),
        ({"advertised_value": "1", "advertised_unit": "TB", "capacity_standard": "iec_binary", "advertised_bytes": 1_000_000_000_000}, "ambiguous_capacity_unit"),
        ({"advertised_value": "1.9", "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_920_000_000_000}, "capacity_rounding_mismatch"),
        ({"advertised_value": "931.32", "advertised_unit": "GB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "capacity_rounding_mismatch"),
        ({"advertised_value": "1", "advertised_unit": "TiB", "capacity_standard": "iec_binary", "advertised_bytes": 1_000_000_000_000}, "capacity_rounding_mismatch"),
    ]
    for idx, (bad_cap, expected_reason) in enumerate(bad_cases):
        norm, err = validate_capacity(bad_cap)
        assert norm is None and err == expected_reason, (bad_cap, err)
        res = store.apply(_base_register_op(model_slug=f"synth-badcap-{idx}", capacity=bad_cap))
        assert res == {"disposition": "refused", "reason": expected_reason}, bad_cap


def test_firmware_and_revision_claim_scopes_windows_and_refusals() -> None:
    store = StorageCatalogStore()
    reg = store.apply(_base_register_op(hardware_revision="REV-B2"))
    assert reg["disposition"] == "accepted"
    prod = reg["record"]["product"]
    pid = prod["product_id"]
    assert prod["hardware_revision"] == "REV-B2"
    assert prod["revision_status"] == "verified"

    # All supported revision scopes and claim kinds are accepted
    for idx, (scope, kind) in enumerate(
        zip(sorted(VALID_REVISION_SCOPES), sorted(VALID_CLAIM_KINDS), strict=False)
    ):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_revision_claim",
            "product_id": pid,
            "claim": {
                "claim_id": f"claim-{idx}",
                "revision_scope": scope,
                "revision_id": f"REV-{idx}",
                "claim_kind": kind,
                "field": f"example_field_{idx}",
                "value": f"example_value_{idx}",
                "unit": None,
                "verification_state": "verified",
                "license_state": "rights_cleared_synthetic",
                "source_id": "synthetic:vendor-errata",
                "recorded_at": "2026-01-12T00:00:00Z",
                "valid_from": "2026-01-01",
                "valid_until": "2026-06-01",
                "curated": True,
            },
        })
        assert res["disposition"] == "accepted", (scope, kind)
        assert res["record"]["product"]["revision_claims"][-1]["published_claim"] is True

    # Half-open [valid_from, valid_until) window boundary check
    assert len(store.revision_claims_for(pid, at="2026-01-01")) == 4
    assert len(store.revision_claims_for(pid, at="2026-06-01")) == 0
    assert len(store.revision_claims_for(pid, revision_scope="firmware_revision", revision_id="REV-1")) == 1

    # Refusal cases for revision claims and part references
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_revision_claim",
        "product_id": "missing-product-id",
        "claim": {},
    }) == {"disposition": "refused", "reason": "unknown_product"}

    for bad_claim, expected_reason in [
        ("not-a-dict", "invalid_revision_claim"),
        ({"claim_id": "c1", "revision_scope": "bad_scope", "revision_id": "FW-1", "field": "f", "license_state": "rights_cleared_synthetic", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}, "invalid_revision_claim"),
        ({"claim_id": "c2", "revision_scope": "firmware_revision", "revision_id": "FW-1", "field": "f", "verification_state": "unknown", "value": True, "license_state": "rights_cleared_synthetic", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}, "invalid_revision_claim"),
        ({"claim_id": "c3", "revision_scope": "firmware_revision", "revision_id": "FW-1", "field": "f", "unit": "   ", "license_state": "rights_cleared_synthetic", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}, "invalid_revision_claim"),
        ({"claim_id": "c4", "revision_scope": "firmware_revision", "revision_id": "FW-1", "field": "f", "license_state": "restricted_scrape", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}, "unapproved_license_state"),
        ({"claim_id": "c5", "revision_scope": "firmware_revision", "revision_id": "FW-1", "field": "f", "license_state": "not_a_license", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}, "unapproved_license_state"),
    ]:
        bad = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_revision_claim",
            "product_id": pid,
            "claim": bad_claim,
        })
        assert bad == {"disposition": "refused", "reason": expected_reason}, bad_claim

    # Part reference append & validation
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_part_reference",
        "product_id": pid,
        "part_number": "SYNTH-PN-002",
        "source_id": "synthetic:oem-list",
        "recorded_at": "2026-01-15T00:00:00Z",
    })["disposition"] == "accepted"
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_part_reference",
        "product_id": pid,
        "part_number": "",
        "source_id": "synthetic:oem-list",
        "recorded_at": "2026-01-15T00:00:00Z",
    }) == {"disposition": "refused", "reason": "invalid_product_shape"}


def test_collection_boundary_forbidden_keys_licensing_curation_and_tampering() -> None:
    store = StorageCatalogStore()

    # Source bytes keys refused at top-level and nested depth; publish_source_bytes=False allowed
    for key in sorted(SOURCE_BYTES_KEYS):
        payload = _base_register_op(model_slug=f"synth-sb-{key}")
        payload["evidence"][0][key] = True if key == "publish_source_bytes" else "c3ludGhldGlj"
        res = store.apply(payload)
        assert res == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [key],
        }

    allowed_false = _base_register_op(model_slug="synth-sb-false")
    allowed_false["evidence"][0]["publish_source_bytes"] = False
    assert store.apply(allowed_false)["disposition"] == "accepted"

    # Live health keys & substrings refused recursively
    for key in sorted(LIVE_HEALTH_KEYS):
        payload = _base_register_op(
            model_slug=f"synth-lh-{key}",
            spec_claims=[{
                "field": "nested_check",
                "value": {key: 1},
                "unit": None,
                "verification_state": "unverified",
            }],
        )
        res = store.apply(payload)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_live_health_data"
        assert key in res["forbidden_fields"]

    for sub in LIVE_HEALTH_SUBSTRINGS:
        assert any(sub in k for k in LIVE_HEALTH_KEYS)

    # Unit serial, device, installation, and tenant keys & substrings refused recursively
    for key in sorted(FORBIDDEN_UNIT_OR_TENANT_KEYS):
        payload = _base_register_op(model_slug=f"synth-unit-{key}")
        payload["evidence"][0][key] = "synthetic-forbidden-example"
        res = store.apply(payload)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_unit_or_tenant_identifier"
        assert key in res["forbidden_fields"]

    for sub in FORBIDDEN_UNIT_SUBSTRINGS:
        payload = _base_register_op(model_slug=f"synth-sub-{sub}")
        nested_key = f"custom_{sub}_example"
        payload["evidence"][0][nested_key] = "synthetic-forbidden-example"
        res = store.apply(payload)
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [nested_key],
        }

    # Non-hardware_catalog target_collection refused
    for col in ("user_data", "software_catalog", "telemetry"):
        assert store.apply(_base_register_op(target_collection=col)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    # Licensing & curation gates
    for lic in sorted(APPROVED_LICENSE_STATES):
        res = store.apply(_base_register_op(
            model_slug=f"synth-lic-ok-{lic}",
            license_state=lic,
            evidence=[{
                "source_id": "synthetic:example-datasheet",
                "source_type": "vendor_datasheet",
                "license_state": lic,
                "recorded_at": "2026-01-10T00:00:00Z",
            }],
        ))
        assert res["disposition"] == "accepted", lic

    for lic in ("unapproved_proprietary", "unknown_license"):
        assert lic in UNAPPROVED_LICENSE_STATES
        res = store.apply(_base_register_op(
            model_slug=f"synth-lic-unpub-{lic}",
            license_state=lic,
            evidence=[{
                "source_id": "synthetic:example-datasheet",
                "source_type": "vendor_datasheet",
                "license_state": lic,
                "recorded_at": "2026-01-10T00:00:00Z",
            }],
        ))
        assert res["disposition"] == "accepted"
        pid = res["record"]["product"]["product_id"]
        assert store.apply({
            "target_collection": "hardware_catalog",
            "operation": "publish_product",
            "product_id": pid,
            "curated_by": "synthetic:curator",
            "curation_status": "curated",
            "curated_at": "2026-02-01T00:00:00Z",
        }) == {"disposition": "refused", "reason": "unapproved_license_state"}

    # Rights-cleared product with unapproved evidence is refused
    assert store.apply(_base_register_op(
        model_slug="synth-lic-ev-mismatch",
        license_state="rights_cleared_synthetic",
        evidence=[{
            "source_id": "synthetic:example-datasheet",
            "source_type": "vendor_datasheet",
            "license_state": "unknown_license",
            "recorded_at": "2026-01-10T00:00:00Z",
        }],
    )) == {"disposition": "refused", "reason": "unapproved_license_state"}

    # Inline published=True requires valid curation
    assert store.apply(_base_register_op(model_slug="synth-pub-nocuration", published=True)) == {
        "disposition": "refused",
        "reason": "curation_required",
    }
    pub_ok = store.apply(_base_register_op(
        model_slug="synth-pub-curated",
        published=True,
        curation={
            "curated_by": "synthetic:curator",
            "curation_status": "disputed",
            "curated_at": "2026-02-01T00:00:00Z",
        },
    ))
    assert pub_ok["disposition"] == "accepted"
    assert pub_ok["record"]["product"]["published"] is True

    # Tampered records caught by validate_record
    tampered = copy.deepcopy(pub_ok["record"])
    tampered["product"]["license_state"] = "unknown_license"
    assert any("approved license_state" in msg for msg in validate_record(tampered))

    tampered_bus = copy.deepcopy(pub_ok["record"])
    tampered_bus["product"]["interface"]["bus_interface"] = "sata"
    assert any("bus_interface" in msg for msg in validate_record(tampered_bus))

    # Unknown operation and non-dict operation
    assert store.apply({"target_collection": "hardware_catalog", "operation": "unknown_op"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply("not-a-dict") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "invalid_product_shape",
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
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern!r} in {path}"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
