"""Offline contract tests for UAD-E08-WP14-T01-ST01 (#614).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/peripheral-catalog.json`` against
``schemas/hardware-catalog/peripheral-catalog/e08_wp14_peripheral_catalog.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, synthetic-only fixture hygiene, and deterministic SHA-256 digest
- All 24 documented ST01/T01 cases
  (``PER-001-COMPOSITE-KEYBOARD-HUB-REGISTER`` through
  ``PER-024-UNKNOWN-OPERATION-REFUSED``) covering composite USB keyboard/hub
  without per-interface product splitting, generic wireless receiver with
  shared identifier keeping unknown models unresolved, rebranded accessory
  with distinct issuer evidence preserved side-by-side, non-USB Bluetooth LE
  unclassified class preservation, non-strict BCD handling, unproven specs,
  collection boundary enforcement, and Decision 5A rights-cleared provenance
- Read-only deterministic ``resolve_peripheral`` behavior across unique,
  shared, rebranded, ambiguous, revision-mismatched, and missing cases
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
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "peripheral-catalog.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "peripheral-catalog" / "e08_wp14_peripheral_catalog.py"
)
SCHEMA_PATH = ROOT / "schemas" / "hardware-catalog" / "peripheral-catalog" / "schema.v1.json"
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "peripheral-catalog"
    / "test_e08_wp14_peripheral_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "peripheral-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP14-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "PER-001-COMPOSITE-KEYBOARD-HUB-REGISTER",
    "PER-002-COMPOSITE-HUB-INTERFACE-MAPS-SAME-PRODUCT",
    "PER-003-COMPOSITE-SUBSET-REPLAY-SAME-PRODUCT",
    "PER-004-RESOLVE-COMPOSITE-BY-HUB-INTERFACE",
    "PER-005-GENERIC-RECEIVER-UNKNOWN-MODEL-UNRESOLVED",
    "PER-006-GENERIC-RECEIVER-MODEL-ALPHA",
    "PER-007-GENERIC-RECEIVER-MODEL-BETA",
    "PER-008-GENERIC-RECEIVER-REPLAY-UNKNOWN-MODEL-UNRESOLVED",
    "PER-009-GENERIC-RECEIVER-RESOLVE-EXPLICIT-MODEL",
    "PER-010-REBRANDED-ACCESSORY-ORIGINAL-ISSUER",
    "PER-011-REBRANDED-ACCESSORY-SECOND-ISSUER",
    "PER-012-RESOLVE-REBRANDED-ACCESSORY-BY-BRAND",
    "PER-013-BLUETOOTH-UNCLASSIFIED-CLASS-EXPLICIT",
    "PER-014-NON-BCD-AND-UNPROVEN-SPECS",
    "PER-015-VENDOR-ONLY-REFUSED",
    "PER-016-ZERO-VID-REFUSED",
    "PER-017-RAW-SOURCE-BYTES-REFUSED",
    "PER-018-NOT-CLEARED-LICENSE-REFUSED",
    "PER-019-CLEARED-WITHOUT-TERMS-REFUSED",
    "PER-020-FORBIDDEN-SERIAL-BUSPORT-TENANT-REFUSED",
    "PER-021-NESTED-FORBIDDEN-KEY-REFUSED",
    "PER-022-FORBIDDEN-TARGET-COLLECTION-REFUSED",
    "PER-023-NORMALIZATION-CONTRADICTION-REFUSED",
    "PER-024-UNKNOWN-OPERATION-REFUSED",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "forbidden_target_collection",
        "forbidden_unit_or_tenant_identifier",
        "unapproved_source_bytes_or_license",
        "cleared_rights_require_terms",
        "missing_rights_evidence",
        "invalid_rights_evidence",
        "unknown_taxonomy_revision",
        "invalid_device_class",
        "invalid_transport",
        "missing_peripheral_identity_fields",
        "vendor_only_does_not_resolve",
        "invalid_usb_vendor_identifier:zero_vid",
        "invalid_usb_product_identifier:zero_pid",
        "invalid_identifier_namespace",
        "invalid_identifier_sharing",
        "invalid_interface_descriptor",
        "invalid_revision_state",
        "invalid_vendor_fields",
        "missing_vendor_for_model",
        "invalid_spec_claim",
        "invalid_claims_shape",
        "invalid_claim_origin",
        "invalid_claim_timestamp",
        "normalization_contradiction",
        "unknown_peripheral_product",
        "invalid_rebrand_attribution",
        "unknown_operation",
        "invalid_operation_payload",
    }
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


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


_PER_MOD = _load_module("uad_e08_wp14_st01_peripheral_catalog", MODULE_PATH)

APPROVED_LICENSE_STATES: frozenset[str] = _PER_MOD.APPROVED_LICENSE_STATES
COLLECTION: str = _PER_MOD.COLLECTION
CONTRACT_VERSION: str = _PER_MOD.CONTRACT_VERSION
DEVICE_CLASS_TO_CANONICAL: dict[str, str] = _PER_MOD.DEVICE_CLASS_TO_CANONICAL
FORBIDDEN_KEYS: frozenset[str] = _PER_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _PER_MOD.FORBIDDEN_KEY_SUBSTRINGS
PERIPHERAL_NAMESPACE: uuid.UUID = _PER_MOD.PERIPHERAL_NAMESPACE
VALID_TRANSPORTS: frozenset[str] = _PER_MOD.VALID_TRANSPORTS
PeripheralCatalogStore = _PER_MOD.PeripheralCatalogStore
decode_bcd_release = _PER_MOD.decode_bcd_release
find_forbidden_keys = _PER_MOD.find_forbidden_keys
normalize_hex_field = _PER_MOD.normalize_hex_field

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _base_evidence(
    issuer_id: str = "issuer:synthetic-usb-if",
    *,
    rights: str = "synthetic",
    license_state: str = "rights_cleared_synthetic",
    terms: str | None = None,
) -> list[dict[str, Any]]:
    return [
        {
            "issuer_id": issuer_id,
            "kind": "usb_descriptor_spec",
            "source": "synthetic:usb-if/example-peripheral",
            "rights": rights,
            "license_state": license_state,
            "terms": terms,
            "retrieved_at": "2026-02-01T00:00:00Z",
        }
    ]


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "taxonomy_revision": "1.1.0",
        "device_class": "keyboard",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "1234",
        "vendor_id": "mfr-synth-example",
        "vendor_name": "SynthPeripherals Example",
        "vendor_model": "SynthBoard Example",
        "hardware_revision": "rev-a1",
        "revision_status": "verified",
        "evidence": _base_evidence(),
    }
    op.update(overrides)
    return op


def _assert_conforms_to_schema(record: dict[str, Any]) -> None:
    """Verify a registered peripheral record conforms strictly to schema.v1.json."""
    assert set(record.keys()) == set(SCHEMA["required"])
    assert record["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert record["collection"] == COLLECTION == "hardware_catalog"

    p_schema = SCHEMA["properties"]["peripheral"]
    p_props = p_schema["properties"]
    p = record["peripheral"]
    assert set(p.keys()) == set(p_schema["required"])

    if p["peripheral_product_id"] is not None:
        assert UUID_RE.fullmatch(p["peripheral_product_id"])
    assert p["taxonomy_revision"] in p_props["taxonomy_revision"]["enum"]
    assert p["device_class"] in p_props["device_class"]["enum"]
    assert isinstance(p["canonical_class_id"], str) and p["canonical_class_id"]
    assert p["classification_state"] in p_props["classification_state"]["enum"]
    assert isinstance(p["raw_class_input"], str)
    assert p["transport"] in p_props["transport"]["enum"]
    assert isinstance(p["identifier_namespace"], str) and p["identifier_namespace"]
    assert isinstance(p["canonical_identifier"], str) and p["canonical_identifier"]
    assert p["identifier_sharing"] in p_props["identifier_sharing"]["enum"]
    assert p["model_resolution"] in p_props["model_resolution"]["enum"]
    assert p["revision_status"] in p_props["revision_status"]["enum"]

    if p["usb_descriptor"] is not None:
        u_schema = p_props["usb_descriptor"]
        u = p["usb_descriptor"]
        assert set(u.keys()) == set(u_schema["required"])
        assert re.fullmatch(r"^[0-9a-f]{4}$", u["usb_vendor_id"])
        assert re.fullmatch(r"^[0-9a-f]{4}$", u["usb_product_id"])
        for opt_hex in ("b_device_class", "b_device_subclass", "b_device_protocol"):
            if u[opt_hex] is not None:
                assert re.fullmatch(r"^[0-9a-f]{2}$", u[opt_hex])
        if u["bcd_device"] is not None:
            assert re.fullmatch(r"^[0-9a-f]{4}$", u["bcd_device"])
        assert u["device_class_scope"] in u_schema["properties"]["device_class_scope"]["enum"]

    iface_schema = p_props["interfaces"]["items"]
    for iface in p["interfaces"]:
        assert set(iface.keys()) == set(iface_schema["required"])
        assert isinstance(iface["interface_number"], int) and 0 <= iface["interface_number"] <= 255
        assert re.fullmatch(r"^[0-9a-f]{2}$", iface["interface_class"])
        for opt_hex in ("interface_subclass", "interface_protocol"):
            if iface[opt_hex] is not None:
                assert re.fullmatch(r"^[0-9a-f]{2}$", iface[opt_hex])

    rebrand_schema = p_props["rebrand_attributions"]["items"]
    for attr in p["rebrand_attributions"]:
        assert set(attr.keys()) == set(rebrand_schema["required"])
        assert attr["relationship"] in rebrand_schema["properties"]["relationship"]["enum"]
        assert ISO_DT_RE.fullmatch(attr["recorded_at"])

    spec_schema = p_props["spec_claims"]["items"]
    for spec in p["spec_claims"]:
        assert set(spec.keys()) == set(spec_schema["required"])
        assert spec["verification_state"] in spec_schema["properties"]["verification_state"]["enum"]

    assert isinstance(p["raw_evidence"], dict)
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in p["raw_evidence"].items())

    ev_schema = p_props["evidence"]["items"]
    assert isinstance(p["evidence"], list) and len(p["evidence"]) >= 1
    for ev in p["evidence"]:
        assert set(ev.keys()) == set(ev_schema["required"])
        assert ev["rights"] in ev_schema["properties"]["rights"]["enum"]
        assert ev["license_state"] in ev_schema["properties"]["license_state"]["enum"]
        assert ISO_DT_RE.fullmatch(ev["retrieved_at"])
        assert ev["source_bytes_published"] is False

    claim_schema = p_props["claims"]["items"]
    for clm in p["claims"]:
        assert set(clm.keys()) == set(claim_schema["required"])
        assert clm["claim_origin"] in claim_schema["properties"]["claim_origin"]["enum"]
        assert ISO_DT_RE.fullmatch(clm["recorded_at"])


def _replay_all_cases() -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Replay every fixture case sequentially through a fresh PeripheralCatalogStore."""
    store = PeripheralCatalogStore()
    products_by_case: dict[str, str] = {}
    outcomes: list[dict[str, Any]] = []

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "peripheral_product_id_case" in payload:
            ref_case = payload.pop("peripheral_product_id_case")
            assert ref_case in products_by_case, (
                f"{case_id} references unknown prior case {ref_case}"
            )
            payload["peripheral_product_id"] = products_by_case[ref_case]

        before_state = (
            copy.deepcopy(store.products),
            copy.deepcopy(store.unresolved_entries),
            copy.deepcopy(store.identifier_index),
            copy.deepcopy(store.shared_identifiers),
            copy.deepcopy(store.rebrand_index),
        )
        result = copy.deepcopy(store.apply(payload))
        after_state = (
            copy.deepcopy(store.products),
            copy.deepcopy(store.unresolved_entries),
            copy.deepcopy(store.identifier_index),
            copy.deepcopy(store.shared_identifiers),
            copy.deepcopy(store.rebrand_index),
        )

        expected = case["expected"]
        mutated = after_state != before_state
        if expected["disposition"] == "refused" or payload.get("operation") == "resolve_peripheral":
            assert not mutated, f"{case_id} unexpectedly mutated store state"

        if (
            result.get("disposition") == "accepted"
            and "record" in result
            and expected.get("product_id_present")
        ):
            pid = result["record"]["peripheral"]["peripheral_product_id"]
            assert isinstance(pid, str) and pid
            products_by_case[case_id] = pid

        outcomes.append(
            {
                "case_id": case_id,
                "expected": expected,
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
        assert "resolution" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        if "field" in expected:
            assert result.get("field") == expected["field"], case_id
        return

    assert result["reason"] == "ok", case_id
    assert result["collection"] == COLLECTION, case_id

    if "resolution" in result:
        res = result["resolution"]
        for key in ("outcome", "model_resolution", "reason_code", "identifier_shared"):
            if key in expected:
                assert res[key] == expected[key], case_id
        if expected.get("resolved_product_null"):
            assert res["peripheral_product_id"] is None, case_id
        if "resolved_product_case" in expected:
            assert (
                res["peripheral_product_id"]
                == products_by_case[expected["resolved_product_case"]]
            ), case_id
        if "candidate_count" in expected:
            assert len(res["candidate_product_ids"]) == expected["candidate_count"], case_id
        if "matched_interfaces_count" in expected:
            assert len(res["matched_interfaces"]) == expected["matched_interfaces_count"], case_id
        return

    record = result["record"]
    _assert_conforms_to_schema(record)
    assert find_forbidden_keys(record) == [], case_id

    p = record["peripheral"]
    if expected.get("product_id_present"):
        assert p["peripheral_product_id"] is not None, case_id
        expected_uuid = str(
            uuid.uuid5(
                PERIPHERAL_NAMESPACE,
                (
                    f"{p['transport']}|{p['identifier_namespace']}|"
                    f"{p['canonical_identifier']}|{p['vendor_id']}|{p['model_slug']}|"
                    f"{p['hardware_revision'] or ''}"
                ),
            )
        )
        assert p["peripheral_product_id"] == expected_uuid, case_id
    if expected.get("product_id_null"):
        assert p["peripheral_product_id"] is None, case_id
    if "same_product_as_case" in expected:
        assert p["peripheral_product_id"] == products_by_case[
            expected["same_product_as_case"]
        ], case_id
    if "distinct_product_from_case" in expected:
        assert p["peripheral_product_id"] != products_by_case[
            expected["distinct_product_from_case"]
        ], case_id

    for key in (
        "canonical_identifier",
        "device_class",
        "canonical_class_id",
        "classification_state",
        "transport",
        "identifier_namespace",
        "identifier_sharing",
        "model_resolution",
        "revision_status",
    ):
        if key in expected:
            assert p[key] == expected[key], case_id

    if "device_class_scope" in expected:
        assert p["usb_descriptor"]["device_class_scope"] == expected["device_class_scope"], case_id
    if "bcd_device_release" in expected:
        assert p["usb_descriptor"]["bcd_device_release"] == expected["bcd_device_release"], case_id
    if "interfaces_count" in expected:
        assert len(p["interfaces"]) == expected["interfaces_count"], case_id
    if "spec_verification_states" in expected:
        assert [
            s["verification_state"] for s in p["spec_claims"]
        ] == expected["spec_verification_states"], case_id
    if "rebrand_attributions_count" in expected:
        assert len(p["rebrand_attributions"]) == expected["rebrand_attributions_count"], case_id
    if "issuer_ids" in expected:
        assert [e["issuer_id"] for e in p["evidence"]] == expected["issuer_ids"], case_id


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
        ROOT / "schemas" / "hardware-catalog" / "peripheral-catalog",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_fixture_metadata_schema_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.peripheral-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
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
        assert expected["disposition"] in {"accepted", "refused"}, case["case_id"]
        if expected["disposition"] == "accepted":
            assert expected["reason"] == "ok", case["case_id"]
        else:
            assert expected["reason"] in EXPECTED_REFUSAL_REASONS, case["case_id"]

    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION
    p_props = SCHEMA["properties"]["peripheral"]["properties"]
    assert set(p_props["device_class"]["enum"]) == set(DEVICE_CLASS_TO_CANONICAL.keys())
    assert set(p_props["transport"]["enum"]) == set(VALID_TRANSPORTS)
    assert set(p_props["evidence"]["items"]["properties"]["license_state"]["enum"]) == set(
        APPROVED_LICENSE_STATES
    )
    assert p_props["evidence"]["items"]["properties"]["source_bytes_published"]["const"] is False
    assert find_forbidden_keys(SCHEMA) == []

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "peripheral-catalog.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/peripheral-catalog.json" in prompt_text
    assert "peripheral-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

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
    [
        c
        for c in CASES
        if c["expected"]["disposition"] == "refused"
        and "peripheral_product_id_case" not in c["input"]
    ],
    ids=lambda c: c["case_id"],
)
def test_replay_refused_fixture_case_in_fresh_store(case: dict[str, Any]) -> None:
    """Each refused fixture case fails identically and leaves an isolated store empty."""
    store = PeripheralCatalogStore()
    result = store.apply(copy.deepcopy(case["input"]))
    _assert_expected_outcome(case["case_id"], case["expected"], result, {})
    assert store.products == {}
    assert store.unresolved_entries == []
    assert store.identifier_index == {}


# -------------------------------------------------------- ST01 invariant & boundary checks


def test_composite_usb_interfaces_map_to_single_product_and_deduplicate() -> None:
    store = PeripheralCatalogStore()
    reg = store.apply(
        _base_register_op(
            device_class="composite_peripheral",
            usb_vendor_id="0xCAFE",
            usb_product_id="1001",
            b_device_class="00",
            bcd_device="0x0120",
            interfaces=[
                {
                    "interface_number": 1,
                    "interface_class": "03",
                    "interface_subclass": "00",
                    "interface_protocol": "00",
                    "interface_role": "hid_consumer_control",
                },
                {
                    "interface_number": 0,
                    "interface_class": "03",
                    "interface_subclass": "01",
                    "interface_protocol": "01",
                    "interface_role": "hid_keyboard",
                },
            ],
        )
    )
    assert reg["disposition"] == "accepted"
    p = reg["record"]["peripheral"]
    pid = p["peripheral_product_id"]
    assert p["usb_descriptor"]["device_class_scope"] == "interface_defined"
    assert p["usb_descriptor"]["bcd_device_release"] == "1.20"
    assert [i["interface_number"] for i in p["interfaces"]] == [0, 1]

    # Attaching duplicate + new hub interface maps to exact same product ID and sorts cleanly.
    att = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "attach_interfaces",
            "peripheral_product_id": pid,
            "interfaces": [
                {
                    "interface_number": 0,
                    "interface_class": "03",
                    "interface_subclass": "01",
                    "interface_protocol": "01",
                    "interface_role": "hid_keyboard",
                },
                {
                    "interface_number": 2,
                    "interface_class": "09",
                    "interface_subclass": "00",
                    "interface_protocol": "00",
                    "interface_role": "usb_hub",
                },
            ],
            "evidence": _base_evidence("issuer:synthetic-hub-audit"),
        }
    )
    assert att["disposition"] == "accepted"
    assert att["record"]["peripheral"]["peripheral_product_id"] == pid
    assert len(store.products) == 1
    assert [i["interface_number"] for i in att["record"]["peripheral"]["interfaces"]] == [0, 1, 2]
    assert [e["issuer_id"] for e in att["record"]["peripheral"]["evidence"]] == [
        "issuer:synthetic-usb-if",
        "issuer:synthetic-hub-audit",
    ]

    # Non-zero b_device_class sets device_class_scope == "device"; omitted sets "unresolved".
    dev_scope = store.apply(_base_register_op(usb_product_id="1002", b_device_class="09"))
    assert dev_scope["record"]["peripheral"]["usb_descriptor"]["device_class_scope"] == "device"
    unres_scope = store.apply(_base_register_op(usb_product_id="1003"))
    assert unres_scope["record"]["peripheral"]["usb_descriptor"]["device_class_scope"] == "unresolved"


def test_shared_identifier_unknown_model_remains_unresolved_and_upgrades_sharing() -> None:
    store = PeripheralCatalogStore()

    # Registering without vendor_model keeps model_resolution unresolved with no product created.
    unknown_reg = store.apply(
        _base_register_op(
            device_class="wireless_receiver",
            usb_vendor_id="cafe",
            usb_product_id="2002",
            identifier_sharing="shared",
            vendor_id=None,
            vendor_model=None,
            hardware_revision=None,
            revision_status=None,
        )
    )
    assert unknown_reg["disposition"] == "accepted"
    assert unknown_reg["record"]["peripheral"]["peripheral_product_id"] is None
    assert unknown_reg["record"]["peripheral"]["model_resolution"] == "unresolved"
    assert unknown_reg["record"]["peripheral"]["revision_status"] == "unresolved"
    assert len(store.unresolved_entries) == 1
    assert len(store.products) == 0

    # Register two distinct models under the same vid:pid (initially marked unique -> auto-upgraded to shared).
    m1 = store.apply(
        _base_register_op(
            device_class="mouse",
            usb_vendor_id="cafe",
            usb_product_id="2002",
            identifier_sharing="unique",
            vendor_id="mfr-synth-a",
            vendor_model="SynthMouse M1",
            hardware_revision="rev-1",
            revision_status="unverified",
        )
    )
    m2 = store.apply(
        _base_register_op(
            device_class="keyboard",
            usb_vendor_id="cafe",
            usb_product_id="2002",
            identifier_sharing="unique",
            vendor_id="mfr-synth-b",
            vendor_model="SynthMouse M1",
            hardware_revision="rev-1",
            revision_status="unverified",
        )
    )
    pid1 = m1["record"]["peripheral"]["peripheral_product_id"]
    pid2 = m2["record"]["peripheral"]["peripheral_product_id"]
    assert pid1 != pid2
    assert store.products[pid1]["peripheral"]["identifier_sharing"] == "shared"
    assert store.products[pid2]["peripheral"]["identifier_sharing"] == "shared"

    # Resolving without vendor_model refuses to guess and returns both candidates.
    unresolved = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_peripheral",
            "transport": "usb",
            "usb_vendor_id": "cafe",
            "usb_product_id": "2002",
        }
    )
    assert unresolved["resolution"]["outcome"] == "unresolved"
    assert unresolved["resolution"]["reason_code"] == "shared_identifier_unknown_model"
    assert unresolved["resolution"]["peripheral_product_id"] is None
    assert unresolved["resolution"]["candidate_product_ids"] == sorted([pid1, pid2])

    # Resolving with model slug shared across two vendors and no vendor_id reports ambiguous.
    ambiguous = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_peripheral",
            "transport": "usb",
            "usb_vendor_id": "cafe",
            "usb_product_id": "2002",
            "vendor_model": "SynthMouse M1",
        }
    )
    assert ambiguous["resolution"]["outcome"] == "ambiguous"
    assert ambiguous["resolution"]["reason_code"] == "ambiguous_candidates"
    assert ambiguous["resolution"]["peripheral_product_id"] is None
    assert ambiguous["resolution"]["candidate_product_ids"] == sorted([pid1, pid2])

    # Disambiguating by vendor_id resolves the exact product.
    resolved = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_peripheral",
            "transport": "usb",
            "usb_vendor_id": "cafe",
            "usb_product_id": "2002",
            "vendor_id": "mfr-synth-b",
            "vendor_model": "SynthMouse M1",
        }
    )
    assert resolved["resolution"]["outcome"] == "resolved"
    assert resolved["resolution"]["peripheral_product_id"] == pid2

    # Querying a nonexistent model for a known identifier returns model_not_found_for_identifier.
    not_found = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_peripheral",
            "transport": "usb",
            "usb_vendor_id": "cafe",
            "usb_product_id": "2002",
            "vendor_id": "mfr-synth-b",
            "vendor_model": "Nonexistent Model",
        }
    )
    assert not_found["resolution"]["outcome"] == "unresolved"
    assert not_found["resolution"]["reason_code"] == "model_not_found_for_identifier"


def test_rebrand_attributions_preserve_distinct_issuers_and_resolve_by_brand() -> None:
    store = PeripheralCatalogStore()
    orig = store.apply(
        _base_register_op(
            device_class="dock",
            usb_vendor_id="cafe",
            usb_product_id="3003",
            vendor_id="mfr-synth-oem",
            vendor_name="SynthOEM",
            vendor_model="Dock Core",
            evidence=_base_evidence(
                "issuer:synthetic-oem",
                rights="cleared",
                license_state="rights_cleared_open_spec",
                terms="Open Spec v1",
            ),
        )
    )
    pid = orig["record"]["peripheral"]["peripheral_product_id"]

    rebrand = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_rebrand_attribution",
            "peripheral_product_id": pid,
            "brand_vendor_id": "mfr-synth-brand-b",
            "brand_vendor_name": "SynthBrand B",
            "brand_model_name": "BrandB Travel Dock",
            "relationship": "oem_rebrander",
            "recorded_at": "2026-02-05T00:00:00Z",
            "evidence": _base_evidence(
                "issuer:synthetic-brand-b",
                rights="cleared",
                license_state="rights_cleared_mit",
                terms="MIT Synthetic v1",
            ),
        }
    )
    assert rebrand["disposition"] == "accepted"
    p = rebrand["record"]["peripheral"]
    assert len(p["rebrand_attributions"]) == 1
    assert [ev["issuer_id"] for ev in p["evidence"]] == [
        "issuer:synthetic-oem",
        "issuer:synthetic-brand-b",
    ]
    assert all(ev["source_bytes_published"] is False for ev in p["evidence"])

    by_brand = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "resolve_peripheral",
            "transport": "usb",
            "usb_vendor_id": "cafe",
            "usb_product_id": "3003",
            "vendor_id": "mfr-synth-brand-b",
            "vendor_model": "BrandB Travel Dock",
        }
    )
    assert by_brand["resolution"]["outcome"] == "resolved"
    assert by_brand["resolution"]["peripheral_product_id"] == pid
    assert by_brand["resolution"]["reason_code"] == "matched_by_model_and_identifier"


def test_device_class_transport_bcd_and_revision_boundaries() -> None:
    assert normalize_hex_field("0xCAF", "usb_vendor_id", width=4) == "0caf"
    assert decode_bcd_release("0120") == "1.20"
    assert decode_bcd_release("0000") == "0.00"
    assert decode_bcd_release("0a10") is None
    assert decode_bcd_release("0f10") is None

    store = PeripheralCatalogStore()
    for idx, (cls_name, canonical_cls) in enumerate(DEVICE_CLASS_TO_CANONICAL.items(), start=1):
        res = store.apply(
            _base_register_op(
                device_class=cls_name,
                usb_product_id=f"{idx:04x}",
                vendor_model=f"Model {cls_name}",
            )
        )
        assert res["disposition"] == "accepted"
        p = res["record"]["peripheral"]
        assert p["device_class"] == cls_name
        assert p["canonical_class_id"] == canonical_cls
        expected_state = "unclassified" if cls_name == "unknown" else "classified"
        assert p["classification_state"] == expected_state

    # Unrecognized class preserves raw_class_input and maps to unknown/unclassified.
    unrec = store.apply(
        _base_register_op(
            device_class="haptic_exoskeleton_proto",
            transport="bluetooth_le",
            canonical_identifier="004C:0999",
            usb_vendor_id=None,
            usb_product_id=None,
            hardware_revision=None,
            revision_status=None,
        )
    )
    assert unrec["disposition"] == "accepted"
    up = unrec["record"]["peripheral"]
    assert up["device_class"] == "unknown"
    assert up["canonical_class_id"] == "hw.class.unknown"
    assert up["classification_state"] == "unclassified"
    assert up["raw_class_input"] == "haptic_exoskeleton_proto"
    assert up["usb_descriptor"] is None
    assert up["revision_status"] == "unresolved"

    # Revision defaults to unverified when hardware_revision is supplied without revision_status.
    rev_default = store.apply(
        _base_register_op(
            usb_product_id="7777",
            hardware_revision="rev-c1",
            revision_status=None,
        )
    )
    assert rev_default["record"]["peripheral"]["revision_status"] == "unverified"


def test_collection_boundary_forbidden_keys_and_decision5a_refusals() -> None:
    store = PeripheralCatalogStore()

    # Collection boundary
    for bad_collection in ("user_data", "software_catalog", "", None):
        res = store.apply(_base_register_op(target_collection=bad_collection))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Every forbidden key and substring is refused at top level and nested inside claims/evidence.
    for key in sorted(FORBIDDEN_KEYS):
        res = store.apply(_base_register_op(**{key: "SYNTH-FORBIDDEN-PLACEHOLDER"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        nested_key = f"custom_{sub}_tag"
        nested = _base_register_op(
            claims=[
                {
                    "claim_id": "clm-1",
                    "field": "note",
                    "value": [{"nested": {nested_key: "SYNTH-PLACEHOLDER"}}],
                    "claim_origin": "observed",
                    "source_id": "synthetic:probe",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ]
        )
        res = store.apply(nested)
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [nested_key],
        }

    # Decision 5A source bytes and licensing refusals
    assert store.apply(_base_register_op(raw_source_bytes="c3ludGhldGlj")) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes_or_license",
    }
    assert store.apply(_base_register_op(publish_source_bytes=True)) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes_or_license",
    }
    assert store.apply(
        _base_register_op(
            evidence=[{**_base_evidence()[0], "publish_source_bytes": True}]
        )
    ) == {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}
    assert store.apply(
        _base_register_op(
            evidence=[
                {
                    **_base_evidence()[0],
                    "rights": "not_cleared",
                    "license_state": "unapproved_proprietary",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}
    assert store.apply(
        _base_register_op(
            evidence=[
                {
                    **_base_evidence()[0],
                    "rights": "cleared",
                    "license_state": "rights_cleared_cc0",
                    "terms": "   ",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "cleared_rights_require_terms"}
    assert store.apply(_base_register_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_rights_evidence",
    }


def test_validation_edge_cases_and_malformed_inputs_refused() -> None:
    store = PeripheralCatalogStore()

    assert store.apply("not-a-dict") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "invalid_operation_payload",
    }
    assert store.apply({"target_collection": "hardware_catalog", "operation": "unknown_op"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply(_base_register_op(taxonomy_revision="2.0.0"))["reason"] == "unknown_taxonomy_revision"
    assert store.apply(_base_register_op(device_class=42))["reason"] == "invalid_device_class"
    assert store.apply(_base_register_op(transport="i2c_magic"))["reason"] == "invalid_transport"
    assert store.apply(_base_register_op(transport=123))["reason"] == "invalid_transport"
    assert store.apply(_base_register_op(usb_vendor_id=None, usb_product_id=None))["reason"] == "missing_peripheral_identity_fields"
    assert store.apply(_base_register_op(usb_product_id=None))["reason"] == "vendor_only_does_not_resolve"
    assert store.apply(_base_register_op(usb_vendor_id="0000"))["reason"] == "invalid_usb_vendor_identifier:zero_vid"
    assert store.apply(_base_register_op(usb_product_id="0000"))["reason"] == "invalid_usb_product_identifier:zero_pid"
    assert store.apply(_base_register_op(usb_vendor_id="zzzz"))["reason"] == "invalid_usb_hex_field:usb_vendor_id"
    assert store.apply(_base_register_op(usb_product_id=1001))["reason"] == "invalid_usb_hex_field:usb_product_id"
    assert store.apply(_base_register_op(bcd_device="12345"))["reason"] == "invalid_usb_hex_field:bcd_device"
    assert (
        store.apply(
            _base_register_op(
                transport="bluetooth_le",
                usb_vendor_id=None,
                usb_product_id=None,
                canonical_identifier="",
            )
        )["reason"]
        == "missing_peripheral_identity_fields"
    )
    assert (
        store.apply(
            _base_register_op(
                transport="bluetooth_le",
                usb_vendor_id=None,
                usb_product_id=None,
                canonical_identifier="004c:0001",
                identifier_namespace="",
            )
        )["reason"]
        == "invalid_identifier_namespace"
    )
    assert store.apply(_base_register_op(identifier_sharing="public"))["reason"] == "invalid_identifier_sharing"
    assert store.apply(_base_register_op(vendor_id=None))["reason"] == "missing_vendor_for_model"
    assert store.apply(_base_register_op(vendor_model=123))["reason"] == "invalid_vendor_fields"
    assert store.apply(_base_register_op(vendor_model="---"))["reason"] == "invalid_vendor_fields"
    assert (
        store.apply(_base_register_op(hardware_revision=None, revision_status="verified"))["reason"]
        == "invalid_revision_state"
    )
    assert (
        store.apply(_base_register_op(hardware_revision="rev-1", revision_status="bogus"))["reason"]
        == "invalid_revision_state"
    )
    assert (
        store.apply(_base_register_op(interfaces=[{"interface_number": True, "interface_class": "03"}]))[
            "reason"
        ]
        == "invalid_interface_descriptor"
    )
    assert (
        store.apply(_base_register_op(interfaces=[{"interface_number": 256, "interface_class": "03"}]))[
            "reason"
        ]
        == "invalid_interface_descriptor"
    )
    assert (
        store.apply(
            _base_register_op(
                interfaces=[{"interface_number": 0, "interface_class": "03", "extra": "x"}]
            )
        )["reason"]
        == "invalid_interface_descriptor"
    )
    assert store.apply(_base_register_op(claims="bad"))["reason"] == "invalid_claims_shape"
    assert (
        store.apply(
            _base_register_op(
                claims=[
                    {
                        "field": "note",
                        "value": "ok",
                        "claim_origin": "guessed",
                        "source_id": "synthetic:s",
                        "recorded_at": "2026-02-01T00:00:00Z",
                    }
                ]
            )
        )["reason"]
        == "invalid_claim_origin"
    )
    assert (
        store.apply(
            _base_register_op(
                claims=[
                    {
                        "field": "note",
                        "value": "ok",
                        "claim_origin": "observed",
                        "source_id": "synthetic:s",
                        "recorded_at": "not-a-timestamp",
                    }
                ]
            )
        )["reason"]
        == "invalid_claim_timestamp"
    )
    assert (
        store.apply(_base_register_op(spec_claims=[{"field": "watts", "verification_state": "magic"}]))[
            "reason"
        ]
        == "invalid_spec_claim"
    )
    assert (
        store.apply(_base_register_op(raw_evidence={"usb_vendor_id": "beef"}))["reason"]
        == "normalization_contradiction"
    )
    assert (
        store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "attach_interfaces",
                "peripheral_product_id": "00000000-0000-4000-8000-000000000000",
                "interfaces": [{"interface_number": 0, "interface_class": "03"}],
                "evidence": _base_evidence(),
            }
        )["reason"]
        == "unknown_peripheral_product"
    )
    assert (
        store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_rebrand_attribution",
                "peripheral_product_id": "00000000-0000-4000-8000-000000000000",
                "brand_vendor_id": "mfr-synth-brand",
                "brand_model_name": "SynthBrand Model",
                "relationship": "oem_rebrander",
                "recorded_at": "2026-02-01T00:00:00Z",
                "evidence": _base_evidence(),
            }
        )["reason"]
        == "unknown_peripheral_product"
    )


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
