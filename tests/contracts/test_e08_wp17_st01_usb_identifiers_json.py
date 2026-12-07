"""Offline contract tests for UAD-E08-WP17-T01-ST01 (#617).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/usb-identifiers.json`` against
``schemas/hardware-catalog/usb-identifiers/usb_validator.py`` and
``schemas/hardware-catalog/usb-identifiers/usb_ids.py``, verifying all
positive, negative/refusal, and boundary invariants:

- Deliverable metadata, deterministic SHA-256 fixture digest, schema contract
  alignment, and planning documentation coverage
- All 23 documented cases (``USB-001-NORMALIZE-VID-PID-CASE-ZEROS`` through
  ``USB-023-MISSING-BOTH-REFUSED``) replayed sequentially and independently
- Normalization reversibility (case/0x/zero-padding) and strict BCD vs non-BCD
  release decoding (unproven values stay explicitly ``null``)
- Vendor-only refusal (``vendor_only_does_not_resolve``) and missing-both
  refusal (``missing_usb_identity_fields``)
- Reused PIDs across vendors and differing device-level class tuples staying
  distinct, while composite interface contexts and normal vs bootloader modes
  never split one physical product
- Zero VID/PID, invalid hex/over-width fields, raw-evidence contradictions,
  ``hardware_catalog`` collection boundary, recursive unit-serial/bus-port/tenant
  exclusions, and Decision 5A rights-cleared provenance + claim-origin tracking
- Offline stdlib-only imports and zero secrets in all scoped artifacts

Python >= 3.12 standard library + pytest only; 100% offline, synthetic data only.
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

USB_DIR = ROOT / "schemas" / "hardware-catalog" / "usb-identifiers"
USB_IDS_PATH = USB_DIR / "usb_ids.py"
VALIDATOR_PATH = USB_DIR / "usb_validator.py"
SCHEMA_PATH = USB_DIR / "schema.v1.json"
PARENT_TEST_PATH = USB_DIR / "test_usb_identifiers.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "usb-identifiers.json"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "usb-identifiers.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP17-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "USB-001-NORMALIZE-VID-PID-CASE-ZEROS",
    "USB-002-NORMALIZE-CLASS-SUBCLASS-PROTOCOL",
    "USB-003-NORMALIZE-BCD-RELEASE",
    "USB-004-NON-BCD-KEPT-EXPLICIT",
    "USB-005-VENDOR-ONLY-REFUSED",
    "USB-006-REGISTER-HUB",
    "USB-007-REUSED-PID-A",
    "USB-008-REUSED-PID-B",
    "USB-009-SHARED-PID-DIFFERENT-CLASS",
    "USB-010-SAME-TUPLE-SAME-IDENTITY",
    "USB-011-COMPOSITE-A",
    "USB-012-COMPOSITE-B",
    "USB-013-BOOTLOADER-NORMAL-SAME-PRODUCT",
    "USB-014-VENDOR-MISMATCH-REFUSED",
    "USB-015-INVALID-ZERO-VID-REFUSED",
    "USB-016-INVALID-ZERO-PID-REFUSED",
    "USB-017-INVALID-HEX-REFUSED",
    "USB-018-BCD-TOO-LONG-REFUSED",
    "USB-019-ISERIAL-BUSPORT-REFUSED",
    "USB-020-NOT-CLEARED-EVIDENCE-REFUSED",
    "USB-021-CLEARED-WITHOUT-TERMS-REFUSED",
    "USB-022-CLAIMS-ORIGINS",
    "USB-023-MISSING-BOTH-REFUSED",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "forbidden_target_collection",
        "forbidden_unit_or_tenant_identifier",
        "unknown_operation",
        "vendor_only_does_not_resolve",
        "missing_usb_identity_fields",
        "invalid_usb_hex_field:usb_vendor_id",
        "invalid_usb_hex_field:usb_product_id",
        "invalid_usb_hex_field:b_device_class",
        "invalid_usb_hex_field:b_device_subclass",
        "invalid_usb_hex_field:b_device_protocol",
        "invalid_usb_hex_field:bcd_device",
        "invalid_usb_vendor_identifier:zero_vid",
        "invalid_usb_product_identifier:zero_pid",
        "normalization_contradiction",
        "invalid_interface_contexts",
        "missing_rights_evidence",
        "invalid_rights_evidence",
        "unapproved_source_bytes_or_license",
        "cleared_rights_require_terms",
        "invalid_claims_shape",
        "invalid_claim_origin",
        "invalid_claim_timestamp",
        "invalid_transport_mode",
        "invalid_firmware_mode",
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

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX4_RE = re.compile(r"^[0-9a-f]{4}$")
HEX2_RE = re.compile(r"^[0-9a-f]{2}$")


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


_USB_IDS_MOD = _load_module("usb_ids", USB_IDS_PATH)
_USB_VAL_MOD = _load_module("uad_e08_wp17_st01_usb_validator", VALIDATOR_PATH)

CANONICAL_USB_RE = _USB_IDS_MOD.CANONICAL_USB_RE
DEVICE_CLASS_SCOPES = _USB_IDS_MOD.DEVICE_CLASS_SCOPES
TRANSPORT_MODES = _USB_IDS_MOD.TRANSPORT_MODES
decode_bcd_release = _USB_IDS_MOD.decode_bcd_release
from_canonical_identifier = _USB_IDS_MOD.from_canonical_identifier
normalize_bcd_device = _USB_IDS_MOD.normalize_bcd_device
normalize_hex_field = _USB_IDS_MOD.normalize_hex_field
to_canonical_identifier = _USB_IDS_MOD.to_canonical_identifier

COLLECTION: str = _USB_VAL_MOD.COLLECTION
CONTRACT_VERSION: str = _USB_VAL_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: set[str] = _USB_VAL_MOD.FORBIDDEN_KEYS
USB_NAMESPACE: uuid.UUID = _USB_VAL_MOD.USB_NAMESPACE
VALID_CLAIM_ORIGINS: set[str] = _USB_VAL_MOD.VALID_CLAIM_ORIGINS
VALID_RIGHTS: set[str] = _USB_VAL_MOD.VALID_RIGHTS
UsbIdentifierStore = _USB_VAL_MOD.UsbIdentifierStore
find_forbidden_keys = _USB_VAL_MOD.find_forbidden_keys

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_usb_identity",
        "usb_vendor_id": "1d6b",
        "usb_product_id": "0003",
        "b_device_class": "09",
        "b_device_subclass": "00",
        "b_device_protocol": "00",
        "bcd_device": "0210",
        "evidence": [
            {
                "kind": "usb_id_registry_snapshot",
                "source": "synthetic:example-usb-ids",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "claims": [],
    }
    op.update(overrides)
    return op


def _assert_conforms_to_register_schema(record: dict[str, Any], case_id: str) -> None:
    """Validate a register_usb_identity record against schema.v1.json."""
    top_props = SCHEMA["properties"]
    assert set(record.keys()) == set(SCHEMA["required"]), case_id
    assert record["contract_version"] == top_props["contract_version"]["const"], case_id
    assert record["collection"] == top_props["collection"]["const"], case_id

    identity_schema = top_props["usb_identity"]
    identity = record["usb_identity"]
    assert set(identity.keys()) == set(identity_schema["required"]), case_id
    assert find_forbidden_keys(record) == [], case_id

    parsed_uuid = uuid.UUID(identity["device_model_id"])
    assert str(parsed_uuid) == identity["device_model_id"], case_id
    assert parsed_uuid.version == 5, case_id

    assert CANONICAL_USB_RE.fullmatch(identity["canonical_identifier"]), case_id
    assert HEX4_RE.fullmatch(identity["usb_vendor_id"]), case_id
    assert HEX4_RE.fullmatch(identity["usb_product_id"]), case_id
    assert (
        identity["canonical_identifier"]
        == f"{identity['usb_vendor_id']}:{identity['usb_product_id']}"
    ), case_id

    for cls_key in ("b_device_class", "b_device_subclass", "b_device_protocol"):
        val = identity[cls_key]
        assert val is None or HEX2_RE.fullmatch(val), f"{case_id}: {cls_key}={val!r}"

    assert identity["device_class_scope"] in DEVICE_CLASS_SCOPES, case_id
    assert identity["bcd_device"] is None or HEX4_RE.fullmatch(identity["bcd_device"]), case_id
    assert identity["bcd_device_release"] is None or isinstance(
        identity["bcd_device_release"], str
    ), case_id
    assert identity["transport_mode"] in TRANSPORT_MODES, case_id
    assert identity["firmware_mode"] in TRANSPORT_MODES, case_id

    for ctx in identity["interface_contexts"]:
        assert set(ctx.keys()) == {
            "interface_number",
            "interface_class",
            "interface_subclass",
            "interface_protocol",
        }, case_id
        assert ctx["interface_number"] is None or (
            isinstance(ctx["interface_number"], int) and not isinstance(ctx["interface_number"], bool)
        ), case_id
        for hex_key in ("interface_class", "interface_subclass", "interface_protocol"):
            assert ctx[hex_key] is None or HEX2_RE.fullmatch(ctx[hex_key]), case_id

    assert isinstance(identity["raw_evidence"], dict), case_id
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in identity["raw_evidence"].items()), case_id

    assert isinstance(identity["evidence"], list) and len(identity["evidence"]) >= 1, case_id
    for ev in identity["evidence"]:
        assert set(ev.keys()) == {"kind", "source", "rights", "terms", "retrieved_at"}, case_id
        assert isinstance(ev["kind"], str) and ev["kind"], case_id
        assert isinstance(ev["source"], str) and ev["source"], case_id
        assert ev["rights"] in VALID_RIGHTS, case_id
        assert ev["terms"] is None or isinstance(ev["terms"], str), case_id
        assert ISO_UTC_RE.fullmatch(ev["retrieved_at"]), case_id

    for clm in identity["claims"]:
        assert set(clm.keys()) == {
            "claim_id",
            "field",
            "value",
            "claim_origin",
            "source_id",
            "recorded_at",
        }, case_id
        assert isinstance(clm["claim_id"], str) and clm["claim_id"], case_id
        assert isinstance(clm["field"], str) and clm["field"], case_id
        assert clm["claim_origin"] in VALID_CLAIM_ORIGINS, case_id
        assert isinstance(clm["source_id"], str) and clm["source_id"], case_id
        assert ISO_UTC_RE.fullmatch(clm["recorded_at"]), case_id


def _replay_all_cases() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], Any]:
    """Replay every fixture case sequentially through a fresh UsbIdentifierStore."""
    store = UsbIdentifierStore()
    results_by_case: dict[str, dict[str, Any]] = {}
    meta_by_case: dict[str, dict[str, Any]] = {}

    for case in CASES:
        case_id = case["case_id"]
        before_ids = dict(store.identities)
        result = copy.deepcopy(store.apply(copy.deepcopy(case["input"])))
        results_by_case[case_id] = result
        meta_by_case[case_id] = {
            "before_count": len(before_ids),
            "after_count": len(store.identities),
            "mutated": store.identities != before_ids,
        }
    return results_by_case, meta_by_case, store


def _assert_case_outcome(
    case: dict[str, Any],
    result: dict[str, Any],
    meta: dict[str, Any],
    results_by_case: dict[str, dict[str, Any]],
) -> None:
    case_id = case["case_id"]
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], f"{case_id}: {result}"
    assert result["reason"] == expected["reason"], f"{case_id}: {result}"

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        assert not meta["mutated"], f"{case_id}: refused input must not mutate store"
        assert expected["reason"] in EXPECTED_REFUSAL_REASONS, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        if "field" in expected:
            assert result.get("field") == expected["field"], case_id
        return

    assert result["reason"] == "ok", case_id
    assert result["collection"] == COLLECTION, case_id
    record = result["record"]
    assert record["contract_version"] == CONTRACT_VERSION, case_id
    assert record["collection"] == COLLECTION, case_id

    op_type = case["input"].get("operation", "normalize_usb_identity")
    if op_type == "normalize_usb_identity":
        assert not meta["mutated"], f"{case_id}: normalize must not register identities"
        identity = record
    else:
        _assert_conforms_to_register_schema(record, case_id)
        identity = record["usb_identity"]
        expected_key = (
            f"{identity['usb_vendor_id']}|{identity['usb_product_id']}|"
            f"{identity['b_device_class'] or ''}|{identity['b_device_subclass'] or ''}|"
            f"{identity['b_device_protocol'] or ''}|{identity['bcd_device'] or ''}"
        )
        assert identity["device_model_id"] == str(uuid.uuid5(USB_NAMESPACE, expected_key)), case_id

    for direct_key in (
        "canonical_identifier",
        "usb_vendor_id",
        "usb_product_id",
        "bcd_device",
        "bcd_device_release",
        "raw_evidence",
        "device_class_scope",
        "interface_contexts",
    ):
        if direct_key in expected:
            assert identity[direct_key] == expected[direct_key], f"{case_id}: {direct_key}"

    if "class_fields" in expected:
        for field_name, expected_val in expected["class_fields"].items():
            assert identity[field_name] == expected_val, f"{case_id}: {field_name}"

    if "claim_origins" in expected:
        assert [c["claim_origin"] for c in identity["claims"]] == expected["claim_origins"], case_id

    if "distinct_model_from_case" in expected:
        other_id = results_by_case[expected["distinct_model_from_case"]]["record"]["usb_identity"][
            "device_model_id"
        ]
        assert identity["device_model_id"] != other_id, case_id

    if "same_model_as_case" in expected:
        other_id = results_by_case[expected["same_model_as_case"]]["record"]["usb_identity"][
            "device_model_id"
        ]
        assert identity["device_model_id"] == other_id, case_id


# ------------------------------------------------ deliverable & metadata gates


def test_deliverable_paths_no_init_py_and_unique_basename() -> None:
    this_file = Path(__file__).resolve()
    assert this_file.name == "test_e08_wp17_st01_usb_identifiers_json.py"
    assert FIXTURE_PATH.is_file()
    assert VALIDATOR_PATH.is_file()
    assert USB_IDS_PATH.is_file()
    assert SCHEMA_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.is_dir():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    matches = [p for p in (ROOT / "tests").rglob(this_file.name)]
    assert matches == [this_file], f"basename must be globally unique under tests/: {matches}"


def test_fixture_metadata_digest_schema_and_docs_alignment() -> None:
    digest1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest1 == digest2
    assert re.fullmatch(r"[0-9a-f]{64}", digest1)

    assert FIXTURE["fixture_id"] == "uad.usb-identifiers.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in usb-identifiers.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        assert case["expected"]["disposition"] in {"accepted", "refused"}

    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION
    assert find_forbidden_keys(SCHEMA) == []

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "usb-identifiers.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/usb-identifiers.json" in prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "usb-identifiers.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        short_id = "-".join(case_id.split("-")[:2])
        assert case_id in doc_text or short_id in doc_text, f"{case_id} missing from {DOC_PATH}"


# ------------------------------------------------ full fixture replay


def test_replay_all_cases_sequentially_with_expected_store_state() -> None:
    results_by_case, meta_by_case, store = _replay_all_cases()
    assert len(results_by_case) == len(EXPECTED_CASE_IDS) == 23

    for case in CASES:
        case_id = case["case_id"]
        _assert_case_outcome(case, results_by_case[case_id], meta_by_case[case_id], results_by_case)

    # Distinct physical models registered in store:
    # USB-006 (1d6b:0003 class 09 bcd 0210; re-matched by USB-010 & USB-013),
    # USB-007 (aaaa:1234), USB-008 (bbbb:1234),
    # USB-009 (1d6b:0003 class 08),
    # USB-011 (1d6b:0003 class 00; re-matched by USB-012),
    # USB-022 (1d6b:0004 class 09).
    assert len(store.identities) == 6
    expected_unique_ids = {
        results_by_case[cid]["record"]["usb_identity"]["device_model_id"]
        for cid in (
            "USB-006-REGISTER-HUB",
            "USB-007-REUSED-PID-A",
            "USB-008-REUSED-PID-B",
            "USB-009-SHARED-PID-DIFFERENT-CLASS",
            "USB-011-COMPOSITE-A",
            "USB-022-CLAIMS-ORIGINS",
        )
    }
    assert set(store.identities.keys()) == expected_unique_ids


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_each_st01_case_individually(case_id: str) -> None:
    results_by_case, meta_by_case, _ = _replay_all_cases()
    _assert_case_outcome(
        CASES_BY_ID[case_id],
        results_by_case[case_id],
        meta_by_case[case_id],
        results_by_case,
    )


# ------------------------------------------------ core invariants & edges


def test_hex_normalization_bcd_decoding_and_canonical_round_trip() -> None:
    assert normalize_hex_field("  0X1a ", "usb_vendor_id") == "001a"
    assert normalize_hex_field("0x9", "b_device_class", width=2) == "09"
    assert normalize_bcd_device(" 0x0210 ") == "0210"

    assert decode_bcd_release("0210") == "2.10"
    assert decode_bcd_release("0001") == "0.01"
    assert decode_bcd_release("1234") == "12.34"
    assert decode_bcd_release("0a10") is None
    assert decode_bcd_release("210") is None

    canonical = to_canonical_identifier("1d6b", "0003")
    assert canonical == "1d6b:0003"
    assert from_canonical_identifier(canonical) == {
        "usb_vendor_id": "1d6b",
        "usb_product_id": "0003",
    }
    for bad_canonical in ("1D6B:0003", "1d6b:003", "1d6b-0003", "1d6b:0003:01"):
        with pytest.raises(ValueError, match="canonical_identifier"):
            from_canonical_identifier(bad_canonical)

    for bad_val in (123, None, "", "0x", "zzzz", "12345"):
        with pytest.raises(ValueError, match="usb_vendor_id"):
            normalize_hex_field(bad_val, "usb_vendor_id")


def test_vendor_only_zero_ids_and_invalid_hex_refusals() -> None:
    store = UsbIdentifierStore()

    for op in ("normalize_usb_identity", "register_usb_identity"):
        vendor_only = store.apply(
            _base_register_op(operation=op, usb_product_id=None)
        )
        assert vendor_only == {
            "disposition": "refused",
            "reason": "vendor_only_does_not_resolve",
        }

        missing_both = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": op,
                "evidence": _base_register_op()["evidence"],
            }
        )
        assert missing_both == {
            "disposition": "refused",
            "reason": "missing_usb_identity_fields",
        }

        missing_vid_with_pid = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": op,
                "usb_product_id": "0003",
                "evidence": _base_register_op()["evidence"],
            }
        )
        assert missing_vid_with_pid == {
            "disposition": "refused",
            "reason": "missing_usb_identity_fields",
        }

    for zero_vid in ("0", "0000", "0x0", " 0X0000 "):
        assert store.apply(_base_register_op(usb_vendor_id=zero_vid)) == {
            "disposition": "refused",
            "reason": "invalid_usb_vendor_identifier:zero_vid",
        }

    for zero_pid in ("0", "0000", "0x00", " 0X0000 "):
        assert store.apply(_base_register_op(usb_product_id=zero_pid)) == {
            "disposition": "refused",
            "reason": "invalid_usb_product_identifier:zero_pid",
        }

    for field_name, bad_hex in (
        ("usb_vendor_id", "xyz1"),
        ("usb_vendor_id", "12345"),
        ("usb_product_id", "zz01"),
        ("usb_product_id", "0x"),
        ("b_device_class", "100"),
        ("b_device_class", 9),
        ("b_device_subclass", "gg"),
        ("b_device_protocol", "0x123"),
        ("bcd_device", "021000"),
    ):
        assert store.apply(_base_register_op(**{field_name: bad_hex})) == {
            "disposition": "refused",
            "reason": f"invalid_usb_hex_field:{field_name}",
        }

    assert store.apply(_base_register_op(usb_product_id=1234)) == {
        "disposition": "refused",
        "reason": "vendor_only_does_not_resolve",
    }


def test_composite_interfaces_modes_and_class_scopes() -> None:
    store = UsbIdentifierStore()

    unresolved_class = store.apply(
        _base_register_op(
            b_device_class=None,
            b_device_subclass=None,
            b_device_protocol=None,
            bcd_device=None,
        )
    )
    assert unresolved_class["disposition"] == "accepted"
    assert unresolved_class["record"]["usb_identity"]["device_class_scope"] == "unresolved"
    assert unresolved_class["record"]["usb_identity"]["transport_mode"] == "unresolved"
    assert unresolved_class["record"]["usb_identity"]["firmware_mode"] == "unresolved"

    # Normal vs bootloader modes on the same tuple produce identical device_model_id
    normal = store.apply(
        _base_register_op(transport_mode="normal", firmware_mode="normal")
    )
    bootloader = store.apply(
        _base_register_op(transport_mode="bootloader", firmware_mode="bootloader")
    )
    assert normal["disposition"] == "accepted"
    assert bootloader["disposition"] == "accepted"
    assert (
        normal["record"]["usb_identity"]["device_model_id"]
        == bootloader["record"]["usb_identity"]["device_model_id"]
    )

    # Composite devices with different interface_contexts keep same device_model_id
    comp_a = store.apply(
        _base_register_op(
            b_device_class="00",
            interface_contexts=[
                {
                    "interface_number": "0",
                    "interface_class": "0x03",
                    "interface_subclass": "1",
                    "interface_protocol": None,
                }
            ],
        )
    )
    comp_b = store.apply(
        _base_register_op(
            b_device_class="00",
            interface_contexts=None,
        )
    )
    assert comp_a["disposition"] == "accepted"
    assert comp_b["disposition"] == "accepted"
    assert comp_a["record"]["usb_identity"]["device_class_scope"] == "interface_defined"
    assert comp_a["record"]["usb_identity"]["interface_contexts"] == [
        {
            "interface_number": 0,
            "interface_class": "03",
            "interface_subclass": "01",
            "interface_protocol": None,
        }
    ]
    assert comp_b["record"]["usb_identity"]["interface_contexts"] == []
    assert (
        comp_a["record"]["usb_identity"]["device_model_id"]
        == comp_b["record"]["usb_identity"]["device_model_id"]
    )

    for bad_ctx in (
        "not-a-list",
        ["not-a-dict"],
        [{"interface_number": "0", "unexpected": "1"}],
        [{"interface_number": 0}],
        [{"interface_number": "abc"}],
        [{"interface_class": "100"}],
    ):
        assert store.apply(_base_register_op(interface_contexts=bad_ctx)) == {
            "disposition": "refused",
            "reason": "invalid_interface_contexts",
        }

    assert store.apply(_base_register_op(transport_mode="dfu")) == {
        "disposition": "refused",
        "reason": "invalid_transport_mode",
    }
    assert store.apply(_base_register_op(firmware_mode="recovery")) == {
        "disposition": "refused",
        "reason": "invalid_firmware_mode",
    }


def test_raw_evidence_contradictions_evidence_rights_and_claims_boundaries() -> None:
    store = UsbIdentifierStore()

    # Raw evidence mismatches
    for raw_ev, expected_field in (
        ("not-a-dict", "raw_evidence"),
        ({"unknown_key": "0001"}, "unknown_key"),
        ({"usb_vendor_id": "1d6c"}, "usb_vendor_id"),
        ({"usb_product_id": "zzzz"}, "usb_product_id"),
        ({"b_device_class": "08"}, "b_device_class"),
    ):
        assert store.apply(_base_register_op(raw_evidence=raw_ev)) == {
            "disposition": "refused",
            "reason": "normalization_contradiction",
            "field": expected_field,
        }

    # Matching raw evidence in alternative spelling is accepted
    assert (
        store.apply(
            _base_register_op(
                raw_evidence={"usb_vendor_id": "0X1D6B", "b_device_class": "9"}
            )
        )["disposition"]
        == "accepted"
    )

    # Cleared rights with explicit terms is accepted
    cleared = store.apply(
        _base_register_op(
            evidence=[
                {
                    "kind": "usb_id_registry_snapshot",
                    "source": "synthetic:example-usb-ids",
                    "rights": "cleared",
                    "terms": "BSD-3-Clause",
                    "retrieved_at": "2026-02-01T00:00:00Z",
                }
            ]
        )
    )
    assert cleared["disposition"] == "accepted"

    # Refused evidence shapes and rights
    assert store.apply(_base_register_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_rights_evidence",
    }
    assert store.apply(_base_register_op(evidence=["bad"])) == {
        "disposition": "refused",
        "reason": "invalid_rights_evidence",
    }
    for bad_rights in ("not_cleared", "unknown", None):
        assert store.apply(
            _base_register_op(
                evidence=[
                    {
                        "kind": "usb_id_registry_snapshot",
                        "source": "synthetic:example-usb-ids",
                        "rights": bad_rights,
                        "terms": None,
                        "retrieved_at": "2026-02-01T00:00:00Z",
                    }
                ]
            )
        ) == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }
    for blank_terms in (None, "", "   "):
        assert store.apply(
            _base_register_op(
                evidence=[
                    {
                        "kind": "usb_id_registry_snapshot",
                        "source": "synthetic:example-usb-ids",
                        "rights": "cleared",
                        "terms": blank_terms,
                        "retrieved_at": "2026-02-01T00:00:00Z",
                    }
                ]
            )
        ) == {
            "disposition": "refused",
            "reason": "cleared_rights_require_terms",
        }
    for bad_ev in (
        {"kind": "snap", "source": "synthetic:s", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01"},
        {"kind": "", "source": "synthetic:s", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00Z"},
        {"kind": "snap", "source": " ", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00Z"},
    ):
        assert store.apply(_base_register_op(evidence=[bad_ev])) == {
            "disposition": "refused",
            "reason": "invalid_rights_evidence",
        }

    # Claims validation + default claim_id generation
    claims_ok = store.apply(
        _base_register_op(
            claims=[
                {
                    "field": "product_name",
                    "value": "Synthetic Example Hub",
                    "claim_origin": "inferred",
                    "source_id": "synthetic:matcher",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ]
        )
    )
    assert claims_ok["disposition"] == "accepted"
    assert claims_ok["record"]["usb_identity"]["claims"][0]["claim_id"] == "claim-1"

    assert store.apply(_base_register_op(claims="bad")) == {
        "disposition": "refused",
        "reason": "invalid_claims_shape",
    }
    assert store.apply(
        _base_register_op(
            claims=[
                {
                    "claim_id": "c1",
                    "field": "product_name",
                    "value": "Synthetic",
                    "claim_origin": "guessed",
                    "source_id": "synthetic:s",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "invalid_claim_origin"}
    assert store.apply(
        _base_register_op(
            claims=[
                {
                    "claim_id": "c1",
                    "field": "product_name",
                    "value": "Synthetic",
                    "claim_origin": "observed",
                    "source_id": "synthetic:s",
                    "recorded_at": "not-iso",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "invalid_claim_timestamp"}


def test_collection_boundary_forbidden_keys_and_unknown_operation() -> None:
    store = UsbIdentifierStore()

    for target in ("user_data", "software_catalog", ""):
        assert store.apply(_base_register_op(target_collection=target)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    assert store.apply(_base_register_op(operation="delete_usb_identity")) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }

    # Every FORBIDDEN_KEYS entry is refused at top level and nested depth
    for forbidden_key in sorted(FORBIDDEN_KEYS):
        res = store.apply(_base_register_op(**{forbidden_key: "synthetic-example-forbidden"}))
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    # Explicit None does not trigger forbidden key, while nested non-None serial substring does
    assert (
        store.apply(_base_register_op(i_serial_number=None))["disposition"] == "accepted"
    )
    nested = _base_register_op(
        claims=[
            {
                "claim_id": "clm-nested",
                "field": "note",
                "value": [{"vendor_Serial_Code": "SYNTH-EXAMPLE-SERIAL"}],
                "claim_origin": "observed",
                "source_id": "synthetic:source",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ]
    )
    assert store.apply(nested) == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["vendor_Serial_Code"],
    }


# ------------------------------------------------ offline / stdlib / no-secrets


def test_modules_and_contract_tests_are_offline_stdlib_only() -> None:
    for path in (USB_IDS_PATH, VALIDATOR_PATH, Path(__file__)):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline import(s) in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )


def test_fixture_schema_docs_and_tests_contain_no_secrets() -> None:
    for path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        USB_IDS_PATH,
        VALIDATOR_PATH,
        DOC_PATH,
        PROMPT_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern!r} in {path}"
    assert FIXTURE["synthetic_only"] is True
