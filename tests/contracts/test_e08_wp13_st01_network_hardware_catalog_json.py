"""Offline contract tests for UAD-E08-WP13-T01-ST01 (#613).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json`` against
``schemas/hardware-catalog/network-hardware-catalog/e08_wp13_network_hardware_catalog.py``
and verifies every positive, quarantine, negative/refusal, and boundary invariant:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, schema contract alignment, synthetic-only fixture hygiene, and
  deterministic SHA-256 fixture digest
- All 17 documented ST01/T01 cases (``NHW-001-REGISTER-WIRED-CONTROLLER-CHIP``
  through ``NHW-017-REFUSE-DUPLICATE-PRODUCT``) replay sequentially and
  deterministically with exact expected disposition, reason, entity kind,
  taxonomy class, port layout, source maximums, Wi-Fi bands, quarantine
  redaction, and refusal metadata
- Shared controller chipsets back distinct ``network_adapter`` and
  ``board_product`` records with differing advertised ports and modes
- Source-specific maximums and claimed Wi-Fi bands preserve parallel provenance
  and default omitted ``verification_state`` explicitly to ``unverified``
- MAC-like data (MAC-48 / EUI-64 in colon, hyphen, and Cisco dot notations, plus
  MAC/BSSID keys) is quarantined with ``[REDACTED_MAC_LIKE]`` and never admitted
  to ``controllers`` or ``products``, without false positives on UUIDs, PCI/USB
  IDs, or ISO timestamps
- SSIDs, observed link speeds, unit serials, tenant/device IDs, unapproved
  source bytes/licenses, and non-``hardware_catalog`` collections fail closed
- Offline stdlib-only imports and zero secrets across all deliverables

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
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), (
    "schemas/hardware-catalog marker missing"
)

FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "hardware-catalog"
    / "network-hardware-catalog.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "network-hardware-catalog"
    / "e08_wp13_network_hardware_catalog.py"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "network-hardware-catalog" / "schema.v1.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "network-hardware-catalog"
    / "test_e08_wp13_network_hardware_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "network-hardware-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP13-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP13-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "NHW-001-REGISTER-WIRED-CONTROLLER-CHIP",
    "NHW-002-REGISTER-ADAPTER-SHARED-CHIPSET-2X-SFP28",
    "NHW-003-REGISTER-BOARD-PRODUCT-SAME-CHIPSET-4X-RJ45",
    "NHW-004-QUERY-SHARED-CHIPSET-DIFFERING-PORTS",
    "NHW-005-SOURCE-SPECIFIC-MAXIMUMS-PRESERVED",
    "NHW-006-REGISTER-WIFI-CONTROLLER-CHIP",
    "NHW-007-REGISTER-WIFI-ADAPTER-CLAIMED-BANDS",
    "NHW-008-RECORD-ADDITIONAL-UNVERIFIED-WIFI-BAND",
    "NHW-009-QUARANTINE-MAC-ADDRESS-KEY",
    "NHW-010-QUARANTINE-EMBEDDED-MAC-LIKE-VALUE",
    "NHW-011-REFUSE-SSID-AS-SPEC",
    "NHW-012-REFUSE-OBSERVED-LINK-SPEED-SPEC",
    "NHW-013-REFUSE-UNIT-SERIAL-AND-TENANT-IDS",
    "NHW-014-REFUSE-UNAPPROVED-SOURCE-BYTES",
    "NHW-015-REFUSE-WRONG-COLLECTION",
    "NHW-016-REFUSE-UNKNOWN-CONTROLLER",
    "NHW-017-REFUSE-DUPLICATE-PRODUCT",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "invalid_operation_shape",
        "forbidden_target_collection",
        "forbidden_unit_or_tenant_identifier",
        "forbidden_observation_spec",
        "unapproved_source_bytes_or_license",
        "missing_licensing",
        "missing_evidence",
        "invalid_evidence_shape",
        "invalid_controller_shape",
        "duplicate_controller",
        "invalid_bus_identifier",
        "invalid_product_kind",
        "invalid_product_shape",
        "unknown_controller",
        "duplicate_product",
        "missing_advertised_ports",
        "invalid_advertised_port",
        "invalid_source_maximum",
        "invalid_wifi_band_claim",
        "invalid_spec_claim",
        "unknown_catalog_target",
        "unknown_operation",
    }
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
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


_NHW_MOD = _load_module("uad_e08_wp13_st01_network_hardware_catalog", MODULE_PATH)

APPROVED_LICENSE_STATES: frozenset[str] = _NHW_MOD.APPROVED_LICENSE_STATES
COLLECTION: str = _NHW_MOD.COLLECTION
CONTRACT_VERSION: str = _NHW_MOD.CONTRACT_VERSION
CONTROLLER_NAMESPACE: uuid.UUID = _NHW_MOD.CONTROLLER_NAMESPACE
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _NHW_MOD.FORBIDDEN_KEY_SUBSTRINGS
FORBIDDEN_OBSERVATION_SPEC_KEYS: frozenset[str] = _NHW_MOD.FORBIDDEN_OBSERVATION_SPEC_KEYS
FORBIDDEN_UNIT_OR_TENANT_KEYS: frozenset[str] = _NHW_MOD.FORBIDDEN_UNIT_OR_TENANT_KEYS
MAC_LIKE_KEYS: frozenset[str] = _NHW_MOD.MAC_LIKE_KEYS
PRODUCT_NAMESPACE: uuid.UUID = _NHW_MOD.PRODUCT_NAMESPACE
QUARANTINE_NAMESPACE: uuid.UUID = _NHW_MOD.QUARANTINE_NAMESPACE
TAXONOMY_CLASS_BY_KIND: dict[str, str] = _NHW_MOD.TAXONOMY_CLASS_BY_KIND
VALID_MAXIMUM_SCOPES: frozenset[str] = _NHW_MOD.VALID_MAXIMUM_SCOPES
VALID_MEDIA_TYPES: frozenset[str] = _NHW_MOD.VALID_MEDIA_TYPES
VALID_PORT_TYPES: frozenset[str] = _NHW_MOD.VALID_PORT_TYPES
VALID_PRODUCT_KINDS: frozenset[str] = _NHW_MOD.VALID_PRODUCT_KINDS
VALID_VERIFICATION_STATES: frozenset[str] = _NHW_MOD.VALID_VERIFICATION_STATES
VALID_WIFI_BANDS: frozenset[str] = _NHW_MOD.VALID_WIFI_BANDS

NetworkHardwareCatalogStore = _NHW_MOD.NetworkHardwareCatalogStore
find_forbidden_observation_specs = _NHW_MOD.find_forbidden_observation_specs
find_forbidden_unit_keys = _NHW_MOD.find_forbidden_unit_keys
find_mac_like_data = _NHW_MOD.find_mac_like_data

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _base_licensing(state: str = "rights_cleared_synthetic") -> dict[str, Any]:
    return {"license_state": state, "rights_cleared": True}


def _base_evidence(source_id: str = "synthetic:example-network-source") -> list[dict[str, Any]]:
    return [
        {
            "source_id": source_id,
            "source_type": "vendor_datasheet",
            "recorded_at": "2026-01-10T00:00:00Z",
        }
    ]


def _base_controller_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_controller_chip",
        "manufacturer_id": "mfr-synth-example",
        "controller_slug": "synth-example-ctrl-10g",
        "effective_name": "SynthExample 10G Controller ASIC",
        "revision_id": "rev-a1",
        "pci_vendor_device": "dead:1001",
        "supported_standards": ["802.3ae", "802.3bz"],
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
        "registered_at": "2026-01-10T00:00:00Z",
    }
    op.update(overrides)
    return op


def _base_product_op(controller_id: str, **overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_network_product",
        "product_kind": "network_adapter",
        "manufacturer_id": "mfr-synth-example",
        "product_slug": "synth-example-nic-1p",
        "effective_name": "SynthExample 10G Single-Port Adapter",
        "controller_id": controller_id,
        "form_factor": "pcie_x4_hhhl",
        "advertised_ports": [
            {
                "port_type": "sfp_plus",
                "count": 1,
                "media_type": "fiber",
                "advertised_speeds_mbps": [10000, 1000],
                "advertised_modes": ["10GBASE-SR", "1000BASE-SX"],
                "source_id": "synthetic:example-network-source",
                "verification_state": "verified",
            }
        ],
        "advertised_modes": ["10GBASE-SR"],
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
        "registered_at": "2026-01-12T00:00:00Z",
    }
    op.update(overrides)
    return op


def _seed_controller(
    store: NetworkHardwareCatalogStore,
    slug: str = "synth-seed-ctrl",
    **overrides: Any,
) -> str:
    res = store.apply(_base_controller_op(controller_slug=slug, **overrides))
    assert res["disposition"] == "accepted", res
    return res["record"]["controller"]["controller_id"]


def _replay_all_cases() -> tuple[list[dict[str, Any]], dict[str, str], dict[str, str], Any]:
    """Replay all planned fixture cases sequentially through a fresh store."""
    store = NetworkHardwareCatalogStore()
    controllers_by_case: dict[str, str] = {}
    products_by_case: dict[str, str] = {}
    outcomes: list[dict[str, Any]] = []

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "controller_id_case" in payload:
            ref_case = payload.pop("controller_id_case")
            assert ref_case in controllers_by_case, (
                f"{case_id} references unresolved controller case {ref_case}"
            )
            payload["controller_id"] = controllers_by_case[ref_case]
        if "target_id_case" in payload:
            ref_case = payload.pop("target_id_case")
            if ref_case in products_by_case:
                payload["target_id"] = products_by_case[ref_case]
            elif ref_case in controllers_by_case:
                payload["target_id"] = controllers_by_case[ref_case]
            else:
                raise AssertionError(
                    f"{case_id} references unresolved target case {ref_case}"
                )

        controllers_before = len(store.controllers)
        products_before = len(store.products)
        quarantine_before = len(store.quarantine)

        result = copy.deepcopy(store.apply(payload))
        expected = case["expected"]

        if result.get("disposition") == "accepted" and "record" in result:
            rec = result["record"]
            if rec["entity_kind"] == "controller_chip" and expected.get("controller_id_present"):
                controllers_by_case[case_id] = rec["controller"]["controller_id"]
            if rec["entity_kind"] in VALID_PRODUCT_KINDS and expected.get("product_id_present"):
                products_by_case[case_id] = rec["product"]["product_id"]

        outcomes.append(
            {
                "case_id": case_id,
                "expected": expected,
                "result": result,
                "controllers_delta": len(store.controllers) - controllers_before,
                "products_delta": len(store.products) - products_before,
                "quarantine_delta": len(store.quarantine) - quarantine_before,
            }
        )

    return outcomes, controllers_by_case, products_by_case, store


def _assert_expected_outcome(
    entry: dict[str, Any],
    controllers_by_case: dict[str, str],
    products_by_case: dict[str, str],
) -> None:
    case_id = entry["case_id"]
    expected = entry["expected"]
    result = entry["result"]

    assert result["disposition"] == expected["disposition"], f"{case_id}: {result}"
    assert result["reason"] == expected["reason"], f"{case_id}: {result}"

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        assert "quarantine_record" not in result, case_id
        assert entry["controllers_delta"] == 0, case_id
        assert entry["products_delta"] == 0, case_id
        assert entry["quarantine_delta"] == 0, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    assert result["collection"] == COLLECTION == "hardware_catalog", case_id

    if expected["disposition"] == "quarantined":
        assert "record" not in result, case_id
        assert entry["controllers_delta"] == 0, case_id
        assert entry["products_delta"] == 0, case_id
        assert entry["quarantine_delta"] == 1, case_id
        assert result["quarantined_fields"] == expected["quarantined_fields"], case_id

        q_env = result["quarantine_record"]
        assert q_env["contract_version"] == CONTRACT_VERSION, case_id
        assert q_env["collection"] == COLLECTION, case_id
        q_body = q_env["quarantine"]
        assert UUID_RE.fullmatch(q_body["quarantine_id"]), case_id
        assert q_body["reason"] == "quarantined_mac_like_data", case_id
        assert q_body["quarantined_fields"] == expected["quarantined_fields"], case_id
        assert q_body["redacted_placeholder"] == "[REDACTED_MAC_LIKE]", case_id
        assert q_body["admitted_to_catalog"] is expected["admitted_to_catalog"] is False, case_id
        assert find_mac_like_data(q_env) == [], case_id
        return

    assert expected["disposition"] == "accepted", case_id
    assert expected["reason"] == "ok", case_id
    assert entry["quarantine_delta"] == 0, case_id

    if "linked_products_count" in expected:
        assert entry["controllers_delta"] == 0, case_id
        assert entry["products_delta"] == 0, case_id
        assert result["controller"]["entity_kind"] == "controller_chip", case_id
        products = result["products"]
        assert len(products) == expected["linked_products_count"], case_id
        assert [p["entity_kind"] for p in products] == expected["linked_entity_kinds"], case_id
        ctrl_id = result["controller"]["controller"]["controller_id"]
        for prod_env in products:
            assert prod_env["collection"] == COLLECTION, case_id
            assert prod_env["product"]["controller_id"] == ctrl_id, case_id
            assert prod_env["product"]["licensing"]["source_bytes_published"] is False, case_id
        return

    record = result["record"]
    assert record["contract_version"] == CONTRACT_VERSION, case_id
    assert record["collection"] == COLLECTION, case_id
    assert find_forbidden_unit_keys(record) == [], case_id
    assert find_forbidden_observation_specs(record) == [], case_id
    assert find_mac_like_data(record) == [], case_id

    if "entity_kind" in expected:
        assert record["entity_kind"] == expected["entity_kind"], case_id

    body = record.get("controller") or record.get("product")
    assert body is not None, case_id
    assert body["licensing"]["source_bytes_published"] is False, case_id
    assert body["licensing"]["rights_cleared"] is True, case_id
    assert body["licensing"]["license_state"] in APPROVED_LICENSE_STATES, case_id

    if expected.get("source_bytes_published") is not None:
        assert body["licensing"]["source_bytes_published"] is expected["source_bytes_published"]

    if record["entity_kind"] == "controller_chip":
        expected_cid = str(
            uuid.uuid5(
                CONTROLLER_NAMESPACE,
                f"{body['manufacturer_id']}\x1f{body['controller_slug']}",
            )
        )
        assert body["controller_id"] == expected_cid, case_id
        assert UUID_RE.fullmatch(body["controller_id"]), case_id
        if expected.get("controller_id_present"):
            assert body["controller_id"] == controllers_by_case[case_id], case_id
    else:
        assert record["entity_kind"] in VALID_PRODUCT_KINDS, case_id
        expected_pid = str(
            uuid.uuid5(
                PRODUCT_NAMESPACE,
                f"{body['manufacturer_id']}\x1f{body['product_kind']}\x1f{body['product_slug']}",
            )
        )
        assert body["product_id"] == expected_pid, case_id
        assert UUID_RE.fullmatch(body["product_id"]), case_id
        if expected.get("product_id_present"):
            assert body["product_id"] == products_by_case[case_id], case_id

    if "taxonomy_class_id" in expected:
        assert body["taxonomy_class_id"] == expected["taxonomy_class_id"], case_id
    if "revision_status" in expected:
        assert body["revision_status"] == expected["revision_status"], case_id
    if "same_controller_as_case" in expected:
        assert body["controller_id"] == controllers_by_case[expected["same_controller_as_case"]], case_id
    if "distinct_product_from_case" in expected:
        assert body["product_id"] != products_by_case[expected["distinct_product_from_case"]], case_id
    if "port_types" in expected:
        assert [p["port_type"] for p in body["advertised_ports"]] == expected["port_types"], case_id
    if "port_counts" in expected:
        assert [p["count"] for p in body["advertised_ports"]] == expected["port_counts"], case_id
    if "source_maximums_count" in expected:
        assert len(body["source_maximums"]) == expected["source_maximums_count"], case_id
    if "source_maximums_sources" in expected:
        assert [m["source_id"] for m in body["source_maximums"]] == expected["source_maximums_sources"], case_id
    if "spec_verification_states" in expected:
        assert [c["verification_state"] for c in body["spec_claims"]] == expected["spec_verification_states"], case_id
    if "claimed_wifi_bands_count" in expected:
        assert len(body["claimed_wifi_bands"]) == expected["claimed_wifi_bands_count"], case_id
    if "wifi_band_verification_states" in expected:
        assert [b["verification_state"] for b in body["claimed_wifi_bands"]] == expected["wifi_band_verification_states"], case_id


_REPLAY_OUTCOMES, _REPLAY_CONTROLLERS, _REPLAY_PRODUCTS, _REPLAY_STORE = _replay_all_cases()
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
        ROOT / "schemas" / "hardware-catalog" / "network-hardware-catalog",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_schema_contract_matches_module_constants() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    defs = schema["$defs"]

    assert defs["licensing_block"]["properties"]["license_state"]["enum"] == [
        "rights_cleared_cc0",
        "rights_cleared_mit",
        "rights_cleared_open_spec",
        "rights_cleared_synthetic",
    ]
    assert set(defs["licensing_block"]["properties"]["license_state"]["enum"]) == APPROVED_LICENSE_STATES
    assert defs["licensing_block"]["properties"]["rights_cleared"]["const"] is True
    assert defs["licensing_block"]["properties"]["source_bytes_published"]["const"] is False

    assert set(defs["source_maximum_claim"]["properties"]["scope"]["enum"]) == VALID_MAXIMUM_SCOPES
    assert set(defs["source_maximum_claim"]["properties"]["verification_state"]["enum"]) == VALID_VERIFICATION_STATES
    assert set(defs["wifi_band_claim"]["properties"]["band"]["enum"]) == VALID_WIFI_BANDS
    assert set(defs["wifi_band_claim"]["properties"]["verification_state"]["enum"]) == VALID_VERIFICATION_STATES
    assert set(defs["advertised_port"]["properties"]["port_type"]["enum"]) == VALID_PORT_TYPES
    assert set(defs["advertised_port"]["properties"]["media_type"]["enum"]) == VALID_MEDIA_TYPES
    assert set(defs["network_product_envelope"]["properties"]["entity_kind"]["enum"]) == VALID_PRODUCT_KINDS
    assert defs["quarantine_envelope"]["properties"]["quarantine"]["properties"]["admitted_to_catalog"]["const"] is False
    assert defs["quarantine_envelope"]["properties"]["quarantine"]["properties"]["redacted_placeholder"]["const"] == "[REDACTED_MAC_LIKE]"

    assert find_forbidden_unit_keys(schema) == []
    assert find_forbidden_observation_specs(schema) == []
    assert find_mac_like_data(schema) == []


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.network-hardware-catalog.v1"
    assert FIXTURE["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in network-hardware-catalog.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        expected = case["expected"]
        assert isinstance(expected, dict)
        assert expected["disposition"] in {"accepted", "quarantined", "refused"}, case["case_id"]
        if expected["disposition"] == "accepted":
            assert expected["reason"] == "ok", case["case_id"]
        elif expected["disposition"] == "quarantined":
            assert expected["reason"] == "quarantined_mac_like_data", case["case_id"]
        else:
            assert expected["reason"] in EXPECTED_REFUSAL_REASONS, case["case_id"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "network-hardware-catalog.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json" in prompt_text
    assert "network-hardware-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for collection_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    outcomes_2, ctrls_2, prods_2, _ = _replay_all_cases()
    assert outcomes_2 == _REPLAY_OUTCOMES
    assert ctrls_2 == _REPLAY_CONTROLLERS
    assert prods_2 == _REPLAY_PRODUCTS

    # Quarantined and refused submissions never entered the catalog store.
    assert len(_REPLAY_STORE.controllers) == 2
    assert len(_REPLAY_STORE.products) == 3
    assert len(_REPLAY_STORE.quarantine) == 2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_sequential(case_id: str) -> None:
    entry = _REPLAY_BY_ID[case_id]
    _assert_expected_outcome(entry, _REPLAY_CONTROLLERS, _REPLAY_PRODUCTS)


@pytest.mark.parametrize(
    "case",
    [
        c
        for c in CASES
        if "controller_id_case" not in c["input"] and "target_id_case" not in c["input"]
    ],
    ids=lambda c: c["case_id"],
)
def test_replay_standalone_fixture_case_in_fresh_store(case: dict[str, Any]) -> None:
    """Self-contained cases produce identical output in a fresh isolated store."""
    store = NetworkHardwareCatalogStore()
    result = store.apply(copy.deepcopy(case["input"]))
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], case["case_id"]
    assert result["reason"] == expected["reason"], case["case_id"]

    if expected["disposition"] == "refused":
        assert store.controllers == {}, case["case_id"]
        assert store.products == {}, case["case_id"]
        assert store.quarantine == [], case["case_id"]
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"]
    else:
        assert len(store.controllers) == 1, case["case_id"]
        assert store.products == {}, case["case_id"]
        assert store.quarantine == [], case["case_id"]


# -------------------------------------------------------- ST01 invariant & boundary checks


def test_shared_chipset_differing_ports_taxonomy_and_slug_normalization() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "  Shared-Chip-25G  ", revision_id=None)
    ctrl = store.controllers[ctrl_id]["controller"]
    assert ctrl["controller_slug"] == "shared-chip-25g"
    assert ctrl["taxonomy_class_id"] == "hw.class.network.controller_chip"
    assert ctrl["revision_status"] == "unresolved"
    assert ctrl["revision_id"] is None

    # Query with zero linked products returns empty list cleanly
    empty_query = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "query_products_by_controller",
            "controller_id": ctrl_id,
        }
    )
    assert empty_query["disposition"] == "accepted"
    assert empty_query["products"] == []

    adapter = store.apply(
        _base_product_op(
            ctrl_id,
            product_kind="network_adapter",
            product_slug="Synth-Dual-QSFP28",
            revision_id="rev-c1",
            model_id="11111111-1111-4111-8111-111111111111",
            family_id="fam-synth-100g",
            advertised_ports=[
                {
                    "port_type": "qsfp28",
                    "count": 2,
                    "media_type": "fiber",
                    "advertised_speeds_mbps": [100000, 50000, 25000],
                    "advertised_modes": ["100GBASE-SR4", "25GBASE-SR"],
                    "source_id": "synthetic:oem-adapter",
                    "verification_state": "verified",
                }
            ],
        )
    )
    board = store.apply(
        _base_product_op(
            ctrl_id,
            product_kind="board_product",
            product_slug="Synth-Dual-QSFP28",
            revision_id=None,
            advertised_ports=[
                {
                    "port_type": "backplane_kr",
                    "count": 4,
                    "media_type": "backplane",
                    "advertised_speeds_mbps": [25000],
                    "advertised_modes": ["25GBASE-KR"],
                    "source_id": "synthetic:oem-board",
                }
            ],
        )
    )
    assert adapter["disposition"] == "accepted"
    assert board["disposition"] == "accepted"

    adapter_p = adapter["record"]["product"]
    board_p = board["record"]["product"]
    assert adapter_p["product_id"] != board_p["product_id"]
    assert adapter_p["taxonomy_class_id"] == TAXONOMY_CLASS_BY_KIND["network_adapter"]
    assert board_p["taxonomy_class_id"] == TAXONOMY_CLASS_BY_KIND["board_product"]
    assert adapter_p["revision_status"] == "verified"
    assert board_p["revision_status"] == "unresolved"
    # Omitted verification_state on board advertised_ports defaults to "unverified"
    assert board_p["advertised_ports"][0]["verification_state"] == "unverified"

    # Case-insensitive duplicate slug refusal on both controller and product
    dup_ctrl = store.apply(_base_controller_op(controller_slug="shared-chip-25g"))
    assert dup_ctrl == {"disposition": "refused", "reason": "duplicate_controller"}

    dup_prod = store.apply(
        _base_product_op(
            ctrl_id,
            product_kind="network_adapter",
            product_slug="synth-dual-qsfp28",
        )
    )
    assert dup_prod == {"disposition": "refused", "reason": "duplicate_product"}

    queried = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "query_products_by_controller",
            "controller_id": ctrl_id,
        }
    )
    assert queried["disposition"] == "accepted"
    assert [p["entity_kind"] for p in queried["products"]] == [
        "network_adapter",
        "board_product",
    ]


def test_source_maximums_wifi_bands_and_validation_boundaries() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "synth-wifi-ctrl-bounds")
    prod = store.apply(_base_product_op(ctrl_id, product_slug="synth-wifi-prod-bounds"))
    assert prod["disposition"] == "accepted"
    prod_id = prod["record"]["product"]["product_id"]

    # Default scope for controller_chip is controller_silicon; omitted verification_state -> unverified
    c_max = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_source_maximum",
            "target_kind": "controller_chip",
            "target_id": ctrl_id,
            "maximum": {
                "metric": "max_line_rate_mbps",
                "value": 10000,
                "unit": "Mbps",
                "source_id": "synthetic:silicon-claim",
                "recorded_at": "2026-01-15T00:00:00Z",
            },
        }
    )
    assert c_max["disposition"] == "accepted"
    assert c_max["record"]["controller"]["source_maximums"][0]["scope"] == "controller_silicon"
    assert c_max["record"]["controller"]["source_maximums"][0]["verification_state"] == "unverified"

    # Default scope for network_product is product_advertised; parallel claims kept
    for idx, src in enumerate(("synthetic:vendor-a", "synthetic:lab-b")):
        p_max = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_source_maximum",
                "target_kind": "network_product",
                "target_id": prod_id,
                "maximum": {
                    "metric": "max_port_rate_mbps",
                    "value": 10000 - idx * 500,
                    "unit": "Mbps",
                    "source_id": src,
                    "recorded_at": "2026-01-16T00:00:00Z",
                },
            }
        )
        assert p_max["disposition"] == "accepted"
    assert len(store.products[prod_id]["product"]["source_maximums"]) == 2

    # Valid Wi-Fi bands (including 60GHz) with explicit or default verification_state
    for band in ("2.4GHz", "5GHz", "6GHz", "60GHz"):
        b_res = store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_wifi_band_claim",
                "target_kind": "network_adapter",
                "target_id": prod_id,
                "wifi_band": {
                    "band": band,
                    "standards": ["802.11be"],
                    "source_id": "synthetic:band-source",
                    "recorded_at": "2026-01-16T00:00:00Z",
                },
            }
        )
        assert b_res["disposition"] == "accepted"
    recorded_bands = store.products[prod_id]["product"]["claimed_wifi_bands"]
    assert len(recorded_bands) == 4
    assert all(b["verification_state"] == "unverified" for b in recorded_bands)

    # Validation refusals across maximums, wifi bands, ports, spec_claims, bus IDs, targets
    assert store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_source_maximum",
            "target_kind": "controller_chip",
            "target_id": "00000000-0000-4000-8000-000000000000",
            "maximum": {},
        }
    ) == {"disposition": "refused", "reason": "unknown_catalog_target"}

    assert store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "record_wifi_band_claim",
            "target_kind": "board_product",
            "target_id": "00000000-0000-4000-8000-000000000000",
            "wifi_band": {},
        }
    ) == {"disposition": "refused", "reason": "unknown_catalog_target"}

    for bad_max in (
        "not-a-dict",
        {"metric": "rate", "value": 0, "unit": "Mbps", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"metric": "rate", "value": True, "unit": "Mbps", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"metric": "rate", "value": 1000, "unit": "Mbps", "scope": "observed_runtime", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"metric": "rate", "value": 1000, "unit": "Mbps", "verification_state": "plausible", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"metric": "rate", "value": 1000, "unit": "Mbps", "source_id": "synthetic:s", "recorded_at": "2026-01-10"},
    ):
        assert store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_source_maximum",
                "target_kind": "controller_chip",
                "target_id": ctrl_id,
                "maximum": bad_max,
            }
        ) == {"disposition": "refused", "reason": "invalid_source_maximum"}

    for bad_band in (
        "6GHz",
        {"band": "900MHz", "standards": ["802.11ah"], "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"band": "6GHz", "standards": [], "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"band": "6GHz", "standards": ["802.11be"], "max_channel_width_mhz": 10, "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"band": "6GHz", "standards": ["802.11be"], "max_channel_width_mhz": True, "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
        {"band": "6GHz", "standards": ["802.11be"], "spatial_streams": "   ", "source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"},
    ):
        assert store.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "record_wifi_band_claim",
                "target_kind": "controller_chip",
                "target_id": ctrl_id,
                "wifi_band": bad_band,
            }
        ) == {"disposition": "refused", "reason": "invalid_wifi_band_claim"}

    # Missing or malformed advertised_ports, spec_claims, and USB/PCI identifiers
    assert store.apply(_base_product_op(ctrl_id, product_slug="no-ports", advertised_ports=[])) == {
        "disposition": "refused",
        "reason": "missing_advertised_ports",
    }
    assert store.apply(
        _base_product_op(
            ctrl_id,
            product_slug="bad-port",
            advertised_ports=[
                {
                    "port_type": "rj45",
                    "count": 0,
                    "media_type": "copper",
                    "advertised_speeds_mbps": [1000],
                    "source_id": "synthetic:s",
                }
            ],
        )
    ) == {"disposition": "refused", "reason": "invalid_advertised_port"}

    assert store.apply(
        _base_controller_op(
            controller_slug="bad-spec-claim",
            spec_claims=[{"field": "tdp", "value": 5, "verification_state": "plausible"}],
        )
    ) == {"disposition": "refused", "reason": "invalid_spec_claim"}

    # Valid 4-part PCI ID and USB ID accepted; malformed USB ID refused
    good_usb = store.apply(
        _base_controller_op(
            controller_slug="good-usb-pci",
            pci_vendor_device="DEAD:2501:DEAD:0002",
            usb_vendor_product="0BDA:8156",
        )
    )
    assert good_usb["disposition"] == "accepted"
    assert good_usb["record"]["controller"]["pci_vendor_device"] == "dead:2501:dead:0002"
    assert good_usb["record"]["controller"]["usb_vendor_product"] == "0bda:8156"

    bad_usb = store.apply(
        _base_controller_op(controller_slug="bad-usb", usb_vendor_product="0bda:8156:0001")
    )
    assert bad_usb == {"disposition": "refused", "reason": "invalid_bus_identifier"}


def test_mac_like_quarantine_all_formats_and_zero_false_positives() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "synth-mac-quarantine-ctrl")

    # Every MAC_LIKE_KEYS key triggers quarantine
    for idx, key in enumerate(sorted(MAC_LIKE_KEYS)):
        res = store.apply(
            _base_product_op(
                ctrl_id,
                product_slug=f"synth-mac-key-{idx}",
                **{key: "synthetic-placeholder-addr"},
            )
        )
        assert res["disposition"] == "quarantined", key
        assert res["reason"] == "quarantined_mac_like_data", key
        assert key in res["quarantined_fields"], key
        assert res["quarantine_record"]["quarantine"]["admitted_to_catalog"] is False

    # Every MAC-48 / EUI-64 pattern + spec_claims field name triggers quarantine
    pattern_samples = [
        ("mac48_colon", "02:00:00:5e:00:11"),
        ("mac48_hyphen", "02-00-00-5E-00-12"),
        ("mac48_cisco_dot", "0200.005e.0013"),
        ("eui64_colon", "02:00:00:ff:fe:5e:00:14"),
        ("eui64_hyphen", "02-00-00-FF-FE-5E-00-15"),
    ]
    for label, sample in pattern_samples:
        res = store.apply(
            _base_product_op(
                ctrl_id,
                product_slug=f"synth-mac-pat-{label}",
                spec_claims=[
                    {
                        "field": "synthetic_note",
                        "value": f"test placeholder {sample} marker",
                        "verification_state": "unverified",
                    }
                ],
            )
        )
        assert res["disposition"] == "quarantined", label
        assert res["quarantined_fields"] == ["spec_claims[0].value"], label
        assert sample not in json.dumps(res["quarantine_record"]), label

    spec_field_mac = store.apply(
        _base_product_op(
            ctrl_id,
            product_slug="synth-mac-spec-field",
            spec_claims=[
                {"field": "bssid", "value": "redacted-placeholder", "verification_state": "unverified"}
            ],
        )
    )
    assert spec_field_mac["disposition"] == "quarantined"
    assert spec_field_mac["quarantined_fields"] == ["spec_claims[0].field:bssid"]

    # Nothing leaked into controllers or products
    assert len(store.controllers) == 1
    assert store.products == {}
    assert len(store.quarantine) == len(MAC_LIKE_KEYS) + len(pattern_samples) + 1

    # Non-MAC hex/timestamp/standard strings never false-positive
    clean = {
        "controller_id": ctrl_id,
        "pci_vendor_device": "dead:2501:beef:0001",
        "usb_vendor_product": "0bda:8156",
        "registered_at": "2026-01-10T12:34:56.789Z",
        "standards": ["802.11be", "802.3by", "1000BASE-T"],
        "mac_address": None,
    }
    assert find_mac_like_data(clean) == []


def test_observation_specs_unit_keys_collection_licensing_and_precedence() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "synth-guards-ctrl")

    # Every FORBIDDEN_OBSERVATION_SPEC_KEYS refused as key or spec_claims field
    for idx, obs_key in enumerate(sorted(FORBIDDEN_OBSERVATION_SPEC_KEYS)):
        as_key = store.apply(
            _base_product_op(
                ctrl_id,
                product_slug=f"synth-obs-key-{idx}",
                **{obs_key: "synthetic-observation-example"},
            )
        )
        assert as_key["disposition"] == "refused", obs_key
        assert as_key["reason"] == "forbidden_observation_spec", obs_key
        assert obs_key in as_key["forbidden_fields"], obs_key

        as_spec = store.apply(
            _base_product_op(
                ctrl_id,
                product_slug=f"synth-obs-spec-{idx}",
                spec_claims=[
                    {"field": obs_key, "value": "synthetic-observation-example"}
                ],
            )
        )
        assert as_spec["disposition"] == "refused", obs_key
        assert as_spec["reason"] == "forbidden_observation_spec", obs_key
        assert f"spec_claims[0].field:{obs_key}" in as_spec["forbidden_fields"]

    # Every FORBIDDEN_UNIT_OR_TENANT_KEYS and substring refused at nested depth; None ignored
    for idx, unit_key in enumerate(sorted(FORBIDDEN_UNIT_OR_TENANT_KEYS)):
        res = store.apply(
            _base_controller_op(
                controller_slug=f"synth-unit-key-{idx}",
                evidence=[
                    {
                        "source_id": "synthetic:unit-probe",
                        "recorded_at": "2026-01-10T00:00:00Z",
                        unit_key: "synthetic-unit-placeholder",
                    }
                ],
            )
        )
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [unit_key],
        }

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        key_name = f"custom_{sub}_tag"
        assert find_forbidden_unit_keys({"nested": {key_name: "synthetic-val"}}) == [key_name]
    assert find_forbidden_unit_keys({"serial_number": None, "tenant_id": None}) == []

    # Guard precedence: wrong collection beats unit key; unit key beats MAC quarantine; MAC beats obs spec
    assert store.apply(
        {
            "target_collection": "user_data",
            "serial_number": "SYNTH-SN",
            "mac_address": "02:00:00:00:00:01",
            "ssid": "SyntheticSSID",
        }
    ) == {"disposition": "refused", "reason": "forbidden_target_collection"}

    assert store.apply(
        {
            "target_collection": "hardware_catalog",
            "serial_number": "SYNTH-SN",
            "mac_address": "02:00:00:00:00:01",
            "ssid": "SyntheticSSID",
        }
    ) == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["serial_number"],
    }

    mac_over_obs = store.apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "register_network_product",
            "mac_address": "02:00:00:00:00:01",
            "ssid": "SyntheticSSID",
        }
    )
    assert mac_over_obs["disposition"] == "quarantined"
    assert mac_over_obs["reason"] == "quarantined_mac_like_data"

    # Licensing & evidence guards
    no_lic = _base_controller_op(controller_slug="no-lic")
    no_lic.pop("licensing")
    assert store.apply(no_lic) == {"disposition": "refused", "reason": "missing_licensing"}

    for bad_lic in (
        {"license_state": "unknown_license", "rights_cleared": True},
        {"license_state": "restricted_scrape", "rights_cleared": True},
        {"license_state": "rights_cleared_mit", "rights_cleared": False},
        {"license_state": "rights_cleared_synthetic", "rights_cleared": True, "publish_source_bytes": True},
        {"license_state": "rights_cleared_synthetic", "rights_cleared": True, "raw_source_bytes": "example-bytes"},
    ):
        assert store.apply(
            _base_controller_op(controller_slug="bad-lic", licensing=bad_lic)
        ) == {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}

    for lic_state in sorted(APPROVED_LICENSE_STATES):
        ok_lic = store.apply(
            _base_controller_op(
                controller_slug=f"ok-lic-{lic_state}",
                licensing=_base_licensing(lic_state),
            )
        )
        assert ok_lic["disposition"] == "accepted"
        assert ok_lic["record"]["controller"]["licensing"]["source_bytes_published"] is False

    assert store.apply(_base_controller_op(controller_slug="no-ev", evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    assert store.apply(
        _base_controller_op(
            controller_slug="bad-ev",
            evidence=[{"source_id": "synthetic:s", "recorded_at": "invalid-date"}],
        )
    ) == {"disposition": "refused", "reason": "invalid_evidence_shape"}


# ------------------------------------------------ offline / stdlib / no-secrets


def test_module_and_contract_tests_are_offline_stdlib_only() -> None:
    for path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__)):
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
        PARENT_TEST_PATH,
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
