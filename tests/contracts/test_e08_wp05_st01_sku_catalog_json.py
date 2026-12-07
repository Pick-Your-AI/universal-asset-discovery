"""Offline contract tests for UAD-E08-WP05-T01-ST01 (#562).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/sku-catalog.json`` against the SKU catalog
reference module (``schemas/hardware-catalog/sku-catalog/e08_sku_catalog.py``)
and validates every positive, negative/refusal, and boundary invariant:

- All 22 documented fixture cases (``SKU-001`` through ``SKU-022``) pass with
  exact expected dispositions, reasons, match outcomes, and schema-conformant
  SKU records.
- Multiple SKUs can map to the same ``model_id``; distinct market/regional,
  capacity, OEM channel, and bundle variants retain distinct deterministic
  ``uuid5`` ``sku_id`` values and are never collapsed.
- Replay/lookup normalizes NFC, case, leading/trailing whitespace, and repeated
  internal whitespace runs without stripping hyphens or regional suffixes;
  token-splitting whitespace, undocumented regional suffixes, and random unit
  identifiers resolve to ``unknown``.
- Serial numbers, marketplace listing IDs, unit/device/tenant keys, and
  unapproved source bytes are refused at any depth; ``register_sku`` refuses
  serial-like or listing-ID-like SKU values, and ``resolve_sku`` maps them to
  ``unknown`` (``serial_or_listing_id_not_a_sku``).
- Unproven specs and licensing states remain explicit; publication requires
  curation and refuses evidence with ``rights: "not_cleared"``.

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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "sku-catalog.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "sku-catalog" / "e08_sku_catalog.py"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "sku-catalog" / "sku-catalog.v1.json"
)
PARENT_TEST_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "sku-catalog" / "test_e08_sku_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "sku-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP05-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "SKU-001-REGISTER-VALID-SKU",
    "SKU-002-SAME-MODEL-REGIONAL-VARIANT-NOT-COLLAPSED",
    "SKU-003-SAME-MODEL-CAPACITY-VARIANT-NOT-COLLAPSED",
    "SKU-004-SAME-MODEL-OEM-AND-BUNDLE-VARIANT",
    "SKU-005-LIST-MODEL-SKUS-PRESERVES-ALL-VARIANTS",
    "SKU-006-REPLAY-KNOWN-SKU-EXACT",
    "SKU-007-REPLAY-WHITESPACE-CHANGE-EXACT",
    "SKU-008-REPLAY-INTERNAL-TOKEN-SPLIT-WHITESPACE-UNKNOWN",
    "SKU-009-REPLAY-UNDOCUMENTED-REGIONAL-SUFFIX-UNKNOWN",
    "SKU-010-REPLAY-RANDOM-UNIT-IDENTIFIER-UNKNOWN",
    "SKU-011-REPLAY-SERIAL-PREFIX-VALUE-UNKNOWN",
    "SKU-012-PUBLISH-REQUIRES-CURATION",
    "SKU-013-PUBLISH-WITH-CURATION-ACCEPTED",
    "SKU-014-REGISTER-UNAPPROVED-RIGHTS-THEN-PUBLISH-REFUSED",
    "SKU-015-PUBLISH-UNAPPROVED-RIGHTS-REFUSED",
    "SKU-016-LISTING-ID-VALUE-MISUSE-REFUSED",
    "SKU-017-FORBIDDEN-SERIAL-LISTING-TENANT-KEYS-REFUSED",
    "SKU-018-NESTED-SOURCE-BYTES-REFUSED",
    "SKU-019-WRONG-COLLECTION-REFUSED",
    "SKU-020-MISSING-EVIDENCE-REFUSED",
    "SKU-021-DUPLICATE-SKU-REFUSED",
    "SKU-022-UNKNOWN-SKU-PUBLISH-REFUSED",
)

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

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


_SKU_MOD = _load_module("uad_e08_wp05_t01_sku_catalog", MODULE_PATH)

SkuCatalogStore = _SKU_MOD.SkuCatalogStore
normalize_sku_code = _SKU_MOD.normalize_sku_code
collapse_whitespace = _SKU_MOD.collapse_whitespace
find_forbidden_keys = _SKU_MOD.find_forbidden_keys
CONTRACT_VERSION: str = _SKU_MOD.CONTRACT_VERSION
COLLECTION: str = _SKU_MOD.COLLECTION
VALID_LICENSE_STATES: tuple[str, ...] = _SKU_MOD.VALID_LICENSE_STATES
VALID_VERIFICATION_STATES: tuple[str, ...] = _SKU_MOD.VALID_VERIFICATION_STATES
VALID_EVIDENCE_RIGHTS: tuple[str, ...] = _SKU_MOD.VALID_EVIDENCE_RIGHTS
VALID_CURATION_STATUSES: tuple[str, ...] = _SKU_MOD.VALID_CURATION_STATUSES

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCHEMA_DATA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]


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


def _assert_conforms_to_v1_schema(record: dict[str, Any], context: str) -> None:
    """Validate an emitted SKU catalog record against sku-catalog.v1.json rules."""
    top_props = set(SCHEMA_DATA["properties"].keys())
    assert set(record.keys()) == top_props, context
    assert record["contract_version"] == SCHEMA_DATA["properties"]["contract_version"]["const"], context
    assert record["collection"] == SCHEMA_DATA["properties"]["collection"]["const"], context

    sku_schema = SCHEMA_DATA["properties"]["sku"]
    sku = record["sku"]
    assert isinstance(sku, dict), context
    assert set(sku.keys()) == set(sku_schema["required"]), context
    assert set(sku.keys()) <= set(sku_schema["properties"].keys()), context

    assert isinstance(sku["sku_id"], str) and UUID_RE.fullmatch(sku["sku_id"]), context
    assert isinstance(sku["model_id"], str) and len(sku["model_id"]) >= 1, context
    for opt_field in ("manufacturer_id", "market", "capacity", "oem_channel", "bundle_qualifier"):
        val = sku[opt_field]
        assert val is None or (isinstance(val, str) and len(val) >= 1), (context, opt_field)

    assert isinstance(sku["raw_sku_code"], str) and len(sku["raw_sku_code"]) >= 1, context
    assert isinstance(sku["normalized_sku_code"], str) and len(sku["normalized_sku_code"]) >= 1, context
    assert isinstance(sku["registered_at"], str) and ISO_UTC_RE.fullmatch(sku["registered_at"]), context
    assert sku["license_state"] in sku_schema["properties"]["license_state"]["enum"], context

    assert isinstance(sku["spec_claims"], list), context
    claim_props = set(sku_schema["properties"]["spec_claims"]["items"]["required"])
    claim_states = set(
        sku_schema["properties"]["spec_claims"]["items"]["properties"]["verification_state"]["enum"]
    )
    for claim in sku["spec_claims"]:
        assert isinstance(claim, dict) and set(claim.keys()) == claim_props, context
        assert isinstance(claim["field"], str) and len(claim["field"]) >= 1, context
        assert claim["verification_state"] in claim_states, context

    assert isinstance(sku["evidence"], list) and len(sku["evidence"]) >= 1, context
    ev_props = set(sku_schema["properties"]["evidence"]["items"]["required"])
    ev_rights = set(sku_schema["properties"]["evidence"]["items"]["properties"]["rights"]["enum"])
    for ev in sku["evidence"]:
        assert isinstance(ev, dict) and set(ev.keys()) == ev_props, context
        assert isinstance(ev["source_id"], str) and len(ev["source_id"]) >= 1, context
        assert isinstance(ev["source_type"], str) and len(ev["source_type"]) >= 1, context
        assert isinstance(ev["recorded_at"], str) and ISO_UTC_RE.fullmatch(ev["recorded_at"]), context
        assert ev["rights"] in ev_rights, context

    assert isinstance(sku["published"], bool), context
    curation = sku["curation"]
    if curation is not None:
        cur_schema = sku_schema["properties"]["curation"]
        assert isinstance(curation, dict) and set(curation.keys()) == set(cur_schema["required"]), context
        assert isinstance(curation["curated_by"], str) and len(curation["curated_by"]) >= 1, context
        assert curation["curation_status"] in cur_schema["properties"]["curation_status"]["enum"], context
        assert isinstance(curation["curated_at"], str) and ISO_UTC_RE.fullmatch(curation["curated_at"]), context


def _replay_all_fixture_cases() -> tuple[SkuCatalogStore, list[tuple[dict[str, Any], dict[str, Any]]]]:
    store = SkuCatalogStore()
    skus_by_case: dict[str, dict[str, str]] = {}
    outcomes: list[tuple[dict[str, Any], dict[str, Any]]] = []

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "sku_id_case" in payload:
            payload["sku_id"] = skus_by_case[payload.pop("sku_id_case")]["sku_id"]

        result = store.apply(payload)
        outcomes.append((case, result))

        expected = case["expected"]
        if expected["disposition"] == "accepted" and "record" in result:
            sku = result["record"]["sku"]
            if expected.get("sku_id_present"):
                skus_by_case[case_id] = {
                    "sku_id": sku["sku_id"],
                    "model_id": sku["model_id"],
                }
    return store, outcomes


def _register_sample(
    store: SkuCatalogStore,
    *,
    model_id: str = "9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b0701",
    sku_code: str = "SYNTH-UNIT-TEST-100-US",
    market: str | None = "US",
    capacity: str | None = "16GB",
    oem_channel: str | None = "retail",
    bundle_qualifier: str | None = "standalone",
    rights: str = "synthetic",
    license_state: str = "unverified",
) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_sku",
        "model_id": model_id,
        "sku_code": sku_code,
        "registered_at": "2026-01-10T00:00:00Z",
        "license_state": license_state,
        "evidence": [
            {
                "source_id": "synthetic:sku-contract-test-feed",
                "recorded_at": "2026-01-10T00:00:00Z",
                "rights": rights,
            }
        ],
    }
    if market is not None:
        op["market"] = market
    if capacity is not None:
        op["capacity"] = capacity
    if oem_channel is not None:
        op["oem_channel"] = oem_channel
    if bundle_qualifier is not None:
        op["bundle_qualifier"] = bundle_qualifier
    return store.apply(op)


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.sku-catalog.v1"
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION
    assert FIXTURE_DATA["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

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
    assert "sku-catalog.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "sku-catalog.json" in doc_text
    for prefix in [cid.split("-", 2)[:2] for cid in EXPECTED_CASE_IDS]:
        short_id = "-".join(prefix)
        assert short_id in doc_text, f"{short_id} missing from {DOC_PATH}"
    assert PARENT_TEST_PATH.is_file()


def test_offline_stdlib_only_and_no_secret_patterns() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))
    for path in (FIXTURE_PATH, SCHEMA_PATH, DOC_PATH, PROMPT_PATH, MODULE_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"


def test_full_fixture_replay_all_22_cases_and_schema_conformance() -> None:
    store = SkuCatalogStore()
    skus_by_case: dict[str, dict[str, str]] = {}

    for case in CASES:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "sku_id_case" in payload:
            payload["sku_id"] = skus_by_case[payload.pop("sku_id_case")]["sku_id"]

        result = store.apply(payload)
        expected = case["expected"]

        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        if "sku_count" in expected:
            assert len(result["sku_ids"]) == expected["sku_count"], case_id
            assert len(set(result["sku_ids"])) == expected["sku_count"], case_id
            assert len(result["records"]) == expected["sku_count"], case_id
            for rec in result["records"]:
                _assert_conforms_to_v1_schema(rec, case_id)
            continue

        if "match_outcome" in expected:
            match = result["match"]
            assert match["outcome"] == expected["match_outcome"], case_id
            assert match["reason"] == expected["match_reason"], case_id
            if "whitespace_normalized" in expected:
                assert match["whitespace_normalized"] == expected["whitespace_normalized"], case_id
            if "matched_sku_case" in expected:
                target = skus_by_case[expected["matched_sku_case"]]
                assert match["sku_id"] == target["sku_id"], case_id
                assert match["model_id"] == target["model_id"], case_id
                assert match["candidates"] == [target["sku_id"]], case_id
                _assert_conforms_to_v1_schema(match["record"], case_id)
            else:
                assert match["sku_id"] is None, case_id
                assert match["model_id"] is None, case_id
                assert match["candidates"] == [], case_id
                assert "record" not in match, case_id
            continue

        record = result["record"]
        _assert_conforms_to_v1_schema(record, case_id)
        sku = record["sku"]
        if expected.get("sku_id_present"):
            skus_by_case[case_id] = {"sku_id": sku["sku_id"], "model_id": sku["model_id"]}
        if "same_model_as_case" in expected:
            assert sku["model_id"] == skus_by_case[expected["same_model_as_case"]]["model_id"], case_id
        if "distinct_sku_from_case" in expected:
            assert sku["sku_id"] != skus_by_case[expected["distinct_sku_from_case"]]["sku_id"], case_id
        if "published" in expected:
            assert sku["published"] is expected["published"], case_id
        if "license_state" in expected:
            assert sku["license_state"] == expected["license_state"], case_id
        if "curation_status" in expected:
            assert sku["curation"]["curation_status"] == expected["curation_status"], case_id
        if "spec_verification_states" in expected:
            assert [c["verification_state"] for c in sku["spec_claims"]] == expected["spec_verification_states"], case_id


def test_full_fixture_replay_determinism_and_sha256_digest() -> None:
    _, first_outcomes = _replay_all_fixture_cases()
    _, second_outcomes = _replay_all_fixture_cases()
    assert first_outcomes == second_outcomes

    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)


def test_multiple_skus_same_model_and_variant_disambiguation() -> None:
    store = SkuCatalogStore()
    model_id = "9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b0702"
    us_16 = _register_sample(store, model_id=model_id, sku_code="SYNTH-VAR-900", market="US", capacity="16GB")
    eu_16 = _register_sample(store, model_id=model_id, sku_code="SYNTH-VAR-900", market="EU", capacity="16GB")
    us_32 = _register_sample(store, model_id=model_id, sku_code="SYNTH-VAR-900", market="US", capacity="32GB")
    us_oem = _register_sample(
        store,
        model_id=model_id,
        sku_code="SYNTH-VAR-900",
        market="US",
        capacity="16GB",
        oem_channel="oem-partner",
        bundle_qualifier="dock-kit",
    )

    sku_ids = [r["record"]["sku"]["sku_id"] for r in (us_16, eu_16, us_32, us_oem)]
    assert len(set(sku_ids)) == 4
    for sku_id in sku_ids:
        assert UUID_RE.fullmatch(sku_id)
        assert uuid.UUID(sku_id).version == 5

    listed = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "list_model_skus",
        "model_id": model_id,
    })
    assert listed["disposition"] == "accepted"
    assert listed["sku_ids"] == sorted(sku_ids)

    ambiguous = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH-VAR-900",
    })
    assert ambiguous["match"]["outcome"] == "ambiguous"
    assert ambiguous["match"]["reason"] == "multiple_variant_matches"
    assert ambiguous["match"]["sku_id"] is None
    assert ambiguous["match"]["model_id"] is None
    assert ambiguous["match"]["candidates"] == sorted(sku_ids)

    exact_eu = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH-VAR-900",
        "market": "eu",
        "capacity": "16gb",
    })
    assert exact_eu["match"]["outcome"] == "exact"
    assert exact_eu["match"]["sku_id"] == eu_16["record"]["sku"]["sku_id"]

    exact_oem = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH-VAR-900",
        "oem_channel": "OEM-PARTNER",
        "bundle_qualifier": "DOCK-KIT",
    })
    assert exact_oem["match"]["outcome"] == "exact"
    assert exact_oem["match"]["sku_id"] == us_oem["record"]["sku"]["sku_id"]


@pytest.mark.parametrize(
    ("query_sku", "expected_outcome", "expected_reason", "expected_ws_norm"),
    [
        ("SYNTH 8800 PRO-US", "exact", "exact_match", False),
        ("synth 8800 pro-us", "exact", "exact_match", False),
        ("  SYNTH 8800 PRO-US  ", "exact", "exact_match_whitespace_normalized", True),
        ("\tSYNTH   8800\n  PRO-US\r\n", "exact", "exact_match_whitespace_normalized", True),
        ("SYNTH 8800 PRO -US", "unknown", "no_matching_sku", False),
        ("SYNTH 8800 PRO-EU", "unknown", "no_matching_sku", False),
        ("SYNTH 8800 PRO-JP", "unknown", "no_matching_sku", False),
        ("SYNTH 8800 PRO", "unknown", "no_matching_sku", False),
        ("UNIT-RAND-0001-FAKE", "unknown", "no_matching_sku", False),
        ("SN-SYNTH-9999", "unknown", "serial_or_listing_id_not_a_sku", False),
        ("S/N:SYNTH-9999", "unknown", "serial_or_listing_id_not_a_sku", False),
        ("SERIAL-SYNTH-9999", "unknown", "serial_or_listing_id_not_a_sku", False),
        ("UNIT-ID-SYNTH-9999", "unknown", "serial_or_listing_id_not_a_sku", False),
        ("LISTING-ID-SYNTH-9999", "unknown", "serial_or_listing_id_not_a_sku", False),
        ("AUCTION:SYNTH-9999", "unknown", "serial_or_listing_id_not_a_sku", False),
        ("OFFER_SYNTH_9999", "unknown", "serial_or_listing_id_not_a_sku", False),
    ],
)
def test_replay_normalization_suffix_and_identifier_outcomes(
    query_sku: str,
    expected_outcome: str,
    expected_reason: str,
    expected_ws_norm: bool,
) -> None:
    store = SkuCatalogStore()
    reg = _register_sample(store, sku_code="SYNTH 8800 PRO-US", market="US")
    assert reg["disposition"] == "accepted"
    registered_sku_id = reg["record"]["sku"]["sku_id"]

    res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": query_sku,
    })
    assert res["disposition"] == "accepted"
    assert res["reason"] == "ok"
    match = res["match"]
    assert match["outcome"] == expected_outcome
    assert match["reason"] == expected_reason
    assert match["whitespace_normalized"] is expected_ws_norm
    if expected_outcome == "exact":
        assert match["sku_id"] == registered_sku_id
        assert match["candidates"] == [registered_sku_id]
    else:
        assert match["sku_id"] is None
        assert match["model_id"] is None
        assert match["candidates"] == []


def test_unicode_nfc_normalization_in_sku_lookup() -> None:
    store = SkuCatalogStore()
    composed = "SYNTH-\u00e9-16G-US"
    decomposed = "SYNTH-e\u0301-16G-US"
    reg = _register_sample(store, sku_code=composed, market="US")
    assert reg["disposition"] == "accepted"

    res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": decomposed,
    })
    assert res["match"]["outcome"] == "exact"
    assert res["match"]["reason"] == "exact_match"
    assert res["match"]["whitespace_normalized"] is False
    assert res["match"]["sku_id"] == reg["record"]["sku"]["sku_id"]
    assert normalize_sku_code(decomposed) == normalize_sku_code(composed)


@pytest.mark.parametrize(
    "bad_sku",
    [
        "SN-FAKE-001",
        "S/N:FAKE-002",
        "SERIAL_FAKE_003",
        "UNIT-SN-FAKE-004",
        "UNIT_ID#FAKE-005",
        "LISTING-FAKE-006",
        "LISTING_ID-FAKE-007",
        "AUCTION/FAKE-008",
        "OFFER FAKE-009",
    ],
)
def test_register_refuses_serial_or_listing_id_values(bad_sku: str) -> None:
    store = SkuCatalogStore()
    res = _register_sample(store, sku_code=bad_sku)
    assert res == {"disposition": "refused", "reason": "serial_or_listing_id_misuse"}


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "serial_number",
        "unit_serial",
        "listing_id",
        "marketplace_listing_id",
        "auction_id",
        "offer_id",
        "device_id",
        "device_uuid",
        "tenant_id",
        "installation_id",
        "installed_at",
        "installed_count",
        "raw_source_bytes",
        "publish_source_bytes",
        "source_bytes",
        "custom_serial_tag",
    ],
)
def test_forbidden_keys_refused_top_level_and_nested_and_none_allowed(
    forbidden_key: str,
) -> None:
    store = SkuCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_sku",
        "model_id": "9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b0703",
        "sku_code": "SYNTH-FORBIDDEN-KEY-TEST",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:test", "recorded_at": "2026-01-10T00:00:00Z"}],
    }

    top_res = store.apply({**base, forbidden_key: "synthetic-placeholder-value"})
    assert top_res == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": [forbidden_key],
    }

    nested_res = store.apply({
        **base,
        "evidence": [
            {
                "source_id": "synthetic:test",
                "recorded_at": "2026-01-10T00:00:00Z",
                "nested": [{forbidden_key: "synthetic-nested-value"}],
            }
        ],
    })
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": [forbidden_key],
    }

    none_res = store.apply({**base, forbidden_key: None})
    assert none_res["disposition"] == "accepted"
    assert find_forbidden_keys({forbidden_key: None}) == []


@pytest.mark.parametrize("target_collection", ["user_data", "software_catalog", "", None, 123])
def test_wrong_collection_refused(target_collection: Any) -> None:
    store = SkuCatalogStore()
    res = store.apply({
        "target_collection": target_collection,
        "operation": "resolve_sku",
        "sku_code": "SYNTH-ANY",
    })
    assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}


def test_curation_and_rights_gating_for_publication() -> None:
    store = SkuCatalogStore()
    for rights in ("cleared", "synthetic", "unknown"):
        reg = _register_sample(store, sku_code=f"SYNTH-PUB-{rights.upper()}", rights=rights)
        assert reg["disposition"] == "accepted"
        sku_id = reg["record"]["sku"]["sku_id"]

        bad_cur = store.apply({
            "operation": "publish_sku",
            "sku_id": sku_id,
            "curated_by": "   ",
            "curation_status": "curated",
            "curated_at": "2026-02-01T00:00:00Z",
        })
        assert bad_cur == {"disposition": "refused", "reason": "curation_required"}

        bad_status = store.apply({
            "operation": "publish_sku",
            "sku_id": sku_id,
            "curated_by": "synthetic:curator",
            "curation_status": "pending",
            "curated_at": "2026-02-01T00:00:00Z",
        })
        assert bad_status == {"disposition": "refused", "reason": "curation_required"}

        bad_time = store.apply({
            "operation": "publish_sku",
            "sku_id": sku_id,
            "curated_by": "synthetic:curator",
            "curation_status": "curated",
            "curated_at": "2026-02-01",
        })
        assert bad_time == {"disposition": "refused", "reason": "curation_required"}

        status = "disputed" if rights == "unknown" else "curated"
        pub = store.apply({
            "operation": "publish_sku",
            "sku_id": sku_id,
            "curated_by": "synthetic:curator",
            "curation_status": status,
            "curated_at": "2026-02-01T00:00:00Z",
        })
        assert pub["disposition"] == "accepted"
        assert pub["record"]["sku"]["published"] is True
        assert pub["record"]["sku"]["curation"]["curation_status"] == status
        _assert_conforms_to_v1_schema(pub["record"], f"publish-{rights}")

    blocked = _register_sample(store, sku_code="SYNTH-PUB-NOT-CLEARED", rights="not_cleared")
    assert blocked["disposition"] == "accepted"
    assert blocked["record"]["sku"]["published"] is False
    pub_blocked = store.apply({
        "operation": "publish_sku",
        "sku_id": blocked["record"]["sku"]["sku_id"],
        "curated_by": "synthetic:curator",
        "curation_status": "curated",
        "curated_at": "2026-02-01T00:00:00Z",
    })
    assert pub_blocked == {"disposition": "refused", "reason": "unapproved_source_rights"}


def test_duplicate_sku_and_boundary_validation_refusals() -> None:
    store = SkuCatalogStore()
    first = _register_sample(store, sku_code="SYNTH-DUP-100", market="US", capacity="16GB")
    assert first["disposition"] == "accepted"

    dup = _register_sample(store, sku_code="  synth-dup-100 ", market="us", capacity="16gb")
    assert dup == {"disposition": "refused", "reason": "duplicate_sku"}

    assert store.apply(["not-a-dict"]) == {"disposition": "refused", "reason": "invalid_operation_shape"}  # type: ignore[arg-type]
    assert store.apply({"operation": "delete_sku"}) == {"disposition": "refused", "reason": "unknown_operation"}
    assert store.apply({"operation": "publish_sku", "sku_id": "missing"}) == {
        "disposition": "refused",
        "reason": "unknown_sku",
    }
    assert store.apply({"operation": "resolve_sku", "sku_code": " \t "}) == {
        "disposition": "refused",
        "reason": "invalid_lookup_shape",
    }
    assert store.apply({"operation": "resolve_sku", "sku_code": "SYNTH-DUP-100", "market": 123}) == {
        "disposition": "refused",
        "reason": "invalid_lookup_shape",
    }
    assert store.apply({"operation": "list_model_skus", "model_id": "  "}) == {
        "disposition": "refused",
        "reason": "invalid_lookup_shape",
    }

    for invalid_op in (
        {"operation": "register_sku", "model_id": "", "sku_code": "SYNTH-X", "registered_at": "2026-01-10T00:00:00Z"},
        {"operation": "register_sku", "model_id": "m-1", "sku_code": " ", "registered_at": "2026-01-10T00:00:00Z"},
        {"operation": "register_sku", "model_id": "m-1", "sku_code": "SYNTH-X", "registered_at": "not-iso"},
        {
            "operation": "register_sku",
            "model_id": "m-1",
            "sku_code": "SYNTH-X",
            "registered_at": "2026-01-10T00:00:00Z",
            "market": "   ",
            "evidence": [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}],
        },
        {
            "operation": "register_sku",
            "model_id": "m-1",
            "sku_code": "SYNTH-X",
            "registered_at": "2026-01-10T00:00:00Z",
            "license_state": "invalid",
            "evidence": [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}],
        },
        {
            "operation": "register_sku",
            "model_id": "m-1",
            "sku_code": "SYNTH-X",
            "registered_at": "2026-01-10T00:00:00Z",
            "spec_claims": [{"field": "vram_gb", "value": 16, "verification_state": "bogus"}],
            "evidence": [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}],
        },
    ):
        assert store.apply(invalid_op) == {"disposition": "refused", "reason": "invalid_sku_shape"}

    for bad_ev in (
        "not-a-list",
        [],
    ):
        res = store.apply({
            "operation": "register_sku",
            "model_id": "m-1",
            "sku_code": "SYNTH-EV-EMPTY",
            "registered_at": "2026-01-10T00:00:00Z",
            "evidence": bad_ev,
        })
        assert res == {"disposition": "refused", "reason": "missing_evidence"}

    for bad_ev_item in (
        ["not-a-dict"],
        [{"source_id": " ", "recorded_at": "2026-01-10T00:00:00Z"}],
        [{"source_id": "synthetic:s", "recorded_at": "2026-01-10"}],
        [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z", "source_type": ""}],
        [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z", "rights": "invalid"}],
    ):
        res = store.apply({
            "operation": "register_sku",
            "model_id": "m-1",
            "sku_code": "SYNTH-EV-SHAPE",
            "registered_at": "2026-01-10T00:00:00Z",
            "evidence": bad_ev_item,
        })
        assert res == {"disposition": "refused", "reason": "invalid_evidence_shape"}


def test_returned_records_are_isolated_deep_copies() -> None:
    store = SkuCatalogStore()
    reg = _register_sample(store, sku_code="SYNTH-ISO-100")
    reg["record"]["sku"]["published"] = True
    reg["record"]["sku"]["spec_claims"].append({"field": "tampered", "value": 1, "verification_state": "verified"})

    resolved = store.apply({"operation": "resolve_sku", "sku_code": "SYNTH-ISO-100"})
    assert resolved["match"]["record"]["sku"]["published"] is False
    assert resolved["match"]["record"]["sku"]["spec_claims"] == []
    assert collapse_whitespace("  a \t b \n c  ") == "a b c"
