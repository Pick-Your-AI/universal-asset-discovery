"""Offline contract tests for UAD-E08-WP02-T01-ST01 (#559).

Replays the synthetic hardware-catalog fixture at
``tests/fixtures/uad/hardware-catalog/manufacturer-catalog.json`` against
``schemas/hardware-catalog/manufacturer-catalog/resolver.py`` and
``schemas/hardware-catalog/manufacturer-catalog/schema.v1.json``:

- Replays every planned ST01 fixture case (``MFG-001-PCI-ACME-VERIFIED`` through
  ``MFG-013-UNIT-SERIAL-TENANT-REFUSED``) and verifies exact disposition,
  refusal reason, normalized short names, namespace verification, attributed
  legal/brand aliases, device-model attribution and OEM rebrand lineage,
  acquisition/joint-branding ownership events, and negative-control refusals.
- Verifies that two independent vendors sharing the same normalized short name
  remain distinct ``manufacturer_id`` records until verified evidence links them.
- Exercises edge cases and fail-closed refusal invariants across collection
  boundaries, recursive forbidden unit/tenant/serial key detection, namespace
  format validation, verification evidence/timestamp prerequisites, alias/claim
  epistemic origins, ownership events, and OEM rebrand source validation.

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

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
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), (
    "schemas/hardware-catalog marker missing"
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "manufacturer-catalog.json"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "manufacturer-catalog" / "schema.v1.json"
)
RESOLVER_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "manufacturer-catalog" / "resolver.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "manufacturer-catalog"
    / "test_manufacturer_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "manufacturer-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP02-T01-ST01.md"


def _load_resolver_module() -> Any:
    """Load resolver module with sys.modules registered before exec_module."""
    mod_name = "uad_e08_wp02_st01_manufacturer_catalog_resolver"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, RESOLVER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load resolver module: {RESOLVER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_RESOLVER = _load_resolver_module()
COLLECTION: str = _RESOLVER.COLLECTION
CONTRACT_VERSION: str = _RESOLVER.CONTRACT_VERSION
FORBIDDEN_PRIVATE_KEYS: set[str] = _RESOLVER.FORBIDDEN_PRIVATE_KEYS
ManufacturerCatalogStore = _RESOLVER.ManufacturerCatalogStore
find_forbidden_keys = _RESOLVER.find_forbidden_keys
normalize_short_name = _RESOLVER.normalize_short_name

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

EXPECTED_CASE_IDS = (
    "MFG-001-PCI-ACME-VERIFIED",
    "MFG-002-SMBIOS-SAME-NAME-DISTINCT",
    "MFG-003-USB-OPENLAB-VERIFIED",
    "MFG-004-PCI-OPENLAB-UNRELATED-DISTINCT",
    "MFG-005-LEGAL-ALIAS-ATTRIBUTED",
    "MFG-006-BRAND-ALIAS-ATTRIBUTED",
    "MFG-007-MODEL-ORIGINAL-DESIGNER",
    "MFG-008-MODEL-OEM-REBRAND",
    "MFG-009-ACQUISITION-EVENT",
    "MFG-010-JOINT-BRANDING-EVENT",
    "MFG-011-INVALID-NAMESPACE-VALUE-REFUSED",
    "MFG-012-VERIFIED-WITHOUT-EVIDENCE-REFUSED",
    "MFG-013-UNIT-SERIAL-TENANT-REFUSED",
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
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _base_register_request(**overrides: Any) -> dict[str, Any]:
    req: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_manufacturer",
        "display_name": "Synthetic Example Vendor",
        "legal_name": "Synthetic Example Vendor Corp",
        "id_namespaces": [{"kind": "pci_vendor_id", "value": "9a0b"}],
        "aliases": [],
        "namespace_verification": {
            "status": "unverified",
            "verified_at": None,
            "evidence": [],
        },
        "ownership_events": [],
        "claims": [],
    }
    req.update(overrides)
    return req


def _assert_record_matches_schema(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate an accepted resolver output record against schema.v1.json."""
    top_props = schema["properties"]
    assert set(schema["required"]) <= set(record.keys())
    assert set(record.keys()) <= set(top_props.keys())
    assert record["contract_version"] == top_props["contract_version"]["const"]
    assert record["collection"] == top_props["collection"]["const"]

    mfg_schema = top_props["manufacturer"]
    mfg = record["manufacturer"]
    assert set(mfg_schema["required"]) <= set(mfg.keys())
    assert set(mfg.keys()) <= set(mfg_schema["properties"].keys())

    mfg_props = mfg_schema["properties"]
    assert UUID_RE.fullmatch(mfg["manufacturer_id"])
    assert 1 <= len(mfg["display_name"]) <= mfg_props["display_name"]["maxLength"]
    assert 1 <= len(mfg["normalized_short_name"]) <= mfg_props["normalized_short_name"]["maxLength"]
    if mfg.get("legal_name") is not None:
        assert isinstance(mfg["legal_name"], str)
        assert len(mfg["legal_name"]) <= mfg_props["legal_name"]["maxLength"]

    ns_item_schema = mfg_props["id_namespaces"]["items"]
    valid_ns_kinds = set(ns_item_schema["properties"]["kind"]["enum"])
    assert len(mfg["id_namespaces"]) >= mfg_props["id_namespaces"]["minItems"]
    for ns in mfg["id_namespaces"]:
        assert set(ns.keys()) == set(ns_item_schema["required"])
        assert ns["kind"] in valid_ns_kinds
        assert 1 <= len(ns["value"]) <= ns_item_schema["properties"]["value"]["maxLength"]

    alias_item_schema = mfg_props["aliases"]["items"]
    valid_alias_types = set(alias_item_schema["properties"]["alias_type"]["enum"])
    valid_origins = set(alias_item_schema["properties"]["claim_origin"]["enum"])
    for alias in mfg["aliases"]:
        assert set(alias.keys()) == set(alias_item_schema["required"])
        assert 1 <= len(alias["alias"]) <= alias_item_schema["properties"]["alias"]["maxLength"]
        assert alias["alias_type"] in valid_alias_types
        assert alias["claim_origin"] in valid_origins
        assert len(alias["source_id"]) >= 1
        assert ISO_UTC_RE.fullmatch(alias["recorded_at"])

    ver_schema = mfg_props["namespace_verification"]
    ver = mfg["namespace_verification"]
    assert set(ver.keys()) == set(ver_schema["required"])
    assert ver["status"] in set(ver_schema["properties"]["status"]["enum"])
    if ver["verified_at"] is not None:
        assert ISO_UTC_RE.fullmatch(ver["verified_at"])
    ev_schema = ver_schema["properties"]["evidence"]["items"]
    for ev in ver["evidence"]:
        assert set(ev.keys()) == set(ev_schema["required"])
        assert len(ev["evidence_id"]) >= 1
        assert len(ev["evidence_type"]) >= 1
        assert len(ev["artifact_ref"]) >= 1
        assert ISO_UTC_RE.fullmatch(ev["recorded_at"])

    event_schema = mfg_props["ownership_events"]["items"]
    valid_event_types = set(event_schema["properties"]["event_type"]["enum"])
    for event in mfg["ownership_events"]:
        assert set(event.keys()) == set(event_schema["required"])
        assert len(event["event_id"]) >= 1
        assert event["event_type"] in valid_event_types
        assert len(event["owner_entity"]) >= 1
        assert event["predecessor_entity"] is None or isinstance(event["predecessor_entity"], str)
        assert event["counterpart_entity"] is None or isinstance(event["counterpart_entity"], str)
        assert ISO_UTC_RE.fullmatch(event["effective_at"])
        assert len(event["evidence_ref"]) >= 1
        assert event["claim_origin"] in valid_origins

    claim_schema = mfg_props["claims"]["items"]
    for claim in mfg["claims"]:
        assert set(claim.keys()) == set(claim_schema["required"])
        assert len(claim["claim_id"]) >= 1
        assert len(claim["field"]) >= 1
        assert claim["claim_origin"] in valid_origins
        assert len(claim["source_id"]) >= 1
        assert ISO_UTC_RE.fullmatch(claim["recorded_at"])

    attr = record["device_model_attribution"]
    if attr is not None:
        attr_schema = top_props["device_model_attribution"]
        assert set(attr.keys()) == set(attr_schema["required"])
        assert UUID_RE.fullmatch(attr["device_model_id"])
        assert 1 <= len(attr["model_title"]) <= attr_schema["properties"]["model_title"]["maxLength"]
        assert attr["manufacturer_id"] == mfg["manufacturer_id"]
        assert attr["relationship"] in set(attr_schema["properties"]["relationship"]["enum"])
        if attr["rebranded_from_device_model_id"] is not None:
            assert UUID_RE.fullmatch(attr["rebranded_from_device_model_id"])


def test_fixture_metadata_digest_and_prompt_alignment() -> None:
    """Verify fixture metadata, SHA-256 digest stability, synthetic hygiene, and doc/prompt parity."""
    for path in (FIXTURE_PATH, SCHEMA_PATH, RESOLVER_PATH, PARENT_TEST_PATH, DOC_PATH, PROMPT_PATH):
        assert path.is_file(), f"missing deliverable/spec file: {path}"

    digest_before = _fixture_digest()
    assert len(digest_before) == 64

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.manufacturer-catalog.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    dumped = json.dumps(fixture)
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(dumped), f"secret-like pattern matched: {pattern.pattern}"
    assert ".synthetic.invalid" in dumped

    case_ids = tuple(case["case_id"] for case in fixture["cases"])
    assert case_ids == EXPECTED_CASE_IDS

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "manufacturer-catalog.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/manufacturer-catalog.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/manufacturer-catalog.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"

    assert _fixture_digest() == digest_before


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_st01_fixture_case_replay(case_id: str) -> None:
    """Replay the fixture up to each planned ST01 case_id and verify exact case expectations."""
    fixture = _load_fixture()
    schema = _load_schema()
    store = ManufacturerCatalogStore()
    results_by_case: dict[str, dict[str, Any]] = {}

    target_case: dict[str, Any] | None = None
    for case in fixture["cases"]:
        res = store.apply(copy.deepcopy(case["input"]))
        results_by_case[case["case_id"]] = res
        if case["case_id"] == case_id:
            target_case = case
            break

    assert target_case is not None
    expected = target_case["expected"]
    res = results_by_case[case_id]
    assert res["disposition"] == expected["disposition"]
    assert res["reason"] == expected["reason"]

    if expected["disposition"] == "refused":
        assert "record" not in res
        if "forbidden_fields" in expected:
            assert res.get("forbidden_fields") == expected["forbidden_fields"]
        return

    assert res["collection"] == COLLECTION
    _assert_record_matches_schema(res["record"], schema)


def test_replay_all_st01_fixture_cases_and_invariants() -> None:
    """Replay every planned MFG-001..MFG-013 case sequentially and verify exact decisions."""
    fixture = _load_fixture()
    schema = _load_schema()
    digest_before = _fixture_digest()

    store = ManufacturerCatalogStore()
    results_by_case: dict[str, dict[str, Any]] = {}
    replay_summary: list[dict[str, str]] = []

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        case_input = copy.deepcopy(case["input"])
        snapshot_input = copy.deepcopy(case_input)

        res = store.apply(case_input)
        assert case_input == snapshot_input, f"{case_id}: store.apply mutated input"
        results_by_case[case_id] = copy.deepcopy(res)

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id
        replay_summary.append(
            {
                "case_id": case_id,
                "disposition": res["disposition"],
                "reason": res["reason"],
            }
        )

        if expected["disposition"] == "refused":
            assert "record" not in res, case_id
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        assert res["collection"] == "hardware_catalog", case_id
        record = res["record"]
        _assert_record_matches_schema(record, schema)
        mfg = record["manufacturer"]

        if "verification_status" in expected:
            assert mfg["namespace_verification"]["status"] == expected["verification_status"], case_id
        if "normalized_short_name" in expected:
            assert mfg["normalized_short_name"] == expected["normalized_short_name"], case_id
        if "claim_origins" in expected:
            assert [c["claim_origin"] for c in mfg["claims"]] == expected["claim_origins"], case_id
        if "distinct_publisher_from_case" in expected:
            other_mfg = results_by_case[expected["distinct_publisher_from_case"]]["record"]["manufacturer"]
            assert mfg["manufacturer_id"] != other_mfg["manufacturer_id"], case_id
        if "same_publisher_as_case" in expected:
            other_mfg = results_by_case[expected["same_publisher_as_case"]]["record"]["manufacturer"]
            assert mfg["manufacturer_id"] == other_mfg["manufacturer_id"], case_id
        if "same_normalized_name_as_case" in expected:
            other_mfg = results_by_case[expected["same_normalized_name_as_case"]]["record"]["manufacturer"]
            assert mfg["normalized_short_name"] == other_mfg["normalized_short_name"], case_id
            assert mfg["manufacturer_id"] != other_mfg["manufacturer_id"], case_id
        if "alias_count" in expected:
            assert len(mfg["aliases"]) == expected["alias_count"], case_id
        if "alias_types" in expected:
            assert [a["alias_type"] for a in mfg["aliases"]] == expected["alias_types"], case_id
        if "alias_origins" in expected:
            assert [a["claim_origin"] for a in mfg["aliases"]] == expected["alias_origins"], case_id
        if "ownership_event_count" in expected:
            assert len(mfg["ownership_events"]) == expected["ownership_event_count"], case_id
        if "model_title" in expected:
            attr = record["device_model_attribution"]
            assert attr is not None, case_id
            assert attr["model_title"] == expected["model_title"], case_id
            assert attr["relationship"] == expected["relationship"], case_id
            if "distinct_model_from_case" in expected:
                other_attr = results_by_case[expected["distinct_model_from_case"]]["record"][
                    "device_model_attribution"
                ]
                assert attr["device_model_id"] != other_attr["device_model_id"], case_id
            if "rebranded_from_case" in expected:
                other_attr = results_by_case[expected["rebranded_from_case"]]["record"][
                    "device_model_attribution"
                ]
                assert attr["rebranded_from_device_model_id"] == other_attr["device_model_id"], case_id

    # Verify specific evidence-linked replay invariants across cases.
    acme_pci = results_by_case["MFG-001-PCI-ACME-VERIFIED"]["record"]["manufacturer"]
    acme_smbios = results_by_case["MFG-002-SMBIOS-SAME-NAME-DISTINCT"]["record"]["manufacturer"]
    openlab_usb = results_by_case["MFG-003-USB-OPENLAB-VERIFIED"]["record"]["manufacturer"]
    openlab_pci = results_by_case["MFG-004-PCI-OPENLAB-UNRELATED-DISTINCT"]["record"]["manufacturer"]

    assert acme_pci["id_namespaces"] == [{"kind": "pci_vendor_id", "value": "1abc"}]
    assert acme_smbios["id_namespaces"] == [
        {"kind": "smbios_manufacturer", "value": "acme compute unrelated (synthetic)"}
    ]
    assert openlab_usb["id_namespaces"] == [{"kind": "usb_vid", "value": "2b3c"}]
    assert openlab_pci["id_namespaces"] == [{"kind": "pci_vendor_id", "value": "3c4d"}]

    # Four distinct registered manufacturers despite two name collisions.
    assert len(store.manufacturers) == 4
    assert len(
        {
            acme_pci["manufacturer_id"],
            acme_smbios["manufacturer_id"],
            openlab_usb["manufacturer_id"],
            openlab_pci["manufacturer_id"],
        }
    ) == 4

    # Refused cases (MFG-011..MFG-013) never leak namespaces or records into store.
    assert ("usb_vid", "zzzz") not in store.manufacturers_by_namespace
    assert ("pci_vendor_id", "5e6f") not in store.manufacturers_by_namespace
    assert ("pci_vendor_id", "6a7b") not in store.manufacturers_by_namespace
    assert results_by_case["MFG-011-INVALID-NAMESPACE-VALUE-REFUSED"]["namespace"] == {
        "kind": "usb_vid",
        "value": "zzzz",
    }

    # Verify final acquisition & joint-branding ownership state.
    acme_after_acq = results_by_case["MFG-009-ACQUISITION-EVENT"]["record"]["manufacturer"]
    assert [e["event_type"] for e in acme_after_acq["ownership_events"]] == [
        "initial_registration",
        "acquisition",
    ]
    assert acme_after_acq["ownership_events"][1]["predecessor_entity"] == (
        "Acme Compute Labs (Synthetic)"
    )

    openlab_after_jb = results_by_case["MFG-010-JOINT-BRANDING-EVENT"]["record"]["manufacturer"]
    assert [e["event_type"] for e in openlab_after_jb["ownership_events"]] == [
        "initial_registration",
        "joint_branding",
    ]
    assert openlab_after_jb["ownership_events"][1]["counterpart_entity"] == (
        "Acme Compute Labs (Synthetic)"
    )

    # Second replay on a clean store must be strictly deterministic.
    second_store = ManufacturerCatalogStore()
    second_results = {
        case["case_id"]: copy.deepcopy(second_store.apply(copy.deepcopy(case["input"])))
        for case in fixture["cases"]
    }
    assert second_results == results_by_case
    assert [r["case_id"] for r in replay_summary] == list(EXPECTED_CASE_IDS)
    assert _fixture_digest() == digest_before


def test_name_normalization_collision_hints_never_merge_distinct_namespaces() -> None:
    """Two independent vendors with punctuation/case variants of the same short name stay distinct."""
    store = ManufacturerCatalogStore()
    first = store.apply(
        _base_register_request(
            display_name="Acme-Compute!",
            id_namespaces=[{"kind": "pci_vendor_id", "value": "aa11"}],
        )
    )
    second = store.apply(
        _base_register_request(
            display_name="  ACME   compute  ",
            id_namespaces=[{"kind": "usb_vid", "value": "bb22"}],
        )
    )
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "accepted"
    assert first["record"]["manufacturer"]["normalized_short_name"] == "acmecompute"
    assert second["record"]["manufacturer"]["normalized_short_name"] == "acmecompute"
    assert (
        first["record"]["manufacturer"]["manufacturer_id"]
        != second["record"]["manufacturer"]["manufacturer_id"]
    )
    assert normalize_short_name("Acme_Compute 99") == "acmecompute99"


def test_duplicate_namespace_registration_appends_without_minting_new_id() -> None:
    """Re-registering an existing namespace extends aliases/claims while preserving manufacturer_id."""
    store = ManufacturerCatalogStore()
    first = store.apply(
        _base_register_request(
            display_name="Synth Vendor One",
            id_namespaces=[{"kind": "pci_vendor_id", "value": "1122"}],
        )
    )
    second = store.apply(
        _base_register_request(
            display_name="Synth Vendor One",
            id_namespaces=[{"kind": "pci_vendor_id", "value": "1122"}],
            aliases=[
                {
                    "alias": "Synth Vendor Brand",
                    "alias_type": "brand",
                    "claim_origin": "inferred",
                    "source_id": "heuristic-test-source",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ],
            claims=[
                {
                    "field": "support_url",
                    "value": "https://support.synthetic.invalid",
                    "claim_origin": "submitted",
                    "source_id": "portal-test-source",
                    "recorded_at": "2026-02-01T01:00:00Z",
                }
            ],
        )
    )
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "accepted"
    assert (
        second["record"]["manufacturer"]["manufacturer_id"]
        == first["record"]["manufacturer"]["manufacturer_id"]
    )
    assert len(second["record"]["manufacturer"]["aliases"]) == 1
    assert len(second["record"]["manufacturer"]["claims"]) == 1
    assert second["record"]["manufacturer"]["claims"][0]["claim_id"] == "claim-1"
    assert len(store.manufacturers) == 1


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"target_collection": "user_data"}, "forbidden_target_collection"),
        ({"target_collection": "software_catalog"}, "forbidden_target_collection"),
        ({"operation": "merge_manufacturers"}, "unknown_operation"),
        ({"display_name": "   "}, "missing_manufacturer_identity_fields"),
        ({"display_name": "---"}, "missing_manufacturer_identity_fields"),
        ({"id_namespaces": []}, "missing_manufacturer_identity_fields"),
        ({"id_namespaces": ["not-a-dict"]}, "invalid_id_namespace"),
        (
            {"id_namespaces": [{"kind": "ieee_oui", "value": "001122"}]},
            "invalid_id_namespace_value",
        ),
        (
            {"id_namespaces": [{"kind": "pci_vendor_id", "value": "1ab"}]},
            "invalid_id_namespace_value",
        ),
        (
            {"id_namespaces": [{"kind": "pci_vendor_id", "value": "1abcd"}]},
            "invalid_id_namespace_value",
        ),
        (
            {"id_namespaces": [{"kind": "smbios_manufacturer", "value": "   "}]},
            "invalid_id_namespace_value",
        ),
        (
            {
                "id_namespaces": [
                    {"kind": "pci_vendor_id", "value": "1abc"},
                    {"kind": "pci_vendor_id", "value": "1ABC"},
                ]
            },
            "duplicate_id_namespace",
        ),
        (
            {
                "namespace_verification": {
                    "status": "pending",
                    "verified_at": None,
                    "evidence": [],
                }
            },
            "invalid_verification_status",
        ),
        (
            {
                "namespace_verification": {
                    "status": "verified",
                    "verified_at": "2026-01-12T08:00:00+02:00",
                    "evidence": [
                        {
                            "evidence_id": "ev-test-1",
                            "evidence_type": "pci_id_registry_snapshot",
                            "artifact_ref": "synthetic:pci:9a0b",
                            "recorded_at": "2026-01-12T08:00:00Z",
                        }
                    ],
                }
            },
            "missing_verification_evidence_or_timestamp",
        ),
        (
            {
                "namespace_verification": {
                    "status": "verified",
                    "verified_at": "2026-01-12T08:00:00Z",
                    "evidence": [
                        {
                            "evidence_id": "ev-test-2",
                            "evidence_type": "pci_id_registry_snapshot",
                            "artifact_ref": "synthetic:pci:9a0b",
                            "recorded_at": "not-a-timestamp",
                        }
                    ],
                }
            },
            "missing_verification_evidence_or_timestamp",
        ),
        ({"aliases": "not-a-list"}, "invalid_aliases_shape"),
        ({"aliases": [{"alias": "X", "alias_type": "unknown"}]}, "invalid_alias_entry"),
        ({"ownership_events": "not-a-list"}, "invalid_ownership_events_shape"),
        ({"ownership_events": [{"event_type": "unknown"}]}, "invalid_ownership_event"),
        ({"claims": "not-a-list"}, "invalid_claims_shape"),
        (
            {
                "claims": [
                    {
                        "field": "homepage",
                        "value": "https://example.synthetic.invalid",
                        "claim_origin": "guessed",
                        "source_id": "test-src",
                        "recorded_at": "2026-01-12T08:00:00Z",
                    }
                ]
            },
            "invalid_claim_origin",
        ),
        (
            {
                "claims": [
                    {
                        "field": "homepage",
                        "value": "https://example.synthetic.invalid",
                        "claim_origin": "submitted",
                        "source_id": "test-src",
                        "recorded_at": "2026-01-12",
                    }
                ]
            },
            "invalid_claim_timestamp",
        ),
    ],
)
def test_register_manufacturer_refusal_paths(
    overrides: dict[str, Any], expected_reason: str
) -> None:
    """Every malformed, unverified, or boundary-violating registration fails closed."""
    store = ManufacturerCatalogStore()
    res = store.apply(_base_register_request(**overrides))
    assert res["disposition"] == "refused"
    assert res["reason"] == expected_reason
    assert store.manufacturers == {}
    assert store.manufacturers_by_namespace == {}


def test_disputed_verification_and_follow_up_operation_edges() -> None:
    """Verify disputed status, ownership event types, and follow-up refusal reasons."""
    store = ManufacturerCatalogStore()

    reg = store.apply(
        _base_register_request(
            display_name="Disputed Synthetic Corp",
            id_namespaces=[{"kind": "usb_vid", "value": "C0DE"}],
            namespace_verification={
                "status": "disputed",
                "verified_at": None,
                "evidence": [],
            },
        )
    )
    assert reg["disposition"] == "accepted"
    assert reg["record"]["manufacturer"]["namespace_verification"]["status"] == "disputed"

    # Follow-up operations on unknown scope fail closed.
    for op in (
        {
            "target_collection": COLLECTION,
            "operation": "record_alias",
            "namespace": {"kind": "usb_vid", "value": "dead"},
            "alias_entry": {
                "alias": "Unknown Corp",
                "alias_type": "legal",
                "claim_origin": "submitted",
                "source_id": "test-src",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        },
        {
            "target_collection": COLLECTION,
            "operation": "record_ownership_event",
            "namespace": {"kind": "usb_vid", "value": "dead"},
            "ownership_event": {
                "event_id": "own-test-1",
                "event_type": "transfer",
                "owner_entity": "New Owner Synthetic",
                "effective_at": "2026-02-01T00:00:00Z",
                "evidence_ref": "synthetic:transfer:1",
                "claim_origin": "observed",
            },
        },
        {
            "target_collection": COLLECTION,
            "operation": "attribute_device_model",
            "namespace": {"kind": "usb_vid", "value": "dead"},
            "model_title": "Test Model",
            "relationship": "original_designer",
        },
    ):
        refused = store.apply(op)
        assert refused["disposition"] == "refused"
        assert refused["reason"] == "unknown_manufacturer_scope"

    # Invalid alias entry on valid scope.
    bad_alias = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "record_alias",
            "namespace": {"kind": "usb_vid", "value": "c0de"},
            "alias_entry": {
                "alias": "",
                "alias_type": "brand",
                "claim_origin": "observed",
                "source_id": "test-src",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        }
    )
    assert bad_alias == {"disposition": "refused", "reason": "invalid_alias_entry"}

    # joint_branding and oem_branding without counterpart_entity must be refused.
    for branding_type in ("joint_branding", "oem_branding"):
        missing_counterpart = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "record_ownership_event",
                "namespace": {"kind": "usb_vid", "value": "c0de"},
                "ownership_event": {
                    "event_id": f"own-{branding_type}-bad",
                    "event_type": branding_type,
                    "owner_entity": "Disputed Synthetic Corp",
                    "counterpart_entity": "   ",
                    "effective_at": "2026-02-01T00:00:00Z",
                    "evidence_ref": "synthetic:branding:bad",
                    "claim_origin": "observed",
                },
            }
        )
        assert missing_counterpart == {
            "disposition": "refused",
            "reason": "invalid_ownership_event",
        }

    # Valid oem_branding and spin_off events append cleanly.
    oem_ev = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "record_ownership_event",
            "namespace": {"kind": "usb_vid", "value": "c0de"},
            "ownership_event": {
                "event_id": "own-oem-ok",
                "event_type": "oem_branding",
                "owner_entity": "Disputed Synthetic Corp",
                "counterpart_entity": "Partner Synthetic Corp",
                "effective_at": "2026-02-02T00:00:00Z",
                "evidence_ref": "synthetic:oem:ok",
                "claim_origin": "observed",
            },
        }
    )
    assert oem_ev["disposition"] == "accepted"
    assert len(oem_ev["record"]["manufacturer"]["ownership_events"]) == 1

    # Device-model attribution refusal cases.
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "attribute_device_model",
            "namespace": {"kind": "usb_vid", "value": "c0de"},
            "model_title": "   ",
            "relationship": "original_designer",
        }
    ) == {"disposition": "refused", "reason": "missing_model_title"}

    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "attribute_device_model",
            "namespace": {"kind": "usb_vid", "value": "c0de"},
            "model_title": "Example Node",
            "relationship": "reseller",
        }
    ) == {"disposition": "refused", "reason": "invalid_model_relationship"}

    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "attribute_device_model",
            "namespace": {"kind": "usb_vid", "value": "c0de"},
            "model_title": "Example Node",
            "relationship": "oem_rebrander",
        }
    ) == {"disposition": "refused", "reason": "missing_rebrand_source"}

    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "attribute_device_model",
            "namespace": {"kind": "usb_vid", "value": "c0de"},
            "model_title": "Example Node",
            "relationship": "oem_rebrander",
            "rebranded_from": {
                "namespace": {"kind": "usb_vid", "value": "c0de"},
                "model_title": "Unattributed Source Model",
            },
        }
    ) == {"disposition": "refused", "reason": "unknown_rebrand_source_model"}


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_PRIVATE_KEYS))
def test_recursive_forbidden_unit_tenant_and_serial_keys_refused(forbidden_key: str) -> None:
    """All unit, serial, device, installation, and tenant keys fail closed even when nested."""
    store = ManufacturerCatalogStore()
    nested_req = _base_register_request(
        claims=[
            {
                "claim_id": "clm-nested-test",
                "field": "metadata",
                "value": {forbidden_key: "synthetic-placeholder-value"},
                "claim_origin": "submitted",
                "source_id": "test-source",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ]
    )
    res = store.apply(nested_req)
    assert res["disposition"] == "refused"
    assert res["reason"] == "forbidden_unit_or_tenant_identifier"
    assert res["forbidden_fields"] == [forbidden_key]

    # None-valued forbidden keys are ignored by find_forbidden_keys.
    assert find_forbidden_keys({"nested": [{forbidden_key: None}]}) == []
