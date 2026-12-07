"""Offline contract tests for UAD-E08-WP01-T01-ST01 (#558).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/hardware-taxonomy.json`` against the
hardware taxonomy validator and deterministic classifier
(``schemas/hardware-catalog/hardware-taxonomy/validator.py``), verifying:

- All 10 documented ST01 cases (``HWT-001`` through ``HWT-010``) pass with exact
  expected dispositions, reasons, canonical class IDs, display labels, entity
  roles, classification states, revision statuses, constituent counts, and
  refusal details.
- Canonical class IDs remain stable across display label changes between
  taxonomy revisions ``1.0.0`` and ``1.1.0``.
- Unclassified / unknown hardware labels are preserved as ``hw.class.unknown``
  (``unclassified``) without inferring a class.
- Deterministic taxonomy revision selection resolves extension classes
  (``ext.synth_vendor.npu_card``) only under revisions that define them.
- Chassis/device products (``chassis_or_device``) require constituent
  components, while ``constituent_component`` items refuse nested subcomponents.
- Three-collections isolation and Decision 5A rights-cleared seed rules refuse
  unit serials, device/tenant UUIDs, raw source bytes, and uncleared licenses.

Python stdlib-only (>= 3.12) + pytest; 100% offline; synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import datetime as dt
import hashlib
import importlib.util
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

TAXONOMY_DIR = ROOT / "schemas" / "hardware-catalog" / "hardware-taxonomy"
VALIDATOR_PATH = TAXONOMY_DIR / "validator.py"
SCHEMA_PATH = TAXONOMY_DIR / "schema.v1.json"
TAXONOMY_PATH = TAXONOMY_DIR / "taxonomy.v1.json"
PARENT_TEST_PATH = TAXONOMY_DIR / "test_hardware_taxonomy.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-taxonomy.json"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-taxonomy.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP01-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "HWT-001-CPU-SEED-REV-1-0-0",
    "HWT-002-CPU-LABEL-CHANGE-STABLE-ID-REV-1-1-0",
    "HWT-003-GPU-ACCELERATOR-SEED",
    "HWT-004-COMPOSITE-APPLIANCE",
    "HWT-005-UNKNOWN-CLASS-PRESERVED",
    "HWT-006-EXTENSION-REVISION-DETERMINISTIC-1-0-0",
    "HWT-007-EXTENSION-REVISION-DETERMINISTIC-1-1-0",
    "HWT-008-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "HWT-009-PHYSICAL-SERIAL-REFUSED",
    "HWT-010-TENANT-AND-DEVICE-UUID-REFUSED",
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


def _load_validator_module() -> Any:
    """Load validator.py with sys.modules registered before exec_module."""
    mod_name = "uad_e08_wp01_st01_hardware_taxonomy_validator"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VALIDATOR_PATH)
    assert spec is not None and spec.loader is not None, f"cannot load {VALIDATOR_PATH}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_VALIDATOR = _load_validator_module()
classify_hardware_item = _VALIDATOR.classify_hardware_item
find_forbidden_keys = _VALIDATOR.find_forbidden_keys
load_taxonomy = _VALIDATOR.load_taxonomy
COLLECTION: str = _VALIDATOR.COLLECTION
CONTRACT_VERSION: str = _VALIDATOR.CONTRACT_VERSION
FORBIDDEN_PRIVATE_KEYS: set[str] = _VALIDATOR.FORBIDDEN_PRIVATE_KEYS
PRODUCT_NAMESPACE: uuid.UUID = _VALIDATOR.PRODUCT_NAMESPACE

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCHEMA_DATA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
TAXONOMY_DATA: dict[str, Any] = load_taxonomy()
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _make_synthetic_request(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "taxonomy_revision": "1.1.0",
        "raw_class_input": "cpu",
        "manufacturer_ns": "synth.cpu.example-vendor",
        "model_code": "EXAMPLE-SYNTH-CPU-01",
        "revision_id": None,
        "spec_claims": [
            {"field": "logical_processors", "value": 8, "verification_state": "verified"}
        ],
        "seed_licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
            "provenance": {
                "source_id": "seed-synthetic-example-001",
                "source_type": "synthetic_seed",
                "rights_basis": "Decision 5A synthetic test seed",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        },
    }
    base.update(overrides)
    return base


def _assert_conforms_to_schema_v1(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate an accepted catalog record against schema.v1.json using stdlib only."""
    assert isinstance(record, dict)
    assert set(record.keys()) == set(schema["required"])
    assert record["contract_version"] == schema["properties"]["contract_version"]["const"]
    assert record["collection"] == schema["properties"]["collection"]["const"]
    assert record["taxonomy_revision"] in schema["properties"]["taxonomy_revision"]["enum"]
    assert isinstance(record["canonical_class_id"], str) and record["canonical_class_id"]
    assert isinstance(record["display_label"], str) and record["display_label"]
    assert record["entity_role"] in schema["properties"]["entity_role"]["enum"]
    assert record["classification_state"] in schema["properties"]["classification_state"]["enum"]
    assert isinstance(record["raw_class_input"], str)

    pr_schema = schema["properties"]["product_record"]
    pr = record["product_record"]
    assert isinstance(pr, dict)
    assert set(pr.keys()) == set(pr_schema["required"])
    parsed_uuid = uuid.UUID(pr["product_id"])
    assert str(parsed_uuid) == pr["product_id"]
    assert isinstance(pr["manufacturer_ns"], str) and pr["manufacturer_ns"]
    assert isinstance(pr["model_code"], str) and pr["model_code"]
    assert pr["revision_status"] in pr_schema["properties"]["revision_status"]["enum"]
    assert pr["revision_id"] is None or isinstance(pr["revision_id"], str)

    comp_schema = pr_schema["properties"]["constituent_components"]["items"]
    assert isinstance(pr["constituent_components"], list)
    for comp in pr["constituent_components"]:
        assert isinstance(comp, dict)
        assert set(comp.keys()) == set(comp_schema["required"])
        assert isinstance(comp["canonical_class_id"], str) and comp["canonical_class_id"]
        assert isinstance(comp["component_model_code"], str) and comp["component_model_code"]
        assert type(comp["quantity"]) is int and comp["quantity"] >= 1

    claim_schema = pr_schema["properties"]["spec_claims"]["items"]
    assert isinstance(pr["spec_claims"], list)
    for claim in pr["spec_claims"]:
        assert isinstance(claim, dict)
        assert set(claim.keys()) == set(claim_schema["required"])
        assert isinstance(claim["field"], str) and claim["field"]
        assert claim["verification_state"] in claim_schema["properties"]["verification_state"]["enum"]

    lic_schema = schema["properties"]["seed_licensing"]
    lic = record["seed_licensing"]
    assert isinstance(lic, dict)
    assert set(lic.keys()) == set(lic_schema["required"])
    assert lic["license_state"] in lic_schema["properties"]["license_state"]["enum"]
    assert lic["rights_cleared"] is lic_schema["properties"]["rights_cleared"]["const"]
    assert (
        lic["source_bytes_published"]
        is lic_schema["properties"]["source_bytes_published"]["const"]
    )

    prov_schema = lic_schema["properties"]["provenance"]
    prov = lic["provenance"]
    assert isinstance(prov, dict)
    assert set(prov.keys()) == set(prov_schema["required"])
    for key in ("source_id", "source_type", "rights_basis"):
        assert isinstance(prov[key], str) and prov[key]
    dt.datetime.fromisoformat(prov["recorded_at"].replace("Z", "+00:00"))


def test_fixture_metadata_digest_docs_and_offline_hygiene() -> None:
    """Verify fixture metadata, digest stability, docs alignment, and offline/secret hygiene."""
    for path in (
        VALIDATOR_PATH,
        SCHEMA_PATH,
        TAXONOMY_PATH,
        PARENT_TEST_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        PROMPT_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    digest_before = _fixture_digest()
    assert re.fullmatch(r"[0-9a-f]{64}", digest_before)

    assert FIXTURE_DATA["fixture_id"] == "uad.hardware-taxonomy.v1"
    assert FIXTURE_DATA["schema_version"] == "1.0.0"
    assert FIXTURE_DATA["collection"] == "hardware_catalog"
    assert FIXTURE_DATA["synthetic_only"] is True

    case_ids = tuple(case["case_id"] for case in CASES)
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert case_ids == EXPECTED_CASE_IDS

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "hardware-taxonomy.json" in prompt_text
    assert "hardware-taxonomy.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from planning spec"

    # Verify offline stdlib-only imports and absence of secret-like material.
    for py_path in (VALIDATOR_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden import in {py_path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )

    for text_path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        TAXONOMY_PATH,
        VALIDATOR_PATH,
        DOC_PATH,
        PROMPT_PATH,
        Path(__file__),
    ):
        content = text_path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(content), f"secret-like match in {text_path}: {pattern.pattern}"

    assert _fixture_digest() == digest_before


def test_schema_and_taxonomy_revisions_are_consistent() -> None:
    """Verify schema.v1.json and taxonomy.v1.json invariants across revisions 1.0.0 and 1.1.0."""
    assert SCHEMA_DATA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA_DATA["additionalProperties"] is False
    assert SCHEMA_DATA["properties"]["collection"]["const"] == COLLECTION
    assert SCHEMA_DATA["properties"]["contract_version"]["const"] == CONTRACT_VERSION

    assert set(TAXONOMY_DATA["revisions"].keys()) == {"1.0.0", "1.1.0"}
    rules = TAXONOMY_DATA["decision_5a_seed_rules"]
    assert rules["forbid_raw_source_bytes"] is True
    assert rules["allow_unresolved_revision"] is True
    assert rules["allow_unverified_specs_marked_explicit"] is True

    rev_100 = {c["canonical_class_id"]: c for c in TAXONOMY_DATA["revisions"]["1.0.0"]["classes"]}
    rev_110 = {c["canonical_class_id"]: c for c in TAXONOMY_DATA["revisions"]["1.1.0"]["classes"]}
    assert set(rev_100.keys()).issubset(set(rev_110.keys()))
    assert set(rev_110.keys()) - set(rev_100.keys()) == {"ext.synth_vendor.npu_card"}
    assert rev_110["ext.synth_vendor.npu_card"]["is_extension"] is True

    # Core classes keep identical canonical_class_id and entity_role even when labels evolve.
    for class_id, entry_100 in rev_100.items():
        assert rev_110[class_id]["entity_role"] == entry_100["entity_role"]


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_planned_fixture_case_replay(case_id: str) -> None:
    """Replay every planned ST01 fixture case and verify exact expected outcome or refusal."""
    case = CASES_BY_ID[case_id]
    expected = case["expected"]
    raw_input = copy.deepcopy(case["input"])
    snapshot = copy.deepcopy(raw_input)

    result = classify_hardware_item(raw_input)
    assert raw_input == snapshot, f"{case_id}: classify_hardware_item mutated input"
    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "accepted":
        assert result["collection"] == "hardware_catalog", case_id
        record = result["record"]
        _assert_conforms_to_schema_v1(record, SCHEMA_DATA)

        assert record["taxonomy_revision"] == expected["taxonomy_revision"], case_id
        assert record["canonical_class_id"] == expected["canonical_class_id"], case_id
        assert record["entity_role"] == expected["entity_role"], case_id
        assert record["classification_state"] == expected["classification_state"], case_id
        assert record["raw_class_input"] == case["input"]["raw_class_input"], case_id

        expected_product_id = str(
            uuid.uuid5(
                PRODUCT_NAMESPACE,
                f"{case['input']['manufacturer_ns']}|{case['input']['model_code']}",
            )
        )
        pr = record["product_record"]
        assert pr["product_id"] == expected_product_id, case_id
        assert pr["manufacturer_ns"] == case["input"]["manufacturer_ns"], case_id
        assert pr["model_code"] == case["input"]["model_code"], case_id
        assert pr["spec_claims"] == case["input"].get("spec_claims", []), case_id

        lic = record["seed_licensing"]
        assert lic["license_state"] == case["input"]["seed_licensing"]["license_state"], case_id
        assert lic["rights_cleared"] is True, case_id
        assert lic["source_bytes_published"] is False, case_id
        assert lic["provenance"] == case["input"]["seed_licensing"]["provenance"], case_id

        if "display_label" in expected:
            assert record["display_label"] == expected["display_label"], case_id
        if "revision_status" in expected:
            assert pr["revision_status"] == expected["revision_status"], case_id
        if "revision_id" in expected:
            assert pr["revision_id"] == expected["revision_id"], case_id
        if "constituent_count" in expected:
            assert len(pr["constituent_components"]) == expected["constituent_count"], case_id
        if "raw_class_input" in expected:
            assert record["raw_class_input"] == expected["raw_class_input"], case_id
        if "same_class_id_as_case" in expected:
            ref_case = CASES_BY_ID[expected["same_class_id_as_case"]]
            ref_res = classify_hardware_item(copy.deepcopy(ref_case["input"]))
            assert record["canonical_class_id"] == ref_res["record"]["canonical_class_id"]
    else:
        assert "record" not in result, case_id
        if case_id == "HWT-009-PHYSICAL-SERIAL-REFUSED":
            assert result["forbidden_fields"] == ["serial_number"]
        elif case_id == "HWT-010-TENANT-AND-DEVICE-UUID-REFUSED":
            assert result["forbidden_fields"] == ["device_id", "tenant_id"]

    # Deterministic repeat replay returns identical output.
    assert classify_hardware_item(copy.deepcopy(case["input"])) == result


def test_full_fixture_replay_retains_digest_and_states() -> None:
    """Replay the full fixture twice and verify digest, case ordering, and pass/refusal states."""
    digest_before = _fixture_digest()
    runs: list[list[tuple[str, str, str]]] = []
    for _ in range(2):
        summary: list[tuple[str, str, str]] = []
        for case in CASES:
            res = classify_hardware_item(copy.deepcopy(case["input"]))
            assert res["disposition"] == case["expected"]["disposition"]
            assert res["reason"] == case["expected"]["reason"]
            summary.append((case["case_id"], res["disposition"], res["reason"]))
        runs.append(summary)

    assert runs[0] == runs[1]
    assert [row[0] for row in runs[0]] == list(EXPECTED_CASE_IDS)
    assert [row[1] for row in runs[0]] == [
        "accepted",
        "accepted",
        "accepted",
        "accepted",
        "accepted",
        "accepted",
        "accepted",
        "refused",
        "refused",
        "refused",
    ]
    assert _fixture_digest() == digest_before


def test_canonical_class_ids_stable_across_label_changes_and_aliases() -> None:
    """Verify canonical class IDs survive label updates and normalize alias whitespace/case."""
    expected_classes = (
        ("cpu", "hw.class.compute.cpu", "Central Processing Unit (CPU)", "Processor / CPU"),
        (
            "accelerator",
            "hw.class.compute.gpu",
            "Graphics / Compute Accelerator (GPU)",
            "Compute Accelerator / GPU",
        ),
        ("dram", "hw.class.memory.dram", "System Memory (DRAM)", "Volatile Memory / DRAM"),
        ("nvme", "hw.class.storage.nvme", "NVMe Solid-State Storage", "NVMe Block Storage"),
    )
    for alias, canonical_id, label_100, label_110 in expected_classes:
        r100 = classify_hardware_item(
            _make_synthetic_request(taxonomy_revision="1.0.0", raw_class_input=alias)
        )
        r110 = classify_hardware_item(
            _make_synthetic_request(taxonomy_revision="1.1.0", raw_class_input=f"  {alias.upper()}  ")
        )
        r_canonical = classify_hardware_item(
            _make_synthetic_request(taxonomy_revision="1.1.0", raw_class_input=canonical_id)
        )
        assert r100["record"]["canonical_class_id"] == canonical_id
        assert r110["record"]["canonical_class_id"] == canonical_id
        assert r_canonical["record"]["canonical_class_id"] == canonical_id
        assert r100["record"]["display_label"] == label_100
        assert r110["record"]["display_label"] == label_110
        assert r100["record"]["product_record"]["product_id"] == r110["record"]["product_record"]["product_id"]


def test_unknown_and_extension_revision_determinism_edges() -> None:
    """Verify unknown/blank labels stay unclassified and extensions depend strictly on revision."""
    for raw in ("", "   ", "hw.class.unknown", "unseen_synthetic_coprocessor"):
        res = classify_hardware_item(_make_synthetic_request(raw_class_input=raw))
        assert res["disposition"] == "accepted"
        rec = res["record"]
        assert rec["canonical_class_id"] == "hw.class.unknown"
        assert rec["entity_role"] == "unclassified"
        assert rec["classification_state"] == "unclassified"
        assert rec["raw_class_input"] == raw

    # Extension canonical ID behaves identically to its alias across revisions 1.0.0 vs 1.1.0.
    ext_100 = classify_hardware_item(
        _make_synthetic_request(
            taxonomy_revision="1.0.0", raw_class_input="ext.synth_vendor.npu_card"
        )
    )
    ext_110 = classify_hardware_item(
        _make_synthetic_request(
            taxonomy_revision="1.1.0", raw_class_input="ext.synth_vendor.npu_card"
        )
    )
    assert ext_100["record"]["canonical_class_id"] == "hw.class.unknown"
    assert ext_100["record"]["classification_state"] == "unclassified"
    assert ext_110["record"]["canonical_class_id"] == "ext.synth_vendor.npu_card"
    assert ext_110["record"]["classification_state"] == "extension"
    assert ext_110["record"]["entity_role"] == "constituent_component"


def test_composite_appliance_constituents_and_hierarchy_refusals() -> None:
    """Verify chassis/device vs constituent_component boundaries and unknown constituents."""
    composite = classify_hardware_item(
        _make_synthetic_request(
            raw_class_input="composite_appliance",
            constituent_components=[
                {"raw_class_input": "cpu", "component_model_code": "EXAMPLE-CPU-1", "quantity": 2},
                {
                    "raw_class_input": "unknown_daughterboard_proto",
                    "component_model_code": "EXAMPLE-PROTO-1",
                    "quantity": 1,
                },
            ],
        )
    )
    assert composite["disposition"] == "accepted"
    assert composite["record"]["entity_role"] == "chassis_or_device"
    assert composite["record"]["product_record"]["constituent_components"] == [
        {
            "canonical_class_id": "hw.class.compute.cpu",
            "component_model_code": "EXAMPLE-CPU-1",
            "quantity": 2,
        },
        {
            "canonical_class_id": "hw.class.unknown",
            "component_model_code": "EXAMPLE-PROTO-1",
            "quantity": 1,
        },
    ]

    empty_composite = classify_hardware_item(
        _make_synthetic_request(raw_class_input="composite_appliance", constituent_components=[])
    )
    assert empty_composite == {
        "disposition": "refused",
        "reason": "composite_appliance_requires_constituents",
    }

    for constituent_alias in ("cpu", "gpu", "dram", "nvme", "synth_npu_card"):
        nested = classify_hardware_item(
            _make_synthetic_request(
                raw_class_input=constituent_alias,
                constituent_components=[
                    {"raw_class_input": "dram", "component_model_code": "EXAMPLE-DIMM", "quantity": 1}
                ],
            )
        )
        assert nested == {
            "disposition": "refused",
            "reason": "constituent_component_cannot_contain_subcomponents",
        }


def test_revision_and_spec_verification_state_boundaries() -> None:
    """Verify explicit unresolved revisions and explicit spec verification_state validation."""
    for blank_rev in (None, "", "   "):
        res = classify_hardware_item(_make_synthetic_request(revision_id=blank_rev))
        assert res["disposition"] == "accepted"
        assert res["record"]["product_record"]["revision_status"] == "unresolved"
        assert res["record"]["product_record"]["revision_id"] is None

    verified_rev = classify_hardware_item(_make_synthetic_request(revision_id="  rev-synth-a2  "))
    assert verified_rev["record"]["product_record"]["revision_status"] == "verified"
    assert verified_rev["record"]["product_record"]["revision_id"] == "rev-synth-a2"

    claims_res = classify_hardware_item(
        _make_synthetic_request(
            spec_claims=[
                {"field": "cores", "value": 8, "verification_state": "verified"},
                {"field": "boost_ghz", "value": 4.2},
                {"field": "stepping_note", "value": None, "verification_state": "unknown"},
            ]
        )
    )
    assert claims_res["disposition"] == "accepted"
    assert claims_res["record"]["product_record"]["spec_claims"] == [
        {"field": "cores", "value": 8, "verification_state": "verified"},
        {"field": "boost_ghz", "value": 4.2, "verification_state": "unverified"},
        {"field": "stepping_note", "value": None, "verification_state": "unknown"},
    ]

    bad_claim = classify_hardware_item(
        _make_synthetic_request(
            spec_claims=[{"field": "cores", "value": 8, "verification_state": "guessed"}]
        )
    )
    assert bad_claim == {
        "disposition": "refused",
        "reason": "invalid_spec_verification_state",
    }


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_PRIVATE_KEYS))
def test_all_forbidden_unit_and_tenant_keys_refused_top_level_and_nested(
    forbidden_key: str,
) -> None:
    """Verify every forbidden unit/tenant key is refused at top level and in nested payloads."""
    top_req = _make_synthetic_request(**{forbidden_key: "synthetic-placeholder-forbidden-val"})
    top_res = classify_hardware_item(top_req)
    assert top_res == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": [forbidden_key],
    }

    nested_req = _make_synthetic_request(
        spec_claims=[
            {
                "field": "nested_test",
                "value": [{"inner": {forbidden_key: "synthetic-nested-test-val"}}],
                "verification_state": "unverified",
            }
        ]
    )
    nested_res = classify_hardware_item(nested_req)
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": [forbidden_key],
    }

    # Explicit None for a forbidden key is not treated as a populated identifier.
    assert find_forbidden_keys({forbidden_key: None}) == []


def test_collection_decision_5a_and_identity_refusals() -> None:
    """Verify fail-closed refusals for wrong collection, Decision 5A licensing, revision, and identity."""
    for target in ("user_data", "software_catalog", ""):
        assert classify_hardware_item(_make_synthetic_request(target_collection=target)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    assert classify_hardware_item(_make_synthetic_request(raw_source_bytes="SYNTHETIC_BYTES")) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes_or_license",
    }
    assert classify_hardware_item(_make_synthetic_request(publish_source_bytes=True)) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes_or_license",
    }

    no_lic = _make_synthetic_request()
    del no_lic["seed_licensing"]
    assert classify_hardware_item(no_lic) == {
        "disposition": "refused",
        "reason": "missing_seed_licensing",
    }

    for bad_state in ("unapproved_proprietary", "unknown_license", "restricted_scrape"):
        bad_lic_req = _make_synthetic_request()
        bad_lic_req["seed_licensing"]["license_state"] = bad_state
        assert classify_hardware_item(bad_lic_req) == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }

    uncleared_req = _make_synthetic_request()
    uncleared_req["seed_licensing"]["rights_cleared"] = False
    assert classify_hardware_item(uncleared_req) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes_or_license",
    }

    for missing_prov_key in ("source_id", "source_type", "rights_basis", "recorded_at"):
        bad_prov_req = _make_synthetic_request()
        bad_prov_req["seed_licensing"]["provenance"][missing_prov_key] = "  "
        assert classify_hardware_item(bad_prov_req) == {
            "disposition": "refused",
            "reason": "incomplete_licensing_provenance",
        }

    for bad_rev in ("0.9.0", "2.0.0", None, ""):
        assert classify_hardware_item(_make_synthetic_request(taxonomy_revision=bad_rev)) == {
            "disposition": "refused",
            "reason": "unknown_taxonomy_revision",
        }

    for bad_identity in ({"manufacturer_ns": "   "}, {"model_code": ""}):
        assert classify_hardware_item(_make_synthetic_request(**bad_identity)) == {
            "disposition": "refused",
            "reason": "missing_product_identity_fields",
        }
