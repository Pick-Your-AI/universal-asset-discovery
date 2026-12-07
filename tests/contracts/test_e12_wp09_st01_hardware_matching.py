"""Offline contract tests for UAD-E12-WP09-T01-ST01 (#919).

Exercises synthetic hardware matching fixtures and negative controls at
``tests/fixtures/uad/e12/matching/hardware/`` against the parent T01 module
(``services/ingest/matching/hardware/matching_hardware.py``) using Python 3.12+
standard library only, 100% offline, and synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "services" / "ingest" / "matching" / "hardware" / "matching_hardware.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "matching" / "hardware"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-09-matching-hardware.md"


def _load_module(name: str = "e12_wp09_st01_matching_hardware", *, source: str | None = None):
    """Load matching_hardware.py via spec_from_file_location with sys.modules registered first."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


mh = _load_module()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CASES_BY_ID = {c["case_id"]: c for c in CASES}
BOUNDARY_CONTROLS = CONTROLS_DATA["boundary_controls"]
BOUNDARY_BY_ID = {c["control_id"]: c for c in BOUNDARY_CONTROLS}
MUTATION_CONTROLS = CONTROLS_DATA["mutation_controls"]


def _extract_outcome(record: dict) -> dict:
    got = {
        "catalog_id": record["catalog_id"],
        "match_confidence": record["match_confidence"],
        "quality_state": record["quality_state"],
        "quality_reasons": record["quality_reasons"],
    }
    if record["catalog_id"] is not None:
        got["method"] = record["match"]["method"]
    else:
        got["candidates"] = record["match"]["candidates"]
    return got


def _build_and_run(observation: dict, module=mh) -> tuple[dict, object]:
    matcher = module.build_from_fixture(CASES_DATA)
    record = matcher.match(copy.deepcopy(observation))
    return record, matcher


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 919
    assert CONTROLS_DATA["issue"] == 919
    assert CASES_DATA["parent_issue"] == 901
    assert CONTROLS_DATA["parent_issue"] == 901

    assert len(CASES_BY_ID) == len(CASES)
    assert len(BOUNDARY_BY_ID) == len(BOUNDARY_CONTROLS)
    assert len({c["control_id"] for c in MUTATION_CONTROLS}) == len(MUTATION_CONTROLS)

    categories = {c["category"] for c in CASES}
    assert {
        "board_revision_disambiguation",
        "incomplete_vendor_alias",
        "alias_resolution",
        "contract_boundaries",
    } <= categories

    for case in CASES:
        assert case.get("synthetic") is True, case["case_id"]
        expected = case["expected"]
        assert (expected["catalog_id"] is None) == (expected["match_confidence"] is None), case["case_id"]
        assert (expected["catalog_id"] is None) == bool(expected["quality_reasons"]), case["case_id"]
        for unit_val in case["observation"].get("unit", {}).values():
            assert str(unit_val).startswith(("SYNTHETIC-", "synthetic-", "02:00:00")), (
                case["case_id"],
                unit_val,
            )

    for control in BOUNDARY_CONTROLS:
        assert control.get("synthetic") is True, control["control_id"]


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_hardware_matching_fixture_case(case: dict) -> None:
    obs_before = copy.deepcopy(case["observation"])
    record, matcher = _build_and_run(case["observation"])

    assert case["observation"] == obs_before
    assert _extract_outcome(record) == case["expected"], case["case_id"]

    # Tenant-side unit identifiers stay on the tenant record and never reach the catalog.
    sent_json = json.dumps(matcher.queries)
    unit_values = {str(v) for v in case["observation"].get("unit", {}).values()}
    id_values = {
        str(case["observation"]["tenant_id"]),
        str(case["observation"]["device_id"]),
        str(case["observation"]["observation_id"]),
    }
    for value in unit_values | id_values:
        assert value.casefold() not in sent_json.casefold(), (case["case_id"], value)
    assert "board_revision" not in sent_json
    assert all(mh.find_forbidden_keys(q) == [] for q in matcher.queries)
    assert record["unit_identifiers"] == case["observation"].get("unit", {})

    # #1014 column constraints and never-a-product-id guarantee.
    product_ids = {r["product_id"] for r in CASES_DATA["revisions"]}
    assert record["catalog_id"] not in product_ids
    assert record["quality_state"] in ("observed", "partial", "unknown", "conflicting")
    if record["catalog_id"] is not None:
        uuid.UUID(record["catalog_id"])
        assert 0.0 <= record["match_confidence"] <= 1.0
    else:
        assert record["match_confidence"] is None
        assert len(record["quality_reasons"]) == 1
        assert record["match"]["unmatched_reason"] == record["quality_reasons"][0]


def test_catalog_and_aliases_are_read_only_across_all_cases() -> None:
    matcher = mh.build_from_fixture(CASES_DATA)
    models_before = copy.deepcopy(matcher.catalog.models)
    aliases_before = [a.to_dict() for a in matcher.catalog.alias_store.records()]

    for case in CASES:
        matcher.match(copy.deepcopy(case["observation"]))

    assert matcher.catalog.models == models_before
    assert [a.to_dict() for a in matcher.catalog.alias_store.records()] == aliases_before


def test_ambiguous_revisions_remain_separate_candidates_not_product() -> None:
    for case_id in (
        "ST01-HW-BOARD-REV-MISSING-AMBIGUOUS",
        "ST01-HW-BOARD-REV-PCI-ONLY-AMBIGUOUS",
    ):
        record, _ = _build_and_run(CASES_BY_ID[case_id]["observation"])
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["quality_state"] == "partial"
        assert record["quality_reasons"] == ["ambiguous_revision"]
        assert len(record["match"]["candidates"]) == 3
        assert record["match"]["candidate_products"] == ["uad-hw-prod:r400"]


@pytest.mark.parametrize("control", BOUNDARY_CONTROLS, ids=[c["control_id"] for c in BOUNDARY_CONTROLS])
def test_boundary_negative_controls(control: dict) -> None:
    expected = control["expected"]
    obs_before = copy.deepcopy(control["observation"])

    if expected["kind"] == "refusal":
        matcher = mh.build_from_fixture(CASES_DATA)
        with pytest.raises(mh.ObservationRefused) as exc_info:
            matcher.match(copy.deepcopy(control["observation"]))
        assert expected["missing_field"] in str(exc_info.value)
        assert matcher.queries == []
    else:
        assert expected["kind"] == "match_result"
        record, matcher = _build_and_run(control["observation"])
        assert len(matcher.queries) == expected["queries_sent"], control["control_id"]
        assert _extract_outcome(record) == {
            "catalog_id": expected["catalog_id"],
            "match_confidence": expected["match_confidence"],
            "quality_state": expected["quality_state"],
            "quality_reasons": expected["quality_reasons"],
            "candidates": expected["candidates"],
        }

    assert control["observation"] == obs_before


@pytest.mark.parametrize("control", MUTATION_CONTROLS, ids=[c["control_id"] for c in MUTATION_CONTROLS])
def test_mutation_negative_controls_detect_rule_removal(control: dict) -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    target = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(target) == 1, control["control_id"]

    mutant = _load_module(
        name=f"e12_wp09_st01_mutant_{control['control_id'].lower().replace('-', '_')}",
        source=source.replace(target, replacement),
    )

    leak_field = control.get("leak_field")
    for case_id in control["affected_cases"]:
        if case_id in CASES_BY_ID:
            target_item = CASES_BY_ID[case_id]
            expected = target_item["expected"]
        else:
            target_item = BOUNDARY_BY_ID[case_id]
            expected = {
                "catalog_id": target_item["expected"]["catalog_id"],
                "match_confidence": target_item["expected"]["match_confidence"],
                "quality_state": target_item["expected"]["quality_state"],
                "quality_reasons": target_item["expected"]["quality_reasons"],
                "candidates": target_item["expected"]["candidates"],
            }
        record, matcher = _build_and_run(target_item["observation"], module=mutant)
        if leak_field is not None:
            assert leak_field in json.dumps(matcher.queries), control["control_id"]
        else:
            assert _extract_outcome(record) != expected, (control["control_id"], case_id)


def test_reason_coverage_across_contract_table() -> None:
    observed_reasons = {
        reason
        for case in CASES
        for reason in case["expected"]["quality_reasons"]
    } | {
        reason
        for control in BOUNDARY_CONTROLS
        if control["expected"]["kind"] == "match_result"
        for reason in control["expected"]["quality_reasons"]
    }
    expected_reasons = {
        "ambiguous_revision",
        "board_revision_not_in_catalog",
        "board_revision_mismatch",
        "revision_unconfirmed",
        "shared_identifier_across_products",
        "identifiers_disagree",
        "revision_unknown",
        "unit_identifier_in_product_field",
        "alias_collision",
        "name_only_needs_review",
        "alias_not_specific_to_model",
        "alias_expired",
        "smbios_placeholder",
        "no_candidate",
    }
    assert expected_reasons <= observed_reasons
