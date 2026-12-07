"""Offline contract tests for UAD-E12-WP10-T01-ST01 (#921).

Exercises synthetic software-matching fixtures and negative controls at
tests/fixtures/uad/e12/matching/software/ against the parent T01 matcher
(services/ingest/matching/software/matching_software.py) using Python 3.12+
standard library only and zero network or live state.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "matching" / "software"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
MATCHER_PATH = ROOT / "services" / "ingest" / "matching" / "software" / "matching_software.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-10-matching-software.md"


def _load_matcher_module():
    module_name = "e12_wp10_st01_matching_software"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, MATCHER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


matching_software = _load_matcher_module()

CASES_DATA = matching_software.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]
REFUSAL_CONTROLS = CONTROLS_DATA["refusal_controls"]
CATALOG_BOUNDARY_CONTROLS = CONTROLS_DATA["catalog_boundary_controls"]


def _build_matcher():
    return matching_software.build_from_fixture(CASES_DATA)


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 921
    assert CONTROLS_DATA["issue"] == 921
    assert CASES_DATA["parent_issue"] == 902
    assert CONTROLS_DATA["parent_issue"] == 902
    assert CASES_DATA["work_item"] == "UAD-E12-WP10-T01-ST01"
    assert CONTROLS_DATA["work_item"] == "UAD-E12-WP10-T01-ST01"

    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert all(c.get("synthetic") is True for c in REFUSAL_CONTROLS)
    assert all(c.get("synthetic") is True for c in CATALOG_BOUNDARY_CONTROLS)
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)
    assert len({c["control_id"] for c in REFUSAL_CONTROLS}) == len(REFUSAL_CONTROLS)
    assert len({c["control_id"] for c in CATALOG_BOUNDARY_CONTROLS}) == len(CATALOG_BOUNDARY_CONTROLS)

    required_categories = {
        "ecosystem_distinction",
        "same_publisher_multi_ecosystem",
        "publisher_separation",
        "alias_resolution",
        "alias_conflict",
        "build_metadata_enrichment",
        "version_enrichment",
        "exact_product_id",
        "unknown_product",
    }
    assert required_categories <= {c["category"] for c in CASES}


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_software_matching_cases(case: dict) -> None:
    matcher = _build_matcher()
    before = copy.deepcopy(case["observation"])
    result = matcher.match(case["observation"])
    expected = case["expected"]

    assert result["tenant_id"] == before["tenant_id"]
    assert result["device_id"] == before["device_id"]
    assert result["observation_id"] == before["observation_id"]
    assert result["unit_identifiers"] == (before.get("unit") or {})

    assert result["product_id"] == expected["product_id"], case["case_id"]
    assert result["version_id"] == expected["version_id"], case["case_id"]
    assert result["build_id"] == expected["build_id"], case["case_id"]
    assert result["candidate_builds"] == expected["candidate_builds"], case["case_id"]
    assert result["candidate_products"] == expected["candidate_products"], case["case_id"]
    assert result["conflict"] is expected["conflict"], case["case_id"]
    assert result["license_state"] == expected["license_state"], case["case_id"]
    assert result["quality_state"] == expected["quality_state"], case["case_id"]

    assert result["match"]["method"] == expected["match_method"], case["case_id"]
    assert result["match"]["version_method"] == expected["version_method"], case["case_id"]
    assert result["match"]["version_outcome"] == expected["version_outcome"], case["case_id"]
    assert result["match"]["ingest_algorithm_revision"] == matching_software.INGEST_ALGORITHM_REVISION
    assert result["match"]["catalog_algorithm_revision"] == matching_software.CONTRACT_VERSION

    assert case["observation"] == before
    assert all(matching_software.find_forbidden_keys(q) == [] for q in matcher.queries)


def test_flatpak_debian_windows_identical_titles_stay_distinct() -> None:
    matcher = _build_matcher()
    studio_ids = {
        case["case_id"]: matcher.match(case["observation"])
        for case in CASES
        if case["case_id"] in ("ST01-STUDIO-FLATPAK", "ST01-STUDIO-DEBIAN", "ST01-STUDIO-WINDOWS")
    }
    assert [
        studio_ids["ST01-STUDIO-FLATPAK"]["product_id"],
        studio_ids["ST01-STUDIO-DEBIAN"]["product_id"],
        studio_ids["ST01-STUDIO-WINDOWS"]["product_id"],
    ] == [
        "prod-synthetic-studio-flatpak",
        "prod-synthetic-studio-deb",
        "prod-synthetic-studio-msi",
    ]
    assert len({r["product_id"] for r in studio_ids.values()}) == 3
    assert len({r["version_id"] for r in studio_ids.values()}) == 3
    assert studio_ids["ST01-STUDIO-WINDOWS"]["license_state"] == "unconfirmed"

    shared_pub_flatpak = matcher.match(
        next(c["observation"] for c in CASES if c["case_id"] == "ST01-SAME-PUBLISHER-DIFF-ECOSYSTEM-FLATPAK")
    )
    shared_pub_deb = matcher.match(
        next(c["observation"] for c in CASES if c["case_id"] == "ST01-SAME-PUBLISHER-DIFF-ECOSYSTEM-DEB")
    )
    assert shared_pub_flatpak["product_id"] != shared_pub_deb["product_id"]
    assert shared_pub_flatpak["license_state"] == "confirmed"
    assert shared_pub_deb["license_state"] == "unconfirmed"


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls(control: dict) -> None:
    matcher = _build_matcher()
    before = copy.deepcopy(control["observation"])
    result = matcher.match(control["observation"])
    expected = control["expected"]

    assert result["product_id"] == expected["product_id"], control["control_id"]
    assert result["version_id"] == expected["version_id"], control["control_id"]
    assert result["conflict"] is expected["conflict"], control["control_id"]

    if "build_id" in expected:
        assert result["build_id"] == expected["build_id"], control["control_id"]
    if "candidate_builds" in expected:
        assert result["candidate_builds"] == expected["candidate_builds"], control["control_id"]
    if "candidate_products" in expected:
        assert result["candidate_products"] == expected["candidate_products"], control["control_id"]
    if "quality_state" in expected:
        assert result["quality_state"] == expected["quality_state"], control["control_id"]
    if "license_state" in expected:
        assert result["license_state"] == expected["license_state"], control["control_id"]
    if "version_outcome" in expected:
        assert result["match"]["version_outcome"] == expected["version_outcome"], control["control_id"]
    if "version_method" in expected:
        assert result["match"]["version_method"] == expected["version_method"], control["control_id"]
    if expected.get("must_not_auto_link"):
        assert result["product_id"] is None, control["control_id"]
    if expected.get("must_preserve_unconfirmed_license"):
        assert result["license_state"] == "unconfirmed", control["control_id"]

    for forbidden_key in expected.get("forbidden_query_keys", []):
        assert all(forbidden_key not in q for q in matcher.queries), control["control_id"]
    assert all(matching_software.find_forbidden_keys(q) == [] for q in matcher.queries)

    if "expected_unit_identifiers" in expected:
        assert result["unit_identifiers"] == expected["expected_unit_identifiers"]

    assert control["observation"] == before


@pytest.mark.parametrize(
    "control",
    REFUSAL_CONTROLS,
    ids=[c["control_id"] for c in REFUSAL_CONTROLS],
)
def test_refusal_controls(control: dict) -> None:
    matcher = _build_matcher()
    before = copy.deepcopy(control["observation"])
    with pytest.raises(matching_software.ObservationRefused) as exc_info:
        matcher.match(control["observation"])
    assert control["expected_error_substring"] in str(exc_info.value)
    assert control["observation"] == before


@pytest.mark.parametrize(
    "control",
    CATALOG_BOUNDARY_CONTROLS,
    ids=[c["control_id"] for c in CATALOG_BOUNDARY_CONTROLS],
)
def test_catalog_boundary_controls(control: dict) -> None:
    matcher = _build_matcher()
    before = copy.deepcopy(control["operation"])
    registry = getattr(matcher, control["target_registry"])
    res = registry.apply(control["operation"])
    assert res["disposition"] == control["expected"]["disposition"]
    assert res["reason"] == control["expected"]["reason"]
    assert control["operation"] == before


def test_mutation_negative_controls_detect_regressions() -> None:
    matcher = _build_matcher()
    studio_flatpak = copy.deepcopy(
        next(c["observation"] for c in CASES if c["case_id"] == "ST01-STUDIO-FLATPAK")
    )
    studio_deb = copy.deepcopy(
        next(c["observation"] for c in CASES if c["case_id"] == "ST01-STUDIO-DEBIAN")
    )

    # Removing publisher_id + ecosystem from shared title must trigger conflict instead of auto-link.
    unqualified = copy.deepcopy(studio_flatpak)
    unqualified["product"].pop("publisher_id")
    unqualified["product"].pop("ecosystem")
    unqualified_res = matcher.match(unqualified)
    assert unqualified_res["product_id"] is None
    assert unqualified_res["conflict"] is True
    assert unqualified_res["quality_state"] == "partial"

    # Removing epoch_omission evidence from partial deb version must fall back to variant_unspecified.
    epoch_case = copy.deepcopy(
        next(c["observation"] for c in CASES if c["case_id"] == "ST01-DEBIAN-EPOCH-OMISSION-ENRICHED")
    )
    epoch_case["product"]["evidence"] = []
    epoch_res = matcher.match(epoch_case)
    assert epoch_res["product_id"] == "prod-synthetic-studio-deb"
    assert epoch_res["version_id"] is None
    assert epoch_res["match"]["version_outcome"] == "variant_unspecified"

    # Removing observed_at from valid Debian record must raise ObservationRefused.
    missing_ts = copy.deepcopy(studio_deb)
    missing_ts.pop("observed_at")
    with pytest.raises(matching_software.ObservationRefused):
        matcher.match(missing_ts)
