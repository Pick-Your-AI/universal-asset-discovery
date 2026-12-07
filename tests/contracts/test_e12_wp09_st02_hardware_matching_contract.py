"""Offline contract verification suite for UAD-E12-WP09-T01-ST02 (#920).

Verifies the Hardware matching contract (``docs/architecture/contracts/e12-09-matching-hardware.md``)
by executing all positive cases, boundary controls, and rule-removal mutation controls from the
sibling ST01 fixture suite (``tests/fixtures/uad/e12/matching/hardware/``) and parent T01 suite
(``services/ingest/matching/hardware/``) against ``HardwareIngestMatcher``.

Package-specific invariant verified:
  Unit identifier stays tenant-side; ambiguous revisions remain separate and unmatched with reason.

Also verifies and records explicit unexercised capabilities so contract coverage gaps remain
transparent without mutating existing parent code or fixtures.

Python 3.12+ standard library only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

PARENT_DIR = ROOT / "services" / "ingest" / "matching" / "hardware"
MODULE_PATH = PARENT_DIR / "matching_hardware.py"
T01_FIXTURE_PATH = PARENT_DIR / "matching-hardware-fixtures.json"
ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "matching" / "hardware"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-09-matching-hardware.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP09-T01-ST02.md"


def _load_matching_module(
    name: str = "e12_wp09_st02_matching_hardware",
    *,
    source: str | None = None,
) -> Any:
    """Load matching_hardware.py via spec_from_file_location, registering sys.modules first."""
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


mh = _load_matching_module()

ST01_CASES_DATA = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
T01_FIXTURE_DATA = mh.load_fixture(T01_FIXTURE_PATH)

ST01_CASES = ST01_CASES_DATA["cases"]
ST01_CASES_BY_ID = {c["case_id"]: c for c in ST01_CASES}
ST01_BOUNDARY_CONTROLS = ST01_CONTROLS_DATA["boundary_controls"]
ST01_BOUNDARY_BY_ID = {c["control_id"]: c for c in ST01_BOUNDARY_CONTROLS}
ST01_MUTATION_CONTROLS = ST01_CONTROLS_DATA["mutation_controls"]
T01_CASES = T01_FIXTURE_DATA["cases"]
T01_REFUSALS = T01_FIXTURE_DATA["refusals"]

EXERCISED_UNMATCHED_REASONS = frozenset({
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
})

# Capabilities explicitly documented in the parent T01 contract / module that are NOT
# exercised end-to-end by the ST01 fixture files (verified below to stay accurate).
UNEXERCISED_CAPABILITIES: dict[str, str] = {
    "catalog_refused_reason_in_st01_fixtures": (
        "Reason 'catalog_refused' is unreachable while QUERY_FIELDS allowlist is intact; "
        "absent from ST01 cases.json/negative-controls.json and exercised here only via a synthetic stub."
    ),
    "pci_subsystem_identifier_disambiguation": (
        "QUERY_FIELDS permits pci.subsystem_vendor and pci.subsystem_device, but 0 catalog "
        "models in ST01/T01 fixtures register PCI subsystem identifiers."
    ),
    "additional_smbios_placeholder_literals": (
        "ST01 exercises 'To Be Filled By O.E.M.' and missing SMBIOS product, leaving "
        "'not specified', 'default string', and empty-string product literals unexercised in ST01."
    ),
    "downstream_conflict_store_and_review_routing": (
        "Contract Section 8 open item: routing unresolved/conflicting records to E08-WP13 review "
        "or #903 conflict store (quality_state='conflicting') is not wired in matching_hardware.py."
    ),
    "live_postgres_user_data_and_catalog_tables": (
        "Contract Section 8 open item: #1014 user_data.observations writes and #1016 product/revision "
        "table reads are not database-bound; caller supplies in-memory revisions dict."
    ),
    "curated_non_whitespace_board_revision_normalization": (
        "Contract Section 8 open item: wider revision normalization (e.g. 'rev 1.0' -> '1.0') "
        "is intentionally excluded without curated evidence."
    ),
    "sub_4_char_unit_value_substring_scan": (
        "unit_values_in enforces len(u) >= 4 to prevent short-token false positives; "
        "unit strings shorter than 4 chars are intentionally not blocked by value scan."
    ),
}


def _extract_outcome(record: dict[str, Any]) -> dict[str, Any]:
    got: dict[str, Any] = {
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


def _run_case(fixture_data: dict[str, Any], observation: dict[str, Any], module: Any = mh) -> tuple[dict[str, Any], Any]:
    matcher = module.build_from_fixture(fixture_data)
    record = matcher.match(copy.deepcopy(observation))
    return record, matcher


def _assert_unit_isolation(observation: dict[str, Any], record: dict[str, Any], matcher: Any, case_label: str) -> None:
    """Verify unit identifiers remain tenant-side and never appear in catalog queries."""
    assert record["unit_identifiers"] == observation.get("unit", {}), case_label
    assert record["tenant_id"] == observation["tenant_id"], case_label
    assert record["device_id"] == observation["device_id"], case_label
    assert record["observation_id"] == observation["observation_id"], case_label

    sent_json = json.dumps(matcher.queries)
    assert "board_revision" not in sent_json, case_label
    for query in matcher.queries:
        assert mh.find_forbidden_keys(query) == [], (case_label, query)
        assert str(query.get("observation_id", "")).startswith("query-"), (case_label, query)
        assert set(query) <= {"observation_id", "pci", "usb", "smbios", "name", "now"}, (case_label, query)
        if "pci" in query:
            assert set(query["pci"]) <= set(mh.QUERY_FIELDS["pci"]), (case_label, query)
        if "usb" in query:
            assert set(query["usb"]) <= set(mh.QUERY_FIELDS["usb"]), (case_label, query)
        if "smbios" in query:
            assert set(query["smbios"]) <= set(mh.QUERY_FIELDS["smbios"]), (case_label, query)

    unit_values = {str(v) for v in observation.get("unit", {}).values() if v not in (None, "")}
    context_ids = {
        str(observation["tenant_id"]),
        str(observation["device_id"]),
        str(observation["observation_id"]),
    }
    for secret_val in unit_values | context_ids:
        if len(secret_val) >= 4:
            assert secret_val.casefold() not in sent_json.casefold(), (case_label, secret_val)


def _assert_observation_columns(record: dict[str, Any], product_ids: set[str], case_label: str) -> None:
    """Verify #1014 user_data.observations column constraints and revision-only catalog_id."""
    assert record["catalog_id"] not in product_ids, case_label
    assert record["quality_state"] in ("observed", "partial", "unknown"), case_label
    match_meta = record["match"]
    assert match_meta["catalog_algorithm_revision"] == mh.CATALOG_ALGORITHM_REVISION, case_label
    assert match_meta["ingest_algorithm_revision"] == mh.INGEST_ALGORITHM_REVISION, case_label
    assert match_meta["candidates"] == sorted(match_meta["candidates"]), case_label
    assert match_meta["candidate_products"] == sorted(match_meta["candidate_products"]), case_label

    if record["catalog_id"] is not None:
        uuid.UUID(record["catalog_id"])
        assert record["quality_state"] == "observed", case_label
        assert 0.0 <= record["match_confidence"] <= 1.0, case_label
        assert record["quality_reasons"] == [], case_label
        assert match_meta["unmatched_reason"] is None, case_label
        assert match_meta["candidates"] == [record["catalog_id"]], case_label
    else:
        assert record["match_confidence"] is None, case_label
        assert len(record["quality_reasons"]) == 1, case_label
        assert match_meta["unmatched_reason"] == record["quality_reasons"][0], case_label
        expected_state = "partial" if match_meta["candidates"] else "unknown"
        assert record["quality_state"] == expected_state, case_label


# --- 1. Contract metadata, layout, and work-item traceability ------------------------------------

def test_contract_deliverables_layout_and_synthetic_markers() -> None:
    assert MODULE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_DIR.is_dir()
    assert ST01_CASES_PATH.is_file()
    assert ST01_CONTROLS_PATH.is_file()
    assert ST01_README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()

    # Package-collision and test-layout invariants.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (PARENT_DIR / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    found_self = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert len(found_self) == 1, found_self

    assert mh.CONTRACT_VERSION == ST01_CASES_DATA["contract_version"] == "1.0.0"
    assert ST01_CASES_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert T01_FIXTURE_DATA["synthetic"] is True
    assert ST01_CASES_DATA["issue"] == 919 and ST01_CASES_DATA["parent_issue"] == 901
    assert ST01_CONTROLS_DATA["issue"] == 919 and ST01_CONTROLS_DATA["parent_issue"] == 901

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "Contract version: `1.0.0`" in contract_text
    assert "Unit identifiers stay tenant-side" in contract_text
    assert "Revisions stay separate" in contract_text
    assert "`tests/fixtures/uad/e12/matching/hardware/`" in contract_text
    assert "`tests/contracts/uad/e12/matching/hardware/`" in contract_text


# --- 2. Positive & unmatched contract execution across ST01 and T01 fixtures --------------------

@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_fixture_case_satisfies_contract(case: dict[str, Any]) -> None:
    obs_before = copy.deepcopy(case["observation"])
    record, matcher = _run_case(ST01_CASES_DATA, case["observation"])

    assert case["observation"] == obs_before
    assert _extract_outcome(record) == case["expected"], case["case_id"]

    product_ids = {r["product_id"] for r in ST01_CASES_DATA["revisions"]}
    _assert_unit_isolation(case["observation"], record, matcher, case["case_id"])
    _assert_observation_columns(record, product_ids, case["case_id"])


@pytest.mark.parametrize("case", T01_CASES, ids=[c["name"] for c in T01_CASES])
def test_parent_t01_fixture_case_parity(case: dict[str, Any]) -> None:
    obs_before = copy.deepcopy(case["observation"])
    record, matcher = _run_case(T01_FIXTURE_DATA, case["observation"])

    assert case["observation"] == obs_before
    assert _extract_outcome(record) == case["expected"], case["name"]

    product_ids = {r["product_id"] for r in T01_FIXTURE_DATA["revisions"]}
    _assert_unit_isolation(case["observation"], record, matcher, case["name"])
    _assert_observation_columns(record, product_ids, case["name"])


def test_parent_t01_refusals_and_read_only_catalog() -> None:
    matcher = mh.build_from_fixture(T01_FIXTURE_DATA)
    for refusal in T01_REFUSALS:
        with pytest.raises(mh.ObservationRefused):
            matcher.match(copy.deepcopy(refusal["observation"]))
    assert matcher.queries == []

    st01_matcher = mh.build_from_fixture(ST01_CASES_DATA)
    models_before = copy.deepcopy(st01_matcher.catalog.models)
    aliases_before = [a.to_dict() for a in st01_matcher.catalog.alias_store.records()]
    for case in ST01_CASES:
        st01_matcher.match(copy.deepcopy(case["observation"]))
    assert st01_matcher.catalog.models == models_before
    assert [a.to_dict() for a in st01_matcher.catalog.alias_store.records()] == aliases_before


# --- 3. Package-specific invariant verification -------------------------------------------------

def test_invariant_ambiguous_revisions_remain_separate_and_unmatched() -> None:
    """Ambiguous revisions share identifiers, never merge into a product, and always report a reason."""
    r400_candidates = [
        "b1000001-0000-4000-8000-000000000401",
        "b1000002-0000-4000-8000-000000000402",
        "b1000003-0000-4000-8000-000000000403",
    ]
    for case_id in ("ST01-HW-BOARD-REV-MISSING-AMBIGUOUS", "ST01-HW-BOARD-REV-PCI-ONLY-AMBIGUOUS"):
        record, _ = _run_case(ST01_CASES_DATA, ST01_CASES_BY_ID[case_id]["observation"])
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["quality_state"] == "partial"
        assert record["quality_reasons"] == ["ambiguous_revision"]
        assert record["match"]["candidates"] == r400_candidates
        assert record["match"]["candidate_products"] == ["uad-hw-prod:r400"]

    # Non-exact revision spellings ("rev 1.0", "1.00") must not be guessed.
    for case_id in ("ST01-HW-BOARD-REV-PREFIXED-NOT-GUESSED", "ST01-HW-BOARD-REV-TRAILING-ZERO-NOT-GUESSED"):
        record, _ = _run_case(ST01_CASES_DATA, ST01_CASES_BY_ID[case_id]["observation"])
        assert record["catalog_id"] is None
        assert record["quality_state"] == "partial"
        assert record["quality_reasons"] == ["board_revision_not_in_catalog"]
        assert record["match"]["candidates"] == r400_candidates

    # Duplicate cataloged revisions (S500 rev 1.0-a and 1.0-b) remain separate and unmatched.
    dup_record, _ = _run_case(
        ST01_CASES_DATA,
        ST01_CASES_BY_ID["ST01-HW-BOARD-REV-DUPLICATE-CATALOG-REVISIONS"]["observation"],
    )
    assert dup_record["catalog_id"] is None
    assert dup_record["quality_state"] == "partial"
    assert dup_record["quality_reasons"] == ["ambiguous_revision"]
    assert dup_record["match"]["candidates"] == [
        "b1000004-0000-4000-8000-000000000501",
        "b1000005-0000-4000-8000-000000000502",
    ]
    assert dup_record["match"]["candidate_products"] == ["uad-hw-prod:s500"]

    # Whitespace collapse resolves exact matching revision without modifying board_revision string semantics.
    ws_record, ws_matcher = _run_case(
        ST01_CASES_DATA,
        ST01_CASES_BY_ID["ST01-HW-BOARD-REV-WHITESPACE"]["observation"],
    )
    assert ws_record["catalog_id"] == "b1000002-0000-4000-8000-000000000402"
    assert ws_record["match"]["method"] == "identifier_exact+board_revision"
    assert ws_record["match_confidence"] == 1.0
    assert "board_revision" not in json.dumps(ws_matcher.queries)


def test_invariant_incomplete_vendor_and_family_aliases_never_resolve() -> None:
    """Manufacturer/family aliases and truncated/partial spellings never resolve to a model."""
    for case_id in ("ST01-HW-INCOMPLETE-VENDOR-ALIAS", "ST01-HW-INCOMPLETE-FAMILY-ALIAS"):
        record, _ = _run_case(ST01_CASES_DATA, ST01_CASES_BY_ID[case_id]["observation"])
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["quality_state"] == "unknown"
        assert record["quality_reasons"] == ["alias_not_specific_to_model"]
        assert record["match"]["candidates"] == []

    vendor_smbios, _ = _run_case(
        ST01_CASES_DATA,
        ST01_CASES_BY_ID["ST01-HW-INCOMPLETE-VENDOR-ALIAS-SMBIOS-ONLY"]["observation"],
    )
    assert vendor_smbios["quality_state"] == "unknown"
    assert vendor_smbios["quality_reasons"] == ["smbios_placeholder"]


# --- 4. Negative controls (ST01 boundary + ST01 mutation + extra ST02 edge controls) -----------

@pytest.mark.parametrize("control", ST01_BOUNDARY_CONTROLS, ids=[c["control_id"] for c in ST01_BOUNDARY_CONTROLS])
def test_st01_boundary_negative_controls(control: dict[str, Any]) -> None:
    expected = control["expected"]
    obs_before = copy.deepcopy(control["observation"])

    if expected["kind"] == "refusal":
        matcher = mh.build_from_fixture(ST01_CASES_DATA)
        with pytest.raises(mh.ObservationRefused) as exc_info:
            matcher.match(copy.deepcopy(control["observation"]))
        assert expected["missing_field"] in str(exc_info.value)
        assert matcher.queries == []
    else:
        assert expected["kind"] == "match_result"
        record, matcher = _run_case(ST01_CASES_DATA, control["observation"])
        assert len(matcher.queries) == expected["queries_sent"], control["control_id"]
        assert _extract_outcome(record) == {
            "catalog_id": expected["catalog_id"],
            "match_confidence": expected["match_confidence"],
            "quality_state": expected["quality_state"],
            "quality_reasons": expected["quality_reasons"],
            "candidates": expected["candidates"],
        }
        _assert_unit_isolation(control["observation"], record, matcher, control["control_id"])

    assert control["observation"] == obs_before


@pytest.mark.parametrize("control", ST01_MUTATION_CONTROLS, ids=[c["control_id"] for c in ST01_MUTATION_CONTROLS])
def test_st01_mutation_negative_controls(control: dict[str, Any]) -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    target = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(target) == 1, control["control_id"]

    mutant = _load_matching_module(
        name=f"e12_wp09_st02_mutant_{control['control_id'].lower().replace('-', '_')}",
        source=source.replace(target, replacement),
    )

    leak_field = control.get("leak_field")
    for case_id in control["affected_cases"]:
        if case_id in ST01_CASES_BY_ID:
            item = ST01_CASES_BY_ID[case_id]
            expected = item["expected"]
        else:
            item = ST01_BOUNDARY_BY_ID[case_id]
            expected = {
                "catalog_id": item["expected"]["catalog_id"],
                "match_confidence": item["expected"]["match_confidence"],
                "quality_state": item["expected"]["quality_state"],
                "quality_reasons": item["expected"]["quality_reasons"],
                "candidates": item["expected"]["candidates"],
            }
        record, matcher = _run_case(ST01_CASES_DATA, item["observation"], module=mutant)
        if leak_field is not None:
            assert leak_field in json.dumps(matcher.queries), control["control_id"]
        else:
            assert _extract_outcome(record) != expected, (control["control_id"], case_id)


def test_st02_additional_negative_controls() -> None:
    """Verify defense-in-depth guards not directly mutated in ST01 negative controls."""
    # 1. Stubbed catalog refusal maps cleanly to unmatched reason 'catalog_refused'.
    class _RefusingCatalog:
        models: dict[str, Any] = {}
        alias_store = None

        def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
            return {"disposition": "refused", "reason": "synthetic_refusal_test"}

    refusal_matcher = mh.HardwareIngestMatcher(_RefusingCatalog(), {})
    obs = copy.deepcopy(ST01_CASES_BY_ID["ST01-HW-SINGLE-MODEL-NO-CATALOG-REV"]["observation"])
    refused_rec = refusal_matcher.match(obs)
    assert refused_rec["catalog_id"] is None
    assert refused_rec["match_confidence"] is None
    assert refused_rec["quality_state"] == "unknown"
    assert refused_rec["quality_reasons"] == ["catalog_refused"]
    assert refused_rec["match"]["catalog_explanation"] == "synthetic_refusal_test"

    # 2. If QUERY_FIELDS were ever expanded to include a forbidden key, catalog_query() refuses.
    source = MODULE_PATH.read_text(encoding="utf-8")
    old_qf = '"smbios": ("manufacturer", "product")}'
    new_qf = '"smbios": ("manufacturer", "product", "serial_number")}'
    assert source.count(old_qf) == 1
    mutant = _load_matching_module(
        name="e12_wp09_st02_mutant_forbidden_allowlist",
        source=source.replace(old_qf, new_qf),
    )
    bad_obs = copy.deepcopy(ST01_CASES_BY_ID["ST01-HW-BOARD-REV-1-0"]["observation"])
    bad_obs["product"]["smbios"]["serial_number"] = "SYNTHETIC-LEAK-TEST"
    mutant_matcher = mutant.build_from_fixture(ST01_CASES_DATA)
    with pytest.raises(mutant.ObservationRefused, match="unit identifiers in catalog query"):
        mutant_matcher.match(bad_obs)

    # 3. board_revision-only smbios block stays stripped from query and does not emit smbios_placeholder.
    dup_obs = ST01_CASES_BY_ID["ST01-HW-BOARD-REV-DUPLICATE-CATALOG-REVISIONS"]["observation"]
    dup_rec, dup_matcher = _run_case(ST01_CASES_DATA, dup_obs)
    assert "smbios" not in dup_matcher.queries[0]
    assert dup_rec["quality_reasons"] == ["ambiguous_revision"]

    # 4. Unit values shorter than 4 chars do not cause false-positive substring blocks.
    short_unit_obs = copy.deepcopy(ST01_CASES_BY_ID["ST01-HW-BOARD-REV-1-0"]["observation"])
    short_unit_obs["unit"]["short_tag"] = "R40"
    short_rec, short_matcher = _run_case(ST01_CASES_DATA, short_unit_obs)
    assert short_rec["catalog_id"] == "b1000001-0000-4000-8000-000000000401"
    assert short_rec["unit_identifiers"]["short_tag"] == "R40"
    assert len(short_matcher.queries) == 1


# --- 5. Explicit exercised vs. unexercised capability accounting -------------------------------

def test_exercised_and_unexercised_capabilities_ledger_is_accurate() -> None:
    observed_reasons = {
        reason
        for case in ST01_CASES
        for reason in case["expected"]["quality_reasons"]
    } | {
        reason
        for control in ST01_BOUNDARY_CONTROLS
        if control["expected"]["kind"] == "match_result"
        for reason in control["expected"]["quality_reasons"]
    }
    assert observed_reasons == EXERCISED_UNMATCHED_REASONS
    assert "catalog_refused" not in observed_reasons

    # Verify PCI subsystem IDs really are absent from both ST01 and T01 catalog fixtures.
    for fixture in (ST01_CASES_DATA, T01_FIXTURE_DATA):
        for op in fixture["catalog_operations"]:
            if op["operation"] == "register_model":
                for ident in op["model"]["identifiers"]:
                    assert "subsystem_vendor" not in ident
                    assert "subsystem_device" not in ident

    # Verify SMBIOS placeholder literals outside "To Be Filled By O.E.M." and omitted product are absent in ST01.
    st01_smbios_products = {
        str((c["observation"].get("product") or {}).get("smbios", {}).get("product", "")).strip().lower()
        for c in ST01_CASES
        if isinstance((c["observation"].get("product") or {}).get("smbios"), dict)
        and "product" in c["observation"]["product"]["smbios"]
    }
    assert st01_smbios_products & {"not specified", "default string", ""} == set()

    # Verify all documented unexercised capabilities have non-empty rationale strings.
    assert len(UNEXERCISED_CAPABILITIES) == 7
    assert all(isinstance(v, str) and v.strip() for v in UNEXERCISED_CAPABILITIES.values())
