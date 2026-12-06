"""Offline tests for ingest hardware matching (#901). Synthetic data only.

Covers the testing requirement "Synthetic models differing only by board revision and
incomplete vendor alias" and the acceptance criterion: the unit identifier stays
tenant-side; ambiguous revisions remain separate and unmatched with a reason. Every case
in matching-hardware-fixtures.json has an explicit expected result and is run here
against the real #600 matcher.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "matching_hardware.py"


def load_module(source=None, name="matching_hardware_901"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE)
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


mh = load_module()
ROOT = mh.ROOT
FIXTURE = mh.load_fixture(HERE / "matching-hardware-fixtures.json")
CASES = {c["name"]: c for c in FIXTURE["cases"]}
UNIT_VALUES = {v for c in FIXTURE["cases"] for v in c["observation"].get("unit", {}).values()}


def outcome(record):
    got = {"catalog_id": record["catalog_id"], "match_confidence": record["match_confidence"],
           "quality_state": record["quality_state"], "quality_reasons": record["quality_reasons"]}
    if record["catalog_id"]:
        got["method"] = record["match"]["method"]
    else:
        got["candidates"] = record["match"]["candidates"]
    return got


def run(case, module=mh):
    matcher = module.build_from_fixture(FIXTURE)
    return matcher.match(copy.deepcopy(case["observation"])), matcher


# --- fixture rules (ST01) ------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    assert len(CASES) == len(FIXTURE["cases"])
    for case in FIXTURE["cases"]:
        expected = case["expected"]
        assert (expected["catalog_id"] is None) == (expected["match_confidence"] is None), case["name"]
        assert (expected["catalog_id"] is None) == bool(expected["quality_reasons"]), case["name"]
    assert {"board-revision-1-0-selects-r1", "no-board-revision-stays-ambiguous", "incomplete-vendor-alias"} <= set(CASES)


def test_fixture_unit_identifiers_are_synthetic():
    assert all(str(v).startswith(("SYNTHETIC-", "synthetic-", "02:00:00")) for v in UNIT_VALUES)


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_case(case):
    record, _ = run(case)
    assert outcome(record) == case["expected"]


# --- acceptance: unit identifiers stay tenant-side ------------------------------------------------------
def test_no_unit_identifier_reaches_the_catalog():
    for case in FIXTURE["cases"]:
        record, matcher = run(case)
        sent = json.dumps(matcher.queries)
        for value in UNIT_VALUES | {case["observation"]["tenant_id"], case["observation"]["device_id"],
                                     case["observation"]["observation_id"]}:
            assert value.casefold() not in sent.casefold(), (case["name"], value)
        assert all(mh.find_forbidden_keys(q) == [] for q in matcher.queries)
        assert "board_revision" not in sent                          # revision evidence is used ingest-side
        assert record["unit_identifiers"] == case["observation"].get("unit", {})   # kept on the tenant record


def test_the_catalog_is_only_read():
    matcher = mh.build_from_fixture(FIXTURE)
    models, aliases = copy.deepcopy(matcher.catalog.models), [a.to_dict() for a in matcher.catalog.alias_store.records()]
    for case in FIXTURE["cases"]:
        matcher.match(copy.deepcopy(case["observation"]))
    assert matcher.catalog.models == models
    assert [a.to_dict() for a in matcher.catalog.alias_store.records()] == aliases


def test_catalog_ids_fit_the_user_data_observations_columns():
    import uuid
    for case in FIXTURE["cases"]:
        record, _ = run(case)
        if record["catalog_id"]:
            uuid.UUID(record["catalog_id"])
            assert 0 <= record["match_confidence"] <= 1
        assert record["quality_state"] in ("observed", "partial", "unknown", "conflicting")   # #1014 CHECK
        assert record["catalog_id"] is not None or record["match_confidence"] is None          # #1014 CHECK


# --- acceptance: ambiguous revisions stay separate and unmatched with a reason ------------------------------
def test_ambiguous_revisions_are_never_merged_into_a_product():
    record, _ = run(CASES["no-board-revision-stays-ambiguous"])
    assert record["catalog_id"] is None and len(record["match"]["candidates"]) == 3
    assert record["match"]["candidate_products"] == ["uad-hw-prod:x200"]
    product_ids = {r["product_id"] for r in FIXTURE["revisions"]}
    for case in FIXTURE["cases"]:
        record, _ = run(case)
        assert record["catalog_id"] not in product_ids, case["name"]


def test_every_unmatched_record_has_exactly_one_reason():
    for case in FIXTURE["cases"]:
        record, _ = run(case)
        if record["catalog_id"] is None:
            assert len(record["quality_reasons"]) == 1 and record["match"]["unmatched_reason"] == record["quality_reasons"][0]


def test_observation_without_tenant_is_refused():
    matcher = mh.build_from_fixture(FIXTURE)
    for refusal in FIXTURE["refusals"]:
        with pytest.raises(mh.ObservationRefused):
            matcher.match(refusal["observation"])


# --- negative controls ---------------------------------------------------------------------------------
MUTATIONS = [
    ('            if board is None:\n                return self._record(observation, None, "ambiguous_revision", candidates, catalog_match)\n',
     '            if board is None:\n                return self._one(observation, candidates[0], board, "identifier_exact", catalog_match)\n',
     "no-board-revision-stays-ambiguous"),
    ('            chosen = [c for c in candidates if normalize_revision(self.revisions[c].board_revision) == board]\n',
     '            chosen = [c for c in candidates if normalize_revision(self.revisions[c].board_revision) == board.split()[-1]]\n',
     "board-revision-spelled-differently-not-guessed"),
    ('        if self.catalog.models[model_id]["revision_status"] != "confirmed":\n', '        if False:\n',
     "unconfirmed-revision-unmatched"),
    ('        if board is not None and catalog_board is not None and board != catalog_board:\n', '        if False:\n',
     "alias-to-one-revision-with-other-board-revision"),
    ('        if lookup.disposition == "resolved" and lookup.candidates[0].target_entity_type in ("manufacturer", "family"):\n',
     '        if False:\n', "incomplete-vendor-alias"),
    ('            if len(products) != 1:\n', '            if False:\n', "shared-identifier-across-products"),
    ('        if self.unit_values_in(query, observation):      # never sent\n', '        if False:\n',
     "unit-hostname-in-product-name"),
    ('        query["now"] = observation["observed_at"]\n', '        query["now"] = ""\n', "expired-alias"),
    ('        return all(a.isdisjoint(b) for i, a in enumerate(sets) for b in sets[i + 1:])\n', '        return False\n',
     "identifiers-disagree"),
    ('        if model_id not in self.revisions:\n            return self._record(observation, None, "revision_unknown", [model_id], catalog_match)\n',
     '', "revision-unknown-to-ingest"),
]


@pytest.mark.parametrize("old, new, case_name", MUTATIONS, ids=[m[2] for m in MUTATIONS])
def test_negative_control(old, new, case_name):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name=f"matching_hardware_901_mutant_{MUTATIONS.index((old, new, case_name))}")
    record, _ = run(CASES[case_name], module=mutant)
    assert outcome(record) != CASES[case_name]["expected"]


def test_unit_allowlist_negative_control():
    """Sending the whole product block (with an extra field) would leak it to the catalog."""
    source = MODULE.read_text()
    old = '                picked = {k: product[field][k] for k in keys if product[field].get(k) is not None}\n'
    assert source.count(old) == 1
    mutant = load_module(source.replace(old, '                picked = dict(product[field])\n'), name="matching_hardware_901_mutant_allowlist")
    record, matcher = run(CASES["board-revision-1-0-selects-r1"], module=mutant)
    assert "board_revision" in json.dumps(matcher.queries)


# --- contract and layout -------------------------------------------------------------------------------
def test_contract_names_every_case_and_the_path_mapping():
    contract = (ROOT / "docs/architecture/contracts/e12-09-matching-hardware.md").read_text()
    assert "`tests/fixtures/uad/e12/matching/hardware/`" in contract and "`tests/contracts/uad/e12/matching/hardware/`" in contract
    for name in CASES:
        assert f"`{name}`" in contract, name


def test_no_init_file_so_no_package_collision():
    assert not (HERE / "__init__.py").exists()      # would import as package "hardware", like services/api/catalog/hardware


def test_unique_basenames():
    for filename in ("matching_hardware.py", "test_ingest_matching_hardware.py", "matching-hardware-fixtures.json",
                     "e12-09-matching-hardware.md"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)
