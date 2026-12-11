"""Tests for the UAD software End-of-Life Information v1 contract (#728).

Standard library only (plus pytest). Runs every named case in
tests/fixtures/uad/software-catalog/end-of-life-information.json (year-only dates,
an extended offering, a late correction, the same release with distinct support
contracts, unknown dates, disagreements, inferred claims, scope and refusals) and
adds rule checks and negative controls.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from end_of_life_information import EndOfLifeStore, date_interval, dates_agree  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "end-of-life-information.json"
SCHEMA_PATH = HERE / "end-of-life-information.schema.json"
SPEC_PATH = REPO_ROOT / "docs" / "planning" / "software-catalog" / "end-of-life-information.md"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = {case["case_id"]: case for case in FIXTURE["cases"]}


def _strip(op):
    return {k: v for k, v in op.items() if not k.startswith("expect")}


def _compare(result, expect):
    """Compare the fields the fixture states; resolution claims compare by id."""
    got = {"disposition": result["disposition"], "reason": result["reason"]}
    if "forbidden_fields" in expect:
        got["forbidden_fields"] = result.get("forbidden_fields")
    if "resolution" in expect:
        r = result["record"]["resolution"]
        got["resolution"] = {"status": r["status"], "date": r["date"], "claims": [c["claim_id"] for c in r["claims"]],
                             "disagreements": r["disagreements"], "inferred": [c["claim_id"] for c in r["inferred"]],
                             "general_claims": [c["claim_id"] for c in r["general_claims"]]}
        if "decided_by" in r:
            got["resolution"]["decided_by"] = r["decided_by"]
    return got


def run_case(case, store_class=EndOfLifeStore):
    store = store_class()
    outcomes = []
    for op in case["operations"]:
        result = store.apply(_strip(op))
        outcomes.append((op, result))
    return store, outcomes


def test_fixture_is_synthetic_and_every_operation_has_an_expected_result() -> None:
    assert FIXTURE["synthetic"] is True and FIXTURE["collection"] == "software_catalog"
    assert FIXTURE["contract_version"] == "1.0.0"
    for case in FIXTURE["cases"]:
        for op in case["operations"]:
            assert op["expect"]["disposition"] in ("accepted", "refused"), case["case_id"]
    assert {"year_only_date_stays_a_year", "extended_offering_is_not_standard_support", "late_correction_keeps_history",
            "same_release_distinct_support_contracts"} <= set(CASES)


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["case_id"])
def test_case(case) -> None:
    store, outcomes = run_case(case)
    for index, (op, result) in enumerate(outcomes):
        assert _compare(result, op["expect"]) == op["expect"], f"{case['case_id']} op[{index}]"
    for claim_id, chain in case.get("expect_history", {}).items():
        assert store.history(claim_id) == chain


# --- rules ------------------------------------------------------------------------------------------
def test_year_only_is_the_whole_year_never_a_day() -> None:
    start, end = date_interval("2027", "year")
    assert (start.isoformat(), end.isoformat()) == ("2027-01-01T00:00:00", "2028-01-01T00:00:00")
    assert dates_agree({"value": "2027", "granularity": "year"}, {"value": "2027-12-31", "granularity": "day"})
    assert not dates_agree({"value": "2027", "granularity": "year"}, {"value": "2028-01-01", "granularity": "day"})


def test_two_instants_compare_in_utc() -> None:
    assert dates_agree({"value": "2026-05-01T06:59:59Z", "granularity": "instant"},
                       {"value": "2026-04-30T23:59:59-07:00", "granularity": "instant"})


def test_correction_keeps_the_original_record_unchanged_except_for_its_successor() -> None:
    store, _ = run_case(CASES["late_correction_keeps_history"])
    original = store.claims["eol-first"]
    assert original["date"] == {"value": "2026-03-31", "granularity": "day", "timezone": None}
    assert original["superseded_by"] == "eol-corrected" and store.claims["eol-corrected"]["corrects"] == "eol-first"


def test_late_correction_is_recorded_after_both_dates() -> None:
    store, _ = run_case(CASES["late_correction_keeps_history"])
    corrected = store.claims["eol-corrected"]
    assert corrected["recorded_at"][:10] > "2026-04-30" and corrected["recorded_at"][:10] > "2026-03-31"


def _claim_ops(first_recorded_at, correction_recorded_at):
    """The first claim and its correction from late_correction_keeps_history, re-timed."""
    ops = [_strip(op) for op in CASES["late_correction_keeps_history"]["operations"]]
    contract = next(op for op in ops if op["operation"] == "register_contract")
    first = copy.deepcopy(next(op for op in ops if op["operation"] == "register_claim"))
    correction = copy.deepcopy(next(op for op in ops if op["operation"] == "correct_claim"))
    first["claim"]["recorded_at"] = first_recorded_at
    correction["claim"]["recorded_at"] = correction_recorded_at
    return contract, first, correction


@pytest.mark.parametrize("first_at, correction_at, reason", [
    ("2026-06-01T00:00:00Z", "2026-06-01T00:00:00.5Z", "ok"),
    ("2026-06-01T00:00:00.5Z", "2026-06-01T00:00:00Z", "correction_predates_claim"),
    ("2026-06-01T00:00:00.25Z", "2026-06-01T00:00:00.3Z", "ok"),
])
def test_correction_order_compares_timestamps_not_strings(first_at, correction_at, reason) -> None:
    contract, first, correction = _claim_ops(first_at, correction_at)
    store = EndOfLifeStore()
    assert store.apply(contract)["disposition"] == "accepted"
    assert store.apply(first)["disposition"] == "accepted"
    assert store.apply(correction)["reason"] == reason


@pytest.mark.parametrize("recorded_at", ["2026-13-45T99:99:99Z", "2026-02-30T00:00:00Z", "2026-06-01T24:00:00Z"])
def test_impossible_recorded_at_is_refused(recorded_at) -> None:
    contract, first, _ = _claim_ops(recorded_at, recorded_at)
    store = EndOfLifeStore()
    assert store.apply(contract)["disposition"] == "accepted"
    assert store.apply(first) == {"disposition": "refused", "reason": "invalid_recorded_at"}


def test_extended_support_never_answers_standard_support() -> None:
    store, _ = run_case(CASES["extended_offering_is_not_standard_support"])
    for date_type in ("end_of_active_support", "end_of_security_support", "end_of_life", "end_of_extended_support"):
        resolution = store.resolve({"product_id": FIXTURE["product_id"], "version_id": FIXTURE["version_id"], "edition": "pro",
                                    "platform": "windows", "contract_id": "c-standard", "date_type": date_type})
        assert all(c["claim_id"] != "esu-end" for c in resolution["claims"]), date_type


def test_resolution_never_contains_installation_fields() -> None:
    for case in FIXTURE["cases"]:
        store, outcomes = run_case(case)
        for _, result in outcomes:
            if result["disposition"] != "accepted":
                continue
            text = json.dumps(result)
            assert "installed" not in text and "device" not in text and "tenant" not in text, case["case_id"]


def test_every_accepted_output_matches_the_schema_shape() -> None:
    """Stdlib shape check: record keys, claim keys and contract keys equal the schema's."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    top = set(schema["properties"])
    for case in FIXTURE["cases"]:
        _, outcomes = run_case(case)
        for _, result in outcomes:
            if result["disposition"] != "accepted":
                assert "record" not in result
                continue
            record = result["record"]
            assert set(record) <= top and {"contract_version", "collection"} <= set(record), case["case_id"]
            assert len(set(record) - {"contract_version", "collection"}) == 1, case["case_id"]
            if "claim" in record:
                assert set(record["claim"]) - {"inference_basis"} == set(schema["$defs"]["claim"]["required"]), case["case_id"]
            if "contract" in record:
                assert set(record["contract"]) == set(schema["$defs"]["contract"]["required"])
            if "resolution" in record:
                assert set(schema["$defs"]["resolution"]["required"]) <= set(record["resolution"])
                assert set(record["resolution"]) <= set(schema["$defs"]["resolution"]["properties"])


def test_schema_describes_the_claim_and_resolution_fields() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    claim = schema["$defs"]["claim"]["properties"]
    for name in ("claim_id", "product_id", "version_id", "edition", "platform", "contract_id", "date_type", "availability",
                 "date", "claim_origin", "source", "recorded_at", "corrects", "superseded_by"):
        assert name in claim, name
    assert schema["$defs"]["date"]["properties"]["granularity"]["enum"] == ["year", "month", "day", "instant"]
    assert schema["$defs"]["resolution"]["properties"]["status"]["enum"] == ["known", "unknown", "disputed", "inferred_only"]


def test_spec_names_every_case_and_the_contracts() -> None:
    spec = SPEC_PATH.read_text(encoding="utf-8")
    for case_id in CASES:
        assert f"`{case_id}`" in spec, case_id
    for heading in ("## 2. Input contract", "## 3. Output contract"):
        assert heading in spec


# --- negative controls ---------------------------------------------------------------------------------
def _mutant(old, new):
    source = (HERE / "end_of_life_information.py").read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    name = f"end_of_life_information_mutant_{abs(hash(old))}"
    spec = importlib.util.spec_from_file_location(name, HERE / "end_of_life_information.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec
    exec(compile(source.replace(old, new), str(HERE / "end_of_life_information.py"), "exec"), module.__dict__)
    return module


def _breaks(module, case_id) -> bool:
    try:
        store, outcomes = run_case(CASES[case_id], module.EndOfLifeStore)
    except Exception:          # noqa: BLE001 - a crash also counts as broken
        return True
    return any(_compare(result, op["expect"]) != op["expect"] for op, result in outcomes)


@pytest.mark.parametrize("old, new, case_id", [
    ('        if not dates_agree(a["date"], b["date"]):\n', '        if False:\n', "year_and_day_outside_it_disagree"),
    ('    "standard": {"end_of_active_support", "end_of_security_support", "end_of_life"},\n',
     '    "standard": {"end_of_active_support", "end_of_security_support", "end_of_life", "end_of_extended_support"},\n',
     "extended_offering_is_not_standard_support"),
    ('        if target["superseded_by"] is not None:\n', '        if False:\n', "late_correction_keeps_history"),
    ('        if record["source"]["source_id"] != target["source"]["source_id"]:\n', '        if False:\n', "late_correction_keeps_history"),
    ('        if published_levels and any(specificity(c) < max(published_levels) for c in current):\n', '        if False:\n',
     "edition_and_platform_scope"),
    ('        deciding = published or inferred\n', '        deciding = published + inferred\n', "inferred_claims_stay_separate"),
    ('                k[2] in (wanted[2], ALL) and k[3] in (wanted[3], ALL)\n', '                True\n', "edition_and_platform_scope"),
    ('            if not VALUE_RE[granularity].fullmatch(value):\n', '            if False:\n', "malformed_dates_refused"),
    ('    mixed = (a["granularity"] == "instant") != (b["granularity"] == "instant")\n', '    mixed = False\n', "timezone_and_instant"),
    ('        if availability == "unknown":\n            if stated is not None:\n',
     '        if availability == "unknown":\n            if False:\n', "unavailable_date_is_unknown"),
])
def test_negative_control(old, new, case_id) -> None:
    assert _breaks(_mutant(old, new), case_id)
