"""Offline contract tests for UAD-E12-WP11-T01-ST01 (#923): conflict resolution.

Exercises every synthetic conflict-resolution scenario, store lifecycle case,
refusal negative control, invariant control, and policy-regression control in
``tests/fixtures/uad/e12/matching/conflicts/`` against the parent T01 module
(``services/ingest/matching/conflicts/matching_conflicts.py``).
100% offline, Python 3.12+ stdlib-only, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import itertools
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_conflict_resolution import conflict_resolution as cr  # noqa: E402


def _load_module(path: Path, name: str):
    """Load a module via spec_from_file_location with sys.modules registered first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CONFLICTS_MOD_PATH = ROOT / "services" / "ingest" / "matching" / "conflicts" / "matching_conflicts.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-11-matching-conflicts.md"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "matching" / "conflicts"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"

matching_conflicts = _load_module(CONFLICTS_MOD_PATH, "e12_wp11_st01_matching_conflicts")

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

RESOLUTION_CASES = CASES_DATA["resolution_cases"]
STORE_CASES = CASES_DATA["store_cases"]
REFUSAL_CONTROLS = CONTROLS_DATA["refusal_controls"]
INVARIANT_CONTROLS = CONTROLS_DATA["invariant_controls"]
REGRESSION_CONTROLS = CONTROLS_DATA["policy_regression_controls"]

RESOLUTION_BY_ID = {case["case_id"]: case for case in RESOLUTION_CASES}
STORE_BY_ID = {case["case_id"]: case for case in STORE_CASES}


def _assert_resolution_matches(result, expected: dict, label: str) -> None:
    assert result.preferred_claim_id == expected["preferred_claim_id"], label
    assert result.decided_by == expected["decided_by"], label
    assert result.tie is expected["tie"], label
    assert result.supporting_claim_ids == tuple(expected["supporting_claim_ids"]), label
    assert result.all_claim_ids == tuple(expected["all_claim_ids"]), label
    assert result.revoked_claim_ids == tuple(expected["revoked_claim_ids"]), label
    assert [step["criterion"] for step in result.trace] == expected["trace_criteria"], label


def _run_store_steps(store, steps: list[dict]) -> None:
    for index, step in enumerate(steps):
        op = step["op"]
        if op == "claim":
            store.add_claim(copy.deepcopy(step["claim"]))
        elif op == "adjudicate":
            store.adjudicate(
                step["tenant_id"],
                step["device_id"],
                step["field"],
                step["adjudication_id"],
                step["actor"],
                step["reason"],
                copy.deepcopy(step["evidence"]),
                step["at"],
                chosen_claim_id=step.get("chosen_claim_id"),
                corrected_value=step.get("corrected_value"),
                correction_claim_id=step.get("correction_claim_id"),
            )
        elif op == "revert":
            store.revert(
                step["tenant_id"],
                step["device_id"],
                step["field"],
                step["adjudication_id"],
                step["revert_id"],
                step["actor"],
                step["reason"],
                step["at"],
            )
        elif op == "view":
            view = store.view(step["tenant_id"], step["device_id"], step["field"])
            assert view is not None, f"step {index}: view returned None"
            expect = step["expect"]
            conflict = view["conflict"]
            observed = {
                "value": view["value"],
                "quality_state": view["quality"]["state"],
                "preferred_claim_id": conflict["preferred_claim_id"] if conflict else None,
                "status": conflict["status"] if conflict else None,
                "decided_by": conflict["decided_by"] if conflict else None,
                "policy_choice": conflict["policy_choice"] if conflict else None,
                "claim_ids": conflict["claim_ids"] if conflict else view["supporting_claims"],
                "history_actions": [entry["action"] for entry in conflict["history"]] if conflict else [],
            }
            assert observed == expect, f"step {index}: {observed} != {expect}"
        elif op == "claim_count":
            assert len(store.claims) == step["expect"], f"step {index}: claim_count mismatch"
        else:
            raise AssertionError(f"unknown store step op: {op}")


def test_fixture_layout_metadata_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert CONFLICTS_MOD_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 923
    assert CONTROLS_DATA["issue"] == 923
    assert CASES_DATA["contract_version"] == matching_conflicts.CONTRACT_VERSION_STR
    assert CONTROLS_DATA["contract_version"] == matching_conflicts.CONTRACT_VERSION_STR
    assert CASES_DATA["policy_version"] == cr.POLICY["id"]
    assert CONTROLS_DATA["policy_version"] == cr.POLICY["id"]

    categories = {c["category"] for c in (*RESOLUTION_CASES, *STORE_CASES)}
    required_categories = {
        "source_disagreement",
        "timestamp_tie",
        "source_revoked",
        "replay_reproducibility",
    }
    assert required_categories <= categories
    assert all(c.get("synthetic") is True for c in (*RESOLUTION_CASES, *STORE_CASES))
    assert all(
        c.get("synthetic") is True
        for c in (*REFUSAL_CONTROLS, *INVARIANT_CONTROLS, *REGRESSION_CONTROLS)
    )
    assert len(RESOLUTION_BY_ID) == len(RESOLUTION_CASES)
    assert len(STORE_BY_ID) == len(STORE_CASES)
    assert len({c["control_id"] for c in REFUSAL_CONTROLS}) == len(REFUSAL_CONTROLS)
    assert len({c["control_id"] for c in INVARIANT_CONTROLS}) == len(INVARIANT_CONTROLS)
    assert len({c["control_id"] for c in REGRESSION_CONTROLS}) == len(REGRESSION_CONTROLS)


@pytest.mark.parametrize("case", RESOLUTION_CASES, ids=[c["case_id"] for c in RESOLUTION_CASES])
def test_resolution_fixture_cases(case: dict) -> None:
    before = copy.deepcopy(case["claims"])
    revoked = frozenset(case["revoked_sources"])
    result = matching_conflicts.resolve_matching_conflict(
        case["claims"],
        revoked_sources=revoked,
    )
    _assert_resolution_matches(result, case["expected"], case["case_id"])
    assert case["claims"] == before

    # Deterministic replay & reversed arrival order invariance.
    replay = matching_conflicts.resolve_matching_conflict(
        list(reversed(case["claims"])),
        revoked_sources=revoked,
    )
    assert replay == result, case["case_id"]


def test_replay_reproducibility_across_all_permutations() -> None:
    case = RESOLUTION_BY_ID["ST01-REPLAY-MULTI-STEP-PERMUTATIONS"]
    assert case.get("check_all_permutations") is True
    revoked = frozenset(case["revoked_sources"])
    baseline = matching_conflicts.resolve_matching_conflict(
        case["claims"],
        revoked_sources=revoked,
    )
    _assert_resolution_matches(baseline, case["expected"], case["case_id"])

    permutations = list(itertools.permutations(case["claims"]))
    assert len(permutations) == 24
    for ordered_claims in permutations:
        outcome = matching_conflicts.resolve_matching_conflict(
            list(ordered_claims),
            revoked_sources=revoked,
        )
        assert outcome == baseline


@pytest.mark.parametrize("case", STORE_CASES, ids=[c["case_id"] for c in STORE_CASES])
def test_store_lifecycle_and_replay_reproducibility(case: dict) -> None:
    store_one = matching_conflicts.MatchingConflictStore()
    store_two = matching_conflicts.MatchingConflictStore()

    _run_store_steps(store_one, case["steps"])
    _run_store_steps(store_two, case["steps"])

    assert store_one.claims == store_two.claims
    assert store_one.adjudications == store_two.adjudications

    for step in case["steps"]:
        if step["op"] == "view":
            v1 = store_one.view(step["tenant_id"], step["device_id"], step["field"])
            v2 = store_two.view(step["tenant_id"], step["device_id"], step["field"])
            assert v1 == v2


@pytest.mark.parametrize(
    "control",
    REFUSAL_CONTROLS,
    ids=[c["control_id"] for c in REFUSAL_CONTROLS],
)
def test_refusal_negative_controls(control: dict) -> None:
    store = matching_conflicts.MatchingConflictStore()
    for claim in control["setup_claims"]:
        store.add_claim(copy.deepcopy(claim))
    claims_before = copy.deepcopy(store.claims)
    adjudications_before = copy.deepcopy(store.adjudications)

    error_map = {
        "ValueError": ValueError,
        "AdjudicationRefused": cr.AdjudicationRefused,
    }
    expected_exc = error_map[control["expect_error"]]

    with pytest.raises(expected_exc):
        op = control["op"]
        if op == "claim":
            store.add_claim(copy.deepcopy(control["claim"]))
        elif op == "adjudicate":
            store.adjudicate(
                control["tenant_id"],
                control["device_id"],
                control["field"],
                control["adjudication_id"],
                control["actor"],
                control["reason"],
                copy.deepcopy(control["evidence"]),
                control["at"],
                chosen_claim_id=control.get("chosen_claim_id"),
                corrected_value=control.get("corrected_value"),
                correction_claim_id=control.get("correction_claim_id"),
            )
        elif op == "revert":
            store.revert(
                control["tenant_id"],
                control["device_id"],
                control["field"],
                control["adjudication_id"],
                control["revert_id"],
                control["actor"],
                control["reason"],
                control["at"],
            )
        else:
            raise AssertionError(f"unknown refusal op: {op}")

    assert len(store.claims) == control["expect_claim_count"], control["control_id"]
    assert store.claims == claims_before
    assert store.adjudications == adjudications_before


@pytest.mark.parametrize(
    "control",
    INVARIANT_CONTROLS,
    ids=[c["control_id"] for c in INVARIANT_CONTROLS],
)
def test_invariant_negative_controls(control: dict) -> None:
    case = RESOLUTION_BY_ID[control["target_case_id"]]
    claims = copy.deepcopy(case["claims"])
    before = copy.deepcopy(claims)
    revoked = frozenset(control["revoked_sources"])

    result = matching_conflicts.resolve_matching_conflict(claims, revoked_sources=revoked)
    assert claims == before

    if control["control_id"] == "NC-UNINVOLVED-SOURCE-REVOCATION":
        assert result.revoked_claim_ids == ()
        _assert_resolution_matches(result, case["expected"], control["control_id"])
    elif control["control_id"] == "NC-INPUT-NON-MUTATION":
        expected_revoked = tuple(
            sorted(c["claim_id"] for c in claims if c["source_kind"] in revoked)
        )
        assert result.all_claim_ids == tuple(case["expected"]["all_claim_ids"])
        assert result.revoked_claim_ids == expected_revoked
        assert result.preferred_claim_id == "syn-claim-m-act-3"
    else:
        raise AssertionError(f"unknown invariant control: {control['control_id']}")


@pytest.mark.parametrize(
    "control",
    REGRESSION_CONTROLS,
    ids=[c["control_id"] for c in REGRESSION_CONTROLS],
)
def test_policy_regression_controls_detect_weakened_behavior(control: dict) -> None:
    mutation = control["mutation"]
    target_id = control["target_case_id"]

    if mutation == "freshness_first":
        case = RESOLUTION_BY_ID[target_id]
        original_criteria = list(cr.POLICY["criteria"])
        cr.POLICY["criteria"] = ["freshness", "confidence_tier", "source_authority", "precision"]
        try:
            mutated = matching_conflicts.resolve_matching_conflict(
                case["claims"],
                revoked_sources=frozenset(case["revoked_sources"]),
            )
            with pytest.raises(AssertionError):
                _assert_resolution_matches(mutated, case["expected"], control["control_id"])
        finally:
            cr.POLICY["criteria"] = original_criteria

    elif mutation == "arrival_order_tie_break":
        case = RESOLUTION_BY_ID[target_id]
        original_arbitrate = matching_conflicts.arbitrate

        def order_dependent_arbitrate(claims):
            res = original_arbitrate(claims)
            if res["tie"]:
                res = dict(res)
                res["claim_id"] = claims[0]["claim_id"]
            return res

        matching_conflicts.arbitrate = order_dependent_arbitrate
        try:
            mutated = matching_conflicts.resolve_matching_conflict(
                case["claims"],
                revoked_sources=frozenset(case["revoked_sources"]),
            )
            with pytest.raises(AssertionError):
                _assert_resolution_matches(mutated, case["expected"], control["control_id"])
        finally:
            matching_conflicts.arbitrate = original_arbitrate

    elif mutation == "drop_revoked_from_all_claim_ids":
        case = RESOLUTION_BY_ID[target_id]
        original_resolve = matching_conflicts.resolve_matching_conflict

        def drop_revoked(claims, *, revoked_sources=frozenset()):
            res = original_resolve(claims, revoked_sources=revoked_sources)
            active_ids = tuple(cid for cid in res.all_claim_ids if cid not in res.revoked_claim_ids)
            return matching_conflicts.MatchResolution(
                preferred_claim_id=res.preferred_claim_id,
                decided_by=res.decided_by,
                tie=res.tie,
                supporting_claim_ids=res.supporting_claim_ids,
                all_claim_ids=active_ids,
                revoked_claim_ids=res.revoked_claim_ids,
                trace=res.trace,
            )

        mutated = drop_revoked(case["claims"], revoked_sources=frozenset(case["revoked_sources"]))
        with pytest.raises(AssertionError):
            _assert_resolution_matches(mutated, case["expected"], control["control_id"])

    elif mutation == "erase_history_on_revert":
        case = STORE_BY_ID[target_id]
        original_revert = matching_conflicts.MatchingConflictStore.revert

        def erase_revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at):
            original_revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at)
            self.adjudications = []

        matching_conflicts.MatchingConflictStore.revert = erase_revert
        try:
            store = matching_conflicts.MatchingConflictStore()
            with pytest.raises(AssertionError):
                _run_store_steps(store, case["steps"])
        finally:
            matching_conflicts.MatchingConflictStore.revert = original_revert
    else:
        raise AssertionError(f"unknown regression mutation: {mutation}")
