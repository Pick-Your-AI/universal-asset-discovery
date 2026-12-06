"""Synthetic tests for UAD-E02-WP15-T01 (#282). Run with PYTHONPATH=packages."""
import copy
import itertools
import json
import unittest
from pathlib import Path

from uad_conflict_resolution import conflict_resolution as cr
from uad_confidence.confidence_model import TIERS

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests/fixtures/planning/e02/conflict.json"
SCENARIOS = {s["name"]: s for s in json.loads(FIXTURE.read_text(encoding="utf-8"))["scenarios"]}
A, D, F = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b", "cpu.logical_processors"


def claim(cid, value, kind, tier, day, precision="exact"):
    return {"claim_id": cid, "tenant_id": A, "device_id": D, "field": F, "value": value, "source_kind": kind,
            "confidence_tier": tier, "precision": precision, "observed_at": f"2026-01-{day:02d}T00:00:00+00:00",
            "raw_digest": "sha256:" + "0" * 64}


class Fixture(unittest.TestCase):
    def test_every_scenario_behaves_as_declared(self):
        self.assertEqual(cr.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_newer_low_confidence_tie_and_user_correction(self):
        for name in ("newer-low-confidence-vs-older-authoritative", "full-tie-is-deterministic",
                     "explicit-user-choice-then-revert", "explicit-user-correction-adds-a-claim"):
            with self.subTest(name):
                self.assertEqual(cr.run_scenario(SCENARIOS[name]), [])

    def test_tie_break_ignores_input_order(self):
        claims = [claim("claim-z", 16, "boinc", "evidence_backed", 3), claim("claim-m", 8, "fah", "evidence_backed", 3),
                  claim("claim-q", 4, "boinc", "evidence_backed", 3)]
        results = {json.dumps(cr.arbitrate(list(order)), sort_keys=True) for order in itertools.permutations(claims)}
        self.assertEqual(len(results), 1)
        self.assertEqual(json.loads(results.pop())["claim_id"], "claim-m")

    def test_losing_evidence_is_never_removed(self):
        store = cr.ClaimStore()
        for c in (claim("claim-a", 8, "mdm", "verified", 1), claim("claim-b", 16, "boinc", "evidence_backed", 5)):
            store.add_claim(c)
        before = copy.deepcopy(store.claims)
        store.adjudicate(A, D, F, "adj-1", "synthetic-admin", "review", [{"source": "ticket"}], "2026-01-10T00:00:00+00:00",
                         chosen_claim_id="claim-b")
        store.revert(A, D, F, "adj-1", "rev-1", "synthetic-admin", "undo", "2026-01-11T00:00:00+00:00")
        self.assertEqual(store.claims, before)
        self.assertEqual([e["action"] for e in store.adjudications], ["adjudicate", "revert"])


class Policy(unittest.TestCase):
    def test_policy_ranks_tiers_from_the_confidence_contract(self):
        self.assertEqual(cr.TIERS, TIERS)
        self.assertEqual(cr.POLICY["criteria"].index("freshness"), len(cr.POLICY["criteria"]) - 1)


class NegativeControls(unittest.TestCase):
    """Weakened implementations must fail."""

    def test_freshness_first_is_caught(self):
        original = cr.POLICY["criteria"]
        cr.POLICY["criteria"] = ["freshness", "confidence_tier", "source_authority", "precision"]
        try:
            self.assertTrue(cr.run_scenario(SCENARIOS["newer-low-confidence-vs-older-authoritative"]))
        finally:
            cr.POLICY["criteria"] = original

    def test_input_order_tie_break_is_caught(self):
        original = cr.arbitrate

        def order_dependent(claims):
            result = original(claims)
            if result["tie"]:
                result["claim_id"] = claims[0]["claim_id"]
            return result
        cr.arbitrate = order_dependent
        try:
            self.assertTrue(cr.run_scenario(SCENARIOS["full-tie-is-deterministic"]))
        finally:
            cr.arbitrate = original

    def test_revert_that_erases_history_is_caught(self):
        original = cr.ClaimStore.revert

        def erase(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at):
            original(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at)
            self.adjudications = []
        cr.ClaimStore.revert = erase
        try:
            self.assertTrue(cr.run_scenario(SCENARIOS["explicit-user-choice-then-revert"]))
        finally:
            cr.ClaimStore.revert = original


if __name__ == "__main__":
    unittest.main()
