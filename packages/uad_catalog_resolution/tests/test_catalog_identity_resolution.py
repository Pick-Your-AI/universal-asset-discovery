"""Synthetic tests for UAD-E02-WP13-T01 (#278). Run with PYTHONPATH=packages."""
import copy
import json
import unittest
from pathlib import Path

from uad_catalog_resolution import catalog_identity_resolution as cir

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests/fixtures/planning/e02/catalog-resolution.json"
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
HARDWARE = json.loads((ROOT / DATA["catalog_sources"]["hardware"]).read_text(encoding="utf-8"))["catalog"]
SOFTWARE = json.loads((ROOT / DATA["catalog_sources"]["software"]).read_text(encoding="utf-8"))["catalog"]
CASES = {c["name"]: c for c in DATA["observations"]}


def index():
    return cir.build_catalog_index(HARDWARE, SOFTWARE)


class Fixture(unittest.TestCase):
    def test_all_cases_and_overrides_behave_as_declared(self):
        self.assertEqual(cir.run_fixture(FIXTURE, ROOT), [])


class RequiredCase(unittest.TestCase):
    def test_same_name_items_and_unknown_adapter_are_separate_unresolved_cases(self):
        idx, queue = index(), cir.ReviewQueue()
        names = ("same-name-first", "same-name-second", "new-unknown-display-adapter")
        results = [cir.resolve_observation(CASES[n]["observation"], idx) for n in names]
        items = [queue.submit(r) for r in results]
        self.assertTrue(all(r["status"] != "resolved" for r in results))
        self.assertEqual(len({i["review_item_id"] for i in items}), 3)
        self.assertEqual(items[0]["candidates"], items[1]["candidates"])
        self.assertEqual(items[2]["candidates"], [])
        self.assertEqual(results[2]["status"], "unresolved_unknown")


class Rules(unittest.TestCase):
    def test_a_unique_name_match_still_needs_review(self):
        observation = {"tenant_id": "t", "observation_id": "o", "display_name": "Example Editor", "identifiers": []}
        result = cir.resolve_observation(observation, index())
        self.assertEqual((result["status"], result["method"]), ("needs_review", "name_only"))
        self.assertEqual(len(result["candidates"]), 1)

    def test_resolution_reads_but_never_changes_the_catalog(self):
        before = copy.deepcopy((HARDWARE, SOFTWARE))
        idx = index()
        for case in CASES.values():
            cir.resolve_observation(case["observation"], idx)
        self.assertEqual((HARDWARE, SOFTWARE), before)

    def test_override_history_is_kept(self):
        idx = index()
        result = cir.resolve_observation(CASES["same-name-first"]["observation"], idx)
        base = {"reviewer": "r", "reason": "x", "evidence": [{"source": "s"}], "decided_at": "2026-01-02T00:00:00Z"}
        first = cir.apply_override(result, dict(base, decision="accept", subject_id=result["candidates"][0]["subject_id"]), idx)
        second = cir.apply_override(first, dict(base, decision="reject_all"), idx)
        self.assertEqual(len(second["overrides"]), 2)
        self.assertEqual(second["status"], "rejected")
        self.assertEqual(second["candidates"], result["candidates"])


class NegativeControls(unittest.TestCase):
    """Weakened implementations must fail the fixture."""

    def run_patched(self, target, name, replacement):
        original = getattr(target, name)
        setattr(target, name, replacement)
        try:
            return cir.run_fixture(FIXTURE, ROOT)
        finally:
            setattr(target, name, original)

    def test_name_only_auto_resolution_is_caught(self):
        original = cir.resolve_observation

        def eager(observation, idx):
            result = original(observation, idx)
            if result["method"] == "name_only":
                result.update(status="resolved", subject_id=result["candidates"][0]["subject_id"])
            return result
        failures = self.run_patched(cir, "resolve_observation", eager)
        self.assertTrue(any(f.startswith("same-name-first") for f in failures))

    def test_merging_review_items_by_name_is_caught(self):
        def submit(self, resolution):
            if resolution["status"] == "resolved":
                return None
            key = tuple(c["subject_id"] for c in resolution["candidates"]) or (resolution["observation_id"],)
            self.items[key] = {"review_item_id": str(key)}
            return self.items[key]
        failures = self.run_patched(cir.ReviewQueue, "submit", submit)
        self.assertTrue(any(f.startswith("review items") for f in failures))

    def test_override_without_provenance_check_is_caught(self):
        original = cir.apply_override

        def lax(resolution, override, idx):
            return original(resolution, dict({"reviewer": "x", "reason": "x", "evidence": ["x"],
                                              "decided_at": "x", "decision": "accept"}, **{k: v for k, v in override.items() if v}), idx)
        failures = self.run_patched(cir, "apply_override", lax)
        self.assertTrue(any("without-reviewer" in f or "without-evidence" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
