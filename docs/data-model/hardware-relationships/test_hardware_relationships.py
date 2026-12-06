"""Synthetic tests for UAD-E02-WP08-T01 (#247). Run with PYTHONPATH=packages (uses the merged #278 resolver)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = HERE / "hardware-links.json"

_spec = importlib.util.spec_from_file_location("uad_hardware_relationships", HERE / "hardware_relationships.py")
hr = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = hr
_spec.loader.exec_module(hr)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CATALOG = json.loads((ROOT / DATA["catalog_source"]).read_text(encoding="utf-8"))["catalog"]
SUBJECTS = hr.catalog_subjects_of(CATALOG)
SCENARIOS = {s["name"]: s for s in DATA["scenarios"]}
A, D = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"


def _run_data(data):
    return hr.run_scenarios(data["scenarios"], data["devices"], SUBJECTS)


class Fixture(unittest.TestCase):
    def test_all_scenarios_and_structural_cases(self):
        self.assertEqual(hr.run_fixture(FIXTURE, ROOT), [])


class RequiredCase(unittest.TestCase):
    def test_upgraded_gpu_and_two_identical_gpus_keep_distinct_slots(self):
        for name in ("two-identical-gpus-keep-distinct-slots", "gpu-upgrade-keeps-history"):
            with self.subTest(name):
                self.assertEqual(_run_data(dict(DATA, scenarios=[SCENARIOS[name]])), [])

    def test_unmatched_component_keeps_its_claim_and_creates_no_catalog_record(self):
        inventory = hr.ComponentInventory({D: A}, SUBJECTS)
        claim = {"source_id": "s", "display_name": "Synthetic Display Adapter Z", "raw_digest": "sha256:" + "5" * 64}
        inventory.apply_snapshot(A, D, "o1", "2026-01-01T00:00:00+00:00",
                                 [{"slot": "pci:0000:02:00.0", "category": "gpu",
                                   "resolution": {"status": "unresolved_unknown", "subject_id": None}, "claim": claim}])
        link = inventory.active(A, D)[0]
        self.assertEqual((link["resolution_status"], link["catalog_subject_id"], link["source_claim"]), ("unmatched", None, claim))
        self.assertEqual(SUBJECTS, hr.catalog_subjects_of(CATALOG))


class WithMergedResolver(unittest.TestCase):
    def test_resolver_output_feeds_component_links(self):
        try:
            from uad_catalog_resolution import build_catalog_index, resolve_observation
        except ImportError:
            self.skipTest("run with PYTHONPATH=packages")
        software = json.loads((ROOT / "tests/fixtures/planning/e02/software-catalog.json").read_text(encoding="utf-8"))["catalog"]
        index = build_catalog_index(CATALOG, software)
        observed = [("pci:0000:01:00.0", {"display_name": "Model X100", "identifiers": [{"namespace": "pci", "value": "fff0:0101"}]}),
                    ("pci:0000:02:00.0", {"display_name": "Model X100", "identifiers": []})]
        items = []
        for slot, fields in observed:
            resolution = resolve_observation(dict(fields, tenant_id=A, observation_id=slot), index)
            items.append({"slot": slot, "category": "gpu", "resolution": {"status": resolution["status"], "subject_id": resolution["subject_id"]},
                          "claim": {"source_id": "s", **fields}})
        inventory = hr.ComponentInventory({D: A}, SUBJECTS)
        inventory.apply_snapshot(A, D, "o1", "2026-01-01T00:00:00+00:00", items)
        self.assertEqual(sorted((l["slot"], l["resolution_status"]) for l in inventory.active(A, D)),
                         [("pci:0000:01:00.0", "resolved"), ("pci:0000:02:00.0", "unmatched")])


class NegativeControls(unittest.TestCase):
    """Weakened inventories must fail their scenario."""

    def test_keying_by_catalog_subject_merges_identical_gpus_and_is_caught(self):
        original = hr.ComponentInventory.active

        def by_subject(self, tenant_id, device_id):
            seen, result = set(), []
            for link in original(self, tenant_id, device_id):
                if link["catalog_subject_id"] not in seen:
                    seen.add(link["catalog_subject_id"])
                    result.append(link)
            return result
        hr.ComponentInventory.active = by_subject
        try:
            failures = _run_data(dict(DATA, scenarios=[SCENARIOS["two-identical-gpus-keep-distinct-slots"]]))
        finally:
            hr.ComponentInventory.active = original
        self.assertTrue(failures)

    def test_overwriting_on_replace_loses_history_and_is_caught(self):
        original = hr.ComponentInventory.apply_snapshot

        def overwrite(self, tenant_id, device_id, observation_id, observed_at, items):
            outcome = original(self, tenant_id, device_id, observation_id, observed_at, items)
            self.links = [l for l in self.links if l["removed_at"] is None]
            return outcome
        hr.ComponentInventory.apply_snapshot = overwrite
        try:
            failures = _run_data(dict(DATA, scenarios=[SCENARIOS["gpu-upgrade-keeps-history"]]))
        finally:
            hr.ComponentInventory.apply_snapshot = original
        self.assertTrue(failures)

    def test_accepting_unknown_catalog_subjects_is_caught(self):
        original = hr.link_status
        hr.link_status = lambda resolution, subjects: ("resolved", resolution.get("subject_id")) if resolution.get("subject_id") else ("unmatched", None)
        try:
            failures = _run_data(dict(DATA, scenarios=[SCENARIOS["partial-and-unmatched-kept-as-claims"]]))
        finally:
            hr.link_status = original
        self.assertTrue(failures)


if __name__ == "__main__":
    unittest.main()
