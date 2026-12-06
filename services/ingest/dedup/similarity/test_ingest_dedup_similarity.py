"""Synthetic tests for UAD-E12-WP08-T01 (#860). Uses the merged #859 idempotency store."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

_spec = importlib.util.spec_from_file_location("uad_ingest_dedup_similarity", HERE / "dedup_similarity.py")
ds = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ds  # registered before exec_module
_spec.loader.exec_module(ds)

FIXTURE = HERE / "dedup-similarity-fixtures.json"
SCENARIOS = {s["name"]: s for s in json.loads(FIXTURE.read_text(encoding="utf-8"))["scenarios"]}
A, DEV, S1 = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b", "b418a908-a91a-4e19-aea9-6313375a8a53"


def payload(value, day):
    return {"device_id": DEV, "subject": "cpu.logical_processors", "observed_at": f"2026-01-{day:02d}T00:00:00Z",
            "normalized_value": value, "raw_value": {"logical_cpus": value}}


class Fixture(unittest.TestCase):
    def test_every_scenario_behaves_as_declared(self):
        self.assertEqual(ds.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_identical_replays_timestamped_snapshots_and_conflicting_values(self):
        for name in ("replay-identical-deliveries", "repeated-timestamped-snapshots", "conflicting-source-values"):
            with self.subTest(name):
                self.assertEqual(ds.run_scenario(SCENARIOS[name]), [])


class RawPreservation(unittest.TestCase):
    def test_every_stored_record_links_to_its_receipt_and_raw_digest(self):
        ingest = ds.SimilarityIngest()
        deliveries = [("r1", payload(8, 1)), ("r1", payload(8, 1)), ("r2", payload(8, 2)),
                      ("r3", payload(8, 2)), ("r1", payload(16, 1))]
        results = [ingest.ingest(A, S1, rec, body) for rec, body in deliveries]
        self.assertEqual(len(ingest.records), sum(r["stored"] for r in results))
        idem = ingest.idem
        expected = {}
        for rec, body in deliveries:
            binding = idem.bind(idem.AuthenticatedNamespace(A, S1), rec, body)
            expected[binding.receipt_id] = binding.payload_digest
        for record in ingest.records:
            self.assertEqual(record["raw_digest"], expected[record["receipt_id"]])
        self.assertEqual(len(ingest.store.record(idem.scoped_key(A, S1, "r1"))["variants"]), 2)

    def test_earlier_records_never_change(self):
        ingest = ds.SimilarityIngest()
        ingest.ingest(A, S1, "r1", payload(8, 1))
        before = copy.deepcopy(ingest.records)
        for rec, value, day in [("r2", 8, 2), ("r3", 16, 3), ("r1", 4, 1)]:
            ingest.ingest(A, S1, rec, payload(value, day))
        self.assertEqual(ingest.records[:1], before)


class NegativeControls(unittest.TestCase):
    """Weakened implementations must fail their scenario."""

    def patched(self, replacement, scenario):
        original = ds.SimilarityIngest.ingest
        ds.SimilarityIngest.ingest = replacement(original)
        try:
            return ds.run_scenario(SCENARIOS[scenario])
        finally:
            ds.SimilarityIngest.ingest = original

    def test_dropping_semantic_duplicates_is_caught(self):
        def wrap(original):
            def drop(self, *args):
                result = original(self, *args)
                if result["classification"] == "semantic_duplicate":
                    self.records.pop()
                return result
            return drop
        self.assertTrue(self.patched(wrap, "repeated-timestamped-snapshots"))

    def test_counting_rebroadcasts_is_caught(self):
        def wrap(original):
            def count_all(self, *args):
                result = original(self, *args)
                if result["stored"]:
                    self.records[-1]["counts_as_observation"] = True
                    result["counts_as_observation"] = True
                return result
            return count_all
        self.assertTrue(self.patched(wrap, "repeated-timestamped-snapshots"))

    def test_correlated_sources_inflating_confidence_is_caught(self):
        original = ds.SimilarityIngest._group
        ds.SimilarityIngest._group = lambda self, source_id: source_id
        try:
            self.assertTrue(ds.run_scenario(SCENARIOS["corroboration-without-confidence-inflation"]))
        finally:
            ds.SimilarityIngest._group = original


if __name__ == "__main__":
    unittest.main()
