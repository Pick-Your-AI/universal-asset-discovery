"""Synthetic tests for UAD-E02-WP14-T01 (#280). Run with PYTHONPATH=packages."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

from uad_deduplication import deduplication as dd

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests/fixtures/planning/e02/dedup.json"
SCENARIOS = {s["name"]: s for s in json.loads(FIXTURE.read_text(encoding="utf-8"))["scenarios"]}


def load_by_path(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def deliveries(name):
    for item in SCENARIOS[name]["deliveries"]:
        delivery = dict(item, payload=item["payload_text"].encode("utf-8"))
        delivery.setdefault("idempotency_key", dd.scoped_key(item["tenant_id"], item["source_id"], item["source_record_id"]))
        yield delivery


class Fixture(unittest.TestCase):
    def test_every_scenario_behaves_as_declared(self):
        self.assertEqual(dd.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_replay_twice_then_inconsistent_payload_keeps_forensic_evidence(self):
        ledger = dd.DedupLedger()
        items = list(deliveries("replay-twice-then-inconsistent-payload"))
        outcomes = [ledger.deliver(d) for d in items]
        self.assertEqual(outcomes, ["accepted", "duplicate", "duplicate", "conflict"])
        record = ledger.record(items[0]["idempotency_key"])
        self.assertEqual(record["status"], "conflicted")
        self.assertEqual(record["first_digest"], dd.content_digest(items[0]["payload"]))
        self.assertEqual(record["variants"], [dd.content_digest(items[0]["payload"]), dd.content_digest(items[3]["payload"])])
        self.assertEqual(ledger.payload(record["variants"][0]), items[0]["payload"])
        self.assertEqual(ledger.payload(record["variants"][1]), items[3]["payload"])
        self.assertEqual([(e.sequence, e.observation_id, e.delivered_at, e.outcome) for e in ledger.events],
                         [(i + 1, d["observation_id"], d["delivered_at"], o) for i, (d, o) in enumerate(zip(items, outcomes))])
        with self.assertRaises(AttributeError):
            ledger.events[0].outcome = "changed"


class MatchesMergedContracts(unittest.TestCase):
    def test_key_matches_observation_envelope_and_digest_matches_provenance(self):
        envelope = load_by_path("uad_envelope_for_dedup_test", "schemas/observations/observation-envelope/observation_envelope.py")
        provenance = load_by_path("uad_provenance_for_dedup_test", "packages/uad_provenance/source_provenance.py")
        args = ("7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "b418a908-a91a-4e19-aea9-6313375a8a53", "rec-1")
        self.assertEqual(dd.scoped_key(*args), envelope.idempotency_key(*args))
        self.assertEqual(dd.content_digest(b"synthetic"), provenance.sha256(b"synthetic"))


class NegativeControls(unittest.TestCase):
    """Weakened ledgers must fail the fixture."""

    def test_last_write_wins_is_caught(self):
        original = dd.DedupLedger.deliver

        def overwrite(self, delivery):
            outcome = original(self, delivery)
            if outcome == "conflict":
                record = self._records[delivery["idempotency_key"]]
                record["variants"] = [record["variants"][-1]]
                self._payloads = {d: p for d, p in self._payloads.items() if d in record["variants"]}
            return outcome
        dd.DedupLedger.deliver = overwrite
        try:
            failures = dd.run_fixture(FIXTURE)
        finally:
            dd.DedupLedger.deliver = original
        self.assertTrue(any("not preserved" in f for f in failures))

    def test_key_without_source_merges_sources_and_is_caught(self):
        original = dd.scoped_key
        dd.scoped_key = lambda tenant, source, record: original(tenant, "any-source", record)
        try:
            failures = dd.run_fixture(FIXTURE)
        finally:
            dd.scoped_key = original
        self.assertTrue(any(f.startswith("independent-sources-never-merge") for f in failures))

    def test_unchecked_key_is_caught(self):
        original = dd.scoped_key
        dd.scoped_key = lambda tenant, source, record: "unchecked"
        try:
            ledger = dd.DedupLedger()
            items = list(deliveries("forged-key-rejected"))
            ledger.deliver(dict(items[0], idempotency_key="unchecked"))
            outcome = ledger.deliver(dict(items[1], idempotency_key="unchecked"))
        finally:
            dd.scoped_key = original
        self.assertEqual(outcome, "conflict")  # without the key check, tenant B lands in tenant A's record


if __name__ == "__main__":
    unittest.main()
