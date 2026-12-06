"""Synthetic tests for UAD-E02-WP17-T01 (#286). No database."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/history.json"

_spec = importlib.util.spec_from_file_location("uad_historical_observation_model", HERE / "historical_observation_model.py")
hom = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = hom
_spec.loader.exec_module(hom)

A, D = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"


def day(n):
    return f"2026-01-{n:02d}T00:00:00+00:00"


def record(oid, observed, ingested, value, **extra):
    return dict({"tenant_id": A, "device_id": D, "subject": "cpu.logical_processors", "observation_id": oid,
                 "observed_at": observed, "ingested_at": ingested, "kind": "observation", "value": value}, **extra)


class Fixture(unittest.TestCase):
    def test_every_scenario_behaves_as_declared(self):
        self.assertEqual(hom.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_late_offline_report_does_not_rewrite_what_was_known(self):
        history = hom.ObservationHistory()
        history.append(record("o1", day(1), day(1), 8))
        history.append(record("o2", day(5), day(5), 8))
        before_records = copy.deepcopy(history.records)
        known_day6 = history.as_of(A, D, "cpu.logical_processors", day(3), day(6))
        history.append(record("late", day(3), day(10), 16))
        self.assertEqual(history.records[:2], before_records)
        self.assertEqual(history.as_of(A, D, "cpu.logical_processors", day(3), day(6)), known_day6)
        self.assertEqual(history.as_of(A, D, "cpu.logical_processors", day(3), day(11))["observation_id"], "late")

    def test_archived_correction_traceable_only_for_auditors(self):
        history = hom.ObservationHistory()
        history.append(record("o1", day(1), day(1), 8))
        history.append(record("c1", day(1), day(4), 16, kind="correction", supersedes="o1"))
        self.assertEqual([r["observation_id"] for r in history.lineage(A, "o1", "member")], ["c1"])
        audit = history.lineage(A, "o1", "auditor")
        self.assertEqual([(r["observation_id"], r["value"], r["archived"]) for r in audit],
                         [("o1", 8, True), ("c1", 16, False)])


class Privacy(unittest.TestCase):
    def test_erasure_removes_the_value_from_storage(self):
        history = hom.ObservationHistory()
        history.append(record("o1", day(1), day(1), "synthetic-host-a", subject="host.hostname"))
        history.append(record("t1", None, day(6), None, subject="host.hostname", kind="tombstone",
                              supersedes="o1", reason="erasure", policy_ref="synthetic-request"))
        self.assertNotIn("synthetic-host-a", json.dumps(history.records))
        self.assertEqual(history.purges, [{"target": "o1", "tombstone": "t1", "reason": "erasure", "at": day(6)}])


class NegativeControls(unittest.TestCase):
    """Weakened histories must fail the fixture."""

    def patched(self, name, replacement):
        original = getattr(hom.ObservationHistory, name)
        setattr(hom.ObservationHistory, name, replacement)
        try:
            return hom.run_fixture(FIXTURE)
        finally:
            setattr(hom.ObservationHistory, name, original)

    def test_ignoring_known_at_is_caught(self):
        original = hom.ObservationHistory.as_of
        failures = self.patched("as_of", lambda self, t, d, s, valid, known: original(self, t, d, s, valid, "2099-01-01T00:00:00+00:00"))
        self.assertTrue(any("late-offline-report" in f for f in failures))

    def test_showing_archived_links_to_members_is_caught(self):
        original = hom.ObservationHistory.lineage
        failures = self.patched("lineage", lambda self, t, oid, role: original(self, t, oid, "auditor"))
        self.assertTrue(any("correction-archived" in f for f in failures))

    def test_tombstone_without_purge_is_caught(self):
        original = hom.ObservationHistory.append

        def keep_value(self, record):
            target = self._find(record.get("supersedes")) if record.get("kind") == "tombstone" else None
            saved = copy.deepcopy(target)
            original(self, record)
            if saved is not None:
                target.clear()
                target.update(saved)
        failures = self.patched("append", keep_value)
        self.assertTrue(any("privacy-tombstone" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
