"""Synthetic tests for UAD-E07-WP19-T01 (#524). Uses the merged #514 device observation store."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/historical-device-records.json"

_spec = importlib.util.spec_from_file_location("uad_historical_device_records", HERE / "historical_device_records.py")
hdr = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = hdr  # registered before exec_module
_spec.loader.exec_module(hdr)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}


def run(name):
    return hdr.run_case(CASES[name], DATA)


def events(name):
    return [s["event"] for s in CASES[name]["steps"] if s["op"] == "record" and not s.get("expect_error")]


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(hdr.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_rename_revocation_replacement_late_observation_and_tombstone(self):
        for name in CASES:
            with self.subTest(name):
                self.assertEqual(run(name), [])


class Determinism(unittest.TestCase):
    def test_late_event_leaves_earlier_known_answers_unchanged(self):
        all_events = events("rename-suspend-replace-and-late-observation")
        late = [e for e in all_events if e["event_id"] == "e14"][0]
        early = [e for e in all_events if e["event_id"] != "e14"]
        before, after = hdr.DeviceHistory(DATA["tenant_id"], DATA["devices"]), hdr.DeviceHistory(DATA["tenant_id"], DATA["devices"])
        for event in early:
            before.record(copy.deepcopy(event))
            after.record(copy.deepcopy(event))
        after.record(copy.deepcopy(late))
        for device in DATA["devices"]:
            for valid in DATA["probe_times"]:
                for known in DATA["probe_times"]:
                    if known < late["recorded_at"]:
                        self.assertEqual(before.as_of(device, valid, known), after.as_of(device, valid, known))


class NegativeControls(unittest.TestCase):
    """Weakened histories must fail their case."""

    def test_reviving_a_revoked_grant_is_caught(self):
        original = hdr.DeviceHistory.record

        def lax(self, event):
            if event["kind"] == "association_granted":
                self.events.append(dict(event))
                return "recorded"
            return original(self, event)
        hdr.DeviceHistory.record = lax
        try:
            self.assertTrue(run("guards-against-revival"))
        finally:
            hdr.DeviceHistory.record = original

    def test_not_hiding_deleted_principals_is_caught(self):
        original = hdr.DeviceHistory._deleted
        hdr.DeviceHistory._deleted = lambda self: set()
        try:
            failures = run("deleted-principal-hidden-in-past-and-present")
        finally:
            hdr.DeviceHistory._deleted = original
        self.assertTrue(any("still shown" in f for f in failures))

    def test_ignoring_known_at_is_caught(self):
        original = hdr.DeviceHistory.as_of
        hdr.DeviceHistory.as_of = lambda self, device, valid_at, known_at: original(self, device, valid_at, "2099-01-01T00:00:00Z")
        try:
            self.assertTrue(run("rename-suspend-replace-and-late-observation"))
        finally:
            hdr.DeviceHistory.as_of = original


if __name__ == "__main__":
    unittest.main()
