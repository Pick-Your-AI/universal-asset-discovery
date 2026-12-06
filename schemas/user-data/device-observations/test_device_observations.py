"""Synthetic tests for UAD-E07-WP09-T01 (#514). Uses the merged #286 history and #499 registration modules."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/device-observations.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # registered before exec_module
    spec.loader.exec_module(module)
    return module


dob = load("uad_device_observations", HERE / "device_observations.py")
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"


def run(name):
    return dob.run_case(CASES[name], DATA["registered_devices"])


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(dob.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_valid_offset_future_skew_missing_uuid_and_correction(self):
        for name in ("valid-offset-kept-and-normalized", "future-skew-kept-as-reported",
                     "missing-or-unknown-identity-quarantined", "corrected-payload-keeps-original-lineage",
                     "late-ingestion-keeps-as-of-deterministic"):
            with self.subTest(name):
                self.assertEqual(run(name), [])

    def test_as_of_views_are_deterministic(self):
        steps = [s for s in CASES["late-ingestion-keeps-as-of-deterministic"]["steps"] if s["op"] == "admit"]
        answers = []
        for _ in range(2):
            store = dob.DeviceObservationStore(DATA["registered_devices"])
            for step in steps:
                store.admit(copy.deepcopy(step["observation"]))
            answers.append([store.as_of(A, steps[0]["observation"]["device_uuid"], "cpu.logical_processors",
                                        f"2026-06-{d:02d}T00:00:00+00:00", f"2026-06-{k:02d}T00:00:00+00:00")
                            for d in range(1, 12) for k in range(1, 12)])
            answers[-1].append({k: dict(v, content=None) for k, v in store.records.items()})
        self.assertEqual(answers[0], answers[1])


class WithRegistration(unittest.TestCase):
    def test_registered_device_from_the_registration_service(self):
        registration = load("uad_device_registration_for_observations", ROOT / "schemas/user-data/device-registration/device_registration.py")
        service = registration.RegistrationService()
        at = "2026-06-01T00:00:00+00:00"
        device = service.issuer.issue({"tenant_id": A, "request_id": "enr-1"}, at)["device_uuid"]
        service.register({"tenant_id": A, "enrollment_id": "enr-1", "device_id": device, "actor": "admin",
                          "collector": {"type": "boinc", "version": "fixture-1.0"}, "status": "enrolled"},
                         {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "i-1"}, at)
        registered = {r["device_uuid"]: r["tenant_id"] for r in service.registrations.values() if r["status"] == "registered"}
        store = dob.DeviceObservationStore(registered)
        result = store.admit({"observation_id": "o1", "tenant_id": A, "device_uuid": device, "subject": "cpu.logical_processors",
                              "source_id": "s", "source_record_id": "r1", "observed_at": "2026-06-01T00:00:00Z",
                              "ingested_at": "2026-06-01T00:00:05+00:00", "collector_version": "fixture-1", "schema_version": "2.0.0",
                              "raw_value": {"logical_cpus": 8}, "normalized_value": 8})
        self.assertEqual(result["status"], "stored")


class NegativeControls(unittest.TestCase):
    """Weakened stores must fail their case."""

    def test_accepting_time_without_offset_is_caught(self):
        original = dob.DeviceObservationStore.admit

        def assume_utc(self, incoming):
            fixed = dict(incoming)
            if isinstance(fixed.get("observed_at"), str) and " " in fixed["observed_at"]:
                fixed["observed_at"] = fixed["observed_at"].replace(" ", "T") + "+00:00"
            return original(self, fixed)
        dob.DeviceObservationStore.admit = assume_utc
        try:
            self.assertTrue(run("badly-formed-time-quarantined"))
        finally:
            dob.DeviceObservationStore.admit = original

    def test_moving_future_skew_to_ingestion_time_is_caught(self):
        original = dob.DeviceObservationStore.admit

        def clamp(self, incoming):
            return original(self, dict(incoming, observed_at=incoming["ingested_at"]) if incoming.get("observed_at", "").startswith("2026-06-01T13") else incoming)
        dob.DeviceObservationStore.admit = clamp
        try:
            self.assertTrue(run("future-skew-kept-as-reported"))
        finally:
            dob.DeviceObservationStore.admit = original

    def test_overwriting_the_original_on_correction_is_caught(self):
        original = dob.DeviceObservationStore.admit

        def overwrite(self, incoming):
            result = original(self, incoming)
            if incoming.get("kind") == "correction" and incoming.get("supersedes") in self.records:
                self.records[incoming["supersedes"]]["normalized_value"] = incoming["normalized_value"]
            return result
        dob.DeviceObservationStore.admit = overwrite
        try:
            self.assertTrue(run("corrected-payload-keeps-original-lineage"))
        finally:
            dob.DeviceObservationStore.admit = original


if __name__ == "__main__":
    unittest.main()
