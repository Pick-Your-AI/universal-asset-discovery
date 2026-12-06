"""Synthetic tests for UAD-E07-WP05-T01 (#499). Uses the merged #498 and #500 modules."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/device-registration.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dr = load("uad_device_registration", HERE / "device_registration.py")
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A, ADMIN = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"


def run(name):
    return dr.run_case(CASES[name], DATA["enrollments"])


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(dr.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_replay_forged_revoked_and_replacement_decision(self):
        for name in ("replay-same-enrollment-keeps-original-uuid", "forged-uuid-rejected",
                     "revoked-registration-and-enrollment-fail", "replacement-enrollment-needs-explicit-decision-same-device",
                     "replacement-enrollment-decided-as-new-device", "reinstall-with-same-hostname-cannot-claim-device"):
            with self.subTest(name):
                self.assertEqual(run(name), [])


class EndToEnd(unittest.TestCase):
    def test_real_enrollment_and_uuid_issuer(self):
        de = load("uad_device_enrollment_for_registration", ROOT / "schemas/user-data/device-enrollment/device_enrollment.py")
        issuer = dr._load_uuid_issuer().DeviceUuidIssuer()
        at = "2026-06-01T12:01:00+00:00"
        enrollment = de.EnrollmentService(
            {(A, ADMIN): "admin"}, lambda: "fake-enrollment-marker-e2e",
            lambda: issuer.issue({"tenant_id": A, "request_id": "enr-e2e"}, at)["device_uuid"])
        enrollment.create_approval(A, "ap", ADMIN, [{"type": "boinc", "versions": ["fixture-1.0"]}],
                                   ["hardware_inventory"], "2026-06-01T12:10:00+00:00", "2026-06-01T12:00:00+00:00")
        marker = enrollment.issue_marker(A, "ap")
        redeemed = enrollment.redeem(A, marker, {"type": "boinc", "version": "fixture-1.0"}, ["hardware_inventory"], "enr-e2e", at)
        service = dr.RegistrationService(issuer)
        claims = {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "install-e2e",
                  "hostname": "synthetic-host-a", "serial_number": "SYNTHETIC-NOT-A-SERIAL"}
        first = service.register(redeemed, claims, at)
        again = service.register(redeemed, claims, at)
        self.assertEqual((first["device_uuid"], first["status"]), (redeemed["device_id"], "registered"))
        self.assertEqual(again["registration_id"], first["registration_id"])
        self.assertEqual(first["ignored_claims"], ["hostname", "serial_number"])
        self.assertNotIn("synthetic-host-a", json.dumps(service.registrations))
        self.assertNotIn("SYNTHETIC-NOT-A-SERIAL", json.dumps(service.registrations))
        service.set_status(A, first["registration_id"], "revoked", ADMIN, at, "test")
        self.assertFalse(service.authenticate(A, first["device_uuid"], "install-e2e"))


class NegativeControls(unittest.TestCase):
    """Weakened services must fail their case."""

    def patched(self, name, replacement, case):
        original = getattr(dr.RegistrationService, name)
        setattr(dr.RegistrationService, name, replacement)
        try:
            return run(case)
        finally:
            setattr(dr.RegistrationService, name, original)

    def test_matching_by_device_uuid_alone_is_caught(self):
        def any_install(self, tenant_id, device_uuid, collector_instance_id):
            return any(r["tenant_id"] == tenant_id and r["device_uuid"] == device_uuid and r["status"] == "registered"
                       for r in self.registrations.values())
        self.assertTrue(self.patched("authenticate", any_install, "reinstall-with-same-hostname-cannot-claim-device"))

    def test_skipping_provenance_check_is_caught(self):
        original = dr.RegistrationService.register

        def trusting(self, enrollment, claims, at, replaces_registration=None):
            if enrollment.get("device_id") and enrollment["device_id"] not in self.issuer.records:
                self.issuer.records[enrollment["device_id"]] = {"device_uuid": enrollment["device_id"], "tenant_id": enrollment["tenant_id"],
                                                                "request_id": enrollment["enrollment_id"]}
            return original(self, enrollment, claims, at, replaces_registration)
        self.assertTrue(self.patched("register", trusting, "forged-uuid-rejected"))

    def test_auto_deciding_replacements_is_caught(self):
        original = dr.RegistrationService.register

        def auto(self, enrollment, claims, at, replaces_registration=None):
            record = original(self, enrollment, claims, at, replaces_registration)
            if record["status"] == "pending_decision":
                record = self.decide(record["tenant_id"], record["registration_id"], "same_device_reinstall", "auto", ["auto"], at)
            return record
        self.assertTrue(self.patched("register", auto, "replacement-enrollment-needs-explicit-decision-same-device"))


if __name__ == "__main__":
    unittest.main()
