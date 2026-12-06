"""Synthetic tests for UAD-E07-WP04-T01 (#498). Fake clock and fake issuer; no database."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/device-enrollment.json"

_spec = importlib.util.spec_from_file_location("uad_device_enrollment", HERE / "device_enrollment.py")
de = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = de
_spec.loader.exec_module(de)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A, ADMIN = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
COLLECTOR = {"type": "boinc", "version": "fixture-1.0"}
CATEGORIES = ["hardware_inventory", "software_inventory"]


def clock(minute, second=0):
    return f"2026-06-01T12:{minute:02d}:{second:02d}+00:00"


def service_with_marker(marker="fake-enrollment-marker-test"):
    service = de.EnrollmentService({(A, ADMIN): "admin"}, lambda: marker)
    service.create_approval(A, "ap", ADMIN, [{"type": "boinc", "versions": ["fixture-1.0"]}], CATEGORIES, clock(10), clock(0))
    return service, service.issue_marker(A, "ap")


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(de.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class FakeClockAndIssuer(unittest.TestCase):
    def test_expiry_boundary(self):
        service, marker = service_with_marker()
        with self.assertRaises(de.EnrollmentDenied) as denied:
            service.redeem(A, marker, COLLECTOR, CATEGORIES, "e", clock(10))
        self.assertEqual((str(denied.exception), denied.exception.reason), ("enrollment_denied", "marker_expired"))
        service, marker = service_with_marker()
        self.assertEqual(service.redeem(A, marker, COLLECTOR, CATEGORIES, "e", clock(9, 59))["status"], "enrolled")

    def test_replay_and_revoked_approval(self):
        service, marker = service_with_marker()
        service.redeem(A, marker, COLLECTOR, CATEGORIES, "e1", clock(1))
        with self.assertRaises(de.EnrollmentDenied) as replay:
            service.redeem(A, marker, COLLECTOR, CATEGORIES, "e2", clock(2))
        self.assertEqual(replay.exception.reason, "marker_replayed")
        service, marker = service_with_marker()
        service.revoke_approval(A, "ap", ADMIN, clock(1))
        with self.assertRaises(de.EnrollmentDenied) as revoked:
            service.redeem(A, marker, COLLECTOR, CATEGORIES, "e1", clock(2))
        self.assertEqual(revoked.exception.reason, "approval_revoked")

    def test_marker_value_never_stored_or_logged(self):
        service, marker = service_with_marker("fake-enrollment-marker-xyz")
        service.redeem(A, marker, COLLECTOR, CATEGORIES, "e1", clock(1))
        try:
            service.redeem(A, marker, COLLECTOR, CATEGORIES, "e2", clock(2))
        except de.EnrollmentDenied as error:
            self.assertNotIn(marker, str(error))
        state = json.dumps([service.approvals, service.markers, service.enrollments, service.audit])
        self.assertNotIn(marker, state)
        self.assertIn(de.marker_hash(marker), service.markers)


class NegativeControls(unittest.TestCase):
    """Weakened services must fail their case."""

    def run_patched(self, name, replacement, case):
        original = getattr(de.EnrollmentService, name)
        setattr(de.EnrollmentService, name, replacement)
        try:
            return de.run_case(CASES[case], DATA["roles"])
        finally:
            setattr(de.EnrollmentService, name, original)

    def test_missing_replay_check_is_caught(self):
        original = de.EnrollmentService.redeem

        def no_replay(self, tenant, marker, collector, categories, enrollment_id, now):
            entry = self.markers.get(de.marker_hash(marker))
            if entry is not None:
                entry["used_at"] = None  # forget earlier use: replay check disabled
            return original(self, tenant, marker, collector, categories, enrollment_id, now)
        self.assertTrue(self.run_patched("redeem", no_replay, "replayed-marker-rejected"))

    def test_storing_the_raw_marker_is_caught(self):
        original = de.EnrollmentService.issue_marker

        def raw(self, tenant_id, approval_id):
            marker = original(self, tenant_id, approval_id)
            self.markers[de.marker_hash(marker)]["raw"] = marker
            return marker
        failures = self.run_patched("issue_marker", raw, "authorized-enrollment-records-actor-time-categories")
        self.assertTrue(any("marker value is stored" in f for f in failures))

    def test_missing_tenant_check_is_caught(self):
        original = de.EnrollmentService.redeem

        def any_tenant(self, tenant, marker, collector, categories, enrollment_id, now):
            entry = self.markers.get(de.marker_hash(marker))
            real = self.approvals[entry["approval_id"]]["tenant_id"] if entry else tenant
            return original(self, real, marker, collector, categories, enrollment_id, now)
        self.assertTrue(self.run_patched("redeem", any_tenant, "wrong-tenant-marker-rejected"))


if __name__ == "__main__":
    unittest.main()
