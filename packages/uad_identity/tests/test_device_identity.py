"""Synthetic tests for UAD-E02-WP06-T01 (#243). Run with PYTHONPATH=packages."""
import inspect
import json
import unittest
import uuid
from pathlib import Path

from uad_identity import device_identity as di

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests/fixtures/planning/e02/device-id.json"
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
SECRET = DATA["synthetic_server_secret"].encode("utf-8")
SCENARIOS = {s["name"]: s for s in DATA["scenarios"]}
A, B = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
T0 = "2026-01-01T00:00:00Z"


class FixtureScenarios(unittest.TestCase):
    def test_every_scenario_behaves_as_declared(self):
        for name, scenario in SCENARIOS.items():
            with self.subTest(name):
                self.assertEqual(di.run_scenario(scenario, SECRET), [])

    def test_required_cases_present(self):
        for name in ("shared-host-two-users-two-tenants", "reset-retires-uuid",
                     "uuid-collision-retried", "uuid-collision-exhausted"):
            self.assertIn(name, SCENARIOS)


class OpaqueScopedMatches(unittest.TestCase):
    def setUp(self):
        self.registry = di.DeviceRegistry(SECRET)

    def test_same_local_id_gives_unrelated_tokens_per_tenant_and_source(self):
        tokens = {self.registry.scoped_token(t, s, "synthetic-host-1") for t in (A, B) for s in ("boinc", "fah")}
        self.assertEqual(len(tokens), 4)

    def test_raw_local_id_is_never_stored(self):
        device = self.registry.enroll(A, "enr-1", T0)
        self.registry.bind_source(A, device, "boinc", "synthetic-raw-local-id", T0)
        state = repr(vars(self.registry)) + repr(self.registry.events)
        self.assertNotIn("synthetic-raw-local-id", state)

    def test_no_api_accepts_hardware_attributes(self):
        banned = ("serial", "mac", "hardware", "fingerprint", "smbios", "cpu", "gpu")
        for name, member in inspect.getmembers(di.DeviceRegistry, inspect.isfunction):
            for parameter in inspect.signature(member).parameters:
                with self.subTest(f"{name}({parameter})"):
                    self.assertFalse(any(word in parameter.lower() for word in banned))


class StableEvidence(unittest.TestCase):
    def test_lifecycle_keeps_uuid_and_records_evidence(self):
        registry = di.DeviceRegistry(SECRET)
        old = registry.enroll(A, "enr-1", T0)
        uuid.UUID(old)
        registry.bind_source(A, old, "osquery", "synthetic-host", T0)
        registry.rotate_credential(A, old, T0)
        new, candidate = registry.reinstall(A, "enr-2", T0, "osquery", "synthetic-host")
        self.assertEqual(candidate, old)
        registry.merge(A, old, new, T0, "synthetic-admin", {"ticket": "synthetic-1"})
        self.assertEqual(registry.lookup(A, new)["device_id"], new)
        self.assertEqual(registry.lookup(A, new)["canonical_device_id"], old)
        kinds = [e.kind for e in registry.events]
        self.assertEqual(kinds, ["enrolled", "source_bound", "credential_rotated", "enrolled",
                                 "merge_candidate", "merged"])
        merged = registry.history(A, new)[-1]
        self.assertEqual(merged.evidence["actor"], "synthetic-admin")
        self.assertEqual(merged.evidence["ticket"], "synthetic-1")

    def test_events_are_immutable(self):
        registry = di.DeviceRegistry(SECRET)
        registry.enroll(A, "enr-1", T0)
        with self.assertRaises(AttributeError):
            registry.events[0].device_id = "changed"


class NegativeControls(unittest.TestCase):
    """Weakened registries must fail the fixture, proving the scenarios detect the defect."""

    def run_with(self, registry_class, name):
        original = di.DeviceRegistry
        di.DeviceRegistry = registry_class
        try:
            return di.run_scenario(SCENARIOS[name], SECRET)
        finally:
            di.DeviceRegistry = original

    def test_tenant_blind_lookup_is_caught(self):
        class TenantBlind(di.DeviceRegistry):
            def _device(self, tenant_id, device_id):
                return self._devices[device_id]
        self.assertTrue(self.run_with(TenantBlind, "shared-host-two-users-two-tenants"))

    def test_uuid_reuse_is_caught(self):
        class ReusesUuids(di.DeviceRegistry):
            def _issue_uuid(self):
                return str(uuid.UUID(self._new_uuid()))
        self.assertTrue(self.run_with(ReusesUuids, "uuid-collision-retried"))

    def test_resolving_retired_devices_is_caught(self):
        class IgnoresRetire(di.DeviceRegistry):
            def retire(self, tenant_id, device_id, at, reason):
                self._device(tenant_id, device_id)
        self.assertTrue(self.run_with(IgnoresRetire, "reset-retires-uuid"))


if __name__ == "__main__":
    unittest.main()
