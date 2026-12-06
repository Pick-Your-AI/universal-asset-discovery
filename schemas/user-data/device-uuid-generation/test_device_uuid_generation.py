"""Synthetic tests for UAD-E07-WP06-T01 (#500). Run with PYTHONPATH=packages for the #243 integration."""
import importlib.util
import json
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/device-uuid-generation.json"

_spec = importlib.util.spec_from_file_location("uad_device_uuid_generation", HERE / "device_uuid_generation.py")
dug = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = dug
_spec.loader.exec_module(dug)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
AT = "2026-06-01T12:00:00+00:00"
FACTS = {"serial_number": "SYNTHETIC-NOT-A-SERIAL", "mac_address": "02:00:00:00:00:01", "hostname": "synthetic-host-a",
         "smbios_product": "type1:Example Silicon|Model X100", "owner": "synthetic.person@example.invalid"}


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(dug.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class OsRandomness(unittest.TestCase):
    def test_os_source_gives_unique_version_4_uuids(self):
        issuer = dug.DeviceUuidIssuer()
        ids = [issuer.issue({"tenant_id": A, "request_id": f"r-{i}", **FACTS}, AT)["device_uuid"] for i in range(2000)]
        self.assertEqual(len(set(ids)), 2000)
        for value in ids[:50]:
            parsed = uuid.UUID(value)
            self.assertEqual((parsed.version, parsed.variant), (4, uuid.RFC_4122))
        self.assertEqual(issuer.records[ids[0]]["generator"], "os_csprng")

    def test_no_identifying_material_in_the_uuid(self):
        issuer = dug.DeviceUuidIssuer()
        value = issuer.issue({"tenant_id": A, "request_id": "r-1", **FACTS}, AT)["device_uuid"]
        compact = value.replace("-", "")
        self.assertNotIn("020000000001", compact)
        for fact in FACTS.values():
            self.assertNotIn(fact.encode().hex()[:12], compact)
            for namespace in (uuid.NAMESPACE_DNS, uuid.NAMESPACE_URL, uuid.NAMESPACE_OID, uuid.NAMESPACE_X500):
                self.assertNotIn(value, (str(uuid.uuid3(namespace, fact)), str(uuid.uuid5(namespace, fact))))

    def test_version_7_layout(self):
        value = uuid.UUID(dug.uuid7_from(bytes(10), 1780315200000))
        self.assertEqual((value.version, value.variant), (7, uuid.RFC_4122))
        self.assertEqual(int.from_bytes(value.bytes[:6], "big"), 1780315200000)


class WithDeviceRegistry(unittest.TestCase):
    def test_issuer_plugs_into_the_device_registry(self):
        try:
            from uad_identity import DeviceRegistry
        except ImportError:
            self.skipTest("run with PYTHONPATH=packages")
        issuer = dug.DeviceUuidIssuer()
        registry = DeviceRegistry(b"synthetic-test-key-0123456789", uuid_factory=issuer.factory)
        device = registry.enroll(A, "enr-1", AT)
        self.assertEqual(uuid.UUID(device).version, 4)


class NegativeControls(unittest.TestCase):
    """Weakened issuers must fail their case."""

    def patched(self, name, replacement, case):
        original = getattr(dug.DeviceUuidIssuer, name)
        setattr(dug.DeviceUuidIssuer, name, replacement)
        try:
            return dug.run_case(CASES[case])
        finally:
            setattr(dug.DeviceUuidIssuer, name, original)

    def test_deriving_from_hardware_is_caught(self):
        original = dug.DeviceUuidIssuer.issue

        def derived(self, request, at):
            record = original(self, request, at)
            if request.get("serial_number"):
                record["device_uuid"] = str(uuid.uuid5(uuid.NAMESPACE_OID, request["serial_number"] + request["request_id"]))
            return record
        self.assertTrue(self.patched("issue", derived, "hardware-facts-never-used"))

    def test_retry_that_issues_a_new_uuid_is_caught(self):
        original = dug.DeviceUuidIssuer.issue

        def forgetful(self, request, at):
            self._requests.clear()
            return original(self, request, at)
        failures = self.patched("issue", forgetful, "enroll-then-authorized-retry")
        self.assertTrue(failures)

    def test_accepting_collisions_is_caught(self):
        original = dug.DeviceUuidIssuer.issue

        def no_check(self, request, at):
            self._issued.clear()
            return original(self, request, at)
        self.assertTrue(self.patched("issue", no_check, "repeated-collision-then-success"))


if __name__ == "__main__":
    unittest.main()
