"""Checks for the scoped user_data export contract (#520 / UAD-E07-WP15-T01).

Python 3.12, standard library only. Fixture tests verify contract mechanics only.
"""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/user-data-export.json"

_spec = importlib.util.spec_from_file_location("uad_user_data_export", HERE / "user_data_export.py")
ude = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ude  # registered before exec_module
_spec.loader.exec_module(ude)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
ACCESS = ude._load_access()


def run(name):
    return ude.run_case(CASES[name], DATA)


def generate(account, role, purpose, at="2026-03-01T00:00:00Z"):
    service = ude.ExportService(DATA, lambda: at)
    tenant = DATA["memberships"][0]["tenant_id"]
    service.request_export(ACCESS.Claim(account, tenant, role, 1), purpose, "job")
    return service.generate(tenant, "job")


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(ude.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_two_user_shared_device_export_matches_the_field_allowlist(self):
        u1, u2 = "0a000004-0000-4000-8000-000000000004", "0a000005-0000-4000-8000-000000000005"
        first, second = generate(u1, "member", "inventory_view"), generate(u2, "member", "inventory_view")
        allowed = set(ACCESS.projected_fields("member", "inventory_view"))
        for export in (first, second):
            for device in export["body"]["devices"]:
                self.assertEqual(set(device), allowed)
            for observation in export["body"]["observations"]:
                self.assertEqual(set(observation), set(ude.OBSERVATION_FIELDS))
        mine = lambda export, owner: {o["observation_id"] for o in export["body"]["observations"]
                                       for src in DATA["observations"] if src["observation_id"] == o["observation_id"] and src["principal_id"] == owner}
        self.assertFalse(mine(first, u2))
        self.assertFalse(mine(second, u1))

    def test_delayed_export_rechecks_access(self):
        self.assertEqual(run("delayed-export-rechecks-access"), [])
        self.assertEqual(run("revoked-membership-fails-closed"), [])


class Manifest(unittest.TestCase):
    def test_tampering_is_detected(self):
        export = generate("0a000001-0000-4000-8000-000000000001", "owner", "inventory_view")
        self.assertEqual(ude.verify_export(export), [])
        changed = copy.deepcopy(export)
        changed["body"]["devices"][0]["os_name"] = "Changed"
        self.assertIn("body hash does not match the manifest", ude.verify_export(changed))
        changed = copy.deepcopy(export)
        changed["manifest"]["purpose"] = "asset_audit"
        self.assertIn("manifest hash does not match", ude.verify_export(changed))


class NegativeControls(unittest.TestCase):
    """Weakened exports must fail their case."""

    def test_using_request_time_access_is_caught(self):
        original = ude.ExportService.generate

        def stale(self, tenant_id, job_id):
            self.association_revocations = []  # ignore changes after the request
            return original(self, tenant_id, job_id)
        ude.ExportService.generate = stale
        try:
            self.assertTrue(run("delayed-export-rechecks-access"))
        finally:
            ude.ExportService.generate = original

    def test_exporting_other_principals_records_is_caught(self):
        original = ude.ExportService.__init__

        def ignore_attribution(self, *args, **kwargs):
            original(self, *args, **kwargs)
            for observation in self.observations:
                observation["principal_id"] = None  # every record treated as device-level
        ude.ExportService.__init__ = ignore_attribution
        try:
            failures = run("member-export-on-shared-device")
        finally:
            ude.ExportService.__init__ = original
        self.assertTrue(any("o-ds-u2" in f for f in failures))

    def test_exporting_credentials_is_caught(self):
        original_fields = ude.OBSERVATION_FIELDS
        original_strip = ude._strip_credentials
        ude.OBSERVATION_FIELDS = original_fields + ("collector_token",)
        ude._strip_credentials = lambda value, omitted: value
        try:
            failures = run("member-export-on-shared-device")
        finally:
            ude.OBSERVATION_FIELDS = original_fields
            ude._strip_credentials = original_strip
        self.assertTrue(any("fake-token-not-used" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
