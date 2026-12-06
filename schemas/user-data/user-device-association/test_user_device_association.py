"""Synthetic tests for UAD-E07-WP07-T01 (#512). Uses the merged #497 and #499 modules for the integration test."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/user-device-association.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # registered before exec_module
    spec.loader.exec_module(module)
    return module


uda = load("uad_user_device_association", HERE / "user_device_association.py")
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A, ADMIN = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"


def run(name):
    return uda.run_case(CASES[name], DATA)


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(uda.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_grant_revoke_regrant_and_other_tenant_uuid(self):
        for name in ("grant-revoke-regrant-keeps-lineage", "other-tenant-cannot-associate-the-uuid",
                     "concurrent-associations-keep-separate-roles", "revoke-one-grant-keeps-the-others"):
            with self.subTest(name):
                self.assertEqual(run(name), [])


class WithAccountsAndRegistrations(unittest.TestCase):
    def test_real_account_and_registered_device(self):
        accounts_mod = load("uad_user_accounts_for_association", ROOT / "schemas/user-data/user-accounts/user_accounts.py")
        registration_mod = load("uad_device_registration_for_association", ROOT / "schemas/user-data/device-registration/device_registration.py")
        at = "2026-06-01T00:00:00+00:00"
        accounts = accounts_mod.AccountService({(A, ADMIN): "admin"})
        accounts.invite(A, "inv-1", "synthetic.person@example.invalid", ADMIN, "onboarding", "2026-06-08T00:00:00+00:00", at)
        activated = accounts.activate(A, "inv-1", {"iss": "https://idp-one.example.invalid", "sub": "subject-a",
                                                   "email": "synthetic.person@example.invalid", "email_verified": True}, at)
        registrations = registration_mod.RegistrationService()
        device_uuid = registrations.issuer.issue({"tenant_id": A, "request_id": "enr-1"}, at)["device_uuid"]
        registered = registrations.register({"tenant_id": A, "enrollment_id": "enr-1", "device_id": device_uuid, "actor": ADMIN,
                                             "collector": {"type": "boinc", "version": "fixture-1.0"}, "status": "enrolled"},
                                            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "i-1"}, at)
        ledger = uda.AssociationLedger(
            {(a["tenant_id"], a["account_id"]): a["state"] for a in accounts.accounts.values()},
            {registered["device_uuid"]: {"tenant_id": A, "status": registered["status"], "history": []}},
            {(A, "admin-account"): "admin"})
        association = ledger.grant(A, registered["device_uuid"], activated["account_id"], "primary_user", "admin-account", "assigned", at)
        self.assertEqual([a["association_id"] for a in ledger.active(A, registered["device_uuid"])], [association])


class NegativeControls(unittest.TestCase):
    """Weakened ledgers must fail their case."""

    def patched(self, name, replacement, case):
        original = getattr(uda.AssociationLedger, name)
        setattr(uda.AssociationLedger, name, replacement)
        try:
            return run(case)
        finally:
            setattr(uda.AssociationLedger, name, original)

    def test_deleting_on_revoke_is_caught(self):
        def delete(self, tenant_id, association_id, actor, reason, at):
            self.associations = [a for a in self.associations if a["association_id"] != association_id]
        self.assertTrue(self.patched("revoke", delete, "grant-revoke-regrant-keeps-lineage"))

    def test_tenant_blind_device_check_is_caught(self):
        original = uda.AssociationLedger._device

        def blind(self, tenant_id, device_uuid, need_registered=True):
            device = self.devices.get(device_uuid)
            return original(self, device["tenant_id"] if device else tenant_id, device_uuid, need_registered)
        self.assertTrue(self.patched("_device", blind, "other-tenant-cannot-associate-the-uuid"))

    def test_revoke_that_clears_device_history_is_caught(self):
        original = uda.AssociationLedger.revoke

        def clear(self, tenant_id, association_id, actor, reason, at):
            original(self, tenant_id, association_id, actor, reason, at)
            for device in self.devices.values():
                device["history"].clear()
        failures = self.patched("revoke", clear, "revoke-one-grant-keeps-the-others")
        self.assertTrue(any("device history changed" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
