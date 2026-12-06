"""Synthetic tests for UAD-E07-WP03-T01 (#497). Uses the merged #495 identity model."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/user-accounts.json"

_spec = importlib.util.spec_from_file_location("uad_user_accounts", HERE / "user_accounts.py")
ua = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ua  # registered before exec_module
_spec.loader.exec_module(ua)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A, ADMIN = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"


def run(name):
    return ua.run_case(CASES[name], DATA["roles"])


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(ua.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_duplicate_invitation_issuer_change_suspension_missing_verification(self):
        for name in ("duplicate-invitation", "issuer-change-needs-explicit-link", "suspended-account-cannot-query-or-enroll",
                     "external-identity-missing-verification", "unrelated-identities-never-merge"):
            with self.subTest(name):
                self.assertEqual(run(name), [])


class Storage(unittest.TestCase):
    def test_address_kept_only_as_hash_and_identity_model_is_the_merged_one(self):
        service = ua.AccountService({(A, ADMIN): "admin"})
        service.invite(A, "inv", "Synthetic.Person@Example.invalid", ADMIN, "onboarding", "2026-06-08T00:00:00+00:00", "2026-06-01T00:00:00+00:00")
        stored = json.dumps([service.accounts, service.invitations, service.audit]).lower()
        self.assertNotIn("synthetic.person@example.invalid", stored)
        self.assertEqual(service.invitations["inv"]["address_hash"], ua.address_hash("synthetic.person@example.invalid"))
        module = sys.modules["uad_user_identity_model_for_accounts"]
        self.assertTrue(Path(module.__file__).samefile(ROOT / "schemas/user-data/user-identity-model/user_identity_model.py"))


class NegativeControls(unittest.TestCase):
    """Weakened services must fail their case."""

    def patched(self, name, replacement, case):
        original = getattr(ua.AccountService, name)
        setattr(ua.AccountService, name, replacement)
        try:
            return run(case)
        finally:
            setattr(ua.AccountService, name, original)

    def test_linking_by_email_is_caught(self):
        original = ua.AccountService.sign_in

        def by_email(self, tenant_id, claims, at):
            result = original(self, tenant_id, claims, at)
            if result["account_id"] is None and claims.get("email"):
                for inv in self.invitations.values():
                    if inv["address_hash"] == ua.address_hash(claims["email"]) and inv["state"] == "used":
                        self.accounts[inv["account_id"]]["federated_links"].append(
                            {"principal_id": result["principal_id"], "issuer": claims["iss"], "ended_at": None})
                        result["account_id"] = inv["account_id"]
            return result
        self.assertTrue(self.patched("sign_in", by_email, "issuer-change-needs-explicit-link"))

    def test_skipping_verification_is_caught(self):
        original = ua.AccountService.activate
        lax = lambda self, tenant_id, invitation_id, claims, at: original(self, tenant_id, invitation_id, dict(claims, email_verified=True), at)
        self.assertTrue(self.patched("activate", lax, "external-identity-missing-verification"))

    def test_ignoring_suspension_is_caught(self):
        lax = lambda self, tenant_id, principal_id, action: self.account_for(tenant_id, principal_id) is not None
        self.assertTrue(self.patched("authorize", lax, "suspended-account-cannot-query-or-enroll"))


if __name__ == "__main__":
    unittest.main()
