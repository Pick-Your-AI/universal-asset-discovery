"""Synthetic tests for UAD-E07-WP01-T01 (#495). No database."""
import importlib.util
import json
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/user-identity-model.json"

_spec = importlib.util.spec_from_file_location("uad_user_identity_model", HERE / "user_identity_model.py")
uim = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = uim
_spec.loader.exec_module(uim)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
A, B = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
NOW = "2026-01-01T00:00:00+00:00"


class Fixture(unittest.TestCase):
    def test_all_cases_and_catalog_checks_pass(self):
        self.assertEqual(uim.run_fixture(FIXTURE, ROOT), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_same_email_across_tenants_and_same_subject_across_issuers(self):
        directory = uim.IdentityDirectory()
        email = {"email": "synthetic.person@example.invalid"}
        a = directory.resolve(A, {"iss": "https://idp-one.example.invalid", "sub": "user-123", **email}, NOW)
        b = directory.resolve(B, {"iss": "https://idp-one.example.invalid", "sub": "user-123", **email}, NOW)
        c = directory.resolve(A, {"iss": "https://idp-two.example.invalid", "sub": "user-123", **email}, NOW)
        ids = [r["principal_id"] for r in (a, b, c)]
        self.assertEqual(len(set(ids)), 3)
        for principal_id in ids:
            uuid.UUID(principal_id)
        again = directory.resolve(A, {"iss": "https://idp-one.example.invalid", "sub": "user-123"}, NOW)
        self.assertEqual(again["principal_id"], a["principal_id"])
        for name in ("same-email-across-tenants", "same-subject-across-issuers", "immutable-principal-key"):
            with self.subTest(name):
                self.assertEqual(uim.run_case(CASES[name]), [])


class CatalogBoundary(unittest.TestCase):
    def test_identity_fields_in_a_catalog_are_reported(self):
        catalog = {"products": [{"id": "uad-hw-prod:x/y", "title": "Model Y", "evidence": [{"email": "a@example.invalid"}]}],
                   "packages": [{"id": "pkg:pypi/x@1", "principal_id": "p"}]}
        self.assertEqual(uim.catalog_leaks(catalog), ["$.products[0].evidence[0].email", "$.packages[0].principal_id"])


class NegativeControls(unittest.TestCase):
    """Weakened directories must fail their case."""

    def test_lookup_by_email_is_caught(self):
        original = uim.IdentityDirectory.resolve

        def by_email(self, tenant_id, claims, at):
            for (tenant, _, _), pid in self._bindings.items():
                principal = self._principals[(tenant, pid)]
                if principal.profiles and principal.profiles[-1]["claims"].get("email") == claims.get("email"):
                    return {"principal_id": pid, "kind": principal.kind, "status": principal.status, "access": True}
            return original(self, tenant_id, claims, at)
        uim.IdentityDirectory.resolve = by_email
        try:
            failures = uim.run_case(CASES["same-email-across-tenants"])
        finally:
            uim.IdentityDirectory.resolve = original
        self.assertTrue(failures)

    def test_key_without_issuer_is_caught(self):
        original = uim.IdentityDirectory.resolve
        uim.IdentityDirectory.resolve = lambda self, t, claims, at: original(self, t, dict(claims, iss="https://any.example.invalid") if claims.get("iss") else claims, at)
        try:
            failures = uim.run_case(CASES["same-subject-across-issuers"])
        finally:
            uim.IdentityDirectory.resolve = original
        self.assertTrue(failures)

    def test_inventing_a_subject_is_caught(self):
        original = uim.IdentityDirectory.resolve
        uim.IdentityDirectory.resolve = lambda self, t, claims, at: original(self, t, dict({"iss": "https://x.example.invalid", "sub": claims.get("email", "invented")}, **claims), at)
        try:
            failures = uim.run_case(CASES["missing-claims-create-nothing"])
        finally:
            uim.IdentityDirectory.resolve = original
        self.assertTrue(failures)


if __name__ == "__main__":
    unittest.main()
