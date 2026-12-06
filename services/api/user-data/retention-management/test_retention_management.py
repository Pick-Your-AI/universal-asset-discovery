"""Checks for the retention management contract (#523 / UAD-E07-WP18-T01).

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
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/retention-management.json"

_spec = importlib.util.spec_from_file_location("uad_retention_management", HERE / "retention_management.py")
rm = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = rm  # registered before exec_module
_spec.loader.exec_module(rm)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
TENANT_A = DATA["members"][0]["tenant_id"]
OWNER, OWNER2, ADMIN = (m["account_id"] for m in DATA["members"][:3])


def run(name):
    return rm.run_case(CASES[name], DATA)


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(rm.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_policy_versions_timezone_boundary_holds_and_mixed_tenants_without_deletion(self):
        for name in ("policy-version-change", "exact-expiry-boundary-across-timezones", "legal-hold-blocks-purge",
                     "mixed-tenants-scoped-dry-run", "backup-retention-reported-separately", "scheduled-runs-only-plan"):
            with self.subTest(name):
                self.assertEqual(run(name), [])

    def test_dry_runs_never_change_the_store(self):
        service = rm.RetentionManagement(DATA)
        before = copy.deepcopy(service.records)
        for at in ("2026-05-31T00:00:00Z", "2026-06-01T00:00:00Z", "2026-06-20T00:00:00Z", "2027-12-31T00:00:00Z"):
            service.dry_run(TENANT_A, ADMIN, f"plan-{at}", at)
        self.assertEqual(service.records, before)
        self.assertEqual(service.emitted, {})


class Tombstones(unittest.TestCase):
    def test_emitted_tombstones_use_the_retention_engine_format(self):
        service = rm.RetentionManagement(DATA)
        service.dry_run(TENANT_A, ADMIN, "p", "2026-06-01T00:00:00Z")
        records = copy.deepcopy(service.records)
        service.execute(TENANT_A, "p", OWNER, "2026-06-01T01:00:00Z")
        rp = service.rp
        for tombstone in service.emitted.values():
            expected = rp._tombstone(service._record(records[tombstone.record_id]), tombstone.reason, tombstone.effective_at)
            self.assertEqual(tombstone, expected)


class NegativeControls(unittest.TestCase):
    """Weakened management layers must fail their case."""

    def patched(self, name, replacement, case):
        original = getattr(rm.RetentionManagement, name)
        setattr(rm.RetentionManagement, name, replacement(original))
        try:
            return run(case)
        finally:
            setattr(rm.RetentionManagement, name, original)

    def test_ignoring_holds_is_caught(self):
        def wrap(original):
            def engine(self, tenant_id, policy, at):
                built = original(self, tenant_id, policy, at)
                built.holds.clear()
                return built
            return engine
        self.assertTrue(self.patched("_engine", wrap, "legal-hold-blocks-purge"))

    def test_execution_without_separate_approval_is_caught(self):
        def wrap(original):
            def lax(self, tenant_id, account_id, allowed):
                return None
            return lax
        self.assertTrue(self.patched("_member", wrap, "execution-is-separately-authorized"))

    def test_unchecked_policy_bounds_are_caught(self):
        def wrap(original):
            def lax(self, version):
                self.policies.setdefault(version["tenant_id"], []).append(dict(version))
            return lax
        self.assertTrue(self.patched("add_policy_version", wrap, "invalid-policy-overrides-refused"))

    def test_tenant_blind_engine_is_caught(self):
        def wrap(original):
            def blind(self, tenant_id, policy, at):
                built = original(self, tenant_id, policy, at)
                for r in self.records.values():
                    built.records.setdefault(r["record_id"], self._record(r))
                return built
            return blind
        self.assertTrue(self.patched("_engine", wrap, "mixed-tenants-scoped-dry-run"))


if __name__ == "__main__":
    unittest.main()
