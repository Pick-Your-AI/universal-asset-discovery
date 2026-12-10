"""Checks for the verified user_data deletion contract (#522 / UAD-E07-WP17-T01).

Python 3.12, standard library only. Fixture tests verify contract mechanics only.
"""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/user-data-deletion.json"

_spec = importlib.util.spec_from_file_location("uad_user_data_deletion", HERE / "user_data_deletion.py")
udd = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = udd  # registered before exec_module
_spec.loader.exec_module(udd)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}


def run(name):
    return udd.run_case(CASES[name], DATA)


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(udd.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])


class RequiredCase(unittest.TestCase):
    def test_delete_retry_late_duplicate_held_shared_and_foreign_tenant(self):
        for name in ("principal-self-deletion-on-shared-device", "retry-is-idempotent", "late-duplicate-cannot-resurrect",
                     "held-record-is-kept-and-reported", "foreign-tenant-fails-closed", "restore-does-not-resurrect"):
            with self.subTest(name):
                self.assertEqual(run(name), [])


class RequestIdAcrossTenants(unittest.TestCase):
    def test_reused_request_id_from_another_tenant_is_refused_as_not_found(self):
        service = udd.DeletionService(DATA, {})
        tenant_a, admin_a = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
        tenant_b, admin_b = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726", "6c2b8e45-f019-4a73-9d6e-b5a40c3f7e18"
        service.request(tenant_a, "req-shared-id", "tenant", tenant_a, admin_a, "2026-12-01T00:00:00Z")
        with self.assertRaises(udd.DeletionRefused) as refused:
            service.request(tenant_b, "req-shared-id", "tenant", tenant_b, admin_b, "2026-12-01T00:01:00Z")
        self.assertEqual(refused.exception.code, "not_found")
        self.assertEqual(service.requests["req-shared-id"]["tenant_id"], tenant_a)

    def test_same_tenant_retry_still_returns_the_existing_request(self):
        service = udd.DeletionService(DATA, {})
        tenant_a, admin_a = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
        first = service.request(tenant_a, "req-retry", "tenant", tenant_a, admin_a, "2026-12-01T00:00:00Z")
        again = service.request(tenant_a, "req-retry", "tenant", tenant_a, admin_a, "2026-12-01T00:05:00Z")
        self.assertEqual(first, again)


class TombstoneFormat(unittest.TestCase):
    def test_tombstones_match_the_retention_engine_and_carry_no_payload(self):
        service = udd.DeletionService(DATA, {})
        principal = CASES["principal-self-deletion-on-shared-device"]["steps"][0]["target"]
        tenant = CASES["principal-self-deletion-on-shared-device"]["steps"][0]["tenant"]
        service.request(tenant, "d", "principal", principal, principal, "2026-06-01T00:00:00+00:00")
        service.verify(tenant, "d", principal, {"kind": "reauthentication"}, "2026-06-02T00:00:00+00:00")
        records = {r["record_id"]: r for r in DATA["records"]}
        service.execute(tenant, "d", "2026-06-03T00:00:00+00:00")
        rp = service.rp
        for tombstone in service.tombstones.values():
            expected = rp._tombstone(service._rp_record(records[tombstone.record_id]), udd.REASON, tombstone.effective_at)
            self.assertEqual(tombstone, expected)
            self.assertFalse({"raw_value", "normalized_value", "payload"} & set(vars(tombstone)))


class NegativeControls(unittest.TestCase):
    """Weakened services must fail their case."""

    def patched(self, name, replacement, case):
        original = getattr(udd.DeletionService, name)
        setattr(udd.DeletionService, name, replacement(original))
        try:
            return run(case)
        finally:
            setattr(udd.DeletionService, name, original)

    def test_ignoring_holds_is_caught(self):
        def wrap(original):
            def no_holds(self, tenant_id, request_id, at):
                self.holds = {}
                return original(self, tenant_id, request_id, at)
            return no_holds
        self.assertTrue(self.patched("execute", wrap, "held-record-is-kept-and-reported"))

    def test_ingest_without_tombstone_check_is_caught(self):
        def wrap(original):
            def accept_all(self, record):
                self.records[record["record_id"]] = dict(record)
                return "stored"
            return accept_all
        self.assertTrue(self.patched("ingest", wrap, "late-duplicate-cannot-resurrect"))

    def test_deleting_catalog_entities_is_caught(self):
        def wrap(original):
            def cascade_to_catalog(self, tenant_id, request_id, at):
                report = original(self, tenant_id, request_id, at)
                self.catalogs.get("hardware_catalog", {}).get("products", []).clear()
                return report
            return cascade_to_catalog
        failures = self.patched("execute", wrap, "principal-self-deletion-on-shared-device")
        self.assertTrue(any("catalog was modified" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
