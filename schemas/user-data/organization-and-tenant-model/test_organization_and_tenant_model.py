"""Synthetic tests for UAD-E07-WP02-T01 (#496). SQLite and a reference model; no PostgreSQL server."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/organization-and-tenant-model.json"

_spec = importlib.util.spec_from_file_location("uad_tenant_model", HERE / "tenant_model.py")
tm = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = tm
_spec.loader.exec_module(tm)

MODEL = tm.load_model()
SQL = tm.SQL_PATH.read_text(encoding="utf-8")
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {case["name"]: case for case in DATA["cases"]}


def run(name, reset=True):
    return tm.run_case(CASES[name], DATA["seed"], DATA["pool"]["size"], reset)


class SqlContract(unittest.TestCase):
    def test_sql_matches_model_with_forced_row_policy(self):
        self.assertEqual(tm.check_sql(MODEL, SQL), [])

    def test_every_relation_names_its_owner_service(self):
        for name, rel in MODEL["relations"].items():
            with self.subTest(name):
                self.assertTrue(rel["owner_service"])
                self.assertIn(rel["owner_service"], rel["writers"])


class FixtureCases(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(tm.run_fixture(FIXTURE), [])

    def test_each_case_names_input_output_and_disposition(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertTrue(case["input"] and case["expected_output"] and case["disposition"])

    def test_two_tenants_share_logical_and_entity_ids(self):
        devices = DATA["seed"]["device"]
        self.assertEqual(len({d["tenant_id"] for d in devices}), 2)
        self.assertEqual(len({d["device_id"] for d in devices}), 1)
        self.assertEqual(len({d["logical_device_id"] for d in devices}), 1)
        self.assertEqual(run("same-logical-and-entity-ids-two-tenants"), [])

    def test_pooled_session_reset_and_membership_change(self):
        self.assertEqual(run("pooled-session-reset"), [])
        self.assertEqual(run("membership-change-keeps-observations"), [])


class NegativeControls(unittest.TestCase):
    """Weakened implementations must fail, proving the checks detect the defect."""

    def test_pool_without_reset_leaks_and_is_caught(self):
        failures = run("pooled-session-reset", reset=False)
        self.assertTrue(failures)

    def test_tenant_blind_reads_are_caught(self):
        original = tm.Connection._visible
        tm.Connection._visible = lambda self, relation, where: [
            r for r in self.store[relation] if all(r.get(k) == v for k, v in where.items())]
        try:
            failures = run("same-logical-and-entity-ids-two-tenants")
        finally:
            tm.Connection._visible = original
        self.assertTrue(failures)

    def test_sql_drift_is_caught(self):
        drifts = {
            "no FORCE": SQL.replace("ALTER TABLE device FORCE ROW LEVEL SECURITY;\n", ""),
            "no NULLIF": SQL.replace("ON observation\n    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)",
                                     "ON observation\n    USING (tenant_id = current_setting('uad.tenant_id')::uuid)"),
            "untenanted FK": SQL.replace("FOREIGN KEY (tenant_id, device_id) REFERENCES device (tenant_id, device_id)",
                                         "FOREIGN KEY (device_id) REFERENCES device (device_id)"),
        }
        for label, weak in drifts.items():
            with self.subTest(label):
                self.assertNotEqual(weak, SQL)
                self.assertTrue(tm.check_sql(MODEL, weak))


if __name__ == "__main__":
    unittest.main()
