"""Synthetic tests for UAD-E02-WP03-T01 (#237). SQLite in memory; no PostgreSQL server."""
import copy
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/user-data.json"

_spec = importlib.util.spec_from_file_location("uad_user_data_model", HERE / "user_data_model.py")
udm = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = udm
_spec.loader.exec_module(udm)

MODEL = udm.load_model()
SQL = udm.SQL_PATH.read_text(encoding="utf-8")
FIXTURE_DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {case["name"]: case for case in FIXTURE_DATA["cases"]}


class ModelMatchesSql(unittest.TestCase):
    def test_model_and_sql_agree(self):
        self.assertEqual(udm.check_model(MODEL, SQL), [])

    def test_every_relation_has_keys_purpose_and_visibility(self):
        for name, rel in MODEL["relations"].items():
            with self.subTest(name):
                self.assertTrue(rel["purpose"] and rel["visibility"])
                self.assertEqual(rel["primary_key"][0], "tenant_id")
                for fk in rel["foreign_keys"]:
                    self.assertEqual(fk["columns"][0], "tenant_id")


class RequiredCases(unittest.TestCase):
    def test_all_fixture_cases_behave_as_declared(self):
        self.assertEqual(udm.run_fixture(FIXTURE, MODEL, SQL), [])

    def test_cross_tenant_association_and_destructive_consent_rewrite_rejected(self):
        for name in ("negative-cross-tenant-association-device",
                     "negative-cross-tenant-association-member",
                     "negative-destructive-consent-update",
                     "negative-destructive-consent-delete"):
            with self.subTest(name):
                error = udm.run_case(MODEL, SQL, FIXTURE_DATA["seed"], CASES[name]["sql"])
                self.assertIsNotNone(error)
                self.assertIn(CASES[name]["error_contains"], error)

    def test_fixture_ids_are_synthetic_uuids(self):
        text = FIXTURE.read_text(encoding="utf-8")
        for literal in re.findall(r"'([0-9a-f-]{36})'", text):
            self.assertRegex(literal, r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


class CheckerCatchesDrift(unittest.TestCase):
    """Negative controls: a weakened model or SQL must be reported."""

    def test_untenanted_foreign_key_reported(self):
        weak = SQL.replace(
            "FOREIGN KEY (tenant_id, device_id) REFERENCES device (tenant_id, device_id),\n    CHECK",
            "FOREIGN KEY (device_id) REFERENCES device (device_id),\n    CHECK")
        self.assertNotEqual(weak, SQL)
        self.assertTrue(udm.check_model(MODEL, weak))

    def test_missing_postgres_trigger_reported(self):
        weak = SQL.replace("BEFORE UPDATE OR DELETE ON consent_event", "BEFORE INSERT ON consent_event")
        self.assertTrue(any("append-only" in p for p in udm.check_model(MODEL, weak)))

    def test_catalog_foreign_key_reported(self):
        weak = SQL.replace("software_catalog_id uuid,",
                           "software_catalog_id uuid REFERENCES software_catalog.release (id),")
        self.assertTrue(any("catalog schema" in p for p in udm.check_model(MODEL, weak)))

    def test_without_append_only_the_rewrite_case_fails(self):
        weak = copy.deepcopy(MODEL)
        weak["relations"]["consent_event"]["append_only"] = False
        failures = udm.run_fixture(FIXTURE, weak, SQL)
        self.assertTrue(any("negative-destructive-consent-update" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
