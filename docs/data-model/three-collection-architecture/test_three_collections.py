"""Synthetic contract tests for UAD-E02-WP02-T01 (#235). No database is used."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/collections.json"

_spec = importlib.util.spec_from_file_location("uad_three_collections", HERE / "three_collections.py")
tc = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = tc
_spec.loader.exec_module(tc)

CONTRACT = tc.load_contract()
CASES = {case["name"]: case for case in json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]}
POSITIVE = CASES["two-tenants-one-public-product"]["dataset"]


def codes(dataset):
    return {v.code for v in tc.validate_dataset(dataset, CONTRACT)}


class ContractShape(unittest.TestCase):
    def test_three_schemas_with_owner_and_migration_boundary(self):
        self.assertEqual(set(CONTRACT["schemas"]), {"user_data", "hardware_catalog", "software_catalog"})
        for name, schema in CONTRACT["schemas"].items():
            self.assertTrue(schema["owner_role"].endswith(f"{name}_owner"))
            self.assertEqual(schema["migration_dir"], f"database/migrations/{name}")
            self.assertEqual(schema["tenant_scoped"], name == "user_data")
        self.assertFalse(CONTRACT["cross_schema_foreign_keys"])

    def test_references_only_leave_user_data(self):
        self.assertEqual({r["from"] for r in CONTRACT["references"]}, {"user_data"})


class FixtureCases(unittest.TestCase):
    def test_every_fixture_case_matches_its_expectation(self):
        self.assertEqual(tc.run_fixture(FIXTURE, CONTRACT), [])

    def test_two_tenants_share_one_product_but_no_device(self):
        self.assertEqual(codes(POSITIVE), set())
        observations = POSITIVE["user_data"]["hardware_observation"]
        products = {o["hardware_catalog_id"] for o in observations}
        self.assertEqual(len(products), 1)
        self.assertEqual(len({o["tenant_id"] for o in observations}), 2)
        devices = POSITIVE["user_data"]["device"]
        by_tenant = {}
        for device in devices:
            by_tenant.setdefault(device["tenant_id"], set()).add(device["id"])
        tenant_a, tenant_b = by_tenant.values()
        self.assertFalse(tenant_a & tenant_b)

    def test_negative_controls_fire_their_codes(self):
        for name, case in CASES.items():
            if case["expect"] == "reject":
                with self.subTest(name):
                    self.assertTrue(set(case["expect_codes"]) <= codes(case["dataset"]))


class Mutations(unittest.TestCase):
    def mutated(self):
        return copy.deepcopy(POSITIVE)

    def test_cross_tenant_device_reference_rejected(self):
        data = self.mutated()
        obs = data["user_data"]["hardware_observation"]
        obs[1]["device_id"] = obs[0]["device_id"]
        self.assertIn("cross_tenant_reference", codes(data))

    def test_catalog_to_catalog_or_reverse_reference_rejected(self):
        data = self.mutated()
        data["hardware_catalog"]["product_model"][0]["software_catalog_id"] = (
            data["software_catalog"]["release"][0]["id"])
        self.assertIn("reference_direction", codes(data))

    def test_catalog_device_field_rejected(self):
        data = self.mutated()
        data["software_catalog"]["release"][0]["device_id"] = data["user_data"]["device"][0]["id"]
        self.assertIn("catalog_forbidden_field", codes(data))

    def test_dangling_catalog_reference_rejected(self):
        data = self.mutated()
        data["user_data"]["software_installation"][0]["software_catalog_id"] = "f30fe172-c378-48f6-894c-16a592857c55"
        self.assertIn("dangling_reference", codes(data))

    def test_user_data_without_tenant_rejected(self):
        data = self.mutated()
        del data["user_data"]["device"][0]["tenant_id"]
        self.assertIn("missing_tenant", codes(data))

    def test_undeclared_schema_rejected(self):
        data = self.mutated()
        data["public"] = {"device": [{"id": "x"}]}
        self.assertIn("unknown_schema", codes(data))


class MigrationBoundary(unittest.TestCase):
    def test_own_schema_migration_accepted(self):
        sql = "CREATE TABLE hardware_catalog.product_model (id uuid PRIMARY KEY);"
        self.assertEqual(tc.validate_migration_sql("hardware_catalog", sql, CONTRACT), [])

    def test_cross_schema_foreign_key_rejected(self):
        sql = ("CREATE TABLE user_data.hardware_observation (hardware_catalog_id uuid "
               "REFERENCES hardware_catalog.product_model (id));")
        found = tc.validate_migration_sql("user_data", sql, CONTRACT)
        self.assertEqual([v.code for v in found], ["cross_schema_migration"])


if __name__ == "__main__":
    unittest.main()
