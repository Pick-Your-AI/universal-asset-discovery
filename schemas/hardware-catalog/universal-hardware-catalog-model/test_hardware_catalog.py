"""Synthetic tests for UAD-E02-WP04-T01 (#239). No database, no network."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/hardware-catalog.json"

_spec = importlib.util.spec_from_file_location("uad_hardware_catalog", HERE / "hardware_catalog.py")
hc = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = hc
_spec.loader.exec_module(hc)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CATALOG = DATA["catalog"]
CONTRACT = hc.load_contract()


class Fixture(unittest.TestCase):
    def test_catalog_valid_and_every_negative_case_rejected(self):
        self.assertEqual(hc.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_equal_titles_across_vendors_are_distinct_products(self):
        titled = [p for p in CATALOG["products"] if p["title"] == "Model X100"]
        self.assertEqual(len(titled), 2)
        self.assertEqual(len({p["vendor_id"] for p in titled}), 2)
        self.assertEqual(len({p["id"] for p in titled}), 2)

    def test_distinct_revisions_of_one_product(self):
        revisions = [r for r in CATALOG["revisions"] if r["product_id"] == "uad-hw-prod:example-silicon/model-x100"]
        labels = sorted(r["revision_label"] for r in revisions if r["revision_status"] == "evidenced")
        self.assertEqual(labels, ["A0", "B1"])
        self.assertEqual([r["revision_label"] for r in revisions if r["revision_status"] == "unresolved"], [None])

    def test_no_serials_anywhere_in_the_catalog(self):
        self.assertEqual(list(hc._leaks(CATALOG, "$", CONTRACT)), [])
        self.assertNotIn("serial", json.dumps(CATALOG).lower())


class UnknownsAndUnits(unittest.TestCase):
    def test_unknown_values_are_explicit_rows(self):
        unknown = [s for s in CATALOG["specifications"] if s["value_status"] == "unknown"]
        self.assertTrue(unknown)
        self.assertTrue(all(s["value"] is None for s in unknown))

    def test_every_spec_uses_the_normalized_unit(self):
        for spec in CATALOG["specifications"]:
            self.assertEqual(spec["unit"], CONTRACT["spec_units"][spec["name"]])

    def test_all_evidence_is_rights_cleared_or_synthetic(self):
        for name, records in CATALOG.items():
            for record in records:
                for item in record["evidence"]:
                    self.assertIn(item["rights"], CONTRACT["evidence_rights"]["publishable"])


class NegativeControls(unittest.TestCase):
    """Weakened checks must make the fixture fail."""

    def patched(self, name, replacement):
        original = getattr(hc, name)
        setattr(hc, name, replacement)
        try:
            return hc.run_fixture(FIXTURE)
        finally:
            setattr(hc, name, original)

    def test_without_leak_check_the_serial_cases_fail(self):
        failures = self.patched("_leaks", lambda value, path, contract: iter(()))
        for name in ("unit-serial-on-revision", "serial-nested-in-evidence", "device-id-on-spec", "tenant-id-on-product"):
            self.assertTrue(any(f.startswith(name) for f in failures), name)

    def test_without_rights_check_the_rights_cases_fail(self):
        failures = self.patched("_evidence_errors", lambda where, evidence, contract: [])
        for name in ("evidence-rights-not-cleared", "evidence-rights-unknown", "cleared-evidence-without-terms"):
            self.assertTrue(any(f.startswith(name) for f in failures), name)


if __name__ == "__main__":
    unittest.main()
