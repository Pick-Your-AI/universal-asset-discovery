"""Synthetic tests for UAD-E02-WP09-T01 (#249). Run with PYTHONPATH=packages (uses the merged #278 resolver)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = HERE / "install-links.json"

_spec = importlib.util.spec_from_file_location("uad_install_relationships", HERE / "install_relationships.py")
ir = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ir
_spec.loader.exec_module(ir)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
SOFTWARE = json.loads((ROOT / DATA["catalog_source"]).read_text(encoding="utf-8"))["catalog"]
CATALOG_IDS = ir.catalog_ids_of(SOFTWARE)
SCENARIOS = {s["name"]: s for s in DATA["scenarios"]}
A, D, S1 = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b", "b418a908-a91a-4e19-aea9-6313375a8a53"


def run(*names):
    return ir.run_scenarios([SCENARIOS[n] for n in names], DATA["devices"], CATALOG_IDS)


class Fixture(unittest.TestCase):
    def test_all_scenarios_pass_and_catalog_is_unchanged(self):
        self.assertEqual(ir.run_fixture(FIXTURE, ROOT), [])


class RequiredCase(unittest.TestCase):
    def test_two_versions_stale_report_explicit_uninstall_inaccessible_source(self):
        for name in ("two-versions-on-one-device", "stale-report-does-not-move-state-back",
                     "explicit-uninstall-then-reinstall", "inaccessible-source-is-not-uninstall"):
            with self.subTest(name):
                self.assertEqual(run(name), [])

    def test_bad_item_leaves_no_partial_snapshot(self):
        ledger = ir.InstallLedger({D: A}, CATALOG_IDS)
        good = {"identity": {"purl": "pkg:pypi/example-editor@2.1.0"},
                "resolution": {"status": "resolved", "subject_id": "uad-sw-rel:example-editor-community-2.1.0"}}
        bad = {"identity": {"purl": "pkg:npm/x@1"}, "resolution": {"status": "resolved", "subject_id": "uad-sw-rel:invented"}}
        with self.assertRaises(ir.InstallError):
            ledger.report_inventory(A, D, S1, "2026-01-01T00:00:00+00:00", "o1", True, True, [good, bad])
        self.assertEqual(ledger.instances, [])


class WithMergedResolver(unittest.TestCase):
    def test_resolver_links_known_purl_and_leaves_unknown_unmatched(self):
        try:
            from uad_catalog_resolution import build_catalog_index, resolve_observation
        except ImportError:
            self.skipTest("run with PYTHONPATH=packages")
        hardware = json.loads((ROOT / "tests/fixtures/planning/e02/hardware-catalog.json").read_text(encoding="utf-8"))["catalog"]
        index = build_catalog_index(hardware, SOFTWARE)
        items = []
        for purl in ("pkg:pypi/example-editor@2.1.0", "pkg:pypi/example-editor@2.0.0"):
            resolution = resolve_observation({"tenant_id": A, "observation_id": purl,
                                              "identifiers": [{"namespace": "purl", "value": purl}]}, index)
            items.append({"identity": {"purl": purl}, "resolution": {"status": resolution["status"], "subject_id": resolution["subject_id"]}})
        ledger = ir.InstallLedger({D: A}, CATALOG_IDS)
        ledger.report_inventory(A, D, S1, "2026-01-01T00:00:00+00:00", "o1", True, True, items)
        self.assertEqual([(i["identity_key"], i["software_catalog_id"]) for i in ledger.view(A, D)],
                         [("pkg:pypi/example-editor@2.1.0", "uad-sw-rel:example-editor-community-2.1.0"),
                          ("pkg:pypi/example-editor@2.0.0", None)])


class NegativeControls(unittest.TestCase):
    """Weakened ledgers must fail their scenario."""

    def test_treating_inaccessible_source_as_uninstall_is_caught(self):
        original = ir.InstallLedger.report_inventory

        def eager(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, full, items):
            return original(self, tenant_id, device_id, source_id, observed_at, observation_id, True, True if not accessible else full, items)
        ir.InstallLedger.report_inventory = eager
        try:
            self.assertTrue(run("inaccessible-source-is-not-uninstall"))
        finally:
            ir.InstallLedger.report_inventory = original

    def test_missing_stale_guard_is_caught(self):
        original = ir.InstallLedger._latest_evidence
        ir.InstallLedger._latest_evidence = lambda self, instance: ir._t("2000-01-01T00:00:00+00:00")
        try:
            self.assertTrue(run("stale-report-does-not-move-state-back"))
        finally:
            ir.InstallLedger._latest_evidence = original

    def test_identity_without_version_merges_versions_and_is_caught(self):
        original = ir.identity_key
        ir.identity_key = lambda identity: original(identity).split("@")[0]
        try:
            self.assertTrue(run("two-versions-on-one-device"))
        finally:
            ir.identity_key = original


if __name__ == "__main__":
    unittest.main()
