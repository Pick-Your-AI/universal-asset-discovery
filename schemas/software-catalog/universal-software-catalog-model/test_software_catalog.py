"""Synthetic tests for UAD-E02-WP05-T01 (#241). No database, no network."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/software-catalog.json"

_spec = importlib.util.spec_from_file_location("uad_software_catalog", HERE / "software_catalog.py")
sc = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = sc
_spec.loader.exec_module(sc)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CATALOG = DATA["catalog"]


class Fixture(unittest.TestCase):
    def test_catalog_valid_and_every_negative_case_rejected(self):
        self.assertEqual(sc.run_fixture(FIXTURE), [])


class VersionReuse(unittest.TestCase):
    def test_same_version_across_os_is_one_release_with_many_packages(self):
        community = "uad-sw-rel:example-editor-community-2.1.0"
        packages = [p for p in CATALOG["packages"] if p["release_id"] == community]
        self.assertEqual({p["os"] for p in packages}, {"linux", "any", "windows"})
        self.assertEqual(len({p["id"] for p in packages}), len(packages))

    def test_same_version_across_editions_is_two_releases(self):
        releases = [r for r in CATALOG["releases"] if r["version_raw"] == "2.1.0"]
        self.assertEqual(len(releases), 2)
        self.assertEqual(len({r["edition_id"] for r in releases}), 2)

    def test_spdx_unknown_values_are_kept_and_blocked(self):
        unknown = [c for c in CATALOG["license_claims"] if c["status"] != "resolved"]
        self.assertEqual({c["status"] for c in unknown}, {"unresolved", "noassertion", "conflicting"})
        self.assertTrue(all(c["redistribution"] != "allowed_with_notices" for c in unknown))

    def test_superseded_claim_stays_and_newer_claim_is_current(self):
        ids = {c["id"] for c in CATALOG["license_claims"]}
        self.assertIn("uad-sw-lic:community-2.1.0-a", ids)
        current = sc.current_license(CATALOG, "uad-sw-rel:example-editor-community-2.1.0")
        self.assertEqual(current["id"], "uad-sw-lic:community-2.1.0-b")


class Identifiers(unittest.TestCase):
    def test_canonical_purl_is_idempotent(self):
        for package in CATALOG["packages"]:
            with self.subTest(package["id"]):
                self.assertEqual(sc.canonical_purl(package["id"]), package["id"])
                self.assertEqual(sc.canonical_purl(sc.canonical_purl(package["id"])), package["id"])

    def test_spdx_syntax(self):
        good = ["MIT", "GPL-2.0-only OR Apache-2.0", "(MIT AND BSD-3-Clause) OR GPL-3.0-or-later WITH Classpath-exception-2.0",
                "LicenseRef-example-eula"]
        bad = ["", "MIT AND", "MIT OR OR GPL-2.0-only", "(MIT", "and MIT", "MIT)"]
        for expression in good:
            self.assertTrue(sc.spdx_syntax_ok(expression), expression)
        for expression in bad:
            self.assertFalse(sc.spdx_syntax_ok(expression), expression)


class NegativeControls(unittest.TestCase):
    """Weakened checks must make the fixture fail."""

    def patched(self, name, replacement):
        original = getattr(sc, name)
        setattr(sc, name, replacement)
        try:
            return sc.run_fixture(FIXTURE)
        finally:
            setattr(sc, name, original)

    def test_without_leak_check_the_leak_cases_fail(self):
        failures = self.patched("_leaks", lambda value, path, contract: iter(()))
        for name in ("install-id-leak", "tenant-id-leak", "nested-serial-leak", "device-id-leak"):
            self.assertTrue(any(f.startswith(name) for f in failures), name)

    def test_without_canonicalization_the_purl_cases_fail(self):
        failures = self.patched("canonical_purl", lambda purl: purl)
        self.assertTrue(any(f.startswith("non-canonical-purl-case") for f in failures))
        self.assertTrue(any(f.startswith("non-canonical-purl-qualifier-order") for f in failures))


if __name__ == "__main__":
    unittest.main()
