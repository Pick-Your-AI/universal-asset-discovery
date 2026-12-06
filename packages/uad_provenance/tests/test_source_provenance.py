"""Synthetic tests for UAD-E02-WP11-T01 (#253). Run with PYTHONPATH=packages."""
import json
import unittest
from pathlib import Path

from uad_provenance import source_provenance as sp

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests/fixtures/planning/e02/provenance.json"
CASES = {c["name"]: c for c in json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]}
A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
RAW = b"<coproc_cuda><name>Example GPU X</name><hostname>synthetic-host-a</hostname></coproc_cuda>"
ORIGIN = {"kind": "device_local", "tenant_id": A, "device_id": "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b",
          "collector": "boinc", "locator": "boinc/client_state.xml"}
PERM = {"tenant_id": A, "purpose": "passive_discovery", "allowed_roles": ["provenance_auditor"]}


class Fixture(unittest.TestCase):
    def test_every_case_behaves_as_declared(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertEqual(sp.run_case(case), [])

    def test_required_case_present(self):
        self.assertIn("trace-gpu-record-to-raw-hash", CASES)
        self.assertIn("negative-cross-tenant-evidence-rejected", CASES)


class Separation(unittest.TestCase):
    def setUp(self):
        self.store = sp.ProvenanceStore()
        self.raw = self.store.put_raw(A, "src", "rec-1", ORIGIN, RAW, PERM, retain=True)
        self.projection = self.store.project(
            A, self.raw, {"id": "p", "version": "1.0.0"},
            {"gpu": {"model": "Example GPU X"}, "host": {"hostname": "synthetic-host-a"}},
            ["host.hostname"], PERM)

    def test_projection_holds_no_redacted_value_or_raw_bytes(self):
        text = json.dumps(self.projection)
        self.assertNotIn("synthetic-host-a", text)
        self.assertNotIn("<coproc_cuda>", text)
        self.assertEqual(self.projection["fields"]["host"]["hostname"], {"redacted": True})
        self.assertEqual(self.projection["redacted_fields"], ["host.hostname"])

    def test_lineage_and_match_id(self):
        self.assertEqual(self.projection["lineage"], [sp.sha256(RAW), self.projection["projection_digest"]])
        self.assertEqual(self.raw["match_id"], sp.match_id(A, "src", "rec-1", sp.sha256(RAW)))
        self.assertTrue(self.raw["match_id"].startswith(f"uad-match-v1/{A}/"))

    def test_permission_context_must_match_tenant(self):
        with self.assertRaises(sp.ProvenanceError):
            sp.ProvenanceStore().put_raw(A, "src", "rec", ORIGIN, RAW, dict(PERM, tenant_id="other"), True)


class NegativeControls(unittest.TestCase):
    """Weakened stores must fail their fixture case."""

    def run_with(self, attribute, replacement, case):
        original = getattr(sp.ProvenanceStore, attribute)
        setattr(sp.ProvenanceStore, attribute, replacement)
        try:
            return sp.run_case(CASES[case])
        finally:
            setattr(sp.ProvenanceStore, attribute, original)

    def test_tenant_blind_raw_access_is_caught(self):
        def get_raw(self, tenant_id, role, blob_id):
            return self._blobs[blob_id]["bytes"]
        self.assertTrue(self.run_with("get_raw", get_raw, "negative-cross-tenant-evidence-rejected"))

    def test_trace_without_digest_check_is_caught(self):
        def trace(self, tenant_id, claim_id):
            claim = self._claims[claim_id]
            return {"value": claim["value"]}
        self.assertTrue(self.run_with("trace", trace, "negative-tampered-projection-detected"))

    def test_missing_redaction_is_caught(self):
        original = sp._redact
        sp._redact = lambda fields, paths: fields
        try:
            failures = sp.run_case(CASES["negative-redacted-field-cannot-be-claimed"])
        finally:
            sp._redact = original
        self.assertTrue(failures)


if __name__ == "__main__":
    unittest.main()
