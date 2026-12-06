"""Synthetic tests for UAD-E02-WP10-T01 (#251). No database, no network."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/envelope.json"
V1 = json.loads((ROOT / "schemas/observations/v1.json").read_text(encoding="utf-8"))

_spec = importlib.util.spec_from_file_location("uad_observation_envelope", HERE / "observation_envelope.py")
oe = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = oe
_spec.loader.exec_module(oe)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c["envelope"] for c in DATA["cases"]}
BASE = CASES["inline-raw-synchronized"]


class Fixture(unittest.TestCase):
    def test_all_cases_and_batches_behave_as_declared(self):
        self.assertEqual(oe.run_fixture(FIXTURE), [])

    def test_valid_and_invalid_examples_present(self):
        expects = {c["expect"] for c in DATA["cases"]}
        self.assertEqual(expects, {"accept", "reject"})


class ReferencesV1(unittest.TestCase):
    def test_every_v1_field_is_kept(self):
        v2 = json.loads(oe.SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertLessEqual(set(V1["properties"]), set(v2["properties"]))

    def test_v1_definitions_are_applied_through_ref(self):
        bad = copy.deepcopy(BASE)
        bad["device_id"] = "not-a-uuid"
        self.assertTrue(any("device_id: not a uuid" in e for e in oe.schema_errors(bad)))
        bad = copy.deepcopy(BASE)
        bad["source_record_id"] = "x" * 257
        self.assertTrue(any("source_record_id" in e for e in oe.schema_errors(bad)))

    def test_v1_schema_version_is_not_accepted_as_v2(self):
        old = copy.deepcopy(BASE)
        old["schema_version"] = "1.0.0"
        self.assertTrue(oe.schema_errors(old))


class RequiredCases(unittest.TestCase):
    def test_out_of_order_arrival_is_ordered_by_observed_time(self):
        batch = DATA["batches"][0]
        arrival = oe.resolve_arrival(DATA, batch)
        arrival_ids = [e["observation_id"] for e in arrival]
        self.assertNotEqual(arrival_ids[:len(batch["expect_history_order"])], batch["expect_history_order"])
        result = oe.ingest_batch(arrival)
        accepted = [e for e in arrival if e["observation_id"] in result["accepted"]]
        self.assertEqual(oe.order_for_history(accepted)[0], batch["expect_history_order"])

    def test_missing_timestamp_is_never_invented(self):
        envelope = CASES["missing-observed-at-kept-null"]
        before = copy.deepcopy(envelope)
        self.assertEqual(oe.validate(envelope), [])
        self.assertEqual(envelope, before)
        ordered, unordered = oe.order_for_history([envelope, BASE])
        self.assertEqual(unordered, [envelope["observation_id"]])
        self.assertNotIn(envelope["observation_id"], ordered)

    def test_oversized_raw_reference_rejected_at_the_limit(self):
        envelope = copy.deepcopy(CASES["raw-digest-pointer"])
        envelope["raw_ref"]["size_bytes"] = oe.MAX_RAW_REF_BYTES
        self.assertEqual(oe.validate(envelope), [])
        envelope["raw_ref"]["size_bytes"] = oe.MAX_RAW_REF_BYTES + 1
        self.assertTrue(oe.validate(envelope))

    def test_oversized_inline_raw_must_move_to_a_reference(self):
        envelope = copy.deepcopy(BASE)
        envelope["raw_value"] = {"blob": "x" * oe.MAX_INLINE_RAW_BYTES}
        self.assertIn("raw_inline_too_large", oe.validate(envelope))


class IdempotencyKeys(unittest.TestCase):
    def test_key_is_tenant_qualified(self):
        a = oe.idempotency_key("7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", BASE["source_id"], "r")
        b = oe.idempotency_key("e2b94a17-6c03-4d58-8a7f-51c9d0e3b726", BASE["source_id"], "r")
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith("uad-idem-v1/7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14/"))
        self.assertEqual(a.rsplit("/", 1)[1], b.rsplit("/", 1)[1])


class NegativeControls(unittest.TestCase):
    """Weakened checks must make the fixture fail."""

    def test_without_semantic_rules_the_fixture_fails(self):
        original = oe.semantic_errors
        oe.semantic_errors = lambda envelope: []
        try:
            failures = oe.run_fixture(FIXTURE)
        finally:
            oe.semantic_errors = original
        for name in ("negative-missing-time-claims-synchronized", "negative-idempotency-key-other-tenant"):
            self.assertTrue(any(name in f for f in failures), name)

    def test_ordering_by_arrival_is_caught(self):
        original = oe.order_for_history
        oe.order_for_history = lambda envs: ([e["observation_id"] for e in envs if e["observed_at"]],
                                             [e["observation_id"] for e in envs if not e["observed_at"]])
        try:
            failures = oe.run_fixture(FIXTURE)
        finally:
            oe.order_for_history = original
        self.assertTrue(any("history order" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
