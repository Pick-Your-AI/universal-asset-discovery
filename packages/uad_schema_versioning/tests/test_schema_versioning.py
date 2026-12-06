"""Synthetic tests for UAD-E02-WP12-T01 (#255). Run with PYTHONPATH=packages."""
import copy
import json
import unittest
from pathlib import Path

from uad_schema_versioning import schema_versioning as sv

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests/fixtures/planning/e02/schema-versions.json"
DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
CASES = {c["name"]: c for c in DATA["cases"]}
AT = "2026-06-15T00:00:00+00:00"
S = "uad.synthetic-sample"


def registry(name):
    return sv.Registry(DATA["registries"][name])


class Fixture(unittest.TestCase):
    def test_all_cases_behave_as_declared(self):
        self.assertEqual(sv.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_incompatible_versions_parked_without_loss_and_defaults_applied(self):
        case = CASES["reader-n-processes-mixed-queue"]
        queue = [DATA["envelopes"][e] for e in case["queue"]]
        before = copy.deepcopy(queue)
        result = sv.process_queue(queue, registry(case["registry"]), case["reader"], AT)
        self.assertEqual(len(result["accepted"]) + len(result["parked"]), len(queue))
        self.assertEqual(queue, before)
        for parked in result["parked"]:
            self.assertEqual(parked["envelope"], DATA["envelopes"][parked["envelope_id"]])
        defaults = DATA["registries"][case["registry"]]["versions"][2]["defaults"]
        older = next(a for a in result["accepted"] if a["envelope_id"] == "e-n-minus-1")
        self.assertEqual(older["record"]["quality"], defaults["quality"])
        self.assertEqual(older["log"], [{"op": "default", "field": "quality", "value": defaults["quality"], "from": f"{S}@1.1.0"}])

    def test_n_minus_1_n_n_plus_1_rollback_plan(self):
        failures = sv.run_fixture(FIXTURE)
        for name in ("reader-n-processes-mixed-queue", "replay-parked-after-registry-learns-major-2",
                     "rollback-reader-to-n-minus-1-preserves-newer-fields", "envelope-v1-cannot-become-v2"):
            with self.subTest(name):
                self.assertIn(name, CASES)
                self.assertEqual([f for f in failures if f.startswith(name)], [])


class Rules(unittest.TestCase):
    def test_no_silent_coercion(self):
        reg = registry("reader-knows-n-1-and-n")
        for bad in ("8", True, 8.5):
            with self.subTest(repr(bad)):
                with self.assertRaises(sv.VersionRejected) as error:
                    reg.read({"schema_version": f"{S}@1.2.0", "sample_id": "s", "value": bad}, f"{S}@1.2.0", AT)
                self.assertEqual(error.exception.reason, "type_mismatch")

    def test_conversion_log_is_bounded(self):
        definition = copy.deepcopy(DATA["registries"]["reader-knows-major-2"])
        steps = [{"op": "default", "field": f"extra_{i}", "value": i} for i in range(sv.MAX_LOG_ENTRIES + 1)]
        definition["converters"] = [{"family": S, "from_major": 1, "to_major": 2, "steps": steps}]
        with self.assertRaises(sv.VersionRejected) as error:
            sv.Registry(definition).read(DATA["envelopes"]["e-n"]["payload"], f"{S}@2.0.0", AT)
        self.assertEqual(error.exception.reason, "conversion_log_limit")

    def test_schema_id_is_strict_semver_core(self):
        self.assertEqual(sv.parse_schema_id(f"{S}@1.2.0"), (S, (1, 2, 0)))
        for bad in (f"{S}@1.2", f"{S}@01.2.0", f"{S}@1.2.0-rc.1", "1.2.0", f"Upper@1.0.0"):
            with self.subTest(bad):
                with self.assertRaises(sv.VersionRejected):
                    sv.parse_schema_id(bad)


class NegativeControls(unittest.TestCase):
    """Weakened implementations must fail the fixture."""

    def patched(self, owner, name, replacement):
        original = getattr(owner, name)
        setattr(owner, name, replacement)
        try:
            return sv.run_fixture(FIXTURE)
        finally:
            setattr(owner, name, original)

    def test_dropping_unknown_fields_is_caught(self):
        original = sv.Registry.read

        def drop(self, record, reader_id, at):
            data, log = original(self, record, reader_id, at)
            data.pop("unknown_fields", None)
            return data, log
        failures = self.patched(sv.Registry, "read", drop)
        self.assertTrue(any("rollback-reader" in f for f in failures))

    def test_coercing_types_is_caught(self):
        original = sv._type_ok
        failures = self.patched(sv, "_type_ok", lambda value, name: True if value == "8" else original(value, name))
        self.assertTrue(any("reader-n-processes-mixed-queue" in f for f in failures))

    def test_dropping_rejected_envelopes_is_caught(self):
        original = sv.process_queue

        def lossy(queue, reg, reader_id, at):
            result = original(queue, reg, reader_id, at)
            result["parked"] = []
            return result
        failures = self.patched(sv, "process_queue", lossy)
        self.assertTrue(any("envelopes lost" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
