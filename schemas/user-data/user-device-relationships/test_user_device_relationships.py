"""Synthetic tests for UAD-E02-WP07-T01 (#245). No database."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE = ROOT / "tests/fixtures/planning/e02/user-device.json"

_spec = importlib.util.spec_from_file_location("uad_user_device_relationships", HERE / "user_device_relationships.py")
udr = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = udr
_spec.loader.exec_module(udr)

DATA = json.loads(FIXTURE.read_text(encoding="utf-8"))
SCENARIOS = {s["name"]: s for s in DATA["scenarios"]}


def run(name):
    return udr.run_scenario(SCENARIOS[name], DATA["directory"], DATA["observations"])


class Fixture(unittest.TestCase):
    def test_every_scenario_behaves_as_declared(self):
        self.assertEqual(udr.run_fixture(FIXTURE), [])


class RequiredCase(unittest.TestCase):
    def test_revoke_keeps_other_members_data_and_hides_previous_tenants(self):
        for name in ("revoke-keeps-other-members-and-data", "cross-tenant-isolation", "previous-tenant-not-exposed"):
            with self.subTest(name):
                self.assertEqual(run(name), [])

    def test_effective_dates_and_history(self):
        for name in ("owner-and-observer-history-windows", "owner-may-grant-earlier-history",
                     "ownership-transfer-preserves-history", "guards"):
            with self.subTest(name):
                self.assertEqual(run(name), [])

    def test_audit_events_are_immutable(self):
        directory = udr.Directory(devices={"d": "t"}, members={("t", "m"): ("2026-01-01T00:00:00+00:00", None)})
        ledger = udr.RelationshipLedger(directory)
        ledger.grant("t", "r", "d", "m", "owner", "2026-01-01T00:00:00+00:00", "enrollment", "enrolled")
        with self.assertRaises(AttributeError):
            ledger.events[0].action = "revoked"


class NegativeControls(unittest.TestCase):
    """Weakened ledgers must fail their scenario."""

    def patched(self, name, replacement, scenario):
        original = getattr(udr.RelationshipLedger, name)
        setattr(udr.RelationshipLedger, name, replacement)
        try:
            return run(scenario)
        finally:
            setattr(udr.RelationshipLedger, name, original)

    def test_revoke_that_ends_every_relationship_is_caught(self):
        original = udr.RelationshipLedger.revoke

        def revoke_all(self, tenant_id, relationship_id, at, actor, reason):
            device = self._relationships[relationship_id].device_id
            for rel in list(self._relationships.values()):
                if rel.device_id == device and rel.revoked_at is None:
                    original(self, tenant_id, rel.relationship_id, at, actor, reason)
        self.assertTrue(self.patched("revoke", revoke_all, "revoke-keeps-other-members-and-data"))

    def test_tenant_blind_device_check_is_caught(self):
        self.assertTrue(self.patched("_device", lambda self, tenant_id, device_id: None, "cross-tenant-isolation"))

    def test_new_owner_inheriting_old_history_is_caught(self):
        original = udr.RelationshipLedger.transfer_owner

        def inherit(self, tenant_id, device_id, new_relationship_id, new_member_id, at, actor, reason):
            old = self._active(tenant_id, device_id, at, kind="owner")[0]
            result = original(self, tenant_id, device_id, new_relationship_id, new_member_id, at, actor, reason)
            self._relationships[new_relationship_id].history_from = old.history_from
            return result
        self.assertTrue(self.patched("transfer_owner", inherit, "ownership-transfer-preserves-history"))


if __name__ == "__main__":
    unittest.main()
