"""Tests for the shared device support contract (UAD-E07-WP08-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory and is imported flat after inserting its directory into
sys.path (repo convention).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "user-data").is_dir(), "repo root resolution is off"

from shared_device_support import SharedDeviceStore  # noqa: E402

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "shared-device-support.json"
)


def _store(fixture: dict) -> SharedDeviceStore:
    accounts = {(a["tenant_id"], a["account_id"]): a["state"] for a in fixture["accounts"]}
    devices = {d["device_uuid"]: {"tenant_id": d["tenant_id"], "status": d["status"], "history": list(d["history"])}
               for d in fixture["devices"]}
    tenant_roles = {(r["tenant_id"], r["account_id"]): r["role"] for r in fixture["tenant_roles"]}
    return SharedDeviceStore(accounts=accounts, devices=devices, tenant_roles=tenant_roles)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        store = _store(fixture)
        asset_facts: list[dict | None] = []
        for position, operation in enumerate(case["ops"]):
            result = store.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                asset_facts.append(None)
                continue
            if "sighting_accounts" in expect:
                accounts = [s["account_id"] for s in result["sightings"]]
                assert accounts == expect["sighting_accounts"], case_id
            if "sighting_apps" in expect:
                apps = [s["data"].get("app") for s in result["sightings"]]
                assert apps == expect["sighting_apps"], case_id
            if expect.get("no_sighting_keys"):
                facts = result["asset_facts"]
                assert "sightings" not in facts, case_id
                for key in ("app", "sighting_id", "account_id"):
                    assert key not in json.dumps(facts), f"{case_id}: {key}"
            if "catalog_refs" in expect:
                assert result["asset_facts"]["catalog_refs"] == expect["catalog_refs"], case_id
            if "asset_facts" in result:
                asset_facts.append(result["asset_facts"])
            else:
                asset_facts.append(None)
            if "same_asset_facts_as" in expect:
                other = asset_facts[expect["same_asset_facts_as"]]
                assert other is not None, case_id
                if "asset_facts" in result:
                    assert result["asset_facts"] == other, case_id


def test_shared_catalog_refs_are_immutable() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    store = _store(fixture)
    store.apply({"operation": "seed_device", "device_uuid": "dev-lab-syn-1", "tenant_id": "tenant-syn-a",
                 "inventory": {"os_name": "SynthOS"}})
    store.apply({"operation": "grant", "tenant_id": "tenant-syn-a", "device_uuid": "dev-lab-syn-1",
                 "account_id": "acct-user-1", "role": "primary_user", "actor": "acct-admin",
                 "reason": "synthetic", "at": "2026-06-01T00:00:00Z"})
    first = store.apply({"operation": "link_catalog_ref",
                         "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-admin"},
                         "device_uuid": "dev-lab-syn-1", "ref_kind": "hardware_catalog_id",
                         "ref_value": "hw-syn-original"})
    assert first["disposition"] == "accepted"
    changed = store.apply({"operation": "link_catalog_ref",
                           "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-admin"},
                           "device_uuid": "dev-lab-syn-1", "ref_kind": "hardware_catalog_id",
                           "ref_value": "hw-syn-replacement"})
    assert changed["disposition"] == "refused"
    assert changed["reason"] == "catalog_ref_immutable"
    same = store.apply({"operation": "link_catalog_ref",
                        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-admin"},
                        "device_uuid": "dev-lab-syn-1", "ref_kind": "hardware_catalog_id",
                        "ref_value": "hw-syn-original"})
    assert same["disposition"] == "accepted"


def test_sightings_never_cross_users_or_tenants() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    store = _store(fixture)
    store.apply({"operation": "seed_device", "device_uuid": "dev-lab-syn-1", "tenant_id": "tenant-syn-a",
                 "inventory": {"os_name": "SynthOS"}})
    for account, role in (("acct-user-1", "primary_user"), ("acct-user-2", "shared_user")):
        store.apply({"operation": "grant", "tenant_id": "tenant-syn-a", "device_uuid": "dev-lab-syn-1",
                     "account_id": account, "role": role, "actor": "acct-admin",
                     "reason": "synthetic", "at": "2026-06-01T00:00:00Z"})
    store.apply({"operation": "record_sighting",
                 "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
                 "device_uuid": "dev-lab-syn-1", "sighting_id": "sg-a", "data": {"app": "app-a"},
                 "recorded_at": "2026-06-02T00:00:00Z"})
    user2_view = store.apply({"operation": "view_sightings",
                              "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-2"},
                              "device_uuid": "dev-lab-syn-1"})
    assert user2_view["sightings"] == []
    tenant_b = store.apply({"operation": "view_sightings",
                            "claim": {"tenant_id": "tenant-syn-b", "account_id": "acct-b-user"},
                            "device_uuid": "dev-lab-syn-1"})
    assert tenant_b["disposition"] == "refused"
    assert tenant_b["reason"] == "cross_user_or_unknown"


def test_removal_fails_closed_and_keeps_other_associations() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    store = _store(fixture)
    store.apply({"operation": "seed_device", "device_uuid": "dev-lab-syn-1", "tenant_id": "tenant-syn-a",
                 "inventory": {"os_name": "SynthOS"}})
    store.apply({"operation": "grant", "tenant_id": "tenant-syn-a", "device_uuid": "dev-lab-syn-1",
                 "account_id": "acct-user-1", "role": "primary_user", "actor": "acct-admin",
                 "reason": "synthetic", "at": "2026-06-01T00:00:00Z"})
    store.apply({"operation": "grant", "tenant_id": "tenant-syn-a", "device_uuid": "dev-lab-syn-1",
                 "account_id": "acct-user-2", "role": "shared_user", "actor": "acct-admin",
                 "reason": "synthetic", "at": "2026-06-01T00:00:00Z"})
    revoked = store.apply({"operation": "revoke", "tenant_id": "tenant-syn-a", "association_id": "assoc-1",
                           "actor": "acct-admin", "reason": "removal", "at": "2026-06-03T00:00:00Z"})
    assert revoked["disposition"] == "accepted"
    removed_view = store.apply({"operation": "view_inventory",
                                "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
                                "device_uuid": "dev-lab-syn-1"})
    assert removed_view["disposition"] == "refused"
    assert removed_view["reason"] == "cross_user_or_unknown"
    remaining = store.apply({"operation": "view_inventory",
                             "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-2"},
                             "device_uuid": "dev-lab-syn-1"})
    assert remaining["disposition"] == "accepted"
