"""Offline contract tests for UAD-E07-WP08-T01-ST01 (#545).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/shared-device-support.json`` against
``schemas/user-data/shared-device-support/shared_device_support.py`` and
validates every planned positive, negative/refusal, and edge case:
- All 13 documented ST01 cases (``SD-001-TWO-USERS-SHARE-INVENTORY`` through
  ``SD-013-SIGHTING-WITHOUT-DATA-REFUSED``) match expected disposition, reason,
  shared asset facts, isolated sightings, and catalog reference invariants
- Two authorized users share device inventory and catalog refs under policy;
  per-user sightings remain strictly isolated to the recording account
- Guest entries and unassociated/cross-tenant/unknown-device reads fail closed
  (``unauthorized_actor`` for sighting writes, ``cross_user_or_unknown`` for reads)
- Reassignment and removal fail closed for revoked accounts while preserving
  remaining associations and scoping historical reads to each caller's own data
- Shared catalog references are immutable once set and idempotent on re-link

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "user-data").is_dir(), "schemas/user-data marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "shared-device-support.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "shared-device-support" / "shared_device_support.py"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "shared-device-support.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP08-T01-ST01.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e07_wp08_t01_shared_device_support", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_SD_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _SD_MOD
_MOD_SPEC.loader.exec_module(_SD_MOD)

SharedDeviceStore = _SD_MOD.SharedDeviceStore
CONTRACT_VERSION: str = _SD_MOD.CONTRACT_VERSION
COLLECTION: str = _SD_MOD.COLLECTION
VALID_REF_KINDS: tuple[str, ...] = _SD_MOD.VALID_REF_KINDS

EXPECTED_CASE_IDS = (
    "SD-001-TWO-USERS-SHARE-INVENTORY",
    "SD-002-PER-USER-SIGHTING-ISOLATION",
    "SD-003-INVENTORY-NEVER-CONTAINS-SIGHTINGS",
    "SD-004-GUEST-ENTRY-REFUSED",
    "SD-005-REASSIGNMENT-SCOPES-HISTORY",
    "SD-006-REMOVAL-FAIL-CLOSED",
    "SD-007-CATALOG-REF-IMMUTABLE",
    "SD-008-CATALOG-REF-SHARED-VISIBLE",
    "SD-009-CROSS-TENANT-REFUSED",
    "SD-010-UNKNOWN-DEVICE-REFUSED",
    "SD-011-REVOKE-UNAUTHORIZED",
    "SD-012-RECORD-SIGHTING-UNKNOWN-DEVICE",
    "SD-013-SIGHTING-WITHOUT-DATA-REFUSED",
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _build_store(fixture: dict[str, Any] | None = None) -> Any:
    data = fixture or FIXTURE_DATA
    accounts = {(a["tenant_id"], a["account_id"]): a["state"] for a in data["accounts"]}
    devices = {
        d["device_uuid"]: {
            "tenant_id": d["tenant_id"],
            "status": d["status"],
            "history": list(d["history"]),
        }
        for d in data["devices"]
    }
    tenant_roles = {(r["tenant_id"], r["account_id"]): r["role"] for r in data["tenant_roles"]}
    return SharedDeviceStore(accounts=accounts, devices=devices, tenant_roles=tenant_roles)


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    store = _build_store(FIXTURE_DATA)
    return [store.apply(op) for op in case["ops"]]


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.shared-device-support.v1"
    assert FIXTURE_DATA["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["collection"] == COLLECTION == "user_data"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

    assert isinstance(CASES, list) and len(CASES) == len(EXPECTED_CASE_IDS)
    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in shared-device-support.json"
    assert tuple(case_names) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["ops"], list) and len(case["ops"]) > 0
        assert isinstance(case["expects"], list)
        assert len(case["ops"]) == len(case["expects"]), f"ops/expects length mismatch in {case['name']}"

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "shared-device-support.json" in prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for case_id in EXPECTED_CASE_IDS:
        short_id = case_id.split("-", 2)[0] + "-" + case_id.split("-", 2)[1]
        assert short_id in doc_text, f"{short_id} missing from {DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    case_id = case["name"]
    store = _build_store(FIXTURE_DATA)
    initial_histories = copy.deepcopy({k: v["history"] for k, v in store.devices.items()})
    asset_facts: list[dict[str, Any] | None] = []

    for pos, (operation, expect) in enumerate(zip(case["ops"], case["expects"])):
        result = store.apply(operation)
        assert result["disposition"] == expect["disposition"], f"{case_id} op[{pos}]"
        assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{pos}]"

        if result["disposition"] == "refused":
            assert set(result.keys()) == {"disposition", "reason"}, f"{case_id} op[{pos}] leaked extra keys"
            asset_facts.append(None)
            continue

        if "sighting_accounts" in expect:
            accounts = [s["account_id"] for s in result["sightings"]]
            assert accounts == expect["sighting_accounts"], f"{case_id} op[{pos}]"

        if "sighting_apps" in expect:
            apps = [s["data"].get("app") for s in result["sightings"]]
            assert apps == expect["sighting_apps"], f"{case_id} op[{pos}]"

        if expect.get("no_sighting_keys"):
            facts = result["asset_facts"]
            assert "sightings" not in facts, case_id
            serialized = json.dumps(facts)
            for forbidden_key in ("app", "sighting_id", "account_id"):
                assert forbidden_key not in serialized, f"{case_id}: unexpected key {forbidden_key}"

        if "catalog_refs" in expect:
            assert result["asset_facts"]["catalog_refs"] == expect["catalog_refs"], case_id

        asset_facts.append(result.get("asset_facts"))

        if "same_asset_facts_as" in expect:
            other = asset_facts[expect["same_asset_facts_as"]]
            assert other is not None, case_id
            assert result["asset_facts"] == other, case_id

    final_histories = {k: v["history"] for k, v in store.devices.items()}
    assert final_histories == initial_histories, f"{case_id}: device history mutated unexpectedly"


def test_fixture_digest_and_replay_determinism() -> None:
    digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)

    first_run = {case["name"]: _replay_case(case) for case in CASES}
    second_run = {case["name"]: _replay_case(case) for case in CASES}
    assert first_run == second_run


def test_reassignment_historical_reads_and_regrant_scoping() -> None:
    store = _build_store()
    assert store.apply({
        "operation": "seed_device",
        "device_uuid": "dev-lab-syn-1",
        "tenant_id": "tenant-syn-a",
        "inventory": {"os_name": "SynthOS", "cpu_model": "SynthCPU"},
    })["disposition"] == "accepted"

    g1 = store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-1",
        "role": "primary_user",
        "actor": "acct-admin",
        "reason": "synthetic primary assignment",
        "at": "2026-06-01T00:00:00Z",
    })
    assert g1["disposition"] == "accepted"
    g2 = store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-2",
        "role": "shared_user",
        "actor": "acct-admin",
        "reason": "synthetic shared assignment",
        "at": "2026-06-01T00:00:00Z",
    })
    assert g2["disposition"] == "accepted"

    assert store.apply({
        "operation": "record_sighting",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-lab-syn-1",
        "sighting_id": "sg-syn-u1-before",
        "data": {"app": "example-u1-tool"},
        "recorded_at": "2026-06-02T00:00:00Z",
    })["disposition"] == "accepted"
    assert store.apply({
        "operation": "record_sighting",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-2"},
        "device_uuid": "dev-lab-syn-1",
        "sighting_id": "sg-syn-u2-before",
        "data": {"app": "example-u2-tool"},
        "recorded_at": "2026-06-02T01:00:00Z",
    })["disposition"] == "accepted"

    # Reassign primary_user from acct-user-1 to acct-user-3.
    assert store.apply({
        "operation": "revoke",
        "tenant_id": "tenant-syn-a",
        "association_id": g1["association_id"],
        "actor": "acct-admin",
        "reason": "synthetic reassignment",
        "at": "2026-06-03T00:00:00Z",
    })["disposition"] == "accepted"
    assert store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-3",
        "role": "primary_user",
        "actor": "acct-admin",
        "reason": "synthetic reassignment",
        "at": "2026-06-03T00:00:00Z",
    })["disposition"] == "accepted"

    # Revoked acct-user-1 fails closed on reads and sighting writes.
    assert store.apply({
        "operation": "view_inventory",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-lab-syn-1",
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}
    assert store.apply({
        "operation": "view_sightings",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-lab-syn-1",
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}
    assert store.apply({
        "operation": "record_sighting",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-lab-syn-1",
        "data": {"app": "post-revoke-attempt"},
        "recorded_at": "2026-06-03T01:00:00Z",
    }) == {"disposition": "refused", "reason": "unauthorized_actor"}

    # New primary user sees shared inventory, zero old sightings, and records own sighting.
    u3_inv = store.apply({
        "operation": "view_inventory",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-3"},
        "device_uuid": "dev-lab-syn-1",
    })
    assert u3_inv["disposition"] == "accepted"
    assert u3_inv["asset_facts"]["inventory"] == {"os_name": "SynthOS", "cpu_model": "SynthCPU"}
    u3_sightings = store.apply({
        "operation": "view_sightings",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-3"},
        "device_uuid": "dev-lab-syn-1",
    })
    assert u3_sightings == {"disposition": "accepted", "reason": "ok", "sightings": []}
    assert store.apply({
        "operation": "record_sighting",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-3"},
        "device_uuid": "dev-lab-syn-1",
        "sighting_id": "sg-syn-u3-after",
        "data": {"app": "example-u3-tool"},
        "recorded_at": "2026-06-04T00:00:00Z",
    })["disposition"] == "accepted"

    # Re-granting acct-user-1 as shared_user scopes historical reads strictly to acct-user-1.
    regrant = store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-1",
        "role": "shared_user",
        "actor": "acct-admin",
        "reason": "synthetic re-grant",
        "at": "2026-06-05T00:00:00Z",
    })
    assert regrant["disposition"] == "accepted"
    u1_history = store.apply({
        "operation": "view_sightings",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-lab-syn-1",
    })
    assert u1_history["disposition"] == "accepted"
    assert [s["sighting_id"] for s in u1_history["sightings"]] == ["sg-syn-u1-before"]
    assert all(s["account_id"] == "acct-user-1" for s in u1_history["sightings"])

    # Remaining shared user still sees only their own sightings.
    u2_history = store.apply({
        "operation": "view_sightings",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-2"},
        "device_uuid": "dev-lab-syn-1",
    })
    assert [s["sighting_id"] for s in u2_history["sightings"]] == ["sg-syn-u2-before"]


def test_device_administrator_and_catalog_ref_boundaries() -> None:
    store = _build_store()
    store.apply({
        "operation": "seed_device",
        "device_uuid": "dev-lab-syn-1",
        "tenant_id": "tenant-syn-a",
        "inventory": {"os_name": "SynthOS"},
    })
    # Grant acct-user-3 device-level administrator role.
    assert store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-3",
        "role": "administrator",
        "actor": "acct-admin",
        "reason": "synthetic device admin",
        "at": "2026-06-01T00:00:00Z",
    })["disposition"] == "accepted"
    assert store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-1",
        "role": "primary_user",
        "actor": "acct-user-3",
        "reason": "delegated by device admin",
        "at": "2026-06-01T01:00:00Z",
    })["disposition"] == "accepted"

    # Non-admin primary_user cannot link catalog refs; device admin can link both kinds.
    assert store.apply({
        "operation": "link_catalog_ref",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-lab-syn-1",
        "ref_kind": "hardware_catalog_id",
        "ref_value": "hw-syn-unauthorized",
    }) == {"disposition": "refused", "reason": "unauthorized_role"}

    for kind, value in (("hardware_catalog_id", "hw-syn-01"), ("software_catalog_id", "sw-syn-01")):
        assert kind in VALID_REF_KINDS
        linked = store.apply({
            "operation": "link_catalog_ref",
            "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-3"},
            "device_uuid": "dev-lab-syn-1",
            "ref_kind": kind,
            "ref_value": value,
        })
        assert linked["disposition"] == "accepted"

    # Cross-tenant admin cannot link catalog refs on tenant-syn-a device.
    assert store.apply({
        "operation": "link_catalog_ref",
        "claim": {"tenant_id": "tenant-syn-b", "account_id": "acct-b-admin"},
        "device_uuid": "dev-lab-syn-1",
        "ref_kind": "hardware_catalog_id",
        "ref_value": "hw-syn-cross-tenant",
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}

    # Invalid ref_kind or blank ref_value refused with invalid_shape.
    assert store.apply({
        "operation": "link_catalog_ref",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-admin"},
        "device_uuid": "dev-lab-syn-1",
        "ref_kind": "unsupported_catalog_id",
        "ref_value": "val-syn-1",
    }) == {"disposition": "refused", "reason": "invalid_shape"}
    assert store.apply({
        "operation": "link_catalog_ref",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-admin"},
        "device_uuid": "dev-lab-syn-1",
        "ref_kind": "hardware_catalog_id",
        "ref_value": "   ",
    }) == {"disposition": "refused", "reason": "invalid_shape"}


def test_edge_refusals_and_invalid_shapes() -> None:
    store = _build_store()

    assert store.apply({"operation": "unknown_op"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply({
        "operation": "seed_device",
        "device_uuid": "dev-unknown-syn",
        "tenant_id": "tenant-syn-a",
        "inventory": {"os_name": "SynthOS"},
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}
    assert store.apply({
        "operation": "seed_device",
        "device_uuid": "dev-lab-syn-1",
        "tenant_id": "tenant-syn-a",
        "inventory": "not-a-dict",
    }) == {"disposition": "refused", "reason": "invalid_shape"}
    assert store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-unknown-syn",
        "account_id": "acct-user-1",
        "role": "primary_user",
        "actor": "acct-admin",
        "reason": "synthetic",
        "at": "2026-06-01T00:00:00Z",
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}
    assert store.apply({
        "operation": "grant",
        "tenant_id": "tenant-syn-a",
        "device_uuid": "dev-lab-syn-1",
        "account_id": "acct-user-1",
        "role": "primary_user",
        "actor": "acct-guest",
        "reason": "synthetic",
        "at": "2026-06-01T00:00:00Z",
    }) == {"disposition": "refused", "reason": "unauthorized_role"}

    for op_name in ("record_sighting", "view_inventory", "view_sightings", "link_catalog_ref"):
        assert store.apply({
            "operation": op_name,
            "claim": "invalid-claim",
            "device_uuid": "dev-lab-syn-1",
        }) == {"disposition": "refused", "reason": "invalid_shape"}

    assert store.apply({
        "operation": "view_sightings",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-guest"},
        "device_uuid": "dev-lab-syn-1",
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}
    assert store.apply({
        "operation": "view_sightings",
        "claim": {"tenant_id": "tenant-syn-a", "account_id": "acct-user-1"},
        "device_uuid": "dev-unknown-syn",
    }) == {"disposition": "refused", "reason": "cross_user_or_unknown"}


def test_fixture_and_contract_synthetic_only_no_secrets() -> None:
    for path in (FIXTURE_PATH, DOC_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
    for device in FIXTURE_DATA["devices"]:
        assert "syn" in device["device_uuid"]
        assert "syn" in device["tenant_id"]
