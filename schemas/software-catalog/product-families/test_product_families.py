"""Tests for the software product families contract (#669)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from product_families import SoftwareProductFamiliesStore  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "product-families.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _registered_store() -> tuple[SoftwareProductFamiliesStore, str]:
    fixture = _load_fixture()
    store = SoftwareProductFamiliesStore()
    result = store.apply({"operation": "register_family", "target_collection": "software_catalog", **fixture["family"]})
    assert result["disposition"] == "accepted", result
    return store, result["record"]["family_id"]


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["family"]["family_slug"] == "office-suite"
    assert len(fixture["members"]) == 3


def test_renamed_family_keeps_stable_identity() -> None:
    fixture = _load_fixture()
    store, family_id = _registered_store()

    rename = store.apply({"operation": "rename_family", "target_collection": "software_catalog",
                          "family_id": family_id, **fixture["rename"]})
    assert rename["disposition"] == "accepted"
    assert rename["family_id"] == family_id  # stable identity
    assert rename["name"] == "Microsoft 365"

    family = store.families[family_id]
    assert [entry["name"] for entry in family["name_history"]] == [
        "Microsoft Office Suite", "Microsoft 365",
    ]


def test_membership_changes_do_not_mutate_product_id() -> None:
    store, family_id = _registered_store()
    product_id = "word"

    assert store.apply({"operation": "add_member", "target_collection": "software_catalog",
                        "family_id": family_id, "product_id": product_id,
                        "claim_origin": "observed", "at": "2026-01-01T00:00:00Z"})["disposition"] == "accepted"
    assert store.apply({"operation": "remove_member", "target_collection": "software_catalog",
                        "family_id": family_id, "product_id": product_id,
                        "at": "2026-03-01T00:00:00Z"})["disposition"] == "accepted"
    # The product id is never rewritten by a membership change.
    assert product_id == "word"
    assert product_id not in store.current_members(family_id)
    assert product_id in store.historical_members(family_id)


def test_current_and_historical_membership_lists() -> None:
    fixture = _load_fixture()
    store, family_id = _registered_store()

    for member in fixture["members"]:
        store.apply({"operation": "add_member", "target_collection": "software_catalog",
                     "family_id": family_id, "product_id": member,
                     "claim_origin": "observed", "at": "2026-01-01T00:00:00Z"})
    store.apply({"operation": "remove_member", "target_collection": "software_catalog",
                 "family_id": family_id, "product_id": "excel", "at": "2026-03-01T00:00:00Z"})

    assert store.current_members(family_id) == ["powerpoint", "word"]
    assert store.historical_members(family_id) == ["excel", "powerpoint", "word"]


def test_forbidden_installation_or_tenant_keys_are_refused() -> None:
    fixture = _load_fixture()
    store = SoftwareProductFamiliesStore()
    result = store.apply({"operation": "register_family", "target_collection": "software_catalog",
                          **fixture["family"], "device_id": "device-1"})
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_installation_or_tenant_data"
