"""Tests for the catalog history contract (UAD-E10-WP24-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory with zero __init__.py files and is imported flat after
inserting its directory into sys.path (repo convention).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "software-catalog").is_dir(), "repo root resolution is off"

from software_catalog_history import CatalogHistoryStore, find_forbidden_keys  # noqa: E402

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "catalog-history.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        store = CatalogHistoryStore()
        for position, operation in enumerate(case["ops"]):
            result = store.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            event = result.get("event") or {}
            if "event_type" in expect:
                assert event.get("type") == expect["event_type"], case_id
            if "previous" in expect:
                assert event["data"]["previous"] == expect["previous"], case_id
                assert event["data"]["new_value"] == expect["new_value"], case_id
            if "source" in expect:
                source = result.get("event", {}).get("data", {}).get("record", {}).get("source")
                assert source == expect["source"], case_id
            view = result.get("current") or result.get("view") or {}
            for key in ("state", "license", "advisories", "kind", "redirect_to",
                        "superseded_by", "source_release", "merged_into"):
                if key in expect:
                    assert view.get(key) == expect[key], f"{case_id} {key}"
            if "history_event_count" in expect:
                assert result["history_event_count"] == expect["history_event_count"], case_id


def test_retracted_release_historical_and_current() -> None:
    store = CatalogHistoryStore()
    store.apply({
        "operation": "ingest", "source": "submitted", "at": "2026-05-01T00:00:00Z",
        "entry": {"entry_id": "ent-r", "kind": "version", "product_id": "p-r", "state": "released"},
    })
    store.apply({
        "operation": "transition", "entry_id": "ent-r", "from_state": "released",
        "to_state": "retracted", "at": "2026-05-03T00:00:00Z",
    })
    before = store.apply({
        "operation": "historical_view", "entry_id": "ent-r", "as_of": "2026-05-02T00:00:00Z",
    })
    assert before["view"]["state"] == "released"
    current = store.apply({"operation": "current_view", "entry_id": "ent-r"})
    assert current["current"]["state"] == "retracted"


def test_license_correction_keeps_prior_assertions() -> None:
    store = CatalogHistoryStore()
    store.apply({
        "operation": "ingest", "source": "submitted", "at": "2026-05-01T00:00:00Z",
        "entry": {"entry_id": "ent-l", "kind": "version", "product_id": "p-l",
                  "state": "released", "license": "MIT", "advisories": ["ADV-L"]},
    })
    store.apply({
        "operation": "correct", "entry_id": "ent-l", "field": "license",
        "new_value": "GPL-3.0", "at": "2026-05-04T00:00:00Z",
    })
    current = store.apply({"operation": "current_view", "entry_id": "ent-l"})
    assert current["current"]["license"] == "GPL-3.0"
    assert current["current"]["advisories"] == ["ADV-L"]
    before = store.apply({
        "operation": "historical_view", "entry_id": "ent-l", "as_of": "2026-05-02T00:00:00Z",
    })
    assert before["view"]["license"] == "MIT"
    assert before["view"]["advisories"] == ["ADV-L"]


def test_dedup_rollback_splits_again() -> None:
    store = CatalogHistoryStore()
    for entry_id, source, at in (
        ("ent-a", "submitted", "2026-05-01T00:00:00Z"),
        ("ent-b", "observed", "2026-05-01T01:00:00Z"),
    ):
        store.apply({
            "operation": "ingest", "source": source, "at": at,
            "entry": {"entry_id": entry_id, "kind": "version", "product_id": "p-d", "state": "released"},
        })
    store.apply({"operation": "dedup_merge", "entry_id": "ent-b", "merge_into": "ent-a",
                 "at": "2026-05-08T00:00:00Z"})
    merged = store.apply({"operation": "current_view", "entry_id": "ent-b"})
    assert merged["current"]["merged_into"] == "ent-a"
    store.apply({"operation": "rollback_dedup", "entry_id": "ent-b", "at": "2026-05-09T00:00:00Z"})
    restored = store.apply({"operation": "current_view", "entry_id": "ent-b"})
    assert restored["current"]["merged_into"] is None


def test_append_only_ledger_immutability() -> None:
    store = CatalogHistoryStore()
    store.apply({
        "operation": "ingest", "source": "submitted", "at": "2026-05-01T00:00:00Z",
        "entry": {"entry_id": "ent-i", "kind": "version", "product_id": "p-i", "state": "released"},
    })
    prefix = [dict(event) for event in store.events]
    store.apply({
        "operation": "correct", "entry_id": "ent-i", "field": "state",
        "new_value": "retracted", "at": "2026-05-05T00:00:00Z",
    })
    assert len(store.events) == 2
    assert store.events[:1] == prefix


def test_forbidden_keys_and_unknown_ops() -> None:
    assert find_forbidden_keys({"device_id": "d"}) == ["device_id"]
    assert find_forbidden_keys({"entry": {"kind": "version"}}) == []
    store = CatalogHistoryStore()
    refused = store.apply({
        "operation": "ingest", "source": "observed", "at": "2026-05-01T00:00:00Z",
        "entry": {"entry_id": "ent-f", "kind": "version", "product_id": "p-f", "install_path": "/opt"},
    })
    assert refused["reason"] == "forbidden_keys_found"
    assert store.apply({"operation": "delete_entry", "entry_id": "ent-f"})["reason"] == "unknown_operation"
