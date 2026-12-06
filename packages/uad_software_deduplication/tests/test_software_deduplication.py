"""Tests for the software deduplication contract (#727)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PACKAGES = Path(__file__).resolve().parents[2]
if str(PACKAGES) not in sys.path:
    sys.path.insert(0, str(PACKAGES))

from uad_software_deduplication import SoftwareDeduplicator  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "software-deduplication.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _deduplicator() -> SoftwareDeduplicator:
    fixture = _load_fixture()
    store = SoftwareDeduplicator()
    for product in fixture["products"]:
        result = store.apply({"operation": "import_record", "target_collection": "software_catalog", **product})
        assert result["disposition"] == "accepted", result
    return store


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["products"]) == 4


def test_exact_duplicate_import_is_idempotent() -> None:
    store = _deduplicator()
    first = store.apply({"operation": "import_record", "target_collection": "software_catalog",
                         "product_id": "p1", "name": "Example App", "publisher_id": "pub-a",
                         "ecosystem": "deb", "version_id": "v1", "build_id": None, "claim_origin": "submitted"})
    second = store.apply({"operation": "import_record", "target_collection": "software_catalog",
                          "product_id": "p1", "name": "Example App", "publisher_id": "pub-a",
                          "ecosystem": "deb", "version_id": "v1", "build_id": None, "claim_origin": "submitted"})
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "accepted"
    assert second["reason"] == "duplicate"
    assert len(store.records) == 4  # no new record


def test_fork_repack_and_edition_not_collapsed_by_name() -> None:
    store = _deduplicator()
    # p1 and p4 share a publisher but have different names; p3 shares p1's name but a different build.
    assert len(store.records) == 4
    assert store.canonical("p1") == "p1"
    assert store.canonical("p4") == "p4"


def test_contradictory_publisher_is_refused_without_authorizing_evidence() -> None:
    store = _deduplicator()
    result = store.apply({"operation": "stage_merge", "target_collection": "software_catalog",
                          "source_id": "p1", "target_id": "p2",
                          "evidence": {"kind": "duplicate_feed", "source_id": "s1", "recorded_at": "2026-01-01T00:00:00Z"}})
    assert result["disposition"] == "refused"
    assert result["reason"] == "contradictory_publisher"


def test_evidence_backed_fork_merge_is_staged() -> None:
    store = _deduplicator()
    result = store.apply({"operation": "stage_merge", "target_collection": "software_catalog",
                          "source_id": "p4", "target_id": "p1",
                          "evidence": {"kind": "fork_of", "source_id": "s1", "recorded_at": "2026-01-01T00:00:00Z"}})
    assert result["disposition"] == "accepted"
    assert result["status"] == "staged"
    assert result["merge_id"].startswith("merge-")


def test_redirect_cycle_is_refused() -> None:
    store = _deduplicator()
    store.apply({"operation": "apply_redirect", "target_collection": "software_catalog",
                 "source_id": "p1", "target_id": "p2"})
    result = store.apply({"operation": "apply_redirect", "target_collection": "software_catalog",
                          "source_id": "p2", "target_id": "p1"})
    assert result["disposition"] == "refused"
    assert result["reason"] == "redirect_cycle"


def test_reverse_merge_with_dependent_observation() -> None:
    store = _deduplicator()
    merge = store.apply({"operation": "stage_merge", "target_collection": "software_catalog",
                         "source_id": "p4", "target_id": "p1",
                         "evidence": {"kind": "fork_of", "source_id": "s1", "recorded_at": "2026-01-01T00:00:00Z"}})
    store.apply({"operation": "apply_redirect", "target_collection": "software_catalog",
                 "source_id": "p4", "target_id": "p1"})
    assert store.canonical("p4") == "p1"  # dependent observation resolves through redirect

    undo = store.apply({"operation": "undo", "target_collection": "software_catalog",
                        "merge_id": merge["merge_id"]})
    assert undo["disposition"] == "accepted"
    assert undo["restored"] == "p4"
    assert store.canonical("p4") == "p4"  # reverse merge restored the source


def test_forbidden_installation_or_tenant_keys_are_refused() -> None:
    store = _deduplicator()
    result = store.apply({"operation": "import_record", "target_collection": "software_catalog",
                          "product_id": "p5", "name": "X", "publisher_id": "pub-a",
                          "ecosystem": "deb", "version_id": "v1", "claim_origin": "submitted",
                          "device_id": "device-123"})
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_installation_or_tenant_data"
