"""Tests for the catalog ingestion contract (UAD-E10-WP22-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory with zero __init__.py files and is imported flat after
inserting its directory into sys.path (repo convention). Fixture rows carry
no checksum; the test computes the canonical sha256 per row before ingest,
except rows that deliberately declare a wrong checksum.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "software-catalog").is_dir(), "repo root resolution is off"

from catalog_ingestion import (  # noqa: E402
    CatalogIngestionStore,
    _snapshot_checksum,
    find_forbidden_keys,
)

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "catalog-ingestion.json"
)


def _with_checksums(operation: dict) -> dict:
    payload = copy.deepcopy(operation)
    feed = payload.get("feed")
    if isinstance(feed, dict) and isinstance(feed.get("rows"), list):
        for row in feed["rows"]:
            if isinstance(row, dict) and isinstance(row.get("snapshot"), dict) and "checksum" not in row:
                row["checksum"] = _snapshot_checksum(row["snapshot"])
    return payload


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        store = CatalogIngestionStore()
        stage_count = 0
        for position, operation in enumerate(case["ops"]):
            result = store.apply(_with_checksums(operation))
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused" and "reason" in expect:
                continue
            stages = result.get("stages", [])
            if "stage_count" in expect or "stage_count_still" in expect:
                current = len(store.stages)
                if "stage_count" in expect:
                    assert current == expect["stage_count"], f"{case_id} op[{position}]"
                if "stage_count_still" in expect:
                    assert current == expect["stage_count_still"], f"{case_id} op[{position}]"
            if "idempotent_stages" in expect:
                idempotent = [s for s in stages if s["disposition"] == "idempotent"]
                assert len(idempotent) == expect["idempotent_stages"], case_id
            if "all_eligible" in expect:
                eligible = [s for s in stages if s["disposition"] == "accepted" and not store.stages[s["stage_id"]]["quarantine"]]
                assert len(eligible) == expect["stage_count"], case_id
            if "refused_stages" in expect:
                refused = [s for s in stages if s["disposition"] == "refused"]
                assert len(refused) == expect["refused_stages"], case_id
            if "refusal_reasons" in expect:
                refused = [s for s in stages if s["disposition"] == "refused"]
                assert [s["reason"] for s in refused] == expect["refusal_reasons"], case_id
            if "quarantined_stages" in expect:
                quarantined = [s for s in stages if s["disposition"] == "accepted" and store.stages[s["stage_id"]]["quarantine"]]
                assert len(quarantined) == expect["quarantined_stages"], case_id
            if "quarantine_reasons" in expect:
                quarantined = [s for s in stages if s["disposition"] == "accepted" and store.stages[s["stage_id"]]["quarantine"]]
                assert [store.stages[s["stage_id"]]["quarantine"] for s in quarantined] == expect["quarantine_reasons"], case_id
            if result.get("operation") is None and "eligible" in result and "eligible" in expect:
                assert result["eligible"] == expect["eligible"], case_id
            if "eligible" in expect and "reasons" in expect:
                assert result["eligible"] == expect["eligible"], case_id
                assert result["reasons"] == expect["reasons"], case_id
            if "promoted_count" in expect:
                assert len(result["promoted"]) == expect["promoted_count"], case_id
            if "refused_count" in expect:
                assert len(result["refusals"]) == expect["refused_count"], case_id
            if "refusal_reasons" in expect and result.get("refusals") is not None and len(result["refusals"]) == len(expect["refusal_reasons"]):
                assert [r["reason"] for r in result["refusals"]] == expect["refusal_reasons"], case_id
            if "promoted_carry_policy" in expect:
                promoted = result["promoted"][0]
                assert promoted["redistribution_policy"]["authorized"] is True, case_id
                assert promoted["redistribution_policy"].get("license") == "MIT", case_id
            if "promoted_carry_provenance" in expect:
                promoted = result["promoted"][0]
                assert promoted["provenance"] == {"name": "inferred", "version": "inferred"}, case_id
            if "promoted_carry_checksum" in expect:
                promoted = result["promoted"][0]
                assert promoted["checksum"] == _snapshot_checksum(promoted["snapshot"]), case_id
            if "promoted_carry_mapping_version" in expect:
                promoted = result["promoted"][0]
                assert promoted["mapping_version"] == "1.0.0", case_id


def test_repeated_inputs_idempotent() -> None:
    store = CatalogIngestionStore()
    row = {
        "publisher_id": "pub-i", "package_id": "pkg-i", "source_id": "src-i", "source": "submitted",
        "mapping_version": "1.0.0", "snapshot": {"name": "Idempotent", "version": "1.0.0"},
        "provenance": {"name": "submitted", "version": "submitted"},
        "consent": {"metadata_consent": True}, "redistribution_policy": {"authorized": True}, "raw": False,
    }
    row["checksum"] = _snapshot_checksum(row["snapshot"])
    first = store.apply({"operation": "ingest", "feed": {"rows": [row]}})
    assert first["stages"][0]["disposition"] == "accepted"
    second = store.apply({"operation": "ingest", "feed": {"rows": [row]}})
    assert second["stages"][0]["disposition"] == "idempotent"
    assert len(store.stages) == 1


def test_identifier_collision_quarantines_second_snapshot() -> None:
    store = CatalogIngestionStore()
    def row(name: str, version: str) -> dict:
        payload = {
            "publisher_id": "pub-c", "package_id": "pkg-c", "source_id": "src-c", "source": "submitted",
            "mapping_version": "1.0.0", "snapshot": {"name": name, "version": version},
            "provenance": {"name": "submitted", "version": "submitted"},
            "consent": {"metadata_consent": True}, "redistribution_policy": {"authorized": True}, "raw": False,
        }
        payload["checksum"] = _snapshot_checksum(payload["snapshot"])
        return payload
    result = store.apply({"operation": "ingest", "feed": {"rows": [row("A", "1"), row("B", "2")]}})
    quarantined = [s for s in result["stages"] if s["disposition"] == "accepted" and store.stages[s["stage_id"]]["quarantine"]]
    assert len(quarantined) == 1
    assert store.stages[quarantined[0]["stage_id"]]["quarantine"] == ["identifier_collision"]
    promoted = store.apply({"operation": "promote", "stage_ids": [quarantined[0]["stage_id"]]})
    assert promoted["disposition"] == "refused"


def test_forbidden_keys_refused_at_any_depth() -> None:
    assert find_forbidden_keys({"installed_count": 3}) == ["installed_count"]
    assert find_forbidden_keys({"meta": {"unit_serial": "SN-1"}}) == ["unit_serial"]
    assert find_forbidden_keys({"name": "ok", "version": "1"}) == []
    store = CatalogIngestionStore()
    refused = store.apply({
        "operation": "ingest",
        "feed": {"rows": [{
            "publisher_id": "pub-f", "package_id": "pkg-f", "source_id": "src-f", "source": "submitted",
            "mapping_version": "1.0.0", "snapshot": {"name": "x", "tenant_id": "t-1"},
            "provenance": {"name": "submitted", "tenant_id": "submitted"},
            "consent": {"metadata_consent": True}, "redistribution_policy": {"authorized": True},
        }]},
    })
    assert refused["disposition"] == "refused"
    assert refused["reason"] == "forbidden_keys_found"
    assert len(store.stages) == 0


def test_raw_records_and_unknown_rights_never_promote() -> None:
    store = CatalogIngestionStore()
    def row(package_id: str, *, raw: bool = False, authorized: object = True) -> dict:
        payload = {
            "publisher_id": "pub-q", "package_id": package_id, "source_id": f"src-{package_id}",
            "source": "observed", "mapping_version": "1.0.0",
            "snapshot": {"name": package_id, "version": "1.0.0"},
            "provenance": {"name": "observed", "version": "observed"},
            "consent": {"metadata_consent": True},
            "redistribution_policy": {"authorized": authorized}, "raw": raw,
        }
        payload["checksum"] = _snapshot_checksum(payload["snapshot"])
        return payload
    store.apply({"operation": "ingest", "feed": {"rows": [row("pkg-raw", raw=True), row("pkg-unknown", authorized="unknown")]}})
    result = store.apply({"operation": "promote", "stage_ids": ["stage-1", "stage-2"]})
    assert result["disposition"] == "refused"
    assert result["promoted"] == []
    assert len(result["refusals"]) == 2
    assert len(store.catalog_rows) == 0
