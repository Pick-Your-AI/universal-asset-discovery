"""Offline tests for UAD Hardware Catalog History contract (UAD-E08-WP27-T01, #605).

Validates schema.v1.json conformance, replays tests/fixtures/uad/hardware-catalog/catalog-history.json,
verifies doc/fixture parity, and thoroughly tests bitemporal effective-vs-ingest
time travel, late specification update replay, merge/unmerge lineage, canonical
as-of snapshot comparison, referential resolvability of historical catalog IDs,
explicit unproven specs and licensing states, zero source bytes, and strict
hardware_catalog collection boundaries.

Standard library only (Python 3.12+); 100% offline; zero real device/unit data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp27_catalog_history.py"
_SPEC = importlib.util.spec_from_file_location("e08_wp27_catalog_history", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

HardwareCatalogHistoryStore = _MOD.HardwareCatalogHistoryStore
find_forbidden_keys = _MOD.find_forbidden_keys
find_unapproved_source_bytes = _MOD.find_unapproved_source_bytes
compute_canonical_digest = _MOD.compute_canonical_digest
APPROVED_LICENSE_STATES = _MOD.APPROVED_LICENSE_STATES
ALL_LICENSE_STATES = _MOD.ALL_LICENSE_STATES
ALL_REDISTRIBUTION_STATUSES = _MOD.ALL_REDISTRIBUTION_STATUSES

SCHEMA_PATH = HERE / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-history.json"
)
SPEC_DOC_PATH = (
    REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-history.md"
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _prov(
    *,
    source_id: str = "src-synth-oem",
    source_record_id: str = "rec-synth-1",
    claim_origin: str = "submitted",
    recorded_by: str = "curator:synthetic-1",
) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "claim_origin": claim_origin,
        "recorded_by": recorded_by,
    }


def _assert_document_conforms(doc: dict[str, Any], schema: dict[str, Any]) -> None:
    defs = schema["$defs"]
    assert set(doc.keys()) == set(schema["required"])
    assert doc["contract_version"] == "1.0.0"
    assert doc["collection"] == "hardware_catalog"
    assert doc["source_bytes_published"] is False

    ev_req = set(defs["history_event"]["required"])
    prov_req = set(defs["provenance"]["required"])
    spec_req = set(defs["spec_entry"]["required"])
    sub_req = set(defs["subject_state"]["required"])

    for idx, ev in enumerate(doc["events"], start=1):
        assert set(ev.keys()) == ev_req
        assert ev["seq"] == idx
        assert ev["event_type"] in defs["event_type"]["enum"]
        assert ev["subject_kind"] in defs["subject_kind"]["enum"]
        assert ev["license_state"] in defs["license_state"]["enum"]
        assert ev["redistribution_status"] in defs["redistribution_status"]["enum"]
        assert ev["source_bytes_published"] is False
        assert prov_req <= set(ev["provenance"].keys())
        assert ev["provenance"]["claim_origin"] in defs["claim_origin"]["enum"]

    for sid, sub in doc["subjects"].items():
        assert set(sub.keys()) == sub_req, sid
        assert sub["subject_id"] == sid
        assert sub["subject_kind"] in defs["subject_kind"]["enum"]
        assert sub["category"] in defs["category"]["enum"]
        assert sub["status"] in defs["subject_status"]["enum"]
        assert sub["source_bytes_published"] is False
        assert sub["license_state"] in defs["license_state"]["enum"]
        assert sub["redistribution_status"] in defs["redistribution_status"]["enum"]
        for spec_name, spec in sub["specs"].items():
            assert set(spec.keys()) == spec_req, spec_name
            assert spec["verification_state"] in defs["verification_state"]["enum"]


def _assert_snapshot_conforms(snap: dict[str, Any], schema: dict[str, Any]) -> None:
    snap_schema = schema["$defs"]["canonical_snapshot"]
    assert set(snap.keys()) == set(snap_schema["required"])
    assert snap["contract_version"] == "1.0.0"
    assert snap["collection"] == "hardware_catalog"
    assert snap["source_bytes_published"] is False
    assert HEX64_RE.fullmatch(snap["catalog_digest"])
    assert snap["subject_count"] == len(snap["subjects"])


def test_schema_file_and_fixture_parity() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    assert schema["properties"]["source_bytes_published"]["const"] is False

    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert len(fixture["cases"]) == 14

    doc_text = SPEC_DOC_PATH.read_text(encoding="utf-8")
    assert "## Input Contract" in doc_text
    assert "## Expected Output Shape" in doc_text
    for case in fixture["cases"]:
        assert case["case_id"] in doc_text, f"Missing {case['case_id']} in spec doc"


def test_e08_wp27_catalog_history_fixture_cases() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    for case in fixture["cases"]:
        case_id = case["case_id"]
        store = HardwareCatalogHistoryStore()
        assert len(case["ops"]) == len(case["expects"]), case_id

        for idx, (op, expect) in enumerate(zip(case["ops"], case["expects"])):
            res = store.apply(op)
            assert res["disposition"] == expect["disposition"], f"{case_id} op[{idx}]: {res}"
            assert res["reason"] == expect["reason"], f"{case_id} op[{idx}]: {res}"
            if res["disposition"] == "refused":
                if "current_version" in expect:
                    assert res["current_version"] == expect["current_version"], case_id
                continue

            assert res["source_bytes_published"] is False, case_id
            ev = res.get("event") or {}
            if "event_type" in expect:
                assert ev["event_type"] == expect["event_type"], case_id
            if "subject_version" in expect:
                assert ev["subject_version"] == expect["subject_version"], case_id
            if "resolvable" in expect:
                assert res["resolvable"] is expect["resolvable"], case_id
            if "canonical_id" in expect:
                assert res["canonical_id"] == expect["canonical_id"], case_id
            if "redirect_chain" in expect:
                assert res["redirect_chain"] == expect["redirect_chain"], case_id
            if "status" in expect:
                assert res["status"] == expect["status"], case_id
            if "subject_ids" in expect:
                assert res["subject_ids"] == expect["subject_ids"], case_id
            if "folded_version" in expect:
                assert res["folded_version"] == expect["folded_version"], case_id
            if "event_count" in expect:
                assert res["event_count"] == expect["event_count"], case_id
            if "first_event_display_name" in expect:
                assert (
                    res["events"][0]["payload"]["display_name"]
                    == expect["first_event_display_name"]
                ), case_id

            hist_rec = res.get("historical_record") or res.get("view") or {}
            if "revision_status" in expect:
                assert hist_rec["revision_status"] == expect["revision_status"], case_id
            if "revision_label" in expect:
                assert hist_rec["revision_label"] == expect["revision_label"], case_id
            if "superseded_by" in expect:
                assert hist_rec["superseded_by"] == expect["superseded_by"], case_id
            if "display_name" in expect:
                assert hist_rec["display_name"] == expect["display_name"], case_id
            if "spec_tdp_value" in expect:
                assert hist_rec["specs"]["tdp"]["value"] == expect["spec_tdp_value"], case_id
                assert (
                    hist_rec["specs"]["tdp"]["verification_state"] == expect["spec_tdp_state"]
                ), case_id
            if "has_boost_clock" in expect:
                assert ("boost_clock_mhz" in hist_rec["specs"]) is expect["has_boost_clock"]

            if "equal" in expect:
                assert res["equal"] is expect["equal"], case_id
                _assert_snapshot_conforms(res["left_snapshot"], schema)
                _assert_snapshot_conforms(res["right_snapshot"], schema)
            if "changed_subject_ids" in expect:
                assert sorted(res["changed_subjects"].keys()) == expect["changed_subject_ids"], case_id

        _assert_document_conforms(store.export_document(), schema)


def test_late_spec_update_merge_unmerge_and_compare_snapshots() -> None:
    """Satisfies testing requirement: replay late spec update, merge/unmerge, compare two snapshots."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = HardwareCatalogHistoryStore()

    # 1. Register two synthetic products and one revision at Jan 1
    for sid, name in (
        ("uad-hw-prod:synth-req-a", "Synthetic Req Product A"),
        ("uad-hw-prod:synth-req-b", "Synthetic Req Product B"),
    ):
        r = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_product",
            "subject_id": sid,
            "manufacturer_id": "mfr-synth-req",
            "display_name": name,
            "category": "cpu",
            "snapshot_id": f"snap-{sid}-1",
            "effective_at": "2026-01-01T00:00:00Z",
            "ingested_at": "2026-01-02T00:00:00Z",
            "license_state": "rights_cleared_synthetic",
            "redistribution_status": "synthetic",
            "provenance": _prov(source_record_id=f"rec-{sid}-1"),
            "specs": [
                {
                    "spec_name": "tdp",
                    "spec_type": "power",
                    "value": 65,
                    "unit": "W",
                    "condition": {},
                    "verification_state": "unverified",
                }
            ],
        })
        assert r["disposition"] == "accepted"

    rev_r = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_revision",
        "subject_id": "uad-hw-rev:synth-req-a/b0",
        "product_id": "uad-hw-prod:synth-req-a",
        "revision_status": "evidenced",
        "revision_label": "B0",
        "snapshot_id": "snap-rev-req-1",
        "effective_at": "2026-01-01T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(source_record_id="rec-rev-req-1"),
    })
    assert rev_r["disposition"] == "accepted"

    # 2. Merge B into A at Feb 1
    m_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-req-b",
        "target_id": "uad-hw-prod:synth-req-a",
        "merge_id": "merge-synth-req-1",
        "snapshot_id": "snap-merge-req-1",
        "effective_at": "2026-02-01T00:00:00Z",
        "ingested_at": "2026-02-02T00:00:00Z",
        "reason": "Equivalent catalog listing",
        "provenance": _prov(source_record_id="rec-merge-req-1"),
    })
    assert m_res["disposition"] == "accepted"

    # 3. Unmerge B from A at Mar 1
    u_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "unmerge",
        "subject_id": "uad-hw-prod:synth-req-b",
        "merge_id": "merge-synth-req-1",
        "snapshot_id": "snap-unmerge-req-1",
        "effective_at": "2026-03-01T00:00:00Z",
        "ingested_at": "2026-03-02T00:00:00Z",
        "reason": "Distinct silicon evidence arrived",
        "provenance": _prov(source_record_id="rec-unmerge-req-1"),
    })
    assert u_res["disposition"] == "accepted"

    # 4. Replay late specification update (effective Jan 15, ingested Apr 1)
    late_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "spec_update",
        "subject_id": "uad-hw-prod:synth-req-a",
        "snapshot_id": "snap-late-spec-req-1",
        "effective_at": "2026-01-15T00:00:00Z",
        "ingested_at": "2026-04-01T00:00:00Z",
        "reason": "Late OEM spec verification effective Jan 15",
        "provenance": _prov(source_record_id="rec-late-req-1"),
        "specs": [
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 95,
                "unit": "W",
                "condition": {"profile": "sustained"},
                "verification_state": "verified",
            }
        ],
    })
    assert late_res["disposition"] == "accepted"

    # 5. Compare canonical as-of snapshot (Feb 15 known at Mar 10) vs (Mar 15 known at Apr 5)
    cmp_res = store.apply({
        "operation": "compare_snapshots",
        "left": {
            "effective_at": "2026-02-15T00:00:00Z",
            "ingested_at": "2026-03-10T00:00:00Z",
        },
        "right": {
            "effective_at": "2026-03-15T00:00:00Z",
            "ingested_at": "2026-04-05T00:00:00Z",
        },
    })
    assert cmp_res["disposition"] == "accepted"
    assert cmp_res["equal"] is False
    assert cmp_res["left_digest"] != cmp_res["right_digest"]
    _assert_snapshot_conforms(cmp_res["left_snapshot"], schema)
    _assert_snapshot_conforms(cmp_res["right_snapshot"], schema)

    # Left snapshot (before late spec ingest, during merge): A has 65W unverified, B merged into A
    left_a = cmp_res["left_snapshot"]["subjects"]["uad-hw-prod:synth-req-a"]
    left_b = cmp_res["left_snapshot"]["subjects"]["uad-hw-prod:synth-req-b"]
    assert left_a["specs"]["tdp"]["value"] == 65
    assert left_a["specs"]["tdp"]["verification_state"] == "unverified"
    assert left_b["status"] == "merged"
    assert left_b["canonical_id"] == "uad-hw-prod:synth-req-a"
    assert cmp_res["left_snapshot"]["redirects"] == {
        "uad-hw-prod:synth-req-b": "uad-hw-prod:synth-req-a"
    }

    # Right snapshot (after late spec ingest & unmerge): A has 95W verified, B active & unmerged
    right_a = cmp_res["right_snapshot"]["subjects"]["uad-hw-prod:synth-req-a"]
    right_b = cmp_res["right_snapshot"]["subjects"]["uad-hw-prod:synth-req-b"]
    assert right_a["specs"]["tdp"]["value"] == 95
    assert right_a["specs"]["tdp"]["verification_state"] == "verified"
    assert right_b["status"] == "active"
    assert right_b["canonical_id"] == "uad-hw-prod:synth-req-b"
    assert cmp_res["right_snapshot"]["redirects"] == {}

    # Comparing identical bitemporal coordinates returns equal=True
    same_cmp = store.apply({
        "operation": "compare_snapshots",
        "left": {"effective_at": "2026-03-15T00:00:00Z", "ingested_at": "2026-04-05T00:00:00Z"},
        "right": {"effective_at": "2026-03-15T00:00:00Z", "ingested_at": "2026-04-05T00:00:00Z"},
    })
    assert same_cmp["equal"] is True
    assert same_cmp["changed_subjects"] == {}


def test_historical_ids_remain_resolvable_and_time_travel() -> None:
    store = HardwareCatalogHistoryStore()
    for idx, sid in enumerate(["uad-hw-prod:synth-r1", "uad-hw-prod:synth-r2", "uad-hw-prod:synth-r3"], 1):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_product",
            "subject_id": sid,
            "manufacturer_id": "mfr-synth",
            "display_name": f"Product R{idx}",
            "category": "network",
            "snapshot_id": f"snap-r{idx}",
            "effective_at": f"2026-01-0{idx}T00:00:00Z",
            "ingested_at": f"2026-01-0{idx}T01:00:00Z",
            "license_state": "rights_cleared_synthetic",
            "redistribution_status": "synthetic",
            "provenance": _prov(source_record_id=f"rec-r{idx}"),
        })
        assert res["disposition"] == "accepted"

    # Transitive merge: r1 -> r2 -> r3
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-r1",
        "target_id": "uad-hw-prod:synth-r2",
        "merge_id": "m-r1-r2",
        "snapshot_id": "snap-m-1",
        "effective_at": "2026-02-01T00:00:00Z",
        "ingested_at": "2026-02-01T01:00:00Z",
        "reason": "Merge r1->r2",
        "provenance": _prov(source_record_id="rec-m1"),
    })["disposition"] == "accepted"
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-r2",
        "target_id": "uad-hw-prod:synth-r3",
        "merge_id": "m-r2-r3",
        "snapshot_id": "snap-m-2",
        "effective_at": "2026-02-10T00:00:00Z",
        "ingested_at": "2026-02-10T01:00:00Z",
        "reason": "Merge r2->r3",
        "provenance": _prov(source_record_id="rec-m2"),
    })["disposition"] == "accepted"

    # Before r3 creation -> not_yet_effective
    pre_r3 = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-r3",
        "effective_at": "2026-01-02T00:00:00Z",
    })
    assert pre_r3["disposition"] == "accepted"
    assert pre_r3["resolvable"] is False
    assert pre_r3["reason"] == "not_yet_effective"

    # As of Feb 5: r1 -> r2 only
    feb5 = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-r1",
        "effective_at": "2026-02-05T00:00:00Z",
    })
    assert feb5["resolvable"] is True
    assert feb5["canonical_id"] == "uad-hw-prod:synth-r2"
    assert feb5["redirect_chain"] == ["uad-hw-prod:synth-r1", "uad-hw-prod:synth-r2"]

    # Current: r1 -> r2 -> r3
    cur = store.apply({"operation": "resolve_id", "catalog_id": "uad-hw-prod:synth-r1"})
    assert cur["resolvable"] is True
    assert cur["canonical_id"] == "uad-hw-prod:synth-r3"
    assert cur["redirect_chain"] == [
        "uad-hw-prod:synth-r1",
        "uad-hw-prod:synth-r2",
        "uad-hw-prod:synth-r3",
    ]


def test_append_only_immutability_and_auto_unpublish_on_unapproved_license() -> None:
    store = HardwareCatalogHistoryStore()
    reg = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "subject_id": "uad-hw-prod:synth-imm-1",
        "manufacturer_id": "mfr-synth",
        "display_name": "Original Name",
        "category": "storage",
        "snapshot_id": "snap-imm-1",
        "effective_at": "2026-01-01T00:00:00Z",
        "ingested_at": "2026-01-01T01:00:00Z",
        "license_state": "rights_cleared_mit",
        "redistribution_status": "cleared",
        "spdx_license": "MIT",
        "terms": "MIT Hardware Catalog License",
        "published": True,
        "provenance": _prov(source_record_id="rec-imm-1"),
    })
    assert reg["disposition"] == "accepted"

    # Mutating returned event dict must not alter store ledger
    reg["event"]["payload"]["display_name"] = "TAMPERED"
    hist_before = store.apply({"operation": "get_history", "subject_id": "uad-hw-prod:synth-imm-1"})
    assert hist_before["events"][0]["payload"]["display_name"] == "Original Name"

    # Correction downgrading license to unknown_license automatically unpublishes in folded view
    corr = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "correct",
        "subject_id": "uad-hw-prod:synth-imm-1",
        "snapshot_id": "snap-imm-2",
        "effective_at": "2026-02-01T00:00:00Z",
        "ingested_at": "2026-02-01T01:00:00Z",
        "reason_code": "license_disputed",
        "reason": "Downstream license audit marked unknown",
        "changes": {
            "license_state": "unknown_license",
            "redistribution_status": "unknown",
        },
        "provenance": _prov(source_record_id="rec-imm-2"),
    })
    assert corr["disposition"] == "accepted"

    cur_view = store.apply({"operation": "as_of_view", "subject_id": "uad-hw-prod:synth-imm-1"})
    assert cur_view["view"]["published"] is False
    assert cur_view["view"]["license_state"] == "unknown_license"

    # Prior event in ledger remains untouched
    hist_after = store.apply({"operation": "get_history", "subject_id": "uad-hw-prod:synth-imm-1"})
    assert hist_after["event_count"] == 2
    assert hist_after["events"][0]["license_state"] == "rights_cleared_mit"


def test_boundary_and_negative_refusal_paths() -> None:
    store = HardwareCatalogHistoryStore()

    # Non-dict / unknown operation / wrong collection
    assert store.apply("not-a-dict")["reason"] == "invalid_operation_shape"  # type: ignore[arg-type]
    assert store.apply({"target_collection": "hardware_catalog", "operation": "noop"})["reason"] == "unknown_operation"
    assert store.apply({"target_collection": "software_catalog", "operation": "as_of_view", "effective_at": "2026-01-01T00:00:00Z"})["reason"] == "forbidden_target_collection"

    # Forbidden unit / device / tenant keys at any depth
    for bad_key in ("unit_serial", "serial_number", "device_uuid", "tenant_id", "user_id", "observation_id", "installation_id", "device_id"):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_product",
            "subject_id": "uad-hw-prod:synth-bad-key",
            "manufacturer_id": "mfr-synth",
            "display_name": "Bad Key",
            "category": "cpu",
            "snapshot_id": "snap-bad-key",
            "effective_at": "2026-01-01T00:00:00Z",
            "ingested_at": "2026-01-01T00:00:00Z",
            "license_state": "rights_cleared_synthetic",
            "redistribution_status": "synthetic",
            "provenance": _prov(),
            "nested": {bad_key: "synthetic-bad-val"},
        })
        assert res["disposition"] == "refused", bad_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", bad_key

    # Unapproved source bytes keys & publish_source_bytes=True
    for byte_key in ("raw_source_bytes", "source_bytes", "raw_html", "raw_pdf_bytes"):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_product",
            byte_key: "synthetic-bytes",
        })
        assert res["reason"] == "unapproved_source_bytes", byte_key
    assert store.apply({"target_collection": "hardware_catalog", "operation": "register_product", "publish_source_bytes": True})["reason"] == "unapproved_source_bytes"

    # Register valid product + revision for subsequent negative tests
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "subject_id": "uad-hw-prod:synth-neg-p",
        "manufacturer_id": "mfr-synth",
        "display_name": "Neg Product",
        "category": "cpu",
        "snapshot_id": "snap-neg-1",
        "event_id": "evt-synth-fixed-1",
        "effective_at": "2026-01-01T00:00:00Z",
        "ingested_at": "2026-01-01T01:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(),
    })["disposition"] == "accepted"

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_revision",
        "subject_id": "uad-hw-rev:synth-neg-p/a0",
        "product_id": "uad-hw-prod:synth-neg-p",
        "revision_status": "evidenced",
        "revision_label": "A0",
        "snapshot_id": "snap-neg-2",
        "effective_at": "2026-01-01T00:00:00Z",
        "ingested_at": "2026-01-01T02:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(),
    })["disposition"] == "accepted"

    # Duplicate subject & duplicate event_id
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "subject_id": "uad-hw-prod:synth-neg-p",
        "manufacturer_id": "mfr-synth",
        "display_name": "Dup",
        "category": "cpu",
        "snapshot_id": "snap-neg-dup",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(),
    })["reason"] == "duplicate_subject"

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "subject_id": "uad-hw-prod:synth-neg-p2",
        "manufacturer_id": "mfr-synth",
        "display_name": "Dup Event",
        "category": "cpu",
        "snapshot_id": "snap-neg-dup-ev",
        "event_id": "evt-synth-fixed-1",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T00:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(),
    })["reason"] == "duplicate_event_id"

    # Incompatible subject kind on merge (product into revision)
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-neg-p",
        "target_id": "uad-hw-rev:synth-neg-p/a0",
        "merge_id": "m-bad-kind",
        "snapshot_id": "snap-neg-mk",
        "effective_at": "2026-01-03T00:00:00Z",
        "ingested_at": "2026-01-03T00:00:00Z",
        "reason": "Wrong kind",
        "provenance": _prov(),
    })["reason"] == "incompatible_subject_kind"

    # Cleared license without terms refused on publish
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "subject_id": "uad-hw-prod:synth-no-terms",
        "manufacturer_id": "mfr-synth",
        "display_name": "Cleared No Terms",
        "category": "cpu",
        "snapshot_id": "snap-neg-nt",
        "effective_at": "2026-01-03T00:00:00Z",
        "ingested_at": "2026-01-03T01:00:00Z",
        "license_state": "rights_cleared_cc0",
        "redistribution_status": "cleared",
        "terms": None,
        "published": True,
        "provenance": _prov(),
    })["reason"] == "unapproved_license_state"
