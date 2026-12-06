"""Tests for the initial inventory generation harness (#493).

Renders the first device, CPU/GPU and compute inventory from reconciled
views into a deterministic synthetic-only report: one row per authorized
device, source evidence with full provenance, explicit unavailable optional
facets, orphan observations listed separately, cross-tenant views denied,
and out-of-order replays yielding the identical golden output. Passive
Phase 1 only: no workload/credentials/live endpoints/execution. Standard
library only (Python 3.12+).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

import e06_initial_inventory_generation as ig  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "initial-inventory-generation.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _case(case_id: str) -> dict:
    return next(case for case in CASES if case["case_id"] == case_id)


def _render(case: dict) -> dict:
    renderer = ig.InventoryRenderer(authorized_tenants=case["authorized_tenants"])
    return renderer.render(case["generated_at"], case["views"], case.get("orphans", []))


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_golden_reports_match_exactly(case: dict) -> None:
    report = _render(case)
    assert report == case["golden"], json.dumps(report, sort_keys=True)


def test_one_row_per_authorized_device_sorted() -> None:
    case = _case("ig-04-cross-tenant-denial")
    report = _render(case)
    assert len(report["devices"]) == 1
    assert report["devices"][0]["tenant_id"] == "tenant-a"
    assert report["denied"] == case["golden"]["denied"]


def test_source_evidence_preserves_provenance_verbatim() -> None:
    case = _case("ig-01-dual-source-host")
    report = _render(case)
    evidence = report["devices"][0]["source_evidence"]
    assert len(evidence) == 2
    boinc, fah = evidence
    assert boinc["observed_at"] == "2026-02-13T09:00:00Z"
    assert boinc["ingested_at"] == "2026-02-13T09:00:01Z"
    assert boinc["source_record_id"] == "boinc-rec-1"
    assert boinc["adapter_version"] == "1.0.0"
    assert boinc["schema_version"] == "1.0.0"
    assert fah["source_id"] == "foldingathome"


def test_optional_facets_are_explicitly_unavailable() -> None:
    case = _case("ig-02-single-source-host")
    report = _render(case)
    row = report["devices"][0]
    assert row["facets"]["gpu"] is None
    assert row["facets"]["catalog"] is None
    assert row["facets"]["benchmark"] is None
    assert row["unavailable_facets"] == ["benchmark", "catalog", "compute", "gpu"]


def test_orphan_observations_are_listed_not_merged() -> None:
    case = _case("ig-03-orphan-observations")
    report = _render(case)
    assert [note["observation_id"] for note in report["orphans"]] == ["obs-a", "obs-b"]
    # obs-c belongs to an existing device view: not an orphan.
    assert all(note["observation_id"] != "obs-c" for note in report["orphans"])
    assert len(report["devices"]) == 1


def test_out_of_order_replays_yield_identical_golden() -> None:
    first = _render(_case("ig-01-dual-source-host"))
    second = _render(_case("ig-05-out-of-order-replays"))
    assert first == second
    export_a = ig.InventoryRenderer(["tenant-a"]).export(first)
    export_b = ig.InventoryRenderer(["tenant-a"]).export(second)
    assert export_a == export_b
    assert json.loads(export_a) == first


def test_export_is_deterministic() -> None:
    case = _case("ig-01-dual-source-host")
    renderer = ig.InventoryRenderer(authorized_tenants=case["authorized_tenants"])
    report = renderer.render(case["generated_at"], case["views"], case.get("orphans", []))
    assert renderer.export(report) == renderer.export(_render(case))
    parsed = json.loads(renderer.export(report))
    assert parsed["schema_version"] == "1.0.0"


def test_passive_phase_1_boundaries_hold() -> None:
    dumped = json.dumps(FIXTURE)
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in dumped, phrase


def test_malformed_inputs_fail_closed() -> None:
    renderer = ig.InventoryRenderer(authorized_tenants=["tenant-a"])
    with pytest.raises(ig.InventoryRenderError, match="generated_at must be"):
        renderer.render("", [], [])
    with pytest.raises(ig.InventoryRenderError, match="view tenant_id must be"):
        renderer.render("2026-02-13T10:00:00Z", [{"tenant_id": "", "device_uuid": "u", "generated_at": "t"}], [])
    with pytest.raises(ig.InventoryRenderError, match="source_links must be an array"):
        renderer.render("2026-02-13T10:00:00Z", [{"tenant_id": "t", "device_uuid": "u", "generated_at": "t", "source_links": "x"}], [])
    with pytest.raises(ig.InventoryRenderError, match="orphan entries must be objects"):
        renderer.render("2026-02-13T10:00:00Z", [], ["not-an-object"])
