"""Offline tests for the hardware fact timeline view (E15-10, UAD-E15-WP10-T01, #1095).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- late-arrival record ordering and labels (out-of-order, delayed, after as_of)
- same-time observations (agreement and non-coerced disagreement, UTC offsets)
- unknown revision and unresolved product matches kept distinct
- expired evidence (withholding raw reference token while keeping lineage)
- attributed facts, revision corrections, and differences
- fail-closed tenant access denials, URL/query safety, WCAG 2.2 AA semantics,
  passive-only boundaries, and document/fixture synchronization.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import random
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULE_PATH = HERE / "e15_wp10_present_hardware_fact_timeline_by_observed_time.py"


def _load_timeline_module():
    spec = importlib.util.spec_from_file_location(
        "e15_wp10_present_hardware_fact_timeline_by_observed_time", MODULE_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_timeline_module()

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-10-history-hardware.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base"]), case["patch"])


def _build(fixture, case, *, path=None, as_of=None, late_threshold_seconds=3600):
    return model.build_hardware_timeline(
        _payload(fixture, case),
        path=path or f"/devices/{fixture['selection_key']}/history/hardware",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
        late_threshold_seconds=late_threshold_seconds,
        as_of=as_of,
    )


def _case(fixture, case_id):
    return next(c for c in fixture["cases"] if c["id"] == case_id)


def _entry(document, history_id):
    return next(
        e
        for e in document["content"]["timeline"]["entries"]
        if e["history_id"] == history_id
    )


def _caveat_codes(document):
    return [c["code"] for c in document["content"]["caveats"]]


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        doc = _build(fixture, case)
        expected = case["expected"]
        assert doc["access"]["status"] == expected["access"], case["id"]
        assert doc["content"]["state"] == expected["state"], case["id"]
        codes = _caveat_codes(doc)
        for code in expected.get("caveats", []):
            assert code in codes, (case["id"], code, codes)
        if expected["access"] == "authorized":
            entries = doc["content"]["timeline"]["entries"]
            assert [e["history_id"] for e in entries] == expected["order"], case["id"]
            late_ids = [e["history_id"] for e in entries if e["late_arrival"]["is_late"]]
            assert late_ids == expected["late_ids"], case["id"]
        else:
            assert doc["content"]["timeline"] is None, case["id"]


def test_late_arrival_record_ordering_and_labels():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "late-arrival-record"))
    entries = doc["content"]["timeline"]["entries"]
    assert [e["history_id"] for e in entries] == ["h_late", "h1", "h2"]

    late = _entry(doc, "h_late")
    assert late["observed_at"] == "2026-03-01T09:00:00Z"
    assert late["ingested_at"] == "2026-03-01T13:00:00Z"
    assert late["late_arrival"]["is_late"] is True
    assert late["late_arrival"]["label"] == "Late arrival"
    assert late["late_arrival"]["reasons"] == [
        "out_of_order_ingestion",
        "delayed_ingestion",
    ]
    assert late["late_arrival"]["delay_seconds"] == 14400
    assert "2026-03-01T10:00:00Z" in late["late_arrival"]["arrived_after_observed_times"]

    on_time = _entry(doc, "h1")
    assert on_time["late_arrival"]["is_late"] is False
    assert on_time["late_arrival"]["label"] == "On time"

    # Also test as_of boundary labeling when ingested_at > as_of.
    as_of_doc = _build(
        fixture,
        _case(fixture, "chronological-attributed-timeline"),
        as_of="2026-03-01T11:00:00Z",
    )
    h2_entry = _entry(as_of_doc, "h2")
    assert h2_entry["late_arrival"]["is_late"] is True
    assert "ingested_after_as_of" in h2_entry["late_arrival"]["reasons"]


def test_input_order_independence():
    fixture = _fixture()
    case = _case(fixture, "late-arrival-record")
    payload = _payload(fixture, case)
    baseline = model.build_hardware_timeline(
        payload,
        path=f"/devices/{fixture['selection_key']}/history/hardware",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )

    shuffled = copy.deepcopy(payload)
    rng = random.Random(1095)
    rng.shuffle(shuffled["device"]["records"])
    rebuilt = model.build_hardware_timeline(
        shuffled,
        path=f"/devices/{fixture['selection_key']}/history/hardware",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    assert rebuilt["content"]["timeline"] == baseline["content"]["timeline"]


def test_same_time_observations_and_utc_normalization():
    fixture = _fixture()
    disagree_doc = _build(fixture, _case(fixture, "same-time-observations-disagree"))
    entries = disagree_doc["content"]["timeline"]["entries"]
    assert [e["history_id"] for e in entries] == ["h1", "h_same_disagree", "h2"]

    e_h1 = _entry(disagree_doc, "h1")
    e_same = _entry(disagree_doc, "h_same_disagree")
    assert e_h1["observed_at"] == "2026-03-01T10:00:00Z"
    assert e_same["observed_at"] == "2026-03-01T10:00:00Z"
    assert e_h1["same_time"]["is_same_time"] is True
    assert e_h1["same_time"]["agreement"] == "disagreed"
    assert e_same["same_time"]["agreement"] == "disagreed"
    assert e_same["diff"]["diff_kind"] == "same_time_conflict"
    assert e_h1["value"] == 8 and e_same["value"] == 16

    agree_doc = _build(fixture, _case(fixture, "same-time-observations-agree"))
    agree_h1 = _entry(agree_doc, "h1")
    agree_peer = _entry(agree_doc, "h_same_agree")
    assert agree_h1["same_time"]["agreement"] == "agreed"
    assert agree_peer["same_time"]["agreement"] == "agreed"
    assert agree_peer["diff"]["diff_kind"] == "unchanged"


def test_unknown_revision_and_unresolved_product_matches_kept_distinct():
    fixture = _fixture()
    unk_doc = _build(fixture, _case(fixture, "unknown-revision"))
    unk_entry = _entry(unk_doc, "h_unk_rev")
    assert unk_entry["product_match"]["revision_status"] == "unknown"
    assert unk_entry["product_match"]["revision_id"] is None
    assert unk_entry["product_match"]["revision_label"] is None
    assert unk_entry["product_match"]["resolved"] is False
    pm_summary = unk_doc["content"]["timeline"]["product_matches"]
    assert pm_summary["unresolved_kept_distinct"] is True
    assert [r["history_id"] for r in pm_summary["unknown_revisions"]] == ["h_unk_rev"]
    assert len(pm_summary["resolved"]) == 2

    unres_doc = _build(fixture, _case(fixture, "unresolved-product-match"))
    unres_entry = _entry(unres_doc, "h_unres_prod")
    assert unres_entry["product_match"]["status"] == "unresolved"
    assert unres_entry["product_match"]["merged"] is False
    assert unres_entry["product_match"]["candidate_count"] == 2
    assert len(unres_entry["product_match"]["candidates"]) == 2
    assert unres_entry["product_match"]["revision_label"] is None

    unres_summary = unres_doc["content"]["timeline"]["product_matches"]
    assert unres_summary["unresolved_kept_distinct"] is True
    assert [u["history_id"] for u in unres_summary["unresolved"]] == ["h_unres_prod"]
    resolved_prod_ids = {r["product_id"] for r in unres_summary["resolved"]}
    assert "uad-hw-prod:example-gpu/gx-400" not in resolved_prod_ids
    assert "uad-hw-prod:example-gpu/gx-400-mobile" not in resolved_prod_ids


def test_expired_evidence_withholds_raw_ref_and_keeps_lineage():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "expired-evidence"))
    entry = _entry(doc, "h1")
    ev = entry["evidence"]
    assert ev["raw_ref_status"] == "expired"
    assert ev["raw_ref_id"] is None
    assert ev["expired"] is True
    assert ev["expires_at"] == "2026-03-05T00:00:00Z"
    assert ev["collector_version"] == "fleet-synthetic-1.0.0"
    assert ev["schema_version"] == "1.0.0"
    assert ev["lineage_preserved"] is True
    assert "ref_synthetic_h1" not in json.dumps(doc)
    assert "expired_evidence:h1" in _caveat_codes(doc)


def test_correction_differences_and_unverified_and_unknown_time():
    fixture = _fixture()
    corr_doc = _build(fixture, _case(fixture, "correction-and-difference"))
    h1_orig = _entry(corr_doc, "h1")
    h1_rev2 = _entry(corr_doc, "h1_rev2")
    assert h1_orig["is_current_revision"] is False
    assert h1_orig["superseded_by"] == "h1_rev2"
    assert h1_orig["value"] == 8
    assert h1_rev2["is_current_revision"] is True
    assert h1_rev2["supersedes_history_id"] == "h1"
    assert h1_rev2["diff"]["diff_kind"] == "corrected"
    assert h1_rev2["diff"]["previous_value"] == 8
    assert len(corr_doc["content"]["timeline"]["differences"]) == 1

    unverified_doc = _build(fixture, _case(fixture, "unverified-source-explicit"))
    assert _entry(unverified_doc, "h1")["status"] == "unverified"
    assert "unverified_observation:h1" in _caveat_codes(unverified_doc)

    unk_time_doc = _build(fixture, _case(fixture, "unknown-observed-time"))
    entries = unk_time_doc["content"]["timeline"]["entries"]
    assert entries[-1]["history_id"] == "h_no_time"
    assert entries[-1]["observed_at"] is None
    assert entries[-1]["observed_time_status"] == "unknown"
    assert entries[-1]["late_arrival"]["label"] == "Observed time unknown"
    assert entries[-1]["diff"]["diff_kind"] == "unscheduled_observed_time"


def test_route_and_query_cases_and_filtering():
    fixture = _fixture()
    for case in fixture["routes"]:
        path = case["path"].replace("{selection_key}", fixture["selection_key"])
        expected = case["expected"]
        try:
            route = model.parse_history_route(path)
        except model.HardwareHistorySecurityError as exc:
            assert expected.get("error") == "private_value_in_url", case["id"]
            assert exc.code == "private_value_in_url", case["id"]
        except model.HardwareHistoryContractError:
            assert expected.get("error") == "contract", case["id"]
        else:
            assert expected.get("valid") is True, case["id"]
            assert route.canonical_query() == expected["canonical_query"], case["id"]

    # Query filtering works without altering timeline semantics.
    filtered_attr = _build(
        fixture,
        _case(fixture, "late-arrival-record"),
        path=f"/devices/{fixture['selection_key']}/history/hardware?attribute=cpu.cores",
    )
    assert [
        e["history_id"] for e in filtered_attr["content"]["timeline"]["entries"]
    ] == ["h_late", "h1"]

    filtered_late = _build(
        fixture,
        _case(fixture, "late-arrival-record"),
        path=f"/devices/{fixture['selection_key']}/history/hardware?late_only=true",
    )
    assert [
        e["history_id"] for e in filtered_late["content"]["timeline"]["entries"]
    ] == ["h_late"]


def test_boundary_state_cases():
    fixture = _fixture()
    for case in fixture["states"]:
        state = model.classify_boundary_state(**case["kwargs"])
        expected = case["expected"]
        assert state["status"] == expected["status"], case["id"]
        assert state["aria_busy"] is expected["aria_busy"], case["id"]
        assert state["aria"]["aria_live"] == expected["politeness"], case["id"]
        assert state["retryable"] is expected["retryable"], case["id"]
        if "code" in expected:
            assert state["code"] == expected["code"], case["id"]


def test_denied_views_never_render_stale_data_or_tenant_ids():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    denied_cases = [c for c in fixture["cases"] if c["expected"]["access"] == "denied"]
    assert len(denied_cases) == 5
    for case in denied_cases:
        doc = _build(fixture, case)
        assert doc["content"] == {
            "state": "denied",
            "timeline": None,
            "caveats": doc["content"]["caveats"],
        }
        assert doc["access"]["aria"]["role"] == "alert"
        assert doc["access"]["aria"]["aria_live"] == "assertive"
        serialized = json.dumps(doc)
        for secret_or_stale in (
            tenant_a,
            tenant_b,
            "17179869184",
            "ref_synthetic_h1",
            "fleet-rec-1",
            "osquery-rec-1",
        ):
            assert secret_or_stale not in serialized, (case["id"], secret_or_stale)


def test_authorized_views_have_no_private_keys_or_tenant_ids():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    for case in fixture["cases"]:
        if case["expected"]["access"] != "authorized":
            continue
        doc = _build(fixture, case)
        assert shell_security.find_private_keys(doc["content"]["timeline"]) == []
        serialized = json.dumps(doc)
        assert tenant_a not in serialized, case["id"]
        assert tenant_b not in serialized, case["id"]


def test_passive_only_and_wcag_semantics():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "chronological-attributed-timeline"))
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    assert doc["headings"][0] == {
        "level": 1,
        "id": "hardware-history-heading",
        "text": "Hardware observation history",
    }
    assert len(doc["headings"]) == 6
    assert doc["wcag"]["list_role"] == "list"
    assert doc["wcag"]["listitem_role"] == "listitem"
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert doc["wcag"]["target_size_px"] == 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}

    def _keys(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield k
                yield from _keys(v)
        elif isinstance(obj, list):
            for item in obj:
                yield from _keys(item)

    forbidden_actions = {
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
        "start_compute",
        "mdm_command",
    }
    assert not (set(_keys(doc)) & forbidden_actions)


def test_malformed_payloads_fail_closed():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    path = f"/devices/{fixture['selection_key']}/history/hardware"

    def _run(payload):
        return model.build_hardware_timeline(
            payload, path=path, current_tenant_id=tenant_a, now=fixture["now"]
        )

    mutations = (
        lambda p: p["membership"].__setitem__("status", "pending"),
        lambda p: p["device"].__setitem__("sources", {}),
        lambda p: p["device"]["records"][0].__setitem__("source", "undeclared"),
        lambda p: p["device"]["records"][0].__setitem__("attribute", "unknown.attr"),
        lambda p: p["device"]["records"][0].__setitem__("observed_at", "2026-03-01T10:00:00"),
        lambda p: p["device"]["records"][0].__setitem__("observed_at", "2026-02-30T10:00:00Z"),
        lambda p: p["device"]["records"][0].__setitem__("ingested_at", "2026-03-01"),
        lambda p: p["device"]["records"][0].__setitem__("status", "guessed"),
        lambda p: p["device"]["records"][0].__setitem__("status", "unsupported"),
        lambda p: p["device"]["records"][0].__setitem__("value", {"nested": 1}),
        lambda p: p["device"]["records"][0].__setitem__("revision", 2),
        lambda p: p["device"]["records"][0]["product_match"].__setitem__(
            "revision_label", None
        ),
        lambda p: p["device"]["records"][0]["product_match"].__setitem__(
            "revision_status", "unknown"
        ),
        lambda p: p["device"].__setitem__("extra", True),
    )
    for mutate in mutations:
        bad = copy.deepcopy(fixture["base"])
        mutate(bad)
        try:
            _run(bad)
        except (model.HardwareHistoryContractError, access.DeviceDetailsContractError):
            pass
        else:
            raise AssertionError("expected contract error for mutated payload")


def test_supersession_negative_controls():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    path = f"/devices/{fixture['selection_key']}/history/hardware"
    base_corr = _payload(fixture, _case(fixture, "correction-and-difference"))

    # Revision 2 ingested earlier than revision 1 is refused.
    earlier = copy.deepcopy(base_corr)
    earlier["device"]["records"][2]["ingested_at"] = "2026-03-01T09:00:00Z"
    try:
        model.build_hardware_timeline(
            earlier, path=path, current_tenant_id=tenant_a, now=fixture["now"]
        )
    except model.HardwareHistoryContractError:
        pass
    else:
        raise AssertionError("expected rejection for correction ingested before original")

    # Revision skipping (1 -> 3) is refused.
    skipped = copy.deepcopy(base_corr)
    skipped["device"]["records"][2]["revision"] = 3
    try:
        model.build_hardware_timeline(
            skipped, path=path, current_tenant_id=tenant_a, now=fixture["now"]
        )
    except model.HardwareHistoryContractError:
        pass
    else:
        raise AssertionError("expected rejection for revision jump")

    # Superseding a different source record is refused.
    wrong_target = copy.deepcopy(base_corr)
    wrong_target["device"]["records"][2]["supersedes_history_id"] = "h2"
    try:
        model.build_hardware_timeline(
            wrong_target, path=path, current_tenant_id=tenant_a, now=fixture["now"]
        )
    except model.HardwareHistoryContractError:
        pass
    else:
        raise AssertionError("expected rejection for cross-attribute supersession")


def test_load_fixture_rejects_non_synthetic():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bad.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.HardwareHistoryContractError:
            pass
        else:
            raise AssertionError("expected HardwareHistoryContractError")


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ATTRIBUTE TABLE") == model.render_attribute_table()
    assert _block(text, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
