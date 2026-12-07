"""Offline tests for the software install sighting/change history view (E15-11, UAD-E15-WP11-T01, #1096).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- ordered observed changes without assuming continuous state
- confirmed removal vs coverage_unknown (explicit uninstall / complete absence vs
  partial snapshot gap, limited work profile, permission loss, unverified claim,
  and same-time presence conflict)
- synthetic reinstall (episode increment with preserved prior removal) vs
  re-observation after a partial snapshot gap
- duplicate source preservation without inflating distinct source counts
- late-arrival ordering/labels, revision corrections, expired evidence, unresolved
  catalog matches, unknown observed_at, and profile separation
- fail-closed tenant/scope access denials, URL/query safety, WCAG 2.2 AA
  semantics, passive-only boundaries, and document/fixture synchronization.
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

MODULE_PATH = HERE / "e15_wp11_present_software_install_sighting_change_history.py"


def _load_history_module():
    spec = importlib.util.spec_from_file_location(
        "e15_wp11_present_software_install_sighting_change_history", MODULE_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_history_module()

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as inst_access,
)

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-11-history-software.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base"]), case["patch"])


def _build(
    fixture,
    case,
    *,
    path=None,
    scopes=None,
    as_of=None,
    late_threshold_seconds=3600,
):
    return model.build_software_history(
        _payload(fixture, case),
        path=path or f"/devices/{fixture['selection_key']}/history/software",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
        scopes=scopes,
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
            tl = doc["content"]["timeline"]
            assert tl["continuous_state_assumed"] is False, case["id"]
            entries = tl["entries"]
            assert [e["history_id"] for e in entries] == expected["order"], case["id"]
            late_ids = [e["history_id"] for e in entries if e["late_arrival"]["is_late"]]
            assert late_ids == expected["late_ids"], case["id"]
        else:
            assert doc["content"]["timeline"] is None, case["id"]


def test_synthetic_reinstall_and_confirmed_removals():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "synthetic-reinstall"))
    tl = doc["content"]["timeline"]
    assert [e["history_id"] for e in tl["entries"]] == [
        "s1",
        "s2",
        "s_uninstall",
        "s_reinstall",
    ]
    assert [c["change_kind"] for c in tl["observed_changes"]] == [
        "initial_observed",
        "version_changed",
        "removed_confirmed",
        "reinstalled",
    ]

    e1 = _entry(doc, "s1")
    e2 = _entry(doc, "s2")
    e_uninst = _entry(doc, "s_uninstall")
    e_reinst = _entry(doc, "s_reinstall")

    assert e1["install_episode"] == 1
    assert e1["continuous_state_assumed"] is False
    assert e2["change"]["previous_version"] == "1.0.0"
    assert e_uninst["removal_coverage"]["removal_status"] == "confirmed"
    assert e_uninst["removal_coverage"]["removal_confirmed"] is True
    assert e_uninst["removal_coverage"]["basis"] == "explicit_uninstall"

    assert e_reinst["install_episode"] == 2
    assert e_reinst["removal_coverage"]["removal_status"] == "not_removed"
    assert e_reinst["removal_coverage"]["removal_confirmed"] is False
    assert tl["summary"]["reinstall_count"] == 1
    assert tl["summary"]["confirmed_removal_count"] == 1

    # Complete snapshot absence on a complete profile with ok/granted source also confirms removal.
    abs_doc = _build(fixture, _case(fixture, "complete-absence-confirmed-removal"))
    e_abs = _entry(abs_doc, "s_absent_complete")
    assert e_abs["removal_coverage"]["removal_status"] == "confirmed"
    assert e_abs["removal_coverage"]["removal_confirmed"] is True
    assert e_abs["removal_coverage"]["basis"] == "complete_snapshot_absence"
    assessment = abs_doc["content"]["timeline"]["removal_assessments"][0]
    assert assessment["removal_status"] == "confirmed"
    assert assessment["removal_confirmed"] is True


def test_partial_snapshot_gap_and_unknown_coverage_never_confirm_removal():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "partial-snapshot-gap"))
    tl = doc["content"]["timeline"]
    e_gap = _entry(doc, "s_gap")
    e_reobs = _entry(doc, "s_reobserved")

    assert e_gap["change"]["change_kind"] == "partial_snapshot_gap"
    assert e_gap["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert e_gap["removal_coverage"]["removal_confirmed"] is False
    assert e_gap["removal_coverage"]["removal_implied"] is False
    assert e_gap["removal_coverage"]["coverage_status"] == "unknown"
    assert e_gap["removal_coverage"]["basis"] == "partial_snapshot_gap"

    # Re-observing after an unconfirmed gap does NOT invent a reinstall.
    assert e_reobs["change"]["change_kind"] == "reobserved_after_gap"
    assert e_reobs["change"]["prior_gap_unconfirmed"] is True
    assert e_reobs["install_episode"] == 1
    assert tl["summary"]["reinstall_count"] == 0
    assert tl["summary"]["partial_gap_count"] == 1

    # Complete-flagged absent snapshot on a limited work profile stays coverage_unknown.
    work_doc = _build(fixture, _case(fixture, "limited-work-profile-gap"))
    e_work_abs = _entry(work_doc, "s_work_absent")
    assert e_work_abs["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert e_work_abs["removal_coverage"]["removal_confirmed"] is False
    assert e_work_abs["removal_coverage"]["basis"] == "limited_work_profile"

    # Revoked/denied source permission stays coverage_unknown.
    perm_doc = _build(fixture, _case(fixture, "permission-lost-coverage-unknown"))
    e_perm = _entry(perm_doc, "s_perm_lost")
    assert e_perm["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert e_perm["removal_coverage"]["removal_confirmed"] is False
    assert e_perm["removal_coverage"]["basis"] == "permission_lost"


def test_duplicate_source_preserved_without_inflating_distinct_sources():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "duplicate-source"))
    tl = doc["content"]["timeline"]
    assert [e["history_id"] for e in tl["entries"]] == ["s1", "s_dup", "s2"]

    e_s1 = _entry(doc, "s1")
    e_dup = _entry(doc, "s_dup")
    assert e_s1["observed_at"] == "2026-03-01T10:00:00Z"
    assert e_dup["observed_at"] == "2026-03-01T10:00:00Z"

    assert e_s1["duplicate_source"]["is_duplicate_source"] is True
    assert e_s1["duplicate_source"]["duplicate_role"] == "primary"
    assert e_s1["duplicate_source"]["distinct_source_count"] == 1
    assert e_dup["duplicate_source"]["is_duplicate_source"] is True
    assert e_dup["duplicate_source"]["duplicate_role"] == "duplicate"
    assert e_dup["duplicate_source"]["distinct_source_count"] == 1
    assert e_dup["duplicate_source"]["agreement"] == "agreed"
    assert e_dup["change"]["change_kind"] == "duplicate_source_sighting"
    assert tl["summary"]["duplicate_source_count"] == 1
    assert "duplicate_source:s_dup" in _caveat_codes(doc)

    assessment = tl["removal_assessments"][0]
    assert assessment["has_duplicate_source"] is True
    assert assessment["distinct_sources"] == ["fleet", "osquery"]


def test_same_time_presence_conflict_and_utc_normalization():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "same-time-presence-conflict"))
    e_s2 = _entry(doc, "s2")
    e_conf = _entry(doc, "s_conflict")

    assert e_s2["observed_at"] == "2026-03-02T10:00:00Z"
    assert e_conf["observed_at"] == "2026-03-02T10:00:00Z"
    assert e_s2["same_time"]["is_same_time"] is True
    assert e_s2["same_time"]["agreement"] == "disagreed"
    assert e_conf["same_time"]["agreement"] == "disagreed"
    assert e_s2["present"] is True and e_conf["present"] is False
    assert e_s2["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert e_conf["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert e_conf["removal_coverage"]["removal_confirmed"] is False
    assert e_conf["change"]["change_kind"] == "same_time_conflict"


def test_late_arrival_and_input_order_independence():
    fixture = _fixture()
    case = _case(fixture, "late-arrival-sighting")
    doc = _build(fixture, case)
    assert [e["history_id"] for e in doc["content"]["timeline"]["entries"]] == [
        "s_late",
        "s1",
        "s2",
    ]
    late = _entry(doc, "s_late")
    assert late["late_arrival"]["is_late"] is True
    assert late["late_arrival"]["label"] == "Late arrival"
    assert late["late_arrival"]["reasons"] == [
        "out_of_order_ingestion",
        "delayed_ingestion",
    ]

    as_of_doc = _build(
        fixture,
        _case(fixture, "chronological-sightings-and-upgrade"),
        as_of="2026-03-02T00:00:00Z",
    )
    assert "ingested_after_as_of" in _entry(as_of_doc, "s2")["late_arrival"]["reasons"]

    payload = _payload(fixture, case)
    shuffled = copy.deepcopy(payload)
    rng = random.Random(1096)
    rng.shuffle(shuffled["device"]["records"])
    rebuilt = model.build_software_history(
        shuffled,
        path=f"/devices/{fixture['selection_key']}/history/software",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    assert rebuilt["content"]["timeline"] == doc["content"]["timeline"]


def test_revision_correction_expired_unverified_unresolved_and_unknown_time():
    fixture = _fixture()

    corr_doc = _build(fixture, _case(fixture, "revision-correction-preserved"))
    s1 = _entry(corr_doc, "s1")
    s1_rev2 = _entry(corr_doc, "s1_rev2")
    assert s1["is_current_revision"] is False
    assert s1["superseded_by"] == "s1_rev2"
    assert s1["version"] == "1.0.0"
    assert s1_rev2["is_current_revision"] is True
    assert s1_rev2["supersedes_history_id"] == "s1"
    assert s1_rev2["change"]["change_kind"] == "corrected"

    exp_doc = _build(fixture, _case(fixture, "expired-evidence"))
    ev = _entry(exp_doc, "s1")["evidence"]
    assert ev["raw_ref_status"] == "expired"
    assert ev["raw_ref_id"] is None
    assert ev["expired"] is True
    assert ev["lineage_preserved"] is True
    assert "ref_synthetic_s1" not in json.dumps(exp_doc)

    unv_doc = _build(fixture, _case(fixture, "unverified-removal-claim"))
    unv = _entry(unv_doc, "s_unverified_uninst")
    assert unv["status"] == "unverified"
    assert unv["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert unv["removal_coverage"]["removal_confirmed"] is False
    assert unv["removal_coverage"]["basis"] == "unverified_removal_claim"

    unres_doc = _build(fixture, _case(fixture, "unresolved-catalog-match"))
    unres = _entry(unres_doc, "s_unres_cat")
    assert unres["catalog_match"]["status"] == "unresolved"
    assert unres["catalog_match"]["merged"] is False
    assert unres["catalog_match"]["candidate_count"] == 2
    cm_summary = unres_doc["content"]["timeline"]["catalog_matches"]
    assert cm_summary["unresolved_kept_distinct"] is True
    assert [u["history_id"] for u in cm_summary["unresolved"]] == ["s_unres_cat"]

    unk_doc = _build(fixture, _case(fixture, "unknown-observed-time"))
    last = unk_doc["content"]["timeline"]["entries"][-1]
    assert last["history_id"] == "s_no_time"
    assert last["observed_at"] is None
    assert last["observed_time_status"] == "unknown"
    assert last["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert last["change"]["change_kind"] == "unscheduled_observed_time"


def test_profile_separation_across_user_and_work_profiles():
    fixture = _fixture()
    case = _case(fixture, "limited-work-profile-gap")
    payload = _payload(fixture, case)
    # Use the exact same software name/bundle in work profile as user profile.
    payload["device"]["records"][2]["software"] = copy.deepcopy(
        payload["device"]["records"][0]["software"]
    )
    payload["device"]["records"][3]["software"] = copy.deepcopy(
        payload["device"]["records"][0]["software"]
    )
    doc = model.build_software_history(
        payload,
        path=f"/devices/{fixture['selection_key']}/history/software",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    assessments = doc["content"]["timeline"]["removal_assessments"]
    assert len(assessments) == 2
    by_kind = {a["profile_kind"]: a for a in assessments}
    assert by_kind["user"]["removal_status"] == "not_removed"
    assert by_kind["work"]["removal_status"] == "coverage_unknown"


def test_route_query_validation_and_filtering():
    fixture = _fixture()
    for case in fixture["routes"]:
        path = case["path"].replace("{selection_key}", fixture["selection_key"])
        expected = case["expected"]
        try:
            route = model.parse_history_route(path)
        except model.SoftwareHistorySecurityError as exc:
            assert expected.get("error") == "private_value_in_url", case["id"]
            assert exc.code == "private_value_in_url", case["id"]
        except model.SoftwareHistoryContractError:
            assert expected.get("error") == "contract", case["id"]
        else:
            assert expected.get("valid") is True, case["id"]
            assert route.canonical_query() == expected["canonical_query"], case["id"]

    filtered_work = _build(
        fixture,
        _case(fixture, "limited-work-profile-gap"),
        path=f"/devices/{fixture['selection_key']}/history/software?profile_kind=work",
    )
    assert [
        e["history_id"] for e in filtered_work["content"]["timeline"]["entries"]
    ] == ["s_work_present", "s_work_absent"]

    filtered_unknown = _build(
        fixture,
        _case(fixture, "partial-snapshot-gap"),
        path=f"/devices/{fixture['selection_key']}/history/software?removal_status=coverage_unknown",
    )
    assert [
        e["history_id"] for e in filtered_unknown["content"]["timeline"]["entries"]
    ] == ["s_gap"]

    filtered_late = _build(
        fixture,
        _case(fixture, "late-arrival-sighting"),
        path=f"/devices/{fixture['selection_key']}/history/software?late_only=true",
    )
    assert [
        e["history_id"] for e in filtered_late["content"]["timeline"]["entries"]
    ] == ["s_late"]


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


def test_denied_views_and_zero_identifier_bleed():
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
        for forbidden in (
            tenant_a,
            tenant_b,
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222221",
            "33333333-3333-4333-8333-333333333301",
            "ref_synthetic_s1",
            "Example Editor",
        ):
            assert forbidden not in serialized, (case["id"], forbidden)

    # Missing tenant:read scope also denies fail-closed.
    scope_denied = _build(
        fixture,
        _case(fixture, "chronological-sightings-and-upgrade"),
        scopes={"catalog:read"},
    )
    assert scope_denied["access"]["status"] == "denied"
    assert scope_denied["access"]["code"] == "missing_scope"
    assert scope_denied["content"]["timeline"] is None

    # Cross-tenant or cross-device record inside an authorized device payload fails closed.
    for field, bad_val in (
        ("tenant_id", tenant_b),
        ("device_id", "99999999-9999-4999-8999-999999999999"),
    ):
        bad_payload = copy.deepcopy(fixture["base"])
        bad_payload["device"]["records"][0][field] = bad_val
        try:
            model.build_software_history(
                bad_payload,
                path=f"/devices/{fixture['selection_key']}/history/software",
                current_tenant_id=tenant_a,
                now=fixture["now"],
            )
        except model.SoftwareHistorySecurityError:
            pass
        else:
            raise AssertionError(f"expected security error for {field}")


def test_authorized_views_have_no_private_keys_or_raw_uuids():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    device_id = fixture["base"]["device"]["device_id"]
    inst_id = fixture["base"]["device"]["records"][0]["installation_id"]
    snap_id = fixture["base"]["device"]["records"][0]["snapshot_id"]

    for case in fixture["cases"]:
        if case["expected"]["access"] != "authorized":
            continue
        doc = _build(fixture, case)
        assert shell_security.find_private_keys(doc["content"]["timeline"]) == []
        serialized = json.dumps(doc)
        for raw_id in (tenant_a, tenant_b, device_id, inst_id, snap_id):
            assert raw_id not in serialized, (case["id"], raw_id)


def test_passive_only_and_wcag_semantics():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "chronological-sightings-and-upgrade"))
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    assert doc["headings"][0] == {
        "level": 1,
        "id": "software-history-heading",
        "text": "Software observation history",
    }
    assert len(doc["headings"]) == 7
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
        "uninstall",
        "lock",
        "wipe",
        "start_compute",
        "mdm_command",
    }
    assert not (set(_keys(doc)) & forbidden_actions)


def test_malformed_payloads_and_supersession_negative_controls():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    path = f"/devices/{fixture['selection_key']}/history/software"

    def _run(payload):
        return model.build_software_history(
            payload, path=path, current_tenant_id=tenant_a, now=fixture["now"]
        )

    mutations = (
        lambda p: p["membership"].__setitem__("status", "pending"),
        lambda p: p["device"].__setitem__("sources", {}),
        lambda p: p["device"].__setitem__("profiles", []),
        lambda p: p["device"]["records"][0].__setitem__("source", "undeclared"),
        lambda p: p["device"]["records"][0].__setitem__("profile_kind", "admin"),
        lambda p: p["device"]["records"][0].__setitem__("sighting_kind", "guessed"),
        lambda p: p["device"]["records"][0].__setitem__("coverage", "full"),
        lambda p: p["device"]["records"][0].__setitem__("observed_at", "2026-03-01T10:00:00"),
        lambda p: p["device"]["records"][0].__setitem__("observed_at", "2026-02-30T10:00:00Z"),
        lambda p: p["device"]["records"][0].__setitem__("ingested_at", "2026-03-01"),
        lambda p: p["device"]["records"][0].__setitem__("status", "guessed"),
        lambda p: p["device"]["records"][0].__setitem__("revision", 2),
        lambda p: p["device"]["records"][0]["catalog_match"].__setitem__("catalog_id", None),
        lambda p: p["device"].__setitem__("extra", True),
    )
    for mutate in mutations:
        bad = copy.deepcopy(fixture["base"])
        mutate(bad)
        try:
            _run(bad)
        except (model.SoftwareHistoryContractError, inst_access.InstallationsListContractError):
            pass
        else:
            raise AssertionError("expected contract error for mutated payload")

    base_corr = _payload(fixture, _case(fixture, "revision-correction-preserved"))

    earlier = copy.deepcopy(base_corr)
    earlier["device"]["records"][2]["ingested_at"] = "2026-03-01T09:00:00Z"
    try:
        _run(earlier)
    except model.SoftwareHistoryContractError:
        pass
    else:
        raise AssertionError("expected rejection for correction ingested before original")

    skipped = copy.deepcopy(base_corr)
    skipped["device"]["records"][2]["revision"] = 3
    try:
        _run(skipped)
    except model.SoftwareHistoryContractError:
        pass
    else:
        raise AssertionError("expected rejection for revision jump")

    wrong_target = copy.deepcopy(base_corr)
    wrong_target["device"]["records"][2]["supersedes_history_id"] = "s2"
    try:
        _run(wrong_target)
    except model.SoftwareHistoryContractError:
        pass
    else:
        raise AssertionError("expected rejection for cross-record supersession")


def test_load_fixture_rejects_non_synthetic():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bad.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.SoftwareHistoryContractError:
            pass
        else:
            raise AssertionError("expected SoftwareHistoryContractError")


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "CHANGE TABLE") == model.render_change_rule_table()
    assert _block(text, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
