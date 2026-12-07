"""Offline contract tests for UAD-E15-WP11-T01-ST01 (#1161).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/history/software/`` against the parent T01 module
(``apps/dashboard/history/software/e15_wp11_present_software_install_sighting_change_history.py``),
covering:
  - Chronological observed-time ordering and non-continuous state invariants
  - Synthetic reinstalls (single and multi-episode) preserving prior confirmed removals
  - Complete-absence confirmed removals (with and without prior present sightings)
  - Partial snapshot gaps, limited work profiles, permission loss, and unverified
    removal claims staying coverage_unknown (plus reobserved_after_gap)
  - Duplicate source preservation without inflating distinct source counts,
    contrasted with multi-source corroborated sightings
  - Same-time presence and version conflicts preserved without coercion
  - Late arrivals, revision corrections/retractions, expired evidence,
    unresolved catalog matches, and unknown observed_at
  - Fail-closed tenant/scope/selection denials with zero identifier bleed,
    URL-safe routing/query filtering, boundary states, passive-only boundaries,
    and WCAG 2.2 AA semantics.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import random
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.history.software import (  # noqa: E402
    e15_wp11_present_software_install_sighting_change_history as model,
)
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as inst_access,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "history" / "software"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "history" / "software" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-11-history-software.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
ROUTE_CASES = CASES_DATA["routes"]
STATE_CASES = CASES_DATA["states"]
CONTROLS = CONTROLS_DATA["controls"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "SoftwareHistorySecurityError": model.SoftwareHistorySecurityError,
    "SoftwareHistoryContractError": model.SoftwareHistoryContractError,
    "InstallationsListContractError": inst_access.InstallationsListContractError,
}


def _collect_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _payload(case: dict[str, Any]) -> dict[str, Any]:
    return model.apply_patch(copy.deepcopy(CASES_DATA["base"]), case["patch"])


def _build(
    case: dict[str, Any],
    *,
    path: str | None = None,
    scopes: set[str] | frozenset[str] | None = None,
    as_of: str | None = None,
    late_threshold_seconds: int = 3600,
) -> dict[str, Any]:
    return model.build_software_history(
        _payload(case),
        path=path or f"/devices/{CASES_DATA['selection_key']}/history/software",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        scopes=scopes,
        late_threshold_seconds=late_threshold_seconds,
        as_of=as_of,
    )


def _case(case_id: str) -> dict[str, Any]:
    return next(c for c in CASES if c["id"] == case_id)


def _entry(document: dict[str, Any], history_id: str) -> dict[str, Any]:
    return next(
        e
        for e in document["content"]["timeline"]["entries"]
        if e["history_id"] == history_id
    )


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [c["code"] for c in document["content"]["caveats"]]


def _expand_path(path_template: str) -> str:
    return path_template.replace("{selection_key}", CASES_DATA["selection_key"])


def test_fixture_bundle_metadata_and_contract_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP11-T01-ST01" in readme_text
    assert "#1161" in readme_text

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.history.software"
        assert payload["issue"] == 1161
        assert payload["work_item"] == "UAD-E15-WP11-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E15-WP11-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(route.get("synthetic") is True and route["id"] for route in ROUTE_CASES)
    assert all(state.get("synthetic") is True and state["id"] for state in STATE_CASES)
    assert all(ctrl.get("synthetic") is True and ctrl["id"] for ctrl in CONTROLS)
    assert len({ctrl["id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_case_categories = {
        "chronological_ordering",
        "synthetic_reinstall",
        "confirmed_removal",
        "partial_snapshot_gap",
        "duplicate_source",
        "same_time_conflict",
        "late_arrival",
        "revision_lineage",
        "evidence_lineage",
        "catalog_matching",
        "boundary_state",
        "access_denial",
    }
    assert required_case_categories <= {case["category"] for case in CASES}

    required_control_categories = {
        "route_security",
        "route_contract",
        "record_security",
        "payload_validation",
        "fixture_validation",
        "denial_privacy_invariant",
        "passive_only_invariant",
    }
    assert required_control_categories == {ctrl["category"] for ctrl in CONTROLS}

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    parent_case_ids = {case["id"] for case in parent_fixture["cases"]}
    st01_case_ids = {case["id"] for case in CASES}
    assert parent_case_ids <= st01_case_ids


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_software_history_fixture_cases(case: dict[str, Any]) -> None:
    doc = _build(case)
    expected = case["expected"]

    assert doc["plane"] == "private_user_device", case["id"]
    assert doc["route"] == {
        "path": f"/devices/{CASES_DATA['selection_key']}/history/software",
        "selection_key": CASES_DATA["selection_key"],
        "query": "",
        "url_safe": True,
    }, case["id"]
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, case["id"]
    assert doc["access"]["status"] == expected["access"], case["id"]
    if "access_code" in expected:
        assert doc["access"]["code"] == expected["access_code"], case["id"]
    assert doc["content"]["state"] == expected["state"], case["id"]

    codes = _caveat_codes(doc)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    device_id = CASES_DATA["base"]["device"]["device_id"]
    inst_id = CASES_DATA["base"]["device"]["records"][0]["installation_id"]
    snap_id = CASES_DATA["base"]["device"]["records"][0]["snapshot_id"]
    serialized = json.dumps(doc)
    for raw_id in (tenant_a, tenant_b, device_id, inst_id, snap_id):
        assert raw_id not in serialized, (case["id"], raw_id)

    if expected["access"] != "authorized":
        assert doc["content"]["timeline"] is None, case["id"]
        assert doc["access"]["aria"]["role"] == "alert", case["id"]
        assert doc["access"]["aria"]["aria_live"] == "assertive", case["id"]
        assert len(doc["headings"]) == 1, case["id"]
        return

    assert doc["access"]["aria"]["role"] == "status", case["id"]
    assert doc["access"]["aria"]["aria_live"] == "polite", case["id"]
    assert len(doc["headings"]) == 7, case["id"]
    assert doc["headings"][0] == {
        "level": 1,
        "id": "software-history-heading",
        "text": "Software observation history",
    }

    tl = doc["content"]["timeline"]
    assert tl is not None, case["id"]
    assert tl["continuous_state_assumed"] is False, case["id"]
    assert shell_security.find_private_keys(tl) == [], case["id"]

    entries = tl["entries"]
    assert [e["history_id"] for e in entries] == expected["order"], case["id"]
    late_ids = [e["history_id"] for e in entries if e["late_arrival"]["is_late"]]
    assert late_ids == expected["late_ids"], case["id"]

    if "change_kinds" in expected:
        assert [e["change"]["change_kind"] for e in entries] == expected["change_kinds"], case["id"]

    for key, val in expected.get("summary", {}).items():
        assert tl["summary"][key] == val, (case["id"], key)

    for history_id, check in expected.get("entry_checks", {}).items():
        entry = _entry(doc, history_id)
        if "observed_at" in check:
            assert entry["observed_at"] == check["observed_at"], (case["id"], history_id)
        if "install_episode" in check:
            assert entry["install_episode"] == check["install_episode"], (case["id"], history_id)
        if "prior_gap_unconfirmed" in check:
            assert entry["change"]["prior_gap_unconfirmed"] is check["prior_gap_unconfirmed"], (
                case["id"],
                history_id,
            )
        for rc_key in ("removal_status", "removal_confirmed", "removal_implied", "coverage_status", "basis"):
            if rc_key in check:
                assert entry["removal_coverage"][rc_key] == check[rc_key], (
                    case["id"],
                    history_id,
                    rc_key,
                )
        for dup_key, dup_val in check.get("duplicate_source", {}).items():
            assert entry["duplicate_source"][dup_key] == dup_val, (
                case["id"],
                history_id,
                dup_key,
            )
        for st_key, st_val in check.get("same_time", {}).items():
            assert entry["same_time"][st_key] == st_val, (case["id"], history_id, st_key)
        for late_key, late_val in check.get("late_arrival", {}).items():
            assert entry["late_arrival"][late_key] == late_val, (case["id"], history_id, late_key)


@pytest.mark.parametrize("route_case", ROUTE_CASES, ids=[r["id"] for r in ROUTE_CASES])
def test_valid_route_and_query_cases(route_case: dict[str, Any]) -> None:
    path = _expand_path(route_case["path"])
    route = model.parse_history_route(path)
    expected = route_case["expected"]
    assert expected["valid"] is True
    assert route.selection_key == CASES_DATA["selection_key"]
    assert route.canonical_query() == expected["canonical_query"]


@pytest.mark.parametrize("state_case", STATE_CASES, ids=[s["id"] for s in STATE_CASES])
def test_boundary_state_cases(state_case: dict[str, Any]) -> None:
    state = model.classify_boundary_state(**state_case["kwargs"])
    expected = state_case["expected"]
    assert state["status"] == expected["status"], state_case["id"]
    assert state["aria_busy"] is expected["aria_busy"], state_case["id"]
    assert state["aria"]["aria_live"] == expected["politeness"], state_case["id"]
    assert state["aria"]["aria_atomic"] is True, state_case["id"]
    assert state["retryable"] is expected["retryable"], state_case["id"]
    if "code" in expected:
        assert state["code"] == expected["code"], state_case["id"]


def test_synthetic_reinstall_and_multi_episode_preservation() -> None:
    doc = _build(_case("synthetic-reinstall"))
    tl = doc["content"]["timeline"]
    assert tl["summary"]["confirmed_removal_count"] == 1
    assert tl["summary"]["reinstall_count"] == 1
    assert _entry(doc, "s_uninstall")["removal_coverage"]["removal_confirmed"] is True
    assert _entry(doc, "s_reinstall")["install_episode"] == 2
    assert _entry(doc, "s_reinstall")["change"]["change_kind"] == "reinstalled"

    multi_doc = _build(_case("synthetic-reinstall-multi-episode-after-complete-absence"))
    multi_tl = multi_doc["content"]["timeline"]
    assert multi_tl["summary"]["confirmed_removal_count"] == 2
    assert multi_tl["summary"]["reinstall_count"] == 2
    assert _entry(multi_doc, "s_absent_ep1")["removal_coverage"]["basis"] == "complete_snapshot_absence"
    assert _entry(multi_doc, "s_reinstall_ep2")["install_episode"] == 2
    assert _entry(multi_doc, "s_uninst_ep2")["removal_coverage"]["basis"] == "explicit_uninstall"
    assert _entry(multi_doc, "s_reinstall_ep3")["install_episode"] == 3
    assert multi_tl["removal_assessments"][0]["install_episodes"] == 3


def test_duplicate_source_vs_corroborated_sighting_and_conflicts() -> None:
    dup_doc = _build(_case("duplicate-source"))
    dup_tl = dup_doc["content"]["timeline"]
    assert dup_tl["summary"]["duplicate_source_count"] == 1
    assert dup_tl["removal_assessments"][0]["has_duplicate_source"] is True
    assert dup_tl["removal_assessments"][0]["distinct_sources"] == ["fleet", "osquery"]

    corrob_doc = _build(_case("corroborated-same-time-sighting"))
    corrob_tl = corrob_doc["content"]["timeline"]
    assert corrob_tl["summary"]["duplicate_source_count"] == 0
    assert _entry(corrob_doc, "s_corroborated")["change"]["change_kind"] == "corroborated_sighting"

    ver_doc = _build(_case("same-time-version-conflict"))
    assert _entry(ver_doc, "s2")["version"] == "1.2.0"
    assert _entry(ver_doc, "s_ver_conflict")["version"] == "1.2.1"
    assert _entry(ver_doc, "s_ver_conflict")["change"]["change_kind"] == "same_time_conflict"


def test_partial_gap_profile_separation_and_query_filtering() -> None:
    case = _case("limited-work-profile-gap")
    payload = _payload(case)
    # Match user-profile software metadata in work profile to verify profile separation.
    payload["device"]["records"][2]["software"] = copy.deepcopy(payload["device"]["records"][0]["software"])
    payload["device"]["records"][3]["software"] = copy.deepcopy(payload["device"]["records"][0]["software"])
    doc = model.build_software_history(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/history/software",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    by_kind = {a["profile_kind"]: a for a in doc["content"]["timeline"]["removal_assessments"]}
    assert by_kind["user"]["removal_status"] == "not_removed"
    assert by_kind["work"]["removal_status"] == "coverage_unknown"

    filtered_work = _build(
        case,
        path=f"/devices/{CASES_DATA['selection_key']}/history/software?profile_kind=work",
    )
    assert [e["history_id"] for e in filtered_work["content"]["timeline"]["entries"]] == [
        "s_work_present",
        "s_work_absent",
    ]

    filtered_unknown = _build(
        _case("partial-snapshot-gap"),
        path=f"/devices/{CASES_DATA['selection_key']}/history/software?removal_status=coverage_unknown",
    )
    assert [e["history_id"] for e in filtered_unknown["content"]["timeline"]["entries"]] == ["s_gap"]

    filtered_late = _build(
        _case("late-arrival-sighting"),
        path=f"/devices/{CASES_DATA['selection_key']}/history/software?late_only=true",
    )
    assert [e["history_id"] for e in filtered_late["content"]["timeline"]["entries"]] == ["s_late"]


def test_late_arrival_as_of_and_input_order_independence() -> None:
    case = _case("late-arrival-sighting")
    doc = _build(case)

    payload = _payload(case)
    shuffled = copy.deepcopy(payload)
    random.Random(1161).shuffle(shuffled["device"]["records"])
    rebuilt = model.build_software_history(
        shuffled,
        path=f"/devices/{CASES_DATA['selection_key']}/history/software",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert rebuilt["content"]["timeline"] == doc["content"]["timeline"]

    as_of_doc = _build(
        _case("chronological-sightings-and-upgrade"),
        as_of="2026-03-02T00:00:00Z",
    )
    assert "ingested_after_as_of" in _entry(as_of_doc, "s2")["late_arrival"]["reasons"]


def test_revisions_expired_evidence_unresolved_catalog_and_scope_denial() -> None:
    corr_doc = _build(_case("revision-correction-preserved"))
    assert _entry(corr_doc, "s1")["is_current_revision"] is False
    assert _entry(corr_doc, "s1")["superseded_by"] == "s1_rev2"
    assert _entry(corr_doc, "s1_rev2")["is_current_revision"] is True

    retract_doc = _build(_case("revision-retraction-preserved"))
    assert _entry(retract_doc, "s1")["superseded_by"] == "s1_retract"
    assert _entry(retract_doc, "s1_retract")["change"]["change_kind"] == "retracted"

    exp_doc = _build(_case("expired-evidence"))
    ev = _entry(exp_doc, "s1")["evidence"]
    assert ev["raw_ref_status"] == "expired"
    assert ev["raw_ref_id"] is None
    assert ev["expired"] is True
    assert ev["lineage_preserved"] is True
    assert "ref_synthetic_s1" not in json.dumps(exp_doc)

    unres_doc = _build(_case("unresolved-catalog-match"))
    cm = unres_doc["content"]["timeline"]["catalog_matches"]
    assert cm["unresolved_kept_distinct"] is True
    assert cm["unresolved"][0]["merged"] is False
    assert len(cm["unresolved"][0]["candidates"]) == 2

    scope_denied = _build(_case("chronological-sightings-and-upgrade"), scopes={"catalog:read"})
    assert scope_denied["access"]["status"] == "denied"
    assert scope_denied["access"]["code"] == "missing_scope"
    assert scope_denied["content"]["timeline"] is None


@pytest.mark.parametrize("control", CONTROLS, ids=[c["id"] for c in CONTROLS])
def test_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(_expand_path(control["path"]))
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(_expand_path(control["path"]))
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, model.SoftwareHistorySecurityError)

    elif category == "record_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        bad_payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        with pytest.raises(expected_exc) as exc_info:
            model.build_software_history(
                bad_payload,
                path=f"/devices/{CASES_DATA['selection_key']}/history/software",
                current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                now=CASES_DATA["now"],
            )
        assert exc_info.value.code == control["expected_code"]

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        base_case_id = control.get("base_case")
        base_payload = (
            _payload(_case(base_case_id))
            if base_case_id is not None
            else copy.deepcopy(CASES_DATA["base"])
        )
        bad_payload = model.apply_patch(base_payload, control["patch"])
        with pytest.raises(expected_exc):
            model.build_software_history(
                bad_payload,
                path=f"/devices/{CASES_DATA['selection_key']}/history/software",
                current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                now=CASES_DATA["now"],
                late_threshold_seconds=control.get("late_threshold_seconds", 3600),
            )

    elif category == "fixture_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with tempfile.TemporaryDirectory() as directory:
            fixture_file = Path(directory) / "fixture.json"
            if "raw_text" in control:
                fixture_file.write_text(control["raw_text"], encoding="utf-8")
            else:
                fixture_file.write_text(
                    json.dumps(control["fixture_payload"]),
                    encoding="utf-8",
                )
            with pytest.raises(expected_exc):
                model.load_fixture(fixture_file)

    elif category == "denial_privacy_invariant":
        for case_id in control["denied_case_ids"]:
            doc = _build(_case(case_id))
            assert doc["access"]["status"] == "denied", case_id
            assert doc["content"]["state"] == "denied", case_id
            assert doc["content"]["timeline"] is None, case_id
            assert doc["access"]["aria"]["role"] == "alert", case_id
            assert doc["access"]["aria"]["aria_live"] == "assertive", case_id
            serialized = json.dumps(doc)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)

    elif category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            doc = _build(case)
            assert doc["capabilities"] == {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "actions": [],
            }, case["id"]
            assert not (_collect_keys(doc) & forbidden), case["id"]

    else:
        raise AssertionError(f"Unexpected negative control category: {category!r}")


def test_wcag_semantics_and_base_fixture_immutability() -> None:
    snapshot = copy.deepcopy(CASES_DATA["base"])
    for case in CASES:
        doc = _build(case)
        assert doc["wcag"]["list_role"] == "list"
        assert doc["wcag"]["listitem_role"] == "listitem"
        assert doc["wcag"]["status_text_not_color_only"] is True
        assert doc["wcag"]["target_size_px"] == 44
        assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert CASES_DATA["base"] == snapshot
