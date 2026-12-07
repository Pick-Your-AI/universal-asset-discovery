"""Offline contract tests for UAD-E15-WP21-T01-ST01 (#1181).

Exercises every synthetic case, masked local fixture snapshot, pending/slow/
empty/error state, tenant switch, browser coverage limit, and fail-closed
negative control at ``tests/fixtures/uad/e15/testing/journeys/`` against the
parent T01 module
(``apps/dashboard/testing/journeys/e15_wp21_reusable_offline_dashboard_journeys_with_control_model.py``).

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

JOURNEYS_MODULE_NAME = "e15_wp21_reusable_offline_dashboard_journeys_with_control_model"
JOURNEYS_MODULE_PATH = (
    ROOT / "apps" / "dashboard" / "testing" / "journeys" / f"{JOURNEYS_MODULE_NAME}.py"
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


journeys = _load_module(JOURNEYS_MODULE_NAME, JOURNEYS_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.consent.interface import (  # noqa: E402
    e15_wp18_show_grant_scope_source_and_revoke_consequences as consent_model,
)
from apps.dashboard.export.download import (  # noqa: E402
    e15_wp16_provide_tenant_scoped_bounded_export_with_warnin as export_model,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "testing" / "journeys"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "testing" / "journeys" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-21-testing-journeys.md"

CASES_DATA = journeys.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "JourneyContractError": journeys.JourneyContractError,
    "JourneySecurityError": journeys.JourneySecurityError,
    "ConsentInterfaceSecurityError": consent_model.ConsentInterfaceSecurityError,
    "ExportSecurityError": export_model.ExportSecurityError,
    "ValueError": ValueError,
}


def _journey_by_id(journey_id: str) -> dict[str, Any]:
    for item in CASES_DATA["journeys"]:
        if item["id"] == journey_id:
            return item
    raise KeyError(journey_id)


def _new_tenant_a_session(
    *,
    scopes: list[str] | None = None,
) -> tuple[Any, Any, dict[str, Any]]:
    backend = journeys.ControlledFixtureBackend(CASES_DATA)
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    session = journeys.DashboardJourneySession(
        backend,
        tenant_id=tenant_a["tenant_id"],
        authorized_tenants=[
            CASES_DATA["tenants"]["tenant_a"]["tenant_id"],
            CASES_DATA["tenants"]["tenant_b"]["tenant_id"],
        ],
        scopes=scopes
        or [
            "tenant:read",
            "catalog:read",
            "consent:read",
            "consent:write",
            "privacy:export",
        ],
        membership=tenant_a["membership"],
        actor_spec=tenant_a["actor_admin"],
    )
    return backend, session, tenant_a


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1181
        assert data["work_item"] == "UAD-E15-WP21-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP21-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8").lower()
    assert "synthetic" in readme_text
    assert "cases.json" in readme_text
    assert "negative-controls.json" in readme_text

    parent_fx = journeys.load_fixture(PARENT_FIXTURE_PATH)
    parent_neg_ids = {n["id"] for n in parent_fx["negative_controls"]}
    st01_neg_ids = {n["id"] for n in CASES_DATA["negative_controls"]}
    assert parent_neg_ids <= st01_neg_ids


@pytest.mark.parametrize("journey_spec", CASES_DATA["journeys"], ids=lambda j: j["id"])
def test_all_journeys_execute_with_masked_snapshots_and_zero_dispatch(
    journey_spec: dict[str, Any],
) -> None:
    assert journey_spec["synthetic"] is True
    report = journeys.run_journey(CASES_DATA, journey_spec)
    assert report["journey_id"] == journey_spec["id"]
    assert report["workload_dispatch_count"] == journey_spec["expected"]["workload_dispatch_count"]
    assert report["browser_coverage"]["live_browser_verified"] is False
    assert report["browser_coverage"]["limits_preserved"] is True

    for step in report["steps"]:
        snap = step["snapshot"]
        if snap is not None:
            assert snap["masked"] is True
            journeys.assert_snapshot_masked(snap, where=f"{journey_spec['id']}:{step['step_id']}")
            assert shell_a11y.validate_a11y_contract(snap["view"]["a11y"]) == ()
            assert snap["capabilities"] == journeys.PASSIVE_CAPABILITIES


def test_full_six_domain_journey_expected_outputs() -> None:
    journey_spec = _journey_by_id("full-six-domain-journey")
    exp = journey_spec["expected"]
    report = journeys.run_journey(CASES_DATA, journey_spec)

    assert report["domains_covered"] == exp["domains_covered"]
    assert report["workload_dispatch_count"] == 0
    steps = {s["step_id"]: s for s in report["steps"]}

    inv_step = steps["inv-ready"]["view"]
    inv_exp = exp["step_expectations"]["inv-ready"]
    assert inv_step["plane"] == inv_exp["plane"]
    assert inv_step["collection"] == inv_exp["collection"]
    assert inv_step["boundary"]["status"] == inv_exp["boundary_status"]
    assert len(inv_step["content"]["items"]) == inv_exp["item_count"]

    hw_step = steps["cat-hw-ready"]["view"]
    hw_exp = exp["step_expectations"]["cat-hw-ready"]
    assert hw_step["plane"] == hw_exp["plane"]
    assert hw_step["collection"] == hw_exp["collection"]
    assert hw_step["content"]["unit_data"] == hw_exp["unit_data"]
    assert hw_step["content"]["cards"][0]["revision_summary"]["unresolved"] == hw_exp["unresolved_revisions"]

    sw_step = steps["cat-sw-ready"]["view"]
    sw_exp = exp["step_expectations"]["cat-sw-ready"]
    assert sw_step["plane"] == sw_exp["plane"]
    assert sw_step["collection"] == sw_exp["collection"]
    assert sw_step["content"]["unit_data"] == sw_exp["unit_data"]
    assert len(sw_step["content"]["cards"][0]["editions"]) == sw_exp["edition_count"]

    hist_step = steps["hist-ready"]["view"]
    hist_exp = exp["step_expectations"]["hist-ready"]
    entries = hist_step["content"]["timeline"]["entries"]
    assert len(entries) == hist_exp["entry_count"]
    assert entries[0]["history_id"] == hist_exp["first_history_id"]
    assert entries[0]["late_arrival"]["is_late"] is hist_exp["first_is_late"]
    assert entries[0]["evidence"]["raw_ref_status"] == hist_exp["first_raw_ref_status"]
    assert entries[0]["evidence"]["raw_ref_id"] is None

    consent_step = steps["consent-ready"]["view"]
    consent_exp = exp["step_expectations"]["consent-ready"]
    assert consent_step["workload_dispatch"]["emitted_count"] == consent_exp["workload_dispatch_emitted_count"]
    assert consent_step["content"]["sections"]["passive_discovery"]["authorizes_work_execution"] is False
    assert consent_step["content"]["sections"]["compute_participation"]["opt_in_default_checked"] is False

    export_step = steps["export-ready"]["view"]
    export_exp = exp["step_expectations"]["export-ready"]
    bundle = export_step["content"]["export_bundle"]
    assert bundle["receipt_provenance"]["raw_returned"] is export_exp["raw_returned"]
    assert bundle["receipt_provenance"]["masked_fields"] == export_exp["masked_fields"]
    assert bundle["receipt_provenance"]["formula_cells_neutralized"] == export_exp["formula_cells_neutralized"]
    assert "'=SUM(1,2)" in bundle["payload_text"]


def test_pending_slow_empty_and_error_journey_expected_outputs() -> None:
    journey_spec = _journey_by_id("pending-slow-empty-error-journey")
    report = journeys.run_journey(CASES_DATA, journey_spec)
    steps = {s["step_id"]: s for s in report["steps"]}
    step_expectations = journey_spec["expected"]["step_expectations"]

    assert set(step_expectations) == set(steps)
    for step_id, expected in step_expectations.items():
        snap = steps[step_id]["snapshot"]
        boundary = steps[step_id]["view"]["boundary"]
        assert snap["boundary_status"] == expected["boundary_status"], step_id
        assert snap["aria_busy"] is expected["aria_busy"], step_id
        assert snap["politeness"] == expected["politeness"], step_id
        assert snap["focus"] == expected["focus"], step_id
        assert boundary["code"] == expected["code"], step_id
        assert boundary["retryable"] is expected["retryable"], step_id


@pytest.mark.parametrize(
    "case", CASES_DATA["boundary_threshold_cases"], ids=lambda c: c["id"]
)
def test_boundary_threshold_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    boundary = journeys.resolve_boundary_state(**case["kwargs"])
    expected = case["expected"]
    assert boundary["status"] == expected["status"]
    assert boundary["aria_busy"] is expected["aria_busy"]
    assert boundary["announcement"]["aria_live"] == expected["politeness"]
    assert boundary["focus"] == expected["focus"]
    assert boundary["http_status"] == expected["http_status"]
    assert boundary["code"] == expected["code"]


def test_tenant_switch_and_stale_async_fencing_expected_outputs() -> None:
    journey_spec = _journey_by_id("tenant-switch-and-stale-async-journey")
    exp = journey_spec["expected"]
    report = journeys.run_journey(CASES_DATA, journey_spec)
    steps = {s["step_id"]: s for s in report["steps"]}

    a_items = steps["tenant-a-inventory"]["view"]["content"]["items"]
    assert [row["display_name"] for row in a_items] == exp["tenant_a_display_names"]

    sw_ab = steps["switch-a-to-b"]["switch"]
    sw_ab_exp = exp["switch_a_to_b"]
    assert sw_ab["tenant_epoch"] == sw_ab_exp["tenant_epoch"]
    assert list(sw_ab["private_cache_keys"]) == sw_ab_exp["private_cache_keys"]
    assert sw_ab["selected_key"] is sw_ab_exp["selected_key"]
    assert sw_ab_exp["shared_cache_contains"] in sw_ab["shared_cache_keys"]
    assert sw_ab["authorized"] is sw_ab_exp["authorized"]

    for stale_id in (
        "stale-epoch1-async",
        "stale-seq-async",
        "stale-tenant-mismatch-async",
    ):
        delivery = steps[stale_id]["async_delivery"]
        assert delivery["accepted"] is False, stale_id
        assert delivery["discarded"] is True, stale_id
        assert delivery["reason"] == "stale_epoch_or_tenant", stale_id
    assert len(report["discarded_stale_responses"]) == exp["discarded_stale_count"]

    b_items = steps["tenant-b-inventory"]["view"]["content"]["items"]
    assert [row["display_name"] for row in b_items] == exp["tenant_b_display_names"]
    b_hist = steps["tenant-b-history"]["view"]["content"]["timeline"]["entries"]
    assert [entry["history_id"] for entry in b_hist] == exp["tenant_b_history_ids"]

    sw_bc = steps["switch-b-to-revoked-c"]["switch"]
    sw_bc_exp = exp["switch_b_to_c"]
    assert sw_bc["tenant_epoch"] == sw_bc_exp["tenant_epoch"]
    assert list(sw_bc["private_cache_keys"]) == sw_bc_exp["private_cache_keys"]
    assert sw_bc["selected_key"] is sw_bc_exp["selected_key"]
    assert sw_bc["authorized"] is sw_bc_exp["authorized"]

    c_inv = steps["tenant-c-denied-inventory"]["view"]
    assert c_inv["boundary"]["status"] == exp["tenant_c_boundary_status"]
    assert c_inv["boundary"]["announcement"]["aria_live"] == "assertive"
    assert len(c_inv["content"]["items"]) == exp["tenant_c_item_count"]


def test_access_denial_and_consent_grant_journeys() -> None:
    deny_spec = _journey_by_id("access-denial-journey")
    deny_report = journeys.run_journey(CASES_DATA, deny_spec)
    deny_steps = {s["step_id"]: s for s in deny_report["steps"]}
    assert list(deny_steps) == deny_spec["expected"]["denied_steps"]
    for step_id, step in deny_steps.items():
        view = step["view"]
        assert view["boundary"]["status"] == deny_spec["expected"]["expected_boundary_status"], step_id
        assert view["boundary"]["announcement"]["aria_live"] == deny_spec["expected"]["expected_politeness"], step_id
        assert view["boundary"]["focus"] == deny_spec["expected"]["expected_focus"], step_id
        if "items" in view["content"]:
            assert view["content"]["items"] == [], step_id
        if "timeline" in view["content"]:
            assert view["content"]["timeline"] is None, step_id

    consent_spec = _journey_by_id("consent-grant-and-export-journey")
    consent_report = journeys.run_journey(CASES_DATA, consent_spec)
    assert consent_report["workload_dispatch_count"] == 0
    c_steps = {s["step_id"]: s for s in consent_report["steps"]}
    assert c_steps["consent-grant-passive"]["view"]["boundary"]["status"] == consent_spec["expected"]["consent_boundary_status"]
    exp_bundle = c_steps["export-json-masked"]["view"]["content"]["export_bundle"]
    assert exp_bundle["format"] == consent_spec["expected"]["export_format"]
    assert exp_bundle["raw_returned"] is consent_spec["expected"]["export_raw_returned"]


def test_pinned_snapshots_match_deterministically() -> None:
    actual_by_step: dict[str, dict[str, Any]] = {}
    for journey_spec in CASES_DATA["journeys"]:
        report = journeys.run_journey(CASES_DATA, journey_spec)
        for step in report["steps"]:
            if step["snapshot"] is not None:
                actual_by_step[step["step_id"]] = step["snapshot"]

    pinned = CASES_DATA["pinned_snapshots"]
    assert pinned
    for step_id, pinned_snap in pinned.items():
        assert step_id in actual_by_step
        diff = journeys.compare_masked_snapshots(actual_by_step[step_id], pinned_snap)
        assert diff == {"matched": True, "diff_count": 0, "diffs": []}, step_id


@pytest.mark.parametrize("case", CASES_DATA["snapshot_masking_cases"], ids=lambda c: c["id"])
def test_snapshot_masking_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    masked, summary = journeys.mask_snapshot_payload(
        case["input"], mask_timestamps=case["mask_timestamps"]
    )
    journeys.assert_snapshot_masked(masked, where=case["id"])
    for key, expected_val in case["expected_masked_values"].items():
        assert masked[key] == expected_val, key
    assert summary["stripped_keys"] == case["expected_stripped_keys"]
    for stripped_key in case["expected_stripped_keys"]:
        assert stripped_key not in masked
    assert summary["raw_returned"] is case["expected_raw_returned"]
    assert summary["redacted_text_count"] == case["expected_redacted_text_count"]


@pytest.mark.parametrize("case", CASES_DATA["snapshot_drift_cases"], ids=lambda c: c["id"])
def test_snapshot_drift_detection_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    pinned = CASES_DATA["pinned_snapshots"][case["pinned_snapshot_key"]]
    mutated = copy.deepcopy(pinned)
    for mutation in case["mutations"]:
        node: Any = mutated
        for part in mutation["path"][:-1]:
            node = node[part]
        node[mutation["path"][-1]] = mutation["value"]

    diff = journeys.compare_masked_snapshots(mutated, pinned)
    assert diff["matched"] is case["expected_matched"]
    assert diff["diff_count"] >= len(case["expected_diff_paths"])
    actual_paths = {entry["path"] for entry in diff["diffs"]}
    for expected_path in case["expected_diff_paths"]:
        assert expected_path in actual_paths


def test_browser_coverage_limits_match_expected() -> None:
    cov_exp = CASES_DATA["browser_coverage_cases"]
    cov = journeys.evaluate_browser_coverage()
    assert cov["browser_engine"] == cov_exp["browser_engine"]
    assert cov["live_browser_verified"] is cov_exp["live_browser_verified"]
    assert cov["limits_preserved"] is cov_exp["limits_preserved"]
    assert cov["exercised_count"] == cov_exp["exercised_count"]
    assert cov["unexercised_count"] == cov_exp["unexercised_count"]
    assert cov["exercised"] == cov_exp["expected_exercised"]
    assert [u["capability"] for u in cov["unexercised"]] == cov_exp["expected_unexercised"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["journey_security_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_journey_security(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    backend, session, tenant_a = _new_tenant_a_session()
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    with pytest.raises(exc_type) as exc_info:
        if op == "navigate_catalog_with_tenant":
            session.navigate_catalog(
                kind=ctrl["kind"], pass_tenant_context=ctrl["pass_tenant_context"]
            )
        elif op == "navigate_catalog_with_unit_record":
            session.navigate_catalog(
                kind=ctrl["kind"], override_catalog_doc=ctrl["override_catalog_doc"]
            )
        elif op == "consent_bundled_compute":
            session.navigate_consent(action="grant", action_params=ctrl["action_params"])
        elif op == "export_as_collector":
            session.navigate_export(
                action="request_and_download",
                actor_override=tenant_a[ctrl["actor_key"]],
                action_params=ctrl["action_params"],
            )
        elif op == "coverage_claim_live_browser":
            session.coverage_report(claim_live_browser=ctrl["claim_live_browser"])
        elif op == "coverage_override_capability":
            journeys.evaluate_browser_coverage(
                claimed_exercised_override=ctrl["claimed_exercised_override"]
            )
        elif op == "resolve_boundary_state":
            journeys.resolve_boundary_state(**ctrl["kwargs"])
        else:
            pytest.fail(f"Unhandled security negative control op: {op}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]
    if "expected_http_status" in ctrl:
        assert exc_info.value.http_status == ctrl["expected_http_status"]  # type: ignore[attr-defined]
    if "expected_workload_dispatch_count" in ctrl:
        assert backend.dispatch_sink.count == ctrl["expected_workload_dispatch_count"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["snapshot_masking_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_snapshot_masking(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    with pytest.raises(exc_type) as exc_info:
        if op == "assert_snapshot_masked":
            journeys.assert_snapshot_masked(ctrl["payload"], where=ctrl["id"])
        elif op == "compare_masked_snapshots":
            journeys.compare_masked_snapshots(ctrl["actual"], ctrl["expected"])
        else:
            pytest.fail(f"Unhandled masking negative control op: {op}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "ctrl",
    CONTROLS_DATA["tenant_switch_and_async_fencing_controls"],
    ids=lambda c: c["id"],
)
def test_negative_controls_tenant_switch_and_async_fencing(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    _, session, _ = _new_tenant_a_session()
    op = ctrl["operation"]

    if op == "deliver_async_response":
        session.navigate_inventory()
        session.switch_tenant(ctrl["switch_to"])
        res = session.deliver_async_response(
            response_epoch=ctrl["response_epoch"],
            response_seq=ctrl["response_seq"],
            response_tenant_id=ctrl["response_tenant_id"],
            payload={"items": [{"display_name": "Stale Synthetic Bleed"}]},
        )
        assert res["accepted"] is ctrl["expected_accepted"]
        assert res["discarded"] is ctrl["expected_discarded"]
        assert res["reason"] == ctrl["expected_reason"]
        assert len(session.discarded_stale_responses) == 1
    elif op == "switch_tenant":
        exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
        with pytest.raises(exc_type):
            session.switch_tenant(ctrl["new_tenant_id"])
    else:
        pytest.fail(f"Unhandled tenant-switch negative control op: {op}")


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["contract_validation_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_contract_validation(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    backend, session, tenant_a = _new_tenant_a_session()
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    with pytest.raises(exc_type) as exc_info:
        if op == "resolve_boundary_state":
            journeys.resolve_boundary_state(**ctrl["kwargs"])
        elif op == "capture_before_render":
            session.capture_masked_snapshot(step_id="no-view")
        elif op == "tenant_bundle":
            backend.tenant_bundle(ctrl["tenant_alias_or_id"])
        elif op == "advance_clock":
            backend.advance_clock(ctrl["seconds"])
        elif op == "fetch_catalog":
            backend.fetch_catalog(kind=ctrl["kind"])
        elif op == "run_consent_action":
            backend.run_consent_action(
                tenant_id=tenant_a["tenant_id"],
                membership=tenant_a["membership"],
                scopes=frozenset({"consent:read"}),
                action=ctrl["action"],
            )
        elif op == "run_export_action":
            backend.run_export_action(
                tenant_id=tenant_a["tenant_id"],
                actor_spec=tenant_a["actor_admin"],
                action=ctrl["action"],
            )
        elif op == "run_journey_step":
            fake_journey = {
                "id": "invalid-step-journey",
                "initial_session": {"tenant_id": "tenant_a"},
                "steps": [{"step_id": "bad-step", "action": ctrl["action"]}],
            }
            journeys.run_journey(CASES_DATA, fake_journey)
        else:
            pytest.fail(f"Unhandled contract validation op: {op}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_fixture_loader_and_backend(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    if op == "load_fixture":
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
            json.dump(ctrl["payload"], tmp)
            tmp.flush()
            with pytest.raises(exc_type) as exc_info:
                journeys.load_fixture(Path(tmp.name))
    elif op == "init_backend":
        with pytest.raises(exc_type) as exc_info:
            journeys.ControlledFixtureBackend(ctrl["payload"])
    else:
        pytest.fail(f"Unhandled fixture loader op: {op}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]


def test_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("live network access is forbidden in ST01 UI testing journeys")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket.socket, "connect", _refuse)

    for journey_spec in CASES_DATA["journeys"]:
        report = journeys.run_journey(CASES_DATA, journey_spec)
        assert report["workload_dispatch_count"] == 0
