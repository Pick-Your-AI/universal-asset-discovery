"""Offline contract tests for UAD-E15-WP18-T01-ST01 (#1175).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/consent/interface/`` against the parent T01 module
(``apps/dashboard/consent/interface/e15_wp18_show_grant_scope_source_and_revoke_consequences.py``),
covering:
  - Strict separation of passive discovery and BOINC/Folding@home compute opt-in
  - Zero workload dispatch requests on viewing, filtering, granting, denying,
    revoking, or encountering stale/expired consent
  - Synthetic grant, deny, revoke (exact boundary + plain-language consequences +
    audit history retention), stale revised-notice / future-effective, and
    expired fail-closed lifecycle states
  - Sanitized source lineage (withheld raw/credential/serial fields, explicit
    unverified state, never upgraded) and legal-hold preservation notes
  - URL-safe non-private query round-trips and fail-closed rejections
  - Tenant isolation, cross-tenant record rejection, tenant swap purging,
    WCAG 2.2 AA boundary semantics, and alignment with E07 consent rules

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

CONSENT_MODULE_NAME = "e15_wp18_show_grant_scope_source_and_revoke_consequences"
CONSENT_MODULE_PATH = (
    ROOT / "apps" / "dashboard" / "consent" / "interface" / f"{CONSENT_MODULE_NAME}.py"
)
API_CONSENT_MODULE_NAME = "e07_consent_management_st01_ref"
API_CONSENT_MODULE_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


consent_ui = _load_module(CONSENT_MODULE_NAME, CONSENT_MODULE_PATH)
api_consent = _load_module(API_CONSENT_MODULE_NAME, API_CONSENT_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "consent" / "interface"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "consent" / "interface" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-18-consent-interface.md"

CASES_DATA = consent_ui.load_fixture(CASES_PATH)
CONTROLS_DATA = consent_ui.load_fixture(CONTROLS_PATH)
PARENT_FIXTURE_DATA = consent_ui.load_fixture(PARENT_FIXTURE_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "ConsentInterfaceError": consent_ui.ConsentInterfaceError,
    "ConsentInterfaceValidationError": consent_ui.ConsentInterfaceValidationError,
    "ConsentInterfaceSecurityError": consent_ui.ConsentInterfaceSecurityError,
}


_UNSET = object()


def _new_controller(
    *,
    tenant_id: str | None = None,
    membership: Any = _UNSET,
    scopes: list[str] | None = None,
    records: list[dict[str, Any]] | None = None,
    now: str | None = None,
) -> Any:
    return consent_ui.ConsentInterfaceController(
        tenant_id=CASES_DATA["tenants"]["tenant_a"] if tenant_id is None else tenant_id,
        membership=(
            CASES_DATA["memberships"]["tenant_a_active"]
            if membership is _UNSET
            else membership
        ),
        scopes=["consent:read", "consent:write"] if scopes is None else scopes,
        current_policy_version=CASES_DATA["current_policy_version"],
        now=CASES_DATA["now"] if now is None else now,
        records=CASES_DATA["base_records"] if records is None else records,
    )


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def test_fixture_layout_synthetic_labeling_and_doc_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1175
        assert payload["work_item"] == "UAD-E15-WP18-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E15-WP18-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP18-T01-ST01" in readme_text
    assert "#1175" in readme_text
    assert "cases.json" in readme_text
    assert "negative-controls.json" in readme_text
    assert "synthetic" in readme_text.lower()

    # Every parent doc case id must be covered across our ST01 fixture cases.
    covered_ids = (
        {c["id"] for c in CASES_DATA["view_cases"]}
        | {c["id"] for c in CASES_DATA["mutation_cases"]}
        | {c["id"] for c in CASES_DATA["lifecycle_cases"]}
        | {c["id"] for c in CASES_DATA["source_sanitization_cases"]}
    )
    assert "view-separates-discovery-and-compute" in covered_ids
    assert "synthetic-grant-passive-discovery-only" in covered_ids
    assert "synthetic-grant-explicit-compute-opt-in" in covered_ids
    assert "synthetic-deny-compute-no-dispatch" in covered_ids
    assert "synthetic-revoke-passive-with-consequences" in covered_ids
    assert "synthetic-revoke-compute-immediate-boundary" in covered_ids

    assert set(consent_ui.PURPOSES) == set(api_consent.PURPOSE_RULES)
    for purpose, rules in api_consent.PURPOSE_RULES.items():
        ui_spec = consent_ui.PURPOSE_SPECS[purpose]
        assert list(ui_spec["categories"]) == rules["categories"]
        assert ui_spec["authorizes_work_execution"] is rules["authorizes_work_execution"]
        assert ui_spec["requires_explicit_opt_in"] is rules["requires_explicit_opt_in"]

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for parent_case in PARENT_FIXTURE_DATA["cases"]:
        assert parent_case["id"] in doc_text


@pytest.mark.parametrize("case", CASES_DATA["view_cases"], ids=lambda c: c["id"])
def test_view_cases_separate_discovery_and_compute_with_zero_dispatch(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    ctrl = _new_controller(scopes=case["scopes"])
    view = ctrl.view(case["url_or_query"])
    expected = case["expected"]

    assert view["route"] == expected["route"]
    assert view["plane"] == expected["plane"]
    assert view["collection"] == expected["collection"]
    assert view["capabilities"]["catalog_writes_allowed"] is expected["catalog_writes_allowed"]
    assert view["capabilities"]["workload_opt_in_separate"] is expected["workload_opt_in_separate"]
    assert (
        view["capabilities"]["workload_dispatch_on_consent_ui"]
        is expected["workload_dispatch_on_consent_ui"]
    )
    assert view["capabilities"]["allowed_actions"] == expected["allowed_actions"]

    passive_sec = view["sections"]["passive_discovery"]
    compute_sec = view["sections"]["compute_participation"]
    assert passive_sec["authorizes_work_execution"] is False
    assert passive_sec["separate_workload_opt_in_required"] is True
    assert compute_sec["authorizes_work_execution"] is True
    assert compute_sec["opt_in_default_checked"] is expected["opt_in_default_checked"]
    assert len(passive_sec["items"]) == expected["passive_count"]
    assert len(compute_sec["items"]) == expected["compute_count"]
    assert len(view["items"]) == expected["total_count"]
    assert all(i["purpose"] == "passive_discovery" for i in passive_sec["items"])
    assert all(i["authorizes_work_execution"] is False for i in passive_sec["items"])
    assert all(i["purpose"] == "compute_participation" for i in compute_sec["items"])

    if "grant_ids" in expected:
        assert [i["grant_id"] for i in view["items"]] == expected["grant_ids"]

    if expected["stale_banner_visible"]:
        assert view["stale_consent_banner"] is not None
        assert view["stale_consent_banner"]["visible"] is True
        assert view["stale_consent_banner"]["count"] == expected["stale_banner_count"]

    assert view["workload_dispatch"]["emitted_count"] == expected["emitted_count"]
    assert view["workload_dispatch"]["emitted_requests"] == []
    assert view["workload_dispatch"]["compute_dispatch_on_view"] is False
    assert view["workload_dispatch"]["compute_dispatch_on_refuse"] is False
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize("case", CASES_DATA["source_sanitization_cases"], ids=lambda c: c["id"])
def test_source_sanitization_and_legal_hold_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    ctrl = _new_controller()
    view = ctrl.view()
    by_id = {item["grant_id"]: item for item in view["items"]}
    item = by_id[case["grant_id"]]
    expected = case["expected"]

    assert item["status"] == expected["status"]
    assert item["authorized"] is expected["authorized"]
    assert item["source"]["raw_returned"] is expected["raw_returned"]
    assert item["source"]["verification_state"] == expected["verification_state"]
    assert item["source"]["confidence_tier"] == expected["confidence_tier"]
    assert item["source"]["withheld_fields"] == expected["withheld_fields"]
    for label in expected["uncertainty_labels"]:
        assert label in item["source"]["uncertainty_labels"]

    assert item["revoke_consequences"]["legal_hold_active"] is expected["legal_hold_active"]
    assert item["revoke_consequences"]["grace_period_hours"] == expected["grace_period_hours"]
    assert any("legal hold" in eff.lower() for eff in item["revoke_consequences"]["effects"])

    serialized = json.dumps(item)
    for forbidden in expected["forbidden_substrings"]:
        assert forbidden not in serialized

    assert view["workload_dispatch"]["emitted_count"] == expected["expected_emitted_dispatch"]
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize("case", CASES_DATA["mutation_cases"], ids=lambda c: c["id"])
def test_synthetic_grant_deny_and_revoke_mutation_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    ctrl = _new_controller()
    op = case["operation"]
    inp = case["input"]
    expected = case["expected"]
    now_dt = _parse_iso(CASES_DATA["now"])
    tenant_a = CASES_DATA["tenants"]["tenant_a"]

    if op == "grant":
        res = ctrl.grant_consent(
            grant_id=inp["grant_id"],
            purpose=inp["purpose"],
            scope_type=inp["scope_type"],
            selection_key=inp.get("selection_key"),
            device_label=inp.get("device_label"),
            source=CASES_DATA["sources"][inp["source_key"]],
            confirmed=inp["confirmed"],
            explicit_compute_opt_in=inp["explicit_compute_opt_in"],
            grace_period_hours=inp.get("grace_period_hours"),
        )
        rec_view = res["record"]
        assert res["action"] == expected["action"]
        assert rec_view["status"] == expected["status"]
        assert rec_view["authorized"] is expected["authorized"]
        assert rec_view["authorizes_work_execution"] is expected["authorizes_work_execution"]
        assert rec_view["status_badge"]["symbol"] == expected["badge_symbol"]
        assert expected["scope_excluded_substring"] in rec_view["scope"]["excluded"]
        assert res["workload_requests_emitted"] == expected["workload_requests_emitted"]

        # Verify gate behavior in isolation using only the newly recorded consent.
        new_rec = next(r for r in ctrl.records if r.grant_id == inp["grant_id"])
        gate = consent_ui.evaluate_workload_dispatch_gate(
            [new_rec],
            tenant_id=tenant_a,
            selection_key=expected["gate_check_selection_key"],
            current_policy_version=CASES_DATA["current_policy_version"],
            now=now_dt,
        )
        assert gate["allowed"] is expected["gate_allowed_with_only_this_record"]
        assert gate["reason"] == expected["gate_reason_with_only_this_record"]

    elif op == "deny":
        res = ctrl.deny_consent(
            grant_id=inp["grant_id"],
            purpose=inp["purpose"],
            scope_type=inp["scope_type"],
            selection_key=inp.get("selection_key"),
            device_label=inp.get("device_label"),
            source=CASES_DATA["sources"][inp["source_key"]],
        )
        rec_view = res["record"]
        assert res["action"] == expected["action"]
        assert rec_view["status"] == expected["status"]
        assert rec_view["authorized"] is expected["authorized"]
        assert rec_view["authorizes_work_execution"] is expected["authorizes_work_execution"]
        assert rec_view["status_badge"]["symbol"] == expected["badge_symbol"]
        assert rec_view["revoke_consequences"]["can_revoke"] is expected["can_revoke"]
        assert res["workload_requests_emitted"] == expected["workload_requests_emitted"]

        new_rec = next(r for r in ctrl.records if r.grant_id == inp["grant_id"])
        gate = consent_ui.evaluate_workload_dispatch_gate(
            [new_rec],
            tenant_id=tenant_a,
            selection_key=expected["gate_check_selection_key"],
            current_policy_version=CASES_DATA["current_policy_version"],
            now=now_dt,
        )
        assert gate["allowed"] is expected["gate_allowed_with_only_this_record"]
        assert gate["reason"] == expected["gate_reason_with_only_this_record"]

    elif op == "revoke":
        res = ctrl.revoke_consent(
            inp["grant_id"],
            confirmed=inp["confirmed"],
            at=inp["at"],
        )
        rec_view = res["record"]
        assert res["action"] == expected["action"]
        assert res["idempotent"] is False
        assert res["history_retained"] is expected["history_retained"]
        assert rec_view["status"] == expected["status"]
        assert rec_view["authorized"] is expected["authorized"]
        assert rec_view["authorizes_work_execution"] is expected["authorizes_work_execution"]
        assert rec_view["status_badge"]["symbol"] == expected["badge_symbol"]
        assert res["consequences"]["effective_immediately"] is expected["effective_immediately"]
        assert res["consequences"]["history_retained"] is expected["history_retained"]
        assert (
            res["consequences"]["triggers_workload_dispatch"]
            is expected["triggers_workload_dispatch"]
        )
        assert any(
            expected["expected_effect_substring"] in eff.lower()
            for eff in res["consequences"]["effects"]
        )
        assert res["workload_requests_emitted"] == expected["workload_requests_emitted"]
        assert any(r.grant_id == inp["grant_id"] for r in ctrl.records)

        if expected.get("idempotent_replay"):
            replay = ctrl.revoke_consent(
                inp["grant_id"],
                confirmed=inp["confirmed"],
                at=inp["at"],
            )
            assert replay["idempotent"] is True
            assert replay["history_retained"] is True
            assert replay["workload_requests_emitted"] == 0

        if "gate_check_selection_key" in expected:
            current_records = [
                r
                for r in ctrl.records
                if r.policy_version == CASES_DATA["current_policy_version"]
            ]
            gate = consent_ui.evaluate_workload_dispatch_gate(
                current_records,
                tenant_id=tenant_a,
                selection_key=expected["gate_check_selection_key"],
                current_policy_version=CASES_DATA["current_policy_version"],
                now=now_dt,
            )
            assert gate["allowed"] is expected["gate_allowed_after_revoke"]
            assert gate["reason"] == expected["gate_reason_after_revoke"]
    else:
        pytest.fail(f"Unhandled mutation operation: {op}")

    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize("case", CASES_DATA["lifecycle_cases"], ids=lambda c: c["id"])
def test_lifecycle_stale_expired_revoked_and_utc_normalization_cases(
    case: dict[str, Any],
) -> None:
    assert case["synthetic"] is True
    record = consent_ui.ConsentRecord.from_dict(case["record"])
    now_dt = _parse_iso(case["now"])
    expected = case["expected"]

    state = consent_ui.classify_consent_state(
        record,
        current_policy_version=case["current_policy_version"],
        now=now_dt,
    )
    assert state["status"] == expected["status"]
    assert state["authorized"] is expected["authorized"]
    assert state["authorizes_work_execution"] is expected["authorizes_work_execution"]
    assert state["reconsent_required"] is expected["reconsent_required"]
    assert state["reason"] == expected["reason"]
    assert state["badge"]["symbol"] == expected["badge_symbol"]

    if "normalized_effective_at" in expected:
        assert record.effective_at == expected["normalized_effective_at"]
    if "normalized_expires_at" in expected:
        assert record.expires_at == expected["normalized_expires_at"]

    gate = consent_ui.evaluate_workload_dispatch_gate(
        [record],
        tenant_id=record.tenant_id,
        selection_key=record.selection_key or CASES_DATA["selection_keys"]["device_alpha"],
        current_policy_version=case["current_policy_version"],
        now=now_dt,
    )
    assert gate["allowed"] is expected["gate_allowed"]
    if "gate_reason" in expected:
        assert gate["reason"] == expected["gate_reason"]


@pytest.mark.parametrize("case", CASES_DATA["url_roundtrip_cases"], ids=lambda c: c["id"])
def test_url_roundtrip_cases(case: dict[str, Any]) -> None:
    parsed = consent_ui.parse_consent_url(case["input"])
    assert parsed.to_url() == case["expected_url"]
    assert parsed.purpose == case["expected_purpose"]
    assert parsed.status == case["expected_status"]
    assert parsed.scope_level == case["expected_scope_level"]
    assert parsed.sort == case["expected_sort"]
    assert parsed.order == case["expected_order"]
    assert consent_ui.parse_consent_url(parsed.to_url()) == parsed


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_boundary_cases_and_wcag_semantics(case: dict[str, Any]) -> None:
    records = CASES_DATA["base_records"] if case["records"] == "base" else []
    ctrl = _new_controller(
        membership=case["membership"],
        scopes=case["scopes"],
        records=records,
    )
    view = ctrl.view(
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["allowed"] is case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert len(view["items"]) == case["expected_item_count"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert view["workload_dispatch"]["emitted_count"] == 0
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize("case", CASES_DATA["tenant_swap_cases"], ids=lambda c: c["id"])
def test_tenant_swap_purges_prior_records(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    ctrl = _new_controller()
    swapped = ctrl.swap_tenant(
        case["new_tenant_id"],
        membership=CASES_DATA["memberships"][case["membership_key"]],
        scopes=case["scopes"],
        records=CASES_DATA[case["new_records_key"]],
    )
    assert swapped["access"]["allowed"] is case["expected_access"]
    assert swapped["boundary"]["status"] == case["expected_boundary"]
    assert [i["grant_id"] for i in swapped["items"]] == case["expected_grant_ids"]
    if not case["expected_access"]:
        assert swapped["access"]["code"] == case["expected_denial_code"]
        assert swapped["sections"]["passive_discovery"]["items"] == []
        assert swapped["sections"]["compute_participation"]["items"] == []
    assert swapped["workload_dispatch"]["emitted_count"] == case["expected_emitted_count"]
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["consent_mutation_controls"], ids=lambda c: c["id"]
)
def test_negative_control_consent_mutations_fail_closed(ctrl_case: dict[str, Any]) -> None:
    ctrl = _new_controller(scopes=ctrl_case["scopes"])
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    op = ctrl_case["operation"]
    kwargs = dict(ctrl_case["kwargs"])
    if op in {"grant", "deny"} and "source" not in kwargs:
        kwargs["source"] = CASES_DATA["sources"]["verified_dashboard"]

    with pytest.raises(exc_type) as exc_info:
        if op == "grant":
            ctrl.grant_consent(**kwargs)
        elif op == "deny":
            ctrl.deny_consent(**kwargs)
        elif op == "revoke":
            grant_id = kwargs.pop("grant_id")
            ctrl.revoke_consent(grant_id, **kwargs)
        else:
            pytest.fail(f"Unhandled mutation control operation: {op}")

    assert exc_info.value.code == ctrl_case["expected_code"]
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["access_denial_controls"], ids=lambda c: c["id"]
)
def test_negative_control_access_denials_fail_closed_with_zero_items(
    ctrl_case: dict[str, Any],
) -> None:
    ctrl = _new_controller(
        tenant_id=ctrl_case["tenant_id"],
        membership=ctrl_case["membership"],
        scopes=ctrl_case["scopes"],
    )
    view = ctrl.view()
    assert view["access"]["allowed"] is False
    assert view["access"]["code"] == ctrl_case["expected_denial_code"]
    assert view["access"]["http_status"] == ctrl_case["expected_http_status"]
    assert view["boundary"]["status"] == "denied"
    assert view["boundary"]["announcement"]["aria_live"] == "assertive"
    assert view["boundary"]["aria_busy"] is False
    assert view["items"] == []
    assert view["sections"]["passive_discovery"]["items"] == []
    assert view["sections"]["compute_participation"]["items"] == []
    assert view["workload_dispatch"]["emitted_count"] == 0
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    ctrl.dispatch_sink.assert_no_dispatch()


def test_negative_control_cross_tenant_isolation_and_dispatch_gate() -> None:
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    foreign_record = CONTROLS_DATA["foreign_record"]

    bad_ctrl = _new_controller(records=[foreign_record])
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_view:
        bad_ctrl.view()
    assert exc_view.value.code == "cross_tenant_record"

    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_revoke:
        bad_ctrl.revoke_consent("grant-synthetic-foreign-nc-99", confirmed=True)
    assert exc_revoke.value.code == "cross_tenant_record"

    # Foreign compute grant must never unlock tenant_a workload dispatch.
    foreign_parsed = consent_ui.ConsentRecord.from_dict(foreign_record)
    gate_foreign = consent_ui.evaluate_workload_dispatch_gate(
        [foreign_parsed],
        tenant_id=tenant_a,
        selection_key=CASES_DATA["selection_keys"]["device_alpha"],
        current_policy_version=CONTROLS_DATA["current_policy_version"],
        now=_parse_iso(CONTROLS_DATA["now"]),
    )
    assert gate_foreign["allowed"] is False
    assert gate_foreign["reason"] == "missing_compute_opt_in"

    # Passive-only record must never unlock workload dispatch.
    passive_only = consent_ui.ConsentRecord.from_dict(CASES_DATA["base_records"][0])
    gate_passive = consent_ui.evaluate_workload_dispatch_gate(
        [passive_only],
        tenant_id=tenant_a,
        selection_key=CASES_DATA["selection_keys"]["device_alpha"],
        current_policy_version=CONTROLS_DATA["current_policy_version"],
        now=_parse_iso(CONTROLS_DATA["now"]),
    )
    assert gate_passive["allowed"] is False
    assert gate_passive["reason"] == "no_inventory_grant_authorizes_work_execution"


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["record_and_source_controls"], ids=lambda c: c["id"]
)
def test_negative_control_record_and_source_validation(ctrl_case: dict[str, Any]) -> None:
    base = copy.deepcopy(CASES_DATA["base_records"][0])
    base.update(ctrl_case["patch"])
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]

    with pytest.raises(exc_type) as exc_info:
        rec = consent_ui.ConsentRecord.from_dict(base)
        if ctrl_case["mode"] == "build_source":
            consent_ui.build_plain_language_source(rec)
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["url_controls"], ids=lambda c: c["id"])
def test_negative_control_url_security_and_validation(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        consent_ui.parse_consent_url(ctrl_case["input"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["boundary_error_controls"], ids=lambda c: c["id"]
)
def test_negative_control_boundary_error_mappings(ctrl_case: dict[str, Any]) -> None:
    ctrl = _new_controller()
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        ctrl.view(http_status=ctrl_case["http_status"], error_code=ctrl_case["error_code"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"]
)
def test_negative_control_fixture_loader_and_dispatch_sink(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl_case["payload"], tmp)
        tmp.flush()
        with pytest.raises(exc_type) as exc_info:
            consent_ui.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl_case["expected_code"]

    sink = consent_ui.WorkloadDispatchSink()
    sink.emit(
        workload_type="boinc-synthetic",
        tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
        selection_key=CASES_DATA["selection_keys"]["device_alpha"],
    )
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_sink:
        sink.assert_no_dispatch()
    assert exc_sink.value.code == "unexpected_workload_dispatch"
