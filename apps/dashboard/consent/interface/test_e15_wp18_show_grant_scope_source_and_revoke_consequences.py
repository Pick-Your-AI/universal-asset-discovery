"""Offline tests for the E15-18 consent interface contract (UAD-E15-WP18-T01, #1151).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- strict separation between passive discovery consent and BOINC/Folding@home
  workload opt-in (no bundling, explicit opt-in required, default unchecked);
- zero workload dispatch emitted when viewing, filtering, granting passive
  discovery, refusing/denying, revoking, or encountering stale consent;
- synthetic grant, deny, revoke (exact boundary + history retention), stale
  revised-notice consent, and expired consent fail-closed semantics;
- plain-language scope, sanitized source lineage (withheld raw/serial fields,
  explicit unverified state), and plain-language revoke consequences (including
  grace period and legal-hold preservation);
- URL-safe non-private query roundtrips and fail-closed rejections;
- tenant isolation, cross-tenant record rejection, tenant swap purging,
  WCAG 2.2 AA semantics, and contract doc table synchronization.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp18_show_grant_scope_source_and_revoke_consequences"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


consent_ui = _load_module(MODULE_NAME, MODULE_PATH)
api_consent = _load_module(
    "e07_consent_management_ref",
    ROOT / "services/api/user-data/consent-management/consent_management.py",
)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-18-consent-interface.md"


def _fixture() -> dict:
    return consent_ui.load_fixture(FIXTURE_PATH)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _new_controller(fixture: dict, *, scopes=None, records=None) -> consent_ui.ConsentInterfaceController:
    return consent_ui.ConsentInterfaceController(
        tenant_id=fixture["tenants"]["tenant_a"],
        membership=fixture["base_membership"],
        scopes=scopes if scopes is not None else ["consent:read", "consent:write"],
        current_policy_version=fixture["current_policy_version"],
        now=fixture["now"],
        records=fixture["base_records"] if records is None else records,
    )


def test_view_separates_discovery_and_compute_with_zero_dispatch() -> None:
    fixture = _fixture()
    ctrl = _new_controller(fixture)
    view = ctrl.view()

    assert view["route"] == "/privacy/consents"
    assert view["plane"] == "private_user_device"
    assert view["collection"] == "user_data"
    assert view["capabilities"]["catalog_writes_allowed"] is False
    assert view["capabilities"]["workload_opt_in_separate"] is True
    assert view["capabilities"]["workload_dispatch_on_consent_ui"] is False

    passive_sec = view["sections"]["passive_discovery"]
    compute_sec = view["sections"]["compute_participation"]
    assert passive_sec["authorizes_work_execution"] is False
    assert passive_sec["separate_workload_opt_in_required"] is True
    assert compute_sec["authorizes_work_execution"] is True
    assert compute_sec["opt_in_default_checked"] is False

    assert all(i["purpose"] == "passive_discovery" for i in passive_sec["items"])
    assert all(i["purpose"] == "compute_participation" for i in compute_sec["items"])
    assert all(i["authorizes_work_execution"] is False for i in passive_sec["items"])

    assert view["workload_dispatch"]["emitted_count"] == 0
    assert view["workload_dispatch"]["emitted_requests"] == []
    assert view["workload_dispatch"]["compute_dispatch_on_view"] is False
    assert view["workload_dispatch"]["compute_dispatch_on_refuse"] is False
    ctrl.dispatch_sink.assert_no_dispatch()


def test_synthetic_grant_deny_revoke_stale_and_no_dispatch_cases() -> None:
    fixture = _fixture()
    source_meta = {
        "origin_channel": "dashboard_ui",
        "actor_role": "tenant_admin",
        "actor_label": "Synthetic Tester",
        "source_id": "src_synthetic_ui",
        "source_record_id": "rec-synthetic-test",
        "collector_version": "ui-synthetic-1.0.0",
        "schema_version": "1.0.0",
        "verification_state": "verified",
        "confidence_tier": "verified",
    }

    # 1. Synthetic grant: passive_discovery only (emits 0 workload requests).
    ctrl = _new_controller(fixture)
    grant_passive = ctrl.grant_consent(
        grant_id="grant-synthetic-new-passive-10",
        purpose="passive_discovery",
        scope_type="device",
        selection_key=fixture["selection_keys"]["device_alpha"],
        device_label="Synthetic Alpha Node",
        source=source_meta,
        confirmed=True,
        grace_period_hours=72,
    )
    assert grant_passive["record"]["status"] == "active"
    assert grant_passive["record"]["authorizes_work_execution"] is False
    assert "BOINC" in grant_passive["record"]["scope"]["excluded"]
    assert grant_passive["workload_requests_emitted"] == 0

    # 2. Synthetic grant: separate explicit compute_participation opt-in (also emits 0 requests from UI).
    grant_compute = ctrl.grant_consent(
        grant_id="grant-synthetic-new-compute-11",
        purpose="compute_participation",
        scope_type="device",
        selection_key=fixture["selection_keys"]["device_alpha"],
        device_label="Synthetic Alpha Node",
        source=source_meta,
        confirmed=True,
        explicit_compute_opt_in=True,
    )
    assert grant_compute["record"]["status"] == "active"
    assert grant_compute["record"]["authorizes_work_execution"] is True
    assert grant_compute["workload_requests_emitted"] == 0

    # 3. Synthetic deny/refusal: refusing compute opt-in emits 0 workload requests.
    deny_res = ctrl.deny_consent(
        grant_id="grant-synthetic-new-deny-12",
        purpose="compute_participation",
        scope_type="tenant",
        source=source_meta,
    )
    assert deny_res["record"]["status"] == "denied"
    assert deny_res["record"]["authorized"] is False
    assert deny_res["record"]["authorizes_work_execution"] is False
    assert deny_res["workload_requests_emitted"] == 0

    # 4. Synthetic revoke: passive discovery shows plain-language consequences and retains record.
    revoke_passive = ctrl.revoke_consent("grant-synthetic-passive-tenant-01", confirmed=True)
    assert revoke_passive["history_retained"] is True
    assert revoke_passive["record"]["status"] == "revoked"
    assert revoke_passive["consequences"]["effective_immediately"] is True
    assert revoke_passive["consequences"]["history_retained"] is True
    assert revoke_passive["consequences"]["triggers_workload_dispatch"] is False
    assert any("72 hour(s)" in eff for eff in revoke_passive["consequences"]["effects"])
    assert revoke_passive["workload_requests_emitted"] == 0

    # Idempotent re-revoke preserves history and emits 0 workload requests.
    re_revoke = ctrl.revoke_consent("grant-synthetic-passive-tenant-01", confirmed=True)
    assert re_revoke["idempotent"] is True
    assert re_revoke["history_retained"] is True

    # 5. Synthetic revoke: compute opt-in ends immediately at exact withdrawn_at boundary.
    revoke_compute = ctrl.revoke_consent("grant-synthetic-compute-device-02", confirmed=True)
    assert revoke_compute["record"]["status"] == "revoked"
    assert revoke_compute["record"]["authorizes_work_execution"] is False
    assert revoke_compute["workload_requests_emitted"] == 0

    # 6. Synthetic stale & expired & unverified source views.
    view = ctrl.view()
    assert view["stale_consent_banner"] is not None
    assert view["stale_consent_banner"]["visible"] is True
    by_id = {item["grant_id"]: item for item in view["items"]}

    stale_item = by_id["grant-synthetic-stale-notice-05"]
    assert stale_item["status"] == "stale"
    assert stale_item["authorized"] is False
    assert stale_item["reconsent_required"] is True
    assert stale_item["status_badge"]["symbol"] == "[~]"

    expired_item = by_id["grant-synthetic-expired-06"]
    assert expired_item["status"] == "expired"
    assert expired_item["authorized"] is False
    assert expired_item["status_badge"]["symbol"] == "[!]"

    unverified_item = by_id["grant-synthetic-passive-revoked-04"]
    assert unverified_item["source"]["raw_returned"] is False
    assert set(unverified_item["source"]["withheld_fields"]) == {"raw_payload", "serial_number"}
    assert unverified_item["source"]["verification_state"] == "unverified"
    assert "unverified_source_lineage" in unverified_item["source"]["uncertainty_labels"]
    assert "unknown_confidence" in unverified_item["source"]["uncertainty_labels"]
    assert unverified_item["revoke_consequences"]["legal_hold_active"] is True
    assert any("legal hold" in eff.lower() for eff in unverified_item["revoke_consequences"]["effects"])
    assert "SYNTHETIC-PLACEHOLDER-RAW-PAYLOAD-WITHHELD" not in str(unverified_item)
    assert "SYNTHETIC-EXAMPLE-SERIAL-9999" not in str(unverified_item)

    ctrl.dispatch_sink.assert_no_dispatch()


def test_separation_and_workload_dispatch_gate_invariants() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    dev_alpha = fixture["selection_keys"]["device_alpha"]
    dev_beta = fixture["selection_keys"]["device_beta"]
    now = datetime.fromisoformat(fixture["now"].replace("Z", "+00:00"))
    policy_ver = fixture["current_policy_version"]

    ctrl = _new_controller(fixture)

    # Bundled grant and implicit compute opt-in must fail closed.
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_bundle:
        ctrl.grant_consent(
            grant_id="grant-synthetic-bundle-attempt",
            purpose=["passive_discovery", "compute_participation"],
            scope_type="tenant",
            source=fixture["base_records"][0]["source"],
            confirmed=True,
        )
    assert exc_bundle.value.code == "bundled_consent_forbidden"

    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_opt:
        ctrl.grant_consent(
            grant_id="grant-synthetic-implicit-compute",
            purpose="compute_participation",
            scope_type="tenant",
            source=fixture["base_records"][0]["source"],
            confirmed=True,
            explicit_compute_opt_in=False,
        )
    assert exc_opt.value.code == "explicit_workload_opt_in_required"

    # Passive discovery alone NEVER authorizes BOINC/Folding@home workload dispatch.
    passive_only = [consent_ui.ConsentRecord.from_dict(fixture["base_records"][0])]
    gate_passive = consent_ui.evaluate_workload_dispatch_gate(
        passive_only,
        tenant_id=tenant_a,
        selection_key=dev_alpha,
        current_policy_version=policy_ver,
        now=now,
    )
    assert gate_passive["allowed"] is False
    assert gate_passive["reason"] == "no_inventory_grant_authorizes_work_execution"

    # Active explicit compute opt-in allows ONLY its matching device scope.
    all_records = [consent_ui.ConsentRecord.from_dict(r) for r in fixture["base_records"]]
    gate_alpha = consent_ui.evaluate_workload_dispatch_gate(
        all_records,
        tenant_id=tenant_a,
        selection_key=dev_alpha,
        current_policy_version=policy_ver,
        now=now,
    )
    assert gate_alpha["allowed"] is True
    assert gate_alpha["reason"] == "explicit_opt_in_active"

    # Denied/stale compute records on device_beta must fail closed.
    gate_beta = consent_ui.evaluate_workload_dispatch_gate(
        all_records,
        tenant_id=tenant_a,
        selection_key=dev_beta,
        current_policy_version=policy_ver,
        now=now,
    )
    assert gate_beta["allowed"] is False

    # Stale notice alone fails closed.
    stale_only = [consent_ui.ConsentRecord.from_dict(fixture["base_records"][4])]
    gate_stale = consent_ui.evaluate_workload_dispatch_gate(
        stale_only,
        tenant_id=tenant_a,
        selection_key=dev_alpha,
        current_policy_version=policy_ver,
        now=now,
    )
    assert gate_stale["allowed"] is False
    assert gate_stale["reason"] == "revised_notice_requires_reconsent"

    # Withdrawal at exact withdrawn_at boundary fails closed.
    ctrl.revoke_consent("grant-synthetic-compute-device-02", confirmed=True, at=fixture["now"])
    current_notice_records = [r for r in ctrl.records if r.policy_version == policy_ver]
    gate_after_revoke = consent_ui.evaluate_workload_dispatch_gate(
        current_notice_records,
        tenant_id=tenant_a,
        selection_key=dev_alpha,
        current_policy_version=policy_ver,
        now=now,
    )
    assert gate_after_revoke["allowed"] is False
    assert gate_after_revoke["reason"] == "withdrawn_consent"

    # Foreign-tenant compute grant never satisfies tenant_a gate.
    foreign_only = [consent_ui.ConsentRecord.from_dict(fixture["foreign_record"])]
    gate_foreign = consent_ui.evaluate_workload_dispatch_gate(
        foreign_only,
        tenant_id=tenant_a,
        selection_key=dev_alpha,
        current_policy_version=policy_ver,
        now=now,
    )
    assert gate_foreign["allowed"] is False
    assert gate_foreign["reason"] == "missing_compute_opt_in"
    ctrl.dispatch_sink.assert_no_dispatch()


def test_revoke_and_grant_validation_negative_cases() -> None:
    fixture = _fixture()
    ctrl = _new_controller(fixture)

    # Unconfirmed revoke fails closed.
    with pytest.raises(consent_ui.ConsentInterfaceValidationError) as exc_unconfirmed:
        ctrl.revoke_consent("grant-synthetic-passive-tenant-01", confirmed=False)
    assert exc_unconfirmed.value.code == "revocation_confirmation_required"

    # Refused record cannot be revoked.
    with pytest.raises(consent_ui.ConsentInterfaceValidationError) as exc_refused:
        ctrl.revoke_consent("grant-synthetic-compute-denied-03", confirmed=True)
    assert exc_refused.value.code == "cannot_revoke_refused_consent"

    # Read-only user (consent:read without consent:write) cannot mutate.
    ro_ctrl = _new_controller(fixture, scopes=["consent:read"])
    ro_view = ro_ctrl.view()
    assert ro_view["access"]["allowed"] is True
    assert ro_view["capabilities"]["allowed_actions"] == []
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_ro:
        ro_ctrl.revoke_consent("grant-synthetic-passive-tenant-01", confirmed=True)
    assert exc_ro.value.code == "missing_write_scope"

    # Future effective_at is classified as stale/not-yet-effective and fails closed.
    future_rec = dict(fixture["base_records"][0])
    future_rec["grant_id"] = "grant-synthetic-future-07"
    future_rec["effective_at"] = "2026-04-01T00:00:00Z"
    parsed_future = consent_ui.ConsentRecord.from_dict(future_rec)
    now = datetime.fromisoformat(fixture["now"].replace("Z", "+00:00"))
    state_future = consent_ui.classify_consent_state(
        parsed_future, current_policy_version=fixture["current_policy_version"], now=now
    )
    assert state_future["status"] == "stale"
    assert state_future["authorized"] is False
    assert state_future["reason"] == "consent_not_yet_effective"

    # Naive timestamps fail closed.
    with pytest.raises(consent_ui.ConsentInterfaceValidationError) as exc_ts:
        consent_ui.ConsentInterfaceController(
            tenant_id=fixture["tenants"]["tenant_a"],
            membership=fixture["base_membership"],
            scopes=["consent:read"],
            current_policy_version=fixture["current_policy_version"],
            now="2026-03-10T12:00:00",
        )
    assert exc_ts.value.code == "invalid_timestamp"


def test_url_roundtrip_and_privacy_rejections() -> None:
    fixture = _fixture()
    for case in fixture["url_roundtrip_cases"]:
        parsed = consent_ui.parse_consent_url(case["input"])
        assert parsed.to_url() == case["expected_url"], case["id"]
        assert parsed.purpose == case["expected_purpose"], case["id"]
        assert parsed.status == case["expected_status"], case["id"]
        assert parsed.scope_level == case["expected_scope_level"], case["id"]
        assert consent_ui.parse_consent_url(parsed.to_url()) == parsed

    for case in fixture["url_rejection_cases"]:
        with pytest.raises(consent_ui.ConsentInterfaceError) as exc_info:
            consent_ui.parse_consent_url(case["input"])
        assert exc_info.value.code == case["expected_error"], case["id"]


def test_tenant_isolation_swap_and_boundary_states() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]

    for case in fixture["boundary_cases"]:
        records = fixture["base_records"] if case["records"] == "base" else []
        ctrl = consent_ui.ConsentInterfaceController(
            tenant_id=tenant_a,
            membership=case["membership"],
            scopes=case["scopes"],
            current_policy_version=fixture["current_policy_version"],
            now=fixture["now"],
            records=records,
        )
        view = ctrl.view(
            loading=case["loading"],
            elapsed_ms=case["elapsed_ms"],
            http_status=case["http_status"],
            error_code=case.get("error_code"),
        )
        assert view["access"]["allowed"] is case["expected_access"], case["id"]
        assert view["boundary"]["status"] == case["expected_boundary"], case["id"]
        assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
        assert view["boundary"]["aria_busy"] is case["expected_aria_busy"], case["id"]
        assert len(view["items"]) == case["expected_item_count"], case["id"]
        if not case["expected_access"]:
            assert view["access"]["code"] == case["expected_denial_code"], case["id"]
            assert view["sections"]["passive_discovery"]["items"] == []
            assert view["sections"]["compute_participation"]["items"] == []
        assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
        assert view["workload_dispatch"]["emitted_count"] == 0

    # Cross-tenant record injection fails closed.
    bad_ctrl = _new_controller(fixture, records=[fixture["foreign_record"]])
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_cross:
        bad_ctrl.view()
    assert exc_cross.value.code == "cross_tenant_record"

    # Tenant swap purges prior tenant records and fails closed if unauthorized.
    ctrl = _new_controller(fixture)
    swapped = ctrl.swap_tenant(
        tenant_b,
        membership={"status": "revoked", "tenant_id": tenant_b},
        scopes=["consent:read"],
    )
    assert swapped["access"]["allowed"] is False
    assert swapped["items"] == []
    assert swapped["workload_dispatch"]["emitted_count"] == 0


def test_alignment_with_api_consent_management_and_doc_sync() -> None:
    assert set(consent_ui.PURPOSES) == set(api_consent.PURPOSE_RULES)
    for purpose, rules in api_consent.PURPOSE_RULES.items():
        ui_spec = consent_ui.PURPOSE_SPECS[purpose]
        assert list(ui_spec["categories"]) == rules["categories"]
        assert ui_spec["authorizes_work_execution"] is rules["authorizes_work_execution"]
        assert ui_spec["requires_explicit_opt_in"] is rules["requires_explicit_opt_in"]

    fixture = _fixture()
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "PURPOSE TABLE") == consent_ui.render_purpose_table()
    assert _block(doc_text, "BOUNDARY TABLE") == consent_ui.render_boundary_table()
    assert _block(doc_text, "CASE TABLE") == consent_ui.render_case_table(fixture["cases"])
    for case in fixture["cases"]:
        assert case["id"] in doc_text
