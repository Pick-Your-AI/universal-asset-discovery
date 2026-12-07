"""Offline stdlib-only contract tests for UAD-E19-WP12-T01 (#1421) and ST01 (#1442).

Verifies docs/security/guide.md against
tests/fixtures/security/e19-wp12-operational-privacy-consent.json and
tests/contracts/e19_wp12_explain_operational_privacy_cons.py:

  - Doc-to-fixture parity across all 7 normative markdown tables, SHA-256
    pinned upstream contracts/fixtures, and repo-relative link resolution.
  - Acceptance criterion (T01): every sensitive access path declares an
    accountable control owner, tenant boundary enforcement, denied-consent
    response, and suspected data leak response (with fail-closed negative tests).
  - Acceptance & testing requirements (ST01): walks consent grant -> active
    read -> revocation before next read -> denied at exact boundary with zero
    hidden fallback -> persisted evidence vs stopped future collection, plus
    expired-consent boundary replay and redacted audit marker inspection.
  - Testing requirements (T01): runs all 6 defensive tabletop scenarios with
    synthetic tokens, placeholder secretref:// URIs, bounded rotation grace,
    passive-vs-compute isolation, cross-tenant probe rejection, and redaction.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "security" / "guide.md"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "security" / "e19-wp12-operational-privacy-consent.json"
)
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp12_explain_operational_privacy_cons.py"


def _load_module(name: str, path: Path):
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_module("e19_wp12_explain_operational_privacy_cons", VERIFIER_PATH)
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Doc parity, pinned digests, and relative links -----------------------


def test_guide_doc_parity_and_pinned_digests_pass() -> None:
    assert v.validate_guide_deliverable(ROOT, DOC_TEXT, copy.deepcopy(FIXTURE)) == []


def test_all_relative_links_in_guide_resolve_inside_repo() -> None:
    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not match.group(1).strip().startswith(("http://", "https://"))
    ]
    assert len(links) >= 20, "guide.md must pin its repository contracts and fixtures"
    for target in links:
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link in guide.md: {target}"
        assert resolved.is_relative_to(ROOT), f"link escapes repo root: {target}"


def test_pinned_digest_mismatch_fails_closed() -> None:
    bad = copy.deepcopy(FIXTURE)
    bad["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    violations = v.verify_pinned_inputs(ROOT, bad)
    assert any(
        item.startswith("pinned_digest_mismatch:docs/architecture/three-collections.md:")
        for item in violations
    )


def test_doc_drift_mutation_fails_closed() -> None:
    drifted = DOC_TEXT.replace("Tenant Enrollment Owner", "Different Owner")
    violations = v.verify_doc_parity(drifted, FIXTURE)
    assert "sensitive_path_owner_mismatch:PATH-01-DEVICE-ENROLLMENT" in violations


# --- 2. T01 Acceptance: Sensitive access path control owners & responses -----


def test_all_sensitive_access_paths_have_owners_and_responses() -> None:
    assert v.validate_sensitive_access_paths(FIXTURE["sensitive_access_paths"]) == []
    assert len(FIXTURE["sensitive_access_paths"]) == len(v.REQUIRED_SENSITIVE_PATH_IDS)


@pytest.mark.parametrize(
    ("field", "bad_value", "expected_prefix"),
    [
        ("control_owner", "", "missing_control_owner:"),
        ("control_owner", "unknown", "missing_control_owner:"),
        ("denied_consent_response", "", "missing_denied_consent_response:"),
        ("suspected_leak_response", "tbd", "missing_suspected_leak_response:"),
        ("collection_boundary", "unclassified_store", "invalid_collection_boundary:"),
    ],
)
def test_sensitive_path_negative_mutations_fail_closed(
    field: str,
    bad_value: str,
    expected_prefix: str,
) -> None:
    mutated = copy.deepcopy(FIXTURE["sensitive_access_paths"])
    mutated[0][field] = bad_value
    violations = v.validate_sensitive_access_paths(mutated)
    assert any(item.startswith(expected_prefix) for item in violations), violations


def test_missing_required_sensitive_path_fails_closed() -> None:
    trimmed = [
        p for p in copy.deepcopy(FIXTURE["sensitive_access_paths"])
        if p["path_id"] != "PATH-07-CONSENT-AND-COMPUTE-GATE"
    ]
    violations = v.validate_sensitive_access_paths(trimmed)
    assert "missing_required_sensitive_path:PATH-07-CONSENT-AND-COMPUTE-GATE" in violations


# --- 3. ST01: Consent grant -> revocation before next read & expiry replay ---


def test_st01_consent_revocation_before_next_read_forbids_hidden_fallback() -> None:
    result = v.replay_consent_expiry_walkthrough(ROOT, FIXTURE)

    # T1: Active grant allows scoped read
    assert result["active_eval"]["decision"] == "allowed"
    assert result["active_eval"]["reason"] == "consent_active"
    assert result["active_eval"]["history_retained"] is True

    # T3: At exact withdrawal timestamp, revocation wins and forbids hidden fallback
    assert result["boundary_eval"]["decision"] == "denied"
    assert result["boundary_eval"]["reason"] == "withdrawn_consent"
    assert result["boundary_eval"]["history_retained"] is True
    foreign_id = FIXTURE["consent_replay_fixture"]["foreign_tenant_active_grant"]["grant_id"]
    assert foreign_id not in result["boundary_eval"]["matching_grant_ids"]

    # T4: Post-revocation read remains denied (stopped future collection); stale notice cannot act as fallback
    assert result["post_revoke_eval"]["decision"] == "denied"
    assert result["post_revoke_eval"]["reason"] == "withdrawn_consent"
    assert result["stale_fallback_eval"]["decision"] == "denied"
    assert result["stale_fallback_eval"]["reason"] == "revised_notice_requires_reconsent"

    # Historical grant record stays persisted with withdrawn_at
    assert result["retained_grant"]["grant_id"] == FIXTURE["consent_replay_fixture"]["synthetic_grant"]["grant_id"]
    assert result["retained_grant"]["withdrawn_at"] == FIXTURE["consent_replay_fixture"]["revoke_at"]


def test_st01_consent_expiry_boundary_replay_and_redacted_audit_markers() -> None:
    result = v.replay_consent_expiry_walkthrough(ROOT, FIXTURE)

    # Expiry boundary: 1s before expires_at allowed; at exact expires_at denied
    assert result["before_expiry_eval"]["decision"] == "allowed"
    assert result["before_expiry_eval"]["reason"] == "consent_active"
    assert result["at_expiry_eval"]["decision"] == "denied"
    assert result["at_expiry_eval"]["reason"] == "expired_consent"

    # Redacted audit markers retained in user_data without operator_metadata or secrets
    audit_events = result["tenant_visible_audit"]
    assert [ev["event_type"] for ev in audit_events] == [
        "consent.passive_discovery_granted",
        "consent.passive_discovery_revoked",
        "consent.execution_denied",
    ]
    denied_event = audit_events[2]
    assert denied_event["outcome"] == "denied"
    assert denied_event["metadata"]["denial_reason"] == "withdrawn_consent"
    assert denied_event["metadata"]["hidden_fallback_used"] is False
    for ev in audit_events:
        assert "operator_metadata" not in ev
        assert ev["source_collection"] == "user_data"
        assert ev["retention_class"] == "audit_logs"


def test_st01_audit_reader_role_boundaries_fail_closed() -> None:
    audit_mod = v._load_module(
        "uad_e19_wp12_audit_mod",
        ROOT / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py",
    )
    audit_spec = json.loads(
        (ROOT / "tests" / "fixtures" / "security" / "audit.json").read_text(encoding="utf-8")
    )
    sink = audit_mod.InMemoryAuditSink(audit_spec)
    ordinary_member = audit_mod.AuditPrincipal(
        role="ordinary_tenant_member",
        actor_id="member-synthetic-01",
        tenant_id=FIXTURE["tenants"]["tenant_a"],
    )
    with pytest.raises(audit_mod.AuditError) as exc_info:
        sink.query(ordinary_member, tenant_id=FIXTURE["tenants"]["tenant_a"])
    assert exc_info.value.code == audit_mod.AuditErrorCode.UNAUTHORIZED_ROLE

    cross_tenant_auditor = audit_mod.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="auditor-synthetic-b",
        tenant_id=FIXTURE["tenants"]["tenant_b"],
    )
    with pytest.raises(audit_mod.AuditError) as exc_cross:
        sink.query(cross_tenant_auditor, tenant_id=FIXTURE["tenants"]["tenant_a"])
    assert exc_cross.value.code == audit_mod.AuditErrorCode.TENANT_MISMATCH


# --- 4. T01: Defensive tabletop scenarios with synthetic tokens ------------


def test_all_defensive_tabletop_scenarios_fail_closed() -> None:
    tt = v.run_defensive_tabletop_scenarios(ROOT, FIXTURE)

    assert tt["TT-01-CONSENT-REVOKED-BEFORE-READ"] == {
        "allowed_before_revoke": True,
        "denied_at_boundary": True,
        "reason": "withdrawn_consent",
        "foreign_grant_absent": True,
        "retained_withdrawn_at": FIXTURE["consent_replay_fixture"]["revoke_at"],
    }
    assert tt["TT-02-CONSENT-EXPIRED-BOUNDARY"] == {
        "allowed_just_before_expiry": True,
        "denied_at_expiry": True,
        "reason": "expired_consent",
    }
    assert tt["TT-03-PASSIVE-TO-COMPUTE-BLOCKED"] == {
        "decision": "denied",
        "reason": "no_inventory_grant_authorizes_work_execution",
        "dispatched": False,
        "execution_call_count": 0,
    }
    assert tt["TT-04-CROSS-TENANT-TOKEN-PROBE"] == {
        "bound_tenant": FIXTURE["tenants"]["tenant_b"],
        "error_code": "UAD_AUTH_TENANT_MISMATCH",
        "problem_details": {},
        "contains_tenant_a_leak": False,
    }
    assert tt["TT-05-CREDENTIAL-ROTATION-GRACE-AND-REVOKE"]["grace_receipt"]["redacted_value"] == "[REDACTED]"
    assert tt["TT-05-CREDENTIAL-ROTATION-GRACE-AND-REVOKE"]["grace_expired_code"] == "rotation_grace_expired"
    assert tt["TT-05-CREDENTIAL-ROTATION-GRACE-AND-REVOKE"]["revoked_code"] == "secret_revoked"
    assert tt["TT-06-SUSPECTED-LEAK-CONTAINMENT-AND-REDACTION"]["leak_rejected_code"] == "forbidden_payload_field"
    assert tt["TT-06-SUSPECTED-LEAK-CONTAINMENT-AND-REDACTION"]["stored_count_after_rejection"] == 0


def test_tabletop_compute_revocation_emits_stop_directive_without_touching_passive() -> None:
    e16_consent = v._load_module(
        "uad_e19_wp12_e16_consent",
        ROOT / "docs" / "security" / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py",
    )
    tenant_a = FIXTURE["tenants"]["tenant_a"]
    device_a = FIXTURE["devices"]["device_a"]
    limits = e16_consent.ResourceLimits(
        max_cpu_percent=25,
        max_gpu_percent=0,
        max_memory_mb=1024,
        max_concurrent_tasks=1,
        allow_on_battery=False,
        max_duration_seconds=300,
    )
    passive_rec = e16_consent.ConsentRecord(
        consent_id="c1900000-0000-4000-8000-000000000010",
        tenant_id=tenant_a,
        device_id=device_a,
        device_name="synthetic-workstation-01",
        capability="passive_discovery",
        source_families=("boinc",),
        schema_version="1.0.0",
        policy_version="notice-2026-06",
        consent_version=1,
        actor="synthetic-admin-alpha",
        state="active",
        effective_at="2026-06-01T00:00:00Z",
        expires_at="2026-07-01T00:00:00Z",
    )
    compute_rec = e16_consent.ConsentRecord(
        consent_id="c1900000-0000-4000-8000-000000000011",
        tenant_id=tenant_a,
        device_id=device_a,
        device_name="synthetic-workstation-01",
        capability="compute_participation",
        source_families=("boinc",),
        schema_version="1.0.0",
        policy_version="notice-2026-06",
        consent_version=1,
        actor="synthetic-admin-alpha",
        state="active",
        effective_at="2026-06-01T00:00:00Z",
        expires_at="2026-07-01T00:00:00Z",
        resource_limits=limits,
    )
    store = e16_consent.UserDataConsentStore([passive_rec, compute_rec])
    boundary = e16_consent.FakeExecutionBoundary()
    coordinator = e16_consent.ConsentEnforcedCoordinator(store=store, execution_boundary=boundary)
    queued_task = e16_consent.WorkloadTask(
        task_id="task-stop-tt-01",
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="fetch_work",
        policy_version="notice-2026-06",
        requested_resources={
            "cpu_percent": 20,
            "gpu_percent": 0,
            "memory_mb": 512,
            "on_battery": False,
            "duration_seconds": 120,
        },
        queued_at="2026-06-05T11:55:00Z",
    )
    coordinator.enqueue_workload(queued_task)
    first = coordinator.dispatch_pending(at="2026-06-05T12:00:00Z")[0]
    assert first.dispatched is True
    assert boundary.call_count == 1

    accepted_task = e16_consent.WorkloadTask(
        task_id="task-stop-tt-02",
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="fetch_work",
        policy_version="notice-2026-06",
        requested_resources={
            "cpu_percent": 20,
            "gpu_percent": 0,
            "memory_mb": 512,
            "on_battery": False,
            "duration_seconds": 120,
        },
        queued_at="2026-06-09T12:00:00Z",
    )
    coordinator.enqueue_workload(accepted_task)

    # Revoke compute_participation before next dispatch -> cancels pending & stops accepted work
    stop_directives = coordinator.reconcile_on_revocation(
        tenant_id=tenant_a,
        device_id=device_a,
        actor="synthetic-admin-alpha",
        revoked_at="2026-06-10T08:00:00Z",
    )
    assert len(stop_directives) == 1
    assert stop_directives[0].action == "graceful_drain_then_abort"
    assert stop_directives[0].stop_deadline_seconds == 30
    assert stop_directives[0].fallback_action == "force_terminate_on_timeout"
    assert len(boundary.stop_calls) == 1
    assert boundary.call_count == 1

    # Enqueueing another compute task after revocation fails closed with zero execution calls
    post_revoke_task = e16_consent.WorkloadTask(
        task_id="task-stop-tt-03",
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="fetch_work",
        policy_version="notice-2026-06",
        requested_resources={
            "cpu_percent": 20,
            "gpu_percent": 0,
            "memory_mb": 512,
            "on_battery": False,
            "duration_seconds": 120,
        },
        queued_at="2026-06-10T08:01:00Z",
    )
    coordinator.enqueue_workload(post_revoke_task)
    second = coordinator.dispatch_pending(at="2026-06-10T08:02:00Z")[0]
    assert second.dispatched is False
    assert second.reason == "revoked_consent"
    assert boundary.call_count == 1

    # Passive discovery remains independently active without invoking execution boundary
    passive_eval, obs = coordinator.run_passive_discovery(
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="get_host_info",
        policy_version="notice-2026-06",
        at="2026-06-10T08:05:00Z",
    )
    assert passive_eval.decision == "allowed"
    assert obs is not None and obs.catalog_id is None
    assert boundary.call_count == 1


def test_production_credential_in_nonprod_rotation_rejected() -> None:
    secrets_mod = v._load_module(
        "uad_e19_wp12_secrets_mod",
        ROOT / "docs" / "security" / "e16_wp11_specify_secret_issuance_storage_and_rotation.py",
    )
    secrets_fixture = json.loads(
        (ROOT / "tests" / "fixtures" / "security" / "secrets.json").read_text(encoding="utf-8")
    )
    ok, reason_code = secrets_mod.lint_environment_separation(
        [
            {
                "environment": "staging",
                "secret_refs": ["secretref://production/collector-ingest-device-cred/forbidden#v1"],
                "issuer_account": "issuer-nonprod-staging-example",
                "kms_account": "kms-nonprod-staging-example",
            }
        ],
        secrets_fixture["environment_profiles"],
    )
    assert ok is False
    assert reason_code == secrets_mod.SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN


# --- 5. Placeholder, synthetic hygiene, and secret/path checks -------------


def test_rotation_placeholder_validation_rejects_missing_placeholders() -> None:
    assert v.validate_rotation_placeholders(FIXTURE["credential_rotation_instructions"]) == []

    bad = copy.deepcopy(FIXTURE["credential_rotation_instructions"])
    bad[0]["placeholder_reference_format"] = "hardcoded-raw-token-ref"
    violations = v.validate_rotation_placeholders(bad)
    assert "rotation_missing_secretref_placeholder:collector_ingest_device_cred" in violations


def test_deliverables_remain_synthetic_and_free_of_secrets_or_local_paths() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["no_real_secrets"] is True
    assert FIXTURE["operational_approval_granted"] is False

    users_prefix = chr(47) + "Users" + chr(47)
    home_prefix = chr(47) + "home" + chr(47)
    for path in (DOC_PATH, FIXTURE_PATH, VERIFIER_PATH, Path(__file__)):
        raw = path.read_text(encoding="utf-8")
        for rx, label in v.FORBIDDEN_SECRET_PATTERNS:
            assert not rx.search(raw), f"found {label} in {path}"
        assert users_prefix not in raw and home_prefix not in raw, path
