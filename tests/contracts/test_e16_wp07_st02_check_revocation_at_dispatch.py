"""Offline stdlib-only contract verification suite for UAD-E16-WP07-T01-ST02 (#1228).

Verifies dispatch-time consent re-verification and policy-defined stop process
across ``docs/security/consent.md`` (Section 5), ``tests/fixtures/security/consent.json``,
and ``docs/security/e16_wp07_bind_collection_and_execution_to_explicit_consen.py``
(plus upstream alignment with ``services/api/user-data/consent-management/consent_management.py``),
using Python 3.12+ standard library only (+ pytest), 100% offline, with synthetic fixtures.

Invariants enforced:
1. Queueing a workload task never invokes the execution boundary (``call_count == 0``).
2. Immediately before admitting a queued task, current ``compute_participation`` consent
   is re-evaluated in ``user_data`` at the dispatch timestamp and recorded in an immutable
   ``DispatchDecisionRecord``.
3. Revoking consent after queueing and before dispatch denies admission with
   ``revoked_consent``, records ``dispatched=False`` in ``user_data``, and performs
   zero execution boundary calls.
4. Revocation hitting already-accepted work cancels pending queued tasks for that
   ``(tenant_id, device_id)`` and emits a ``StopDirective`` (``graceful_drain_then_abort``,
   ``stop_deadline_seconds=30``, ``fallback_action=force_terminate_on_timeout``,
   ``forbid_new_checkpoint_or_work_fetch=True``) while preserving independent
   ``passive_discovery`` consent, isolating other tenants (even with identical
   ``device_name``), and retaining all ``user_data`` audit history across restarts.
5. Unexercised live-runtime, unsupported, and unknown boundaries are reported
   explicitly without mutating pinned docs, fixtures, or release receipts.
"""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

CONSENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp07_bind_collection_and_execution_to_explicit_consen.py"
)
UPSTREAM_CONSENT_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "consent.json"
DOC_PATH = ROOT / "docs" / "security" / "consent.md"

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability": "live_postgresql_user_data_rls_and_queue_locking",
        "status": "not_run",
        "verified_offline": False,
        "operational_approval_granted": False,
        "boundary": "user_data.consent_events & user_data.consent_dispatch_decisions DDL/RLS",
        "reason": (
            "Offline contract suite uses in-memory UserDataConsentStore; live PostgreSQL "
            "RLS policies and transactional dispatch row locking are not_run offline."
        ),
    },
    {
        "capability": "live_boinc_fah_process_drain_and_force_terminate",
        "status": "not_run",
        "verified_offline": False,
        "operational_approval_granted": False,
        "boundary": "FakeExecutionBoundary.stop(StopDirective) vs live client RPC/process supervisor",
        "reason": (
            "StopDirective emission and deadline fields are verified against FakeExecutionBoundary; "
            "live BOINC/Folding@home process drain and 30s timeout SIGKILL fallback are not_run."
        ),
    },
    {
        "capability": "unconsented_or_passive_only_workload_execution",
        "status": "not_supported",
        "verified_offline": False,
        "operational_approval_granted": False,
        "boundary": "passive_discovery vs compute_participation authorization gate",
        "reason": (
            "Executing workloads without active explicit compute_participation opt-in or "
            "deleting user_data audit records is not_supported by contract."
        ),
    },
    {
        "capability": "catalog_matching_and_physical_revision_verification",
        "status": "unknown",
        "verified_offline": False,
        "operational_approval_granted": False,
        "boundary": "DiscoveryObservation.catalog_id / match_confidence / quality.unverified_fields",
        "reason": (
            "Passive observations retain catalog_id=None, match_confidence=None, and explicit "
            "unverified_fields because hardware_catalog/software_catalog resolution is unknown here."
        ),
    },
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ce = _load_module("uad_e16_wp07_st02_consent_contract", CONSENT_MODULE_PATH)
parent_tests = _load_module("uad_e16_wp07_st02_parent_tests", PARENT_TEST_PATH)
upstream_consent = _load_module("uad_e16_wp07_st02_upstream_consent", UPSTREAM_CONSENT_PATH)


def _fixture() -> dict[str, Any]:
    return copy.deepcopy(ce.load_fixture(FIXTURE_PATH))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _store_from_fixture(fixture: dict[str, Any]) -> Any:
    return ce.UserDataConsentStore(
        [ce.consent_record_from_dict(r) for r in fixture["consent_records"]]
    )


def _complete_limits(overrides: dict[str, Any] | None = None) -> Any:
    data: dict[str, Any] = {
        "max_cpu_percent": 25,
        "max_gpu_percent": 20,
        "max_memory_mb": 2048,
        "max_concurrent_tasks": 1,
        "allow_on_battery": False,
        "max_duration_seconds": 3600,
    }
    if overrides:
        data.update(overrides)
    return ce.resource_limits_from_dict(data)


def _sample_task(
    fixture: dict[str, Any],
    *,
    task_id: str = "task-synthetic-st02-01",
    tenant_id: str | None = None,
    device_id: str | None = None,
    device_name: str = "synthetic-workstation-01",
    source_family: str = "boinc",
    operation: str = "project_attach",
    policy_version: str | None = None,
    requested_resources: dict[str, Any] | None = None,
    queued_at: str = "2026-06-15T11:55:00Z",
) -> Any:
    return ce.WorkloadTask(
        task_id=task_id,
        tenant_id=tenant_id or fixture["tenants"]["tenant_a"],
        device_id=device_id or fixture["devices"]["device_a"]["device_id"],
        device_name=device_name,
        source_family=source_family,
        operation=operation,
        policy_version=policy_version or fixture["policy_version_current"],
        requested_resources=requested_resources
        or {
            "cpu_percent": 15,
            "gpu_percent": 10,
            "memory_mb": 1024,
            "duration_seconds": 600,
            "on_battery": False,
        },
        queued_at=queued_at,
    )


def build_st02_verification_report() -> dict[str, Any]:
    """Assemble an in-memory ST02 verification summary without mutating repo files."""
    return {
        "work_item": "UAD-E16-WP07-T01-ST02",
        "issue": 1228,
        "parent_issue": 1209,
        "sibling_issue": 1227,
        "offline_only": True,
        "synthetic_only": True,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "receipts_or_docs_mutated": False,
        "exercised_invariants": [
            "enqueue_never_invokes_execution_boundary",
            "dispatch_rechecks_current_consent_at_dispatch_instant",
            "revoked_pending_task_records_denial_and_zero_dispatch",
            "reconcile_on_revocation_emits_policy_stop_directive_for_accepted_work",
            "passive_discovery_preserved_across_compute_revocation",
            "tenant_isolation_keyed_on_tenant_and_device_id",
            "user_data_audit_history_and_stop_directives_survive_restart",
        ],
        "unexercised_capabilities": [dict(entry) for entry in UNEXERCISED_CAPABILITIES],
    }


# ------------------------------------------------------------------ hygiene & doc sync


def test_layout_synthetic_hygiene_and_doc_stop_process_sync() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert CONSENT_MODULE_PATH.is_file()
    assert UPSTREAM_CONSENT_PATH.is_file()

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel / "__init__.py").exists(), f"unexpected __init__.py in {rel}"

    fixture = _fixture()
    assert "UAD-E16-WP07-T01-ST02" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_adversarial_payloads"] is True

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(raw), f"fixture matched secret pattern {pattern.pattern}"

    doc = _doc()
    assert "UAD-E16-WP07-T01-ST02" in doc
    assert "#1228" in doc

    stop_cfg = fixture["stop_process"]
    assert stop_cfg["trigger_states"] == ["revoked", "expired", "stale"]
    assert stop_cfg["pending_queue_action"] == "cancel_before_dispatch"
    assert stop_cfg["accepted_work_action"] == ce.STOP_ACTION == "graceful_drain_then_abort"
    assert stop_cfg["stop_deadline_seconds"] == ce.STOP_DEADLINE_SECONDS == 30
    assert stop_cfg["fallback_action"] == ce.STOP_FALLBACK_ACTION == "force_terminate_on_timeout"
    assert stop_cfg["forbid_new_checkpoint_or_work_fetch"] is True
    assert stop_cfg["preserves_passive_discovery_if_consented"] is True
    assert stop_cfg["retains_user_data_audit_history"] is True

    for term in (
        stop_cfg["accepted_work_action"],
        f"{stop_cfg['stop_deadline_seconds']}s",
        stop_cfg["fallback_action"],
        "forbid_new_checkpoint_or_work_fetch",
        "DispatchDecisionRecord",
        "StopDirective",
    ):
        assert term in doc, f"missing ST02 stop term {term!r} in docs/security/consent.md"

    storage_cfg = fixture["user_data_storage_contract"]
    assert storage_cfg["target_schema"] == ce.USER_DATA_SCHEMA == "user_data"
    assert set(storage_cfg["forbidden_schemas"]) == set(ce.FORBIDDEN_CATALOG_SCHEMAS)
    assert storage_cfg["append_only"] is True
    assert storage_cfg["tenant_rls_enforced"] is True

    parent_tests.test_fixture_is_synthetic_and_secret_free()
    parent_tests.test_doc_capability_matrix_matches_fixture()
    parent_tests.test_doc_state_transitions_match_fixture()
    parent_tests.test_doc_links_resolve_and_contain_no_secrets()


# ------------------------------------------------------------------ positive dispatch


@pytest.mark.parametrize(
    ("source_family", "operation"),
    [
        ("boinc", "project_attach"),
        ("foldingathome", "fold_start"),
    ],
)
def test_positive_active_consent_allows_dispatch_and_records_decision(
    source_family: str, operation: str
) -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)
    tenant_a = fixture["tenants"]["tenant_a"]

    task = _sample_task(
        fixture,
        task_id=f"task-positive-{source_family}",
        source_family=source_family,
        operation=operation,
    )
    coord.enqueue_workload(task)
    assert coord.pending_task_ids() == [task.task_id]
    assert boundary.call_count == 0

    decisions = coord.dispatch_pending(at=fixture["now"])
    assert len(decisions) == 1
    dec = decisions[0]
    assert dec.task_id == task.task_id
    assert dec.decision == "allowed"
    assert dec.reason == ce.REASON_EXPLICIT_OPT_IN_ACTIVE
    assert dec.dispatched is True
    assert dec.consent_id == "consent-a-compute-d1"
    assert dec.consent_version == 2
    assert dec.storage_schema == "user_data"
    assert boundary.call_count == 1
    assert boundary.execute_calls[0]["task_id"] == task.task_id
    assert coord.pending_task_ids() == []
    assert coord.accepted_task_ids() == [task.task_id]
    assert store.decision_records(tenant_a) == (dec,)


# ------------------------------------------------------------------ ST02 core: queue + revoke + zero dispatch


def test_queued_task_revoked_before_dispatch_has_zero_dispatch_and_decision_record() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)
    tenant_a = fixture["tenants"]["tenant_a"]

    # 1. Queue a dummy item while compute_participation consent is active.
    dummy_task = _sample_task(fixture, task_id="task-st02-dummy-queued-01")
    coord.enqueue_workload(dummy_task)
    assert coord.pending_task_ids() == ["task-st02-dummy-queued-01"]
    assert boundary.call_count == 0

    # 2. Revoke consent before dispatch runs.
    revoked_rec = store.revoke(
        "consent-a-compute-d1",
        fixture["actors"]["actor_a"],
        "2026-06-15T11:58:00Z",
        reason="owner_revoked_before_dispatch",
    )
    assert revoked_rec.state == "revoked"
    assert revoked_rec.revoked_by == fixture["actors"]["actor_a"]

    # 3. Attempt dispatch -> denied, decision record stored in user_data, zero dispatch.
    decisions = coord.dispatch_pending(at="2026-06-15T12:00:00Z")
    assert len(decisions) == 1
    dec = decisions[0]
    assert dec.task_id == "task-st02-dummy-queued-01"
    assert dec.tenant_id == tenant_a
    assert dec.device_id == fixture["devices"]["device_a"]["device_id"]
    assert dec.capability == ce.CAPABILITY_COMPUTE_PARTICIPATION
    assert dec.decision == "denied"
    assert dec.reason == ce.REASON_REVOKED_CONSENT
    assert dec.dispatched is False
    assert dec.checked_at == "2026-06-15T12:00:00Z"
    assert dec.consent_id == "consent-a-compute-d1"
    assert dec.consent_version == 2
    assert dec.storage_schema == "user_data"

    assert boundary.call_count == 0
    assert boundary.execute_calls == []
    assert coord.pending_task_ids() == []
    assert coord.accepted_task_ids() == []
    assert store.decision_records(tenant_a) == (dec,)
    assert any(
        e.consent_id == "consent-a-compute-d1" and e.action == "revoked"
        for e in store.events(tenant_a)
    )


def test_exact_revocation_timestamp_boundary_denies_at_dispatch() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    device_scheduled = "d0000000-0000-4000-8000-000000000102"
    store = ce.UserDataConsentStore(
        [
            ce.ConsentRecord(
                consent_id="consent-scheduled-revoke",
                schema_version="1.0.0",
                tenant_id=tenant_a,
                device_id=device_scheduled,
                device_name="synthetic-boundary-host",
                actor=fixture["actors"]["actor_a"],
                capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
                consent_version=1,
                source_families=("boinc",),
                policy_version=fixture["policy_version_current"],
                state="active",
                effective_at="2026-06-01T00:00:00Z",
                expires_at="2026-07-01T00:00:00Z",
                revoked_at="2026-06-15T12:00:00Z",
                revoked_by=fixture["actors"]["actor_a"],
                resource_limits=_complete_limits(),
            )
        ]
    )
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    task_at_boundary = _sample_task(
        fixture,
        task_id="task-at-revoked-instant",
        device_id=device_scheduled,
        device_name="synthetic-boundary-host",
    )
    coord.enqueue_workload(task_at_boundary)
    decisions = coord.dispatch_pending(at="2026-06-15T12:00:00Z")
    assert len(decisions) == 1
    assert decisions[0].decision == "denied"
    assert decisions[0].reason == ce.REASON_REVOKED_CONSENT
    assert decisions[0].dispatched is False
    assert boundary.call_count == 0


def test_dispatch_recheck_denies_ttl_expiry_superseded_notice_and_limit_exceeded() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    # Queue while active (2026-06-15), dispatch at exact expires_at (2026-07-01T00:00:00Z).
    task_expired = _sample_task(fixture, task_id="task-expired-at-dispatch")
    coord.enqueue_workload(task_expired)
    expired_decisions = coord.dispatch_pending(at="2026-07-01T00:00:00Z")
    assert expired_decisions[0].decision == "denied"
    assert expired_decisions[0].reason == ce.REASON_EXPIRED_CONSENT
    assert expired_decisions[0].dispatched is False
    assert boundary.call_count == 0

    # Queue task under newer policy notice -> denied as revised_notice_requires_reconsent.
    task_stale_notice = _sample_task(
        fixture,
        task_id="task-superseded-policy",
        policy_version="notice-2026-07",
    )
    coord.enqueue_workload(task_stale_notice)
    stale_decisions = coord.dispatch_pending(at=fixture["now"])
    assert stale_decisions[0].decision == "denied"
    assert stale_decisions[0].reason == ce.REASON_REVISED_NOTICE
    assert stale_decisions[0].dispatched is False
    assert boundary.call_count == 0

    # Queue task exceeding consented CPU/battery ceiling -> resource_limit_exceeded.
    task_over_limit = _sample_task(
        fixture,
        task_id="task-over-cpu-and-battery",
        requested_resources={
            "cpu_percent": 75,
            "gpu_percent": 10,
            "memory_mb": 1024,
            "duration_seconds": 600,
            "on_battery": True,
        },
    )
    coord.enqueue_workload(task_over_limit)
    limit_decisions = coord.dispatch_pending(at=fixture["now"])
    assert limit_decisions[0].decision == "denied"
    assert limit_decisions[0].reason == ce.REASON_RESOURCE_LIMIT_EXCEEDED
    assert limit_decisions[0].dispatched is False
    assert boundary.call_count == 0


# ------------------------------------------------------------------ stop process & isolation


def test_reconcile_on_revocation_stops_accepted_cancels_pending_isolates_tenant_and_persists() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]["device_id"]
    tenant_b = fixture["tenants"]["tenant_b"]
    device_b = fixture["devices"]["device_b"]["device_id"]

    # Give tenant_b its own active compute consent on identical device_name="synthetic-workstation-01".
    b_rec = store.request_opt_in(
        consent_id="consent-b-compute-d2",
        tenant_id=tenant_b,
        device_id=device_b,
        device_name="synthetic-workstation-01",
        actor=fixture["actors"]["actor_b"],
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_families=("boinc",),
        policy_version=fixture["policy_version_current"],
        requested_at="2026-06-15T11:00:00Z",
        expires_at="2026-07-15T11:00:00Z",
        resource_limits=_complete_limits(),
    )
    store.confirm_opt_in(b_rec.consent_id, fixture["actors"]["actor_b"], "2026-06-15T11:05:00Z")

    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    # 1. Admit one accepted task for tenant A.
    accepted_task = _sample_task(fixture, task_id="task-a-accepted-01")
    coord.enqueue_workload(accepted_task)
    first_decisions = coord.dispatch_pending(at="2026-06-15T11:50:00Z")
    assert len(first_decisions) == 1
    assert first_decisions[0].dispatched is True
    assert boundary.call_count == 1
    assert coord.accepted_task_ids() == ["task-a-accepted-01"]

    # 2. Enqueue pending tasks for both tenant A and tenant B (same device_name).
    queued_a1 = _sample_task(fixture, task_id="task-a-queued-02")
    queued_a2 = _sample_task(
        fixture,
        task_id="task-a-queued-03",
        source_family="foldingathome",
        operation="fold_start",
    )
    queued_b = _sample_task(
        fixture,
        task_id="task-b-queued-01",
        tenant_id=tenant_b,
        device_id=device_b,
        device_name="synthetic-workstation-01",
    )
    coord.enqueue_workload(queued_a1)
    coord.enqueue_workload(queued_a2)
    coord.enqueue_workload(queued_b)
    assert coord.pending_task_ids() == ["task-a-queued-02", "task-a-queued-03", "task-b-queued-01"]

    # 3. Revoke tenant A compute via reconcile_on_revocation.
    directives = coord.reconcile_on_revocation(
        tenant_id=tenant_a,
        device_id=device_a,
        actor=fixture["actors"]["actor_a"],
        revoked_at="2026-06-15T12:00:00Z",
        reason="user_requested_stop",
    )

    # Tenant A pending cancelled, accepted stopped, zero new execution calls; Tenant B untouched.
    assert coord.pending_task_ids() == ["task-b-queued-01"]
    assert coord.accepted_task_ids() == []
    assert boundary.call_count == 1

    assert len(directives) == 1
    directive = directives[0]
    assert directive.task_id == "task-a-accepted-01"
    assert directive.tenant_id == tenant_a
    assert directive.device_id == device_a
    assert directive.trigger_reason == ce.REASON_REVOKED_CONSENT
    assert directive.action == "graceful_drain_then_abort"
    assert directive.stop_deadline_seconds == 30
    assert directive.fallback_action == "force_terminate_on_timeout"
    assert directive.forbid_new_checkpoint_or_work_fetch is True
    assert directive.status == "stopped"
    assert directive.storage_schema == "user_data"

    assert len(boundary.stop_calls) == 1
    assert boundary.stop_calls[0]["task_id"] == "task-a-accepted-01"
    assert boundary.stop_calls[0]["stop_deadline_seconds"] == 30
    assert store.stop_directives(tenant_a) == (directive,)
    assert store.stop_directives(tenant_b) == ()

    a_decisions = store.decision_records(tenant_a)
    assert [d.task_id for d in a_decisions] == [
        "task-a-accepted-01",
        "task-a-queued-02",
        "task-a-queued-03",
    ]
    assert [d.dispatched for d in a_decisions] == [True, False, False]
    assert a_decisions[1].reason == ce.REASON_REVOKED_CONSENT
    assert a_decisions[2].reason == ce.REASON_REVOKED_CONSENT

    # 4. Passive discovery for tenant A continues unaffected (consent_version=1).
    passive_res, obs = coord.run_passive_discovery(
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="foldingathome",
        operation="status_snapshot",
        policy_version=fixture["policy_version_current"],
        at="2026-06-15T12:05:00Z",
    )
    assert passive_res.decision == "allowed"
    assert passive_res.authorizes_work_execution is False
    assert obs is not None
    assert obs.storage_schema == "user_data"
    assert obs.catalog_id is None and obs.match_confidence is None
    assert obs.quality["unverified_fields"] == ["catalog_match", "physical_revision"]
    assert boundary.call_count == 1

    # 5. Tenant B's queued task still dispatches independently.
    b_decisions = coord.dispatch_pending(at="2026-06-15T12:06:00Z")
    assert len(b_decisions) == 1
    assert b_decisions[0].task_id == "task-b-queued-01"
    assert b_decisions[0].decision == "allowed"
    assert b_decisions[0].dispatched is True
    assert boundary.call_count == 2

    # 6. Restart snapshot preserves revoked state, decision records, and stop directives.
    restored = ce.UserDataConsentStore.from_snapshot(
        json.loads(json.dumps(store.to_snapshot()))
    )
    assert restored.history("consent-a-compute-d1").state == "revoked"
    assert restored.decision_records(tenant_a) == a_decisions
    assert restored.stop_directives(tenant_a) == (directive,)
    assert len(restored.events(tenant_a)) == len(store.events(tenant_a))

    boundary_after = ce.FakeExecutionBoundary()
    coord_after = ce.ConsentEnforcedCoordinator(restored, boundary_after)
    coord_after.enqueue_workload(_sample_task(fixture, task_id="task-a-post-restart"))
    post_decisions = coord_after.dispatch_pending(at="2026-06-15T12:10:00Z")
    assert post_decisions[0].decision == "denied"
    assert post_decisions[0].reason == ce.REASON_REVOKED_CONSENT
    assert post_decisions[0].dispatched is False
    assert boundary_after.call_count == 0


# ------------------------------------------------------------------ negative controls & immutability


def test_negative_controls_immutability_and_user_data_boundaries() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)
    tenant_a = fixture["tenants"]["tenant_a"]

    # 1. Unverified / passive operation queued as a WorkloadTask fails closed.
    bad_op_task = _sample_task(
        fixture,
        task_id="task-unverified-op",
        source_family="boinc",
        operation="get_host_info",
    )
    coord.enqueue_workload(bad_op_task)

    # 2. Device with active passive_discovery only cannot dispatch compute work.
    passive_only_task = _sample_task(
        fixture,
        task_id="task-passive-only-device",
        device_id=fixture["devices"]["device_a_unconsented"]["device_id"],
        device_name="synthetic-workstation-02",
    )
    coord.enqueue_workload(passive_only_task)

    # 3. Cross-tenant spoofed device_id fails closed without leaking tenant A consent_id.
    spoofed_task = _sample_task(
        fixture,
        task_id="task-cross-tenant-spoof",
        tenant_id=fixture["tenants"]["tenant_b"],
        device_id=fixture["devices"]["device_a"]["device_id"],
        device_name="synthetic-workstation-01",
    )
    coord.enqueue_workload(spoofed_task)

    decisions = coord.dispatch_pending(at=fixture["now"])
    assert len(decisions) == 3
    assert [d.decision for d in decisions] == ["denied", "denied", "denied"]
    assert [d.reason for d in decisions] == [
        ce.REASON_UNVERIFIED_OPERATION,
        ce.REASON_NO_INVENTORY_WORK_AUTH,
        ce.REASON_MISSING_CONSENT,
    ]
    assert all(d.dispatched is False for d in decisions)
    assert all(d.storage_schema == "user_data" for d in decisions)
    assert decisions[2].consent_id != "consent-a-compute-d1"
    assert boundary.call_count == 0

    # 4. Decision records and stop directives reject catalog schemas.
    sample_dec = decisions[0]
    for bad_schema in ("hardware_catalog", "software_catalog"):
        bad_dec = dataclasses.replace(sample_dec, storage_schema=bad_schema)
        with pytest.raises(ValueError, match="user_data"):
            store.record_decision(bad_dec)
        bad_stop = ce.StopDirective(
            directive_id="stop-bad-schema",
            task_id="task-x",
            tenant_id=tenant_a,
            device_id=fixture["devices"]["device_a"]["device_id"],
            trigger_reason=ce.REASON_REVOKED_CONSENT,
            action=ce.STOP_ACTION,
            stop_deadline_seconds=ce.STOP_DEADLINE_SECONDS,
            fallback_action=ce.STOP_FALLBACK_ACTION,
            forbid_new_checkpoint_or_work_fetch=True,
            issued_at=fixture["now"],
            status="stopped",
            storage_schema=bad_schema,
        )
        with pytest.raises(ValueError, match="user_data"):
            store.record_stop_directive(bad_stop)

    # 5. Audit records and tasks are immutable; store has no delete/remove method.
    assert not hasattr(store, "delete")
    assert not hasattr(store, "remove")
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(sample_dec, "dispatched", True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(bad_op_task, "operation", "project_attach")


# ------------------------------------------------------------------ fixture case replay


def test_all_fixture_cases_replay_with_exact_dispatch_and_call_counts() -> None:
    fixture = _fixture()
    cases = fixture["cases"]
    kinds = {c["kind"] for c in cases}
    assert {"positive", "negative", "boundary", "uncertainty"} <= kinds

    for case in cases:
        store = _store_from_fixture(fixture)
        boundary = ce.FakeExecutionBoundary()
        coord = ce.ConsentEnforcedCoordinator(store, boundary)
        case_id = case["case_id"]

        if case["flow"] == "passive_discovery":
            result, obs = coord.run_passive_discovery(
                tenant_id=case["tenant_id"],
                device_id=case["device_id"],
                source_family=case["source_family"],
                operation=case["operation"],
                policy_version=case["policy_version"],
                at=case["at"],
            )
            assert result.decision == case["expected_decision"], case_id
            assert result.reason == case["expected_reason"], case_id
            assert result.authorizes_work_execution is False, case_id
            assert boundary.call_count == case["expected_execution_calls"] == 0, case_id
            if result.decision == "allowed":
                assert obs is not None, case_id
                assert obs.storage_schema == "user_data", case_id
                assert obs.catalog_id is None and obs.match_confidence is None, case_id
                assert obs.quality["unverified_fields"], case_id
            else:
                assert obs is None, case_id
        else:
            task = _sample_task(
                fixture,
                task_id=f"task-{case_id}",
                tenant_id=case["tenant_id"],
                device_id=case["device_id"],
                source_family=case["source_family"],
                operation=case["operation"],
                policy_version=case["policy_version"],
                requested_resources=case["requested_resources"],
            )
            coord.enqueue_workload(task)
            assert boundary.call_count == 0, case_id
            decisions = coord.dispatch_pending(at=case["at"])
            assert len(decisions) == 1, case_id
            dec = decisions[0]
            assert dec.decision == case["expected_decision"], case_id
            assert dec.reason == case["expected_reason"], case_id
            assert boundary.call_count == case["expected_execution_calls"], case_id
            assert dec.dispatched is (case["expected_execution_calls"] > 0), case_id
            assert dec.storage_schema == "user_data", case_id
            for forbidden_id in case.get("forbidden_evidence_ids", []):
                eval_res = store.evaluate(
                    tenant_id=case["tenant_id"],
                    device_id=case["device_id"],
                    capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
                    source_family=case["source_family"],
                    policy_version=case["policy_version"],
                    at=case["at"],
                    requested_resources=case["requested_resources"],
                )
                assert forbidden_id not in eval_res.evidence["matching_consent_ids"], case_id


# ------------------------------------------------------------------ explicit unknowns & unexercised reporting


def test_upstream_alignment_and_explicit_unexercised_capabilities_report() -> None:
    fixture = _fixture()
    for cap in ("passive_discovery", "compute_participation"):
        assert cap in upstream_consent.PURPOSE_RULES
        assert (
            upstream_consent.PURPOSE_RULES[cap]["authorizes_work_execution"]
            == fixture["capabilities"][cap]["authorizes_work_execution"]
        )
        assert (
            upstream_consent.PURPOSE_RULES[cap]["requires_explicit_opt_in"]
            == fixture["capabilities"][cap]["requires_explicit_opt_in"]
        )

    report = build_st02_verification_report()
    assert report["work_item"] == "UAD-E16-WP07-T01-ST02"
    assert report["issue"] == 1228
    assert report["parent_issue"] == 1209
    assert report["sibling_issue"] == 1227
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["passive_discovery_only"] is True
    assert report["receipts_or_docs_mutated"] is False
    assert len(report["exercised_invariants"]) == 7

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    statuses = {entry["status"] for entry in unexercised}
    assert {"not_run", "not_supported", "unknown"} <= statuses
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["operational_approval_granted"] is False
        assert entry["capability"]
        assert entry["boundary"]
        assert entry["reason"]
