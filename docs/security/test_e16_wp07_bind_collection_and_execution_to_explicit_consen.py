"""Offline contract tests for UAD-E16-WP07-T01 (#1209), ST01 (#1227), ST02 (#1228).

Verifies:
  - Passive BOINC / Folding@home discovery never starts workloads (FakeExecutionBoundary
    call_count == 0 across discovery and all consent-denied paths).
  - Independently versioned opt-in, scope, resource limits, and revocation live
    strictly in user_data (never hardware_catalog or software_catalog).
  - Missing, pending, revoked (including exact boundary instant), stale (expired or
    superseded policy notice), and resource-incomplete/exceeded requests fail closed.
  - Restart persistence and two-tenant identical device_name isolation hold.
  - Queued tasks re-check consent immediately before dispatch; revocation cancels
    pending items (zero dispatch) and issues StopDirective for accepted work.
  - Normative tables in docs/security/consent.md match tests/fixtures/security/consent.json.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py"
UPSTREAM_CONSENT_PATH = ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "consent.json"
CONSENT_DOC = HERE / "consent.md"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ce = _load_module("e16_wp07_bind_collection_and_execution_to_explicit_consen", MODULE_PATH)


def _fixture() -> dict:
    return ce.load_fixture(FIXTURE_PATH)


def _doc() -> str:
    return CONSENT_DOC.read_text(encoding="utf-8")


def _store_from_fixture(fixture: dict) -> ce.UserDataConsentStore:
    return ce.UserDataConsentStore(
        [ce.consent_record_from_dict(r) for r in fixture["consent_records"]]
    )


def _complete_limits() -> ce.ResourceLimits:
    return ce.ResourceLimits(
        max_cpu_percent=25,
        max_gpu_percent=20,
        max_memory_mb=2048,
        max_concurrent_tasks=1,
        allow_on_battery=False,
        max_duration_seconds=3600,
    )


def _sample_task(
    fixture: dict,
    *,
    task_id: str = "task-synthetic-01",
    tenant_id: str | None = None,
    device_id: str | None = None,
    device_name: str = "synthetic-workstation-01",
    source_family: str = "boinc",
    operation: str = "project_attach",
    policy_version: str | None = None,
    requested_resources: dict | None = None,
) -> ce.WorkloadTask:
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
        queued_at="2026-06-15T11:55:00Z",
    )


# ------------------------------------------------------------------ hygiene


def test_fixture_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_adversarial_payloads"] is True
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_"):
        assert marker not in raw, marker
    forbidden_keys = {"client_secret", "api_key", "password", "serial_number", "private_key", "secret", "token"}
    found_keys: set[str] = set()

    def _walk(node) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                found_keys.add(str(k).lower())
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(fixture)
    assert not (forbidden_keys & found_keys), forbidden_keys & found_keys


# ------------------------------------------------------------------ doc-sync


def _parse_table(doc: str, marker_name: str) -> list[list[str]]:
    begin = f"<!-- BEGIN {marker_name} -->"
    end = f"<!-- END {marker_name} -->"
    block = doc.split(begin, 1)[1].split(end, 1)[0]
    rows: list[list[str]] = []
    for line in block.strip().splitlines():
        cells = [c.strip().strip("`") for c in line.strip("|").split("|")]
        if not cells or cells[0].startswith("-"):
            continue
        rows.append(cells)
    return rows[1:]  # skip header


def test_doc_capability_matrix_matches_fixture() -> None:
    fixture = _fixture()
    rows = _parse_table(_doc(), "capability-matrix")
    parsed: dict[str, dict] = {}
    for cap, sources, categories, auth_exec, opt_in, res_limits, default_state in rows:
        parsed[cap] = {
            "sources": [s.strip().strip("`") for s in sources.split(",")],
            "categories": [c.strip().strip("`") for c in categories.split(",")],
            "authorizes_work_execution": auth_exec == "true",
            "requires_explicit_opt_in": opt_in == "true",
            "requires_resource_limits": res_limits == "true",
            "default_state": default_state,
        }
    assert parsed == fixture["capabilities"]


def test_doc_state_transitions_match_fixture() -> None:
    fixture = _fixture()
    rows = _parse_table(_doc(), "state-transitions")
    parsed = [
        {
            "from_state": from_s,
            "event": evt,
            "to_state": to_s,
            "execution_allowed": exec_ok == "true",
        }
        for from_s, evt, to_s, exec_ok in rows
    ]
    assert parsed == fixture["state_transitions"]


def test_doc_links_resolve_and_contain_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CONSENT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "password"):
        assert marker not in doc, marker


# ----------------------------------------------------------- fixture replay


def test_all_fixture_cases_and_execution_call_counts() -> None:
    fixture = _fixture()
    kinds = {c["kind"] for c in fixture["cases"]}
    assert {"positive", "negative", "boundary", "uncertainty"} <= kinds

    for case in fixture["cases"]:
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
                assert obs.source_id == fixture["sources"][case["source_family"]]["source_id"]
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
            assert boundary.call_count == 0, f"enqueue must never execute ({case_id})"
            decisions = coord.dispatch_pending(at=case["at"])
            assert len(decisions) == 1, case_id
            dec = decisions[0]
            assert dec.decision == case["expected_decision"], case_id
            assert dec.reason == case["expected_reason"], case_id
            assert boundary.call_count == case["expected_execution_calls"], case_id
            assert dec.dispatched is (case["expected_execution_calls"] > 0), case_id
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


# -------------------------------------------- three-collection & user_data


def test_consent_cannot_be_stored_in_catalog_schemas() -> None:
    store = ce.UserDataConsentStore()
    assert not hasattr(store, "delete")
    assert not hasattr(store, "remove")
    for schema in ("hardware_catalog", "software_catalog"):
        bad = ce.ConsentRecord(
            consent_id="consent-bad-schema",
            schema_version="1.0.0",
            tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            device_id="d1111111-1111-4111-8111-111111111111",
            device_name="synthetic-workstation-01",
            actor="synthetic-actor-alpha",
            capability=ce.CAPABILITY_PASSIVE_DISCOVERY,
            consent_version=1,
            source_families=("boinc",),
            policy_version="notice-2026-06",
            state="active",
            effective_at="2026-06-01T00:00:00Z",
            storage_schema=schema,
        )
        try:
            store.add_record(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"must reject storage_schema={schema}")


# ------------------------------------- ST01: independent versions & restart


def test_independent_capability_versioning_and_confirm_guards() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    device_new = "d0000000-0000-4000-8000-000000000001"
    actor = fixture["actors"]["actor_a"]
    store = ce.UserDataConsentStore()

    p1 = store.request_opt_in(
        consent_id="consent-p-v1",
        tenant_id=tenant_a,
        device_id=device_new,
        device_name="synthetic-host-new",
        actor=actor,
        capability=ce.CAPABILITY_PASSIVE_DISCOVERY,
        source_families=("boinc", "foldingathome"),
        policy_version="notice-2026-06",
        requested_at="2026-06-01T00:00:00Z",
    )
    assert p1.consent_version == 1
    store.confirm_opt_in("consent-p-v1", actor, "2026-06-01T00:01:00Z")

    c1 = store.request_opt_in(
        consent_id="consent-c-v1",
        tenant_id=tenant_a,
        device_id=device_new,
        device_name="synthetic-host-new",
        actor=actor,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_families=("boinc",),
        policy_version="notice-2026-06",
        requested_at="2026-06-02T00:00:00Z",
        expires_at="2026-07-02T00:00:00Z",
        resource_limits=_complete_limits(),
    )
    assert c1.consent_version == 1

    # Wrong actor cannot confirm pending compute opt-in.
    try:
        store.confirm_opt_in("consent-c-v1", "synthetic-other-actor", "2026-06-02T00:01:00Z")
    except PermissionError:
        pass
    else:
        raise AssertionError("actor mismatch must raise PermissionError")

    store.confirm_opt_in("consent-c-v1", actor, "2026-06-02T00:01:00Z")
    store.revoke("consent-c-v1", actor, "2026-06-03T00:00:00Z")

    # Cannot confirm a revoked record.
    try:
        store.confirm_opt_in("consent-c-v1", actor, "2026-06-03T01:00:00Z")
    except ValueError:
        pass
    else:
        raise AssertionError("confirming revoked record must fail closed")

    # Re-opt-in increments compute consent_version independently of passive_discovery.
    c2 = store.request_opt_in(
        consent_id="consent-c-v2",
        tenant_id=tenant_a,
        device_id=device_new,
        device_name="synthetic-host-new",
        actor=actor,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_families=("boinc", "foldingathome"),
        policy_version="notice-2026-06",
        requested_at="2026-06-04T00:00:00Z",
        expires_at="2026-07-04T00:00:00Z",
        resource_limits=_complete_limits(),
        supersedes_consent_id="consent-c-v1",
    )
    assert c2.consent_version == 2
    assert store.history("consent-p-v1").consent_version == 1
    assert store.history("consent-p-v1").state == "active"


def test_restart_preserves_consent_states_versions_and_revocations() -> None:
    fixture = _fixture()
    store_before = _store_from_fixture(fixture)
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]["device_id"]

    # Revoke device_a compute before restart; expire another record.
    store_before.revoke("consent-a-compute-d1", fixture["actors"]["actor_a"], "2026-06-15T10:00:00Z")
    snapshot_json = json.dumps(store_before.to_snapshot())

    # Simulate clean service restart into a fresh store and coordinator.
    store_after = ce.UserDataConsentStore.from_snapshot(json.loads(snapshot_json))
    boundary_after = ce.FakeExecutionBoundary()
    coord_after = ce.ConsentEnforcedCoordinator(store_after, boundary_after)

    # Revoked compute stays revoked across restart (call_count == 0).
    task = _sample_task(fixture)
    coord_after.enqueue_workload(task)
    decisions = coord_after.dispatch_pending(at="2026-06-15T12:00:00Z")
    assert decisions[0].decision == "denied"
    assert decisions[0].reason == ce.REASON_REVOKED_CONSENT
    assert boundary_after.call_count == 0

    # Passive discovery consent remains active with its independent version across restart.
    passive_res, obs = coord_after.run_passive_discovery(
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="get_state",
        policy_version=fixture["policy_version_current"],
        at="2026-06-15T12:00:00Z",
    )
    assert passive_res.decision == "allowed"
    assert passive_res.evidence["consent_versions"]["consent-a-passive-d1"] == 1
    assert obs is not None
    assert boundary_after.call_count == 0

    # Pending consent stays pending after restart.
    pending_eval = store_after.evaluate(
        tenant_id=tenant_a,
        device_id=fixture["devices"]["device_a_pending"]["device_id"],
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=fixture["policy_version_current"],
        at="2026-06-15T12:00:00Z",
    )
    assert pending_eval.decision == "denied"
    assert pending_eval.reason == ce.REASON_CONSENT_PENDING
    assert len(store_after.events()) == len(store_before.events())


def test_two_tenants_with_identical_device_name_are_strictly_isolated() -> None:
    fixture = _fixture()
    assert (
        fixture["devices"]["device_a"]["device_name"]
        == fixture["devices"]["device_b"]["device_name"]
        == "synthetic-workstation-01"
    )
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    # Tenant B shares the identical device_name but has no compute consent.
    task_b = _sample_task(
        fixture,
        task_id="task-tenant-b-shared-name",
        tenant_id=fixture["tenants"]["tenant_b"],
        device_id=fixture["devices"]["device_b"]["device_id"],
        device_name="synthetic-workstation-01",
    )
    # Even attempting to pass tenant_a's device_id under tenant_b denies.
    task_b_spoofed = _sample_task(
        fixture,
        task_id="task-tenant-b-spoofed-device",
        tenant_id=fixture["tenants"]["tenant_b"],
        device_id=fixture["devices"]["device_a"]["device_id"],
        device_name="synthetic-workstation-01",
    )
    coord.enqueue_workload(task_b)
    coord.enqueue_workload(task_b_spoofed)
    decisions = coord.dispatch_pending(at=fixture["now"])
    assert [d.decision for d in decisions] == ["denied", "denied"]
    assert decisions[0].reason == ce.REASON_NO_INVENTORY_WORK_AUTH
    assert decisions[1].reason == ce.REASON_MISSING_CONSENT
    assert boundary.call_count == 0
    for d in decisions:
        assert d.consent_id != "consent-a-compute-d1"


# ----------------------------------------- resource limit boundary validation


def test_every_missing_or_invalid_resource_limit_field_denies_with_zero_calls() -> None:
    base = {
        "max_cpu_percent": 25,
        "max_gpu_percent": 20,
        "max_memory_mb": 2048,
        "max_concurrent_tasks": 1,
        "allow_on_battery": False,
        "max_duration_seconds": 3600,
    }
    assert ce.validate_resource_limits(None) == (False, ce.REASON_RESOURCE_LIMITS_INCOMPLETE)
    for field in base:
        incomplete = dict(base)
        incomplete[field] = None
        ok, reason = ce.validate_resource_limits(ce.resource_limits_from_dict(incomplete))
        assert (ok, reason) == (False, ce.REASON_RESOURCE_LIMITS_INCOMPLETE), field

    invalid_cases = [
        {"max_cpu_percent": 0},
        {"max_cpu_percent": 101},
        {"max_cpu_percent": True},
        {"max_gpu_percent": -1},
        {"max_gpu_percent": 105},
        {"max_memory_mb": 0},
        {"max_concurrent_tasks": 0},
        {"max_duration_seconds": -10},
        {"allow_on_battery": "yes"},
    ]
    for override in invalid_cases:
        bad = {**base, **override}
        ok, reason = ce.validate_resource_limits(ce.resource_limits_from_dict(bad))
        assert (ok, reason) == (False, ce.REASON_INVALID_RESOURCE_LIMITS), override

    # Battery violation at dispatch denies with zero calls.
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)
    battery_task = _sample_task(
        fixture,
        task_id="task-on-battery",
        requested_resources={
            "cpu_percent": 10,
            "gpu_percent": 5,
            "memory_mb": 512,
            "duration_seconds": 120,
            "on_battery": True,
        },
    )
    coord.enqueue_workload(battery_task)
    decisions = coord.dispatch_pending(at=fixture["now"])
    assert decisions[0].decision == "denied"
    assert decisions[0].reason == ce.REASON_RESOURCE_LIMIT_EXCEEDED
    assert boundary.call_count == 0


# ------------------------------------ ST02: queue, revoke, zero-dispatch & stop


def test_queued_task_revoked_before_dispatch_has_zero_dispatch() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    # 1. Queue a dummy item while compute_participation consent is active.
    task = _sample_task(fixture, task_id="task-queued-before-revoke")
    coord.enqueue_workload(task)
    assert coord.pending_task_ids() == ["task-queued-before-revoke"]
    assert boundary.call_count == 0

    # 2. Revoke consent before dispatch runs.
    store.revoke(
        "consent-a-compute-d1",
        fixture["actors"]["actor_a"],
        "2026-06-15T11:58:00Z",
        reason="owner_revoked_prior_to_dispatch",
    )

    # 3. Attempt dispatch -> denied, decision record stored in user_data, zero dispatch.
    decisions = coord.dispatch_pending(at="2026-06-15T12:00:00Z")
    assert len(decisions) == 1
    dec = decisions[0]
    assert dec.task_id == "task-queued-before-revoke"
    assert dec.decision == "denied"
    assert dec.reason == ce.REASON_REVOKED_CONSENT
    assert dec.dispatched is False
    assert dec.storage_schema == "user_data"
    assert boundary.call_count == 0
    assert store.decision_records(fixture["tenants"]["tenant_a"]) == (dec,)
    assert store.history("consent-a-compute-d1").state == "revoked"


def test_revocation_stops_accepted_work_and_preserves_discovery() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]["device_id"]

    # Admit one task while consent is active.
    running_task = _sample_task(fixture, task_id="task-accepted-01")
    coord.enqueue_workload(running_task)
    first_decisions = coord.dispatch_pending(at="2026-06-15T11:50:00Z")
    assert first_decisions[0].dispatched is True
    assert boundary.call_count == 1
    assert coord.accepted_task_ids() == ["task-accepted-01"]

    # Queue a second task, then revoke via reconcile_on_revocation.
    queued_task = _sample_task(fixture, task_id="task-queued-02")
    coord.enqueue_workload(queued_task)
    directives = coord.reconcile_on_revocation(
        tenant_id=tenant_a,
        device_id=device_a,
        actor=fixture["actors"]["actor_a"],
        revoked_at="2026-06-15T12:00:00Z",
    )

    assert coord.pending_task_ids() == []
    assert coord.accepted_task_ids() == []
    assert boundary.call_count == 1  # second task never dispatched
    assert len(directives) == 1
    directive = directives[0]
    assert directive.task_id == "task-accepted-01"
    assert directive.action == "graceful_drain_then_abort"
    assert directive.stop_deadline_seconds == 30
    assert directive.fallback_action == "force_terminate_on_timeout"
    assert directive.forbid_new_checkpoint_or_work_fetch is True
    assert directive.status == "stopped"
    assert len(boundary.stop_calls) == 1
    assert len(store.decision_records(tenant_a)) == 2
    assert store.decision_records(tenant_a)[1].dispatched is False
    assert store.decision_records(tenant_a)[1].reason == ce.REASON_REVOKED_CONSENT

    # Passive discovery continues unaffected if its independent grant is active.
    passive_res, obs = coord.run_passive_discovery(
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="foldingathome",
        operation="status_snapshot",
        policy_version=fixture["policy_version_current"],
        at="2026-06-15T12:05:00Z",
    )
    assert passive_res.decision == "allowed"
    assert obs is not None
    assert boundary.call_count == 1  # unchanged


# ------------------------------------- alignment with E07-WP13 consent contract


def test_aligns_with_e07_wp13_consent_management_purpose_rules() -> None:
    upstream = _load_module("e07_wp13_consent_management_check", UPSTREAM_CONSENT_PATH)
    fixture = _fixture()
    for cap in ("passive_discovery", "compute_participation"):
        assert cap in upstream.PURPOSE_RULES
        assert (
            upstream.PURPOSE_RULES[cap]["authorizes_work_execution"]
            == fixture["capabilities"][cap]["authorizes_work_execution"]
        )
        assert (
            upstream.PURPOSE_RULES[cap]["requires_explicit_opt_in"]
            == fixture["capabilities"][cap]["requires_explicit_opt_in"]
        )
