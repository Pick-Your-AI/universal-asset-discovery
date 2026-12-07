"""Offline stdlib-only contract tests for UAD-E16-WP07-T01-ST01 (#1227).

Exercises scope, policy_version, actor, temporal validity, effective state,
explicit revocation semantics, restart persistence, and two-tenant identical
device_name isolation across ``docs/security/consent.md`` and
``tests/fixtures/security/consent.json`` against the parent T01 contract module
(``docs/security/e16_wp07_bind_collection_and_execution_to_explicit_consen.py``)
and upstream E07-WP13 consent-management contract.

Python 3.12+ stdlib only (+ pytest); 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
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

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ce = _load_module("uad_e16_wp07_t01_consent_contract", CONSENT_MODULE_PATH)
parent_tests = _load_module("uad_e16_wp07_t01_parent_tests", PARENT_TEST_PATH)
upstream_consent = _load_module("uad_e07_wp13_consent_management", UPSTREAM_CONSENT_PATH)


def _fixture() -> dict[str, Any]:
    return copy.deepcopy(ce.load_fixture(FIXTURE_PATH))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _store_from_fixture(fixture: dict[str, Any]) -> Any:
    return ce.UserDataConsentStore(
        [ce.consent_record_from_dict(r) for r in fixture["consent_records"]]
    )


def _complete_limits(overrides: dict[str, Any] | None = None) -> Any:
    data = {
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
    task_id: str = "task-synthetic-st01-01",
    tenant_id: str | None = None,
    device_id: str | None = None,
    device_name: str = "synthetic-workstation-01",
    source_family: str = "boinc",
    operation: str = "project_attach",
    policy_version: str | None = None,
    requested_resources: dict[str, Any] | None = None,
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
        queued_at="2026-06-15T11:55:00Z",
    )


def _parse_marked_table(markdown: str, marker: str) -> list[dict[str, str]]:
    pattern = re.compile(
        rf"<!--\s*BEGIN\s+{re.escape(marker)}\s*-->(.*?)<!--\s*END\s+{re.escape(marker)}\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, f"Missing marker block {marker!r} in {DOC_PATH}"
    lines = [
        line.strip()
        for line in match.group(1).strip().splitlines()
        if line.strip().startswith("|")
    ]
    assert len(lines) >= 3, f"Expected header, separator, and rows for {marker!r}"
    headers = [cell.strip().strip("`") for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for raw_line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in raw_line.strip("|").split("|")]
        assert len(cells) == len(headers), (marker, raw_line)
        rows.append(dict(zip(headers, cells)))
    return rows


# ------------------------------------------------------------------ hygiene & doc sync


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel / "__init__.py").exists(), f"unexpected __init__.py in {rel}"

    fixture = _fixture()
    assert "UAD-E16-WP07-T01-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_adversarial_payloads"] is True

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(raw), f"fixture matched secret pattern {pattern.pattern}"

    parent_tests.test_fixture_is_synthetic_and_secret_free()
    parent_tests.test_doc_capability_matrix_matches_fixture()
    parent_tests.test_doc_state_transitions_match_fixture()
    parent_tests.test_doc_links_resolve_and_contain_no_secrets()
    parent_tests.test_consent_cannot_be_stored_in_catalog_schemas()


def test_doc_specifies_st01_semantics_and_matches_contract_constants() -> None:
    doc = _doc()
    fixture = _fixture()

    assert "UAD-E16-WP07-T01-ST01" in doc
    assert "#1227" in doc
    doc_lower = doc.lower()
    for term in (
        "scope",
        "policy_version",
        "actor",
        "effective_at",
        "expires_at",
        "revoked_at",
        "revoked_by",
        "effective_at <= at < revoked_at",
        "consent_version",
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        assert term in doc_lower, f"missing ST01 term {term!r} in {DOC_PATH}"

    cap_rows = _parse_marked_table(doc, "capability-matrix")
    doc_caps = {row["Capability"]: row for row in cap_rows}
    assert set(doc_caps) == set(ce.DECLARED_CAPABILITIES)
    assert doc_caps["passive_discovery"]["Authorizes work execution"] == "false"
    assert doc_caps["passive_discovery"]["Requires explicit opt-in"] == "false"
    assert doc_caps["passive_discovery"]["Requires resource limits"] == "false"
    assert doc_caps["passive_discovery"]["Default state"] == "off"
    assert doc_caps["compute_participation"]["Authorizes work execution"] == "true"
    assert doc_caps["compute_participation"]["Requires explicit opt-in"] == "true"
    assert doc_caps["compute_participation"]["Requires resource limits"] == "true"
    assert doc_caps["compute_participation"]["Default state"] == "off"

    trans_rows = _parse_marked_table(doc, "state-transitions")
    doc_states = {row["From state"] for row in trans_rows} | {row["To state"] for row in trans_rows}
    assert doc_states == set(ce.CONSENT_STATES)
    assert len(trans_rows) == len(fixture["state_transitions"])
    for doc_row, fix_row in zip(trans_rows, fixture["state_transitions"]):
        assert doc_row["From state"] == fix_row["from_state"]
        assert doc_row["Event"] == fix_row["event"]
        assert doc_row["To state"] == fix_row["to_state"]
        assert (doc_row["Execution allowed"] == "true") is fix_row["execution_allowed"]


# ------------------------------------------------------------------ fixture case replay


def test_all_fixture_cases_against_parent_t01_coordinator() -> None:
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


# ------------------------------------------------------------------ ST01 transitions


@pytest.mark.parametrize("scenario_idx", [0, 1])
def test_capability_state_transition_lifecycles(scenario_idx: int) -> None:
    fixture = _fixture()
    scenario = fixture["st01_transition_scenarios"]["capability_lifecycles"][scenario_idx]
    capability = scenario["capability"]
    tenant_id = scenario["tenant_id"]
    device_id = scenario["device_id"]
    device_name = scenario["device_name"]
    actor = scenario["actor"]
    source_families = tuple(scenario["source_families"])
    policy_version = scenario["policy_version"]
    limits = (
        ce.resource_limits_from_dict(scenario["resource_limits"])
        if "resource_limits" in scenario
        else None
    )
    requested_resources = (
        {"cpu_percent": 15, "gpu_percent": 10, "memory_mb": 1024, "duration_seconds": 300, "on_battery": False}
        if capability == ce.CAPABILITY_COMPUTE_PARTICIPATION
        else None
    )

    store = ce.UserDataConsentStore()
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    for step in scenario["steps"]:
        event = step["event"]
        if event == "request_opt_in":
            rec = store.request_opt_in(
                consent_id=step["consent_id"],
                tenant_id=tenant_id,
                device_id=device_id,
                device_name=device_name,
                actor=actor,
                capability=capability,
                source_families=source_families,
                policy_version=policy_version,
                requested_at=step["at"],
                expires_at=scenario.get("expires_at"),
                resource_limits=limits,
                supersedes_consent_id=step.get("supersedes_consent_id"),
            )
            assert rec.consent_version == step["expected_version"]
            assert rec.state == "pending"
        elif event == "confirm_opt_in":
            rec = store.confirm_opt_in(step["consent_id"], actor, step["at"])
            assert rec.consent_version == step["expected_version"]
            assert rec.state == "active"
        elif event == "revoke_consent":
            rec = store.revoke(step["consent_id"], actor, step["at"], reason="explicit_revocation")
            assert rec.state == "revoked"
            assert rec.revoked_by == actor
            assert rec.revoked_at == step["at"]

        eval_policy = step.get("eval_policy_version", policy_version)
        res = store.evaluate(
            tenant_id=tenant_id,
            device_id=device_id,
            capability=capability,
            source_family=source_families[0],
            policy_version=eval_policy,
            at=step["at"],
            requested_resources=requested_resources,
        )
        assert res.effective_state == step["expected_state"], step
        assert res.decision == step["expected_decision"], step
        assert res.reason == step["expected_reason"], step
        assert res.evidence["storage_schema"] == "user_data"
        if res.decision == "allowed":
            assert res.authorizes_work_execution is scenario["authorizes_work_execution"]
            assert res.evidence["consent_versions"][step["consent_id"]] == step["expected_version"]
        else:
            assert res.authorizes_work_execution is False

        # Discovery opt-in never starts workloads or invokes execution boundary.
        if capability == ce.CAPABILITY_PASSIVE_DISCOVERY:
            _, _obs = coord.run_passive_discovery(
                tenant_id=tenant_id,
                device_id=device_id,
                source_family="boinc",
                operation="get_host_info",
                policy_version=eval_policy,
                at=step["at"],
            )
            assert boundary.call_count == 0

            # Even when passive_discovery is active, compute_participation remains denied.
            comp_res = store.evaluate(
                tenant_id=tenant_id,
                device_id=device_id,
                capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
                source_family="boinc",
                policy_version=eval_policy,
                at=step["at"],
                requested_resources={
                    "cpu_percent": 10,
                    "gpu_percent": 0,
                    "memory_mb": 512,
                    "duration_seconds": 60,
                    "on_battery": False,
                },
            )
            assert comp_res.decision == "denied"
            assert comp_res.authorizes_work_execution is False
            if res.decision == "allowed":
                assert comp_res.reason == ce.REASON_NO_INVENTORY_WORK_AUTH

    # Event history in user_data retains all lifecycle transitions without deletion.
    events = store.events(tenant_id)
    assert len(events) >= len([s for s in scenario["steps"] if s["event"] in ("request_opt_in", "confirm_opt_in", "revoke_consent")])
    assert all(e.storage_schema == "user_data" for e in events)


def test_independent_capability_versions_and_pending_revocation_semantics() -> None:
    fixture = _fixture()
    case = fixture["st01_transition_scenarios"]["pending_revocation_case"]
    store = ce.UserDataConsentStore()
    tenant_id = case["tenant_id"]
    device_id = case["device_id"]
    actor = case["actor"]

    # Grant passive_discovery v1 first.
    passive = store.request_opt_in(
        consent_id="consent-st01-passive-independent",
        tenant_id=tenant_id,
        device_id=device_id,
        device_name=case["device_name"],
        actor=actor,
        capability=ce.CAPABILITY_PASSIVE_DISCOVERY,
        source_families=("boinc", "foldingathome"),
        policy_version=case["policy_version"],
        requested_at="2026-06-11T00:00:00Z",
    )
    store.confirm_opt_in(passive.consent_id, actor, "2026-06-11T00:05:00Z")

    # Request compute_participation (v1), then revoke while still pending.
    pending_comp = store.request_opt_in(
        consent_id=case["consent_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        device_name=case["device_name"],
        actor=actor,
        capability=case["capability"],
        source_families=tuple(case["source_families"]),
        policy_version=case["policy_version"],
        requested_at=case["requested_at"],
        resource_limits=_complete_limits(),
    )
    assert pending_comp.consent_version == 1
    revoked = store.revoke(case["consent_id"], actor, case["revoked_at"])
    assert revoked.state == "revoked"
    assert revoked.revoked_by == actor

    # Confirming a revoked record fails closed; record remains retained in user_data.
    with pytest.raises(ValueError, match="revoked"):
        store.confirm_opt_in(case["consent_id"], actor, case["confirm_attempt_at"])

    eval_res = store.evaluate(
        tenant_id=tenant_id,
        device_id=device_id,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=case["policy_version"],
        at=case["confirm_attempt_at"],
        requested_resources={
            "cpu_percent": 10,
            "gpu_percent": 0,
            "memory_mb": 512,
            "duration_seconds": 60,
            "on_battery": False,
        },
    )
    assert eval_res.decision == "denied"
    assert eval_res.reason == case["expected_reason"]
    assert eval_res.effective_state == "revoked"
    assert store.history(case["consent_id"]) is not None

    # Re-opt-in increments compute_participation to v2 while passive_discovery stays v1 active.
    re_opt = store.request_opt_in(
        consent_id="consent-st01-compute-reopt-v2",
        tenant_id=tenant_id,
        device_id=device_id,
        device_name=case["device_name"],
        actor=actor,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_families=tuple(case["source_families"]),
        policy_version=case["policy_version"],
        requested_at="2026-06-12T03:00:00Z",
        resource_limits=_complete_limits(),
        supersedes_consent_id=case["consent_id"],
    )
    assert re_opt.consent_version == 2
    assert store.history(passive.consent_id).consent_version == 1
    assert store.history(passive.consent_id).state == "active"


def test_half_open_temporal_boundaries_and_explicit_mark_expired() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]["device_id"]
    policy = fixture["policy_version_current"]
    req = {"cpu_percent": 10, "gpu_percent": 0, "memory_mb": 512, "duration_seconds": 60, "on_battery": False}

    # Before effective_at -> denied (consent_not_yet_effective).
    before = store.evaluate(
        tenant_id=tenant_a,
        device_id=device_a,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=policy,
        at="2026-06-01T23:59:59Z",
        requested_resources=req,
    )
    assert before.decision == "denied"
    assert before.reason == ce.REASON_NOT_YET_EFFECTIVE

    # Exactly effective_at -> allowed.
    at_eff = store.evaluate(
        tenant_id=tenant_a,
        device_id=device_a,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=policy,
        at="2026-06-02T00:00:00Z",
        requested_resources=req,
    )
    assert at_eff.decision == "allowed"
    assert at_eff.reason == ce.REASON_EXPLICIT_OPT_IN_ACTIVE

    # Exactly expires_at -> denied (expired_consent).
    at_exp = store.evaluate(
        tenant_id=tenant_a,
        device_id=device_a,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=policy,
        at="2026-07-01T00:00:00Z",
        requested_resources=req,
    )
    assert at_exp.decision == "denied"
    assert at_exp.reason == ce.REASON_EXPIRED_CONSENT
    assert at_exp.effective_state == "expired"

    # Explicit mark_expired records ttl_elapsed event and keeps record expired.
    expired_rec = store.mark_expired("consent-a-compute-d1", "2026-07-01T00:00:00Z")
    assert expired_rec.state == "expired"
    assert any(e.action == "marked_expired" and e.reason == "ttl_elapsed" for e in store.events(tenant_a))

    # Exactly revoked_at -> denied (revoked_consent).
    rev_at = store.evaluate(
        tenant_id=tenant_a,
        device_id=fixture["devices"]["device_a_revoked"]["device_id"],
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="foldingathome",
        policy_version=policy,
        at="2026-06-14T12:00:00Z",
        requested_resources=req,
    )
    assert rev_at.decision == "denied"
    assert rev_at.reason == ce.REASON_REVOKED_CONSENT
    assert rev_at.effective_state == "revoked"


def test_restart_preserves_all_states_versions_and_audit_trail() -> None:
    fixture = _fixture()
    store_before = _store_from_fixture(fixture)
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]["device_id"]
    actor_a = fixture["actors"]["actor_a"]

    store_before.revoke("consent-a-compute-d1", actor_a, "2026-06-15T10:00:00Z")
    store_before.mark_expired("consent-a-compute-stale-d5", "2026-06-10T00:00:00Z")

    snapshot_payload = json.dumps(store_before.to_snapshot())
    store_after = ce.UserDataConsentStore.from_snapshot(json.loads(snapshot_payload))
    boundary_after = ce.FakeExecutionBoundary()
    coord_after = ce.ConsentEnforcedCoordinator(store_after, boundary_after)

    # Revoked compute stays revoked across restart (zero execution calls).
    coord_after.enqueue_workload(_sample_task(fixture, task_id="task-st01-restart-revoked"))
    decisions = coord_after.dispatch_pending(at="2026-06-15T12:00:00Z")
    assert len(decisions) == 1
    assert decisions[0].decision == "denied"
    assert decisions[0].reason == ce.REASON_REVOKED_CONSENT
    assert boundary_after.call_count == 0

    # Independent passive_discovery stays active with v1 across restart.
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

    # Pending, expired, and incomplete records keep exact state and versions.
    assert store_after.history("consent-a-compute-pending-d6").state == "pending"
    assert store_after.history("consent-a-compute-stale-d5").state == "expired"
    assert store_after.history("consent-a-compute-d1").state == "revoked"
    assert store_after.history("consent-a-compute-d1").consent_version == 2
    assert len(store_after.events()) == len(store_before.events())

    # Subsequent re-opt-in after restart increments consent_version monotonically to 3.
    re_opt = store_after.request_opt_in(
        consent_id="consent-a-compute-d1-v3",
        tenant_id=tenant_a,
        device_id=device_a,
        device_name="synthetic-workstation-01",
        actor=actor_a,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_families=("boinc", "foldingathome"),
        policy_version=fixture["policy_version_current"],
        requested_at="2026-06-15T13:00:00Z",
        resource_limits=_complete_limits(),
        supersedes_consent_id="consent-a-compute-d1",
    )
    assert re_opt.consent_version == 3


def test_two_tenants_identical_device_name_isolated_across_transitions() -> None:
    fixture = _fixture()
    iso = fixture["st01_transition_scenarios"]["identical_device_name_isolation"]
    assert (
        fixture["devices"]["device_a"]["device_name"]
        == fixture["devices"]["device_b"]["device_name"]
        == iso["shared_device_name"]
    )
    assert UUID_RE.fullmatch(iso["tenant_a"])
    assert UUID_RE.fullmatch(iso["tenant_b"])

    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)

    # Tenant B shares device_name="synthetic-workstation-01" but has no compute consent.
    coord.enqueue_workload(
        _sample_task(
            fixture,
            task_id="task-st01-tenant-b-own-device",
            tenant_id=iso["tenant_b"],
            device_id=iso["device_b"],
            device_name=iso["shared_device_name"],
        )
    )
    coord.enqueue_workload(
        _sample_task(
            fixture,
            task_id="task-st01-tenant-b-spoofed-device-a",
            tenant_id=iso["tenant_b"],
            device_id=iso["device_a"],
            device_name=iso["shared_device_name"],
        )
    )
    denied_decisions = coord.dispatch_pending(at=fixture["now"])
    assert [d.decision for d in denied_decisions] == ["denied", "denied"]
    assert denied_decisions[0].reason == ce.REASON_NO_INVENTORY_WORK_AUTH
    assert denied_decisions[1].reason == ce.REASON_MISSING_CONSENT
    assert boundary.call_count == 0
    for dec in denied_decisions:
        assert dec.consent_id != "consent-a-compute-d1"

    # Opting tenant B into compute starts independently at consent_version=1.
    b_comp = store.request_opt_in(
        consent_id="consent-b-compute-d2-v1",
        tenant_id=iso["tenant_b"],
        device_id=iso["device_b"],
        device_name=iso["shared_device_name"],
        actor=iso["actor_b"],
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_families=("boinc",),
        policy_version=fixture["policy_version_current"],
        requested_at="2026-06-15T12:10:00Z",
        resource_limits=_complete_limits(),
    )
    assert b_comp.consent_version == 1
    store.confirm_opt_in("consent-b-compute-d2-v1", iso["actor_b"], "2026-06-15T12:11:00Z")

    # Revoking tenant A compute never affects tenant B's active compute consent.
    store.revoke("consent-a-compute-d1", iso["actor_a"], "2026-06-15T12:15:00Z")
    res_a = store.evaluate(
        tenant_id=iso["tenant_a"],
        device_id=iso["device_a"],
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=fixture["policy_version_current"],
        at="2026-06-15T12:20:00Z",
    )
    res_b = store.evaluate(
        tenant_id=iso["tenant_b"],
        device_id=iso["device_b"],
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=fixture["policy_version_current"],
        at="2026-06-15T12:20:00Z",
    )
    assert res_a.decision == "denied" and res_a.reason == ce.REASON_REVOKED_CONSENT
    assert res_b.decision == "allowed" and res_b.reason == ce.REASON_EXPLICIT_OPT_IN_ACTIVE
    assert "consent-a-compute-d1" not in res_b.evidence["matching_consent_ids"]


# ------------------------------------------------------------------ negative controls


def test_negative_controls_fail_closed_with_zero_execution_calls() -> None:
    fixture = _fixture()
    store = _store_from_fixture(fixture)
    boundary = ce.FakeExecutionBoundary()
    coord = ce.ConsentEnforcedCoordinator(store, boundary)
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]["device_id"]
    actor_a = fixture["actors"]["actor_a"]

    # 1. Wrong actor cannot confirm pending opt-in; state remains pending.
    with pytest.raises(PermissionError, match="actor mismatch"):
        store.confirm_opt_in("consent-a-compute-pending-d6", "synthetic-wrong-actor", "2026-06-15T01:00:00Z")
    assert store.history("consent-a-compute-pending-d6").state == "pending"

    # 2. Confirming an already-active or revoked record raises ValueError.
    with pytest.raises(ValueError, match="active"):
        store.confirm_opt_in("consent-a-compute-d1", actor_a, "2026-06-15T01:00:00Z")
    with pytest.raises(ValueError, match="revoked"):
        store.confirm_opt_in("consent-a-compute-revoked-d7", actor_a, "2026-06-15T01:00:00Z")

    # 3. Duplicate consent_id fails closed.
    with pytest.raises(ValueError, match="duplicate consent_id"):
        store.request_opt_in(
            consent_id="consent-a-compute-d1",
            tenant_id=tenant_a,
            device_id=device_a,
            device_name="synthetic-workstation-01",
            actor=actor_a,
            capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
            source_families=("boinc",),
            policy_version=fixture["policy_version_current"],
            requested_at="2026-06-15T01:00:00Z",
            resource_limits=_complete_limits(),
        )

    # 4. Forbidden catalog storage schemas and snapshot origins are rejected.
    for schema in ("hardware_catalog", "software_catalog"):
        with pytest.raises(ValueError, match="user_data"):
            ce.consent_record_from_dict({**fixture["consent_records"][0], "storage_schema": schema})
        with pytest.raises(ValueError, match="user_data"):
            ce.UserDataConsentStore.from_snapshot({"storage_schema": schema, "records": []})

    # 5. Unknown capability / unknown source / mutating op on passive discovery fail closed.
    unk_cap = store.evaluate(
        tenant_id=tenant_a,
        device_id=device_a,
        capability="arbitrary_execution",
        source_family="boinc",
        policy_version=fixture["policy_version_current"],
        at=fixture["now"],
    )
    assert unk_cap.decision == "denied" and unk_cap.reason == ce.REASON_UNKNOWN_CAPABILITY

    unk_src = store.evaluate(
        tenant_id=tenant_a,
        device_id=device_a,
        capability=ce.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="unknown_source",
        policy_version=fixture["policy_version_current"],
        at=fixture["now"],
    )
    assert unk_src.decision == "denied" and unk_src.reason == ce.REASON_SOURCE_NOT_COVERED

    mut_res, mut_obs = coord.run_passive_discovery(
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="foldingathome",
        operation="fold_start",
        policy_version=fixture["policy_version_current"],
        at=fixture["now"],
    )
    assert mut_res.decision == "denied" and mut_res.reason == ce.REASON_UNVERIFIED_OPERATION
    assert mut_obs is None
    assert boundary.call_count == 0

    # 6. Resource-limit completeness & bounds enforced across all fields.
    parent_tests.test_every_missing_or_invalid_resource_limit_field_denies_with_zero_calls()


def test_aligns_with_e07_wp13_consent_contract() -> None:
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

    # Upstream Grant.temporally_valid_at agrees with half-open boundary semantics.
    grant = upstream_consent.Grant(
        grant_id="g-synthetic-st01-check",
        schema_version="1.0.0",
        tenant_id=fixture["tenants"]["tenant_a"],
        actor=fixture["actors"]["actor_a"],
        purpose="compute_participation",
        category="compute",
        policy_version=fixture["policy_version_current"],
        effective_at="2026-06-02T00:00:00Z",
        device_id=fixture["devices"]["device_a"]["device_id"],
        expires_at="2026-07-01T00:00:00Z",
        withdrawn_at="2026-06-14T12:00:00Z",
    )
    assert grant.temporally_valid_at(upstream_consent._parse_timestamp("2026-06-02T00:00:00Z")) is True
    assert grant.temporally_valid_at(upstream_consent._parse_timestamp("2026-06-01T23:59:59Z")) is False
    assert grant.temporally_valid_at(upstream_consent._parse_timestamp("2026-06-14T12:00:00Z")) is False
