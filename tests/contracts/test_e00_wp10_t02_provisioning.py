"""Contract tests for UAD-E00-WP10-T02 (#169) and UAD-E00-WP10-T02-ST01 (#202).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e00/provisioning.json` against the automated GitHub
provisioning contract (`docs/planning/e00/provisioning.md` and parent module
`docs/planning/e00/test_e00_provisioning.py`):
- Dry-run plan/apply separation (item planners never write)
- Second plan is empty once converged (from create or update)
- Owner-only exact plan hash review
- 403, rate limit, and lost response never repeat writes blindly (bounded retries,
  retry exhaustion, and idempotent post-write lost response)
- Partial-response reconciliation with immutable receipts
- Permission preflight and explicit refusal of unsupported scopes / live mode
- Separate recording of inputs/preconditions, expected outcomes, and observed
  outcomes with zero credentials, zero device/user telemetry, and live_pass=False
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "provisioning.json"
DOC_PATH = ROOT / "docs" / "planning" / "e00" / "provisioning.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_provisioning.py"

ALLOWED_APPLY_SCOPES = frozenset({"read:project", "write:project", "write:issue", "write:label"})
TELEMETRY_KEY_MARKERS = (
    "serial_number",
    "mac_address",
    "hostname",
    "ip_address",
    "user_email",
    "device_uuid",
)


def _load_parent_module():
    spec = importlib.util.spec_from_file_location("e00_wp10_t01_provisioning", PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


@dataclass
class _ExtendedMockGitHub(t01.MockGitHub):
    """Extends T01 MockGitHub with retry-exhaustion and post-write lost-response modes."""

    attempts_by_target: dict[str, int] = field(default_factory=dict)

    def apply(self, action: Any) -> str | None:
        failure = self.failures.get(action.target)
        attempt = self.attempts_by_target.get(action.target, 0) + 1
        self.attempts_by_target[action.target] = attempt

        if failure == "rate_limited_exhausted":
            raise t01.RateLimitedError("rate limited")
        if failure == "lost_exhausted":
            return None
        if failure == "write_lands_then_response_lost_once":
            if action.action_id not in self.writes:
                self.writes.append(action.action_id)
            self.state[action.target] = dict(action.payload)
            self.clock[0] += 1
            if attempt == 1:
                return None
            return "ok"
        return super().apply(action)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _run_case_setup(
    case: dict[str, Any],
    *,
    initial_observed: dict[str, dict[str, Any]] | None = None,
) -> tuple[_ExtendedMockGitHub, Any, Any, dict[str, dict[str, Any]]]:
    observed = dict(initial_observed or {})
    github = _ExtendedMockGitHub(state=dict(observed), failures=dict(case.get("failures", {})))
    return github, t01.ProvisioningPlanner(github), t01.ProvisioningApplier(github), observed


def _approved_apply(applier: Any, plan: tuple[Any, ...]) -> tuple[Any, ...]:
    return applier.apply(plan, reviewer="owner", approved_hash=applier.plan_hash(plan))


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


# ------------------------------------------------------------------ fixture & safety


def test_fixture_metadata_and_synthetic_safety_invariants() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E00-WP10-T02"
    assert fixture["issue"] == 169
    assert fixture["subtask"] == {"id": "UAD-E00-WP10-T02-ST01", "issue": 202}

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids))
    expected_ids = {
        "pv-01-plan-is-dry-run",
        "pv-02-second-plan-empty",
        "pv-03-owner-only-exact-review",
        "pv-04-403-no-blind-repeat",
        "pv-05-rate-limit-bounded-retries",
        "pv-06-lost-response-no-duplicate-write",
        "pv-07-partial-response-reconciliation",
        "pv-08-permission-preflight",
        "pv-09-rate-limit-exhausted-no-blind-repeat",
        "pv-10-lost-response-exhausted-bounded",
        "pv-11-unsupported-permissions-and-live-refused",
    }
    assert expected_ids <= set(case_ids)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-", "sk_live_"):
        assert marker not in raw_text, marker
    assert not re.search(r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw_text, re.IGNORECASE)

    keys, _strings = _walk_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    for telemetry_key in TELEMETRY_KEY_MARKERS:
        assert telemetry_key not in lowered_keys, telemetry_key


def test_acceptance_evidence_records_input_expected_observed_separately() -> None:
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E00-WP10-T02-ST01"
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True
    assert evidence["three_collections_untouched"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    unsupported = evidence["unsupported_platforms_or_permissions"]
    assert unsupported["live_github_api"] == "unsupported_offline_only"
    assert all(p.startswith("write:") for p in unsupported["planner_write_permissions"])
    assert "admin:org" in unsupported["privileged_org_scopes"]

    case_map = {case["case_id"]: case for case in fixture["cases"]}
    records = {rec["case_id"]: rec for rec in evidence["case_records"]}
    assert set(records) == set(case_map)

    for case_id, record in records.items():
        assert record["classification"] in {"positive", "negative", "boundary"}
        assert isinstance(record["input_preconditions"], dict) and record["input_preconditions"]
        assert record["expected_outcome"] == case_map[case_id]["expected"]
        observed = record["observed_outcome"]
        assert observed["live_pass"] is False
        assert observed["telemetry_present"] is False
        assert observed["credentials_present"] is False
        for key, val in record["expected_outcome"].items():
            assert observed[key] == val, f"{case_id}.{key}"


# ------------------------------------------------------------------ core T02 behaviors


def test_second_plan_is_empty_after_create_and_update_convergence() -> None:
    fixture = _load_fixture()

    # Create -> apply -> second plan empty
    pv02 = _case_by_id(fixture, "pv-02-second-plan-empty")
    github, planner, applier, observed = _run_case_setup(pv02)
    first = planner.plan(pv02["desired"], observed, "item-planner")
    assert len(first) == pv02["expected"]["first_plan_actions"]
    assert github.writes == []
    receipts = _approved_apply(applier, first)
    assert [r.outcome for r in receipts] == ["ok"]
    second = applier.reconcile(pv02["desired"], "item-planner")
    assert len(second) == pv02["expected"]["second_plan_actions"] == 0

    # Pre-populated drift -> update -> apply -> second plan empty
    update_scenario = fixture["acceptance_evidence"]["boundary_scenarios"]["update_then_converge"]
    github2, planner2, applier2, observed2 = _run_case_setup(
        {"failures": {}},
        initial_observed=update_scenario["input"]["initial_observed"],
    )
    desired2 = update_scenario["input"]["desired"]
    plan2 = planner2.plan(desired2, observed2, "item-planner")
    assert [a.kind for a in plan2] == update_scenario["expected"]["first_plan_kinds"]
    assert len(github2.writes) == update_scenario["expected"]["writes_during_plan"] == 0
    _approved_apply(applier2, plan2)
    assert len(github2.writes) == update_scenario["expected"]["writes_after_apply"] == 1
    assert len(applier2.reconcile(desired2, "item-planner")) == update_scenario["expected"]["second_plan_actions"] == 0

    # Pre-populated converged -> initial plan already empty
    converged_scenario = fixture["acceptance_evidence"]["boundary_scenarios"]["already_converged_initial_plan_empty"]
    github3, planner3, _applier3, observed3 = _run_case_setup(
        {"failures": {}},
        initial_observed=converged_scenario["input"]["initial_observed"],
    )
    plan3 = planner3.plan(converged_scenario["input"]["desired"], observed3, "item-planner")
    assert len(plan3) == converged_scenario["expected"]["first_plan_actions"] == 0
    assert len(github3.writes) == converged_scenario["expected"]["writes_during_plan"] == 0


def test_403_never_retries_and_writes_zero() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "pv-04-403-no-blind-repeat")
    github, planner, applier, observed = _run_case_setup(case)
    plan = planner.plan(case["desired"], observed, "item-planner")
    receipts = _approved_apply(applier, plan)
    assert len(receipts) == 1
    assert receipts[0].outcome == case["expected"]["outcome"] == "failed"
    assert receipts[0].reason == "forbidden"
    assert receipts[0].attempt_count == case["expected"]["attempt_count"] == 1
    assert len(github.writes) == case["expected"]["writes"] == 0
    assert github.attempts_by_target[case["desired"][0]["target"]] == 1


def test_rate_limit_bounded_retry_success_and_exhaustion() -> None:
    fixture = _load_fixture()

    # Bounded retry recovers on attempt 3 with single write
    pv05 = _case_by_id(fixture, "pv-05-rate-limit-bounded-retries")
    github_ok, planner_ok, applier_ok, observed_ok = _run_case_setup(pv05)
    plan_ok = planner_ok.plan(pv05["desired"], observed_ok, "item-planner")
    receipts_ok = _approved_apply(applier_ok, plan_ok)
    assert receipts_ok[0].outcome == pv05["expected"]["outcome"] == "ok"
    assert receipts_ok[0].attempt_count == pv05["expected"]["attempt_count"] == t01.MAX_ATTEMPTS
    assert len(github_ok.writes) == pv05["expected"]["writes"] == 1
    assert len(applier_ok.reconcile(pv05["desired"], "item-planner")) == 0

    # Exhausted rate limit stops at MAX_ATTEMPTS with zero writes and pending reconcile
    pv09 = _case_by_id(fixture, "pv-09-rate-limit-exhausted-no-blind-repeat")
    github_bad, planner_bad, applier_bad, observed_bad = _run_case_setup(pv09)
    plan_bad = planner_bad.plan(pv09["desired"], observed_bad, "item-planner")
    receipts_bad = _approved_apply(applier_bad, plan_bad)
    assert receipts_bad[0].outcome == pv09["expected"]["outcome"] == "failed"
    assert receipts_bad[0].reason == pv09["expected"]["reason"] == "rate_limited"
    assert receipts_bad[0].attempt_count == pv09["expected"]["attempt_count"] == t01.MAX_ATTEMPTS
    assert len(github_bad.writes) == pv09["expected"]["writes"] == 0
    assert github_bad.attempts_by_target[pv09["desired"][0]["target"]] == t01.MAX_ATTEMPTS
    reconcile_bad = applier_bad.reconcile(pv09["desired"], "item-planner")
    assert len(reconcile_bad) == pv09["expected"]["reconcile_plan_actions"] == 1


def test_lost_response_retries_idempotently_and_bounds_exhaustion() -> None:
    fixture = _load_fixture()

    # Lost twice before write lands -> succeeds on attempt 3 with 1 write
    pv06 = _case_by_id(fixture, "pv-06-lost-response-no-duplicate-write")
    github_ok, planner_ok, applier_ok, observed_ok = _run_case_setup(pv06)
    plan_ok = planner_ok.plan(pv06["desired"], observed_ok, "item-planner")
    receipts_ok = _approved_apply(applier_ok, plan_ok)
    assert receipts_ok[0].outcome == pv06["expected"]["outcome"] == "ok"
    assert receipts_ok[0].attempt_count == pv06["expected"]["attempt_count"] == t01.MAX_ATTEMPTS
    assert len(github_ok.writes) == pv06["expected"]["writes"] == 1
    assert github_ok.writes.count(receipts_ok[0].action_id) == 1

    # Write lands on attempt 1 before response is lost -> retry does not duplicate write
    idem = fixture["acceptance_evidence"]["boundary_scenarios"]["post_write_lost_response_idempotent"]
    github_idem, planner_idem, applier_idem, observed_idem = _run_case_setup(
        {"failures": {idem["input"]["desired"][0]["target"]: idem["input"]["failure_mode"]}},
        initial_observed=idem["input"]["initial_observed"],
    )
    plan_idem = planner_idem.plan(idem["input"]["desired"], observed_idem, "item-planner")
    receipts_idem = _approved_apply(applier_idem, plan_idem)
    assert receipts_idem[0].outcome == idem["expected"]["outcome"] == "ok"
    assert receipts_idem[0].attempt_count == idem["expected"]["attempt_count"] == 2
    assert len(github_idem.writes) == idem["expected"]["writes"] == 1
    assert len(set(github_idem.writes)) == idem["expected"]["unique_action_ids_written"] == 1
    assert len(applier_idem.reconcile(idem["input"]["desired"], "item-planner")) == 0

    # Lost response exhausted across all attempts -> fails cleanly at MAX_ATTEMPTS with 0 writes
    pv10 = _case_by_id(fixture, "pv-10-lost-response-exhausted-bounded")
    github_bad, planner_bad, applier_bad, observed_bad = _run_case_setup(pv10)
    plan_bad = planner_bad.plan(pv10["desired"], observed_bad, "item-planner")
    receipts_bad = _approved_apply(applier_bad, plan_bad)
    assert receipts_bad[0].outcome == pv10["expected"]["outcome"] == "failed"
    assert receipts_bad[0].reason == pv10["expected"]["reason"] == "lost_response"
    assert receipts_bad[0].attempt_count == pv10["expected"]["attempt_count"] == t01.MAX_ATTEMPTS
    assert len(github_bad.writes) == pv10["expected"]["writes"] == 0
    assert github_bad.attempts_by_target[pv10["desired"][0]["target"]] == t01.MAX_ATTEMPTS
    assert len(applier_bad.reconcile(pv10["desired"], "item-planner")) == pv10["expected"]["reconcile_plan_actions"]


def test_owner_review_partial_reconcile_and_unsupported_permissions() -> None:
    fixture = _load_fixture()

    # Owner-only exact hash review
    pv03 = _case_by_id(fixture, "pv-03-owner-only-exact-review")
    github3, planner3, applier3, observed3 = _run_case_setup(pv03)
    plan3 = planner3.plan(pv03["desired"], observed3, "item-planner")
    for reviewer, approved_hash in (
        ("central_writer", applier3.plan_hash(plan3)),
        ("owner", "wrong-hash"),
    ):
        refused = False
        try:
            applier3.apply(plan3, reviewer=reviewer, approved_hash=approved_hash)
        except t01.ProvisioningError as exc:
            assert str(exc) == "plan_not_approved"
            refused = True
        assert refused is True
    assert github3.writes == []
    assert all(r.outcome == "ok" for r in _approved_apply(applier3, plan3))

    # Partial response reconciliation keeps receipts immutable
    pv07 = _case_by_id(fixture, "pv-07-partial-response-reconciliation")
    _github7, planner7, applier7, observed7 = _run_case_setup(pv07)
    plan7 = planner7.plan(pv07["desired"], observed7, "item-planner")
    receipts7 = _approved_apply(applier7, plan7)
    snapshot = tuple(receipts7)
    reconcile7 = applier7.reconcile(pv07["desired"], "item-planner")
    assert [a.target for a in reconcile7] == pv07["expected"]["reconcile_targets"]
    assert receipts7 == snapshot

    # Unsupported permissions and live_github_api scope refused without writes
    pv11 = _case_by_id(fixture, "pv-11-unsupported-permissions-and-live-refused")
    github11, planner11, applier11, observed11 = _run_case_setup(pv11)
    planner_problems = applier11.preflight(pv11["planner_permissions"], ["write:project"], ["write:project"])
    apply_problems = applier11.preflight([], pv11["apply_permissions"], pv11["required_apply_permissions"])
    assert ("planner_must_not_hold_write_permissions" in planner_problems) is pv11["expected"]["planner_refused"]
    assert any(p.startswith("apply_actor_missing_permissions:") for p in apply_problems) is pv11["expected"]["apply_refused"]
    unsupported_scopes = set(pv11["unsupported_scopes"]) - ALLOWED_APPLY_SCOPES
    assert (unsupported_scopes == set(pv11["unsupported_scopes"])) is pv11["expected"]["unsupported_scopes_refused"]
    planner11.plan(pv11["desired"], observed11, "item-planner")
    assert len(github11.writes) == pv11["expected"]["writes"] == 0


def test_parent_doc_and_t01_contract_alignment() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert "three-collections.md" in doc
    for phrase in ("Second plan is empty", "403", "rate limit", "lost response", "owner-only", "immutable"):
        assert phrase in doc
    assert t01.MAX_ATTEMPTS == 3
    assert len(t01.BACKOFF_SECONDS) == t01.MAX_ATTEMPTS
