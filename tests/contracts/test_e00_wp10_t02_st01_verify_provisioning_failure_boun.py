"""Offline negative and boundary contract replay tests for UAD-E00-WP10-T02-ST01 (#202).

Replays every negative and boundary case as well as the acceptance-evidence
boundary scenarios in ``tests/fixtures/planning/e00/provisioning.json`` against
the real provisioning contract module
(``docs/planning/e00/test_e00_provisioning.py``), the parent T02 contract suite
(``tests/contracts/test_e00_wp10_t02_provisioning.py``), and
``docs/planning/e00/provisioning.md``.

Verifies:
- Unique ``sys.modules`` registration (``uad_e00_wp10_t02_st01_*``) prior to
  ``exec_module`` and absence of ``tests/contracts/__init__.py``.
- Separate recording and parity of ``input`` / ``input_preconditions``,
  ``expected`` / ``expected_outcome``, and replayed ``observed`` /
  ``observed_outcome`` blocks.
- Explicit non-live synthetic posture (``synthetic_only=True``,
  ``live_pass=False``, zero credentials, zero device/user telemetry, and
  explicit identification of unsupported platforms and permissions).
- Second plan is empty after convergence (both after create and after update,
  as well as when already converged).
- 403 forbidden fails on attempt 1 with zero writes and never repeats blindly.
- Rate limits and lost responses retry within bounded ``MAX_ATTEMPTS`` without
  duplicate writes, and stop cleanly at ``MAX_ATTEMPTS`` on exhaustion.
- Partial-response reconciliation targets only unapplied actions while keeping
  receipts immutable, and permission preflight rejects writer planners,
  under-privileged appliers, and unsupported scopes.

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any, Iterator
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "provisioning.json"
PROVISIONING_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "provisioning.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PROVISIONING_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_provisioning.py"
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e00_wp10_t02_provisioning.py"

PROVISIONING_MOD_KEY = "uad_e00_wp10_t02_st01_provisioning"
PARENT_CONTRACT_MOD_KEY = "uad_e00_wp10_t02_st01_parent_contract"


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module under a unique uad_e00_wp10_t02_st01_* key before exec_module."""
    assert module_key.startswith("uad_e00_wp10_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PROVISIONING_MOD = _load_module(PROVISIONING_MOD_KEY, PROVISIONING_MODULE_PATH)
PARENT_CONTRACT_MOD = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)
T01_CONTRACT_MOD = PARENT_CONTRACT_MOD.t01

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
CASE_RECORDS_BY_ID: dict[str, dict[str, Any]] = {
    rec["case_id"]: rec for rec in FIXTURE["acceptance_evidence"]["case_records"]
}

NEGATIVE_AND_BOUNDARY_CASE_IDS: tuple[str, ...] = tuple(
    rec["case_id"]
    for rec in FIXTURE["acceptance_evidence"]["case_records"]
    if rec["classification"] in ("negative", "boundary")
)
BOUNDARY_SCENARIO_IDS: tuple[str, ...] = tuple(
    FIXTURE["acceptance_evidence"]["boundary_scenarios"].keys()
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)
TELEMETRY_KEY_MARKERS: tuple[str, ...] = (
    "serial_number",
    "mac_address",
    "hostname",
    "ip_address",
    "user_email",
    "device_uuid",
)


def _walk_keys(node: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            keys.extend(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.extend(_walk_keys(item))
    return keys


@contextlib.contextmanager
def _offline_guard() -> Iterator[None]:
    """Fail immediately if any code attempts network or subprocess execution."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        yield


def _new_harness(
    failures: dict[str, str] | None = None,
    initial_observed: dict[str, dict[str, Any]] | None = None,
) -> tuple[Any, Any, Any, dict[str, dict[str, Any]]]:
    observed = copy.deepcopy(initial_observed or {})
    github = PARENT_CONTRACT_MOD._ExtendedMockGitHub(
        state=copy.deepcopy(observed),
        failures=dict(failures or {}),
    )
    planner = T01_CONTRACT_MOD.ProvisioningPlanner(github)
    applier = T01_CONTRACT_MOD.ProvisioningApplier(github)
    return github, planner, applier, observed


def _replay_case_offline(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one negative/boundary case offline and return separate observed metrics."""
    case_id = case["case_id"]
    desired = copy.deepcopy(case["desired"])
    failures = dict(case.get("failures", {}))
    live_pass = bool(FIXTURE["live_operations"]) and bool(
        FIXTURE["acceptance_evidence"]["live_pass"]
    )

    with _offline_guard():
        github, planner, applier, observed = _new_harness(
            failures=failures,
            initial_observed=case.get("observed", {}),
        )

        if case_id == "pv-03-owner-only-exact-review":
            plan = planner.plan(desired, observed, "item-planner")
            non_owner_refused = False
            try:
                applier.apply(
                    plan,
                    reviewer="central_writer",
                    approved_hash=applier.plan_hash(plan),
                )
            except T01_CONTRACT_MOD.ProvisioningError as exc:
                assert str(exc) == "plan_not_approved"
                non_owner_refused = True

            wrong_hash_refused = False
            try:
                applier.apply(plan, reviewer="owner", approved_hash="wrong-hash")
            except T01_CONTRACT_MOD.ProvisioningError as exc:
                assert str(exc) == "plan_not_approved"
                wrong_hash_refused = True

            assert github.writes == []
            receipts = applier.apply(
                plan,
                reviewer="owner",
                approved_hash=applier.plan_hash(plan),
            )
            second_plan = applier.reconcile(desired, "item-planner")
            assert len(second_plan) == 0
            return {
                "non_owner_refused": non_owner_refused,
                "wrong_hash_refused": wrong_hash_refused,
                "owner_approved_ok": all(r.outcome == "ok" for r in receipts),
                "live_pass": live_pass,
            }

        if case_id in (
            "pv-04-403-no-blind-repeat",
            "pv-05-rate-limit-bounded-retries",
            "pv-06-lost-response-no-duplicate-write",
            "pv-09-rate-limit-exhausted-no-blind-repeat",
            "pv-10-lost-response-exhausted-bounded",
        ):
            plan = planner.plan(desired, observed, "item-planner")
            assert github.writes == []
            receipts = applier.apply(
                plan,
                reviewer="owner",
                approved_hash=applier.plan_hash(plan),
            )
            assert len(receipts) == 1
            receipt = receipts[0]
            reconcile_plan = applier.reconcile(desired, "item-planner")
            observed_out: dict[str, Any] = {
                "outcome": receipt.outcome,
                "attempt_count": receipt.attempt_count,
                "writes": len(github.writes),
                "live_pass": live_pass,
                "reconcile_plan_actions": len(reconcile_plan),
            }
            if receipt.reason is not None:
                observed_out["reason"] = receipt.reason
            return observed_out

        if case_id == "pv-07-partial-response-reconciliation":
            plan = planner.plan(desired, observed, "item-planner")
            assert github.writes == []
            receipts = applier.apply(
                plan,
                reviewer="owner",
                approved_hash=applier.plan_hash(plan),
            )
            before_snapshot = tuple(receipts)
            writes_before_reconcile = len(github.writes)
            reconcile_plan = applier.reconcile(desired, "item-planner")
            assert len(github.writes) == writes_before_reconcile
            return {
                "applied": sum(1 for r in receipts if r.outcome == "ok"),
                "failed": sum(1 for r in receipts if r.outcome == "failed"),
                "reconcile_plan_actions": len(reconcile_plan),
                "reconcile_targets": [a.target for a in reconcile_plan],
                "receipts_immutable": receipts == before_snapshot,
                "live_pass": live_pass,
            }

        if case_id == "pv-08-permission-preflight":
            planner_problems = applier.preflight(
                case["planner_permissions"],
                ["read:project"],
                ["read:project"],
            )
            apply_problems = applier.preflight(
                [],
                case["apply_permissions"],
                ["write:project"],
            )
            planner.plan(desired, observed, "item-planner")
            assert github.writes == []
            return {
                "planner_refused": (
                    "planner_must_not_hold_write_permissions" in planner_problems
                ),
                "apply_refused": any(
                    p.startswith("apply_actor_missing_permissions:")
                    for p in apply_problems
                ),
                "live_pass": live_pass,
            }

        if case_id == "pv-11-unsupported-permissions-and-live-refused":
            planner_problems = applier.preflight(
                case["planner_permissions"],
                ["write:project"],
                ["write:project"],
            )
            apply_problems = applier.preflight(
                [],
                case["apply_permissions"],
                case["required_apply_permissions"],
            )
            unsupported_scopes = (
                set(case["unsupported_scopes"]) - PARENT_CONTRACT_MOD.ALLOWED_APPLY_SCOPES
            )
            planner.plan(desired, observed, "item-planner")
            return {
                "planner_refused": (
                    "planner_must_not_hold_write_permissions" in planner_problems
                ),
                "apply_refused": any(
                    p.startswith("apply_actor_missing_permissions:")
                    for p in apply_problems
                ),
                "unsupported_scopes_refused": (
                    unsupported_scopes == set(case["unsupported_scopes"])
                ),
                "live_pass": live_pass,
                "writes": len(github.writes),
            }

    raise AssertionError(f"Unhandled case_id in offline replay: {case_id}")


def _replay_boundary_scenario_offline(scenario: dict[str, Any]) -> dict[str, Any]:
    """Replay one acceptance_evidence.boundary_scenarios entry offline."""
    inp = scenario["input"]
    desired = copy.deepcopy(inp["desired"])
    initial_observed = copy.deepcopy(inp["initial_observed"])
    failure_mode = inp.get("failure_mode")
    failures = {desired[0]["target"]: failure_mode} if failure_mode else {}
    live_pass = bool(FIXTURE["live_operations"]) and bool(
        FIXTURE["acceptance_evidence"]["live_pass"]
    )

    with _offline_guard():
        github, planner, applier, observed = _new_harness(
            failures=failures,
            initial_observed=initial_observed,
        )
        first_plan = planner.plan(desired, observed, "item-planner")
        writes_during_plan = len(github.writes)
        assert writes_during_plan == 0

        if not first_plan:
            return {
                "first_plan_actions": 0,
                "writes_during_plan": writes_during_plan,
                "live_pass": live_pass,
            }

        receipts = applier.apply(
            first_plan,
            reviewer="owner",
            approved_hash=applier.plan_hash(first_plan),
        )
        second_plan = applier.reconcile(desired, "item-planner")

        if failure_mode:
            assert len(receipts) == 1
            return {
                "outcome": receipts[0].outcome,
                "attempt_count": receipts[0].attempt_count,
                "writes": len(github.writes),
                "unique_action_ids_written": len(set(github.writes)),
                "second_plan_actions": len(second_plan),
                "live_pass": live_pass,
            }

        return {
            "first_plan_kinds": [a.kind for a in first_plan],
            "writes_during_plan": writes_during_plan,
            "writes_after_apply": len(github.writes),
            "second_plan_actions": len(second_plan),
            "live_pass": live_pass,
        }


# ------------------------------------------------------------------ module & fixture boundaries


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Loaded modules use unique uad_e00_wp10_t02_st01_* keys and no __init__.py."""
    assert PROVISIONING_MOD_KEY in sys.modules
    assert PARENT_CONTRACT_MOD_KEY in sys.modules
    assert sys.modules[PROVISIONING_MOD_KEY] is PROVISIONING_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT_MOD
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for attr in (
        "MAX_ATTEMPTS",
        "BACKOFF_SECONDS",
        "ProvisioningError",
        "ForbiddenError",
        "RateLimitedError",
        "MockGitHub",
        "ProvisioningPlanner",
        "ProvisioningApplier",
    ):
        assert hasattr(PROVISIONING_MOD, attr), f"missing attribute {attr}"
    assert hasattr(PARENT_CONTRACT_MOD, "_ExtendedMockGitHub")
    assert hasattr(PARENT_CONTRACT_MOD, "ALLOWED_APPLY_SCOPES")


def test_fixture_synthetic_bounds_non_live_and_no_secrets_or_telemetry() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, zero secrets/telemetry."""
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E00-WP10-T02"
    assert FIXTURE["issue"] == 169
    assert FIXTURE["subtask"] == {"id": "UAD-E00-WP10-T02-ST01", "issue": 202}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["live_operations"] is False

    evidence = FIXTURE["acceptance_evidence"]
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
    assert set(unsupported["planner_write_permissions"]) == {
        "write:project",
        "write:issue",
        "write:label",
    }
    assert set(unsupported["privileged_org_scopes"]) == {
        "admin:org",
        "delete:repo",
        "repo:admin",
    }
    assert "not a live GitHub API pass" in unsupported["runtime_note"]

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw, re.IGNORECASE
    )

    lowered_keys = {k.lower() for k in _walk_keys(FIXTURE)}
    for marker in TELEMETRY_KEY_MARKERS:
        assert marker not in lowered_keys, marker


def test_separate_input_expected_and_observed_records_for_all_cases() -> None:
    """Every case and boundary scenario separates input, expected, and observed."""
    assert len(CASES) == len(CASES_BY_ID) == 11
    assert set(CASES_BY_ID) == set(CASE_RECORDS_BY_ID)
    assert len(NEGATIVE_AND_BOUNDARY_CASE_IDS) == 9
    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == {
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

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = CASES_BY_ID[case_id]
        record = CASE_RECORDS_BY_ID[case_id]
        assert record["classification"] in ("negative", "boundary"), case_id
        assert isinstance(record["input_preconditions"], dict) and record["input_preconditions"]
        assert record["expected_outcome"] is not record["observed_outcome"], case_id
        assert record["expected_outcome"] == case["expected"], case_id
        obs = record["observed_outcome"]
        assert obs["live_pass"] is False, case_id
        assert obs["telemetry_present"] is False, case_id
        assert obs["credentials_present"] is False, case_id
        for key, value in record["expected_outcome"].items():
            assert obs[key] == value, f"{case_id}.{key}"


# ------------------------------------------------------------------ parametrized replays


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_matches_expected_and_observed(
    case_id: str,
) -> None:
    """Replay each negative/boundary case offline and verify expected & observed separately."""
    case = CASES_BY_ID[case_id]
    record = CASE_RECORDS_BY_ID[case_id]
    expected = record["expected_outcome"]
    recorded_observed = record["observed_outcome"]

    replayed_observed = _replay_case_offline(case)
    assert replayed_observed["live_pass"] is False, case_id

    for key, exp_val in expected.items():
        assert replayed_observed[key] == exp_val, f"{case_id}: expected {key}"
        assert replayed_observed[key] == recorded_observed[key], f"{case_id}: observed {key}"

    if "reason" in recorded_observed:
        assert replayed_observed["reason"] == recorded_observed["reason"], case_id


@pytest.mark.parametrize("scenario_id", BOUNDARY_SCENARIO_IDS)
def test_replay_acceptance_boundary_scenarios_matches_expected_and_observed(
    scenario_id: str,
) -> None:
    """Replay every boundary scenario offline and verify input/expected/observed parity."""
    scenario = FIXTURE["acceptance_evidence"]["boundary_scenarios"][scenario_id]
    assert isinstance(scenario["input"], dict) and scenario["input"]
    assert scenario["expected"] is not scenario["observed"]

    replayed = _replay_boundary_scenario_offline(scenario)
    assert replayed["live_pass"] is False

    for key, exp_val in scenario["expected"].items():
        assert replayed[key] == exp_val, f"{scenario_id}: expected {key}"
        assert replayed[key] == scenario["observed"][key], f"{scenario_id}: observed {key}"
    assert replayed["live_pass"] is scenario["observed"]["live_pass"] is False


# ------------------------------------------------------------------ explicit invariant checks


def test_403_rate_limit_and_lost_response_never_repeat_writes_blindly() -> None:
    """403 fails on attempt 1; rate-limit and lost-response bound retries without duplicate writes."""
    # 403 permanent failure: 1 attempt, 0 writes
    pv04 = CASES_BY_ID["pv-04-403-no-blind-repeat"]
    gh04, pl04, ap04, obs04 = _new_harness(failures=pv04["failures"])
    r04 = ap04.apply(
        pl04.plan(pv04["desired"], obs04, "item-planner"),
        reviewer="owner",
        approved_hash=ap04.plan_hash(pl04.plan(pv04["desired"], obs04, "item-planner")),
    )
    assert len(r04) == 1
    assert r04[0].outcome == "failed"
    assert r04[0].reason == "forbidden"
    assert r04[0].attempt_count == 1
    assert gh04.writes == []
    assert gh04.attempts_by_target["issue-1"] == 1

    # Rate limit exhausted: stops at MAX_ATTEMPTS with 0 writes and 1 reconcile action
    pv09 = CASES_BY_ID["pv-09-rate-limit-exhausted-no-blind-repeat"]
    gh09, pl09, ap09, obs09 = _new_harness(failures=pv09["failures"])
    plan09 = pl09.plan(pv09["desired"], obs09, "item-planner")
    r09 = ap09.apply(plan09, reviewer="owner", approved_hash=ap09.plan_hash(plan09))
    assert r09[0].outcome == "failed"
    assert r09[0].reason == "rate_limited"
    assert r09[0].attempt_count == PROVISIONING_MOD.MAX_ATTEMPTS == 3
    assert gh09.writes == []
    assert gh09.attempts_by_target["risk:high"] == 3
    assert len(ap09.reconcile(pv09["desired"], "item-planner")) == 1

    # Lost response exhausted: stops at MAX_ATTEMPTS with 0 writes and 1 reconcile action
    pv10 = CASES_BY_ID["pv-10-lost-response-exhausted-bounded"]
    gh10, pl10, ap10, obs10 = _new_harness(failures=pv10["failures"])
    plan10 = pl10.plan(pv10["desired"], obs10, "item-planner")
    r10 = ap10.apply(plan10, reviewer="owner", approved_hash=ap10.plan_hash(plan10))
    assert r10[0].outcome == "failed"
    assert r10[0].reason == "lost_response"
    assert r10[0].attempt_count == PROVISIONING_MOD.MAX_ATTEMPTS == 3
    assert gh10.writes == []
    assert gh10.attempts_by_target["source:synthetic-audit"] == 3
    assert len(ap10.reconcile(pv10["desired"], "item-planner")) == 1


def test_second_plan_empty_and_repeated_reconcile_idempotent() -> None:
    """After convergence, reconcile produces an empty plan and zero writes across repeats."""
    pv05 = CASES_BY_ID["pv-05-rate-limit-bounded-retries"]
    gh, pl, ap, obs = _new_harness(failures=pv05["failures"])
    plan = pl.plan(pv05["desired"], obs, "item-planner")
    assert len(plan) == 1
    assert gh.writes == []

    receipts = ap.apply(plan, reviewer="owner", approved_hash=ap.plan_hash(plan))
    assert len(receipts) == 1 and receipts[0].outcome == "ok"
    assert len(gh.writes) == 1

    for _ in range(3):
        assert ap.reconcile(pv05["desired"], "item-planner") == ()
        assert len(gh.writes) == 1


def test_unsupported_platforms_permissions_and_doc_alignment() -> None:
    """Unsupported scopes and permissions fail preflight; docs match contract rules."""
    pv11 = CASES_BY_ID["pv-11-unsupported-permissions-and-live-refused"]
    gh11, pl11, ap11, obs11 = _new_harness()
    assert "planner_must_not_hold_write_permissions" in ap11.preflight(
        pv11["planner_permissions"], ["write:project"], ["write:project"]
    )
    assert any(
        p.startswith("apply_actor_missing_permissions:")
        for p in ap11.preflight([], pv11["apply_permissions"], pv11["required_apply_permissions"])
    )
    assert set(pv11["unsupported_scopes"]).isdisjoint(PARENT_CONTRACT_MOD.ALLOWED_APPLY_SCOPES)
    pl11.plan(pv11["desired"], obs11, "item-planner")
    assert gh11.writes == []

    # Determinism across repeated replay of all negative/boundary cases
    first_run = [_replay_case_offline(CASES_BY_ID[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second_run = [_replay_case_offline(CASES_BY_ID[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first_run == second_run

    prov_doc = PROVISIONING_DOC_PATH.read_text(encoding="utf-8")
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in prov_doc
        assert schema_name in tc_doc
    for phrase in (
        "Second plan is empty",
        "403",
        "rate limit",
        "lost response",
        "owner-only",
        "immutable",
    ):
        assert phrase in prov_doc, phrase
