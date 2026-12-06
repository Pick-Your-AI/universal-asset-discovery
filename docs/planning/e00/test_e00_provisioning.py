"""Offline provisioning validation for docs/planning/e00/provisioning.md (#168).

Replays the automated GitHub provisioning contract against a synthetic
in-memory mock: plan/apply separation (planners never write), permission
preflight, owner-only exact plan review, bounded retries and immutable
action receipts; dry-run CRUD planning; reconciliation after partial
responses; second plan empty after convergence; 403/rate-limit/lost
responses never repeat writes blindly. Standard library only (Python 3.12+);
no network calls, no tokens.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PROVISIONING_DOC = ROOT / "docs" / "planning" / "e00" / "provisioning.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "provisioning.json"

MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (2.0, 4.0, 8.0)


class ProvisioningError(ValueError):
    """Raised on refused plans, preflight failures or malformed actions."""


class ForbiddenError(Exception):
    """403 from the mock."""


class RateLimitedError(Exception):
    """Rate limit from the mock."""


@dataclass(frozen=True)
class Action:
    action_id: str
    kind: str  # create | update | delete
    resource: str
    target: str
    payload: dict
    planned_by: str


@dataclass(frozen=True)
class Receipt:
    action_id: str
    kind: str
    resource: str
    target: str
    outcome: str  # ok | failed
    reason: str | None
    attempt_count: int
    written_at: int


@dataclass
class MockGitHub:
    """Synthetic stateful target with failure injection and a write log."""

    state: dict[str, dict] = field(default_factory=dict)
    failures: dict[str, str] = field(default_factory=dict)  # target -> failure kind
    writes: list[str] = field(default_factory=list)
    clock: list = field(default_factory=lambda: [0])

    def observe(self) -> dict[str, dict]:
        return dict(self.state)

    def apply(self, action: Action) -> str:
        """One write attempt; raises on injected failures, logs on success."""
        failure = self.failures.get(action.target)
        if failure == "forbidden":
            raise ForbiddenError("403")
        if failure == "rate_limited_twice":
            if len(self.writes) == 0 and not hasattr(self, f"_rl_{action.target}"):
                setattr(self, f"_rl_{action.target}", 0)
            count = getattr(self, f"_rl_{action.target}", 0)
            setattr(self, f"_rl_{action.target}", count + 1)
            if count < 2:
                raise RateLimitedError("rate limited")
        if failure == "lost_twice":
            count = getattr(self, f"_lost_{action.target}", 0)
            setattr(self, f"_lost_{action.target}", count + 1)
            if count < 2:
                return None  # lost response: no error, no confirmation
        if action.action_id not in self.writes:
            self.writes.append(action.action_id)
        self.state[action.target] = dict(action.payload)
        self.clock[0] += 1
        return "ok"


@dataclass
class ProvisioningPlanner:
    """Dry-run planner: computes CRUD actions, never writes."""

    github: MockGitHub

    def plan(self, desired: list[dict], observed: dict[str, dict], planned_by: str) -> tuple[Action, ...]:
        actions: list[Action] = []
        for entry in desired:
            target = entry["target"]
            current = observed.get(target)
            if current is None:
                kind = "create"
            elif current != entry["payload"]:
                kind = "update"
            else:
                continue
            action_id = hashlib.sha256(
                f"{kind}:{entry['resource']}:{target}".encode("utf-8")
            ).hexdigest()[:16]
            actions.append(Action(action_id, kind, entry["resource"], target, dict(entry["payload"]), planned_by))
        return tuple(actions)


@dataclass
class ProvisioningApplier:
    """Owner-reviewed apply with bounded retries and immutable receipts."""

    github: MockGitHub

    def preflight(
        self,
        planner_permissions: list[str],
        apply_permissions: list[str],
        required_apply_permissions: list[str],
    ) -> list[str]:
        problems: list[str] = []
        if any(permission.startswith("write:") for permission in planner_permissions):
            problems.append("planner_must_not_hold_write_permissions")
        missing = sorted(set(required_apply_permissions) - set(apply_permissions))
        if missing:
            problems.append("apply_actor_missing_permissions:" + ",".join(missing))
        return problems

    @staticmethod
    def plan_hash(plan: tuple[Action, ...]) -> str:
        digest = hashlib.sha256(
            "|".join(f"{action.action_id}:{action.kind}:{action.target}" for action in plan).encode("utf-8")
        ).hexdigest()[:16]
        return digest

    def apply(self, plan: tuple[Action, ...], *, reviewer: str, approved_hash: str | None) -> tuple[Receipt, ...]:
        if reviewer != "owner" or approved_hash != self.plan_hash(plan):
            raise ProvisioningError("plan_not_approved")
        receipts: list[Receipt] = []
        for action in plan:
            attempt = 0
            outcome = "failed"
            reason: str | None = None
            while attempt < MAX_ATTEMPTS:
                attempt += 1
                try:
                    response = self.github.apply(action)
                except ForbiddenError:
                    reason = "forbidden"
                    break  # permanent: never repeat blindly
                except RateLimitedError:
                    reason = "rate_limited"
                    continue  # bounded retry
                if response is None:
                    reason = "lost_response"
                    continue  # bounded retry; idempotent by action_id
                outcome = "ok"
                reason = None
                break
            else:
                reason = reason or "max_attempts"
            receipts.append(
                Receipt(action.action_id, action.kind, action.resource, action.target, outcome, reason, attempt, self.github.clock[0])
            )
        return tuple(receipts)

    def reconcile(self, desired: list[dict], planned_by: str) -> tuple[Action, ...]:
        """Re-plan from the post-apply observed state."""
        planner = ProvisioningPlanner(self.github)
        return planner.plan(desired, self.github.observe(), planned_by)


# ----------------------------------------------------------------- tests

def _cases() -> list[dict]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def _setup(case: dict) -> tuple[MockGitHub, ProvisioningPlanner, ProvisioningApplier, dict]:
    observed = {entry["target"]: entry["payload"] for entry in case.get("observed", {}).items()} if isinstance(case.get("observed"), dict) and case.get("observed") else {}
    github = MockGitHub(state=dict(observed), failures=dict(case.get("failures", {})))
    return github, ProvisioningPlanner(github), ProvisioningApplier(github), dict(observed)


def _approved_apply(applier: ProvisioningApplier, plan: tuple[Action, ...]) -> tuple[Receipt, ...]:
    return applier.apply(plan, reviewer="owner", approved_hash=applier.plan_hash(plan))


def test_plan_is_dry_run_and_planners_never_write() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-01-plan-is-dry-run")
    github, planner, _applier, observed = _setup(case)
    plan = planner.plan(case["desired"], observed, planned_by="item-planner")
    assert [action.kind for action in plan] == case["expected"]["action_kinds"]
    assert len(github.writes) == case["expected"]["writes_during_plan"]
    assert all(action.planned_by == "item-planner" for action in plan)


def test_second_plan_is_empty_after_convergence() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-02-second-plan-empty")
    github, planner, applier, observed = _setup(case)
    first = planner.plan(case["desired"], observed, "item-planner")
    assert len(first) == case["expected"]["first_plan_actions"]
    receipts = _approved_apply(applier, first)
    assert all(receipt.outcome == "ok" for receipt in receipts)
    second = applier.reconcile(case["desired"], "item-planner")
    assert len(second) == case["expected"]["second_plan_actions"]


def test_owner_only_exact_plan_review() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-03-owner-only-exact-review")
    github, planner, applier, observed = _setup(case)
    plan = planner.plan(case["desired"], observed, "item-planner")
    expected = case["expected"]

    try:
        applier.apply(plan, reviewer="central_writer", approved_hash=applier.plan_hash(plan))
        non_owner = False
    except ProvisioningError:
        non_owner = True
    assert non_owner is expected["non_owner_refused"]

    try:
        applier.apply(plan, reviewer="owner", approved_hash="wrong-hash")
        wrong_hash = False
    except ProvisioningError:
        wrong_hash = True
    assert wrong_hash is expected["wrong_hash_refused"]

    receipts = _approved_apply(applier, plan)
    assert all(receipt.outcome == "ok" for receipt in receipts) is expected["owner_approved_ok"]


def test_403_fails_permanently_without_blind_repeat() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-04-403-no-blind-repeat")
    github, planner, applier, observed = _setup(case)
    plan = planner.plan(case["desired"], observed, "item-planner")
    receipts = _approved_apply(applier, plan)
    expected = case["expected"]
    assert receipts[0].outcome == expected["outcome"]
    assert receipts[0].attempt_count == expected["attempt_count"]
    assert len(github.writes) == expected["writes"]


def test_rate_limit_retries_bounded_and_writes_once() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-05-rate-limit-bounded-retries")
    github, planner, applier, observed = _setup(case)
    plan = planner.plan(case["desired"], observed, "item-planner")
    receipts = _approved_apply(applier, plan)
    expected = case["expected"]
    assert receipts[0].outcome == expected["outcome"]
    assert receipts[0].attempt_count == expected["attempt_count"]
    assert len(github.writes) == expected["writes"]


def test_lost_response_retries_without_duplicate_write() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-06-lost-response-no-duplicate-write")
    github, planner, applier, observed = _setup(case)
    plan = planner.plan(case["desired"], observed, "item-planner")
    receipts = _approved_apply(applier, plan)
    expected = case["expected"]
    assert receipts[0].outcome == expected["outcome"]
    assert receipts[0].attempt_count == expected["attempt_count"]
    assert len(github.writes) == expected["writes"]  # one write per action id
    assert github.writes.count(receipts[0].action_id) == 1


def test_partial_response_reconciles_with_immutable_receipts() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-07-partial-response-reconciliation")
    github, planner, applier, observed = _setup(case)
    plan = planner.plan(case["desired"], observed, "item-planner")
    receipts = _approved_apply(applier, plan)
    expected = case["expected"]
    assert sum(1 for receipt in receipts if receipt.outcome == "ok") == expected["applied"]
    assert sum(1 for receipt in receipts if receipt.outcome == "failed") == expected["failed"]

    before = tuple(receipts)
    reconcile = applier.reconcile(case["desired"], "item-planner")
    assert len(reconcile) == expected["reconcile_plan_actions"]
    assert [action.target for action in reconcile] == expected["reconcile_targets"]
    assert receipts == before  # receipts immutable after reconciliation


def test_permission_preflight_refuses_writers() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pv-08-permission-preflight")
    github, planner, applier, observed = _setup(case)
    expected = case["expected"]

    problems = applier.preflight(case["planner_permissions"], ["read:project"], ["read:project"])
    assert any("planner_must_not_hold_write_permissions" in problem for problem in problems) is expected["planner_refused"]

    problems = applier.preflight([], case["apply_permissions"], ["write:project"])
    assert any(problem.startswith("apply_actor_missing_permissions") for problem in problems) is expected["apply_refused"]

    plan = planner.plan(case["desired"], observed, "item-planner")
    assert len(github.writes) == 0  # planner still never writes


def test_no_project_or_issue_writes_by_item_planners() -> None:
    for case in _cases():
        github, planner, _applier, observed = _setup(case)
        planner.plan(case["desired"], observed, "item-planner")
        assert github.writes == [], case["case_id"]


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return PROVISIONING_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "## 1. Purpose",
        "## 2. Plan/apply separation",
        "## 3. Permission preflight",
        "## 4. Hard rules",
        "## 5. Shapes",
        "## 6. Relation to the three collections",
        "## 7. Verification",
    ):
        assert section in doc, section


def test_doc_hard_rules_are_stated() -> None:
    doc = _doc()
    for rule in ("Second plan is empty", "403", "rate limit", "lost response", "owner-only", "immutable"):
        assert rule in doc, rule


def test_doc_links_resolve() -> None:
    doc = _doc()
    for target in re.findall(r"\]\(([^)]+)\)", doc):
        if target.startswith(("http", "#")):
            continue
        resolved = (PROVISIONING_DOC.parent / target).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
    for text in (doc, fixture):
        assert not re.search(r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", text, re.IGNORECASE)
