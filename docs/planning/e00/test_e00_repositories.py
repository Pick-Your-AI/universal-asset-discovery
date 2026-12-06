"""Offline repository bootstrap validation for docs/planning/e00/repositories.md (#152).

Replays the private-repo bootstrap contract against a synthetic in-memory
GitHub stand-in and verifies the hard rules: a second dry-run produces zero
operations (idempotent), name collision and public visibility block, an
existing matching repo is reused, mismatches stop the plan, and apply requires
separate owner approval. Standard library only (Python 3.12+); no network, no
tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

REPOSITORIES_DOC = ROOT / "docs" / "planning" / "e00" / "repositories.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "repositories.json"


class OwnerApprovalRequiredError(PermissionError):
    """Apply is a separate owner-approved operation."""


@dataclass(frozen=True)
class DesiredRepo:
    owner: str
    name: str
    template: str
    default_branch: str
    ruleset: str
    visibility: str = "private"


@dataclass(frozen=True)
class RepoPlan:
    decision: str  # create | reuse | block
    operations: tuple[str, ...] = ()
    reason: str = ""
    observed: dict = field(default_factory=dict)


class SyntheticRepoApi:
    """In-memory stand-in for the GitHub repository surface."""

    def __init__(self, repos: list[dict]) -> None:
        self.repos: dict[tuple[str, str], dict] = {
            (repo["owner"], repo["name"]): dict(repo) for repo in repos
        }
        self.op_log: list[str] = []

    def get_repo(self, owner: str, name: str) -> dict | None:
        self.op_log.append(f"get_repo:{owner}:{name}")
        # Search by name; the owner is compared by the planner, so a same-name
        # repository under another owner surfaces as a name collision.
        return next((repo for (r_owner, r_name), repo in self.repos.items() if r_name == name), None)

    def create_repo(self, desired: DesiredRepo) -> dict:
        self.op_log.append(f"create_repo:{desired.owner}:{desired.name}")
        repo = {
            "owner": desired.owner,
            "name": desired.name,
            "visibility": desired.visibility,
            "default_branch": desired.default_branch,
            "ruleset": desired.ruleset,
        }
        self.repos[(desired.owner, desired.name)] = repo
        return repo


def dry_run(desired: DesiredRepo, api: SyntheticRepoApi) -> RepoPlan:
    """Read-only comparison of desired vs observed; never creates."""
    observed = api.get_repo(desired.owner, desired.name)
    if observed is None:
        return RepoPlan(
            decision="create",
            operations=("create_repo", "set_default_branch", "apply_ruleset"),
        )
    if observed["owner"] != desired.owner:
        return RepoPlan(decision="block", reason="name_collision", observed=observed)
    if observed["visibility"] != "private":
        return RepoPlan(decision="block", reason="public_visibility", observed=observed)
    if observed["default_branch"] != desired.default_branch or observed["ruleset"] != desired.ruleset:
        return RepoPlan(decision="block", reason="settings_mismatch", observed=observed)
    return RepoPlan(decision="reuse", observed=observed)


def apply(plan: RepoPlan, desired: DesiredRepo, api: SyntheticRepoApi, *, approved: bool) -> None:
    """Separate owner-approved apply; reuse and block plans are no-ops."""
    if plan.decision == "create":
        if not approved:
            raise OwnerApprovalRequiredError("apply requires owner approval")
        api.create_repo(desired)
    elif plan.decision == "block":
        raise OwnerApprovalRequiredError(f"blocked plan cannot be applied: {plan.reason}")


# ------------------------------------------------------------- fixtures

def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _desired() -> DesiredRepo:
    return DesiredRepo(**_fixture()["desired"])


def _api(case: dict) -> SyntheticRepoApi:
    return SyntheticRepoApi(case["repos"])


# ----------------------------------------------------------------- tests

def test_each_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        api = _api(case)
        plan = dry_run(_desired(), api)
        assert plan.decision == case["expected_decision"], case["case_id"]
        if "expected_operations" in case:
            assert list(plan.operations) == case["expected_operations"], case["case_id"]
        if "expected_reason" in case:
            assert plan.reason == case["expected_reason"], case["case_id"]
        assert not any("create_repo" in entry for entry in api.op_log), case["case_id"]


def test_second_dry_run_produces_zero_operations() -> None:
    fixture = _fixture()
    api = _api(next(c for c in fixture["cases"] if c["case_id"] == "missing_repo_creates"))
    desired = _desired()

    first = dry_run(desired, api)
    assert first.decision == "create"
    apply(first, desired, api, approved=True)  # separate owner-approved apply

    second = dry_run(desired, api)
    assert second.decision == "reuse"
    assert second.operations == ()  # idempotent: zero operations


def test_name_collision_blocks() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "name_collision_blocks")
    plan = dry_run(_desired(), _api(case))
    assert plan.decision == "block"
    assert plan.reason == "name_collision"


def test_public_visibility_blocks() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "public_visibility_blocks")
    plan = dry_run(_desired(), _api(case))
    assert plan.decision == "block"
    assert plan.reason == "public_visibility"


def test_apply_requires_owner_approval() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "missing_repo_creates")
    api = _api(case)
    plan = dry_run(_desired(), api)
    try:
        apply(plan, _desired(), api, approved=False)
    except OwnerApprovalRequiredError:
        pass
    else:
        raise AssertionError("apply without owner approval must be refused")


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return REPOSITORIES_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in ("## 1. Purpose", "## 3. Decision table", "## 6. Verification"):
        assert section in doc, section


def test_doc_hard_rules_are_stated() -> None:
    doc = _doc()
    assert "owner-approved" in doc
    assert "idempotent" in doc
    assert "name collision" in doc
    assert "Public visibility" in doc


def test_doc_links_resolve() -> None:
    doc = _doc()
    for target in re.findall(r"\]\(([^)]+)\)", doc):
        if target.startswith(("http", "#")):
            continue
        resolved = (REPOSITORIES_DOC.parent / target).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password", "client_secret"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
