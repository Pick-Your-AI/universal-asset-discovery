"""Offline Project V2 validation for docs/planning/e00/projects.md (#154).

Replays the Project V2 resolution contract against a synthetic in-memory
GitHub/GraphQL stand-in and verifies the hard rules: the resolver never
creates (missing projects preview with explicit owner and no automatic
intake), the same title under two owners is ambiguous (never guessed), a
read-only token still resolves but never mutates, private organization
projects are previewed only, and issue linking stays reserved for the
central writer. Also machine-checks the document's manifest baseline
against project/manifest.yaml. Standard library only (Python 3.12+); no
network calls, no tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PROJECTS_DOC = ROOT / "docs" / "planning" / "e00" / "projects.md"
MANIFEST = ROOT / "project" / "manifest.yaml"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "projects.json"

READ_OPS = {"resolve"}


class ReadOnlyTokenError(PermissionError):
    """Raised when a read-only token attempts a mutation."""


class ReservedForCentralWriterError(RuntimeError):
    """Issue linking is not part of this contract."""


# ----------------------------------------------------------- synthetic API

@dataclass(frozen=True)
class SyntheticProject:
    owner: str
    title: str
    number: int
    node_id: str
    private: bool = False


class SyntheticProjectApi:
    """In-memory stand-in for the GitHub Projects V2 surface."""

    def __init__(self, projects: list[SyntheticProject], token_scope: str = "write") -> None:
        self.projects = list(projects)
        self.token_scope = token_scope
        self.op_log: list[str] = []

    def resolve(self, owner: str, title: str) -> list[SyntheticProject]:
        self.op_log.append(f"resolve:{owner}:{title}")
        # Title search across organizations: same-title collisions under
        # different owners must surface as ambiguity, never be filtered out.
        return [project for project in self.projects if project.title == title]

    def create_project(self, owner: str, title: str, private: bool = True) -> SyntheticProject:
        if self.token_scope == "read":
            raise ReadOnlyTokenError("read-only token cannot create projects")
        self.op_log.append(f"create_project:{owner}:{title}")
        project = SyntheticProject(owner, title, number=999, node_id="PVT_kwDO_synthetic", private=private)
        self.projects.append(project)
        return project


# ------------------------------------------------------- receipt contract

@dataclass
class ProjectReceipt:
    owner: str
    title: str
    state: str = "missing_project"
    project_id: str = ""
    project_number: int | None = None
    project_url: str = ""
    preview: dict = field(default_factory=dict)
    issue_linking: str = "reserved"


def resolve_project(owner: str, title: str, api: SyntheticProjectApi) -> ProjectReceipt:
    """Read-only resolution; creation is never among the operations."""
    matches = api.resolve(owner, title)
    if not matches:
        return ProjectReceipt(
            owner=owner,
            title=title,
            state="missing_project",
            preview={"owner": owner, "title": title, "visibility": "private", "intake": "none"},
        )
    if len(matches) > 1:
        owners = sorted({match.owner for match in matches})
        if len(owners) > 1:
            return ProjectReceipt(
                owner=owner, title=title, state="ambiguous_title", preview={"owners": owners}
            )

    match = matches[0]
    state = "preview_private" if match.private else "resolved_existing"
    return ProjectReceipt(
        owner=match.owner,
        title=match.title,
        state=state,
        project_id=match.node_id,
        project_number=match.number,
        project_url=f"https://github.com/orgs/{match.owner}/projects/{match.number}",
        preview={"intake": "none"} if match.private else {},
    )


def link_issue(project_id: str, issue_id: str) -> None:
    raise ReservedForCentralWriterError("issue linking is reserved for the central writer")


# ------------------------------------------------------------- fixtures

def _cases() -> list[dict]:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return payload["cases"]


def _api(case: dict) -> SyntheticProjectApi:
    return SyntheticProjectApi(
        [SyntheticProject(**project) for project in case["projects"]],
        token_scope=case["token_scope"],
    )


# ----------------------------------------------------------------- tests

def test_exact_existing_project_resolves_with_stable_receipt() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pj-01-exact-existing")
    api = _api(case)
    receipt = resolve_project(case["owner"], case["title"], api)
    expected = case["expected"]
    assert receipt.state == expected["state"]
    assert receipt.project_id == expected["project_id"]
    assert receipt.project_number == expected["project_number"]
    assert receipt.project_url == expected["project_url"]
    assert re.fullmatch(r"https://github\.com/orgs/[^/]+/projects/\d+", receipt.project_url)
    assert receipt.issue_linking == "reserved"
    assert "create_project" not in " ".join(api.op_log)


def test_missing_project_previews_with_explicit_owner_and_no_intake() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pj-02-missing-project")
    api = _api(case)
    receipt = resolve_project(case["owner"], case["title"], api)
    expected = case["expected"]
    assert receipt.state == expected["state"]
    assert receipt.project_id == ""
    assert receipt.preview == expected["preview"]
    assert expected["no_create_in_op_log"] and "create_project" not in " ".join(api.op_log)


def test_same_title_under_two_owners_is_ambiguous_never_guessed() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pj-03-ambiguous-two-owners")
    api = _api(case)
    receipt = resolve_project(case["owner"], case["title"], api)
    expected = case["expected"]
    assert receipt.state == expected["state"]
    assert receipt.project_id == ""
    assert receipt.preview["owners"] == expected["preview_owners"]
    assert "create_project" not in " ".join(api.op_log)


def test_read_only_token_reads_but_never_mutates() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pj-04-read-only-token")
    api = _api(case)
    receipt = resolve_project(case["owner"], case["title"], api)
    assert receipt.state == "resolved_existing"  # reads still allowed
    try:
        api.create_project(case["owner"], "Synthetic New")
        raised = False
    except ReadOnlyTokenError:
        raised = True
    assert raised, "read-only token must not create projects"
    assert "create_project" not in " ".join(api.op_log)


def test_private_organization_project_is_preview_only() -> None:
    case = next(c for c in _cases() if c["case_id"] == "pj-05-private-preview-only")
    api = _api(case)
    receipt = resolve_project(case["owner"], case["title"], api)
    expected = case["expected"]
    assert receipt.state == expected["state"]
    assert receipt.project_id == expected["project_id"]
    assert receipt.preview.get("intake") == "none"
    assert "create_project" not in " ".join(api.op_log)


def test_resolver_never_creates_across_all_cases() -> None:
    for case in _cases():
        api = _api(case)
        resolve_project(case["owner"], case["title"], api)
        assert not any("create" in entry for entry in api.op_log), case["case_id"]


def test_issue_linking_is_reserved_for_central_writer() -> None:
    try:
        link_issue("PVT_kwDO_synthetic", "I_kwDO_synthetic")
        raised = False
    except ReservedForCentralWriterError:
        raised = True
    assert raised, "issue linking must stay reserved"


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return PROJECTS_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "## 1. Purpose",
        "## 2. Project V2 model",
        "## 3. Resolution rules and decision table",
        "## 4. Receipt output shape",
        "## 5. Manifest baseline",
        "## 6. Relation to the three collections",
        "## 7. Verification",
    ):
        assert section in doc, section


def test_doc_hard_rules_are_stated() -> None:
    doc = _doc()
    assert "The resolver never creates" in doc
    assert "Issue linking is reserved" in doc
    assert "no automatic intake" in doc
    assert "Same title under two or more owners" in doc


def test_manifest_baseline_matches_live_manifest() -> None:
    doc = _doc()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    project = manifest["project"]
    assert f"| repository | {manifest['repository']} |" in doc
    assert f"| project_title | {project['title']} |" in doc
    assert f"| project_id | {project['id']} |" in doc
    assert f"| project_url | {project['url']} |" in doc
    assert f"| project_number | {project['number']} |" in doc
    assert f"| provisioning_state | {manifest['provisioning_state']} |" in doc


def test_doc_links_resolve() -> None:
    doc = _doc()
    for target in re.findall(r"\]\(([^)]+)\)", doc):
        if target.startswith(("http", "#")):
            continue
        resolved = (PROJECTS_DOC.parent / target).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password", "client_secret"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
