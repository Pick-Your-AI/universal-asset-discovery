"""Offline preflight validation for docs/planning/e00/preflight.md (#150).

Replays the read-only GitHub organization and repository preflight against
synthetic in-memory API responses (viewer and owner sessions) and verifies
the contract's hard rules: 404 (available) is never conflated with 403
(permission denied); permission-denied and existing-private-repo fixtures
never trigger creation; unresolved cells stay explicit and block sign-off.
Also machine-checks the document's manifest baseline against
project/manifest.yaml. Standard library only (Python 3.12+); no network
calls, no tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PREFLIGHT_DOC = ROOT / "docs" / "planning" / "e00" / "preflight.md"
MANIFEST = ROOT / "project" / "manifest.yaml"

READ_OPS = {"get_org", "get_repo", "list_collaborators", "get_branch_protection"}


# ----------------------------------------------------------- synthetic API

@dataclass
class SyntheticGitHub:
    """In-memory read-only stand-in for the GitHub REST surface."""

    responses: dict[tuple[str, str, str], tuple[int, dict]]

    def _call(self, session: str, op: str, key: str) -> tuple[int, dict]:
        if op == "get_org":
            result = self.responses.get((session, "org", key))
        elif op == "get_repo":
            result = self.responses.get((session, "repo", key))
        elif op == "list_collaborators":
            result = self.responses.get((session, "collaborators", key))
        elif op == "get_branch_protection":
            result = self.responses.get((session, "protection", key))
        else:
            raise AssertionError(f"write op leaked: {op}")
        if result is None:
            raise OSError("synthetic transport failure")
        return result


# ------------------------------------------------------- checklist contract

@dataclass
class PreflightChecklist:
    cells: dict[str, str] = field(default_factory=dict)
    decision: str = "pending_resolution"
    signed_off: bool = False

    def unresolved(self) -> list[str]:
        return sorted(name for name, value in self.cells.items() if value == "unresolved")


@dataclass
class PreflightRun:
    checklist: PreflightChecklist
    op_log: list[str]


REQUIRED_CELLS = (
    "org_exists",
    "org_policy_2fa",
    "visibility_target",
    "visibility_observed",
    "name_availability",
    "collaborator_roles",
    "signing_required",
    "project_owner_sanction",
)


def run_preflight(org: str, repo_name: str, visibility_target: str, api: SyntheticGitHub) -> PreflightRun:
    """Read-only preflight; creation is never among the operations."""
    op_log: list[str] = []
    cells: dict[str, str] = {}

    def record(op: str, key: str, session: str) -> tuple[int, dict]:
        op_log.append(f"{op}:{session}:{key}")
        status, payload = api._call(session, op, key)
        return status, payload

    # 1+2: organization policy under viewer and owner.
    try:
        status, payload = record("get_org", org, "viewer")
        cells["org_exists"] = "resolved" if status == 200 else "unresolved"
        if status == 403:
            cells["org_exists"] = "permission_denied"
    except OSError:
        cells["org_exists"] = "unresolved"

    try:
        status, payload = record("get_org", org, "owner")
        if status == 200:
            cells["org_policy_2fa"] = "resolved" if payload.get("two_factor_required") else "unresolved"
        elif status == 403:
            cells["org_policy_2fa"] = "permission_denied"
        else:
            cells["org_policy_2fa"] = "unresolved"
    except OSError:
        cells["org_policy_2fa"] = "unresolved"

    # 3+4: name availability; 404 vs 403 vs 200 must stay distinct.
    cells["visibility_target"] = "resolved" if visibility_target else "unresolved"
    for session in ("viewer", "owner"):
        try:
            status, payload = record("get_repo", f"{org}/{repo_name}", session)
        except OSError:
            cells["name_availability"] = "unresolved"
            break
        if session == "viewer":
            if status == 200:
                cells["name_availability"] = "repo_exists"
                cells["visibility_observed"] = payload.get("visibility", "unresolved")
            elif status == 403:
                cells["name_availability"] = "permission_denied"
            elif status == 404:
                cells["name_availability"] = "available_owner_unchecked"
        else:  # owner session is authoritative for creation eligibility.
            if status == 200:
                cells["name_availability"] = "repo_exists"
                cells["visibility_observed"] = payload.get("visibility", "unresolved")
            elif status == 403:
                cells["name_availability"] = "permission_denied"
            elif status == 404:
                cells["name_availability"] = "available"
                cells["visibility_observed"] = "resolved"  # name is free; target governs
            else:
                cells["name_availability"] = "unresolved"
            break

    # 5: collaborator roles under owner.
    try:
        status, payload = record("list_collaborators", f"{org}/{repo_name}", "owner")
        if status == 200:
            cells["collaborator_roles"] = (
                "resolved" if set(payload.get("roles", [])) == {"admin", "maintain", "write", "triage", "read"}
                else "unresolved"
            )
        elif status == 403:
            cells["collaborator_roles"] = "permission_denied"
        else:
            cells["collaborator_roles"] = "unresolved"
    except OSError:
        cells["collaborator_roles"] = "unresolved"

    # 6: branch protection / signing under owner.
    try:
        status, payload = record("get_branch_protection", f"{org}/{repo_name}/main", "owner")
        if status == 200:
            signing = payload.get("required_signatures", False) and payload.get("enforce_admins", False)
            cells["signing_required"] = "resolved" if signing else "unresolved"
        elif status == 404:
            cells["signing_required"] = "unresolved"  # no protection yet: explicit, not an error
        elif status == 403:
            cells["signing_required"] = "permission_denied"
        else:
            cells["signing_required"] = "unresolved"
    except OSError:
        cells["signing_required"] = "unresolved"

    cells["project_owner_sanction"] = "resolved" if cells.get("org_exists") == "resolved" else "unresolved"

    for name in REQUIRED_CELLS:
        cells.setdefault(name, "unresolved")

    checklist = PreflightChecklist(cells=cells)
    permission_denied = any(value == "permission_denied" for value in cells.values())
    repo_exists = cells.get("name_availability") == "repo_exists"
    visible_mismatch = (
        cells.get("visibility_target") == "resolved"
        and cells.get("visibility_observed") in ("public", "private")
        and cells.get("visibility_observed") != visibility_target
    )
    unresolved = checklist.unresolved()

    if permission_denied or repo_exists or visible_mismatch:
        checklist.decision = "blocked"
    elif unresolved:
        checklist.decision = "pending_resolution"
    else:
        checklist.decision = "create_allowed"
    checklist.signed_off = not unresolved and checklist.decision == "create_allowed"
    return PreflightRun(checklist=checklist, op_log=op_log)


# ------------------------------------------------------------- fixtures

def _healthy_api() -> SyntheticGitHub:
    return SyntheticGitHub(
        responses={
            ("viewer", "org", "Pick-Your-AI"): (200, {"two_factor_required": False}),
            ("owner", "org", "Pick-Your-AI"): (200, {"two_factor_required": True}),
            ("viewer", "repo", "Pick-Your-AI/universal-asset-discovery"): (404, {}),
            ("owner", "repo", "Pick-Your-AI/universal-asset-discovery"): (404, {}),
            ("owner", "collaborators", "Pick-Your-AI/universal-asset-discovery"): (
                200,
                {"roles": ["admin", "maintain", "write", "triage", "read"]},
            ),
            ("owner", "protection", "Pick-Your-AI/universal-asset-discovery/main"): (
                200,
                {"required_signatures": True, "enforce_admins": True},
            ),
        }
    )


def _permission_denied_api() -> SyntheticGitHub:
    api = _healthy_api()
    api.responses[("viewer", "org", "Pick-Your-AI")] = (403, {})
    api.responses[("owner", "repo", "Pick-Your-AI/universal-asset-discovery")] = (403, {})
    return api


def _existing_private_api() -> SyntheticGitHub:
    api = _healthy_api()
    api.responses[("viewer", "repo", "Pick-Your-AI/universal-asset-discovery")] = (
        200,
        {"visibility": "private"},
    )
    api.responses[("owner", "repo", "Pick-Your-AI/universal-asset-discovery")] = (
        200,
        {"visibility": "private"},
    )
    return api


def _name_taken_api() -> SyntheticGitHub:
    api = _healthy_api()
    api.responses[("owner", "repo", "Pick-Your-AI/universal-asset-discovery")] = (
        200,
        {"visibility": "public"},
    )
    return api


def _transport_failure_api() -> SyntheticGitHub:
    api = _healthy_api()
    api.responses.pop(("owner", "repo", "Pick-Your-AI/universal-asset-discovery"))
    return api


def _visibility_mismatch_api() -> SyntheticGitHub:
    api = _healthy_api()
    api.responses[("owner", "repo", "Pick-Your-AI/universal-asset-discovery")] = (
        200,
        {"visibility": "private"},
    )
    return api


# ----------------------------------------------------------------- tests

def test_healthy_run_is_signed_off_and_allowed() -> None:
    run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _healthy_api())
    assert run.checklist.decision == "create_allowed"
    assert run.checklist.signed_off is True
    assert run.checklist.unresolved() == []
    assert run.checklist.cells["name_availability"] == "available"


def test_run_is_read_only() -> None:
    for name, api in (
        ("healthy", _healthy_api()),
        ("permission_denied", _permission_denied_api()),
        ("existing_private", _existing_private_api()),
        ("transport_failure", _transport_failure_api()),
    ):
        run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", api)
        for entry in run.op_log:
            op = entry.split(":", 1)[0]
            assert op in READ_OPS, (name, entry)
        assert not any("create" in entry for entry in run.op_log), name


def test_permission_denied_is_blocked_and_never_creates() -> None:
    run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _permission_denied_api())
    assert run.checklist.decision == "blocked"
    assert run.checklist.signed_off is False
    assert "create" not in " ".join(run.op_log)
    assert run.checklist.cells["name_availability"] == "permission_denied"
    assert run.checklist.cells["name_availability"] != "available"


def test_existing_private_repo_is_blocked_and_never_creates() -> None:
    run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _existing_private_api())
    assert run.checklist.decision == "blocked"
    assert run.checklist.cells["name_availability"] == "repo_exists"
    assert run.checklist.cells["visibility_observed"] == "private"
    assert "create" not in " ".join(run.op_log)


def test_name_taken_repo_is_blocked() -> None:
    run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _name_taken_api())
    assert run.checklist.decision == "blocked"
    assert run.checklist.cells["name_availability"] == "repo_exists"


def test_visibility_mismatch_is_blocked() -> None:
    run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _visibility_mismatch_api())
    assert run.checklist.decision == "blocked"
    assert run.checklist.cells["visibility_observed"] == "private"
    assert run.checklist.cells["visibility_target"] == "resolved"


def test_transport_failure_leaves_unresolved_cell_and_blocks_sign_off() -> None:
    run = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _transport_failure_api())
    assert "name_availability" in run.checklist.unresolved()
    assert run.checklist.decision == "pending_resolution"
    assert run.checklist.signed_off is False


def test_404_and_403_are_distinct() -> None:
    denied = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _permission_denied_api())
    available = run_preflight("Pick-Your-AI", "universal-asset-discovery", "public", _healthy_api())
    assert denied.checklist.cells["name_availability"] == "permission_denied"
    assert available.checklist.cells["name_availability"] == "available"
    assert denied.checklist.cells["name_availability"] != available.checklist.cells["name_availability"]


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return PREFLIGHT_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "Organization policy",
        "Visibility",
        "Repository name availability",
        "Collaborator roles",
        "Signing requirements",
        "Sanctioned Project owner",
        "Decision table",
    ):
        assert section in doc, section


def test_doc_distinguishes_404_from_permission_denial() -> None:
    doc = _doc()
    assert "404" in doc and "403" in doc
    assert "never conflated" in doc
    assert "Permission denied and existing-private-repo fixtures never trigger creation" in doc


def test_doc_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (PREFLIGHT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_manifest_baseline_matches_live_manifest() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN manifest-baseline -->", 1)[1].split("<!-- END manifest-baseline -->", 1)[0]
    recorded: dict[str, str] = {}
    for line in block.strip().splitlines():
        parts = [cell.strip() for cell in line.strip("|").split("|")]
        if len(parts) >= 2 and parts[0] and not parts[0].startswith("-"):
            recorded[parts[0]] = parts[1]

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert recorded["repository"] == manifest["repository"]
    assert recorded["project_title"] == manifest["project"]["title"]
    assert recorded["project_url"] == manifest["project"]["url"]
    assert int(recorded["project_number"]) == manifest["project"]["number"]
    assert recorded["provisioning_state"] == manifest["provisioning_state"]
    assert int(recorded["planned_issue_count"]) == manifest["planned_issue_count"]


def test_doc_commits_no_secrets() -> None:
    doc = _doc()
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
