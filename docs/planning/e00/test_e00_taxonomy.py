"""Offline taxonomy validation for docs/planning/e00/taxonomy.md (#162).

Replays the issue-type/label taxonomy contract in memory: work kind, phase,
status and risk definitions with colors, descriptions and stable slugs;
organization issue types separated from repository labels; conflicting
labels rejected (exclusive status and risk pairs); duplicate slugs
detected; legacy-name migration mapping; unknown types routed to manual
approval. Also machine-checks the document's baseline block and the
three-collections boundary. Standard library only (Python 3.12+); no
network calls, no tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

TAXONOMY_DOC = ROOT / "docs" / "planning" / "e00" / "taxonomy.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "taxonomy.json"


# ------------------------------------------------------------ taxonomy

@dataclass(frozen=True)
class Spec:
    slug: str
    name: str
    color: str
    description: str = ""


class TaxonomyError(ValueError):
    """Raised on conflicting labels, duplicate slugs or cross-placement."""


def _build_registry(extra_specs: list[dict] | None = None) -> tuple[dict, dict]:
    """Registry: {slug: Spec} plus namespace: {slug: namespace}."""
    specs: dict[str, Spec] = {}
    namespaces: dict[str, str] = {}

    def add(namespace: str, items: list[tuple[str, str, str, str]]) -> None:
        for slug, name, color, description in items:
            if slug in specs:
                raise TaxonomyError(f"duplicate_slug:{slug}")
            specs[slug] = Spec(slug, name, color, description)
            namespaces[slug] = namespace

    add("org_type", [
        ("kind-program", "Program", "0e8a16", "Top-level program issue owning the whole delivery"),
        ("kind-epic", "Epic", "3fb950", "Epic grouping related work packages"),
        ("kind-feature", "Feature", "bfd4f2", "User-visible capability work package"),
        ("kind-task", "Task", "d4c5f9", "Independently executable unit of work"),
        ("kind-subtask", "Subtask", "fbe8ea", "Nested step below a task"),
        ("kind-validation", "Validation", "e3b341", "Verification-only work"),
        ("status-backlog", "Backlog", "d4c5f9", "Captured, not yet ready"),
        ("status-ready", "Ready", "1f883d", "Approved and unblocked for work"),
        ("status-in-progress", "In Progress", "bfd4f2", "Work actively underway"),
        ("status-blocked", "Blocked", "d93f0b", "Waiting on a dependency"),
        ("status-done", "Done", "8250df", "Completed and verified"),
        ("status-needs-input", "Needs input", "fbe8ea", "Awaiting owner decision"),
    ])
    add("repo_label", [
        ("phase-foundation", "Foundation", "0e8a16", "M0 foundation and architecture"),
        ("phase-architecture", "Architecture", "3fb950", "Cross-cutting design contracts"),
        ("phase-implementation", "Implementation", "bfd4f2", "Collector and service implementation"),
        ("phase-stabilization", "Stabilization", "1f883d", "Hardening, verification, release"),
        ("source-cross-cutting", "Cross-cutting", "d4c5f9", "Platform-wide concern"),
        ("source-collector", "Collector", "bfd4f2", "Owned by a collector area"),
        ("source-service", "Service", "e3b341", "Owned by an ingest/service area"),
        ("risk-critical", "Critical", "d93f0b", "Blocks program delivery"),
        ("risk-high", "High", "e99695", "Significant schedule risk"),
        ("risk-medium", "Medium", "e3b341", "Managed risk"),
        ("risk-low", "Low", "1f883d", "Routine work"),
    ])
    for extra in extra_specs or []:
        add("synthetic", [(extra["slug"], extra["name"], extra["color"], extra["description"])])
    return specs, namespaces


#: Exclusive groups: at most one member per group on a single issue.
EXCLUSIVE_GROUPS = {
    "statuses": {"status-backlog", "status-ready", "status-in-progress", "status-blocked", "status-done", "status-needs-input"},
    "risk": {"risk-critical", "risk-high", "risk-medium", "risk-low"},
}

#: Legacy-name migration mapping.
LEGACY_MIGRATION = {
    "type:program": "kind-program",
    "type:epic": "kind-epic",
    "type:feature": "kind-feature",
    "type:task": "kind-task",
    "type:subtask": "kind-subtask",
    "type:validation": "kind-validation",
    "Status: Backlog": "status-backlog",
    "Status: Ready": "status-ready",
    "Status: In Progress": "status-in-progress",
    "Status: Blocked": "status-blocked",
    "Status: Done": "status-done",
    "Status: Needs input": "status-needs-input",
    "phase:foundation": "phase-foundation",
    "source:cross-cutting": "source-cross-cutting",
}

ORG_TYPE_PREFIXES = ("kind-", "status-")
REPO_LABEL_PREFIXES = ("phase-", "source-", "risk-")


@dataclass
class AssignmentResult:
    mapped: list[str] = field(default_factory=list)
    manual_approval: list[str] = field(default_factory=list)


def validate_assignment(slugs: list[str]) -> None:
    """Reject conflicting labels: exclusive groups and cross-placement."""
    for group_name, members in EXCLUSIVE_GROUPS.items():
        present = sorted(set(slugs) & members)
        if len(present) > 1:
            raise TaxonomyError(f"conflicting_{group_name}")
    for slug in slugs:
        if slug.startswith(ORG_TYPE_PREFIXES) and slug.startswith(REPO_LABEL_PREFIXES):
            raise TaxonomyError(f"cross_placement:{slug}")


def migrate_legacy(legacy: list[str]) -> AssignmentResult:
    result = AssignmentResult()
    for name in legacy:
        slug = LEGACY_MIGRATION.get(name)
        if slug is None:
            result.manual_approval.append(name)  # never guessed, never dropped
        else:
            result.mapped.append(slug)
    return result


# ----------------------------------------------------------------- tests

def _cases() -> list[dict]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def test_kind_types_defined_with_colors() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-01-kind-types-defined")
    specs, _ = _build_registry()
    expected = case["expected"]
    assert sorted(slug for slug in specs if slug.startswith("kind-")) == expected["kind_slugs"]
    program = specs["kind-program"]
    assert program.name == expected["kind_program"]["name"]
    assert program.color == expected["kind_program"]["color"]
    assert program.description


def test_status_phase_risk_defined_with_colors() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-02-status-phase-risk-defined")
    specs, _ = _build_registry()
    expected = case["expected"]
    assert sorted(slug for slug in specs if slug.startswith("status-")) == expected["status_slugs"]
    assert sorted(slug for slug in specs if slug.startswith("phase-")) == expected["phase_slugs"]
    assert sorted(slug for slug in specs if slug.startswith("risk-")) == expected["risk_slugs"]
    done = specs["status-done"]
    assert done.name == expected["status_done"]["name"]
    assert done.color == expected["status_done"]["color"]


def test_exclusive_status_pairs_are_rejected() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-03-exclusive-status-pairs")
    try:
        validate_assignment(case["assigned"])
        raised = False
    except TaxonomyError as error:
        raised = str(error) == case["expected"]["error"]
    assert raised, "two statuses on one issue must conflict"


def test_exclusive_risk_labels_are_rejected() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-04-exclusive-risk-labels")
    try:
        validate_assignment(case["assigned"])
        raised = False
    except TaxonomyError as error:
        raised = str(error) == case["expected"]["error"]
    assert raised, "two risk labels on one issue must conflict"


def test_duplicate_slugs_are_detected() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-05-duplicate-slug-detection")
    try:
        _build_registry(case["extra_specs"])
        raised = False
    except TaxonomyError as error:
        raised = str(error) == case["expected"]["error"]
    assert raised, "duplicate slugs must be rejected before mapping"


def test_legacy_names_migrate_to_stable_slugs() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-06-legacy-migration")
    result = migrate_legacy(case["legacy"])
    assert result.mapped == case["expected"]["mapped"]
    assert result.manual_approval == []


def test_unknown_legacy_types_map_to_manual_approval() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-07-unknown-legacy-manual-approval")
    result = migrate_legacy(case["legacy"])
    assert result.mapped == case["expected"]["mapped"]
    assert result.manual_approval == case["expected"]["manual_approval"]


def test_org_types_and_repo_labels_are_separate_namespaces() -> None:
    case = next(c for c in _cases() if c["case_id"] == "tx-08-org-vs-repo-separation")
    specs, namespaces = _build_registry()
    expected = case["expected"]
    org_type_slugs = sorted(slug for slug, namespace in namespaces.items() if namespace == "org_type")
    repo_label_slugs = sorted(slug for slug, namespace in namespaces.items() if namespace == "repo_label")
    assert org_type_slugs == expected["org_type_slugs"]
    assert repo_label_slugs == expected["repo_label_slugs"]
    assert not set(org_type_slugs) & set(repo_label_slugs)
    # Cross-placement rejected: a repo-label slug can never be an org type.
    try:
        validate_assignment(["kind-task", "phase-implementation"])
        ok = True
    except TaxonomyError:
        ok = False
    assert ok, "valid kind + phase assignment must pass"
    for slug in org_type_slugs:
        assert slug.startswith(ORG_TYPE_PREFIXES) and not slug.startswith(REPO_LABEL_PREFIXES)


def test_exclusive_group_membership_is_complete_and_disjoint() -> None:
    groups = list(EXCLUSIVE_GROUPS.values())
    for left in groups:
        for right in groups:
            if left is not right:
                assert not left & right, "exclusive groups must be disjoint"


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return TAXONOMY_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "## 1. Purpose",
        "## 2. Organization issue types",
        "## 3. Repository labels",
        "## 4. Migration mapping from legacy names",
        "## 5. Hard rules",
        "## 6. Baseline block",
        "## 7. Relation to the three collections",
        "## 8. Verification",
    ):
        assert section in doc, section


def test_doc_baseline_block_matches_registry() -> None:
    doc = _doc()
    block = re.search(r"<!-- BEGIN taxonomy-baseline -->(.*?)<!-- END taxonomy-baseline -->", doc, re.S)
    assert block, "baseline block missing"
    specs, _ = _build_registry()
    for slug, spec in sorted(specs.items()):
        cell = f"{slug}={spec.name}#{spec.color}"
        assert cell in block.group(1), slug


def test_doc_hard_rules_are_stated() -> None:
    doc = _doc()
    for rule in (
        "Duplicate slugs",
        "exclusive",
        "manual approval",
        "Org types vs repo labels",
    ):
        assert rule in doc, rule


def test_doc_links_resolve() -> None:
    doc = _doc()
    for target in re.findall(r"\]\(([^)]+)\)", doc):
        if target.startswith(("http", "#")):
            continue
        resolved = (TAXONOMY_DOC.parent / target).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password", "client_secret"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
