"""Offline ownership and contribution contract for docs/planning/e00/ownership.md (#172).

Machine-checks the responsibility map (one writer per path, reviewer teams,
release signoffs, fallbacks) and exercises the owner gates: a competing
writer is refused and ownership never changes silently; a failed review
refuses and never clears ownership; only an explicit release signoff after
an accepted review clears ownership; contributors write scratch paths only;
handoff requires both sides. Standard library only (Python 3.12+); no
network calls, no tokens.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

OWNERSHIP_DOC = ROOT / "docs" / "planning" / "e00" / "ownership.md"


@dataclass
class OwnershipRow:
    scope: str
    writer: str
    reviewer_team: str
    signoff: str
    fallback: str


@dataclass
class OwnershipRegistry:
    rows: list[OwnershipRow] = field(default_factory=list)
    cleared: set[str] = field(default_factory=set)
    signoffs: set[str] = field(default_factory=set)
    accepted_reviews: set[str] = field(default_factory=set)
    scratch_writes: list[str] = field(default_factory=list)

    def by_scope(self, scope: str) -> OwnershipRow | None:
        for row in self.rows:
            if row.scope == scope:
                return row
        return None

    def reviewer_of(self, scope: str) -> str | None:
        row = self.by_scope(scope)
        return row.reviewer_team if row else None

    def signoff_of(self, scope: str) -> str | None:
        row = self.by_scope(scope)
        return row.signoff if row else None

    def tabletop_write(self, operation: dict) -> dict:
        scope = str(operation.get("scope") or "")
        actor = str(operation.get("actor") or "")
        row = self.by_scope(scope)
        if row is None:
            return {"disposition": "refused", "reason": "unknown_scope"}
        if row.writer != actor:
            # Ownership never changes silently on a competing writer.
            return {"disposition": "refused", "reason": "competing_writer",
                    "owner_unchanged": row.writer}
        return {"disposition": "accepted", "reason": "ok", "owner": row.writer}

    def review(self, operation: dict) -> dict:
        scope = str(operation.get("scope") or "")
        actor = str(operation.get("actor") or "")
        verdict = operation.get("verdict")
        row = self.by_scope(scope)
        if row is None:
            return {"disposition": "refused", "reason": "unknown_scope"}
        if actor != row.reviewer_team:
            return {"disposition": "refused", "reason": "unauthorized_reviewer"}
        if verdict != "accepted":
            # A failed review never clears ownership or signoff.
            return {"disposition": "refused", "reason": "failed_review",
                    "owner_unchanged": row.writer}
        self.accepted_reviews.add(scope)
        return {"disposition": "accepted", "reason": "ok", "scope": scope}

    def release_signoff(self, operation: dict) -> dict:
        scope = str(operation.get("scope") or "")
        actor = str(operation.get("actor") or "")
        row = self.by_scope(scope)
        if row is None:
            return {"disposition": "refused", "reason": "unknown_scope"}
        if actor != row.signoff:
            return {"disposition": "refused", "reason": "unauthorized_signoff"}
        if scope not in self.accepted_reviews:
            return {"disposition": "refused", "reason": "failed_review"}
        self.signoffs.add(scope)
        self.cleared.add(scope)
        return {"disposition": "accepted", "reason": "ok", "cleared": scope}

    def scratch_write(self, operation: dict) -> dict:
        path = str(operation.get("path") or "")
        actor = str(operation.get("actor") or "")
        if not path.startswith("scratch/"):
            return {"disposition": "refused", "reason": "scratch_only_violation"}
        self.scratch_writes.append(f"{actor}:{path}")
        return {"disposition": "accepted", "reason": "ok"}

    def handoff(self, operation: dict) -> dict:
        scope = str(operation.get("scope") or "")
        outgoing = operation.get("outgoing")
        incoming = operation.get("incoming")
        outgoing_signs = bool(operation.get("outgoing_signs"))
        incoming_signs = bool(operation.get("incoming_signs"))
        row = self.by_scope(scope)
        if row is None:
            return {"disposition": "refused", "reason": "unknown_scope"}
        if outgoing != row.writer or not incoming:
            return {"disposition": "refused", "reason": "handoff_incomplete"}
        if not (outgoing_signs and incoming_signs):
            return {"disposition": "refused", "reason": "handoff_incomplete",
                    "owner_unchanged": row.writer}
        row.writer = str(incoming)
        return {"disposition": "accepted", "reason": "ok", "owner": row.writer}

    def fallback(self, operation: dict) -> dict:
        scope = str(operation.get("scope") or "")
        owner_available = bool(operation.get("owner_available", True))
        row = self.by_scope(scope)
        if row is None:
            return {"disposition": "refused", "reason": "unknown_scope"}
        if owner_available:
            return {"disposition": "accepted", "reason": "ok", "actor": row.writer}
        return {"disposition": "accepted", "reason": "ok", "actor": row.fallback}


def parse_manifest(document: Path) -> OwnershipRegistry:
    text = document.read_text(encoding="utf-8")
    match = re.search(r"<!-- ownership-manifest\n(.*?)\n-->", text, re.DOTALL)
    assert match is not None, "ownership-manifest block missing"
    registry = OwnershipRegistry()
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        scope, writer, team, signoff, fallback = line.split("|")
        registry.rows.append(
            OwnershipRow(scope.strip(), writer.strip(), team.strip(),
                         signoff.strip(), fallback.strip())
        )
    return registry


def load_registry() -> OwnershipRegistry:
    return parse_manifest(OWNERSHIP_DOC)


# ---------------------------------------------------------------- contract tests

def test_one_writer_per_path() -> None:
    registry = load_registry()
    scopes = [row.scope for row in registry.rows]
    assert len(scopes) == len(set(scopes)), "duplicate scope in responsibility map"
    for row in registry.rows:
        assert row.writer, f"{row.scope} has no writer"
        assert row.fallback, f"{row.scope} has no fallback"
        assert row.reviewer_team, f"{row.scope} has no reviewer team"
        assert row.signoff, f"{row.scope} has no release signoff"
        assert row.fallback != row.writer, f"{row.scope} fallback equals writer"


def test_competing_writer_never_takes_ownership_silently() -> None:
    registry = load_registry()
    result = registry.tabletop_write({"scope": "software_catalog", "actor": "writer-hardware-catalog"})
    assert result["disposition"] == "refused"
    assert result["reason"] == "competing_writer"
    assert result["owner_unchanged"] == "writer-software-catalog"
    # The registry still records the original writer.
    owned = registry.by_scope("software_catalog")
    assert owned is not None
    assert owned.writer == "writer-software-catalog"


def test_failed_review_never_clears_ownership_silently() -> None:
    registry = load_registry()
    result = registry.review({"scope": "software_catalog", "actor": "reviewers-software-catalog", "verdict": "rejected"})
    assert result["disposition"] == "refused"
    assert result["reason"] == "failed_review"
    assert result["owner_unchanged"] == "writer-software-catalog"
    assert "software_catalog" not in registry.cleared
    assert "software_catalog" not in registry.signoffs


def test_release_signoff_requires_accepted_review() -> None:
    registry = load_registry()
    refused = registry.release_signoff({"scope": "software_catalog", "actor": "signoff-software-catalog"})
    assert refused["reason"] == "failed_review"
    accepted = registry.review({"scope": "software_catalog", "actor": "reviewers-software-catalog", "verdict": "accepted"})
    assert accepted["disposition"] == "accepted"
    signed = registry.release_signoff({"scope": "software_catalog", "actor": "signoff-software-catalog"})
    assert signed["disposition"] == "accepted"
    assert "software_catalog" in registry.cleared


def test_scratch_only_contributor_workflow() -> None:
    registry = load_registry()
    refused = registry.scratch_write({"actor": "contributor-syn", "path": "schemas/software-catalog/x.py"})
    assert refused["reason"] == "scratch_only_violation"
    accepted = registry.scratch_write({"actor": "contributor-syn", "path": "scratch/contributor-syn/x.py"})
    assert accepted["disposition"] == "accepted"
    assert registry.scratch_writes == ["contributor-syn:scratch/contributor-syn/x.py"]


def test_cross_epic_handoff_requires_both_sides() -> None:
    registry = load_registry()
    incomplete = registry.handoff({
        "scope": "software_catalog", "outgoing": "writer-software-catalog",
        "incoming": "writer-new", "outgoing_signs": True, "incoming_signs": False,
    })
    assert incomplete["reason"] == "handoff_incomplete"
    assert incomplete["owner_unchanged"] == "writer-software-catalog"
    complete = registry.handoff({
        "scope": "software_catalog", "outgoing": "writer-software-catalog",
        "incoming": "writer-new", "outgoing_signs": True, "incoming_signs": True,
    })
    assert complete["disposition"] == "accepted"
    assert complete["owner"] == "writer-new"
    owned = registry.by_scope("software_catalog")
    assert owned is not None
    assert owned.writer == "writer-new"


def test_fallback_when_owner_unavailable() -> None:
    registry = load_registry()
    available = registry.fallback({"scope": "user_data", "owner_available": True})
    assert available["actor"] == "writer-user-data"
    unavailable = registry.fallback({"scope": "user_data", "owner_available": False})
    assert unavailable["actor"] == "fallback-user-data"
