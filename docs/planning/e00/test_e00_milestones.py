"""Offline milestone and phase-gate contract for docs/planning/e00/milestones.md (#164).

Machine-checks the milestone manifest: BOINC/FAH map to P1, Fleet/osquery
to P2, the unified model to P3 and extended collectors to P4; dates stay
unset; no fictitious dates or issue assignments. Exercises the phase gates:
P2 rejects without accepted passive P1 evidence; registries with missing
phase keys reject. Standard library only (Python 3.12+); no network calls,
no tokens.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

MILESTONES_DOC = ROOT / "docs" / "planning" / "e00" / "milestones.md"

PHASE_ORDER = ("P1", "P2", "P3", "P4")
PHASE_SCOPE_NEEDLES = {
    "P1": ("BOINC", "FAH"),
    "P2": ("Fleet", "osquery"),
    "P3": ("unified model",),
    "P4": ("extended collectors",),
}


@dataclass
class MilestoneRow:
    phase: str
    milestone_key: str
    scope: str
    entry_evidence: str
    exit_evidence: str
    dates: str


@dataclass
class MilestoneRegistry:
    rows: list[MilestoneRow] = field(default_factory=list)
    accepted_exits: set[str] = field(default_factory=set)

    def by_phase(self, phase: str) -> MilestoneRow | None:
        for row in self.rows:
            if row.phase == phase:
                return row
        return None

    def open_gate(self, phase: str) -> dict:
        """Open a phase only when all earlier exit evidence is accepted."""
        target = self.by_phase(phase)
        if target is None:
            return {"disposition": "refused", "reason": "missing_phase_key"}
        required_fields = (target.milestone_key, target.scope, target.entry_evidence, target.exit_evidence)
        if any(not field_value for field_value in required_fields):
            return {"disposition": "refused", "reason": "missing_phase_key"}
        position = PHASE_ORDER.index(phase)
        for earlier in PHASE_ORDER[:position]:
            row = self.by_phase(earlier)
            if row is None or not row.exit_evidence:
                return {"disposition": "refused", "reason": "missing_phase_key"}
            if row.exit_evidence not in self.accepted_exits:
                if phase == "P2":
                    return {"disposition": "refused", "reason": "gate_passive_p1_evidence_missing"}
                return {"disposition": "refused", "reason": f"gate_{earlier.lower()}_exit_evidence_missing"}
        return {"disposition": "accepted", "reason": "ok", "phase": phase}


def parse_manifest(document: Path) -> MilestoneRegistry:
    text = document.read_text(encoding="utf-8")
    match = re.search(r"<!-- milestones-manifest\n(.*?)\n-->", text, re.DOTALL)
    assert match is not None, "milestones-manifest block missing"
    registry = MilestoneRegistry()
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        phase, key, scope, entry, exit_evidence, dates = line.split("|")
        registry.rows.append(
            MilestoneRow(phase.strip(), key.strip(), scope.strip(),
                         entry.strip(), exit_evidence.strip(), dates.strip())
        )
    return registry


def load_registry() -> MilestoneRegistry:
    return parse_manifest(MILESTONES_DOC)


# ---------------------------------------------------------------- contract tests

def test_phase_scope_mapping() -> None:
    registry = load_registry()
    assert [row.phase for row in registry.rows] == list(PHASE_ORDER)
    for phase, needles in PHASE_SCOPE_NEEDLES.items():
        row = registry.by_phase(phase)
        assert row is not None
        for needle in needles:
            assert needle.lower() in row.scope.lower(), f"{phase} scope missing {needle!r}"


def test_dates_unset_and_no_fictitious_dates() -> None:
    registry = load_registry()
    for row in registry.rows:
        assert row.dates == "unset", f"{row.phase} carries a date"
    # No concrete dates anywhere in the document.
    assert not re.search(r"20\d{2}-\d{2}-\d{2}", MILESTONES_DOC.read_text(encoding="utf-8"))


def test_no_issue_assignments() -> None:
    registry = load_registry()
    for row in registry.rows:
        for field_value in (row.scope, row.entry_evidence, row.exit_evidence, row.dates):
            assert not re.search(r"#\d+", field_value), f"{row.phase} carries an issue assignment"


def test_milestone_keys_unique() -> None:
    registry = load_registry()
    keys = [row.milestone_key for row in registry.rows]
    assert len(keys) == len(set(keys))


def test_gate_rejects_p2_without_accepted_passive_p1_evidence() -> None:
    registry = load_registry()
    result = registry.open_gate("P2")
    assert result["disposition"] == "refused"
    assert result["reason"] == "gate_passive_p1_evidence_missing"


def test_gate_accepts_p2_once_p1_exit_accepted() -> None:
    registry = load_registry()
    registry.accepted_exits.add("passive-baseline-accepted")
    result = registry.open_gate("P2")
    assert result["disposition"] == "accepted"
    assert result["phase"] == "P2"


def test_gate_chain_p4_requires_all_earlier_exits() -> None:
    registry = load_registry()
    refused = registry.open_gate("P4")
    assert refused["disposition"] == "refused"
    for exit_evidence in ("passive-baseline-accepted", "fleet-osquery-adapters-accepted", "unified-model-accepted"):
        registry.accepted_exits.add(exit_evidence)
    result = registry.open_gate("P4")
    assert result["disposition"] == "accepted"


def test_missing_phase_keys_rejected() -> None:
    registry = load_registry()
    registry.accepted_exits.add("passive-baseline-accepted")
    registry.rows = [row for row in registry.rows if row.phase != "P2"]
    result = registry.open_gate("P3")
    assert result["disposition"] == "refused"
    assert result["reason"] == "missing_phase_key"
    empty = MilestoneRegistry(rows=[MilestoneRow("P2", "", "", "", "", "unset")])
    missing = empty.open_gate("P2")
    assert missing["disposition"] == "refused"
    assert missing["reason"] == "missing_phase_key"
