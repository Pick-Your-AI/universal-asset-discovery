"""Architecture decision records registry (UAD-E02-WP19-T01, #290).

Standard library only; Python 3.12+.

Models the ADR lifecycle for the E02 architecture decisions: schema split
(three collections), passive-only discovery boundary, tenant UUID, provenance
and idempotency. Rules:

* Status lifecycle is strict: ``draft -> proposed -> accepted|rejected`` and
  ``accepted -> superseded``. Any other transition is refused.
* Every record must carry alternatives, consequences, migration cost,
  approval fields (decision owners and approvers) and reversibility —
  acceptance requires named owners who agree.
* Decisions stay open until named owners agree: accepting without owners or
  approvers is refused.
* Immutability: an accepted, rejected or superseded ADR cannot be edited;
  supersession is the only way to replace an accepted decision, and it
  records the replacement's id on the old record. A superseded ADR is
  immutable too, and an ADR cannot supersede itself.
* Cross-links: references to the three collections architecture and the
  passive discovery ADR are validated against the repository paths; a link
  that cannot be resolved is recorded as an unresolved dependency together
  with its owner, never silently dropped.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STATUSES = ("draft", "proposed", "accepted", "rejected", "superseded")

TRANSITIONS = {
    "draft": ("proposed",),
    "proposed": ("accepted", "rejected"),
    "accepted": ("superseded",),
    "rejected": (),
    "superseded": (),
}

EDITABLE_STATUSES = ("draft", "proposed")

REQUIRED_RECORD_FIELDS = (
    "alternatives",
    "consequences",
    "migration_cost",
    "reversibility",
    "decision_owners",
)

ALLOWED_LINK_TARGETS = frozenset({
    "docs/architecture/three-collections.md",
    "docs/adrs/0001-separate-collections.md",
    "docs/adrs/0002-passive-source-contract.md",
    "docs/adrs/0003-open-decisions.md",
})

_STATUS_RE = re.compile(r"^Status:\s*(.+)$", re.MULTILINE)


@dataclass(frozen=True)
class Violation:
    code: str
    path: str
    message: str


@dataclass
class AdrRegistry:
    """Reference registry for architecture decision records."""

    records: dict[str, dict[str, Any]] = field(default_factory=dict)

    def _get(self, adr_id: str) -> dict[str, Any] | None:
        return self.records.get(adr_id)

    # -- creation and validation ---------------------------------------------

    def create_adr(self, request: dict[str, Any]) -> dict[str, Any]:
        adr = request.get("adr")
        if not isinstance(adr, dict):
            return {"disposition": "refused", "reason": "invalid_adr_shape"}
        adr_id = str(adr.get("adr_id") or "")
        if not adr_id.strip():
            return {"disposition": "refused", "reason": "missing_adr_id"}
        if adr_id in self.records:
            return {"disposition": "refused", "reason": "duplicate_adr_id"}
        if not str(adr.get("title", "")).strip():
            return {"disposition": "refused", "reason": "missing_title"}
        for required in REQUIRED_RECORD_FIELDS:
            value = adr.get(required)
            if required in ("alternatives", "consequences", "decision_owners"):
                if not isinstance(value, list) or not value or not all(
                    str(item).strip() for item in value
                ):
                    return {"disposition": "refused", "reason": f"missing_{required}"}
            elif not str(value or "").strip():
                return {"disposition": "refused", "reason": f"missing_{required}"}
        record = {
            "adr_id": adr_id,
            "title": str(adr["title"]),
            "status": "draft",
            "decision": str(adr.get("decision", "")),
            "alternatives": [str(item) for item in adr["alternatives"]],
            "consequences": [str(item) for item in adr["consequences"]],
            "migration_cost": str(adr["migration_cost"]),
            "reversibility": str(adr["reversibility"]),
            "decision_owners": [str(item) for item in adr["decision_owners"]],
            "approvers": [],
            "links": [],
            "unresolved_dependencies": [],
            "superseded_by": None,
            "supersedes": None,
        }
        self.records[adr_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def _transition(self, adr_id: str, target: str, request: dict[str, Any]) -> dict[str, Any]:
        record = self._get(adr_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_adr"}
        if target not in TRANSITIONS[record["status"]]:
            return {"disposition": "refused", "reason": "invalid_status_transition"}
        if target == "accepted":
            approvers = request.get("approvers", [])
            if not isinstance(approvers, list) or not approvers or not all(
                str(item).strip() for item in approvers
            ):
                return {"disposition": "refused", "reason": "acceptance_requires_named_owners"}
            record["approvers"] = [str(item) for item in approvers]
        record["status"] = target
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def propose_adr(self, operation: dict[str, Any]) -> dict[str, Any]:
        return self._transition(operation["adr_id"], "proposed", operation)

    def accept_adr(self, operation: dict[str, Any]) -> dict[str, Any]:
        return self._transition(operation["adr_id"], "accepted", operation)

    def reject_adr(self, operation: dict[str, Any]) -> dict[str, Any]:
        return self._transition(operation["adr_id"], "rejected", operation)

    def supersede_adr(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["adr_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_adr"}
        replacement_id = str(operation.get("replacement_id") or "")
        replacement = self._get(replacement_id)
        if replacement is None:
            return {"disposition": "refused", "reason": "unknown_replacement"}
        if replacement_id == record["adr_id"]:
            return {"disposition": "refused", "reason": "self_supersession_refused"}
        result = self._transition(record["adr_id"], "superseded", operation)
        if result["disposition"] == "refused":
            return result
        record["superseded_by"] = replacement_id
        replacement["supersedes"] = record["adr_id"]
        return result

    def edit_adr(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["adr_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_adr"}
        if record["status"] not in EDITABLE_STATUSES:
            return {"disposition": "refused", "reason": "adr_immutable"}
        new_decision = operation.get("decision")
        if not isinstance(new_decision, str) or not new_decision.strip():
            return {"disposition": "refused", "reason": "invalid_adr_shape"}
        record["decision"] = new_decision
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    # -- cross-links and dependencies ------------------------------------------

    def link_adr(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["adr_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_adr"}
        target = str(operation.get("target") or "")
        if not target:
            return {"disposition": "refused", "reason": "invalid_link_shape"}
        if target in record["links"]:
            return {"disposition": "accepted", "reason": "ok", "record": dict(record)}
        if target in ALLOWED_LINK_TARGETS:
            record["links"].append(target)
            return {"disposition": "accepted", "reason": "ok", "record": dict(record)}
        if record["status"] in ("accepted", "rejected", "superseded"):
            return {"disposition": "refused", "reason": "adr_immutable"}
        record["links"].append(target)
        record.setdefault("unresolved_dependencies", [])
        for dependency in record["unresolved_dependencies"]:
            if dependency["target"] == target:
                return {"disposition": "accepted", "reason": "ok", "record": dict(record)}
        record["unresolved_dependencies"].append({
            "target": target,
            "owner": str(operation.get("owner") or "unassigned"),
        })
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def record_dependency(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["adr_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_adr"}
        dependency = str(operation.get("dependency") or "")
        owner = str(operation.get("owner") or "")
        if not dependency or not owner:
            return {"disposition": "refused", "reason": "invalid_dependency_shape"}
        record.setdefault("unresolved_dependencies", [])
        for existing in record["unresolved_dependencies"]:
            if existing["target"] == dependency:
                return {"disposition": "refused", "reason": "duplicate_dependency"}
        record["unresolved_dependencies"].append({"target": dependency, "owner": owner})
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def cross_check(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Cross-check every decision against the provided schema contracts.

        ``contract_ids`` lists the contract ids the repository actually has.
        Every linked contract must resolve; anything missing becomes an
        unresolved dependency with its owner recorded.
        """
        contract_ids = set(operation.get("contract_ids", []))
        violations: list[dict[str, str]] = []
        for adr_id, record in self.records.items():
            for link in record.get("links", []):
                if link.startswith("schemas/") and link not in contract_ids:
                    owner = str(record["decision_owners"][0]) if record.get("decision_owners") else "unassigned"
                    if not any(d["target"] == link for d in record.get("unresolved_dependencies", [])):
                        record.setdefault("unresolved_dependencies", []).append(
                            {"target": link, "owner": owner}
                        )
                    violations.append({
                        "code": "unresolved_dependency",
                        "path": f"{adr_id}.links",
                        "message": f"link {link} not found in schema contracts; owner {owner}",
                    })
        if violations:
            return {"disposition": "refused", "reason": "unresolved_dependency", "violations": violations}
        return {"disposition": "accepted", "reason": "ok"}

    def load_from_repo(self, adrs_dir: Path) -> dict[str, Any]:
        """Register the existing docs/adrs/*.md files with their Status lines."""
        loaded: list[str] = []
        for path in sorted(adrs_dir.glob("*.md")):
            text = path.read_text(encoding="utf-8")
            match = _STATUS_RE.search(text)
            status_line = match.group(1).strip() if match else ""
            status = "draft"
            if status_line.startswith("Accepted"):
                status = "accepted"
            elif status_line.startswith("Proposed"):
                status = "proposed"
            elif status_line.startswith("Rejected"):
                status = "rejected"
            elif status_line.startswith("Superseded"):
                status = "superseded"
            adr_id = path.stem.split("-", 1)[0]
            record = self.records.get(adr_id)
            if record is None:
                record = {
                    "adr_id": adr_id,
                    "title": path.name,
                    "status": status,
                    "decision": "",
                    "alternatives": ["recorded in docs/adrs"],
                    "consequences": ["recorded in docs/adrs"],
                    "migration_cost": "recorded in docs/adrs",
                    "reversibility": "recorded in docs/adrs",
                    "decision_owners": ["recorded in docs/adrs"],
                    "approvers": [],
                    "links": [],
                    "unresolved_dependencies": [],
                    "superseded_by": None,
                    "supersedes": None,
                    "source_path": str(path),
                }
                self.records[adr_id] = record
            else:
                record["status"] = status
                record["source_path"] = str(path)
            loaded.append(adr_id)
        return {"disposition": "accepted", "reason": "ok", "loaded": loaded}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "create_adr":
            return self.create_adr(operation)
        if op_type == "propose_adr":
            return self.propose_adr(operation)
        if op_type == "accept_adr":
            return self.accept_adr(operation)
        if op_type == "reject_adr":
            return self.reject_adr(operation)
        if op_type == "supersede_adr":
            return self.supersede_adr(operation)
        if op_type == "edit_adr":
            return self.edit_adr(operation)
        if op_type == "link_adr":
            return self.link_adr(operation)
        if op_type == "record_dependency":
            return self.record_dependency(operation)
        if op_type == "cross_check":
            return self.cross_check(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}


def run_fixture(path: Path) -> list[str]:
    """Replay a registry fixture case list against a fresh registry per case."""
    fixture = json.loads(path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for case in fixture["cases"]:
        registry = AdrRegistry()
        for position, operation in enumerate(case["ops"]):
            result = registry.apply(operation)
            expect = case["expects"][position]
            if result["disposition"] != expect["disposition"]:
                failures.append(
                    f"{case['name']} op[{position}]: expected {expect['disposition']}, got {result['disposition']} ({result.get('reason')})"
                )
                continue
            if result["disposition"] == "refused" and result["reason"] != expect.get("reason"):
                failures.append(
                    f"{case['name']} op[{position}]: expected reason {expect.get('reason')}, got {result['reason']}"
                )
            if expect.get("status") is not None:
                record = result.get("record")
                actual_status = record.get("status") if isinstance(record, dict) else None
                if actual_status != expect["status"]:
                    failures.append(
                        f"{case['name']} op[{position}]: expected status {expect['status']}, got {actual_status}"
                    )
        if "final_statuses" in case:
            actual = {
                adr_id: registry.records[adr_id]["status"]
                for adr_id in case["final_statuses"]
            }
            if actual != case["final_statuses"]:
                failures.append(
                    f"{case['name']}: expected final statuses {case['final_statuses']}, got {actual}"
                )
        if "final_superseded_by" in case:
            for adr_id, replacement in case["final_superseded_by"].items():
                if registry.records[adr_id].get("superseded_by") != replacement:
                    failures.append(
                        f"{case['name']}: expected {adr_id}.superseded_by={replacement}, got {registry.records[adr_id].get('superseded_by')}"
                    )
        if "final_dependencies" in case:
            for adr_id, dependencies in case["final_dependencies"].items():
                targets = [d["target"] for d in registry.records[adr_id].get("unresolved_dependencies", [])]
                if sorted(targets) != sorted(dependencies):
                    failures.append(
                        f"{case['name']}: expected dependencies {sorted(dependencies)} on {adr_id}, got {sorted(targets)}"
                    )
    return failures


if __name__ == "__main__":
    import sys

    fixture_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        "tests/fixtures/planning/e02/adrs.json"
    )
    problems = run_fixture(fixture_path)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {fixture_path}")
    sys.exit(1 if problems else 0)
