"""Executable single-writer agent orchestration verifier (UAD-E19-WP14-T01 / #1423).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/agents/orchestration.md.
  - Mermaid workflow diagram label inspection.
  - Pinned SHA-256 verification for upstream contract and prompt inputs.
  - Typed work-record schema validation (fixed types, status/phase alignment,
    explicit blocked_gate and unverified_fields, reviewer != writer).
  - Deterministic in-memory single-writer board engine enforcing disjoint
    artifact leases, competing-writer refusal, read-only specialist ceilings,
    independent verification, duplicate-mutation refusal without silent retry,
    restart preservation of blocked work, and three-collection/passive-only
    architectural boundaries.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any

REQUIRED_TABLES = (
    "pinned-sources",
    "typed-work-records",
    "writer-leases",
    "role-ceilings",
    "safe-stop-gates",
    "tabletop-scenarios",
)

FORBIDDEN_UNIT_OR_TENANT_KEYS = frozenset(
    {
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_value",
        "raw_payload",
        "serial_number",
        "unit_serial",
    }
)

FORBIDDEN_WORKLOAD_KEYS = frozenset(
    {
        "command",
        "exec",
        "execute",
        "run_workload",
        "start_workload",
        "workload",
        "attach_project",
        "enable_compute",
        "run_benchmarks",
    }
)

READ_ONLY_CEILINGS = frozenset({"read_only", "review_verify_only"})


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of row dicts."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    pattern = re.compile(
        re.escape(begin) + r"\s*(.*?)\s*" + re.escape(end),
        re.DOTALL,
    )
    match = pattern.search(markdown_text)
    if match is None:
        raise ValueError(f"Missing markdown table markers for '{marker}'")

    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise ValueError(f"Markdown table '{marker}' must have header, separator, and rows")

    def split_row(row_line: str) -> list[str]:
        cells = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = split_row(data_line)
        if len(values) != len(headers):
            raise ValueError(
                f"Row width mismatch in '{marker}': expected {len(headers)}, got {len(values)}"
            )
        rows.append(dict(zip(headers, values)))
    return rows


def extract_mermaid_block(markdown_text: str) -> str:
    """Return the first mermaid diagram block from markdown_text."""
    match = re.search(r"```mermaid\s*(.*?)```", markdown_text, flags=re.DOTALL)
    if match is None:
        raise ValueError("Missing mermaid diagram block")
    return match.group(1)


def verify_pinned_inputs(root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify every pinned input exists inside root and matches its SHA-256."""
    errors: list[str] = []
    pinned = fixture.get("pinned_inputs")
    if not isinstance(pinned, list) or not pinned:
        return ["pinned_inputs_missing"]
    for entry in pinned:
        rel_path = str(entry.get("path", ""))
        expected = str(entry.get("sha256", ""))
        target = (root / rel_path).resolve()
        if not target.is_file() or not str(target).startswith(str(root.resolve())):
            errors.append(f"pinned_input_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return errors


def verify_diagram_labels(markdown_text: str, required_labels: dict[str, str]) -> list[str]:
    """Verify the mermaid workflow diagram contains all required labels."""
    mermaid = extract_mermaid_block(markdown_text)
    errors: list[str] = []
    for key, label in required_labels.items():
        if label not in mermaid:
            errors.append(f"missing_diagram_label:{key}:{label}")
    return errors


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables in docs/agents/orchestration.md match the fixture."""
    errors: list[str] = []
    for marker in REQUIRED_TABLES:
        try:
            parse_markdown_table(markdown_text, marker)
        except ValueError as exc:
            errors.append(str(exc))
    if errors:
        return errors

    errors.extend(verify_diagram_labels(markdown_text, fixture.get("diagram_required_labels", {})))

    pinned_rows = parse_markdown_table(markdown_text, "pinned-sources")
    doc_pins = {row["Pinned Input Path"]: row["SHA-256 Digest"] for row in pinned_rows}
    fix_pins = {entry["path"]: entry["sha256"] for entry in fixture["pinned_inputs"]}
    if doc_pins != fix_pins:
        errors.append("pinned_sources_table_mismatch")

    field_rows = parse_markdown_table(markdown_text, "typed-work-records")
    doc_fields = [row["Field"] for row in field_rows]
    if doc_fields != fixture["typed_work_records_spec"]["required_fields"]:
        errors.append("typed_work_records_table_mismatch")

    lease_rows = parse_markdown_table(markdown_text, "writer-leases")
    doc_leases = {
        row["Work ID"]: (row["Assigned Writer"], row["Disjoint Artifact Scope"], row["Independent Reviewer"])
        for row in lease_rows
    }
    fix_leases = {
        rec["work_id"]: (rec["writer"], ", ".join(rec["owned_artifacts"]), rec["reviewer"])
        for rec in fixture["initial_board_state"]
    }
    if doc_leases != fix_leases:
        errors.append("writer_leases_table_mismatch")

    role_rows = parse_markdown_table(markdown_text, "role-ceilings")
    doc_roles = {row["Role ID"]: (row["Role Class"], row["Permission Ceiling"]) for row in role_rows}
    fix_roles = {
        role["role_id"]: (role["role_class"], role["permission_ceiling"])
        for role in fixture["roles"]
    }
    if doc_roles != fix_roles:
        errors.append("role_ceilings_table_mismatch")

    gate_rows = parse_markdown_table(markdown_text, "safe-stop-gates")
    doc_gates = [row["Gate / Stop Code"] for row in gate_rows]
    fix_gates = [gate["gate_id"] for gate in fixture["safe_stop_gates"]]
    if doc_gates != fix_gates:
        errors.append("safe_stop_gates_table_mismatch")

    scenario_rows = parse_markdown_table(markdown_text, "tabletop-scenarios")
    doc_scenarios = [row["Scenario ID"] for row in scenario_rows]
    fix_scenarios = [sc["scenario_id"] for sc in fixture["tabletop_scenarios"]]
    if doc_scenarios != fix_scenarios:
        errors.append("tabletop_scenarios_table_mismatch")

    return errors


def validate_work_record(record: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    """Validate a typed work record fail-closed against typed_work_records_spec."""
    errors: list[str] = []
    required = spec.get("required_fields", [])
    for field_name in required:
        if field_name not in record:
            errors.append(f"missing_field:{field_name}")
    if errors:
        return errors

    if not isinstance(record["work_id"], str) or not record["work_id"]:
        errors.append("invalid_field_type:work_id")
    if not isinstance(record["issue_ref"], str) or not re.fullmatch(r"#\d+", record["issue_ref"]):
        errors.append("invalid_field_type:issue_ref")
    if record["status"] not in spec["allowed_statuses"]:
        errors.append(f"unknown_status:{record['status']}")
    if record["phase"] not in spec["allowed_phases"]:
        errors.append(f"unknown_phase:{record['phase']}")
    if record["epic"] not in spec["allowed_epics"]:
        errors.append(f"unknown_epic:{record['epic']}")
    if record["permission_ceiling"] not in spec["allowed_permission_ceilings"]:
        errors.append(f"unknown_permission_ceiling:{record['permission_ceiling']}")

    if not isinstance(record["writer"], str) or not record["writer"]:
        errors.append("single_writer_required")
    if not isinstance(record["reviewer"], str) or not record["reviewer"]:
        errors.append("reviewer_required")
    if isinstance(record["writer"], str) and record["writer"] == record["reviewer"]:
        errors.append("self_review_forbidden")

    owned = record["owned_artifacts"]
    if not isinstance(owned, list) or not owned or not all(isinstance(p, str) and p for p in owned):
        errors.append("invalid_field_type:owned_artifacts")

    if record["status"] == "status::done" and record["phase"] != "phase::delivered":
        errors.append("done_requires_delivered_phase")
    if record["phase"] == "phase::delivered" and record["status"] != "status::done":
        errors.append("delivered_phase_requires_done")

    blocked_gate = record["blocked_gate"]
    if record["status"] == "status::blocked":
        if not isinstance(blocked_gate, dict) or not blocked_gate.get("gate_id"):
            errors.append("blocked_status_requires_blocked_gate")
    elif blocked_gate is not None:
        errors.append("non_blocked_status_must_have_null_blocked_gate")

    evidence = record["evidence"]
    if not isinstance(evidence, dict) or "unverified_fields" not in evidence:
        errors.append("evidence_missing")
    elif not isinstance(evidence["unverified_fields"], list):
        errors.append("invalid_field_type:unverified_fields")

    return errors


def _paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True if two repo-relative paths are identical or nested."""
    a = path_a.rstrip("/")
    b = path_b.rstrip("/")
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _contains_forbidden_key(obj: Any, forbidden: frozenset[str]) -> str | None:
    """Recursively scan dicts/lists for any forbidden key."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_lower = str(key).lower()
            if key_lower in forbidden or "serial" in key_lower:
                return str(key)
            nested = _contains_forbidden_key(val, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_forbidden_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def validate_collection_and_compute_boundary(
    target_collection: str,
    payload: dict[str, Any],
    compute_opt_in: bool = False,
) -> dict[str, Any]:
    """Enforce user_data vs catalog separation and separate compute opt-in."""
    if target_collection not in ("user_data", "hardware_catalog", "software_catalog"):
        return {"disposition": "refused", "reason": "unknown_collection"}

    workload_key = _contains_forbidden_key(payload, FORBIDDEN_WORKLOAD_KEYS)
    if workload_key is not None or compute_opt_in:
        return {"disposition": "refused", "reason": "compute_opt_in_required"}

    if target_collection in ("hardware_catalog", "software_catalog"):
        unit_key = _contains_forbidden_key(payload, FORBIDDEN_UNIT_OR_TENANT_KEYS)
        if unit_key is not None:
            return {"disposition": "refused", "reason": "catalog_unit_leak_refused", "key": unit_key}

    if target_collection == "user_data":
        if payload.get("catalog_id") is None and payload.get("match_confidence") is not None:
            return {"disposition": "refused", "reason": "unmatched_confidence_must_be_null"}

    return {"disposition": "accepted", "reason": "ok", "target_collection": target_collection}


@dataclass
class OrchestrationBoard:
    """Deterministic in-memory single-writer review workflow board."""

    spec: dict[str, Any]
    roles: dict[str, dict[str, Any]]
    records: dict[str, dict[str, Any]]
    seen_mutations: set[str] = field(default_factory=set)
    accepted_reviews: set[str] = field(default_factory=set)
    transition_log: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_fixture(cls, fixture: dict[str, Any]) -> OrchestrationBoard:
        roles = {role["role_id"]: copy.deepcopy(role) for role in fixture["roles"]}
        records = {rec["work_id"]: copy.deepcopy(rec) for rec in fixture["initial_board_state"]}
        return cls(spec=copy.deepcopy(fixture["typed_work_records_spec"]), roles=roles, records=records)

    def validate_disjoint_scopes(self) -> list[str]:
        """Verify all active records hold mutually disjoint artifact scopes."""
        errors: list[str] = []
        active = [
            rec
            for rec in self.records.values()
            if rec["status"] in ("status::in_progress", "status::blocked", "status::ready")
        ]
        seen_ids: set[str] = set()
        for rec in self.records.values():
            if rec["work_id"] in seen_ids:
                errors.append(f"duplicate_work_id:{rec['work_id']}")
            seen_ids.add(rec["work_id"])
            errors.extend(
                f"{rec['work_id']}:{err}" for err in validate_work_record(rec, self.spec)
            )
        for i, rec_a in enumerate(active):
            for rec_b in active[i + 1 :]:
                for path_a in rec_a["owned_artifacts"]:
                    for path_b in rec_b["owned_artifacts"]:
                        if _paths_overlap(path_a, path_b):
                            errors.append(
                                f"overlapping_artifact_scope:{rec_a['work_id']}:{rec_b['work_id']}:{path_a}"
                            )
        return errors

    def _log(
        self,
        mutation_id: str,
        work_id: str,
        actor: str,
        action: str,
        disposition: str,
        reason: str,
        silent_retry_attempted: bool = False,
    ) -> dict[str, Any]:
        owner_after = self.records[work_id]["writer"] if work_id in self.records else None
        entry = {
            "mutation_id": mutation_id,
            "work_id": work_id,
            "actor": actor,
            "action": action,
            "disposition": disposition,
            "reason": reason,
            "owner_after": owner_after,
            "silent_retry_attempted": silent_retry_attempted,
        }
        self.transition_log.append(entry)
        return entry

    def apply_step(self, step: dict[str, Any]) -> dict[str, Any]:
        """Execute one board mutation or read-only verification step."""
        mutation_id = str(step.get("mutation_id", ""))
        work_id = str(step.get("work_id", ""))
        actor = str(step.get("actor", ""))
        action = str(step.get("action", ""))

        if work_id not in self.records:
            return self._log(mutation_id, work_id, actor, action, "refused", "unknown_work_id")
        if actor not in self.roles:
            return self._log(mutation_id, work_id, actor, action, "refused", "unknown_actor")

        rec = self.records[work_id]
        role = self.roles[actor]

        if action == "restart_hydrate":
            # Restart reloads persisted state; blocked owner stays intact and seen mutations stay closed.
            reason = (
                "blocked_owner_preserved"
                if rec["status"] == "status::blocked"
                else "active_owner_preserved"
            )
            return self._log(mutation_id, work_id, actor, action, "preserved", reason)

        if mutation_id and mutation_id in self.seen_mutations:
            return self._log(
                mutation_id,
                work_id,
                actor,
                action,
                "refused",
                "duplicate_mutation_refused",
                silent_retry_attempted=False,
            )

        if mutation_id:
            self.seen_mutations.add(mutation_id)

        ceiling = role["permission_ceiling"]

        if action == "write_artifact":
            target_path = str(step.get("target_path", ""))
            if ceiling in READ_ONLY_CEILINGS:
                return self._log(
                    mutation_id, work_id, actor, action, "refused", "read_only_write_refused"
                )
            if ceiling == "orchestrator_dispatch_only":
                return self._log(
                    mutation_id, work_id, actor, action, "refused", "permission_ceiling_exceeded"
                )
            if rec["writer"] != actor:
                return self._log(mutation_id, work_id, actor, action, "refused", "competing_writer")
            if rec["status"] == "status::blocked":
                return self._log(mutation_id, work_id, actor, action, "refused", "work_is_blocked")
            if not any(_paths_overlap(target_path, p) for p in rec["owned_artifacts"]):
                return self._log(mutation_id, work_id, actor, action, "refused", "scope_violation")
            if target_path not in rec["evidence"]["changed_paths"]:
                rec["evidence"]["changed_paths"].append(target_path)
            rec["evidence"]["outcome"] = "written_pending_review"
            return self._log(mutation_id, work_id, actor, action, "accepted", "ok")

        if action == "report_blocked_gate":
            if rec["writer"] != actor and ceiling != "orchestrator_dispatch_only":
                return self._log(mutation_id, work_id, actor, action, "refused", "competing_writer")
            gate_id = str(step.get("gate_id", ""))
            gate_reason = str(step.get("gate_reason", ""))
            unblock_criteria = str(step.get("unblock_criteria", ""))
            if not gate_id or not gate_reason:
                return self._log(mutation_id, work_id, actor, action, "refused", "evidence_missing")
            rec["status"] = "status::blocked"
            rec["blocked_gate"] = {
                "gate_id": gate_id,
                "reason": gate_reason,
                "owner_unchanged": True,
                "unblock_criteria": unblock_criteria,
            }
            return self._log(mutation_id, work_id, actor, action, "blocked", gate_id)

        if action == "verify_review":
            if actor == rec["writer"]:
                return self._log(
                    mutation_id, work_id, actor, action, "refused", "self_review_forbidden"
                )
            if ceiling not in ("review_verify_only", "read_only"):
                return self._log(
                    mutation_id, work_id, actor, action, "refused", "permission_ceiling_exceeded"
                )
            if actor != rec["reviewer"]:
                return self._log(
                    mutation_id, work_id, actor, action, "refused", "unauthorized_reviewer"
                )
            if rec["status"] == "status::blocked":
                return self._log(mutation_id, work_id, actor, action, "refused", "work_is_blocked")
            verdict = step.get("verdict")
            if verdict != "accepted":
                return self._log(mutation_id, work_id, actor, action, "refused", "failed_review")
            rec["phase"] = "phase::review"
            rec["evidence"]["outcome"] = "independent_review_accepted"
            self.accepted_reviews.add(work_id)
            return self._log(
                mutation_id, work_id, actor, action, "accepted", "independent_review_accepted"
            )

        if action == "owner_signoff":
            if ceiling != "owner_signoff_authority":
                return self._log(mutation_id, work_id, actor, action, "refused", "actor_not_allowed")
            if work_id not in self.accepted_reviews:
                return self._log(mutation_id, work_id, actor, action, "refused", "evidence_missing")
            if rec["status"] == "status::blocked":
                return self._log(mutation_id, work_id, actor, action, "refused", "work_is_blocked")
            rec["status"] = "status::done"
            rec["phase"] = "phase::delivered"
            return self._log(
                mutation_id, work_id, actor, action, "accepted", "done_signoff_recorded"
            )

        return self._log(mutation_id, work_id, actor, action, "refused", "unknown_action")

    def snapshot(self) -> dict[str, Any]:
        """Serialize board state for restart persistence checks."""
        return {
            "spec": copy.deepcopy(self.spec),
            "roles": copy.deepcopy(self.roles),
            "records": copy.deepcopy(self.records),
            "seen_mutations": sorted(self.seen_mutations),
            "accepted_reviews": sorted(self.accepted_reviews),
            "transition_log": copy.deepcopy(self.transition_log),
        }

    @classmethod
    def restore(cls, data: dict[str, Any]) -> OrchestrationBoard:
        """Restore board state from a persisted snapshot."""
        return cls(
            spec=copy.deepcopy(data["spec"]),
            roles=copy.deepcopy(data["roles"]),
            records=copy.deepcopy(data["records"]),
            seen_mutations=set(data["seen_mutations"]),
            accepted_reviews=set(data["accepted_reviews"]),
            transition_log=copy.deepcopy(data["transition_log"]),
        )


def replay_tabletop_scenario(
    fixture: dict[str, Any], scenario: dict[str, Any]
) -> dict[str, Any]:
    """Replay a tabletop scenario from scratch and return step outcomes + final board."""
    board = OrchestrationBoard.from_fixture(fixture)
    scope_errors = board.validate_disjoint_scopes()
    if scope_errors:
        return {"valid": False, "scope_errors": scope_errors, "results": []}

    results: list[dict[str, Any]] = []
    for step in scenario.get("steps", []):
        if step.get("action") == "restart_hydrate":
            board = OrchestrationBoard.restore(board.snapshot())
        entry = board.apply_step(step)
        results.append(entry)
    return {"valid": True, "results": results, "board": board}
