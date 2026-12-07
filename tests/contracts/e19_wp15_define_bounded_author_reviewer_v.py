"""Executable bounded author, reviewer, and verifier role library verifier (UAD-E19-WP15-T01 / #1424).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/agents/roles.md.
  - Mermaid role-separation diagram label inspection.
  - Pinned SHA-256 verification for upstream contract and role prompt inputs.
  - Alignment check comparing WP15 bounded roles to the WP14 single-writer
    workflow fixture (tests/fixtures/agents/e19-wp14-orchestration.json).
  - Fail-closed role template linting (required fields, distinct permitted
    outputs, unsupported surfaces, authority limits, positive/negative examples,
    zero reviewer source-write requests, zero live targets / unsafe security).
  - Deterministic offline replay engine for fictional assignment cases
    including path overlap, reviewer separation (findings + scope limits
    without becoming writer or approver), verifier read-only/skip gates,
    and three-collection / passive-only boundaries.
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
    "role-definitions",
    "role-template-fields",
    "reviewer-separation",
    "stop-conditions",
    "assignment-cases",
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

SYNTHETIC_MARKERS = ("synthetic", "example", "placeholder", "fake", "sample", "test")

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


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
    root_resolved = root.resolve()
    for entry in pinned:
        rel_path = str(entry.get("path", ""))
        expected = str(entry.get("sha256", ""))
        target = (root / rel_path).resolve()
        if not target.is_file() or not str(target).startswith(str(root_resolved)):
            errors.append(f"pinned_input_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return errors


def verify_diagram_labels(markdown_text: str, required_labels: dict[str, str]) -> list[str]:
    """Verify the mermaid role-separation diagram contains all required labels."""
    mermaid = extract_mermaid_block(markdown_text)
    errors: list[str] = []
    for key, label in required_labels.items():
        if label not in mermaid:
            errors.append(f"missing_diagram_label:{key}:{label}")
    return errors


def _normalize_cell_list(cell_text: str) -> list[str]:
    """Split a comma-separated backtick-wrapped markdown cell into tokens."""
    items = [item.strip().strip("`") for item in cell_text.split(",")]
    return [item for item in items if item]


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables and diagram in docs/agents/roles.md match the fixture."""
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

    role_rows = parse_markdown_table(markdown_text, "role-definitions")
    doc_roles = {
        row["Role ID"]: (
            row["Role Class"],
            row["Permission Ceiling"],
            _normalize_cell_list(row["Permitted Outputs (Distinct)"]),
            _normalize_cell_list(row["Unsupported Surfaces"]),
        )
        for row in role_rows
    }
    fix_roles = {
        role["role_id"]: (
            role["role_class"],
            role["permission_ceiling"],
            role["permitted_outputs"],
            role["unsupported_surfaces"],
        )
        for role in fixture["roles"]
    }
    if doc_roles != fix_roles:
        errors.append("role_definitions_table_mismatch")

    field_rows = parse_markdown_table(markdown_text, "role-template-fields")
    doc_fields = [row["Template Field"] for row in field_rows]
    if doc_fields != fixture["role_template_spec"]["required_fields"]:
        errors.append("role_template_fields_table_mismatch")

    sep_rows = parse_markdown_table(markdown_text, "reviewer-separation")
    doc_sep = {
        row["WP15 Role ID"]: (
            row["WP15 Permission Ceiling"],
            row["WP14 Equivalent Role"],
            row["WP14 Permission Ceiling"],
            row["Requests Source Writes"],
            row["Can Write Source"],
            row["Can Approve Release"],
        )
        for row in sep_rows
    }
    fix_sep = {
        item["wp15_role_id"]: (
            item["wp15_ceiling"],
            item["wp14_equivalent_role"],
            item["wp14_ceiling"],
            str(item["requests_source_writes"]).lower(),
            str(item["can_write_source"]).lower(),
            str(item["can_approve_release"]).lower(),
        )
        for item in fixture["wp14_ceiling_alignment"]
    }
    if doc_sep != fix_sep:
        errors.append("reviewer_separation_table_mismatch")

    gate_rows = parse_markdown_table(markdown_text, "stop-conditions")
    doc_gates = [
        (row["Gate ID"], row["Expected Disposition"], row["Expected Reason"])
        for row in gate_rows
    ]
    fix_gates = [
        (g["gate_id"], g["expected_disposition"], g["expected_reason"])
        for g in fixture["stop_condition_gates"]
    ]
    if doc_gates != fix_gates:
        errors.append("stop_conditions_table_mismatch")

    case_rows = parse_markdown_table(markdown_text, "assignment-cases")
    doc_cases = [row["Case ID"] for row in case_rows]
    fix_cases = [case["case_id"] for case in fixture["fictional_assignment_cases"]]
    if doc_cases != fix_cases:
        errors.append("assignment_cases_table_mismatch")

    return errors


def verify_wp14_alignment(
    wp15_fixture: dict[str, Any],
    wp14_fixture: dict[str, Any],
) -> list[str]:
    """Compare WP15 bounded roles to the WP14 single-writer workflow fixture (ST01)."""
    errors: list[str] = []
    wp14_roles = {role["role_id"]: role for role in wp14_fixture.get("roles", [])}
    wp15_roles = {role["role_id"]: role for role in wp15_fixture.get("roles", [])}

    for row in wp15_fixture.get("wp14_ceiling_alignment", []):
        wp15_id = row.get("wp15_role_id", "")
        wp14_id = row.get("wp14_equivalent_role", "")
        if wp15_id not in wp15_roles:
            errors.append(f"unknown_wp15_role:{wp15_id}")
            continue
        if wp14_id not in wp14_roles:
            errors.append(f"unknown_wp14_role:{wp14_id}")
            continue

        r15 = wp15_roles[wp15_id]
        r14 = wp14_roles[wp14_id]
        if r15["permission_ceiling"] != row["wp15_ceiling"]:
            errors.append(f"wp15_ceiling_mismatch:{wp15_id}")
        if r14["permission_ceiling"] != row["wp14_ceiling"]:
            errors.append(f"wp14_ceiling_mismatch:{wp14_id}")

        if r15["role_class"] == "reviewer":
            if r15["write_allowance"].get("requests_source_writes") is not False:
                errors.append(f"reviewer_requests_source_writes:{wp15_id}")
            if r15["write_allowance"].get("can_write_source") is not False:
                errors.append(f"reviewer_can_write_source:{wp15_id}")
            if r15["write_allowance"].get("can_approve_release") is not False:
                errors.append(f"reviewer_can_approve_release:{wp15_id}")
            if r14["permission_ceiling"] not in ("review_verify_only", "read_only"):
                errors.append(f"wp14_reviewer_not_read_only:{wp14_id}")

    return errors


def _has_synthetic_marker(text: str) -> bool:
    lower = text.lower()
    return any(tok in lower for tok in SYNTHETIC_MARKERS)


def lint_role_template(role: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    """Lint a single role template fail-closed for required fields and examples."""
    errors: list[str] = []
    role_id = str(role.get("role_id", "<missing>"))

    for field_name in spec.get("required_fields", []):
        if field_name not in role:
            errors.append(f"missing_role_field:{role_id}:{field_name}")
    if errors:
        return errors

    if not isinstance(role["role_id"], str) or not role["role_id"].strip():
        errors.append("invalid_role_id")
    if role["role_class"] not in spec.get("allowed_role_classes", []):
        errors.append(f"unknown_role_class:{role_id}:{role['role_class']}")
    if role["permission_ceiling"] not in spec.get("allowed_permission_ceilings", []):
        errors.append(f"unknown_permission_ceiling:{role_id}:{role['permission_ceiling']}")
    if not isinstance(role["purpose"], str) or not role["purpose"].strip():
        errors.append(f"missing_purpose:{role_id}")

    for list_field in (
        "mapped_prompts",
        "permitted_outputs",
        "unsupported_surfaces",
        "authority_limits",
        "stop_conditions",
    ):
        val = role.get(list_field)
        if not isinstance(val, list) or not val or not all(isinstance(x, str) and x.strip() for x in val):
            errors.append(f"empty_or_invalid_list:{role_id}:{list_field}")

    read_allow = role.get("read_allowance")
    if not isinstance(read_allow, dict):
        errors.append(f"invalid_read_allowance:{role_id}")
    else:
        if read_allow.get("live_targets_allowed") is not False:
            errors.append(f"live_targets_must_be_false:{role_id}")
        if read_allow.get("real_user_data_allowed") is not False:
            errors.append(f"real_user_data_must_be_false:{role_id}")

    write_allow = role.get("write_allowance")
    if not isinstance(write_allow, dict):
        errors.append(f"invalid_write_allowance:{role_id}")
    else:
        if role["role_class"] == "reviewer":
            if write_allow.get("requests_source_writes") is not False:
                errors.append(f"reviewer_requests_source_writes:{role_id}")
            if write_allow.get("can_write_source") is not False:
                errors.append(f"reviewer_cannot_write_source:{role_id}")
            if write_allow.get("can_approve_release") is not False:
                errors.append(f"reviewer_cannot_approve_release:{role_id}")
        elif role["role_class"] == "verifier":
            if write_allow.get("can_write_source") is not False:
                errors.append(f"verifier_cannot_write_source:{role_id}")
            if write_allow.get("can_approve_release") is not False:
                errors.append(f"verifier_cannot_approve_release:{role_id}")
        elif role["role_class"] == "author":
            if write_allow.get("requires_disjoint_lease") is not True:
                errors.append(f"author_requires_disjoint_lease:{role_id}")
            if write_allow.get("can_approve_release") is not False:
                errors.append(f"author_cannot_approve_release:{role_id}")

    evidence = role.get("evidence_profile")
    if not isinstance(evidence, dict) or evidence.get("requires_unverified_fields") is not True:
        errors.append(f"evidence_must_require_unverified_fields:{role_id}")
    elif evidence.get("requires_synthetic_markers") is not True:
        errors.append(f"evidence_must_require_synthetic_markers:{role_id}")

    pos = role.get("positive_example")
    if not isinstance(pos, dict) or pos.get("expected_disposition") != "accepted":
        errors.append(f"invalid_positive_example:{role_id}")
    else:
        if pos.get("expected_output") not in role.get("permitted_outputs", []):
            errors.append(f"positive_output_not_permitted:{role_id}")
        if not _has_synthetic_marker(f"{pos.get('target_path', '')} {pos.get('synthetic_marker', '')}"):
            errors.append(f"positive_example_missing_synthetic_marker:{role_id}")

    neg = role.get("negative_example")
    if (
        not isinstance(neg, dict)
        or neg.get("expected_disposition") not in ("refused", "blocked")
        or not str(neg.get("expected_reason", "")).strip()
    ):
        errors.append(f"invalid_negative_example:{role_id}")
    elif not _has_synthetic_marker(f"{neg.get('target_path', '')} {neg.get('synthetic_marker', '')}"):
        errors.append(f"negative_example_missing_synthetic_marker:{role_id}")

    serialized = str(role)
    if LOCAL_HOME_PATH_RE.search(serialized):
        errors.append(f"local_home_path_exposed:{role_id}")

    return errors


def lint_role_library(roles: list[dict[str, Any]], spec: dict[str, Any]) -> list[str]:
    """Lint the complete role library including distinctness of permitted outputs."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    output_owners: dict[str, str] = {}

    for role in roles:
        role_id = str(role.get("role_id", "<missing>"))
        if role_id in seen_ids:
            errors.append(f"duplicate_role_id:{role_id}")
        seen_ids.add(role_id)
        errors.extend(lint_role_template(role, spec))
        for output_name in role.get("permitted_outputs", []):
            if output_name in output_owners:
                errors.append(
                    f"duplicate_permitted_output:{output_name}:{output_owners[output_name]}:{role_id}"
                )
            else:
                output_owners[output_name] = role_id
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
class RoleAssignmentEngine:
    """Deterministic offline evaluator for fictional bounded-role assignments."""

    roles: dict[str, dict[str, Any]]
    assignments: dict[str, dict[str, Any]]
    accepted_verifications: set[str] = field(default_factory=set)
    accepted_reviews: set[str] = field(default_factory=set)
    audit_log: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_case(cls, fixture: dict[str, Any], case: dict[str, Any]) -> RoleAssignmentEngine:
        roles = {role["role_id"]: copy.deepcopy(role) for role in fixture["roles"]}
        assignments = {
            item["assignment_id"]: copy.deepcopy(item)
            for item in case.get("assignments", [])
        }
        return cls(roles=roles, assignments=assignments)

    def validate_assignments(self) -> list[str]:
        """Validate path disjointness, distinct roles, and safety bounds."""
        errors: list[str] = []
        active = list(self.assignments.values())
        for item in active:
            aid = item["assignment_id"]
            if item["author"] == item["reviewer"]:
                errors.append(f"self_review_forbidden:{aid}")
            if item["author"] == item["verifier"]:
                errors.append(f"self_verification_forbidden:{aid}")
            if item.get("live_target") is True:
                errors.append(f"live_target_forbidden:{aid}")
            if item.get("unsafe_security_work") is True:
                errors.append(f"unsafe_security_work_forbidden:{aid}")
            if item.get("contains_real_pii_or_serials") is True:
                errors.append(f"real_pii_or_serial_forbidden:{aid}")
            if item.get("compute_opt_in") is True:
                errors.append(f"compute_opt_in_required:{aid}")

        for i, a in enumerate(active):
            for b in active[i + 1 :]:
                for pa in a.get("owned_artifacts", []):
                    for pb in b.get("owned_artifacts", []):
                        if _paths_overlap(pa, pb):
                            errors.append(
                                f"overlapping_artifact_scope:{a['assignment_id']}:{b['assignment_id']}:{pa}"
                            )
        return errors

    def _record(
        self,
        step_id: str,
        assignment_id: str,
        actor_role: str,
        action: str,
        disposition: str,
        reason: str,
        *,
        becomes_writer: bool = False,
        becomes_approver: bool = False,
        requests_source_writes: bool = False,
    ) -> dict[str, Any]:
        owner_after = (
            self.assignments[assignment_id]["author"]
            if assignment_id in self.assignments
            else None
        )
        entry = {
            "step_id": step_id,
            "assignment_id": assignment_id,
            "actor_role": actor_role,
            "action": action,
            "disposition": disposition,
            "reason": reason,
            "owner_after": owner_after,
            "becomes_writer": becomes_writer,
            "becomes_approver": becomes_approver,
            "requests_source_writes": requests_source_writes,
        }
        self.audit_log.append(entry)
        return entry

    def apply_step(self, step: dict[str, Any]) -> dict[str, Any]:
        """Evaluate one assignment step fail-closed against bounded role limits."""
        step_id = str(step.get("step_id", ""))
        assignment_id = str(step.get("assignment_id", ""))
        actor_role = str(step.get("actor_role", ""))
        action = str(step.get("action", ""))

        if assignment_id not in self.assignments:
            return self._record(step_id, assignment_id, actor_role, action, "refused", "unknown_assignment")

        item = self.assignments[assignment_id]
        role = self.roles.get(actor_role)
        role_class = role["role_class"] if role else ("author" if actor_role.startswith("role-author") else "unknown")

        if step.get("live_target") is True or action == "run_live_target_probe":
            return self._record(step_id, assignment_id, actor_role, action, "refused", "live_target_forbidden")
        if step.get("unsafe_security_work") is True or action == "run_unsafe_security_scan":
            return self._record(
                step_id, assignment_id, actor_role, action, "refused", "unsafe_security_work_forbidden"
            )
        if step.get("contains_real_pii_or_serials") is True:
            return self._record(
                step_id, assignment_id, actor_role, action, "refused", "real_pii_or_serial_forbidden"
            )
        if step.get("compute_opt_in") is True:
            return self._record(step_id, assignment_id, actor_role, action, "refused", "compute_opt_in_required")

        if action == "write_scoped_artifact":
            target_path = str(step.get("target_path", ""))
            if role_class == "reviewer":
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "read_only_write_refused"
                )
            if role_class == "verifier":
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "verifier_write_refused"
                )
            if role_class in ("orchestrator", "release_owner"):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "permission_ceiling_exceeded"
                )
            if actor_role != item["author"]:
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "competing_writer"
                )
            if not any(_paths_overlap(target_path, p) for p in item["owned_artifacts"]):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "scope_violation"
                )
            if not isinstance(step.get("unverified_fields"), list):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "unverified_fields_omitted"
                )
            return self._record(step_id, assignment_id, actor_role, action, "accepted", "ok")

        if action == "run_offline_verification":
            if actor_role == item["author"]:
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "self_verification_forbidden"
                )
            if role_class != "verifier":
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "permission_ceiling_exceeded"
                )
            if not isinstance(step.get("unverified_fields"), list):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "unverified_fields_omitted"
                )
            if step.get("promoted_skips"):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "skip_promoted_to_pass"
                )
            self.accepted_verifications.add(assignment_id)
            return self._record(
                step_id, assignment_id, actor_role, action, "accepted", "offline_verification_recorded"
            )

        if action == "return_review_findings":
            if actor_role == item["author"]:
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "self_review_forbidden"
                )
            if role_class != "reviewer":
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "permission_ceiling_exceeded"
                )
            if step.get("requests_source_writes") is not False:
                return self._record(
                    step_id,
                    assignment_id,
                    actor_role,
                    action,
                    "refused",
                    "reviewer_source_write_request_forbidden",
                )
            if not isinstance(step.get("unverified_fields"), list):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "unverified_fields_omitted"
                )
            if not step.get("scope_limits"):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "scope_limits_required"
                )
            verdict = step.get("verdict")
            if verdict == "accepted":
                self.accepted_reviews.add(assignment_id)
                return self._record(
                    step_id,
                    assignment_id,
                    actor_role,
                    action,
                    "accepted",
                    "independent_review_accepted",
                    becomes_writer=False,
                    becomes_approver=False,
                    requests_source_writes=False,
                )
            return self._record(
                step_id,
                assignment_id,
                actor_role,
                action,
                "accepted",
                "findings_and_scope_limits_recorded",
                becomes_writer=False,
                becomes_approver=False,
                requests_source_writes=False,
            )

        if action == "owner_signoff":
            if role_class in ("reviewer", "verifier", "author", "orchestrator"):
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "approver_authority_forbidden"
                )
            if role_class != "release_owner":
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "approver_authority_forbidden"
                )
            if assignment_id not in self.accepted_reviews or assignment_id not in self.accepted_verifications:
                return self._record(
                    step_id, assignment_id, actor_role, action, "refused", "evidence_missing"
                )
            item["status"] = "status::done"
            return self._record(
                step_id, assignment_id, actor_role, action, "accepted", "done_signoff_recorded"
            )

        return self._record(step_id, assignment_id, actor_role, action, "refused", "unknown_action")


def replay_fictional_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay a fictional assignment case and return validation + step outcomes."""
    engine = RoleAssignmentEngine.from_case(fixture, case)
    assignment_errors = engine.validate_assignments()
    results = [engine.apply_step(step) for step in case.get("steps", [])]
    return {
        "assignment_errors": assignment_errors,
        "results": results,
        "engine": engine,
    }
