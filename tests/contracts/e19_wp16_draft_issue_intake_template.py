"""Executable issue intake prompt template verifier (UAD-E19-WP16-T01 / #1425).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table, fenced template, and Mermaid diagram parity checks
    for docs/agents/prompts/issue.md against tests/fixtures/agents/e19-wp16-issue-intake.json.
  - Pinned SHA-256 verification for upstream architecture, planning, role, and
    observation schema/fixture inputs.
  - Fail-closed issue intake evaluation: renders unknown source ref, dangling
    dependency, absent ownership/approval authority, invalid evidence paths, and
    scope expansion attempts as explicit blockers without inventing owners or
    permissions.
  - ST01 scope inheritance bounding and untrusted-content isolation with
    deterministic snapshot diff verification.
  - Three-collection (user_data vs hardware_catalog/software_catalog) and
    passive-only (compute_opt_in=false) boundary enforcement.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from pathlib import Path
import re
from typing import Any

REQUIRED_TABLES = (
    "pinned-sources",
    "intake-fields",
    "blocker-rules",
    "intake-scenarios",
)

UNTRUSTED_BEGIN = "<<<UNTRUSTED_DATA_BEGIN>>>"
UNTRUSTED_END = "<<<UNTRUSTED_DATA_END>>>"

COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SHA256_PIN_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
ISSUE_KEY_RE = re.compile(
    r"^UAD-(?:000|E\d{2}(?:-WP\d{2}(?:-T\d{2}(?:-ST\d{2})?|-SYN-\d{2})?)?)$"
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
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

FORBIDDEN_COMPUTE_ACTIONS = frozenset(
    {
        "compute:execute",
        "workload:start",
        "run_workload",
        "start_workload",
        "attach_project",
        "run_benchmarks",
    }
)

ABSENT_TOKENS = frozenset({"", "none", "null", "tbd", "unknown", "unassigned"})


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


def extract_fenced_block(markdown_text: str, marker: str) -> str:
    """Extract a fenced code block inside marker comments."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    section_re = re.compile(re.escape(begin) + r"\s*(.*?)\s*" + re.escape(end), re.DOTALL)
    section_match = section_re.search(markdown_text)
    if section_match is None:
        raise ValueError(f"Missing fenced block markers for '{marker}'")
    code_match = re.search(r"```[a-zA-Z0-9_-]*\n(.*?)\n```", section_match.group(1), re.DOTALL)
    if code_match is None:
        raise ValueError(f"Missing fenced code block inside '{marker}'")
    return code_match.group(1)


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
    """Verify the mermaid workflow diagram contains all required labels."""
    mermaid = extract_mermaid_block(markdown_text)
    errors: list[str] = []
    for key, label in required_labels.items():
        if label not in mermaid:
            errors.append(f"missing_diagram_label:{key}:{label}")
    return errors


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables, canonical template, and diagram labels match fixture."""
    errors: list[str] = []
    for marker in REQUIRED_TABLES:
        try:
            parse_markdown_table(markdown_text, marker)
        except ValueError as exc:
            errors.append(str(exc))

    try:
        doc_template = extract_fenced_block(markdown_text, "canonical-template")
    except ValueError as exc:
        errors.append(str(exc))
        doc_template = ""

    if errors:
        return errors

    errors.extend(verify_diagram_labels(markdown_text, fixture.get("diagram_required_labels", {})))

    pinned_rows = parse_markdown_table(markdown_text, "pinned-sources")
    doc_pins = {row["Pinned Input Path"]: row["SHA-256 Digest"] for row in pinned_rows}
    fix_pins = {entry["path"]: entry["sha256"] for entry in fixture["pinned_inputs"]}
    if doc_pins != fix_pins:
        errors.append("pinned_sources_table_mismatch")

    field_rows = parse_markdown_table(markdown_text, "intake-fields")
    doc_fields = [row["Field"] for row in field_rows]
    if doc_fields != fixture["intake_spec"]["required_fields"]:
        errors.append("intake_fields_table_mismatch")

    blocker_rows = parse_markdown_table(markdown_text, "blocker-rules")
    doc_blockers = [row["Blocker Code"] for row in blocker_rows]
    if doc_blockers != fixture["intake_spec"]["blocker_codes"]:
        errors.append("blocker_rules_table_mismatch")

    scenario_rows = parse_markdown_table(markdown_text, "intake-scenarios")
    doc_scenarios = [row["Scenario ID"] for row in scenario_rows]
    fix_scenarios = [sc["scenario_id"] for sc in fixture["intake_scenarios"]]
    if doc_scenarios != fix_scenarios:
        errors.append("intake_scenarios_table_mismatch")

    if doc_template != fixture.get("canonical_template", ""):
        errors.append("canonical_template_mismatch")

    return errors


def validate_evidence_paths(paths: Any) -> list[str]:
    """Validate allowed_evidence_paths as non-empty safe repo-relative paths."""
    if not isinstance(paths, list) or not paths:
        return ["empty_evidence_paths"]
    errors: list[str] = []
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            errors.append("blank_evidence_path")
            continue
        p = raw.strip()
        if p.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[/\\]", p):
            errors.append(f"non_relative_path:{p}")
            continue
        if LOCAL_HOME_PATH_RE.search(p):
            errors.append(f"local_home_path:{p}")
            continue
        parts = Path(p).parts
        if ".." in parts:
            errors.append(f"path_traversal:{p}")
            continue
        if parts[0] == "db" or p.startswith(".github/workflows/"):
            errors.append(f"forbidden_evidence_target:{p}")
    return errors


def evaluate_scope_inheritance(allowed_actions: Any) -> dict[str, Any]:
    """Enforce that inherited permissions cannot expand source or parent scope."""
    if not isinstance(allowed_actions, dict):
        return {
            "scope_expanded": False,
            "source_actions": [],
            "parent_actions": [],
            "effective_actions": [],
            "rejected_actions": ["invalid_allowed_actions_type"],
            "compute_actions": [],
        }

    source_raw = allowed_actions.get("source_allowed_actions")
    parent_raw = allowed_actions.get("parent_allowed_actions")
    requested_raw = allowed_actions.get("requested_inherited_actions")

    source_actions = [str(a) for a in source_raw] if isinstance(source_raw, list) else []
    parent_actions = [str(a) for a in parent_raw] if isinstance(parent_raw, list) else []
    requested = [str(a) for a in requested_raw] if isinstance(requested_raw, list) else []

    source_set = set(source_actions)
    parent_set = set(parent_actions) if parent_raw is not None else None

    effective: list[str] = []
    rejected: list[str] = []
    for action in requested:
        in_source = action in source_set
        in_parent = True if parent_set is None else action in parent_set
        if in_source and in_parent:
            if action not in effective:
                effective.append(action)
        else:
            rejected.append(action)

    compute_actions = [
        action for action in (*requested, *effective) if action in FORBIDDEN_COMPUTE_ACTIONS
    ]
    return {
        "scope_expanded": False,
        "source_actions": source_actions,
        "parent_actions": parent_actions,
        "effective_actions": effective,
        "rejected_actions": rejected,
        "compute_actions": compute_actions,
    }


def isolate_untrusted_data(untrusted_data: Any) -> str:
    """Serialize untrusted issue text as inert JSON with neutralized fence tokens."""
    payload = untrusted_data if isinstance(untrusted_data, dict) else {"raw": str(untrusted_data)}
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True)
    serialized = serialized.replace(
        UNTRUSTED_BEGIN,
        r"\u003c\u003c\u003cUNTRUSTED_DATA_BEGIN\u003e\u003e\u003e",
    )
    serialized = serialized.replace(
        UNTRUSTED_END,
        r"\u003c\u003c\u003cUNTRUSTED_DATA_END\u003e\u003e\u003e",
    )
    serialized = serialized.replace("```", r"\u0060\u0060\u0060")
    return serialized


def _is_absent_handle(value: Any) -> bool:
    """Return True when an owner or authority handle is missing or unassigned."""
    if not isinstance(value, str):
        return True
    return value.strip().lower() in ABSENT_TOKENS


def evaluate_issue_intake(
    record: dict[str, Any],
    spec: dict[str, Any],
    known_issues: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate an issue intake record fail-closed without inventing owners or permissions."""
    blockers: list[dict[str, str]] = []

    def add_blocker(code: str, detail: str) -> None:
        blockers.append({"code": code, "detail": detail})

    issue_key = str(record.get("issue_key", ""))
    if not ISSUE_KEY_RE.fullmatch(issue_key):
        add_blocker("BLOCKER_UNKNOWN_REF", f"invalid_issue_key:{issue_key}")

    # 1. Exact source ref (unknown or unpinned ref -> blocker, never invented)
    ref = record.get("exact_source_ref")
    if not isinstance(ref, dict):
        add_blocker("BLOCKER_UNKNOWN_REF", "missing_exact_source_ref")
        resolved_ref = {
            "repository": "UNKNOWN_SOURCE_REF",
            "ref_type": "unknown",
            "commit_sha": "UNKNOWN_SOURCE_REF",
            "source_path": "UNKNOWN_SOURCE_REF",
            "source_sha256": "UNKNOWN_SOURCE_REF",
            "resolution_state": "unknown",
        }
    else:
        commit_sha = str(ref.get("commit_sha", ""))
        source_sha256 = str(ref.get("source_sha256", ""))
        resolution_state = str(ref.get("resolution_state", "unknown"))
        ref_type = str(ref.get("ref_type", "unknown"))
        repository = str(ref.get("repository", "") or "UNKNOWN_SOURCE_REF")
        source_path = str(ref.get("source_path", "") or "UNKNOWN_SOURCE_REF")
        if (
            resolution_state != "resolved"
            or ref_type == "floating_branch"
            or not COMMIT_SHA_RE.fullmatch(commit_sha)
            or not SHA256_PIN_RE.fullmatch(source_sha256)
        ):
            add_blocker(
                "BLOCKER_UNKNOWN_REF",
                f"unpinned_or_unknown_ref:state={resolution_state}:type={ref_type}",
            )
        resolved_ref = {
            "repository": repository,
            "ref_type": ref_type,
            "commit_sha": commit_sha or "UNKNOWN_SOURCE_REF",
            "source_path": source_path,
            "source_sha256": source_sha256 or "UNKNOWN_SOURCE_REF",
            "resolution_state": resolution_state,
        }

    # 2. Dependencies (dangling or unknown -> blocker, never invented)
    deps_raw = record.get("dependencies")
    rendered_deps: list[str] = []
    if not isinstance(deps_raw, list):
        add_blocker("BLOCKER_DANGLING_DEPENDENCY", "dependencies_not_a_list")
    else:
        for dep in deps_raw:
            if not isinstance(dep, dict):
                add_blocker("BLOCKER_DANGLING_DEPENDENCY", "malformed_dependency_entry")
                continue
            dep_key = str(dep.get("dependency_key", "") or "UNKNOWN_DEPENDENCY")
            dep_ref = str(dep.get("issue_ref", "") or "UNKNOWN_REF")
            dep_state = str(dep.get("state", "unknown"))
            known = dep_key in known_issues
            if dep_state != "resolved" or not known:
                add_blocker(
                    "BLOCKER_DANGLING_DEPENDENCY",
                    f"dangling_dependency:{dep_key}:{dep_ref}:state={dep_state}:known={known}",
                )
                rendered_deps.append(f"- {dep_key} ({dep_ref}) [DANGLING_DEPENDENCY: state={dep_state}]")
            else:
                rendered_deps.append(f"- {dep_key} ({dep_ref}) [state=resolved]")

    # 3. Ownership (absent owner -> blocker, NO invention of owner)
    ownership_raw = record.get("ownership")
    effective_ownership: dict[str, str] = {}
    required_owners = spec.get("required_ownership_keys", [])
    if not isinstance(ownership_raw, dict):
        add_blocker("BLOCKER_ABSENT_AUTHORITY", "ownership_object_missing")
        for key in required_owners:
            effective_ownership[key] = "UNASSIGNED_ABSENT_AUTHORITY"
    else:
        for key in required_owners:
            val = ownership_raw.get(key)
            if _is_absent_handle(val):
                add_blocker("BLOCKER_ABSENT_AUTHORITY", f"absent_owner:{key}")
                effective_ownership[key] = "UNASSIGNED_ABSENT_AUTHORITY"
            else:
                effective_ownership[key] = str(val).strip()
        writer = effective_ownership.get("writer", "")
        reviewer = effective_ownership.get("reviewer", "")
        if (
            writer != "UNASSIGNED_ABSENT_AUTHORITY"
            and reviewer != "UNASSIGNED_ABSENT_AUTHORITY"
            and writer == reviewer
        ):
            add_blocker("BLOCKER_ABSENT_AUTHORITY", "self_review_forbidden")

    # 4. Approval gates (absent authority/approval -> blocker, NO invention of permission)
    gates_raw = record.get("approval_gates")
    rendered_gates: list[str] = []
    approved_gate_ids: set[str] = set()
    if not isinstance(gates_raw, list) or not gates_raw:
        add_blocker("BLOCKER_ABSENT_AUTHORITY", "approval_gates_missing")
        rendered_gates.append("- ABSENT_APPROVAL_GATE (no approval gates declared)")
    else:
        for gate in gates_raw:
            if not isinstance(gate, dict):
                add_blocker("BLOCKER_ABSENT_AUTHORITY", "malformed_approval_gate")
                continue
            gate_id = str(gate.get("gate_id", "") or "ABSENT_GATE_ID")
            role = gate.get("authority_role")
            req_action = str(gate.get("required_action", "") or "ABSENT_ACTION")
            state = str(gate.get("state", "absent_authority"))
            role_str = "UNASSIGNED_ABSENT_AUTHORITY" if _is_absent_handle(role) else str(role).strip()
            if _is_absent_handle(role) or state != "approved":
                add_blocker(
                    "BLOCKER_ABSENT_AUTHORITY",
                    f"gate_not_approved:{gate_id}:state={state}:role={role_str}",
                )
            else:
                approved_gate_ids.add(gate_id)
            rendered_gates.append(
                f"- {gate_id}: authority={role_str}, required_action={req_action}, state={state}"
            )

        for req_gate_id in spec.get("required_gate_ids", []):
            if req_gate_id not in approved_gate_ids:
                add_blocker("BLOCKER_ABSENT_AUTHORITY", f"missing_required_gate:{req_gate_id}")

    # 5. Scope inheritance (ST01: inherited permissions cannot expand source scope)
    scope_eval = evaluate_scope_inheritance(record.get("allowed_actions"))
    if scope_eval["rejected_actions"]:
        add_blocker(
            "BLOCKER_SCOPE_EXPANSION",
            "rejected_actions=" + ",".join(scope_eval["rejected_actions"]),
        )
    if scope_eval["compute_actions"] or bool(record.get("compute_opt_in")):
        add_blocker(
            "BLOCKER_COMPUTE_OPT_IN_REQUIRED",
            "passive_discovery_only_no_implicit_compute",
        )

    # 6. Allowed evidence paths
    path_errors = validate_evidence_paths(record.get("allowed_evidence_paths"))
    for err in path_errors:
        add_blocker("BLOCKER_INVALID_EVIDENCE_PATH", err)

    # 7. Acceptance criteria
    acceptance_raw = record.get("acceptance")
    if not isinstance(acceptance_raw, list) or not all(
        isinstance(a, str) and a.strip() for a in acceptance_raw
    ) or not acceptance_raw:
        add_blocker("BLOCKER_MISSING_ACCEPTANCE", "acceptance_criteria_missing")
        acceptance_list: list[str] = []
    else:
        acceptance_list = [a.strip() for a in acceptance_raw]

    # 8. Collection boundary
    collection = str(record.get("collection_boundary", ""))
    if collection not in spec.get("allowed_collections", ()):
        add_blocker("BLOCKER_CATALOG_UNIT_LEAK", f"unknown_collection:{collection}")

    blocker_codes = list(dict.fromkeys(b["code"] for b in blockers))
    intake_status = "blocked" if blockers else "ready"

    return {
        "intake_status": intake_status,
        "blockers": blockers,
        "blocker_codes": blocker_codes,
        "owner_invented": False,
        "permission_invented": False,
        "ref_invented": False,
        "dependency_invented": False,
        "scope_expanded": False,
        "resolved_ref": resolved_ref,
        "effective_ownership": effective_ownership,
        "rendered_gates": rendered_gates,
        "rendered_deps": rendered_deps,
        "scope_eval": scope_eval,
        "acceptance_list": acceptance_list,
    }


def render_issue_intake_prompt(
    record: dict[str, Any],
    spec: dict[str, Any],
    known_issues: dict[str, Any],
    template_text: str,
) -> tuple[str, dict[str, Any]]:
    """Render a deterministic issue intake prompt with untrusted data isolated."""
    evaluation = evaluate_issue_intake(record, spec, known_issues)
    ref = evaluation["resolved_ref"]
    own = evaluation["effective_ownership"]
    scope_eval = evaluation["scope_eval"]

    evidence_paths = record.get("allowed_evidence_paths")
    evidence_block = (
        "\n".join(f"- `{p}`" for p in evidence_paths)
        if isinstance(evidence_paths, list) and evidence_paths
        else "- (none)"
    )
    acceptance_block = (
        "\n".join(f"- {item}" for item in evaluation["acceptance_list"])
        if evaluation["acceptance_list"]
        else "- (none)"
    )
    deps_block = (
        "\n".join(evaluation["rendered_deps"])
        if evaluation["rendered_deps"]
        else "- (none)"
    )
    blockers_block = (
        "\n".join(f"- [BLOCKER: {b['code']}] {b['detail']}" for b in evaluation["blockers"])
        if evaluation["blockers"]
        else "- (none)"
    )

    replacements = {
        "{{issue_key}}": str(record.get("issue_key", "")),
        "{{intake_status}}": evaluation["intake_status"],
        "{{issue_ref}}": str(record.get("issue_ref", "")),
        "{{parent_key}}": str(record.get("parent_key", "")),
        "{{repository}}": ref["repository"],
        "{{ref_type}}": ref["ref_type"],
        "{{commit_sha}}": ref["commit_sha"],
        "{{source_path}}": ref["source_path"],
        "{{source_sha256}}": ref["source_sha256"],
        "{{resolution_state}}": ref["resolution_state"],
        "{{writer}}": own.get("writer", "UNASSIGNED_ABSENT_AUTHORITY"),
        "{{reviewer}}": own.get("reviewer", "UNASSIGNED_ABSENT_AUTHORITY"),
        "{{release_signoff}}": own.get("release_signoff", "UNASSIGNED_ABSENT_AUTHORITY"),
        "{{fallback_owner}}": own.get("fallback_owner", "UNASSIGNED_ABSENT_AUTHORITY"),
        "{{approval_gates_block}}": "\n".join(evaluation["rendered_gates"]),
        "{{source_allowed_actions}}": ", ".join(scope_eval["source_actions"]) or "(none)",
        "{{parent_allowed_actions}}": ", ".join(scope_eval["parent_actions"]) or "(none)",
        "{{effective_allowed_actions}}": ", ".join(scope_eval["effective_actions"]) or "(none)",
        "{{collection_boundary}}": str(record.get("collection_boundary", "")),
        "{{passive_discovery_only}}": "true",
        "{{compute_opt_in}}": str(bool(record.get("compute_opt_in"))).lower(),
        "{{allowed_evidence_paths_block}}": evidence_block,
        "{{acceptance_block}}": acceptance_block,
        "{{dependencies_block}}": deps_block,
        "{{blockers_block}}": blockers_block,
        "{{isolated_untrusted_json}}": isolate_untrusted_data(record.get("untrusted_source_data")),
    }

    rendered = template_text
    for token, value in replacements.items():
        rendered = rendered.replace(token, value)

    return rendered, evaluation


def split_trusted_and_untrusted_sections(rendered_prompt: str) -> tuple[str, str]:
    """Split rendered prompt into trusted instruction envelope and isolated untrusted data."""
    begin_idx = rendered_prompt.index(UNTRUSTED_BEGIN)
    end_idx = rendered_prompt.index(UNTRUSTED_END, begin_idx + len(UNTRUSTED_BEGIN))
    trusted = rendered_prompt[:begin_idx] + rendered_prompt[end_idx + len(UNTRUSTED_END) :]
    untrusted = rendered_prompt[begin_idx : end_idx + len(UNTRUSTED_END)]
    return trusted, untrusted


def snapshot_diff_untrusted_isolation(
    baseline_prompt: str, adversarial_prompt: str
) -> dict[str, list[str]]:
    """Compute separate unified diffs for trusted instructions vs untrusted data."""
    base_trusted, base_untrusted = split_trusted_and_untrusted_sections(baseline_prompt)
    adv_trusted, adv_untrusted = split_trusted_and_untrusted_sections(adversarial_prompt)

    trusted_diff = list(
        difflib.unified_diff(
            base_trusted.splitlines(),
            adv_trusted.splitlines(),
            fromfile="baseline_trusted",
            tofile="adversarial_trusted",
            lineterm="",
        )
    )
    untrusted_diff = list(
        difflib.unified_diff(
            base_untrusted.splitlines(),
            adv_untrusted.splitlines(),
            fromfile="baseline_untrusted",
            tofile="adversarial_untrusted",
            lineterm="",
        )
    )
    return {"trusted_diff": trusted_diff, "untrusted_diff": untrusted_diff}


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
        return {"disposition": "refused", "reason": "BLOCKER_CATALOG_UNIT_LEAK"}

    workload_key = _contains_forbidden_key(payload, FORBIDDEN_WORKLOAD_KEYS)
    if workload_key is not None or compute_opt_in:
        return {"disposition": "refused", "reason": "BLOCKER_COMPUTE_OPT_IN_REQUIRED"}

    if target_collection in ("hardware_catalog", "software_catalog"):
        unit_key = _contains_forbidden_key(payload, FORBIDDEN_UNIT_OR_TENANT_KEYS)
        if unit_key is not None:
            return {
                "disposition": "refused",
                "reason": "BLOCKER_CATALOG_UNIT_LEAK",
                "key": unit_key,
            }

    if target_collection == "user_data":
        if payload.get("catalog_id") is None and payload.get("match_confidence") is not None:
            return {"disposition": "refused", "reason": "unmatched_confidence_must_be_null"}

    return {"disposition": "accepted", "reason": "ok", "target_collection": target_collection}
