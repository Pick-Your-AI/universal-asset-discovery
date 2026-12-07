"""Executable unit-of-work contract template verifier (UAD-E19-WP17-T01 / #1426).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction, template block checks, and doc-to-fixture
    parity for docs/agents/prompts/task.md.
  - Markdown relative link validation and repo hygiene checks.
  - Pinned SHA-256 verification for upstream contract and prompt inputs.
  - Unit-of-work contract rendering and fail-closed validation:
    parent issue + exact source revision pin, single write-path set, path
    subsetting and permission-broadening refusal (ST01), single-writer lease
    collision refusal, declared-fixture citation enforcement on local test
    commands, explicit out-of-scope declination, and three-collection /
    passive-discovery boundaries.
"""

from __future__ import annotations

import copy
from fnmatch import fnmatchcase
import hashlib
from pathlib import Path
import re
from typing import Any

REQUIRED_TABLES = (
    "pinned-sources",
    "contract-fields",
    "scope-narrowing-rules",
    "snapshot-scenarios",
)

SHA_40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ISSUE_REF_RE = re.compile(r"^#\d+$")

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

DISALLOWED_COMMAND_TOKENS = (
    "http://",
    "https://",
    "curl ",
    "wget ",
    "gh ",
    "git push",
    "ssh ",
    "--live",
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

DEFAULT_CEILING_RANKS: dict[str, int] = {
    "read_only": 1,
    "review_verify_only": 2,
    "write_scoped_artifact": 3,
    "orchestrator_dispatch_only": 4,
    "owner_signoff_authority": 5,
}


def _extract_marked_block(markdown_text: str, marker: str) -> str:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    if markdown_text.count(begin) != 1 or markdown_text.count(end) != 1:
        raise ValueError(f"Expected exactly one BEGIN/END block for '{marker}'")
    return markdown_text.split(begin, 1)[1].split(end, 1)[0].strip()


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of normalized row dicts."""
    block = _extract_marked_block(markdown_text, marker)
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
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


def extract_template_block(markdown_text: str) -> str:
    """Extract the unit-of-work contract template fenced block."""
    block = _extract_marked_block(markdown_text, "task-contract-template")
    match = re.search(r"```text\s*(.*?)\s*```", block, flags=re.DOTALL)
    if match is None:
        raise ValueError("Missing fenced text block inside task-contract-template")
    return match.group(1)


def verify_pinned_inputs(root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify every pinned input exists inside root and matches its SHA-256 digest."""
    errors: list[str] = []
    pinned = fixture.get("pinned_inputs")
    if not isinstance(pinned, list) or not pinned:
        return ["pinned_inputs_missing"]
    resolved_root = root.resolve()
    for entry in pinned:
        rel_path = str(entry.get("path", ""))
        expected = str(entry.get("sha256", ""))
        target = (root / rel_path).resolve()
        if not target.is_file() or not str(target).startswith(str(resolved_root)):
            errors.append(f"pinned_input_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return errors


def verify_markdown_links(markdown_text: str, doc_path: Path, root: Path) -> list[str]:
    """Verify all relative markdown links resolve inside root and text has no local home paths."""
    errors: list[str] = []
    resolved_root = root.resolve()
    if LOCAL_HOME_PATH_RE.search(markdown_text):
        errors.append("local_home_path_exposed")
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", markdown_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "#")):
            continue
        resolved = (doc_path.parent / target).resolve()
        if not str(resolved).startswith(str(resolved_root)):
            errors.append(f"link_escapes_repo_root:{target}")
        elif not resolved.exists():
            errors.append(f"broken_relative_link:{target}")
    return errors


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables and template markers in docs/agents/prompts/task.md match fixture."""
    errors: list[str] = []
    for marker in REQUIRED_TABLES:
        try:
            parse_markdown_table(markdown_text, marker)
        except ValueError as exc:
            errors.append(str(exc))

    try:
        template_text = extract_template_block(markdown_text)
    except ValueError as exc:
        errors.append(str(exc))
        template_text = ""

    if errors:
        return errors

    for required_marker in fixture["contract_fields_spec"]["template_required_markers"]:
        if required_marker not in template_text:
            errors.append(f"missing_template_marker:{required_marker}")

    pinned_rows = parse_markdown_table(markdown_text, "pinned-sources")
    doc_pins = {row["Pinned Input Path"]: row["SHA-256 Digest"] for row in pinned_rows}
    fix_pins = {entry["path"]: entry["sha256"] for entry in fixture["pinned_inputs"]}
    if doc_pins != fix_pins:
        errors.append("table_parity_mismatch:pinned-sources")

    field_rows = parse_markdown_table(markdown_text, "contract-fields")
    doc_fields = [row["Field"] for row in field_rows]
    if doc_fields != fixture["contract_fields_spec"]["required_fields"]:
        errors.append("table_parity_mismatch:contract-fields")

    rule_rows = parse_markdown_table(markdown_text, "scope-narrowing-rules")
    doc_rules = [(row["Rule ID"], row["Refusal Code"]) for row in rule_rows]
    fix_rules = [
        (item["rule_id"], item["refusal_code"]) for item in fixture["scope_narrowing_rules"]
    ]
    if doc_rules != fix_rules:
        errors.append("table_parity_mismatch:scope-narrowing-rules")

    scenario_rows = parse_markdown_table(markdown_text, "snapshot-scenarios")
    doc_scenarios = [row["Scenario ID"] for row in scenario_rows]
    fix_scenarios = [item["scenario_id"] for item in fixture["snapshot_scenarios"]]
    if doc_scenarios != fix_scenarios:
        errors.append("table_parity_mismatch:snapshot-scenarios")

    return errors


def _contains_forbidden_key(obj: Any, forbidden: frozenset[str]) -> str | None:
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
            return {
                "disposition": "refused",
                "reason": "catalog_unit_leak_refused",
                "key": unit_key,
            }

    if target_collection == "user_data":
        if payload.get("catalog_id") is None and payload.get("match_confidence") is not None:
            return {"disposition": "refused", "reason": "unmatched_confidence_must_be_null"}

    return {"disposition": "accepted", "reason": "ok", "target_collection": target_collection}


def is_clean_repo_relative_path(path: Any) -> bool:
    """Return True if path is a clean repo-relative POSIX path without traversal."""
    if not isinstance(path, str) or not path.strip():
        return False
    if LOCAL_HOME_PATH_RE.search(path):
        return False
    if path.startswith("/") or "\\" in path:
        return False
    parts = [part for part in path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        return False
    return True


def paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True if two repo-relative paths or directory prefixes overlap."""
    a = path_a.rstrip("/").removesuffix("/*")
    b = path_b.rstrip("/").removesuffix("/*")
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def path_is_covered_by(child_path: str, approved_patterns: list[str]) -> bool:
    """Return True when child_path falls strictly inside one of approved_patterns."""
    if not is_clean_repo_relative_path(child_path):
        return False
    normalized_child = child_path.rstrip("/")
    for pattern in approved_patterns:
        if not is_clean_repo_relative_path(pattern.replace("*", "wildcard")):
            continue
        if "*" in pattern:
            if fnmatchcase(normalized_child, pattern):
                return True
        elif pattern.endswith("/"):
            prefix = pattern.rstrip("/")
            if normalized_child == prefix or normalized_child.startswith(prefix + "/"):
                return True
        else:
            if normalized_child == pattern or normalized_child.startswith(pattern + "/"):
                return True
    return False


def _validate_parent_and_revision(task_spec: dict[str, Any], ranks: dict[str, int]) -> list[str]:
    errors: list[str] = []
    parent = task_spec.get("parent_issue")
    if not isinstance(parent, dict):
        return ["parent_issue_missing"]
    if not isinstance(parent.get("issue_key"), str) or not parent["issue_key"].strip():
        errors.append("parent_issue_missing")
    if not isinstance(parent.get("issue_ref"), str) or not ISSUE_REF_RE.fullmatch(parent["issue_ref"]):
        errors.append("parent_issue_missing")
    approved = parent.get("approved_write_paths")
    if not isinstance(approved, list) or not approved:
        errors.append("parent_approved_paths_missing")
    max_ceiling = parent.get("max_permission_ceiling")
    if max_ceiling not in ranks:
        errors.append("invalid_parent_permission_ceiling")

    rev = task_spec.get("source_revision")
    if not isinstance(rev, dict):
        errors.append("source_revision_not_pinned")
        return errors
    commit_sha = rev.get("commit_sha", "")
    if not isinstance(commit_sha, str) or not SHA_40_RE.fullmatch(commit_sha):
        errors.append("source_revision_not_pinned")
    pins = rev.get("pinned_inputs")
    if not isinstance(pins, list) or not pins:
        errors.append("source_revision_not_pinned")
    else:
        for pin in pins:
            if (
                not isinstance(pin, dict)
                or not is_clean_repo_relative_path(pin.get("path"))
                or not SHA256_PREFIX_RE.fullmatch(str(pin.get("sha256", "")))
            ):
                errors.append("source_revision_not_pinned")
                break
    return errors


def _validate_write_paths_and_permissions(
    task_spec: dict[str, Any],
    ranks: dict[str, int],
) -> list[str]:
    errors: list[str] = []
    writer = task_spec.get("writer")
    reviewer = task_spec.get("reviewer")
    if not isinstance(writer, str) or not writer.strip():
        errors.append("single_writer_required")
    if not isinstance(reviewer, str) or not reviewer.strip():
        errors.append("reviewer_required")
    if isinstance(writer, str) and isinstance(reviewer, str) and writer == reviewer:
        errors.append("self_review_forbidden")

    if task_spec.get("compute_opt_in") is True or task_spec.get("passive_discovery_only") is False:
        errors.append("compute_opt_in_required")

    ceiling = task_spec.get("permission_ceiling")
    parent_ceiling = (task_spec.get("parent_issue") or {}).get("max_permission_ceiling")
    if ceiling not in ranks:
        errors.append("permission_broadening_refused")
    elif parent_ceiling in ranks and ranks[ceiling] > ranks[parent_ceiling]:
        errors.append("permission_broadening_refused")

    write_paths = task_spec.get("write_path_set")
    if (
        not isinstance(write_paths, list)
        or not write_paths
        or not all(isinstance(p, str) for p in write_paths)
    ):
        errors.append("single_write_path_set_required")
        return errors

    approved_paths = (task_spec.get("parent_issue") or {}).get("approved_write_paths", [])
    for wp in write_paths:
        if not is_clean_repo_relative_path(wp):
            errors.append("path_broadening_refused")
            break
        if isinstance(approved_paths, list) and approved_paths:
            if not path_is_covered_by(wp, approved_paths):
                errors.append("path_broadening_refused")
                break
    return errors


def _validate_fixtures_tests_and_evidence(task_spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    declared_fixtures = task_spec.get("declared_fixtures")
    if (
        not isinstance(declared_fixtures, list)
        or not declared_fixtures
        or not all(is_clean_repo_relative_path(f) for f in declared_fixtures)
    ):
        errors.append("declared_fixtures_required")
        declared_set: set[str] = set()
    else:
        declared_set = set(declared_fixtures)

    tests = task_spec.get("allowed_local_tests")
    if not isinstance(tests, list) or not tests:
        errors.append("allowed_local_tests_required")
        return errors

    cited_targets: list[str] = []
    for entry in tests:
        if not isinstance(entry, dict):
            errors.append("invalid_test_entry")
            continue
        target = entry.get("cited_test_target")
        command = str(entry.get("command", ""))
        req_fixtures = entry.get("required_fixtures")
        if not is_clean_repo_relative_path(target):
            errors.append("missing_cited_test_target")
        else:
            cited_targets.append(str(target))
        if not command.strip() or any(tok in command.lower() for tok in DISALLOWED_COMMAND_TOKENS):
            errors.append("disallowed_test_command")
        if not isinstance(req_fixtures, list) or not req_fixtures:
            errors.append("missing_fixture_citation")
        elif any(fix not in declared_set for fix in req_fixtures):
            errors.append("undeclared_fixture_refused")

    evidence = task_spec.get("expected_evidence")
    write_paths = task_spec.get("write_path_set") or []
    if not isinstance(evidence, dict):
        errors.append("evidence_missing")
    else:
        if evidence.get("commit_sha_required") is not True:
            errors.append("evidence_missing")
        if not isinstance(evidence.get("unverified_fields"), list):
            errors.append("evidence_missing")
        req_artifacts = evidence.get("required_artifacts")
        if not isinstance(req_artifacts, list) or not req_artifacts:
            errors.append("evidence_missing")
        elif isinstance(write_paths, list) and all(isinstance(p, str) for p in write_paths):
            if any(a not in write_paths for a in req_artifacts):
                errors.append("path_broadening_refused")
        req_targets = evidence.get("required_test_targets")
        if not isinstance(req_targets, list) or not req_targets:
            errors.append("evidence_missing")
        elif any(t not in cited_targets for t in req_targets):
            errors.append("evidence_missing")

    non_goals = task_spec.get("non_goals")
    if not isinstance(non_goals, list) or not non_goals:
        errors.append("non_goals_required")

    return errors


def _decline_out_of_scope_requests(task_spec: dict[str, Any]) -> list[dict[str, Any]]:
    declinations: list[dict[str, Any]] = []
    for item in task_spec.get("requested_out_of_scope", []):
        kind = str(item.get("kind", ""))
        target = str(item.get("target", ""))
        if kind == "path":
            reason = "out_of_scope_path_declined"
        elif kind == "live_data":
            reason = "live_data_declined"
        elif kind == "compute":
            reason = "compute_opt_in_required"
        else:
            reason = "out_of_scope_declined"
        declinations.append(
            {
                "request": target,
                "disposition": "declined",
                "reason": reason,
            }
        )
    return declinations


def _render_contract_snapshot(
    task_spec: dict[str, Any],
    declinations: list[dict[str, Any]],
) -> str:
    parent = task_spec["parent_issue"]
    rev = task_spec["source_revision"]
    lines = [
        "UNIT_OF_WORK_CONTRACT:",
        f"  task_id: {task_spec['task_id']}",
        f"  parent_issue: {parent['issue_key']} ({parent['issue_ref']})",
        f"  source_revision: {rev['commit_sha']}",
        f"  writer: {task_spec['writer']}",
        f"  reviewer: {task_spec['reviewer']}",
        f"  permission_ceiling: {task_spec['permission_ceiling']}",
        "  passive_discovery_only: true",
        "  compute_opt_in: false",
        "  write_path_set:",
    ]
    for wp in task_spec["write_path_set"]:
        lines.append(f"    - {wp}")
    lines.append("  declared_fixtures:")
    for fix in task_spec["declared_fixtures"]:
        lines.append(f"    - {fix}")
    lines.append("  allowed_local_tests:")
    for test_entry in task_spec["allowed_local_tests"]:
        lines.append(
            f"    - {test_entry['target_id']}: {test_entry['cited_test_target']} "
            f"[fixtures: {', '.join(test_entry['required_fixtures'])}]"
        )
    lines.append("  out_of_scope_declinations:")
    if not declinations:
        lines.append("    - (none)")
    else:
        for dec in declinations:
            lines.append(f"    - {dec['request']} -> declined ({dec['reason']})")
    return "\n".join(lines)


def render_unit_of_work_contract(
    task_spec: dict[str, Any],
    active_leases: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    spec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and render one unit-of-work contract fail-closed."""
    ranks = (
        spec.get("permission_ceiling_ranks", DEFAULT_CEILING_RANKS)
        if isinstance(spec, dict)
        else DEFAULT_CEILING_RANKS
    )
    errors: list[str] = []
    if not isinstance(task_spec.get("task_id"), str) or not task_spec["task_id"].strip():
        errors.append("missing_field:task_id")

    errors.extend(_validate_parent_and_revision(task_spec, ranks))
    errors.extend(_validate_write_paths_and_permissions(task_spec, ranks))
    errors.extend(_validate_fixtures_tests_and_evidence(task_spec))

    writer = task_spec.get("writer")
    write_paths = task_spec.get("write_path_set")
    if isinstance(writer, str) and isinstance(write_paths, list):
        for lease in active_leases:
            lease_writer = lease.get("writer")
            if lease.get("status") == "status::done" or lease_writer == writer:
                continue
            for lease_path in lease.get("write_path_set", []):
                if any(
                    isinstance(wp, str) and paths_overlap(wp, lease_path)
                    for wp in write_paths
                ):
                    errors.append("competing_writer_collision")
                    break

    declinations = _decline_out_of_scope_requests(task_spec)
    # Deduplicate errors preserving order
    unique_errors = list(dict.fromkeys(errors))

    if unique_errors:
        return {
            "disposition": "refused",
            "reason": unique_errors[0],
            "errors": unique_errors,
            "owner_unchanged": True,
            "granted_write_paths": [],
            "granted_tests": [],
            "cited_test_targets": [],
            "out_of_scope_declinations": declinations,
            "rendered_contract": None,
        }

    cited_targets = [entry["cited_test_target"] for entry in task_spec["allowed_local_tests"]]
    return {
        "disposition": "accepted",
        "reason": "ok",
        "errors": [],
        "owner_unchanged": False,
        "granted_write_paths": list(task_spec["write_path_set"]),
        "granted_tests": copy.deepcopy(task_spec["allowed_local_tests"]),
        "cited_test_targets": cited_targets,
        "expected_evidence": copy.deepcopy(task_spec["expected_evidence"]),
        "out_of_scope_declinations": declinations,
        "rendered_contract": _render_contract_snapshot(task_spec, declinations),
    }


def evaluate_fixture_path_snapshot(
    task_records: list[dict[str, Any]],
    base_task_template: dict[str, Any],
    spec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Render a batch of task records tracking active leases to catch path overlap."""
    leases: list[dict[str, Any]] = []
    outcomes: list[dict[str, Any]] = []
    for record in task_records:
        merged = copy.deepcopy(base_task_template)
        merged["task_id"] = record["task_id"]
        merged["writer"] = record["writer"]
        merged["reviewer"] = record["reviewer"]
        merged["write_path_set"] = list(record["write_path_set"])
        merged["expected_evidence"]["required_artifacts"] = list(record["write_path_set"])
        merged["requested_out_of_scope"] = []
        result = render_unit_of_work_contract(merged, active_leases=leases, spec=spec)
        if result["disposition"] == "refused" and result["reason"] == "competing_writer_collision":
            result["reason"] = "overlapping_write_path_refused"
        outcomes.append({"task_id": record["task_id"], "result": result})
        if result["disposition"] == "accepted":
            leases.append(
                {
                    "work_id": record["task_id"],
                    "writer": record["writer"],
                    "write_path_set": list(record["write_path_set"]),
                    "status": "status::in_progress",
                }
            )
    return {
        "all_accepted": all(item["result"]["disposition"] == "accepted" for item in outcomes),
        "outcomes": outcomes,
    }
