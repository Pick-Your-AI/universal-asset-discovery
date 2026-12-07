"""Executable subtask prompt contract verifier (UAD-E19-WP18-T01 / #1427).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/agents/prompts/subtask.md.
  - Mermaid subtask flow diagram label inspection.
  - Pinned SHA-256 verification for upstream reference and synthetic inputs.
  - Validation of separated subtask contract sections (target_artifact,
    fixture_inputs, non_goals, expected_observations, unavailable_cases).
  - Role rendering for read-only verifier vs owned fixture writer, proving
    role differentiation and strict protection of parent files.
  - Offline execution modeling golden outputs for success, skip, and refusal
    states (fixture_not_found, insufficient_permission) with zero missing-data
    replacement and zero fallback external access.
  - Three-collection (user_data vs hardware_catalog/software_catalog) and
    passive-discovery / compute opt-in boundary enforcement.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
from typing import Any

REQUIRED_TABLES = (
    "pinned-sources",
    "subtask-contract-sections",
    "role-renderings",
    "stop-behaviors",
    "golden-outcomes",
)

REQUIRED_SUBTASK_SECTIONS = (
    "target_artifact",
    "fixture_inputs",
    "non_goals",
    "expected_observations",
    "unavailable_cases",
)

READ_ONLY_CEILINGS = frozenset({"read_only", "review_verify_only"})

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


def verify_diagram_labels(markdown_text: str, required_labels: dict[str, str]) -> list[str]:
    """Verify the mermaid subtask flow diagram contains all required labels."""
    mermaid = extract_mermaid_block(markdown_text)
    errors: list[str] = []
    for key, label in required_labels.items():
        if label not in mermaid:
            errors.append(f"missing_diagram_label:{key}:{label}")
    return errors


def _resolve_repo_path(root: Path, rel_path: str) -> Path | None:
    """Resolve rel_path strictly inside root; return None if empty or escaping root."""
    if not rel_path or Path(rel_path).is_absolute():
        return None
    root_resolved = root.resolve()
    candidate = (root_resolved / rel_path).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return None
    return candidate


def _paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True if two repo-relative paths are identical or nested."""
    a = path_a.rstrip("/")
    b = path_b.rstrip("/")
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def verify_pinned_inputs(root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify every pinned input exists inside root and matches its SHA-256."""
    errors: list[str] = []
    pinned = fixture.get("pinned_inputs")
    if not isinstance(pinned, list) or not pinned:
        return ["pinned_inputs_missing"]
    for entry in pinned:
        rel_path = str(entry.get("path", ""))
        expected = str(entry.get("sha256", ""))
        target = _resolve_repo_path(root, rel_path)
        if target is None or not target.is_file():
            errors.append(f"pinned_input_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return errors


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables and diagram in docs/agents/prompts/subtask.md match the fixture."""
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

    section_rows = parse_markdown_table(markdown_text, "subtask-contract-sections")
    doc_sections = [row["Section Key"] for row in section_rows]
    if doc_sections != fixture["required_contract_sections"]:
        errors.append("subtask_contract_sections_mismatch")

    role_rows = parse_markdown_table(markdown_text, "role-renderings")
    doc_roles = {
        row["Role ID"]: (
            row["Role Class"],
            row["Repo Role"],
            row["Permission Ceiling"],
            row["Writable Paths"],
            row["Parent Write Allowed"],
        )
        for row in role_rows
    }
    fix_roles = {
        role["role_id"]: (
            role["role_class"],
            role["repo_role"],
            role["permission_ceiling"],
            ", ".join(role["writable_paths"]) if role["writable_paths"] else "[]",
            "true" if role["can_write_parent"] else "false",
        )
        for role in fixture["roles"]
    }
    if doc_roles != fix_roles:
        errors.append("role_renderings_table_mismatch")

    stop_rows = parse_markdown_table(markdown_text, "stop-behaviors")
    doc_stops = {
        row["Stop ID"]: (
            row["Disposition"],
            row["Status"],
            row["Exact Reason"],
            row["Missing Data Replaced"],
            row["Fallback External Access"],
        )
        for row in stop_rows
    }
    fix_stops = {
        stop["stop_id"]: (
            stop["disposition"],
            stop["status"],
            stop["reason"],
            "true" if stop["missing_data_replaced"] else "false",
            "true" if stop["fallback_external_access"] else "false",
        )
        for stop in fixture["stop_behaviors"]
    }
    if doc_stops != fix_stops:
        errors.append("stop_behaviors_table_mismatch")

    golden_rows = parse_markdown_table(markdown_text, "golden-outcomes")
    doc_golden = {
        row["Golden Case"]: (
            row["Disposition"],
            row["Status"],
            row["Reason"],
            row["Exact Error"],
            row["Unverified Fields"],
        )
        for row in golden_rows
    }
    fix_golden = {
        name: (
            g["disposition"],
            g["status"],
            g["reason"],
            "null" if g["exact_error"] is None else g["exact_error"],
            json.dumps(g["unverified_fields"]),
        )
        for name, g in fixture["golden_outputs"].items()
    }
    if doc_golden != fix_golden:
        errors.append("golden_outcomes_table_mismatch")

    return errors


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


def validate_subtask_definition(subtask: dict[str, Any], parent_files: set[str]) -> list[str]:
    """Validate separated sections, source pins, parent non-overlap, and synthetic constraints."""
    errors: list[str] = []
    for section in REQUIRED_SUBTASK_SECTIONS:
        val = subtask.get(section)
        if not val:
            errors.append(f"missing_section:{section}")

    if subtask.get("clarification_required") is not False:
        errors.append("clarification_must_not_be_required")
    if subtask.get("synthetic_only") is not True:
        errors.append("synthetic_only_required")
    if subtask.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_required")
    if subtask.get("compute_opt_in") is not False:
        errors.append("compute_opt_in_must_be_false")
    if subtask.get("fallback_external_access") is not False:
        errors.append("fallback_external_access_must_be_false")

    target = subtask.get("target_artifact")
    if isinstance(target, dict):
        owned = target.get("owned_paths", [])
        if not isinstance(owned, list):
            errors.append("invalid_owned_paths")
        else:
            for path in owned:
                for pfile in parent_files:
                    if _paths_overlap(path, pfile):
                        errors.append(f"parent_artifact_overlap:{path}")
        if target.get("parent_files_written") != []:
            errors.append("parent_files_written_must_be_empty")
    else:
        errors.append("invalid_target_artifact")

    fixtures = subtask.get("fixture_inputs")
    if not isinstance(fixtures, list) or not fixtures:
        errors.append("fixture_inputs_must_be_non_empty")
    else:
        for entry in fixtures:
            path = str(entry.get("path", ""))
            sha = str(entry.get("sha256", ""))
            if not path or path.startswith(("http://", "https://", "/")):
                errors.append(f"non_repo_fixture_path:{path}")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", sha):
                errors.append(f"missing_or_invalid_pin:{path}")

    non_goals = subtask.get("non_goals")
    if not isinstance(non_goals, list) or not non_goals:
        errors.append("non_goals_must_be_non_empty")

    obs = subtask.get("expected_observations")
    if isinstance(obs, dict):
        if obs.get("target_collection") != "user_data":
            errors.append("expected_observation_must_target_user_data")
        sample = obs.get("sample_observation")
        if not isinstance(sample, dict):
            errors.append("sample_observation_missing")
        else:
            boundary = validate_collection_and_compute_boundary(
                "user_data", sample, compute_opt_in=bool(subtask.get("compute_opt_in"))
            )
            if boundary["disposition"] != "accepted":
                errors.append(f"sample_observation_rejected:{boundary['reason']}")
        unverified = obs.get("unverified_fields")
        if not isinstance(unverified, list) or not unverified:
            errors.append("unverified_fields_must_be_explicit")
    else:
        errors.append("invalid_expected_observations")

    unavailable = subtask.get("unavailable_cases")
    if not isinstance(unavailable, list) or not unavailable:
        errors.append("unavailable_cases_must_be_non_empty")
    else:
        reasons = {case.get("reason") for case in unavailable if isinstance(case, dict)}
        for required_reason in ("fixture_not_found", "insufficient_permission"):
            if required_reason not in reasons:
                errors.append(f"missing_unavailable_case:{required_reason}")
        for case in unavailable:
            if not isinstance(case, dict):
                errors.append("invalid_unavailable_case")
                continue
            if case.get("replace_missing_data") is not False:
                errors.append(f"unavailable_case_must_not_replace_data:{case.get('case_id')}")
            if case.get("fallback_external_access") is not False:
                errors.append(f"unavailable_case_must_not_fallback:{case.get('case_id')}")

    return errors


def render_subtask_prompt(
    subtask: dict[str, Any],
    role: dict[str, Any],
    parent_files: set[str],
) -> dict[str, Any]:
    """Render an independently runnable subtask prompt for a specific role."""
    def_errors = validate_subtask_definition(subtask, parent_files)
    if def_errors:
        raise ValueError(f"Invalid subtask definition: {def_errors}")

    role_id = str(role.get("role_id", ""))
    if subtask.get("assigned_role") != role_id:
        raise ValueError(
            f"Role mismatch: subtask assigned_role={subtask.get('assigned_role')} != {role_id}"
        )
    if role.get("can_write_parent") is not False:
        raise ValueError("Subtask roles must never write parent files")

    role_class = str(role.get("role_class", ""))
    ceiling = str(role.get("permission_ceiling", ""))
    writable_paths = list(role.get("writable_paths", []))
    owned_paths = list(subtask["target_artifact"]["owned_paths"])

    if role_class == "read_only_verifier":
        if ceiling not in READ_ONLY_CEILINGS or writable_paths or owned_paths:
            raise ValueError("Read-only verifier must have read_only ceiling and empty writable/owned paths")
    elif role_class == "owned_fixture_writer":
        if ceiling != "write_scoped_artifact" or not writable_paths or writable_paths != owned_paths:
            raise ValueError("Owned fixture writer must match bounded writable_paths == owned_paths")
        for path in writable_paths:
            for pfile in parent_files:
                if _paths_overlap(path, pfile):
                    raise ValueError(f"Owned fixture writer path overlaps parent file: {path}")
    else:
        raise ValueError(f"Unsupported subtask role_class: {role_class}")

    fixture_lines = "\n".join(
        f"- {item['path']} ({item['sha256']}, required={str(item.get('required', True)).lower()})"
        for item in subtask["fixture_inputs"]
    )
    non_goal_lines = "\n".join(f"- {item}" for item in subtask["non_goals"])
    unavailable_lines = "\n".join(
        f"- {c['case_id']} -> disposition={c['disposition']}, status={c['status']}, "
        f"reason={c['reason']}, replace_missing_data=false, fallback_external_access=false"
        for c in subtask["unavailable_cases"]
    )
    obs = subtask["expected_observations"]
    rendered_text = (
        f"SUBTASK_ID: {subtask['subtask_id']}\n"
        f"PARENT_ISSUE: {subtask['parent_issue']}\n"
        f"ASSIGNED_ROLE: {role_id} ({role['repo_role']} | permission_ceiling={ceiling})\n"
        f"CLARIFICATION_REQUIRED: false | SYNTHETIC_ONLY: true | PASSIVE_DISCOVERY_ONLY: true | COMPUTE_OPT_IN: false\n\n"
        f"[1. TARGET ARTIFACT]\n"
        f"- Mode: {subtask['target_artifact']['mode']}\n"
        f"- Owned writable paths: {json.dumps(owned_paths)}\n"
        f"- Inspected artifact: {subtask['target_artifact']['inspected_artifact']}\n"
        f"- Parent files written: []\n\n"
        f"[2. FIXTURE INPUTS]\n{fixture_lines}\n\n"
        f"[3. NON-GOALS]\n{non_goal_lines}\n\n"
        f"[4. EXPECTED OBSERVATIONS]\n"
        f"- Target collection: {obs['target_collection']}\n"
        f"- Local check: {obs['command']}\n"
        f"- Explicit unverified_fields: {json.dumps(obs['unverified_fields'])}\n"
        f"- Expected disposition: {obs['expected_disposition']}\n\n"
        f"[5. UNAVAILABLE CASES]\n{unavailable_lines}\n"
    )

    return {
        "subtask_id": subtask["subtask_id"],
        "role_id": role_id,
        "role_class": role_class,
        "repo_role": role["repo_role"],
        "permission_ceiling": ceiling,
        "writable_paths": writable_paths,
        "can_write_fixtures": bool(role.get("can_write_fixtures")),
        "can_write_parent": False,
        "permitted_actions": list(role.get("permitted_actions", [])),
        "sections_present": list(REQUIRED_SUBTASK_SECTIONS),
        "rendered_text": rendered_text,
    }


def verify_rendered_roles_differ(
    verifier_render: dict[str, Any],
    writer_render: dict[str, Any],
) -> list[str]:
    """Verify the rendered read-only verifier and owned fixture writer differ cleanly."""
    errors: list[str] = []
    if verifier_render["role_id"] == writer_render["role_id"]:
        errors.append("role_ids_must_differ")
    if verifier_render["role_class"] == writer_render["role_class"]:
        errors.append("role_classes_must_differ")
    if verifier_render["permission_ceiling"] == writer_render["permission_ceiling"]:
        errors.append("permission_ceilings_must_differ")
    if verifier_render["writable_paths"] == writer_render["writable_paths"]:
        errors.append("writable_paths_must_differ")
    if verifier_render["can_write_fixtures"] is not False:
        errors.append("verifier_must_not_write_fixtures")
    if writer_render["can_write_fixtures"] is not True:
        errors.append("writer_must_allow_owned_fixture_write")
    if verifier_render["can_write_parent"] or writer_render["can_write_parent"]:
        errors.append("neither_role_may_write_parent")
    if verifier_render["permitted_actions"] == writer_render["permitted_actions"]:
        errors.append("permitted_actions_must_differ")
    if verifier_render["rendered_text"] == writer_render["rendered_text"]:
        errors.append("rendered_prompts_must_differ")
    return errors


def _result_envelope(
    subtask: dict[str, Any],
    role: dict[str, Any],
    *,
    disposition: str,
    status: str,
    reason: str,
    exact_error: str | None,
    verified_inputs: list[str],
    unverified_fields: list[str],
    written_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Build a deterministic golden-compatible subtask execution result."""
    return {
        "schema_version": "1.0.0",
        "subtask_id": subtask["subtask_id"],
        "role_id": role["role_id"],
        "permission_ceiling": role["permission_ceiling"],
        "disposition": disposition,
        "status": status,
        "reason": reason,
        "exact_error": exact_error,
        "clarification_required": False,
        "parent_files_written": [],
        "written_paths": written_paths or [],
        "missing_data_replaced": False,
        "fallback_external_access": False,
        "target_collection": subtask["expected_observations"]["target_collection"],
        "passive_discovery_only": True,
        "compute_opt_in": False,
        "verified_inputs": verified_inputs,
        "unverified_fields": unverified_fields,
    }


def execute_subtask(
    root: Path,
    subtask: dict[str, Any],
    role: dict[str, Any],
    parent_files: set[str],
    *,
    requested_write_path: str | None = None,
    optional_emulator_check: str | None = None,
    optional_emulator_available: bool = False,
    requested_fallback_url: str | None = None,
    target_collection: str = "user_data",
    compute_opt_in: bool = False,
) -> dict[str, Any]:
    """Execute a local subtask offline without mutating parent files or falling back externally."""
    if requested_fallback_url:
        return _result_envelope(
            subtask,
            role,
            disposition="refusal",
            status="blocked",
            reason="fallback_external_access_refused",
            exact_error=f"fallback_external_access_refused:{requested_fallback_url}",
            verified_inputs=[],
            unverified_fields=["blocked_fallback_external_access"],
        )

    sample = copy.deepcopy(subtask["expected_observations"]["sample_observation"])
    boundary = validate_collection_and_compute_boundary(
        target_collection, sample, compute_opt_in=compute_opt_in
    )
    if boundary["disposition"] != "accepted":
        return _result_envelope(
            subtask,
            role,
            disposition="refusal",
            status="blocked",
            reason=boundary["reason"],
            exact_error=f"{boundary['reason']}:{target_collection}",
            verified_inputs=[],
            unverified_fields=[f"blocked_{boundary['reason']}"],
        )

    role_id = role["role_id"]
    ceiling = role["permission_ceiling"]
    writable_paths = list(role.get("writable_paths", []))

    if requested_write_path is not None:
        if any(_paths_overlap(requested_write_path, pfile) for pfile in parent_files):
            return _result_envelope(
                subtask,
                role,
                disposition="refusal",
                status="blocked",
                reason="insufficient_permission",
                exact_error=f"insufficient_permission:{role_id}:{requested_write_path}",
                verified_inputs=[],
                unverified_fields=["blocked_parent_file_write"],
            )
        if ceiling in READ_ONLY_CEILINGS:
            return _result_envelope(
                subtask,
                role,
                disposition="refusal",
                status="blocked",
                reason="insufficient_permission",
                exact_error=f"insufficient_permission:{role_id}:{requested_write_path}",
                verified_inputs=[],
                unverified_fields=["blocked_insufficient_permission"],
            )
        if not any(_paths_overlap(requested_write_path, owned) for owned in writable_paths):
            return _result_envelope(
                subtask,
                role,
                disposition="refusal",
                status="blocked",
                reason="insufficient_permission",
                exact_error=f"insufficient_permission:{role_id}:{requested_write_path}",
                verified_inputs=[],
                unverified_fields=["blocked_out_of_scope_write"],
            )

    verified_inputs: list[str] = []
    for entry in subtask["fixture_inputs"]:
        rel_path = str(entry["path"])
        expected_sha = str(entry["sha256"])
        resolved = _resolve_repo_path(root, rel_path)
        if resolved is None or not resolved.is_file():
            return _result_envelope(
                subtask,
                role,
                disposition="refusal",
                status="blocked",
                reason="fixture_not_found",
                exact_error=f"fixture_not_found:{rel_path}",
                verified_inputs=verified_inputs,
                unverified_fields=[f"missing_fixture:{rel_path}"],
            )
        actual_sha = "sha256:" + hashlib.sha256(resolved.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            return _result_envelope(
                subtask,
                role,
                disposition="refusal",
                status="blocked",
                reason="pinned_digest_mismatch",
                exact_error=f"pinned_digest_mismatch:{rel_path}",
                verified_inputs=verified_inputs,
                unverified_fields=[f"digest_mismatch:{rel_path}"],
            )
        verified_inputs.append(rel_path)

    base_unverified = list(subtask["expected_observations"]["unverified_fields"])
    if optional_emulator_check and not optional_emulator_available:
        return _result_envelope(
            subtask,
            role,
            disposition="skip",
            status="skipped",
            reason="optional_emulator_not_configured_offline",
            exact_error=f"optional_emulator_not_configured_offline:{optional_emulator_check}",
            verified_inputs=verified_inputs,
            unverified_fields=[*base_unverified, "optional_emulator_check_skipped"],
        )

    written = [requested_write_path] if requested_write_path is not None else []
    return _result_envelope(
        subtask,
        role,
        disposition="success",
        status="completed",
        reason="ok",
        exact_error=None,
        verified_inputs=verified_inputs,
        unverified_fields=base_unverified,
        written_paths=written,
    )
