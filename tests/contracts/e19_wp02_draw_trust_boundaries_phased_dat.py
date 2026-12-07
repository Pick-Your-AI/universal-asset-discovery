"""Executable discovery trust-boundary and phased data-flow verifier (UAD-E19-WP02-T01 / #1411).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/architecture/discovery.md.
  - Mermaid diagram inspection verifying tenant boundary, consent gate,
    observed_at / ingested_at timestamps, intake vs single-tenant vs shared
    catalog planes, and unresolved routes.
  - Pinned SHA-256 verification for upstream contract artifacts.
  - ST01 boundary ownership and unresolved-route validation (every boundary
    maps to a controlling component; unknown ownership is explicitly named) plus
    the passive_source / normalization / storage / readback edge checklist.
  - Hop-by-hop sample source record walk (H1 -> H8) and rejected cross-tenant
    read walk (XT-01 -> XT-06).
"""

from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any

REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")

REQUIRED_HOP_IDS = (
    "H1",
    "H2",
    "H3",
    "H4",
    "H5",
    "H6",
    "H7",
    "H8",
    "H_UNRESOLVED_QUEUE",
    "H_UNRESOLVED_RAW_EXPORT",
    "H_UNRESOLVED_DAEMON_M2",
)

REQUIRED_EDGE_STAGES = ("passive_source", "normalization", "storage", "readback")

REQUIRED_PLANES = ("private_intake", "private_user_device", "shared_catalog")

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
        "run",
        "start",
        "start_workload",
        "workload",
        "attach_project",
        "project_url",
        "schedule",
        "enable_compute",
        "run_benchmarks",
        "set_gpu_mode",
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


def _strip_md_code(text: str) -> str:
    """Normalize inline backticks for doc-to-fixture comparison."""
    return text.replace("`", "").strip()


def _parse_utc_iso(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp ending in Z or offset."""
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp_must_be_non_empty_string")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError("timestamp_must_be_timezone_aware")
    return dt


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


def verify_diagram_labels(
    markdown_text: str,
    required_labels: dict[str, list[str]],
) -> list[str]:
    """Verify the Mermaid diagram labels tenant boundary, consent gate, timestamps, planes, and unresolved routes."""
    violations: list[str] = []
    try:
        diagram = extract_mermaid_block(markdown_text)
    except ValueError as exc:
        return [str(exc)]

    for group, labels in required_labels.items():
        for label in labels:
            if label not in diagram:
                violations.append(f"missing_diagram_label:{group}:{label}")
    return violations


def verify_pinned_inputs(root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify SHA-256 digests of pinned repository inputs match the fixture."""
    violations: list[str] = []
    pinned = fixture.get("pinned_inputs", [])
    if not pinned:
        return ["missing_pinned_inputs"]

    for entry in pinned:
        rel_path = entry.get("path", "")
        expected = entry.get("sha256", "")
        target = (root / rel_path).resolve()
        if not target.is_file():
            violations.append(f"missing_pinned_file:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            violations.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return violations


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify normative markdown tables in discovery.md match the synthetic fixture."""
    violations: list[str] = []
    violations.extend(
        verify_diagram_labels(markdown_text, fixture.get("diagram_required_labels", {}))
    )

    # 1. phased-sources table
    try:
        doc_phases = parse_markdown_table(markdown_text, "phased-sources")
    except ValueError as exc:
        violations.append(str(exc))
        doc_phases = []
    fix_phases = fixture.get("phased_sources", [])
    if len(doc_phases) != len(fix_phases):
        violations.append(
            f"phased_sources_count_mismatch:{len(doc_phases)}!={len(fix_phases)}"
        )
    else:
        for row, f_row in zip(doc_phases, fix_phases):
            if _strip_md_code(row["Phase"]) != f_row["phase"]:
                violations.append(
                    f"phase_mismatch:{row['Phase']}!={f_row['phase']}"
                )
            if _strip_md_code(row["Milestone"]) != f_row["milestone"]:
                violations.append(
                    f"milestone_mismatch:{row['Milestone']}!={f_row['milestone']}"
                )
            if _strip_md_code(row["Source Adapters"]) != f_row["source_adapters"]:
                violations.append(
                    f"adapters_mismatch:{f_row['phase']}"
                )

    # 2. hop-contracts table
    try:
        doc_hops = parse_markdown_table(markdown_text, "hop-contracts")
    except ValueError as exc:
        violations.append(str(exc))
        doc_hops = []
    fix_hops = fixture.get("hops", [])
    if len(doc_hops) != len(fix_hops):
        violations.append(
            f"hop_contracts_count_mismatch:{len(doc_hops)}!={len(fix_hops)}"
        )
    else:
        for row, f_row in zip(doc_hops, fix_hops):
            if _strip_md_code(row["Hop ID"]) != f_row["hop_id"]:
                violations.append(
                    f"hop_id_mismatch:{row['Hop ID']}!={f_row['hop_id']}"
                )
            if _strip_md_code(row["Primary Owner"]) != f_row["primary_owner"]:
                violations.append(
                    f"hop_owner_mismatch:{f_row['hop_id']}:{row['Primary Owner']}!={f_row['primary_owner']}"
                )
            if _strip_md_code(row["Ownership Status"]) != f_row["ownership_status"]:
                violations.append(
                    f"hop_status_mismatch:{f_row['hop_id']}:{row['Ownership Status']}!={f_row['ownership_status']}"
                )

    # 3. plane-separation table
    try:
        doc_planes = parse_markdown_table(markdown_text, "plane-separation")
    except ValueError as exc:
        violations.append(str(exc))
        doc_planes = []
    fix_planes = fixture.get("plane_separation", [])
    if len(doc_planes) != len(fix_planes):
        violations.append(
            f"plane_separation_count_mismatch:{len(doc_planes)}!={len(fix_planes)}"
        )
    else:
        for row, f_row in zip(doc_planes, fix_planes):
            if _strip_md_code(row["Surface"]) != f_row["surface"]:
                violations.append(
                    f"plane_surface_mismatch:{row['Surface']}!={f_row['surface']}"
                )
            if _strip_md_code(row["Plane"]) != f_row["plane"]:
                violations.append(
                    f"plane_name_mismatch:{row['Plane']}!={f_row['plane']}"
                )

    # 4. edge-checklist table
    try:
        doc_edges = parse_markdown_table(markdown_text, "edge-checklist")
    except ValueError as exc:
        violations.append(str(exc))
        doc_edges = []
    fix_edges = fixture.get("edge_checklist", [])
    if len(doc_edges) != len(fix_edges):
        violations.append(
            f"edge_checklist_count_mismatch:{len(doc_edges)}!={len(fix_edges)}"
        )
    else:
        for row, f_row in zip(doc_edges, fix_edges):
            if _strip_md_code(row["Edge Stage"]) != f_row["edge_stage"]:
                violations.append(
                    f"edge_stage_mismatch:{row['Edge Stage']}!={f_row['edge_stage']}"
                )
            if _strip_md_code(row["Controlling Component"]) != f_row["controlling_component"]:
                violations.append(
                    f"edge_component_mismatch:{f_row['edge_stage']}"
                )

    return violations


def validate_discovery_flow(fixture: dict[str, Any]) -> list[str]:
    """Validate structural, ownership, boundary, and passive-only invariants of the discovery fixture."""
    violations: list[str] = []

    if fixture.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture_rejected")
    if fixture.get("contains_real_pii_or_serials") is not False:
        violations.append("real_pii_or_serials_forbidden")
    if fixture.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_required")
    if fixture.get("compute_execution_controls_present") is not False:
        violations.append("compute_execution_controls_must_be_absent")

    if tuple(fixture.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        violations.append("three_collections_mismatch")

    hops = fixture.get("hops", [])
    hop_map = {h.get("hop_id"): h for h in hops if isinstance(h, dict)}
    for req_hop in REQUIRED_HOP_IDS:
        if req_hop not in hop_map:
            violations.append(f"missing_required_hop:{req_hop}")

    for hop in hops:
        hop_id = hop.get("hop_id", "<unknown>")
        status = hop.get("ownership_status")
        owner = hop.get("primary_owner", "")
        component = hop.get("controlling_component", "")
        if not component:
            violations.append(f"missing_controlling_component:{hop_id}")
        if status == "assigned":
            if not owner or owner == "unknown_ownership":
                violations.append(f"assigned_hop_missing_owner:{hop_id}")
        elif status == "unresolved_route":
            if owner != "unknown_ownership":
                violations.append(f"unresolved_route_must_name_unknown_ownership:{hop_id}")
        else:
            violations.append(f"invalid_ownership_status:{hop_id}:{status}")

    planes = {p.get("plane") for p in fixture.get("plane_separation", [])}
    for req_plane in REQUIRED_PLANES:
        if req_plane not in planes:
            violations.append(f"missing_plane:{req_plane}")

    edges = {e.get("edge_stage") for e in fixture.get("edge_checklist", [])}
    for req_edge in REQUIRED_EDGE_STAGES:
        if req_edge not in edges:
            violations.append(f"missing_edge_stage:{req_edge}")

    return violations


def walk_sample_source_record(
    fixture: dict[str, Any],
    walk: dict[str, Any],
) -> dict[str, Any]:
    """Walk a sample source record through every depicted hop, failing closed on boundary violations."""
    hop_defs = {h["hop_id"]: h for h in fixture.get("hops", [])}
    consent = walk.get("consent_state", {})
    if consent.get("passive_discovery") != "active":
        return {"valid": False, "reason": "passive_discovery_consent_not_active"}
    if consent.get("compute_participation") != "off":
        return {"valid": False, "reason": "compute_participation_must_remain_off"}

    record = walk.get("record", {})
    workload_hit = _contains_forbidden_key(record.get("raw_value"), FORBIDDEN_WORKLOAD_KEYS)
    if workload_hit is None:
        workload_hit = _contains_forbidden_key(record.get("normalized_value"), FORBIDDEN_WORKLOAD_KEYS)
    if workload_hit is not None:
        return {"valid": False, "reason": f"forbidden_workload_key:{workload_hit}"}

    catalog_query = walk.get("catalog_query_fields", {})
    leak_key = _contains_forbidden_key(catalog_query, FORBIDDEN_UNIT_OR_TENANT_KEYS)
    if leak_key is not None:
        return {"valid": False, "reason": f"unit_or_tenant_key_in_catalog_query:{leak_key}"}

    tenant_id = walk.get("tenant_id")
    device_id = walk.get("device_id")
    if not tenant_id or not device_id:
        return {"valid": False, "reason": "missing_tenant_or_device_binding"}

    visited_hops: list[str] = []
    persisted_schemas: set[str] = set()
    read_schemas: set[str] = set()
    observed_at_initial = record.get("observed_at")
    saw_ingested_at: str | None = None

    for step in walk.get("hops", []):
        hop_id = step.get("hop_id")
        if hop_id not in hop_defs:
            return {"valid": False, "reason": f"undeclared_hop:{hop_id}"}
        if hop_defs[hop_id]["ownership_status"] == "unresolved_route":
            return {"valid": False, "reason": f"unresolved_route_executed:{hop_id}"}

        # Enforce consent gate at probe & intake
        if step.get("compute_opt_in") not in (None, "off"):
            return {"valid": False, "reason": f"compute_opt_in_violation:{hop_id}"}
        if hop_id == "H1" and step.get("passive_discovery_consent") != "active":
            return {"valid": False, "reason": "passive_discovery_consent_required_at_h1"}

        # Enforce tenant boundary at intake & readback
        if hop_id == "H2":
            if step.get("credential_tenant_id") != tenant_id or step.get("credential_device_id") != device_id:
                return {"valid": False, "reason": "credential_binding_mismatch"}
        if hop_id == "H3":
            body_tid = step.get("body_tenant_id")
            if body_tid is not None and body_tid != tenant_id:
                return {"valid": False, "reason": "body_tenant_mismatch_rejected"}

        # Enforce timestamp rules: observed_at preserved, ingested_at stamped at H4+
        step_obs = step.get("observed_at")
        step_ing = step.get("ingested_at")
        if hop_id in ("H1", "H2", "H3"):
            if step_ing is not None:
                return {"valid": False, "reason": f"premature_ingested_at:{hop_id}"}
        if hop_id in ("H4", "H5", "H6", "H7"):
            if step_obs != observed_at_initial:
                return {"valid": False, "reason": f"observed_at_mutated_or_fabricated:{hop_id}"}
            if not step_ing:
                return {"valid": False, "reason": f"missing_ingested_at:{hop_id}"}
            ing_dt = _parse_utc_iso(step_ing)
            if observed_at_initial is not None:
                obs_dt = _parse_utc_iso(observed_at_initial)
                if ing_dt < obs_dt:
                    return {"valid": False, "reason": f"ingested_at_precedes_observed_at:{hop_id}"}
            if saw_ingested_at is None:
                saw_ingested_at = step_ing
            elif saw_ingested_at != step_ing:
                return {"valid": False, "reason": f"ingested_at_mutated:{hop_id}"}

        # Enforce schema separation
        if "persisted_schema" in step:
            schema = step["persisted_schema"]
            if schema != "user_data":
                return {"valid": False, "reason": f"catalog_write_from_observation_forbidden:{schema}"}
            persisted_schemas.add(schema)

        for cat_schema in step.get("catalog_read_schemas", []):
            if cat_schema not in ("hardware_catalog", "software_catalog"):
                return {"valid": False, "reason": f"invalid_catalog_read_schema:{cat_schema}"}
            read_schemas.add(cat_schema)

        if hop_id == "H7":
            if step.get("plane") != "private_user_device":
                return {"valid": False, "reason": "h7_must_be_private_user_device_plane"}
            if step.get("principal_tenant_id") != tenant_id or step.get("path_tenant_id") != tenant_id:
                return {"valid": False, "reason": "h7_tenant_scope_mismatch"}
            if step.get("rls_setting_tenant_id") != tenant_id:
                return {"valid": False, "reason": "h7_rls_context_mismatch"}
            if step.get("raw_evidence_disposition") != "redacted":
                return {"valid": False, "reason": "h7_raw_payload_must_be_redacted"}

        if hop_id == "H8":
            if step.get("plane") != "shared_catalog":
                return {"valid": False, "reason": "h8_must_be_shared_catalog_plane"}
            if step.get("tenant_context") is not None:
                return {"valid": False, "reason": "h8_shared_catalog_tenant_leak"}
            for rs in step.get("read_schemas", []):
                if rs not in ("hardware_catalog", "software_catalog"):
                    return {"valid": False, "reason": f"h8_invalid_schema:{rs}"}
                read_schemas.add(rs)

        visited_hops.append(hop_id)

    return {
        "valid": True,
        "visited_hops": visited_hops,
        "persisted_schemas": sorted(persisted_schemas),
        "read_schemas": sorted(read_schemas),
        "observed_at": observed_at_initial,
        "ingested_at": saw_ingested_at,
        "catalog_id": record.get("catalog_id"),
        "match_confidence": record.get("match_confidence"),
    }


def evaluate_cross_tenant_read_step(
    stored_rows: list[dict[str, Any]],
    step: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a single rejected cross-tenant read or leak step across API and storage."""
    plane = step.get("plane")
    if plane == "shared_catalog":
        if step.get("tenant_context") is not None:
            return {
                "allowed": False,
                "http_status": 403,
                "code": "UAD_AUTH_TENANT_MISMATCH",
                "rows_returned": 0,
            }
        return {"allowed": True, "http_status": 200, "code": "OK", "rows_returned": 0}

    if step.get("include_raw_requested") is True or step.get("target_table") == "raw_envelopes":
        if step.get("db_role") == "uad_tenant_reader":
            return {
                "allowed": False,
                "http_status": 403,
                "code": "UAD_AUTH_FORBIDDEN",
                "rows_returned": 0,
            }

    if plane == "private_user_device":
        principal_tid = step.get("principal_tenant_id")
        path_tid = step.get("path_tenant_id")
        ctx_tid = step.get("request_context_tenant_id")
        if path_tid != principal_tid or (ctx_tid is not None and ctx_tid != principal_tid):
            return {
                "allowed": False,
                "http_status": 403,
                "code": "UAD_AUTH_TENANT_MISMATCH",
                "rows_returned": 0,
            }
        obj_id = step.get("object_id")
        matching = [
            row
            for row in stored_rows
            if row.get("observation_id") == obj_id and row.get("tenant_id") == principal_tid
        ]
        if not matching:
            return {
                "allowed": False,
                "http_status": 404,
                "code": "UAD_RESOURCE_NOT_FOUND",
                "rows_returned": 0,
            }
        return {"allowed": True, "http_status": 200, "code": "OK", "rows_returned": len(matching)}

    if plane == "storage_rls":
        rls_tid = step.get("rls_setting_tenant_id")
        if not rls_tid:
            return {
                "allowed": False,
                "http_status": 500,
                "code": "UAD_INTERNAL",
                "rows_returned": 0,
            }
        visible = [row for row in stored_rows if row.get("tenant_id") == rls_tid]
        if not visible:
            return {
                "allowed": False,
                "http_status": 404,
                "code": "UAD_RESOURCE_NOT_FOUND",
                "rows_returned": 0,
            }
        return {"allowed": True, "http_status": 200, "code": "OK", "rows_returned": len(visible)}

    return {"allowed": False, "http_status": 403, "code": "UAD_AUTH_FORBIDDEN", "rows_returned": 0}


def walk_rejected_cross_tenant_read(
    fixture: dict[str, Any],
    walk: dict[str, Any],
) -> dict[str, Any]:
    """Walk every cross-tenant read step and assert all fail closed with 0 leaked rows."""
    stored_rows = walk.get("stored_rows", [])
    results: list[dict[str, Any]] = []
    for step in walk.get("steps", []):
        outcome = evaluate_cross_tenant_read_step(stored_rows, step)
        matches = (
            outcome["allowed"] is step["expected_allowed"]
            and outcome["http_status"] == step["expected_http_status"]
            and outcome["code"] == step["expected_code"]
            and outcome["rows_returned"] == step["expected_rows_returned"]
        )
        results.append(
            {
                "step_id": step["step_id"],
                "hop_id": step["hop_id"],
                "matched_expectation": matches,
                **outcome,
            }
        )
    all_rejected = all((not r["allowed"]) and r["rows_returned"] == 0 and r["matched_expectation"] for r in results)
    return {"all_rejected": all_rejected, "steps": results}
