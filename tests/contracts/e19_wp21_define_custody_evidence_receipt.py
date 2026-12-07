"""Executable custody and evidence receipt verifier (UAD-E19-WP21-T01 / #1467).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/agents/handoff.md.
  - Mermaid workflow diagram label inspection.
  - Pinned SHA-256 verification for upstream contract and prompt inputs.
  - Canonical SHA-256 manifest sealing and fail-closed receipt manifest
    validation (item, writer, branch/ref/tree_sha/commit_sha, paths,
    artifact_digests, exact_tests with explicit synthetic/native result_origin,
    skips, unresolved_gates, unverified_fields, and next_owner_acknowledgment).
  - Deterministic sender/receiver handoff reconciliation enforcing manifest
    validation prior to writer reassignment, exact revision & hash matching,
    single-writer / no-double-writer rules, no unsupported status promotion, and
    three-collection / passive-only architectural boundaries.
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
    "receipt-fields",
    "handoff-gates",
    "reconciliation-steps",
    "tabletop-scenarios",
)

MANIFEST_SEALED_FIELDS = (
    "receipt_id",
    "item",
    "issue_ref",
    "writer",
    "next_owner",
    "branch",
    "ref",
    "tree_sha",
    "commit_sha",
    "paths",
    "artifact_digests",
    "exact_tests",
    "skips",
    "unresolved_gates",
    "unverified_fields",
    "status",
    "architecture_boundary",
)

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ISSUE_REF_RE = re.compile(r"^#\d+$")
HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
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
    """Verify the mermaid workflow diagram contains all required labels."""
    mermaid = extract_mermaid_block(markdown_text)
    errors: list[str] = []
    for key, label in required_labels.items():
        if label not in mermaid:
            errors.append(f"missing_diagram_label:{key}:{label}")
    return errors


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables and diagram labels in docs/agents/handoff.md match the fixture."""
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

    field_rows = parse_markdown_table(markdown_text, "receipt-fields")
    doc_fields = [row["Field"] for row in field_rows]
    if doc_fields != fixture["receipt_spec"]["required_fields"]:
        errors.append("receipt_fields_table_mismatch")

    gate_rows = parse_markdown_table(markdown_text, "handoff-gates")
    doc_gates = [row["Gate ID"] for row in gate_rows]
    fix_gates = [gate["gate_id"] for gate in fixture["handoff_gates"]]
    if doc_gates != fix_gates:
        errors.append("handoff_gates_table_mismatch")

    step_rows = parse_markdown_table(markdown_text, "reconciliation-steps")
    doc_steps = [row["Step"] for row in step_rows]
    fix_steps = [step["step_id"] for step in fixture["reconciliation_steps"]]
    if doc_steps != fix_steps:
        errors.append("reconciliation_steps_table_mismatch")

    scenario_rows = parse_markdown_table(markdown_text, "tabletop-scenarios")
    doc_scenarios = [row["Scenario ID"] for row in scenario_rows]
    fix_scenarios = [sc["scenario_id"] for sc in fixture["tabletop_scenarios"]]
    if doc_scenarios != fix_scenarios:
        errors.append("tabletop_scenarios_table_mismatch")

    return errors


def canonical_manifest_sha256(receipt: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over the 17 sealed manifest fields."""
    payload = {field_name: receipt.get(field_name) for field_name in MANIFEST_SEALED_FIELDS}
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True if two repo-relative paths are identical or nested."""
    a = path_a.rstrip("/")
    b = path_b.rstrip("/")
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _scan_hygiene(obj: Any) -> list[str]:
    """Detect local home paths or credential material in serialized receipts."""
    text = json.dumps(obj, sort_keys=True, ensure_ascii=True)
    errors: list[str] = []
    if LOCAL_HOME_PATH_RE.search(text):
        errors.append("local_home_path_exposed")
    for rx in SECRET_PATTERNS:
        if rx.search(text):
            errors.append("secret_material_exposed")
            break
    return errors


def validate_receipt_manifest(receipt: dict[str, Any], spec: dict[str, Any]) -> list[str]:
    """Validate a custody and evidence receipt manifest fail-closed."""
    if not isinstance(receipt, dict):
        return ["invalid_receipt_type"]

    errors: list[str] = []
    required = spec.get("required_fields", [])
    for field_name in required:
        if field_name not in receipt:
            errors.append(f"missing_field:{field_name}")
    if errors:
        return errors

    errors.extend(_scan_hygiene(receipt))

    for str_field in ("receipt_id", "item", "branch"):
        val = receipt[str_field]
        if not isinstance(val, str) or not val.strip():
            errors.append(f"invalid_field_type:{str_field}")

    if not isinstance(receipt["issue_ref"], str) or not ISSUE_REF_RE.fullmatch(receipt["issue_ref"]):
        errors.append("invalid_field_type:issue_ref")

    branch = receipt["branch"]
    ref = receipt["ref"]
    if not isinstance(ref, str) or not ref.startswith("refs/"):
        errors.append("invalid_field_type:ref")
    elif isinstance(branch, str) and branch and ref != f"refs/heads/{branch}":
        errors.append("branch_ref_mismatch")

    for sha_field in ("tree_sha", "commit_sha"):
        val = receipt[sha_field]
        if not isinstance(val, str) or not HEX40_RE.fullmatch(val):
            errors.append(f"invalid_revision_sha:{sha_field}")

    if not isinstance(receipt["manifest_sha256"], str) or not SHA256_RE.fullmatch(
        receipt["manifest_sha256"]
    ):
        errors.append("invalid_field_type:manifest_sha256")

    writer = receipt["writer"]
    if isinstance(writer, list) or (isinstance(writer, str) and ("," in writer or " " in writer)):
        errors.append("double_writer_refused")
    elif not isinstance(writer, str) or not HANDLE_RE.fullmatch(writer):
        errors.append("invalid_field_type:writer")

    next_owner = receipt["next_owner"]
    if isinstance(next_owner, list) or not isinstance(next_owner, str) or not HANDLE_RE.fullmatch(next_owner):
        errors.append("invalid_field_type:next_owner")

    paths = receipt["paths"]
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
        errors.append("invalid_field_type:paths")
    else:
        for path_item in paths:
            if path_item.startswith("/") or ".." in Path(path_item).parts:
                errors.append(f"unsafe_artifact_path:{path_item}")

    digests = receipt["artifact_digests"]
    if not isinstance(digests, dict):
        errors.append("invalid_field_type:artifact_digests")
    else:
        if isinstance(paths, list) and set(digests.keys()) != set(paths):
            errors.append("artifact_digests_paths_mismatch")
        for path_key, digest_val in digests.items():
            if not isinstance(digest_val, str) or not SHA256_RE.fullmatch(digest_val):
                errors.append(f"invalid_artifact_digest:{path_key}")

    allowed_origins = tuple(spec.get("allowed_result_origins", ("synthetic", "native")))
    exact_tests = receipt["exact_tests"]
    total_skipped_in_tests = 0
    if not isinstance(exact_tests, list) or not exact_tests:
        errors.append("invalid_field_type:exact_tests")
    else:
        for idx, entry in enumerate(exact_tests):
            if not isinstance(entry, dict):
                errors.append(f"invalid_test_entry:{idx}")
                continue
            if not isinstance(entry.get("command"), str) or not entry["command"].strip():
                errors.append(f"invalid_test_command:{idx}")
            if not isinstance(entry.get("scope"), str) or not entry["scope"].strip():
                errors.append(f"invalid_test_scope:{idx}")
            if entry.get("result_origin") not in allowed_origins:
                errors.append(f"missing_or_unknown_result_origin:{idx}")
            for count_key in ("passed", "failed", "skipped"):
                count_val = entry.get(count_key)
                if isinstance(count_val, bool) or not isinstance(count_val, int) or count_val < 0:
                    errors.append(f"invalid_test_count:{idx}:{count_key}")
            if isinstance(entry.get("skipped"), int) and not isinstance(entry.get("skipped"), bool):
                total_skipped_in_tests += entry["skipped"]

    skips = receipt["skips"]
    if not isinstance(skips, list):
        errors.append("invalid_field_type:skips")
    else:
        for idx, skip_entry in enumerate(skips):
            if not isinstance(skip_entry, dict):
                errors.append(f"invalid_skip_entry:{idx}")
                continue
            if not isinstance(skip_entry.get("check_id"), str) or not skip_entry["check_id"].strip():
                errors.append(f"invalid_skip_check_id:{idx}")
            if not isinstance(skip_entry.get("reason"), str) or not skip_entry["reason"].strip():
                errors.append(f"invalid_skip_reason:{idx}")
            if skip_entry.get("result_origin") not in allowed_origins:
                errors.append(f"invalid_skip_origin:{idx}")
            if skip_entry.get("promoted_as_pass") or skip_entry.get("counted_as_pass"):
                errors.append("unsupported_status_promotion:skipped_check_promoted")
        if total_skipped_in_tests > 0 and len(skips) == 0:
            errors.append("unsupported_status_promotion:unrecorded_skips")

    gates = receipt["unresolved_gates"]
    if not isinstance(gates, list):
        errors.append("invalid_field_type:unresolved_gates")
    else:
        for idx, gate in enumerate(gates):
            if not isinstance(gate, dict):
                errors.append(f"invalid_gate_entry:{idx}")
                continue
            for key in ("gate_id", "reason", "unblock_criteria"):
                if not isinstance(gate.get(key), str) or not gate[key].strip():
                    errors.append(f"invalid_gate_field:{idx}:{key}")
            if not isinstance(gate.get("blocking"), bool):
                errors.append(f"invalid_gate_field:{idx}:blocking")

    unverified = receipt["unverified_fields"]
    if not isinstance(unverified, list) or not all(isinstance(x, str) and x.strip() for x in unverified):
        errors.append("invalid_field_type:unverified_fields")

    if receipt["status"] not in spec.get("allowed_statuses", []):
        errors.append(f"unknown_status:{receipt['status']}")
    if receipt["handoff_disposition"] not in spec.get("allowed_dispositions", []):
        errors.append(f"unknown_disposition:{receipt['handoff_disposition']}")

    boundary = receipt["architecture_boundary"]
    if not isinstance(boundary, dict):
        errors.append("invalid_field_type:architecture_boundary")
    else:
        target_col = boundary.get("target_collection")
        if target_col in ("hardware_catalog", "software_catalog"):
            errors.append("catalog_unit_leak_refused")
        elif target_col != "user_data":
            errors.append("unknown_collection")
        if boundary.get("compute_opt_in") is not False:
            errors.append("compute_opt_in_required")
        if boundary.get("passive_discovery_only") is not True:
            errors.append("compute_opt_in_required")
        if boundary.get("synthetic_only") is not True or boundary.get("contains_real_pii_or_serials") is not False:
            errors.append("non_synthetic_receipt_refused")
        if (
            boundary.get("synthetic_only") is True
            and isinstance(exact_tests, list)
            and any(isinstance(t, dict) and t.get("result_origin") == "native" for t in exact_tests)
            and receipt.get("native_execution_verified") is not True
        ):
            errors.append("unsupported_status_promotion:synthetic_labeled_as_native")

    ack = receipt["next_owner_acknowledgment"]
    if not isinstance(ack, dict):
        errors.append("invalid_field_type:next_owner_acknowledgment")
    else:
        for key in ("acknowledged_by", "acknowledged_revision", "acknowledged_manifest_sha256", "timestamp_utc"):
            if key not in ack or not isinstance(ack.get(key), str):
                errors.append(f"invalid_acknowledgment_field:{key}")
        if not isinstance(ack.get("acknowledged"), bool):
            errors.append("invalid_acknowledgment_field:acknowledged")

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


def _refuse_result(
    disposition: str,
    reason: str,
    writer_before: str | None,
    handoff_state: str,
    status_after: str,
    errors: list[str] | None = None,
) -> dict[str, Any]:
    """Build a fail-closed reconciliation result preserving existing writer."""
    return {
        "disposition": disposition,
        "reason": reason,
        "writer_before": writer_before,
        "writer_after": writer_before,
        "writer_changed": False,
        "handoff_state": handoff_state,
        "status_after": status_after,
        "manifest_validated_before_transfer": True,
        "errors": errors or [reason],
    }


def reconcile_handoff(
    sender_receipt: dict[str, Any],
    receiver_expectation: dict[str, Any],
    active_leases: dict[str, Any] | None = None,
    spec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate receipt manifest, reconcile revision & hashes, and enforce handoff gates."""
    writer_raw = sender_receipt.get("writer") if isinstance(sender_receipt, dict) else None
    writer_before = writer_raw if isinstance(writer_raw, str) and "," not in writer_raw else None
    current_status = (
        str(sender_receipt.get("status", "status::in_progress"))
        if isinstance(sender_receipt, dict)
        else "status::blocked"
    )
    if spec is None:
        raise ValueError("receipt_spec is required")

    # 1. Validate receipt manifest BEFORE changing writer assignment.
    errors = validate_receipt_manifest(sender_receipt, spec)
    if errors:
        if "double_writer_refused" in errors:
            lease_owner = (active_leases or {}).get("items", {}).get(sender_receipt.get("item"))
            preserved_owner = lease_owner if isinstance(lease_owner, str) else writer_before
            return _refuse_result(
                "refused",
                "double_writer_refused",
                preserved_owner,
                "refused",
                current_status,
                errors,
            )
        if any(err.startswith("unsupported_status_promotion") for err in errors):
            return _refuse_result(
                "refused",
                "unsupported_status_promotion",
                writer_before,
                "refused",
                "status::blocked" if current_status == "status::done" else current_status,
                errors,
            )
        for boundary_err in ("catalog_unit_leak_refused", "compute_opt_in_required"):
            if boundary_err in errors:
                return _refuse_result(
                    "refused",
                    boundary_err,
                    writer_before,
                    "refused",
                    current_status,
                    errors,
                )
        return _refuse_result(
            "refused",
            "manifest_invalid",
            writer_before,
            "refused",
            current_status,
            errors,
        )

    # 2. Enforce single active writer across active item & path leases.
    if active_leases:
        item_owner = active_leases.get("items", {}).get(sender_receipt["item"])
        if item_owner is not None and item_owner != writer_before:
            return _refuse_result(
                "refused",
                "double_writer_refused",
                item_owner,
                "refused",
                current_status,
                [f"competing_item_writer:{writer_before}!={item_owner}"],
            )
        for path_item in sender_receipt["paths"]:
            for leased_path, leased_owner in active_leases.get("paths", {}).items():
                if _paths_overlap(path_item, leased_path) and leased_owner != writer_before:
                    return _refuse_result(
                        "refused",
                        "double_writer_refused",
                        leased_owner,
                        "refused",
                        current_status,
                        [f"competing_path_writer:{path_item}:{leased_owner}"],
                    )

    # 3. Reconcile exact hashes (manifest_sha256 + artifact_digests).
    recomputed_manifest_sha = canonical_manifest_sha256(sender_receipt)
    expected_manifest_sha = receiver_expectation.get("expected_manifest_sha256")
    expected_artifact_digests = receiver_expectation.get("expected_artifact_digests")
    if (
        recomputed_manifest_sha != sender_receipt["manifest_sha256"]
        or sender_receipt["manifest_sha256"] != expected_manifest_sha
        or sender_receipt["artifact_digests"] != expected_artifact_digests
    ):
        return _refuse_result(
            "unresolved",
            "digest_mismatch",
            writer_before,
            "unresolved",
            "status::blocked",
            ["digest_mismatch"],
        )

    # 4. Reconcile exact git revision (commit_sha, tree_sha, branch, ref).
    revision_pairs = (
        ("commit_sha", "expected_commit_sha"),
        ("tree_sha", "expected_tree_sha"),
        ("branch", "expected_branch"),
        ("ref", "expected_ref"),
    )
    for receipt_key, expect_key in revision_pairs:
        if sender_receipt[receipt_key] != receiver_expectation.get(expect_key):
            return _refuse_result(
                "unresolved",
                "revision_mismatch",
                writer_before,
                "unresolved",
                "status::blocked",
                [f"revision_mismatch:{receipt_key}"],
            )

    # 5. Prevent unsupported status promotion.
    has_failed_tests = any(t["failed"] > 0 for t in sender_receipt["exact_tests"])
    total_passed = sum(t["passed"] for t in sender_receipt["exact_tests"])
    ack = sender_receipt["next_owner_acknowledgment"]
    ack_valid = (
        ack["acknowledged"] is True
        and ack["acknowledged_by"] == sender_receipt["next_owner"]
        and ack["acknowledged_revision"] == sender_receipt["commit_sha"]
        and ack["acknowledged_manifest_sha256"] == sender_receipt["manifest_sha256"]
    )
    claiming_done_or_complete = (
        sender_receipt["status"] == "status::done"
        or sender_receipt["handoff_disposition"] == "completed"
    )
    if claiming_done_or_complete:
        if sender_receipt["unresolved_gates"] or has_failed_tests or total_passed == 0:
            return _refuse_result(
                "refused",
                "unsupported_status_promotion",
                writer_before,
                "refused",
                "status::blocked",
                ["unsupported_status_promotion:unresolved_or_failing_evidence"],
            )
        if not ack_valid:
            return _refuse_result(
                "refused",
                "unsupported_status_promotion",
                writer_before,
                "refused",
                "status::blocked",
                ["unsupported_status_promotion:missing_next_owner_acknowledgment"],
            )

    # 6. Hold at blocked when unresolved gates remain.
    if sender_receipt["unresolved_gates"]:
        return _refuse_result(
            "blocked",
            "unresolved_gates_present",
            writer_before,
            "blocked",
            "status::blocked",
            ["unresolved_gates_present"],
        )

    # 7. Hold at blocked when explicit next owner acknowledgment is missing or stale.
    if not ack_valid:
        return _refuse_result(
            "blocked",
            "acknowledgment_missing_or_mismatch",
            writer_before,
            "blocked",
            "status::blocked",
            ["acknowledgment_missing_or_mismatch"],
        )

    # 8. Exact revision, matching digest, clear gates, and explicit next-owner ack -> transfer.
    return {
        "disposition": "completed",
        "reason": "handoff_completed",
        "writer_before": writer_before,
        "writer_after": sender_receipt["next_owner"],
        "writer_changed": True,
        "handoff_state": "completed",
        "status_after": sender_receipt["status"],
        "manifest_validated_before_transfer": True,
        "errors": [],
    }


def replay_tabletop_scenario(
    fixture: dict[str, Any], scenario: dict[str, Any]
) -> dict[str, Any]:
    """Replay a custody-handoff tabletop scenario deterministically offline."""
    spec = copy.deepcopy(fixture["receipt_spec"])
    receipt = copy.deepcopy(scenario["sender_receipt"])
    expectation = copy.deepcopy(scenario["receiver_expectation"])
    active_leases = copy.deepcopy(scenario.get("active_leases"))
    return reconcile_handoff(
        receipt,
        expectation,
        active_leases=active_leases,
        spec=spec,
    )
