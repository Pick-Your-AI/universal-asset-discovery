"""Offline stdlib-only verifier for UAD-E18-WP11-T01 (#1353).

Validates the cross-platform evidence and permission matrix across:
  - docs/quality/platform-matrix.md
  - schemas/quality/e18_wp11_platform_matrix_v1.json
  - tests/fixtures/quality/e18-wp11-platform-matrix.json
  - project/platform-matrix.yaml and project/source-matrix.yaml
  - schemas/observations/v1.json and tests/fixtures/observations/dual-source.json

All checks are 100% offline, Python >= 3.12 stdlib-only, and fail closed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

REQUIRED_OS_FAMILIES = frozenset({"windows", "linux", "macos", "android", "ios_ipados"})
REQUIRED_DENIED_FAMILIES = frozenset(
    {"windows", "linux", "macos", "android", "ios_ipados", "network", "three_collections"}
)
VALID_OS_FAMILIES = frozenset(
    {
        "windows",
        "linux",
        "macos",
        "android",
        "ios_ipados",
        "network",
        "chromeos",
        "bsd",
        "iot_embedded",
        "virtualization_cloud",
    }
)
VALID_EXECUTION_MODES = frozenset({"native", "emulator", "parser-only", "unsupported", "not_run"})
VALID_EMULATED_OR_NATIVE = frozenset({"native", "emulated", "parser-only", "n/a"})
VALID_FIXTURE_TIERS = frozenset({"F0", "F1", "F2", "F3", "none"})
VALID_EVIDENCE_GRADES = frozenset(
    {
        "offline-synthetic",
        "offline-replay",
        "emulator",
        "approved-native",
        "none-unverified",
        "unsupported-excluded",
    }
)
VALID_RUNNER_KINDS = frozenset({"offline", "emulator", "approved-native-host", "unassigned"})
VALID_DENIED_DISPOSITIONS = frozenset(
    {"expected_fail_blocked", "unsupported", "os_permission_limited"}
)
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "serial_number",
        "unit_serial",
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "build_serial",
        "android_id",
        "entPhysicalSerialNum",
        "ifPhysAddress",
        "sysName",
        "raw_value",
        "raw_payload",
    }
)
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ROUTE_ID_RE = re.compile(r"^RTE-[A-Z0-9-]+$")
CASE_ID_RE = re.compile(r"^DENY-[A-Z0-9-]+$")


class PlatformMatrixValidationError(ValueError):
    """Fail-closed validation error carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def sha256_prefixed(path: Path) -> str:
    """Return 'sha256:<hex>' digest of path."""
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def parse_markdown_table(doc_text: str, block_name: str) -> list[dict[str, str]]:
    """Parse a pipe-delimited markdown table bounded by BEGIN/END HTML comments."""
    begin = f"<!-- BEGIN {block_name} -->"
    end = f"<!-- END {block_name} -->"
    if doc_text.count(begin) != 1 or doc_text.count(end) != 1:
        raise PlatformMatrixValidationError(
            "missing_markdown_block",
            f"Markdown block {block_name!r} missing or duplicated",
        )
    block = doc_text.split(begin, 1)[1].split(end, 1)[0].strip()
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise PlatformMatrixValidationError(
            "malformed_markdown_table",
            f"Markdown table {block_name!r} requires header, separator, and data rows",
        )

    def _split_cells(row_line: str) -> list[str]:
        return [cell.strip() for cell in row_line.strip("|").split("|")]

    headers = [re.sub(r"^`(.*)`$", r"\1", cell) for cell in _split_cells(lines[0])]
    rows: list[dict[str, str]] = []
    for raw_line in lines[2:]:
        cells = _split_cells(raw_line)
        if len(cells) != len(headers):
            raise PlatformMatrixValidationError(
                "malformed_markdown_table",
                f"Table {block_name!r} row column count {len(cells)} != {len(headers)}",
            )
        rows.append(dict(zip(headers, cells)))
    return rows


def verify_pinned_inputs(root: Path, pinned_inputs: dict[str, Any]) -> list[str]:
    """Verify every pinned file exists on disk and matches its SHA-256 digest."""
    errors: list[str] = []
    if not isinstance(pinned_inputs, dict) or not pinned_inputs:
        return ["missing_pinned_inputs"]
    for rel_path, expected in sorted(pinned_inputs.items()):
        if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
            errors.append(f"invalid_pinned_digest_format:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            errors.append(f"missing_pinned_file:{rel_path}")
            continue
        actual = sha256_prefixed(target)
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}")
    return errors


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_nonempty_str_list(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(_is_nonempty_str(x) for x in value)


def validate_matrix_schema_structure(
    matrix: Any, schema: dict[str, Any]
) -> list[str]:
    """Validate top-level matrix document shape against e18_wp11_platform_matrix_v1.json."""
    errors: list[str] = []
    if not isinstance(matrix, dict):
        return ["matrix_not_object"]

    required_top = set(schema.get("required", ()))
    allowed_top = set(schema.get("properties", {}).keys())
    missing_top = sorted(required_top - set(matrix.keys()))
    extra_top = sorted(set(matrix.keys()) - allowed_top)
    if missing_top:
        errors.append(f"missing_top_level_fields:{','.join(missing_top)}")
    if extra_top:
        errors.append(f"unexpected_top_level_fields:{','.join(extra_top)}")

    expected_consts = {
        "schema_version": "1.0.0",
        "work_item": "UAD-E18-WP11-T01",
        "issue": 1353,
        "parent_work_item": "UAD-E18-WP11",
        "parent_issue": 1332,
        "subtask_work_item": "UAD-E18-WP11-T01-ST01",
        "subtask_issue": 1375,
        "doc_ref": "docs/quality/platform-matrix.md",
        "synthetic_only": True,
        "contains_real_pii_or_serials": False,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "operational_approval_granted": False,
    }
    for key, expected in expected_consts.items():
        if matrix.get(key) is not expected and matrix.get(key) != expected:
            errors.append(f"invalid_top_const:{key}")

    cb = matrix.get("collections_boundary")
    if not isinstance(cb, dict):
        errors.append("missing_collections_boundary")
    else:
        if cb.get("schemas") != ["user_data", "hardware_catalog", "software_catalog"]:
            errors.append("invalid_collections_schemas")
        if cb.get("unit_records_confined_to") != "user_data":
            errors.append("invalid_unit_records_confined_to")
        if cb.get("catalog_schemas") != ["hardware_catalog", "software_catalog"]:
            errors.append("invalid_catalog_schemas")
        if cb.get("preserve_source_payload_lineage") is not True:
            errors.append("lineage_must_be_preserved")
        if cb.get("explicit_unverified_fields") is not True:
            errors.append("unverified_fields_must_be_explicit")

    if not isinstance(matrix.get("routes"), list) or not matrix["routes"]:
        errors.append("missing_or_empty_routes")
    if not isinstance(matrix.get("denied_cases"), list) or not matrix["denied_cases"]:
        errors.append("missing_or_empty_denied_cases")

    return errors


def validate_platform_row(
    row: Any,
    *,
    known_platforms: set[str] | frozenset[str] | None = None,
    known_sources: set[str] | frozenset[str] | None = None,
    known_denied_case_ids: set[str] | frozenset[str] | None = None,
    root: Path | None = None,
) -> list[str]:
    """Validate a single platform matrix route row fail-closed."""
    errors: list[str] = []
    if not isinstance(row, dict):
        return ["row_not_object"]

    route_id = row.get("route_id", "")
    if not _is_nonempty_str(route_id) or not ROUTE_ID_RE.fullmatch(route_id):
        errors.append("invalid_route_id")

    platform = row.get("platform")
    if not _is_nonempty_str(platform):
        errors.append("missing_platform")
    elif known_platforms is not None and platform not in known_platforms:
        errors.append(f"unknown_platform:{platform}")

    os_family = row.get("os_family")
    if os_family not in VALID_OS_FAMILIES:
        errors.append(f"invalid_os_family:{os_family}")

    if not _is_nonempty_str(row.get("architecture")):
        errors.append("missing_architecture")
    if not _is_nonempty_str(row.get("os_version")):
        errors.append("missing_os_version")

    mode = row.get("execution_mode")
    if mode not in VALID_EXECUTION_MODES:
        errors.append(f"invalid_execution_mode:{mode}")

    emu_or_native = row.get("emulated_or_native")
    if emu_or_native not in VALID_EMULATED_OR_NATIVE:
        errors.append(f"invalid_emulated_or_native:{emu_or_native}")

    tier = row.get("fixture_tier")
    if tier not in VALID_FIXTURE_TIERS:
        errors.append(f"invalid_fixture_tier:{tier}")

    grade = row.get("evidence_grade")
    if grade not in VALID_EVIDENCE_GRADES:
        errors.append(f"invalid_evidence_grade:{grade}")

    if not _is_nonempty_str(row.get("reason")):
        errors.append("missing_reason")
    if not _is_nonempty_str(row.get("evidence_id")):
        errors.append("missing_evidence_id")
    if not _is_nonempty_str(row.get("next_action")):
        errors.append("missing_next_action")

    # Environment stamp invariants
    stamp = row.get("environment_stamp")
    runner_kind = None
    if not isinstance(stamp, dict):
        errors.append("missing_environment_stamp")
    else:
        runner_kind = stamp.get("runner_kind")
        if runner_kind not in VALID_RUNNER_KINDS:
            errors.append(f"invalid_runner_kind:{runner_kind}")
        if not _is_nonempty_str(stamp.get("runner_id")):
            errors.append("missing_runner_id")
        if stamp.get("isolated_only") is not True:
            errors.append("environment_must_be_isolated")
        if stamp.get("synthetic_only") is not True:
            errors.append("environment_must_be_synthetic")
        if not _is_nonempty_str(stamp.get("stamped_at")):
            errors.append("missing_stamped_at")

    native_proof = row.get("native_proof_present")
    if not isinstance(native_proof, bool):
        errors.append("invalid_native_proof_present")

    # Anti-promotion & execution-mode consistency rules
    if mode == "native" or grade == "approved-native":
        if emu_or_native != "native":
            errors.append("emulator_labeled_native")
        if native_proof is not True:
            errors.append("missing_native_proof")
        if runner_kind != "approved-native-host":
            errors.append("invalid_native_environment_stamp")
        if tier != "F3" or grade != "approved-native" or mode != "native":
            errors.append("tier_grade_mismatch")
    elif mode == "emulator":
        if emu_or_native != "emulated":
            errors.append("emulator_mode_requires_emulated_flag")
        if runner_kind != "emulator":
            errors.append("emulator_mode_requires_emulator_stamp")
        if tier != "F2" or grade != "emulator":
            errors.append("tier_grade_mismatch")
        if native_proof is not False:
            errors.append("emulator_cannot_claim_native_proof")
    elif mode == "parser-only":
        if emu_or_native != "parser-only":
            errors.append("parser_only_requires_parser_only_flag")
        if runner_kind != "offline":
            errors.append("parser_only_requires_offline_stamp")
        expected_grade = {"F0": "offline-synthetic", "F1": "offline-replay"}.get(str(tier))
        if expected_grade is None or grade != expected_grade:
            errors.append("tier_grade_mismatch")
        if native_proof is not False:
            errors.append("parser_only_cannot_claim_native_proof")
    elif mode == "unsupported":
        if emu_or_native != "n/a":
            errors.append("unsupported_requires_na_emulated_flag")
        if grade != "unsupported-excluded":
            errors.append("unsupported_requires_excluded_grade")
        if native_proof is not False:
            errors.append("unsupported_cannot_claim_native_proof")
    elif mode == "not_run":
        if emu_or_native != "n/a":
            errors.append("not_run_requires_na_emulated_flag")
        if tier != "none" or grade != "none-unverified":
            errors.append("not_run_requires_unverified_tier_grade")
        if runner_kind != "unassigned":
            errors.append("not_run_requires_unassigned_stamp")
        if native_proof is not False:
            errors.append("not_run_cannot_claim_native_proof")

    # Source lists
    sup_sources = row.get("supported_sources")
    unsup_sources = row.get("unsupported_sources")
    if not isinstance(sup_sources, list) or not all(_is_nonempty_str(s) for s in sup_sources):
        errors.append("invalid_supported_sources")
    if not isinstance(unsup_sources, list) or not all(_is_nonempty_str(s) for s in unsup_sources):
        errors.append("invalid_unsupported_sources")
    if isinstance(sup_sources, list) and isinstance(unsup_sources, list):
        overlap = set(sup_sources) & set(unsup_sources)
        if overlap:
            errors.append(f"overlapping_supported_and_unsupported_sources:{sorted(overlap)}")
        if mode == "unsupported" and sup_sources:
            errors.append("unsupported_route_cannot_list_supported_sources")
        if known_sources is not None:
            unknown = set(sup_sources) - set(known_sources)
            if unknown:
                errors.append(f"unknown_supported_sources:{sorted(unknown)}")

    # Permissions & denied cases
    if not _is_nonempty_str_list(row.get("required_permissions")):
        errors.append("missing_required_permissions")
    denied_refs = row.get("denied_cases")
    if not _is_nonempty_str_list(denied_refs):
        errors.append("missing_denied_cases")
    elif known_denied_case_ids is not None:
        missing_refs = sorted(set(denied_refs) - set(known_denied_case_ids))
        if missing_refs:
            errors.append(f"unknown_denied_case_refs:{missing_refs}")

    # Evidence references
    refs = row.get("scoped_evidence_refs")
    if not _is_nonempty_str_list(refs):
        errors.append("missing_scoped_evidence_refs")
    elif root is not None:
        for rel in refs:
            if not (root / rel).exists():
                errors.append(f"missing_evidence_ref_file:{rel}")

    # Three-collection & passive boundary
    cb = row.get("collection_boundary")
    if not isinstance(cb, dict):
        errors.append("missing_route_collection_boundary")
    else:
        if cb.get("unit_records_schema") != "user_data":
            errors.append("route_unit_records_must_stay_in_user_data")
        if cb.get("catalog_unit_fields_allowed") is not False:
            errors.append("catalog_cannot_allow_unit_fields")
        if cb.get("preserve_source_payload_lineage") is not True:
            errors.append("route_must_preserve_lineage")
        if cb.get("explicit_unverified_fields") is not True:
            errors.append("route_must_keep_unverified_explicit")
        if cb.get("passive_discovery_only") is not True:
            errors.append("route_must_be_passive_only")
        if cb.get("compute_opt_in_granted") is not False:
            errors.append("compute_opt_in_must_be_false")

    return errors


def validate_denied_case(
    case: Any,
    *,
    known_sources: set[str] | frozenset[str] | None = None,
) -> list[str]:
    """Validate a single explicit denied-case entry."""
    errors: list[str] = []
    if not isinstance(case, dict):
        return ["denied_case_not_object"]

    case_id = case.get("case_id", "")
    if not _is_nonempty_str(case_id) or not CASE_ID_RE.fullmatch(case_id):
        errors.append("invalid_denied_case_id")

    if case.get("os_family") not in REQUIRED_DENIED_FAMILIES:
        errors.append(f"invalid_denied_case_os_family:{case.get('os_family')}")
    if case.get("disposition") not in VALID_DENIED_DISPOSITIONS:
        errors.append(f"invalid_denied_disposition:{case.get('disposition')}")

    for field in (
        "platform",
        "source",
        "attempted_action",
        "required_permission",
        "expected_outcome",
        "reason",
        "evidence_id",
    ):
        if not _is_nonempty_str(case.get(field)):
            errors.append(f"missing_denied_case_{field}")

    if known_sources is not None and case.get("source") not in known_sources:
        errors.append(f"unknown_denied_case_source:{case.get('source')}")
    return errors


def verify_matrix_completeness(
    matrix: dict[str, Any],
    platform_matrix_data: dict[str, Any],
    source_matrix_data: dict[str, Any],
) -> list[str]:
    """Verify 5 OS families, network inventory, all 22 platforms, 8 sources, and denied cases."""
    errors: list[str] = []
    routes = matrix.get("routes", [])
    denied_cases = matrix.get("denied_cases", [])

    known_platforms = {p["platform"] for p in platform_matrix_data.get("platforms", [])}
    known_sources = {s["id"] for s in source_matrix_data.get("sources", [])}

    seen_route_ids: set[str] = set()
    seen_case_ids: set[str] = set()
    for case in denied_cases:
        cid = case.get("case_id", "")
        if cid in seen_case_ids:
            errors.append(f"duplicate_denied_case_id:{cid}")
        seen_case_ids.add(cid)

    covered_platforms: set[str] = set()
    covered_route_families: set[str] = set()
    covered_sources: set[str] = set()

    for row in routes:
        rid = row.get("route_id", "")
        if rid in seen_route_ids:
            errors.append(f"duplicate_route_id:{rid}")
        seen_route_ids.add(rid)
        covered_platforms.add(row.get("platform", ""))
        covered_route_families.add(row.get("os_family", ""))
        for src in row.get("supported_sources", []):
            covered_sources.add(src)

    missing_families = sorted(REQUIRED_OS_FAMILIES - covered_route_families)
    if missing_families:
        errors.append(f"missing_os_families:{missing_families}")
    if "network" not in covered_route_families:
        errors.append("missing_network_inventory_route")

    missing_platforms = sorted(known_platforms - covered_platforms)
    if missing_platforms:
        errors.append(f"missing_platforms:{missing_platforms}")

    missing_sources = sorted(known_sources - covered_sources)
    if missing_sources:
        errors.append(f"missing_sources:{missing_sources}")

    denied_families = {c.get("os_family", "") for c in denied_cases}
    missing_denied_families = sorted(REQUIRED_DENIED_FAMILIES - denied_families)
    if missing_denied_families:
        errors.append(f"missing_denied_case_families:{missing_denied_families}")

    return errors


def verify_doc_parity(
    doc_text: str, matrix: dict[str, Any], root: Path
) -> list[str]:
    """Verify docs/quality/platform-matrix.md tables match the JSON fixture 1-to-1."""
    errors: list[str] = []

    pinned_rows = parse_markdown_table(doc_text, "pinned-inputs")
    doc_pins: dict[str, str] = {}
    for row in pinned_rows:
        m = re.search(r"\[`([^`]+)`\]", row["Artifact Path"])
        if not m:
            errors.append(f"malformed_pinned_row:{row['Artifact Path']}")
            continue
        doc_pins[m.group(1)] = row["SHA-256 Digest"].strip("`")
    if doc_pins != matrix.get("pinned_inputs"):
        errors.append("pinned_inputs_doc_fixture_mismatch")
    errors.extend(verify_pinned_inputs(root, doc_pins))

    doc_routes = parse_markdown_table(doc_text, "platform-evidence-matrix")
    fix_routes = matrix.get("routes", [])
    if len(doc_routes) != len(fix_routes):
        errors.append(f"route_count_mismatch:{len(doc_routes)}!={len(fix_routes)}")
    else:
        for doc_row, fix_row in zip(doc_routes, fix_routes):
            rid = fix_row["route_id"]
            if doc_row["Route ID"].strip("`") != rid:
                errors.append(f"route_id_mismatch:{doc_row['Route ID']}!={rid}")
                continue
            if doc_row["Platform"].strip("`") != fix_row["platform"]:
                errors.append(f"platform_mismatch:{rid}")
            if doc_row["OS Family"].strip("`") != fix_row["os_family"]:
                errors.append(f"os_family_mismatch:{rid}")
            if doc_row["Architecture"].strip("`") != fix_row["architecture"]:
                errors.append(f"architecture_mismatch:{rid}")
            if doc_row["OS / Version Scope"].strip("`") != fix_row["os_version"]:
                errors.append(f"os_version_mismatch:{rid}")
            if doc_row["Emulated or Native"].strip("`") != fix_row["emulated_or_native"]:
                errors.append(f"emulated_or_native_mismatch:{rid}")
            if doc_row["Execution Mode"].strip("`") != fix_row["execution_mode"]:
                errors.append(f"execution_mode_mismatch:{rid}")
            if doc_row["Evidence ID"].strip("`") != fix_row["evidence_id"]:
                errors.append(f"evidence_id_mismatch:{rid}")
            if doc_row["Reason"].strip() != fix_row["reason"].strip():
                errors.append(f"reason_mismatch:{rid}")
            doc_sources = [
                s.strip().strip("`")
                for s in doc_row["Supported Sources"].split(",")
                if s.strip()
            ]
            expected_sources = fix_row["supported_sources"] or ["none"]
            if doc_sources != expected_sources:
                errors.append(f"supported_sources_mismatch:{rid}")
            doc_perms = [
                p.strip().strip("`")
                for p in doc_row["Required Permissions"].split(",")
                if p.strip()
            ]
            if doc_perms != fix_row["required_permissions"]:
                errors.append(f"required_permissions_mismatch:{rid}")
            expected_stamp = (
                f"`{fix_row['environment_stamp']['runner_kind']}` "
                f"(`{fix_row['environment_stamp']['runner_id']}`)"
            )
            if doc_row["Environment Stamp"].strip() != expected_stamp:
                errors.append(f"environment_stamp_mismatch:{rid}")

    doc_denied = parse_markdown_table(doc_text, "denied-cases-matrix")
    fix_denied = matrix.get("denied_cases", [])
    if len(doc_denied) != len(fix_denied):
        errors.append(f"denied_count_mismatch:{len(doc_denied)}!={len(fix_denied)}")
    else:
        for doc_case, fix_case in zip(doc_denied, fix_denied):
            cid = fix_case["case_id"]
            if doc_case["Case ID"].strip("`") != cid:
                errors.append(f"denied_case_id_mismatch:{doc_case['Case ID']}!={cid}")
                continue
            if doc_case["OS Family"].strip("`") != fix_case["os_family"]:
                errors.append(f"denied_os_family_mismatch:{cid}")
            if doc_case["Platform"].strip("`") != fix_case["platform"]:
                errors.append(f"denied_platform_mismatch:{cid}")
            if doc_case["Source"].strip("`") != fix_case["source"]:
                errors.append(f"denied_source_mismatch:{cid}")
            if doc_case["Disposition"].strip("`") != fix_case["disposition"]:
                errors.append(f"denied_disposition_mismatch:{cid}")
            if doc_case["Evidence ID"].strip("`") != fix_case["evidence_id"]:
                errors.append(f"denied_evidence_id_mismatch:{cid}")

    return errors


def validate_catalog_boundary_record(target_schema: str, record: dict[str, Any]) -> list[str]:
    """Enforce PostgreSQL three-collection separation on synthetic records."""
    if target_schema == "user_data":
        return []
    if target_schema not in {"hardware_catalog", "software_catalog"}:
        return [f"unknown_schema:{target_schema}"]
    forbidden = sorted(set(record.keys()) & FORBIDDEN_CATALOG_UNIT_KEYS)
    if forbidden:
        return [f"catalog_unit_leakage:{target_schema}:{','.join(forbidden)}"]
    return []


def verify_deliverable(root: Path) -> dict[str, Any]:
    """Run complete offline verification for UAD-E18-WP11-T01 (#1353)."""
    doc_path = root / "docs" / "quality" / "platform-matrix.md"
    schema_path = root / "schemas" / "quality" / "e18_wp11_platform_matrix_v1.json"
    fixture_path = root / "tests" / "fixtures" / "quality" / "e18-wp11-platform-matrix.json"
    platform_matrix_path = root / "project" / "platform-matrix.yaml"
    source_matrix_path = root / "project" / "source-matrix.yaml"

    doc_text = doc_path.read_text(encoding="utf-8")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    matrix = json.loads(fixture_path.read_text(encoding="utf-8"))
    platform_matrix = json.loads(platform_matrix_path.read_text(encoding="utf-8"))
    source_matrix = json.loads(source_matrix_path.read_text(encoding="utf-8"))

    known_platforms = {p["platform"] for p in platform_matrix["platforms"]}
    known_sources = {s["id"] for s in source_matrix["sources"]}
    known_denied_ids = {c["case_id"] for c in matrix.get("denied_cases", [])}

    errors: list[str] = []
    errors.extend(validate_matrix_schema_structure(matrix, schema))
    errors.extend(verify_pinned_inputs(root, matrix.get("pinned_inputs", {})))
    errors.extend(verify_matrix_completeness(matrix, platform_matrix, source_matrix))
    for row in matrix.get("routes", []):
        row_errs = validate_platform_row(
            row,
            known_platforms=known_platforms,
            known_sources=known_sources,
            known_denied_case_ids=known_denied_ids,
            root=root,
        )
        errors.extend(f"{row.get('route_id', 'unknown')}:{err}" for err in row_errs)
    for case in matrix.get("denied_cases", []):
        case_errs = validate_denied_case(case, known_sources=known_sources)
        errors.extend(f"{case.get('case_id', 'unknown')}:{err}" for err in case_errs)
    errors.extend(verify_doc_parity(doc_text, matrix, root))

    return {
        "valid": not errors,
        "errors": errors,
        "route_count": len(matrix.get("routes", [])),
        "denied_case_count": len(matrix.get("denied_cases", [])),
        "platform_count": len({r["platform"] for r in matrix.get("routes", [])}),
        "os_families": sorted({r["os_family"] for r in matrix.get("routes", [])}),
        "execution_modes": sorted({r["execution_mode"] for r in matrix.get("routes", [])}),
    }
