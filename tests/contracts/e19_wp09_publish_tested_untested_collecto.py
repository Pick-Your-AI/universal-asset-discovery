"""Offline stdlib-only verifier for UAD-E19-WP09-T01 (#1418) and ST01 (#1439).

Validates ``docs/platforms/support.md`` and its synthetic fixture
``tests/fixtures/platform-support/e19-wp09/collector-capabilities-matrix.json``
against ``project/platform-matrix.yaml``, ``schemas/observations/v1.json``,
and approved local fixture receipts on disk.

All checks fail closed with :class:`SupportMatrixValidationError` when:
  - any pinned SHA-256 digest drifts from disk,
  - any of the 22 platforms in ``project/platform-matrix.yaml`` is missing,
  - any ``tested_synthetic`` or supported claim lacks scoped local evidence,
  - a skipped/``not_run`` test or synthetic fixture infers ``F3-approved-native``,
  - a missing native receipt is omitted or falsely marked present,
  - ``unsupported`` is conflated with ``failed`` or ``unverified``,
  - any platform lacks least privilege, device policy, permission refusal
    behavior, or browser/background restrictions,
  - unit-specific identifiers enter ``hardware_catalog``/``software_catalog``,
  - or passive discovery enables compute opt-in / operational approval.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

ALLOWED_CELL_STATES = frozenset({"tested_synthetic", "unverified", "unsupported", "failed"})
ALLOWED_EVIDENCE_TAGS = frozenset(
    {
        "F0-synthetic-offline",
        "F1-replay-golden",
        "F2-emulator-sandbox",
        "F3-approved-native",
        "none-unverified",
        "unsupported-excluded",
    }
)
SYNTHETIC_EVIDENCE_TAGS = frozenset(
    {"F0-synthetic-offline", "F1-replay-golden", "F2-emulator-sandbox"}
)
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "observation_id",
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
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class SupportMatrixValidationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def extract_block(doc_text: str, name: str) -> str:
    """Return the content inside ``<!-- BEGIN name -->`` / ``<!-- END name -->``."""
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    if doc_text.count(begin) != 1 or doc_text.count(end) != 1:
        raise SupportMatrixValidationError(
            "missing_markdown_block", f"block {name!r} missing or duplicated"
        )
    return doc_text.split(begin, 1)[1].split(end, 1)[0].strip()


def parse_markdown_table(doc_text: str, block_name: str) -> list[dict[str, str]]:
    """Parse a pipe-delimited Markdown table inside a named block."""
    block = extract_block(doc_text, block_name)
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise SupportMatrixValidationError(
            "malformed_markdown_table", f"block {block_name!r} has fewer than 3 table lines"
        )
    headers = [cell.strip().strip("`") for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for raw_line in lines[2:]:
        cells = [cell.strip() for cell in raw_line.strip("|").split("|")]
        if len(cells) != len(headers):
            raise SupportMatrixValidationError(
                "malformed_markdown_table",
                f"block {block_name!r} row column count {len(cells)} != {len(headers)}",
            )
        rows.append(dict(zip(headers, cells)))
    return rows


def sha256_prefixed(path: Path) -> str:
    """Return ``sha256:<hex>`` digest of a file."""
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def verify_pinned_inputs(root: Path, pinned_inputs: dict[str, str]) -> None:
    """Verify every pinned input path exists on disk and matches its SHA-256 digest."""
    if not pinned_inputs:
        raise SupportMatrixValidationError("missing_pinned_inputs", "pinned_inputs is empty")
    for rel_path, expected_digest in pinned_inputs.items():
        target = root / rel_path
        if not target.is_file():
            raise SupportMatrixValidationError(
                "missing_pinned_file", f"pinned file missing: {rel_path}"
            )
        actual_digest = sha256_prefixed(target)
        if actual_digest != expected_digest:
            raise SupportMatrixValidationError(
                "pinned_digest_mismatch",
                f"{rel_path}: expected {expected_digest}, got {actual_digest}",
            )


def verify_markdown_parity(
    doc_text: str, fixture: dict[str, Any], root: Path
) -> dict[str, int]:
    """Check parity between docs/platforms/support.md tables and JSON fixture."""
    pinned_rows = parse_markdown_table(doc_text, "pinned-sources")
    doc_pins: dict[str, str] = {}
    for row in pinned_rows:
        link_cell = row["Artifact Path"]
        m = re.search(r"\[`([^`]+)`\]", link_cell)
        if not m:
            raise SupportMatrixValidationError(
                "malformed_pinned_row", f"cannot parse path from {link_cell!r}"
            )
        doc_pins[m.group(1)] = row["SHA-256 Digest"].strip("`")

    if doc_pins != fixture["pinned_inputs"]:
        raise SupportMatrixValidationError(
            "pinned_table_drift",
            "docs/platforms/support.md pinned-sources table differs from fixture pinned_inputs",
        )
    verify_pinned_inputs(root, doc_pins)

    cap_rows = parse_markdown_table(doc_text, "platform-capability-matrix")
    fixture_caps = fixture["support_matrix"]
    if len(cap_rows) != len(fixture_caps):
        raise SupportMatrixValidationError(
            "capability_matrix_drift",
            f"doc rows ({len(cap_rows)}) != fixture rows ({len(fixture_caps)})",
        )
    for doc_row, fix_row in zip(cap_rows, fixture_caps):
        if doc_row["Row ID"].strip("`") != fix_row["row_id"]:
            raise SupportMatrixValidationError(
                "capability_matrix_drift",
                f"row ID mismatch: {doc_row['Row ID']} != {fix_row['row_id']}",
            )
        if doc_row["Platform"].strip("`") != fix_row["platform"]:
            raise SupportMatrixValidationError(
                "capability_matrix_drift",
                f"platform mismatch on {fix_row['row_id']}",
            )
        if doc_row["Availability Status"].strip("`") != fix_row["availability_status"]:
            raise SupportMatrixValidationError(
                "capability_matrix_drift",
                f"availability mismatch on {fix_row['row_id']}",
            )
        if doc_row["Cell State"].strip("`") != fix_row["cell_state"]:
            raise SupportMatrixValidationError(
                "capability_matrix_drift",
                f"cell_state mismatch on {fix_row['row_id']}",
            )
        if doc_row["Evidence Tag"].strip("`") != fix_row["evidence_tag"]:
            raise SupportMatrixValidationError(
                "capability_matrix_drift",
                f"evidence_tag mismatch on {fix_row['row_id']}",
            )

    perm_rows = parse_markdown_table(doc_text, "permission-labels-matrix")
    fixture_perms = fixture["permission_labels"]
    if len(perm_rows) != len(fixture_perms):
        raise SupportMatrixValidationError(
            "permission_matrix_drift",
            f"doc permission rows ({len(perm_rows)}) != fixture ({len(fixture_perms)})",
        )
    for doc_row, fix_row in zip(perm_rows, fixture_perms):
        if doc_row["Label ID"].strip("`") != fix_row["label_id"]:
            raise SupportMatrixValidationError(
                "permission_matrix_drift",
                f"label ID mismatch: {doc_row['Label ID']} != {fix_row['label_id']}",
            )

    rec_rows = parse_markdown_table(doc_text, "evidence-receipt-reconciliation")
    fixture_recs = fixture["evidence_reconciliation"]
    if len(rec_rows) != len(fixture_recs):
        raise SupportMatrixValidationError(
            "reconciliation_matrix_drift",
            f"doc reconciliation rows ({len(rec_rows)}) != fixture ({len(fixture_recs)})",
        )
    for doc_row, fix_row in zip(rec_rows, fixture_recs):
        if doc_row["Platform Scope"].replace("`", "") != fix_row["platform_scope"]:
            raise SupportMatrixValidationError(
                "reconciliation_matrix_drift",
                f"platform_scope mismatch: {doc_row['Platform Scope']} != {fix_row['platform_scope']}",
            )

    return {
        "pinned_sources": len(pinned_rows),
        "support_rows": len(cap_rows),
        "permission_rows": len(perm_rows),
        "reconciliation_rows": len(rec_rows),
    }


def verify_platform_coverage(
    fixture: dict[str, Any], platform_matrix: dict[str, Any]
) -> None:
    """Ensure all 22 platforms in project/platform-matrix.yaml are covered without inflation."""
    matrix_platforms = {entry["platform"] for entry in platform_matrix["platforms"]}
    covered_platforms = {row["platform"] for row in fixture["support_matrix"]}
    missing = sorted(matrix_platforms - covered_platforms)
    if missing:
        raise SupportMatrixValidationError(
            "missing_platform_coverage",
            f"platforms omitted from support_matrix: {missing}",
        )
    for entry in platform_matrix["platforms"]:
        if entry["status"] != "not-yet-verified" or entry["evidence"] is not None:
            raise SupportMatrixValidationError(
                "platform_matrix_mutated",
                f"project/platform-matrix.yaml must stay authoritative not-yet-verified: {entry['platform']}",
            )


def verify_support_matrix_rows(
    fixture: dict[str, Any], platform_matrix: dict[str, Any], root: Path
) -> None:
    """Validate support_matrix cells: scoped evidence, distinct unsupported/failed, no native inference."""
    valid_statuses = set(platform_matrix["statuses"])
    seen_ids: set[str] = set()
    local_receipt_paths = {r["path"] for r in fixture["local_fixture_receipts"]}

    for row in fixture["support_matrix"]:
        row_id = row.get("row_id", "")
        if not row_id or row_id in seen_ids:
            raise SupportMatrixValidationError("duplicate_or_empty_row_id", repr(row_id))
        seen_ids.add(row_id)

        avail = row.get("availability_status")
        if avail not in valid_statuses:
            raise SupportMatrixValidationError(
                "invalid_availability_status", f"{row_id}: {avail!r}"
            )

        cell_state = row.get("cell_state")
        if cell_state not in ALLOWED_CELL_STATES:
            raise SupportMatrixValidationError(
                "invalid_cell_state", f"{row_id}: {cell_state!r}"
            )

        tag = row.get("evidence_tag")
        if tag not in ALLOWED_EVIDENCE_TAGS:
            raise SupportMatrixValidationError(
                "invalid_evidence_tag", f"{row_id}: {tag!r}"
            )

        refs = row.get("scoped_evidence_refs") or []
        if not refs:
            raise SupportMatrixValidationError(
                "missing_scoped_evidence", f"{row_id}: scoped_evidence_refs is empty"
            )
        for ref in refs:
            if not (root / ref).is_file():
                raise SupportMatrixValidationError(
                    "missing_evidence_file", f"{row_id}: missing file {ref}"
                )

        if not row.get("runtime") or not row.get("least_privilege") or not row.get("limitations"):
            raise SupportMatrixValidationError(
                "incomplete_support_row", f"{row_id}: runtime, least_privilege, and limitations required"
            )

        native_status = row.get("native_receipt_status")
        if tag == "F3-approved-native" and native_status == "missing":
            raise SupportMatrixValidationError(
                "skipped_test_inferred_native",
                f"{row_id}: cannot claim F3-approved-native when native_receipt_status is missing",
            )

        if cell_state == "tested_synthetic":
            if tag not in SYNTHETIC_EVIDENCE_TAGS:
                raise SupportMatrixValidationError(
                    "invalid_synthetic_evidence_tag", f"{row_id}: {tag!r}"
                )
            if avail in ("not-yet-verified", "unsupported"):
                raise SupportMatrixValidationError(
                    "contradictory_cell_state",
                    f"{row_id}: tested_synthetic cannot have availability_status={avail!r}",
                )
            non_matrix_refs = [r for r in refs if r != "project/platform-matrix.yaml"]
            if not non_matrix_refs or not any(
                r in local_receipt_paths or r in fixture["pinned_inputs"]
                for r in non_matrix_refs
            ):
                raise SupportMatrixValidationError(
                    "missing_scoped_evidence",
                    f"{row_id}: tested_synthetic requires a pinned local fixture receipt",
                )
        elif cell_state == "unverified":
            if avail != "not-yet-verified" or tag != "none-unverified":
                raise SupportMatrixValidationError(
                    "invalid_unverified_cell",
                    f"{row_id}: unverified must have availability_status=not-yet-verified and tag=none-unverified",
                )
        elif cell_state == "unsupported":
            if avail != "unsupported" or tag != "unsupported-excluded":
                raise SupportMatrixValidationError(
                    "unsupported_conflated_with_failed",
                    f"{row_id}: unsupported cell must keep availability_status=unsupported and tag=unsupported-excluded",
                )
        elif cell_state == "failed":
            if avail == "unsupported":
                raise SupportMatrixValidationError(
                    "unsupported_conflated_with_failed",
                    f"{row_id}: failed cell cannot have availability_status=unsupported",
                )

        if row.get("collection_target") != "user_data":
            raise SupportMatrixValidationError(
                "collection_boundary_violation",
                f"{row_id}: unit-scoped collector output must target user_data",
            )


def verify_permission_labels(
    fixture: dict[str, Any], platform_matrix: dict[str, Any]
) -> None:
    """Verify ST01: every platform has device policy, least privilege, refusal behavior, and restrictions."""
    matrix_platforms = {entry["platform"] for entry in platform_matrix["platforms"]}
    covered: set[str] = set()
    for row in fixture["permission_labels"]:
        label_id = row.get("label_id", "")
        for key in (
            "device_policy",
            "least_privilege",
            "permission_refusal_behavior",
            "browser_or_background_restrictions",
        ):
            val = row.get(key)
            if not isinstance(val, str) or not val.strip():
                raise SupportMatrixValidationError(
                    "missing_permission_label_fields",
                    f"{label_id}: missing non-empty {key!r}",
                )
        if not row.get("sources"):
            raise SupportMatrixValidationError(
                "missing_permission_label_fields", f"{label_id}: missing sources"
            )
        covered.update(row.get("platforms") or [])

    missing = sorted(matrix_platforms - covered)
    if missing:
        raise SupportMatrixValidationError(
            "missing_permission_label_fields",
            f"platforms without permission label coverage: {missing}",
        )


def verify_receipt_reconciliation(
    fixture: dict[str, Any], platform_matrix: dict[str, Any], root: Path
) -> None:
    """Compare local fixture receipts and native F3 receipt states; never infer native from skipped."""
    for receipt_meta in fixture["local_fixture_receipts"]:
        receipt_path = root / receipt_meta["path"]
        if not receipt_path.is_file():
            raise SupportMatrixValidationError(
                "missing_local_receipt", f"missing receipt: {receipt_meta['path']}"
            )
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        if receipt_meta.get("native_f3_verified") is True:
            raise SupportMatrixValidationError(
                "skipped_test_inferred_native",
                f"{receipt_meta['receipt_id']}: local synthetic receipt cannot claim native_f3_verified",
            )
        if receipt_meta.get("operational_approval_granted") is True:
            raise SupportMatrixValidationError(
                "passive_discovery_violation",
                f"{receipt_meta['receipt_id']}: synthetic receipt cannot grant operational approval",
            )
        if data.get("operational_approval_granted") is True:
            raise SupportMatrixValidationError(
                "passive_discovery_violation",
                f"{receipt_meta['path']}: receipt file grants operational approval",
            )
        for non_cov in data.get("non_covered_cases", []):
            if not isinstance(non_cov, dict):
                continue
            disp = non_cov.get("actual_disposition") or non_cov.get("disposition")
            if disp == "observed_pass":
                raise SupportMatrixValidationError(
                    "skipped_test_inferred_native",
                    f"{receipt_meta['path']}: non_covered_case cannot be observed_pass",
                )

    matrix_platforms = {entry["platform"] for entry in platform_matrix["platforms"]}
    native_receipts = fixture.get("native_receipts") or {}
    if set(native_receipts) != matrix_platforms:
        raise SupportMatrixValidationError(
            "missing_native_receipt_representation",
            "native_receipts must cover all 22 platforms in project/platform-matrix.yaml",
        )
    for platform, entry in native_receipts.items():
        if entry.get("skipped_tests_inferred_native") is not False:
            raise SupportMatrixValidationError(
                "skipped_test_inferred_native",
                f"{platform}: skipped_tests_inferred_native must be false",
            )
        if not entry.get("receipt_present", False):
            if entry.get("native_receipt_status") != "missing":
                raise SupportMatrixValidationError(
                    "invalid_missing_receipt",
                    f"{platform}: receipt_present=false must have native_receipt_status='missing'",
                )
            if entry.get("evidence_tag") == "F3-approved-native":
                raise SupportMatrixValidationError(
                    "skipped_test_inferred_native",
                    f"{platform}: missing receipt cannot carry F3-approved-native",
                )
            if not entry.get("reason") or not entry.get("next_action"):
                raise SupportMatrixValidationError(
                    "invalid_missing_receipt",
                    f"{platform}: missing receipt requires non-empty reason and next_action",
                )

    rec_platforms: set[str] = set()
    for row in fixture["evidence_reconciliation"]:
        if row.get("skipped_tests_inferred_native") is not False:
            raise SupportMatrixValidationError(
                "skipped_test_inferred_native",
                f"{row.get('platform_scope')}: skipped_tests_inferred_native must be false",
            )
        if row.get("native_receipt_status") == "missing" and row.get("evidence_tag") == "F3-approved-native":
            raise SupportMatrixValidationError(
                "skipped_test_inferred_native",
                f"{row.get('platform_scope')}: missing receipt cannot claim F3-approved-native",
            )
        if row.get("local_fixture_disposition") == "not_run" and row.get("evidence_tag") in SYNTHETIC_EVIDENCE_TAGS:
            raise SupportMatrixValidationError(
                "skipped_test_inferred_native",
                f"{row.get('platform_scope')}: not_run fixture cannot claim synthetic pass tag",
            )
        rec_platforms.update(row.get("platforms") or [])

    if rec_platforms != matrix_platforms:
        raise SupportMatrixValidationError(
            "missing_reconciliation_coverage",
            f"reconciliation coverage mismatch: {sorted(matrix_platforms ^ rec_platforms)}",
        )


def _find_forbidden_keys(obj: Any, path: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub_path = f"{path}.{k}" if path else str(k)
            if k in FORBIDDEN_CATALOG_UNIT_KEYS:
                hits.append(sub_path)
            hits.extend(_find_forbidden_keys(v, sub_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys(item, f"{path}[{idx}]"))
    return hits


def verify_three_collections_and_passive_boundaries(
    fixture: dict[str, Any], obs_schema: dict[str, Any]
) -> None:
    """Enforce passive-only opt-in, observation v1 conformance, and catalog boundary isolation."""
    if fixture.get("synthetic_only") is not True or fixture.get("contains_real_pii_or_serials") is not False:
        raise SupportMatrixValidationError(
            "non_synthetic_fixture", "fixture must be strictly synthetic with zero real PII/serials"
        )
    if fixture.get("passive_discovery_only") is not True or fixture.get("compute_opt_in_required") is not True:
        raise SupportMatrixValidationError(
            "passive_discovery_violation", "passive_discovery_only and compute_opt_in_required must be true"
        )
    if fixture.get("operational_approval_granted") is not False:
        raise SupportMatrixValidationError(
            "passive_discovery_violation", "operational_approval_granted must be false"
        )

    samples = fixture["synthetic_samples"]
    obs = samples["observation_v1_user_data"]
    required_obs = set(obs_schema["required"])
    if not required_obs <= set(obs.keys()):
        raise SupportMatrixValidationError(
            "invalid_observation_sample",
            f"missing observation v1 required fields: {sorted(required_obs - set(obs.keys()))}",
        )
    for uuid_field in ("source_id", "device_id", "observation_id"):
        if not UUID_RE.fullmatch(str(obs[uuid_field])):
            raise SupportMatrixValidationError(
                "invalid_observation_sample", f"invalid UUID for {uuid_field}"
            )
    if obs["catalog_id"] is None and obs["match_confidence"] is not None:
        raise SupportMatrixValidationError(
            "invalid_observation_sample", "null catalog_id requires null match_confidence"
        )

    refusal = samples["permission_refusal_sample"]
    unsupported = samples["unsupported_sample"]
    if refusal["cell_state"] != "failed" or unsupported["cell_state"] != "unsupported":
        raise SupportMatrixValidationError(
            "unsupported_conflated_with_failed",
            "permission_refusal_sample must stay 'failed' and unsupported_sample must stay 'unsupported'",
        )
    if unsupported.get("zero_device_control_commands") is not True:
        raise SupportMatrixValidationError(
            "passive_discovery_violation", "unsupported_sample must preserve zero_device_control_commands"
        )

    catalog_proj = samples["catalog_projection_sample"]
    if catalog_proj.get("target_collection") not in ("hardware_catalog", "software_catalog"):
        raise SupportMatrixValidationError(
            "invalid_catalog_projection", "catalog_projection_sample must target a shared catalog"
        )
    forbidden_hits = _find_forbidden_keys(catalog_proj)
    if forbidden_hits:
        raise SupportMatrixValidationError(
            "unit_identifier_in_catalog",
            f"unit/tenant keys found in catalog projection: {forbidden_hits}",
        )


def evaluate_support_deliverable(
    doc_text: str,
    fixture: dict[str, Any],
    platform_matrix: dict[str, Any],
    obs_schema: dict[str, Any],
    root: Path,
) -> dict[str, Any]:
    """Run all offline contract checks for docs/platforms/support.md and its fixture."""
    counts = verify_markdown_parity(doc_text, fixture, root)
    verify_platform_coverage(fixture, platform_matrix)
    verify_support_matrix_rows(fixture, platform_matrix, root)
    verify_permission_labels(fixture, platform_matrix)
    verify_receipt_reconciliation(fixture, platform_matrix, root)
    verify_three_collections_and_passive_boundaries(fixture, obs_schema)
    return {
        "valid": True,
        "counts": counts,
        "platforms_covered": len(platform_matrix["platforms"]),
        "operational_approval_granted": False,
    }
