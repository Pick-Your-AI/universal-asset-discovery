"""Versioned platform-by-permission capability matrix engine (Python 3.12+ stdlib only).

Publishes, validates, and evaluates versioned capability evidence across mobile
and managed device platforms (``Android``, ``iPhone``, ``iPad``, ``ChromeOS``,
``Amazon Fire OS``) for ``UAD-E11-WP20-T01`` (#843).

100% offline: performs zero network calls and zero subprocess invocations.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import Any
import uuid

_POLICY_PATH = Path(__file__).resolve().with_name(
    "e11_wp20_capability_matrix_policy.py"
)


def _load_policy() -> ModuleType:
    mod_name = "e11_wp20_capability_matrix_policy"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(_POLICY_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, _POLICY_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load policy module from {_POLICY_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_policy()

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_OBSERVATION_NAMESPACE = uuid.UUID("7f3d5a90-1c4e-4b2f-9a8d-202612070843")


class CapabilityMatrixError(ValueError):
    """Fail-closed error raised when capability evidence or claims violate policy."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def sha256_prefixed(path: Path) -> str:
    """Return ``sha256:<hex>`` digest for a repository file."""
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def canonical_json_sha256(payload: Any) -> str:
    """Return deterministic ``sha256:<hex>`` over canonical JSON."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def load_json_fixture(path: Path) -> dict[str, Any]:
    """Load and parse a JSON fixture file fail-closed."""
    if not path.is_file():
        raise CapabilityMatrixError("missing_fixture_file", f"fixture not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CapabilityMatrixError("malformed_fixture_json", f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CapabilityMatrixError("fixture_not_object", f"{path}: expected JSON object")
    return data


def _require_utc_timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _UTC_ISO_RE.match(value):
        raise CapabilityMatrixError(
            "invalid_utc_timestamp", f"{field} must be ISO-8601 UTC YYYY-MM-DDTHH:MM:SSZ"
        )
    return value


def _validate_cell(
    cell: dict[str, Any],
    *,
    repo_root: Path | None,
) -> None:
    required_keys = (
        "cell_id",
        "platform",
        "os_version",
        "architecture",
        "enrollment_mode",
        "management_tier",
        "asset_scope",
        "capability_id",
        "permissions_required",
        "disposition",
        "rendered_value",
        "collection_target",
        "evidence_grade",
        "source",
        "fixture",
        "notes",
    )
    for key in required_keys:
        if key not in cell:
            raise CapabilityMatrixError(
                "missing_cell_field",
                f"cell {cell.get('cell_id', '<unknown>')} missing {key!r}",
            )

    cell_id = str(cell["cell_id"])
    platform = cell["platform"]
    tier = cell["management_tier"]
    scope = cell["asset_scope"]
    capability_id = cell["capability_id"]
    disposition = cell["disposition"]
    rendered = cell["rendered_value"]
    evidence_grade = cell["evidence_grade"]
    source = cell["source"]
    fixture = cell["fixture"]

    if platform not in policy.COVERED_PLATFORMS:
        raise CapabilityMatrixError(
            "unsupported_platform", f"{cell_id}: unknown platform {platform!r}"
        )
    if tier not in policy.MANAGEMENT_TIERS:
        raise CapabilityMatrixError(
            "invalid_management_tier", f"{cell_id}: invalid management_tier {tier!r}"
        )
    if scope not in policy.ASSET_SCOPES:
        raise CapabilityMatrixError(
            "invalid_asset_scope", f"{cell_id}: invalid asset_scope {scope!r}"
        )
    if not isinstance(cell["os_version"], str) or not cell["os_version"].strip():
        raise CapabilityMatrixError("missing_os_version", f"{cell_id}: os_version empty")
    if not isinstance(cell["architecture"], str) or not cell["architecture"].strip():
        raise CapabilityMatrixError(
            "missing_architecture", f"{cell_id}: architecture empty"
        )
    if not isinstance(cell["enrollment_mode"], str) or not cell["enrollment_mode"].strip():
        raise CapabilityMatrixError(
            "missing_enrollment_mode", f"{cell_id}: enrollment_mode empty"
        )
    if not isinstance(cell["permissions_required"], list):
        raise CapabilityMatrixError(
            "invalid_permissions_list",
            f"{cell_id}: permissions_required must be a list",
        )

    if isinstance(disposition, bool) or disposition not in policy.CELL_DISPOSITIONS:
        raise CapabilityMatrixError(
            "boolean_disposition_forbidden"
            if isinstance(disposition, bool)
            else "invalid_disposition",
            f"{cell_id}: invalid disposition {disposition!r}",
        )

    if isinstance(rendered, bool) or not isinstance(rendered, str):
        raise CapabilityMatrixError(
            "false_substituted_for_unknown",
            f"{cell_id}: rendered_value must be explicit string, got {rendered!r}",
        )
    if rendered.strip().lower() in {"false", "0", ""}:
        raise CapabilityMatrixError(
            "false_substituted_for_unknown",
            f"{cell_id}: rendered_value must never be false/0/empty ({rendered!r})",
        )

    if disposition == "unknown" and rendered != "unknown":
        raise CapabilityMatrixError(
            "unknown_must_render_unknown",
            f"{cell_id}: disposition 'unknown' must render 'unknown', got {rendered!r}",
        )

    if tier == "uncertain":
        if disposition != "unknown" or rendered != "unknown":
            raise CapabilityMatrixError(
                "uncertain_tier_must_be_unknown",
                f"{cell_id}: uncertain tier must have disposition='unknown' and rendered_value='unknown'",
            )

    if evidence_grade not in policy.ALLOWED_EVIDENCE_GRADES:
        raise CapabilityMatrixError(
            "invalid_evidence_grade",
            f"{cell_id}: disallowed evidence_grade {evidence_grade!r}",
        )

    unsupported, reason = policy.is_unsupported_claim(
        platform=platform,
        management_tier=tier,
        asset_scope=scope,
        capability_id=capability_id,
        claimed_disposition=disposition,
    )
    if unsupported:
        raise CapabilityMatrixError(
            reason or "unsupported_claim_rejected",
            f"{cell_id}: claim {capability_id!r} as {disposition!r} rejected",
        )

    if disposition == "supported":
        if not isinstance(source, str) or source not in policy.APPROVED_SOURCES:
            raise CapabilityMatrixError(
                "missing_or_unapproved_source",
                f"{cell_id}: supported cell must cite an approved source, got {source!r}",
            )
        if not isinstance(fixture, str) or fixture not in policy.APPROVED_FIXTURE_PATHS:
            raise CapabilityMatrixError(
                "missing_or_unapproved_fixture",
                f"{cell_id}: supported cell must cite an approved fixture, got {fixture!r}",
            )
        if evidence_grade not in policy.SYNTHETIC_EVIDENCE_GRADES:
            raise CapabilityMatrixError(
                "supported_cell_requires_synthetic_grade",
                f"{cell_id}: supported cell requires synthetic grade, got {evidence_grade!r}",
            )
        if repo_root is not None and not (repo_root / fixture).is_file():
            raise CapabilityMatrixError(
                "missing_cited_fixture_on_disk",
                f"{cell_id}: cited fixture does not exist on disk: {fixture}",
            )
        if rendered != "supported":
            raise CapabilityMatrixError(
                "supported_render_mismatch",
                f"{cell_id}: supported cell must render 'supported', got {rendered!r}",
            )

    if cell["collection_target"] not in {"user_data", "user_data_and_catalog_safe"}:
        raise CapabilityMatrixError(
            "invalid_collection_target",
            f"{cell_id}: invalid collection_target {cell['collection_target']!r}",
        )

    catalog_fields = cell.get("catalog_safe_fields", [])
    if not isinstance(catalog_fields, list):
        raise CapabilityMatrixError(
            "invalid_catalog_safe_fields",
            f"{cell_id}: catalog_safe_fields must be a list",
        )
    for field_name in catalog_fields:
        if policy.catalog_admission(str(field_name)) != "catalog_safe":
            raise CapabilityMatrixError(
                "catalog_boundary_leak",
                f"{cell_id}: field {field_name!r} cannot enter hardware_catalog/software_catalog",
            )


def verify_pinned_inputs(
    pinned_inputs: dict[str, str],
    *,
    repo_root: Path,
) -> None:
    """Fail closed if any pinned upstream contract or fixture digest drifts."""
    if not isinstance(pinned_inputs, dict) or not pinned_inputs:
        raise CapabilityMatrixError("missing_pinned_inputs", "pinned_inputs must be non-empty")
    for rel_path, expected_digest in pinned_inputs.items():
        target = repo_root / rel_path
        if not target.is_file():
            raise CapabilityMatrixError(
                "missing_pinned_input_file", f"pinned file missing: {rel_path}"
            )
        actual_digest = sha256_prefixed(target)
        if actual_digest != expected_digest:
            raise CapabilityMatrixError(
                "pinned_input_digest_mismatch",
                f"{rel_path}: expected {expected_digest}, got {actual_digest}",
            )


def verify_project_platform_matrix(repo_root: Path) -> None:
    """Ensure covered platforms in project/platform-matrix.yaml remain unpromoted."""
    matrix_path = repo_root / "project" / "platform-matrix.yaml"
    data = load_json_fixture(matrix_path)
    by_name = {
        row["platform"]: row
        for row in data.get("platforms", [])
        if isinstance(row, dict) and "platform" in row
    }
    for platform in policy.COVERED_PLATFORMS:
        if platform not in by_name:
            raise CapabilityMatrixError(
                "missing_project_matrix_platform",
                f"{platform!r} missing from project/platform-matrix.yaml",
            )
        row = by_name[platform]
        if row.get("status") != policy.PLATFORM_MATRIX_STATUS or row.get("evidence") is not None:
            raise CapabilityMatrixError(
                "unverified_native_promotion_rejected",
                f"{platform!r} in project/platform-matrix.yaml must remain "
                f"{policy.PLATFORM_MATRIX_STATUS!r} with evidence=null",
            )


def validate_capability_matrix(
    matrix: dict[str, Any],
    *,
    repo_root: Path | None = None,
    verify_digests: bool = True,
) -> dict[str, Any]:
    """Validate a complete versioned platform-by-permission capability matrix."""
    if not isinstance(matrix, dict):
        raise CapabilityMatrixError("matrix_not_object", "matrix must be a JSON object")

    if matrix.get("schema_version") != policy.SCHEMA_VERSION:
        raise CapabilityMatrixError(
            "invalid_schema_version",
            f"expected schema_version {policy.SCHEMA_VERSION!r}",
        )
    if not isinstance(matrix.get("matrix_version"), str) or not matrix["matrix_version"].strip():
        raise CapabilityMatrixError("missing_matrix_version", "matrix_version is required")
    if matrix.get("work_item") != policy.WORK_ITEM:
        raise CapabilityMatrixError(
            "invalid_work_item", f"expected work_item {policy.WORK_ITEM!r}"
        )
    if matrix.get("synthetic") is not True:
        raise CapabilityMatrixError("non_synthetic_matrix", "synthetic must be true")
    if matrix.get("contains_real_pii_or_serials") is not False:
        raise CapabilityMatrixError(
            "real_pii_or_serials_forbidden", "contains_real_pii_or_serials must be false"
        )
    if matrix.get("passive_discovery_only") is not True:
        raise CapabilityMatrixError(
            "passive_discovery_required", "passive_discovery_only must be true"
        )
    if matrix.get("compute_opt_in_granted") is not False:
        raise CapabilityMatrixError(
            "compute_opt_in_must_be_false",
            "passive capability matrix requires compute_opt_in_granted=false",
        )
    if matrix.get("zero_device_control_commands") is not True:
        raise CapabilityMatrixError(
            "device_control_forbidden", "zero_device_control_commands must be true"
        )
    if matrix.get("operational_approval_granted") is not False:
        raise CapabilityMatrixError(
            "operational_approval_forbidden",
            "synthetic matrix cannot grant operational_approval_granted=true",
        )
    if matrix.get("platform_matrix_status") != policy.PLATFORM_MATRIX_STATUS:
        raise CapabilityMatrixError(
            "unverified_native_promotion_rejected",
            f"platform_matrix_status must stay {policy.PLATFORM_MATRIX_STATUS!r}",
        )

    cells = matrix.get("cells")
    if not isinstance(cells, list) or not cells:
        raise CapabilityMatrixError("missing_matrix_cells", "cells must be a non-empty list")

    seen_ids: set[str] = set()
    coverage: dict[str, set[tuple[str, str]]] = {p: set() for p in policy.COVERED_PLATFORMS}
    for cell in cells:
        if not isinstance(cell, dict):
            raise CapabilityMatrixError("invalid_cell_entry", "each cell must be an object")
        cid = cell.get("cell_id")
        if not isinstance(cid, str) or not cid.strip():
            raise CapabilityMatrixError("missing_cell_id", "cell_id is required")
        if cid in seen_ids:
            raise CapabilityMatrixError("duplicate_cell_id", f"duplicate cell_id {cid!r}")
        seen_ids.add(cid)
        _validate_cell(cell, repo_root=repo_root)
        coverage[cell["platform"]].add((cell["management_tier"], cell["asset_scope"]))

    required_pairs = {
        (tier, scope)
        for tier in policy.MANAGEMENT_TIERS
        for scope in policy.ASSET_SCOPES
    }
    for platform, pairs in coverage.items():
        missing = sorted(required_pairs - pairs)
        if missing:
            raise CapabilityMatrixError(
                "incomplete_platform_coverage",
                f"{platform} missing (management_tier, asset_scope) cells: {missing}",
            )

    if repo_root is not None:
        if verify_digests and "pinned_inputs" in matrix:
            verify_pinned_inputs(matrix["pinned_inputs"], repo_root=repo_root)
        verify_project_platform_matrix(repo_root)

    # Validate catalog projection cannot leak any user_data_only field.
    catalog_projection(matrix)
    return matrix


def evaluate_capability_claim(
    matrix: dict[str, Any],
    claim: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a platform-by-permission capability claim fail-closed against ``matrix``."""
    if not isinstance(claim, dict):
        raise CapabilityMatrixError("claim_not_object", "claim must be a JSON object")

    if claim.get("compute_opt_in_granted") is True or claim.get("action") in policy.PASSIVE_DISALLOWED_ACTIONS:
        return {
            "status": "rejected",
            "disposition": "unsupported",
            "rendered_value": "unsupported",
            "reason_code": "passive_phase1_violation",
            "inferred": False,
            "is_false_coercion": False,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
            "source": None,
            "fixture": None,
        }

    platform = str(claim.get("platform", ""))
    tier = str(claim.get("management_tier", ""))
    scope = str(claim.get("asset_scope", ""))
    capability_id = str(claim.get("capability_id", ""))
    claimed_disposition = claim.get("claimed_disposition")

    if isinstance(claimed_disposition, bool):
        return {
            "status": "rejected",
            "disposition": "unsupported",
            "rendered_value": "unknown" if tier == "uncertain" else "unsupported",
            "reason_code": "boolean_disposition_forbidden",
            "inferred": False,
            "is_false_coercion": False,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
            "source": None,
            "fixture": None,
        }

    if claimed_disposition == "supported":
        source = claim.get("source")
        fixture = claim.get("fixture")
        if not isinstance(source, str) or source not in policy.APPROVED_SOURCES:
            return {
                "status": "rejected",
                "disposition": "unsupported",
                "rendered_value": "unsupported",
                "reason_code": "missing_or_unapproved_source",
                "inferred": False,
                "is_false_coercion": False,
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
                "zero_device_control_commands": True,
                "source": source,
                "fixture": fixture,
            }
        if not isinstance(fixture, str) or fixture not in policy.APPROVED_FIXTURE_PATHS:
            return {
                "status": "rejected",
                "disposition": "unsupported",
                "rendered_value": "unsupported",
                "reason_code": "missing_or_unapproved_fixture",
                "inferred": False,
                "is_false_coercion": False,
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
                "zero_device_control_commands": True,
                "source": source,
                "fixture": fixture,
            }
        if repo_root is not None and not (repo_root / fixture).is_file():
            return {
                "status": "rejected",
                "disposition": "unsupported",
                "rendered_value": "unsupported",
                "reason_code": "missing_cited_fixture_on_disk",
                "inferred": False,
                "is_false_coercion": False,
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
                "zero_device_control_commands": True,
                "source": source,
                "fixture": fixture,
            }

    unsupported, reason = policy.is_unsupported_claim(
        platform=platform,
        management_tier=tier,
        asset_scope=scope,
        capability_id=capability_id,
        claimed_disposition=str(claimed_disposition),
    )
    if unsupported:
        return {
            "status": "rejected",
            "disposition": "unsupported",
            "rendered_value": "unsupported",
            "reason_code": reason,
            "inferred": False,
            "is_false_coercion": False,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
            "source": claim.get("source"),
            "fixture": claim.get("fixture"),
        }

    # Look up matching cell in the validated versioned matrix.
    matching = [
        cell
        for cell in matrix.get("cells", [])
        if cell["platform"] == platform
        and cell["management_tier"] == tier
        and cell["asset_scope"] == scope
        and cell["capability_id"] == capability_id
    ]
    if not matching:
        if claimed_disposition == "supported":
            return {
                "status": "rejected",
                "disposition": "unsupported",
                "rendered_value": "unsupported",
                "reason_code": "unverified_claim_not_in_matrix",
                "inferred": False,
                "is_false_coercion": False,
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
                "zero_device_control_commands": True,
                "source": claim.get("source"),
                "fixture": claim.get("fixture"),
            }
        return {
            "status": "unknown",
            "disposition": "unknown",
            "rendered_value": "unknown",
            "reason_code": "unmapped_capability_renders_unknown",
            "inferred": False,
            "is_false_coercion": False,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
            "source": None,
            "fixture": None,
        }

    cell = matching[0]
    if claimed_disposition is not None and claimed_disposition != cell["disposition"]:
        return {
            "status": "rejected",
            "disposition": cell["disposition"],
            "rendered_value": policy.render_disposition_value(cell["disposition"]),
            "reason_code": "claimed_disposition_contradicts_matrix",
            "inferred": False,
            "is_false_coercion": False,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
            "source": cell["source"],
            "fixture": cell["fixture"],
        }

    status = "accepted" if cell["disposition"] == "supported" else cell["disposition"]
    return {
        "status": status,
        "cell_id": cell["cell_id"],
        "platform": cell["platform"],
        "os_version": cell["os_version"],
        "architecture": cell["architecture"],
        "enrollment_mode": cell["enrollment_mode"],
        "management_tier": cell["management_tier"],
        "asset_scope": cell["asset_scope"],
        "capability_id": cell["capability_id"],
        "disposition": cell["disposition"],
        "rendered_value": policy.render_disposition_value(cell["disposition"]),
        "reason_code": cell.get("reason_code", cell["disposition"]),
        "inferred": False,
        "is_false_coercion": False,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "zero_device_control_commands": True,
        "source": cell["source"],
        "fixture": cell["fixture"],
        "evidence_grade": cell["evidence_grade"],
    }


def render_versioned_matrix_table(matrix: dict[str, Any]) -> str:
    """Render deterministic Markdown table of the versioned capability matrix.

    Explicitly renders ``unknown`` for uncertain/unknown dispositions and never
    emits ``false`` or ``False``.
    """
    lines = [
        "| cell_id | platform | os_version | arch | tier | enrollment | scope | capability | permissions | disposition | rendered | source | fixture |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for cell in matrix["cells"]:
        rendered = policy.render_disposition_value(cell["disposition"])
        perms = ", ".join(cell["permissions_required"]) if cell["permissions_required"] else "none"
        source = f"`{cell['source']}`" if cell["source"] else "none"
        fixture = f"`{cell['fixture']}`" if cell["fixture"] else "none"
        lines.append(
            f"| `{cell['cell_id']}` | {cell['platform']} | {cell['os_version']} | "
            f"`{cell['architecture']}` | `{cell['management_tier']}` | "
            f"`{cell['enrollment_mode']}` | `{cell['asset_scope']}` | "
            f"`{cell['capability_id']}` | {perms} | `{cell['disposition']}` | "
            f"`{rendered}` | {source} | {fixture} |"
        )
    return "\n".join(lines)


def render_cases_table(cases: list[dict[str, Any]]) -> str:
    """Render deterministic Markdown summary table of fixture replay cases."""
    lines = [
        "| case_id | kind | platform | tier | scope | expected_status | expected_rendered |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in cases:
        inp = case["input"]
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | `{case['kind']}` | {inp.get('platform', 'n/a')} | "
            f"`{inp.get('management_tier', 'n/a')}` | `{inp.get('asset_scope', 'n/a')}` | "
            f"`{exp['status']}` | `{exp['rendered_value']}` |"
        )
    return "\n".join(lines)


def catalog_projection(matrix: dict[str, Any]) -> dict[str, Any]:
    """Project unit-free capability metadata for hardware_catalog / software_catalog."""
    hardware_capabilities: list[dict[str, Any]] = []
    software_capabilities: list[dict[str, Any]] = []

    for cell in matrix.get("cells", []):
        entry = {
            "platform": cell["platform"],
            "os_version": cell["os_version"],
            "architecture": cell["architecture"],
            "management_tier": cell["management_tier"],
            "enrollment_mode": cell["enrollment_mode"],
            "capability_id": cell["capability_id"],
            "disposition": cell["disposition"],
            "rendered_value": policy.render_disposition_value(cell["disposition"]),
            "permissions_required": list(cell["permissions_required"]),
            "source": cell["source"],
            "fixture": cell["fixture"],
            "evidence_grade": cell["evidence_grade"],
        }
        for key in entry:
            if policy.catalog_admission(key) != "catalog_safe":
                raise CapabilityMatrixError(
                    "catalog_boundary_leak",
                    f"forbidden user_data field {key!r} in catalog_projection",
                )
        if cell["asset_scope"] == "hardware":
            hardware_capabilities.append(entry)
        else:
            software_capabilities.append(entry)

    return {
        "matrix_version": matrix["matrix_version"],
        "schema_version": matrix["schema_version"],
        "hardware_catalog": {"capabilities": hardware_capabilities},
        "software_catalog": {"capabilities": software_capabilities},
        "catalog_id": None,
        "match_confidence": None,
    }


def to_observation_envelope(
    evaluation: dict[str, Any],
    *,
    source_id: str,
    tenant_id: str,
    device_id: str,
    observed_at: str,
    ingested_at: str,
    raw_value: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Wrap a capability evaluation in a ``schemas/observations/v1.json`` user_data envelope."""
    for label, uid in (("source_id", source_id), ("tenant_id", tenant_id), ("device_id", device_id)):
        if not isinstance(uid, str) or not _UUID_RE.match(uid):
            raise CapabilityMatrixError("invalid_uuid", f"{label} must be a lowercase UUID")

    _require_utc_timestamp(observed_at, "observed_at")
    _require_utc_timestamp(ingested_at, "ingested_at")
    if observed_at > ingested_at:
        raise CapabilityMatrixError(
            "timestamp_skew", "observed_at must not be later than ingested_at"
        )

    raw_payload = (
        dict(raw_value)
        if raw_value is not None
        else {
            "platform": evaluation.get("platform"),
            "management_tier": evaluation.get("management_tier"),
            "asset_scope": evaluation.get("asset_scope"),
            "capability_id": evaluation.get("capability_id"),
            "unit_serial": "[REDACTED-SYNTHETIC]",
        }
    )
    raw_sha256 = canonical_json_sha256(raw_payload)
    normalized = {
        "matrix_version": policy.MATRIX_VERSION,
        "tenant_id": tenant_id,
        "status": evaluation["status"],
        "disposition": evaluation["disposition"],
        "rendered_value": evaluation["rendered_value"],
        "reason_code": evaluation["reason_code"],
        "inferred": False,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "zero_device_control_commands": True,
        "source": evaluation.get("source"),
        "fixture": evaluation.get("fixture"),
        "unverified_fields": [
            "live_hardware_qualification",
            "catalog_match",
        ],
        "lineage": {
            "raw_sha256": raw_sha256,
            "policy_version": policy.MATRIX_VERSION,
        },
    }
    source_record_id = f"e11-wp20:{evaluation.get('cell_id', evaluation.get('reason_code'))}:{raw_sha256[7:19]}"
    observation_id = str(
        uuid.uuid5(_OBSERVATION_NAMESPACE, f"{source_id}:{device_id}:{source_record_id}")
    )

    disp = evaluation["disposition"]
    if disp == "supported":
        quality_state = "observed"
    elif disp == "restricted":
        quality_state = "partial"
    else:
        quality_state = "unknown"

    return {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": policy.COLLECTOR_VERSION,
        "schema_version": policy.SCHEMA_VERSION,
        "raw_value": raw_payload,
        "normalized_value": normalized,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": [str(evaluation["reason_code"])],
        },
    }


def build_matrix_report(
    matrix: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Validate ``matrix`` and produce summary counts & rendered Markdown."""
    validated = validate_capability_matrix(matrix, repo_root=repo_root)
    counts_by_disposition: dict[str, int] = {d: 0 for d in policy.CELL_DISPOSITIONS}
    counts_by_tier: dict[str, int] = {t: 0 for t in policy.MANAGEMENT_TIERS}
    for cell in validated["cells"]:
        counts_by_disposition[cell["disposition"]] += 1
        counts_by_tier[cell["management_tier"]] += 1

    return {
        "contract_id": policy.CONTRACT_ID,
        "work_item": policy.WORK_ITEM,
        "matrix_version": validated["matrix_version"],
        "schema_version": validated["schema_version"],
        "platform_matrix_status": validated["platform_matrix_status"],
        "total_cells": len(validated["cells"]),
        "counts_by_disposition": counts_by_disposition,
        "counts_by_tier": counts_by_tier,
        "markdown_table": render_versioned_matrix_table(validated),
        "catalog_projection": catalog_projection(validated),
    }
