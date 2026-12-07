"""Offline platform contract test harness with per-target skips and receipts.

Implements UAD-E11-WP22-T01 (#845):
- Validates synthetic platform fixture bundles against ``EXPECTED_FIXTURE_MATRIX``.
- Executes offline per-target contract evaluations covering managed and
  unmanaged behavior, explicit unknown/restricted/unavailable field coverage,
  three-collection separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), source payload lineage, and passive Phase 1 rules.
- Records honest per-target native check skips (``skipped_native``) with
  canonical reason codes and guarantees device-runtime proof is never inferred
  from mock or synthetic results.
- Produces tamper-evident JSON receipts (``receipt_sha256``), independent
  receipt verification, and CI JUnit XML output with named ``<skipped>`` entries.

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any
from xml.etree import ElementTree as ET


def _load_policy_module() -> Any:
    mod_name = "e11_wp22_platform_contract_policy"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    policy_path = Path(__file__).resolve().with_name(f"{mod_name}.py")
    spec = importlib.util.spec_from_file_location(mod_name, policy_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load sibling policy module from {policy_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_policy = _load_policy_module()

CONTRACT_ID = _policy.CONTRACT_ID
CONTRACT_VERSION = _policy.CONTRACT_VERSION
HARNESS_VERSION = _policy.HARNESS_VERSION
SCHEMA_VERSION = _policy.SCHEMA_VERSION
DEFAULT_SOURCE_ID = _policy.DEFAULT_SOURCE_ID
UUID_RE = _policy.UUID_RE
UTC_TIMESTAMP_RE = _policy.UTC_TIMESTAMP_RE
DISPOSITION_STATUSES = _policy.DISPOSITION_STATUSES
MANAGEMENT_CATEGORIES = _policy.MANAGEMENT_CATEGORIES
NATIVE_SKIP_REASONS = _policy.NATIVE_SKIP_REASONS
UNVERIFIED_MATRIX_STATUS = _policy.UNVERIFIED_MATRIX_STATUS
UNIT_ONLY_FIELDS = _policy.UNIT_ONLY_FIELDS
EXPECTED_FIXTURE_MATRIX = _policy.EXPECTED_FIXTURE_MATRIX
EXPECTED_MATRIX_BY_ID = _policy.EXPECTED_MATRIX_BY_ID
PlatformContractError = _policy.PlatformContractError
catalog_admission = _policy.catalog_admission
assert_passive_and_secret_free = _policy.assert_passive_and_secret_free
assert_no_device_runtime_inference = _policy.assert_no_device_runtime_inference
validate_matrix_coverage = _policy.validate_matrix_coverage


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_json(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def validate_uuid(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not UUID_RE.fullmatch(value):
        raise PlatformContractError(
            "invalid_uuid",
            f"{field_name} must be a lowercase UUID",
            {"field": field_name},
        )
    return value


def validate_utc_timestamp(value: Any, *, field_name: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIMESTAMP_RE.fullmatch(value):
        raise PlatformContractError(
            "invalid_timestamp",
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z",
            {"field": field_name},
        )
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PlatformContractError(
            "invalid_timestamp",
            f"{field_name} is not a valid calendar timestamp",
            {"field": field_name},
        ) from exc


def load_fixtures(path: Path) -> dict[str, Any]:
    """Load and strictly validate a JSON fixture bundle from disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PlatformContractError("invalid_fixture_bundle", "Fixture bundle must be a JSON object")
    validate_fixture_bundle(raw)
    return raw


def _validate_target_structure(target: Mapping[str, Any]) -> None:
    if not isinstance(target, Mapping):
        raise PlatformContractError("invalid_target", "Each target entry must be a mapping")

    target_id = target.get("target_id")
    if not isinstance(target_id, str) or not target_id.strip():
        raise PlatformContractError("invalid_target_id", "target_id must be a non-empty string")

    if target.get("synthetic") is not True:
        raise PlatformContractError(
            "non_synthetic_fixture_rejected",
            f"Target {target_id!r} must explicitly set synthetic=true",
            {"target_id": target_id},
        )

    assert_passive_and_secret_free(target, path=f"targets[{target_id}]")
    assert_no_device_runtime_inference(target)

    mgmt = target.get("management_category")
    if mgmt not in MANAGEMENT_CATEGORIES:
        raise PlatformContractError(
            "invalid_management_category",
            f"Target {target_id!r} management_category must be in {MANAGEMENT_CATEGORIES}",
            {"target_id": target_id, "management_category": mgmt},
        )

    enrollment_mode = target.get("enrollment_mode")
    if not isinstance(enrollment_mode, str) or not enrollment_mode.strip():
        raise PlatformContractError(
            "invalid_enrollment_mode",
            f"Target {target_id!r} requires non-empty enrollment_mode",
            {"target_id": target_id},
        )

    validate_uuid(target.get("source_id"), field_name=f"{target_id}.source_id")
    validate_uuid(target.get("device_id"), field_name=f"{target_id}.device_id")
    validate_uuid(target.get("observation_id"), field_name=f"{target_id}.observation_id")

    source_record_id = target.get("source_record_id")
    if not isinstance(source_record_id, str) or not (1 <= len(source_record_id) <= 256):
        raise PlatformContractError(
            "invalid_source_record_id",
            f"Target {target_id!r} source_record_id must be 1..256 chars",
            {"target_id": target_id},
        )

    obs_dt = validate_utc_timestamp(target.get("observed_at"), field_name=f"{target_id}.observed_at")
    ing_dt = validate_utc_timestamp(target.get("ingested_at"), field_name=f"{target_id}.ingested_at")
    if ing_dt < obs_dt:
        raise PlatformContractError(
            "invalid_timestamp_order",
            f"Target {target_id!r} ingested_at must be >= observed_at",
            {"target_id": target_id},
        )

    probes = target.get("capability_probes")
    if not isinstance(probes, list) or not probes:
        raise PlatformContractError(
            "missing_capability_probes",
            f"Target {target_id!r} must include at least one capability_probe",
            {"target_id": target_id},
        )

    unknown_fields = target.get("unknown_fields")
    if not isinstance(unknown_fields, list) or not unknown_fields:
        raise PlatformContractError(
            "missing_unknown_coverage",
            f"Target {target_id!r} must explicitly cover unknown/restricted/unavailable fields",
            {"target_id": target_id},
        )


def validate_fixture_bundle(bundle: Mapping[str, Any], *, require_full_matrix: bool = True) -> None:
    """Fail-closed validation of the fixture bundle header, targets, and matrix."""
    if bundle.get("synthetic") is not True:
        raise PlatformContractError(
            "non_synthetic_fixture_rejected",
            "Fixture bundle must declare synthetic=true",
        )
    if bundle.get("contract") != CONTRACT_ID:
        raise PlatformContractError(
            "invalid_contract_id",
            f"Expected contract {CONTRACT_ID!r}, got {bundle.get('contract')!r}",
        )
    if bundle.get("contract_version") != CONTRACT_VERSION:
        raise PlatformContractError(
            "invalid_contract_version",
            f"Expected contract_version {CONTRACT_VERSION!r}",
        )
    if bundle.get("schema_version") != SCHEMA_VERSION:
        raise PlatformContractError(
            "unsupported_schema_version",
            f"Expected schema_version {SCHEMA_VERSION!r}",
        )
    if bundle.get("passive_only") is not True or bundle.get("compute_opt_in_granted") is not False:
        raise PlatformContractError(
            "passive_discovery_violation",
            "Bundle must enforce passive_only=true and compute_opt_in_granted=false",
        )

    targets = bundle.get("targets")
    if not isinstance(targets, list) or not targets:
        raise PlatformContractError("missing_targets", "Fixture bundle requires non-empty targets list")

    for target in targets:
        _validate_target_structure(target)

    if require_full_matrix:
        validate_matrix_coverage(targets)


def _validate_unknown_entries(
    target_id: str,
    unknown_fields: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    verified_unknowns: list[dict[str, Any]] = []
    spec = EXPECTED_MATRIX_BY_ID.get(target_id)
    seen_names: set[str] = set()

    for entry in unknown_fields:
        if not isinstance(entry, Mapping):
            raise PlatformContractError(
                "invalid_unknown_entry",
                f"Target {target_id!r} unknown_fields entry must be a mapping",
            )
        field_name = entry.get("field")
        status = entry.get("status")
        inferred = entry.get("inferred")
        value = entry.get("value")
        reason_code = entry.get("reason_code")

        if not isinstance(field_name, str) or not field_name.strip():
            raise PlatformContractError("invalid_unknown_entry", "unknown_fields[].field must be non-empty")
        if status not in ("unknown", "restricted", "unavailable"):
            raise PlatformContractError(
                "invalid_unknown_status",
                f"Field {field_name!r} in {target_id!r} must have status unknown/restricted/unavailable",
                {"target_id": target_id, "field": field_name, "status": status},
            )
        if inferred is not False:
            raise PlatformContractError(
                "fabricated_unknown_field",
                f"Unknown/restricted field {field_name!r} in {target_id!r} must have inferred=false",
                {"target_id": target_id, "field": field_name},
            )
        if value is not None:
            raise PlatformContractError(
                "fabricated_unknown_field",
                f"Unknown/restricted field {field_name!r} in {target_id!r} must omit value (null)",
                {"target_id": target_id, "field": field_name},
            )
        if not isinstance(reason_code, str) or not reason_code.strip():
            raise PlatformContractError(
                "missing_unknown_reason",
                f"Unknown/restricted field {field_name!r} requires explicit reason_code",
            )
        seen_names.add(field_name)
        verified_unknowns.append({
            "field": field_name,
            "status": status,
            "inferred": False,
            "reason_code": reason_code,
        })

    if spec is not None:
        missing_expected = [f for f in spec.expected_unknown_fields if f not in seen_names]
        if missing_expected:
            raise PlatformContractError(
                "missing_unknown_coverage",
                f"Target {target_id!r} missing expected unknown coverage: {', '.join(missing_expected)}",
                {"target_id": target_id, "missing_fields": missing_expected},
            )

    return verified_unknowns


def _evaluate_capability_probes(
    target_id: str,
    probes: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    evaluated: list[dict[str, Any]] = []
    failures: list[str] = []

    for probe in probes:
        if not isinstance(probe, Mapping):
            raise PlatformContractError("invalid_probe", f"Probe in {target_id!r} must be a mapping")
        cap = probe.get("capability")
        expected_status = probe.get("expected_status")
        actual_status = probe.get("observed_status", expected_status)
        inferred = probe.get("inferred")

        if not isinstance(cap, str) or not cap.strip():
            raise PlatformContractError("invalid_probe", f"Probe capability missing in {target_id!r}")
        if expected_status not in DISPOSITION_STATUSES or actual_status not in DISPOSITION_STATUSES:
            raise PlatformContractError(
                "invalid_disposition_status",
                f"Probe {cap!r} in {target_id!r} has invalid disposition status",
                {"target_id": target_id, "capability": cap},
            )
        if inferred is not False:
            raise PlatformContractError(
                "fabricated_capability_probe",
                f"Probe {cap!r} in {target_id!r} must set inferred=false",
                {"target_id": target_id, "capability": cap},
            )
        if expected_status in ("unknown", "restricted", "unavailable") and probe.get("value") is not None:
            raise PlatformContractError(
                "fabricated_unknown_field",
                f"Unpermitted probe {cap!r} in {target_id!r} must keep value=null",
                {"target_id": target_id, "capability": cap},
            )
        passed = actual_status == expected_status
        if not passed:
            failures.append(f"{cap}: expected {expected_status}, got {actual_status}")
        evaluated.append({
            "capability": cap,
            "expected_status": expected_status,
            "observed_status": actual_status,
            "inferred": False,
            "passed": passed,
        })

    return evaluated, failures


def _build_collection_records(
    case: Mapping[str, Any],
    *,
    raw_payload_sha256: str,
    verified_unknowns: Sequence[Mapping[str, Any]],
    probe_failures: Sequence[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build separate user_data observation envelope and unit-free catalog projection."""
    target_id = str(case["target_id"])
    raw_input = case.get("raw_input")
    if not isinstance(raw_input, Mapping):
        raise PlatformContractError(
            "invalid_raw_input",
            f"Target {target_id!r} must provide a mapping raw_input payload",
        )

    unit_identifiers = case.get("unit_identifiers", {})
    if not isinstance(unit_identifiers, Mapping):
        raise PlatformContractError("invalid_unit_identifiers", "unit_identifiers must be a mapping")

    suppressed_fields: list[str] = []
    sanitized_raw: dict[str, Any] = {}
    for k, v in raw_input.items():
        if catalog_admission(str(k)) == "user_data_only" and str(k).lower() in UNIT_ONLY_FIELDS:
            suppressed_fields.append(f"raw_input.{k}")
        else:
            sanitized_raw[str(k)] = copy.deepcopy(v)

    for k in unit_identifiers:
        suppressed_fields.append(f"unit_identifiers.{k}")

    hardware_claims = case.get("hardware_catalog_claims", {})
    software_claims = case.get("software_catalog_claims", {})
    if not isinstance(hardware_claims, Mapping) or not isinstance(software_claims, Mapping):
        raise PlatformContractError(
            "invalid_catalog_claims",
            "hardware_catalog_claims and software_catalog_claims must be mappings",
        )

    hardware_catalog: dict[str, Any] = {}
    for k, v in hardware_claims.items():
        if catalog_admission(str(k), collection="hardware_catalog") != "hardware_catalog":
            raise PlatformContractError(
                "catalog_boundary_violation",
                f"Field {k!r} cannot enter hardware_catalog (classified as {catalog_admission(str(k), collection='hardware_catalog')})",
                {"target_id": target_id, "field": str(k), "collection": "hardware_catalog"},
            )
        hardware_catalog[str(k)] = copy.deepcopy(v)

    software_catalog: dict[str, Any] = {}
    for k, v in software_claims.items():
        if catalog_admission(str(k), collection="software_catalog") != "software_catalog":
            raise PlatformContractError(
                "catalog_boundary_violation",
                f"Field {k!r} cannot enter software_catalog (classified as {catalog_admission(str(k), collection='software_catalog')})",
                {"target_id": target_id, "field": str(k), "collection": "software_catalog"},
            )
        software_catalog[str(k)] = copy.deepcopy(v)

    quality_reasons = ["offline_synthetic_fixture", "native_runtime_skipped"]
    if verified_unknowns:
        quality_reasons.append("explicit_unknown_fields_preserved")
    if probe_failures:
        quality_reasons.append("fixture_probe_mismatch")

    quality_state = "conflicting" if probe_failures else "partial"

    observation_envelope = {
        "source_id": case["source_id"],
        "source_record_id": case["source_record_id"],
        "device_id": case["device_id"],
        "observation_id": case["observation_id"],
        "observed_at": case["observed_at"],
        "ingested_at": case["ingested_at"],
        "collector_version": HARNESS_VERSION,
        "schema_version": SCHEMA_VERSION,
        "raw_value": {
            "raw_payload_sha256": raw_payload_sha256,
            "target_id": target_id,
            "platform": case["platform"],
            "management_category": case["management_category"],
            "enrollment_mode": case["enrollment_mode"],
            "sanitized_input": sanitized_raw,
            "suppressed_unit_fields": sorted(set(suppressed_fields)),
        },
        "normalized_value": {
            "target_id": target_id,
            "platform": case["platform"],
            "architecture": case["architecture"],
            "os_version": case["os_version"],
            "management_category": case["management_category"],
            "enrollment_mode": case["enrollment_mode"],
            "unknown_fields": [u["field"] for u in verified_unknowns],
            "device_runtime_proven": False,
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": quality_reasons,
        },
    }

    user_data_record = {
        "collection": "user_data",
        "observation_envelope": observation_envelope,
        "unit_identifiers_present": sorted(str(k) for k in unit_identifiers),
        "passive_only": True,
        "compute_opt_in_granted": False,
    }

    catalog_projection = {
        "hardware_catalog": {
            "collection": "hardware_catalog",
            "admissible": len(hardware_catalog) > 0 and not probe_failures,
            "unit_identifiers_excluded": True,
            "record": hardware_catalog,
        },
        "software_catalog": {
            "collection": "software_catalog",
            "admissible": len(software_catalog) > 0 and not probe_failures,
            "unit_identifiers_excluded": True,
            "record": software_catalog,
        },
    }

    return user_data_record, catalog_projection


def evaluate_target_case(
    case: Mapping[str, Any],
    *,
    executed_at: str,
    host_platform: str = "linux-ci-offline",
) -> dict[str, Any]:
    """Evaluate one synthetic platform target case and emit a signed receipt."""
    validate_utc_timestamp(executed_at, field_name="executed_at")
    _validate_target_structure(case)

    target_id = str(case["target_id"])
    raw_payload_sha256 = _sha256_json(case.get("raw_input", {}))
    fixture_sha256 = _sha256_json(case)

    verified_unknowns = _validate_unknown_entries(target_id, case["unknown_fields"])
    evaluated_probes, probe_failures = _evaluate_capability_probes(target_id, case["capability_probes"])

    user_data_record, catalog_projection = _build_collection_records(
        case,
        raw_payload_sha256=raw_payload_sha256,
        verified_unknowns=verified_unknowns,
        probe_failures=probe_failures,
    )

    native_check = case["native_check"]
    fixture_outcome = "failed" if probe_failures else "passed"

    receipt_body: dict[str, Any] = {
        "target_id": target_id,
        "platform": case["platform"],
        "architecture": case["architecture"],
        "os_version": case["os_version"],
        "management_category": case["management_category"],
        "enrollment_mode": case["enrollment_mode"],
        "permissions": list(case.get("permissions", [])),
        "executed_at": executed_at,
        "host_platform": host_platform,
        "source_kind": "synthetic_fixture",
        "platform_matrix_status": UNVERIFIED_MATRIX_STATUS,
        "platform_matrix_promotion_allowed": False,
        "fixture_outcome": fixture_outcome,
        "fixture_failures": probe_failures,
        "native_check_outcome": "skipped_native",
        "native_skip_reason": native_check["skip_reason"],
        "native_skip_detail": NATIVE_SKIP_REASONS[native_check["skip_reason"]],
        "device_runtime_proven": False,
        "device_runtime_proven_inferred": False,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "coverage": {
            "probes_checked": len(evaluated_probes),
            "probes_passed": sum(1 for p in evaluated_probes if p["passed"]),
            "probes": evaluated_probes,
            "unknown_coverage": verified_unknowns,
            "unknown_coverage_count": len(verified_unknowns),
        },
        "source_payload_lineage": {
            "source_id": case["source_id"],
            "source_record_id": case["source_record_id"],
            "raw_payload_sha256": raw_payload_sha256,
            "fixture_sha256": fixture_sha256,
        },
        "user_data": user_data_record,
        "catalog_projection": catalog_projection,
    }
    receipt_body["receipt_sha256"] = _sha256_json(receipt_body)
    return receipt_body


def _evaluate_negative_controls(controls: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for control in controls:
        if not isinstance(control, Mapping):
            raise PlatformContractError("invalid_negative_control", "Negative control must be a mapping")
        cid = str(control.get("id", ""))
        expected_code = str(control.get("expected_error_code", ""))
        payload = control.get("payload")
        if not cid or not expected_code or not isinstance(payload, Mapping):
            raise PlatformContractError(
                "invalid_negative_control",
                "Negative control requires id, expected_error_code, and payload mapping",
            )
        caught_code: str | None = None
        try:
            kind = str(control.get("kind", "target_case"))
            if kind == "bundle":
                validate_fixture_bundle(payload, require_full_matrix=bool(control.get("check_matrix", False)))
            elif kind == "target_case":
                evaluate_target_case(payload, executed_at="2026-12-07T12:00:00Z")
            else:
                raise PlatformContractError("invalid_negative_control", f"Unknown kind {kind!r}")
        except PlatformContractError as exc:
            caught_code = exc.code

        if caught_code != expected_code:
            raise PlatformContractError(
                "negative_control_mismatch",
                f"Negative control {cid!r} expected {expected_code!r}, got {caught_code!r}",
                {"control_id": cid, "expected": expected_code, "actual": caught_code},
            )
        results.append({
            "id": cid,
            "expected_error_code": expected_code,
            "observed_error_code": caught_code,
            "passed": True,
        })
    return results


def run_platform_contract_harness(
    bundle: Mapping[str, Any],
    *,
    executed_at: str,
    host_platform: str = "linux-ci-offline",
    target_filter: Sequence[str] | None = None,
    verify_matrix: bool = True,
    verify_negative_controls: bool = True,
) -> dict[str, Any]:
    """Run the offline platform contract harness and emit a tamper-evident receipt."""
    validate_utc_timestamp(executed_at, field_name="executed_at")
    validate_fixture_bundle(bundle, require_full_matrix=verify_matrix and target_filter is None)

    all_targets: list[Mapping[str, Any]] = list(bundle["targets"])
    selected_set = set(target_filter) if target_filter is not None else None
    if selected_set is not None:
        unknown_filters = sorted(t for t in selected_set if t not in {x["target_id"] for x in all_targets})
        if unknown_filters:
            raise PlatformContractError(
                "unknown_target_filter",
                f"Requested unknown target_filter id(s): {', '.join(unknown_filters)}",
                {"unknown_targets": unknown_filters},
            )

    target_receipts: list[dict[str, Any]] = []
    skipped_unselected: list[dict[str, str]] = []
    for case in all_targets:
        tid = str(case["target_id"])
        if selected_set is not None and tid not in selected_set:
            skipped_unselected.append({
                "target_id": tid,
                "status": "skipped_unselected",
                "reason": "excluded_by_target_filter",
            })
            continue
        target_receipts.append(
            evaluate_target_case(case, executed_at=executed_at, host_platform=host_platform)
        )

    neg_results: list[dict[str, Any]] = []
    if verify_negative_controls:
        controls = bundle.get("negative_controls", [])
        if not isinstance(controls, list) or not controls:
            raise PlatformContractError(
                "missing_negative_controls",
                "Fixture bundle must include non-empty negative_controls when verify_negative_controls=True",
            )
        neg_results = _evaluate_negative_controls(controls)

    managed_count = sum(1 for r in target_receipts if r["management_category"] == "managed")
    unmanaged_count = sum(1 for r in target_receipts if r["management_category"] == "unmanaged")
    fixture_passed = sum(1 for r in target_receipts if r["fixture_outcome"] == "passed")
    fixture_failed = sum(1 for r in target_receipts if r["fixture_outcome"] != "passed")
    native_skipped = sum(1 for r in target_receipts if r["native_check_outcome"] == "skipped_native")
    unknown_cov_total = sum(r["coverage"]["unknown_coverage_count"] for r in target_receipts)

    full_matrix_verified = verify_matrix and target_filter is None
    if fixture_failed > 0:
        overall_status = "failed"
    elif full_matrix_verified:
        overall_status = "passed_offline_with_skips"
    else:
        overall_status = "partial_filtered_with_skips"

    receipt: dict[str, Any] = {
        "contract": CONTRACT_ID,
        "contract_version": CONTRACT_VERSION,
        "harness_version": HARNESS_VERSION,
        "schema_version": SCHEMA_VERSION,
        "executed_at": executed_at,
        "host_platform": host_platform,
        "offline_only": True,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "platform_matrix_ref": "project/platform-matrix.yaml",
        "platform_matrix_promotion_allowed": False,
        "full_matrix_verified": full_matrix_verified,
        "overall_status": overall_status,
        "summary": {
            "total_targets_evaluated": len(target_receipts),
            "expected_matrix_targets": len(EXPECTED_FIXTURE_MATRIX),
            "managed_targets": managed_count,
            "unmanaged_targets": unmanaged_count,
            "fixture_passed_count": fixture_passed,
            "fixture_failed_count": fixture_failed,
            "native_skipped_count": native_skipped,
            "native_passed_count": 0,
            "device_runtime_proven_count": 0,
            "unknown_coverage_count": unknown_cov_total,
            "negative_controls_passed": len(neg_results),
            "unselected_targets_skipped": len(skipped_unselected),
        },
        "target_receipts": target_receipts,
        "unselected_targets": skipped_unselected,
        "negative_control_results": neg_results,
    }
    receipt["receipt_sha256"] = _sha256_json(receipt)
    return receipt


def verify_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Independently verify receipt integrity, skip honesty, and non-inference invariants."""
    if not isinstance(receipt, Mapping):
        raise PlatformContractError("invalid_receipt", "Receipt must be a mapping")

    claimed_sha = receipt.get("receipt_sha256")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        raise PlatformContractError("invalid_receipt_sha256", "Top-level receipt_sha256 is missing or malformed")

    body_without_sha = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    recomputed_sha = _sha256_json(body_without_sha)
    if recomputed_sha != claimed_sha:
        raise PlatformContractError(
            "receipt_tampered",
            "Top-level receipt_sha256 mismatch (receipt was modified)",
            {"expected": recomputed_sha, "actual": claimed_sha},
        )

    if receipt.get("offline_only") is not True or receipt.get("platform_matrix_promotion_allowed") is not False:
        raise PlatformContractError(
            "invalid_receipt_boundary",
            "Receipt must record offline_only=true and platform_matrix_promotion_allowed=false",
        )

    summary = receipt.get("summary")
    target_receipts = receipt.get("target_receipts")
    if not isinstance(summary, Mapping) or not isinstance(target_receipts, list):
        raise PlatformContractError("invalid_receipt", "Receipt missing summary or target_receipts")

    if summary.get("device_runtime_proven_count") != 0 or summary.get("native_passed_count") != 0:
        raise PlatformContractError(
            "mock_cannot_prove_device_runtime",
            "Offline receipt cannot claim device_runtime_proven_count > 0 or native_passed_count > 0",
        )

    for tr in target_receipts:
        tr_sha = tr.get("receipt_sha256")
        tr_body = {k: v for k, v in tr.items() if k != "receipt_sha256"}
        if _sha256_json(tr_body) != tr_sha:
            raise PlatformContractError(
                "receipt_tampered",
                f"Target receipt {tr.get('target_id')!r} receipt_sha256 mismatch",
                {"target_id": tr.get("target_id")},
            )
        if tr.get("device_runtime_proven") is not False or tr.get("device_runtime_proven_inferred") is not False:
            raise PlatformContractError(
                "mock_cannot_prove_device_runtime",
                f"Target {tr.get('target_id')!r} illegally claims device_runtime_proven",
            )
        if tr.get("native_check_outcome") != "skipped_native":
            raise PlatformContractError(
                "invalid_native_skip_status",
                f"Target {tr.get('target_id')!r} must record native_check_outcome='skipped_native'",
            )
        if tr.get("native_skip_reason") not in NATIVE_SKIP_REASONS:
            raise PlatformContractError(
                "invalid_native_skip_reason",
                f"Target {tr.get('target_id')!r} has invalid native_skip_reason",
            )

        # Ensure unit identifiers stay out of shared catalog projections.
        for coll_name in ("hardware_catalog", "software_catalog"):
            coll_record = tr["catalog_projection"][coll_name]["record"]
            for field in coll_record:
                if field.lower() in UNIT_ONLY_FIELDS or catalog_admission(field, collection=coll_name) != coll_name:
                    raise PlatformContractError(
                        "catalog_boundary_violation",
                        f"Unit/non-admissible field {field!r} found in {coll_name}",
                    )

    if summary.get("native_skipped_count") != len(target_receipts):
        raise PlatformContractError(
            "receipt_count_mismatch",
            "native_skipped_count must equal evaluated target count in offline mode",
        )

    return {
        "verified": True,
        "receipt_sha256": claimed_sha,
        "targets_verified": len(target_receipts),
        "native_skipped_count": summary["native_skipped_count"],
        "device_runtime_proven_count": 0,
    }


def render_junit_xml(receipt: Mapping[str, Any]) -> str:
    """Render deterministic JUnit XML with explicit per-target native skips."""
    verify_receipt(receipt)
    target_receipts = receipt["target_receipts"]
    total_tests = len(target_receipts) * 3
    failures = sum(1 for tr in target_receipts if tr["fixture_outcome"] != "passed")
    skipped = len(target_receipts)

    root = ET.Element("testsuites")
    suite = ET.SubElement(
        root,
        "testsuite",
        attrib={
            "name": "platform_contract_harness",
            "tests": str(total_tests),
            "failures": str(failures),
            "errors": "0",
            "skipped": str(skipped),
        },
    )

    props = ET.SubElement(suite, "properties")
    ET.SubElement(props, "property", attrib={"name": "contract", "value": str(receipt["contract"])})
    ET.SubElement(props, "property", attrib={"name": "offline_only", "value": "true"})
    ET.SubElement(props, "property", attrib={"name": "receipt_sha256", "value": str(receipt["receipt_sha256"])})

    for tr in target_receipts:
        tid = str(tr["target_id"])
        classname = f"uad.e11.platform.{tr['management_category']}.{tid}"

        tc_fixture = ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": classname, "name": "offline_fixture_contract", "time": "0.001"},
        )
        if tr["fixture_outcome"] != "passed":
            fail_el = ET.SubElement(
                tc_fixture,
                "failure",
                attrib={"message": "; ".join(tr["fixture_failures"]) or "fixture_failed"},
            )
            fail_el.text = "; ".join(tr["fixture_failures"])

        ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": classname, "name": "unknown_coverage", "time": "0.001"},
        )

        tc_native = ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": classname, "name": "native_device_runtime", "time": "0.000"},
        )
        ET.SubElement(
            tc_native,
            "skipped",
            attrib={
                "type": "skipped_native",
                "message": f"{tr['native_skip_reason']}: {tr['native_skip_detail']}",
            },
        )

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"
