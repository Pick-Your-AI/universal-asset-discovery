"""Collector compatibility maintenance and retirement evaluator (UAD-E20-WP16-T01, #1519).

Covers UAD-E20-WP16 (#1514), UAD-E20-WP16-T01 (#1519), ST01 (#1525), and ST02 (#1526):
- Maintains prior (1.0.0) and current (1.1.0) source/version/platform compatibility
  matrices across all seven onboarded adapters (boinc, foldingathome, fleet, osquery,
  apple-mdm, android, network).
- Replays additive field, missing field, and retired API fixtures against both prior
  and current compatibility matrices; absence always resolves to explicit unknown.
- Enforces independent fixture evidence, least-privilege permission requirements,
  retirement/migration paths, three-collection isolation (unit records in user_data),
  and passive-only discovery without ever granting operational approval.

Python 3.12+ standard library only. 100% offline, disposable/synthetic evidence only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DOC_REL_PATH = "docs/release/collector-compatibility.md"
RECEIPT_REL_PATH = "tests/fixtures/release/e20-wp16/receipt.json"
EVALUATOR_REL_PATH = (
    "tests/contracts/e20_wp16_and_verify_collector_maintenance_and_retirement.py"
)

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

VALID_DISPOSITIONS: tuple[str, ...] = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
DISPOSABLE_ENVIRONMENTS: tuple[str, ...] = (
    "local_lab_synthetic",
    "staging_disposable",
)
THREE_SCHEMAS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
ONBOARDED_ADAPTERS: tuple[str, ...] = (
    "boinc",
    "foldingathome",
    "fleet",
    "osquery",
    "apple-mdm",
    "android",
    "network",
)
FORBIDDEN_WORKLOAD_OR_WRITE_ACTIONS: frozenset[str] = frozenset(
    {
        "run_benchmarks",
        "fold",
        "pause",
        "finish",
        "project_attach",
        "set_run_mode",
        "set_gpu_mode",
        "lock",
        "wipe",
        "scripts_run",
        "snmp_set",
        "active_scan",
        "device_control",
    }
)
REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "docs/platform-support/capabilities.md",
    "project/source-matrix.yaml",
    "packages/uad_collector_version_management/collector_version_management.py",
    "collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py",
    "collectors/foldingathome/client.py",
    "collectors/fleet/assessment.py",
    "collectors/osquery/osquery-integration/osquery_adapter.py",
    "collectors/apple/mdm/apple_mdm.py",
    "collectors/android/platform/capability_registry.py",
    "collectors/network/import/inventory_import.py",
    "tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json",
    "tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json",
    "tests/fixtures/uad/fleet-osquery/osquery-integration.json",
    "collectors/apple/mdm/fixtures.json",
)
REQUIRED_ARTIFACT_PATHS: tuple[str, ...] = (
    DOC_REL_PATH,
    EVALUATOR_REL_PATH,
)


def sha256_of_path(path: Path) -> str:
    """Return 'sha256:<hex>' digest of a file."""
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _error_result(
    matrix_version: str,
    adapter_id: str,
    *,
    classification: str,
    disposition: str,
    state: str,
    reasons: list[str],
    unknown_fields: list[str] | None = None,
    missing_fields: list[str] | None = None,
    migration_target: str | None = None,
) -> dict[str, Any]:
    return {
        "matrix_version": matrix_version,
        "adapter_id": adapter_id,
        "compatible": False,
        "classification": classification,
        "disposition": disposition,
        "state": state,
        "quality_state": "unknown" if state == "unknown" else "blocked",
        "absent_means_unknown": True,
        "unknown_fields": sorted(unknown_fields or []),
        "missing_fields": sorted(missing_fields or []),
        "migration_target": migration_target,
        "reasons": reasons,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "compute_opt_in": False,
    }


def evaluate_fixture_against_matrix(
    matrix: dict[str, Any],
    fixture: dict[str, Any],
    *,
    at: str | None = None,
) -> dict[str, Any]:
    """Evaluate a synthetic adapter fixture against a compatibility matrix.

    Fail-closed:
    - Any absent adapter, version, platform, or API surface resolves to
      ``state="unknown"`` and ``disposition="expected_fail_blocked"`` (absence means unknown).
    - Retired collector versions or retired API surfaces resolve to ``refuse_retired``.
    - Missing required fields fail closed (``refuse_missing_required_field``); missing
      optional capability fields stay explicit in ``unknown_fields`` without coercion.
    - Additive fields absent from a prior matrix stay explicit in ``unknown_fields``
      (``compatible_additive_unknown_preserved``) and are recognized in the current matrix.
    - Never grants operational approval or allows compute opt-in.
    """
    if not isinstance(matrix, dict) or not isinstance(fixture, dict):
        return _error_result(
            "unknown",
            "unknown",
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=["malformed_matrix_or_fixture"],
        )

    matrix_version = str(matrix.get("matrix_version") or "unknown")
    eval_at_str = at or str(matrix.get("evaluated_at") or "2026-12-06T00:00:00+00:00")
    eval_at = _parse_iso(eval_at_str)
    adapter_id = str(fixture.get("adapter_id") or "").strip() or "unknown"

    # 1. Disposable synthetic & passive boundary checks.
    env = fixture.get("environment", "local_lab_synthetic")
    if fixture.get("targets_live_user_or_device") is True or env not in DISPOSABLE_ENVIRONMENTS:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_not_supported",
            disposition="not_supported",
            state="not_supported",
            reasons=["live_user_or_device_telemetry_out_of_scope"],
        )

    if fixture.get("compute_opt_in") is True:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_boundary_violation",
            disposition="expected_fail_blocked",
            state="blocked",
            reasons=["passive_discovery_requires_separate_compute_opt_in"],
        )

    action = str(fixture.get("action") or "").strip()
    if action and action in FORBIDDEN_WORKLOAD_OR_WRITE_ACTIONS:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_boundary_violation",
            disposition="expected_fail_blocked",
            state="blocked",
            reasons=[f"forbidden_workload_or_write_action:{action}"],
        )

    target_collection = fixture.get("target_collection", "user_data")
    if target_collection not in THREE_SCHEMAS or (
        fixture.get("unit_scoped", True) is True and target_collection != "user_data"
    ):
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_boundary_violation",
            disposition="expected_fail_blocked",
            state="blocked",
            reasons=[f"unit_records_must_stay_in_user_data:{target_collection}"],
        )

    # 2. Adapter lookup (absence means unknown).
    adapters = matrix.get("adapters") or {}
    adapter_spec = adapters.get(adapter_id)
    if not isinstance(adapter_spec, dict):
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=[f"absent_adapter_means_unknown:{adapter_id}"],
        )

    # 3. Collector version check against supported / retired windows.
    collector_version = str(fixture.get("collector_version") or "").strip()
    if not collector_version:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=["absent_collector_version_means_unknown"],
        )

    retired_versions = adapter_spec.get("retired_collector_versions") or {}
    if collector_version in retired_versions:
        ret_info = retired_versions[collector_version] or {}
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_retired",
            disposition="expected_fail_blocked",
            state="retired",
            migration_target=ret_info.get("migration_target"),
            reasons=[f"retired_collector_version:{adapter_id}@{collector_version}"],
        )

    supported_versions = adapter_spec.get("supported_collector_versions") or {}
    ver_entry = supported_versions.get(collector_version)
    if not isinstance(ver_entry, dict):
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=[f"absent_collector_version_means_unknown:{adapter_id}@{collector_version}"],
        )

    introduced_at = ver_entry.get("introduced_at")
    if introduced_at and eval_at < _parse_iso(introduced_at):
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=[f"version_not_yet_active:{adapter_id}@{collector_version}"],
        )

    retired_at = ver_entry.get("retired_at")
    if ver_entry.get("status") == "sunset" or (retired_at and eval_at >= _parse_iso(retired_at)):
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_retired",
            disposition="expected_fail_blocked",
            state="retired",
            migration_target=ver_entry.get("migration_target"),
            reasons=[f"retired_collector_version:{adapter_id}@{collector_version}"],
        )

    # 4. Platform check (explicit unsupported vs absent = unknown).
    platform = str(fixture.get("platform") or "").strip()
    unsupported_platforms = set(adapter_spec.get("unsupported_platforms") or [])
    supported_platforms = set(adapter_spec.get("supported_platforms") or [])
    if not platform:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=["absent_platform_means_unknown"],
        )
    if platform in unsupported_platforms:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_not_supported",
            disposition="not_supported",
            state="not_supported",
            reasons=[f"unsupported_platform:{platform}"],
        )
    if platform not in supported_platforms:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=[f"absent_platform_means_unknown:{platform}"],
        )

    # 5. Permission check.
    if fixture.get("permission_granted", True) is not True:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_permission_denied",
            disposition="expected_fail_blocked",
            state="blocked",
            reasons=["required_read_only_permission_denied"],
        )

    # 6. API / transport surface check (retired, deprecated, active, or absent=unknown).
    api_surface = str(fixture.get("api_surface") or "").strip()
    if not api_surface:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_unknown",
            disposition="expected_fail_blocked",
            state="unknown",
            reasons=["absent_api_surface_means_unknown"],
        )

    retired_apis = adapter_spec.get("retired_apis") or {}
    if api_surface in retired_apis:
        ret_api = retired_apis[api_surface] or {}
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_retired",
            disposition="expected_fail_blocked",
            state="retired",
            migration_target=ret_api.get("migration_target"),
            reasons=[f"retired_api:{api_surface}"],
        )

    deprecated_apis = adapter_spec.get("deprecated_apis") or {}
    deprecated_migration_target: str | None = None
    if api_surface in deprecated_apis:
        dep_api = deprecated_apis[api_surface] or {}
        dep_retired_at = dep_api.get("retired_at")
        if dep_retired_at and eval_at >= _parse_iso(dep_retired_at):
            return _error_result(
                matrix_version,
                adapter_id,
                classification="refuse_retired",
                disposition="expected_fail_blocked",
                state="retired",
                migration_target=dep_api.get("migration_target"),
                reasons=[f"retired_api:{api_surface}"],
            )
        deprecated_migration_target = dep_api.get("migration_target")
    else:
        active_apis = set(adapter_spec.get("active_apis") or [])
        if api_surface not in active_apis:
            return _error_result(
                matrix_version,
                adapter_id,
                classification="refuse_unknown",
                disposition="expected_fail_blocked",
                state="unknown",
                reasons=[f"absent_api_surface_means_unknown:{api_surface}"],
            )

    # 7. Payload fields: required fields, capability fields, and additive fields.
    payload_fields = set(fixture.get("payload_fields") or [])
    required_fields = set(adapter_spec.get("required_fields") or [])
    optional_fields = set(adapter_spec.get("optional_fields") or [])
    additive_fields = set(adapter_spec.get("additive_fields") or [])
    known_fields = required_fields | optional_fields | additive_fields

    missing_required = sorted(required_fields - payload_fields)
    if missing_required:
        return _error_result(
            matrix_version,
            adapter_id,
            classification="refuse_missing_required_field",
            disposition="expected_fail_blocked",
            state="unknown",
            missing_fields=missing_required,
            unknown_fields=missing_required,
            reasons=[f"missing_required_fields:{','.join(missing_required)}"],
        )

    absent_capability_fields = sorted(
        set(fixture.get("absent_capability_fields") or []) - payload_fields
    )
    unrecognized_additive = sorted(payload_fields - known_fields)
    recognized_additive = sorted(payload_fields & additive_fields)

    reasons: list[str] = []
    if deprecated_migration_target is not None:
        classification = "deprecated_migration_required"
        state = "deprecated"
        reasons.append(f"deprecated_api_within_window:{api_surface}")
    elif unrecognized_additive:
        classification = "compatible_additive_unknown_preserved"
        state = "supported_with_unknown_fields"
        reasons.append(
            f"additive_fields_preserved_in_unknown_fields:{','.join(unrecognized_additive)}"
        )
    elif absent_capability_fields:
        classification = "partial_unknown_fields"
        state = "unknown_fields_explicit"
        reasons.append(
            f"absent_capability_fields_explicit_unknown:{','.join(absent_capability_fields)}"
        )
    elif recognized_additive:
        classification = "compatible_additive_recognized"
        state = "supported"
        reasons.append(f"additive_fields_recognized:{','.join(recognized_additive)}")
    else:
        classification = "exact_match"
        state = "supported"
        reasons.append("exact_matrix_match")

    unknown_fields = sorted(set(unrecognized_additive) | set(absent_capability_fields))
    quality_state = "unknown" if unknown_fields else "observed"

    return {
        "matrix_version": matrix_version,
        "adapter_id": adapter_id,
        "compatible": True,
        "classification": classification,
        "disposition": "observed_pass",
        "state": state,
        "quality_state": quality_state,
        "absent_means_unknown": True,
        "unknown_fields": unknown_fields,
        "missing_fields": absent_capability_fields,
        "migration_target": deprecated_migration_target,
        "reasons": reasons,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "compute_opt_in": False,
    }


def replay_prior_and_current(
    prior_matrix: dict[str, Any],
    current_matrix: dict[str, Any],
    fixture: dict[str, Any],
) -> dict[str, Any]:
    """Replay a fixture against both the prior and current compatibility matrices."""
    prior_res = evaluate_fixture_against_matrix(prior_matrix, fixture)
    current_res = evaluate_fixture_against_matrix(current_matrix, fixture)
    return {
        "fixture_id": fixture.get("id", ""),
        "kind": fixture.get("kind", ""),
        "prior": prior_res,
        "current": current_res,
        "operational_approval_granted": False,
    }


def validate_changed_source_contracts(
    receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Validate that every onboarded/changed source contract records complete evidence."""
    violations: list[str] = []
    contracts = receipt.get("changed_source_contracts")
    if not isinstance(contracts, list) or not contracts:
        return ["missing_changed_source_contracts"]

    seen_adapters: set[str] = set()
    for entry in contracts:
        aid = str(entry.get("adapter_id") or "")
        if not aid:
            violations.append("changed_contract_missing_adapter_id")
            continue
        seen_adapters.add(aid)

        if not str(entry.get("owner") or "").strip():
            violations.append(f"changed_contract_missing_owner:{aid}")
        if not str(entry.get("prior_contract_version") or "").strip():
            violations.append(f"changed_contract_missing_prior_version:{aid}")
        if not str(entry.get("current_contract_version") or "").strip():
            violations.append(f"changed_contract_missing_current_version:{aid}")
        if not str(entry.get("change_summary") or "").strip():
            violations.append(f"changed_contract_missing_summary:{aid}")

        fixtures = entry.get("independent_fixture_evidence")
        if not isinstance(fixtures, list) or not fixtures:
            violations.append(f"changed_contract_missing_fixture_evidence:{aid}")
        else:
            for fx in fixtures:
                rel_path = str(fx.get("path") or "")
                digest = str(fx.get("sha256") or "")
                target = root / rel_path
                if not rel_path or not target.is_file():
                    violations.append(f"changed_contract_missing_fixture_file:{aid}:{rel_path}")
                elif not SHA256_RE.fullmatch(digest) or sha256_of_path(target) != digest:
                    violations.append(f"changed_contract_fixture_digest_mismatch:{aid}:{rel_path}")

        perms = entry.get("permission_requirements")
        if not isinstance(perms, dict):
            violations.append(f"changed_contract_missing_permissions:{aid}")
        else:
            if perms.get("read_only_only") is not True:
                violations.append(f"changed_contract_not_read_only:{aid}")
            if perms.get("collection_scope") != "user_data":
                violations.append(f"changed_contract_collection_scope_not_user_data:{aid}")
            if not perms.get("required_scope") or not perms.get("forbidden_actions"):
                violations.append(f"changed_contract_incomplete_permissions:{aid}")

        ret = entry.get("retirement_and_migration_path")
        if not isinstance(ret, dict):
            violations.append(f"changed_contract_missing_retirement_path:{aid}")
        else:
            if (
                not ret.get("migration_target")
                or not ret.get("provenance_preservation_rule")
                or not ret.get("rollback_rule")
                or not (ret.get("retired_apis") or ret.get("deprecated_apis"))
            ):
                violations.append(f"changed_contract_incomplete_retirement_path:{aid}")

    missing_adapters = sorted(set(ONBOARDED_ADAPTERS) - seen_adapters)
    for aid in missing_adapters:
        violations.append(f"missing_onboarded_adapter_contract:{aid}")

    return violations


def _verify_outcome_match(
    prefix: str, observed: dict[str, Any], recorded: Any
) -> list[str]:
    violations: list[str] = []
    if not isinstance(recorded, dict):
        return [f"{prefix}:missing_recorded_outcome"]
    for key in ("disposition", "classification", "state", "unknown_fields"):
        if observed.get(key) != recorded.get(key):
            violations.append(
                f"{prefix}:{key}_mismatch:{observed.get(key)!r}!={recorded.get(key)!r}"
            )
    if observed.get("operational_approval_granted") is not False or recorded.get(
        "operational_approval_granted"
    ) is not False:
        violations.append(f"{prefix}:operational_approval_must_be_false")
    return violations


def validate_maintenance_receipt(
    receipt: dict[str, Any], *, root: Path = ROOT
) -> dict[str, Any]:
    """Verify WP16 receipt integrity, matrices, replays, checklist, and negative controls."""
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "violations": ["receipt_must_be_object"],
            "operational_approval_granted": False,
        }

    violations: list[str] = []

    if receipt.get("work_item") != "UAD-E20-WP16-T01":
        violations.append("invalid_work_item")
    if receipt.get("parent") != "UAD-E20-WP16":
        violations.append("invalid_parent")
    if receipt.get("subtasks") != ["UAD-E20-WP16-T01-ST01", "UAD-E20-WP16-T01-ST02"]:
        violations.append("invalid_subtasks")
    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("invalid_owner")
    if not str(receipt.get("version", "")).strip():
        violations.append("missing_version")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        violations.append("non_disposable_environment")
    if receipt.get("evidence_kind") != "synthetic_disposable_only":
        violations.append("invalid_evidence_kind")
    if receipt.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_be_false")
    if receipt.get("implicit_approval_allowed") is not False:
        violations.append("implicit_approval_must_be_false")
    if receipt.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if receipt.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required_must_be_true")
    if (
        receipt.get("overall_decision")
        != "synthetic_collector_compatibility_verified_no_operational_approval"
    ):
        violations.append("unexpected_overall_decision")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        violations.append("invalid_source_commit_sha")

    # Pinned input digests.
    input_digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_INPUT_PATHS:
        recorded = input_digests.get(rel_path)
        if not recorded:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of_path(target) != recorded:
            violations.append(f"input_digest_mismatch:{rel_path}")

    # Pinned artifact hashes.
    artifact_hashes = receipt.get("artifact_hashes") or {}
    for rel_path in REQUIRED_ARTIFACT_PATHS:
        recorded = artifact_hashes.get(rel_path)
        if not recorded:
            violations.append(f"missing_artifact_hash:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_artifact_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of_path(target) != recorded:
            violations.append(f"artifact_hash_mismatch:{rel_path}")

    # Three-collections separation.
    boundary = receipt.get("collections_boundary") or {}
    if tuple(boundary.get("separated_schemas") or ()) != THREE_SCHEMAS:
        violations.append("invalid_separated_schemas")
    if boundary.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_must_stay_in_user_data")
    if boundary.get("preserve_source_payload_lineage") is not True:
        violations.append("must_preserve_source_payload_lineage")
    if boundary.get("explicit_unverified_fields") is not True:
        violations.append("must_keep_unverified_fields_explicit")

    # Compatibility matrices (prior & current) must cover all 7 onboarded adapters.
    matrices = receipt.get("compatibility_matrices") or {}
    prior_matrix = matrices.get("prior")
    current_matrix = matrices.get("current")
    if not isinstance(prior_matrix, dict) or not isinstance(current_matrix, dict):
        violations.append("missing_prior_or_current_matrix")
    else:
        for label, mat in (("prior", prior_matrix), ("current", current_matrix)):
            adapters = mat.get("adapters") or {}
            for aid in ONBOARDED_ADAPTERS:
                if aid not in adapters:
                    violations.append(f"matrix_{label}_missing_adapter:{aid}")

    # Changed source contracts.
    violations.extend(validate_changed_source_contracts(receipt, root=root))

    # Checklist items.
    checklist = receipt.get("checklist")
    if not isinstance(checklist, list) or not checklist:
        violations.append("missing_checklist")
    else:
        for item in checklist:
            iid = str(item.get("id") or "")
            exp = item.get("expected_disposition")
            act = item.get("actual_disposition")
            if exp not in VALID_DISPOSITIONS or act not in VALID_DISPOSITIONS:
                violations.append(f"UNKNOWN_DISPOSITION_REJECTED:checklist:{iid}")
                continue
            if exp != act:
                violations.append(f"checklist_disposition_mismatch:{iid}")
            if not str(item.get("owner") or "").strip():
                violations.append(f"checklist_missing_owner:{iid}")

    # Replay fixtures against prior & current matrices.
    replay_fixtures = receipt.get("replay_fixtures")
    if not isinstance(replay_fixtures, list) or not replay_fixtures:
        violations.append("missing_replay_fixtures")
    elif isinstance(prior_matrix, dict) and isinstance(current_matrix, dict):
        observed_kinds: set[str] = set()
        for fx in replay_fixtures:
            fid = str(fx.get("id") or "")
            kind = str(fx.get("kind") or "")
            observed_kinds.add(kind)
            replayed = replay_prior_and_current(prior_matrix, current_matrix, fx)
            violations.extend(
                _verify_outcome_match(f"replay:{fid}:prior", replayed["prior"], fx.get("prior_outcome"))
            )
            violations.extend(
                _verify_outcome_match(
                    f"replay:{fid}:current", replayed["current"], fx.get("current_outcome")
                )
            )
        for req_kind in ("additive_field", "missing_field", "retired_api", "absent_unknown"):
            if req_kind not in observed_kinds:
                violations.append(f"missing_required_replay_kind:{req_kind}")

    # Controls and non_covered_cases.
    non_covered = receipt.get("non_covered_cases") or {}
    if not isinstance(non_covered, dict) or not non_covered:
        violations.append("missing_non_covered_cases")

    controls = receipt.get("controls")
    if not isinstance(controls, list) or not controls:
        violations.append("missing_controls")
    else:
        for ctrl in controls:
            cid = str(ctrl.get("id") or "")
            kind = ctrl.get("kind")
            exp = ctrl.get("expected_disposition")
            act = ctrl.get("actual_disposition")
            if exp not in VALID_DISPOSITIONS or act not in VALID_DISPOSITIONS:
                violations.append(f"UNKNOWN_DISPOSITION_REJECTED:{cid}")
                continue
            if exp != act:
                violations.append(f"disposition_mismatch:{cid}:{exp}!={act}")
            if not str(ctrl.get("owner") or "").strip():
                violations.append(f"control_missing_owner:{cid}")
            if ctrl.get("operational_approval_granted") is not False:
                violations.append(f"control_grants_operational_approval:{cid}")
            if kind == "negative_control" and act != "expected_fail_blocked":
                violations.append(f"failed_negative_control_blocks_receipt:{cid}")
            if kind == "positive" and act != "observed_pass":
                violations.append(f"positive_control_not_passed:{cid}")
            if act in ("not_run", "not_supported") and cid not in non_covered:
                violations.append(f"undocumented_non_covered_control:{cid}")

            if "fixture" in ctrl and isinstance(current_matrix, dict):
                matrix_ref = prior_matrix if ctrl.get("matrix_target") == "prior" else current_matrix
                if isinstance(matrix_ref, dict):
                    evaluated = evaluate_fixture_against_matrix(matrix_ref, ctrl["fixture"])
                    if evaluated["disposition"] != act:
                        violations.append(f"control_matrix_disposition_mismatch:{cid}")
                    if (
                        "expected_classification" in ctrl
                        and evaluated["classification"] != ctrl["expected_classification"]
                    ):
                        violations.append(f"control_matrix_classification_mismatch:{cid}")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
    }


def evaluate_operational_approval(
    receipt: dict[str, Any], *, root: Path = ROOT
) -> dict[str, Any]:
    """Fail-closed operational approval gate: synthetic receipts never grant approval."""
    base = validate_maintenance_receipt(receipt, root=root)
    reasons = list(base["violations"])
    if receipt.get("evidence_kind") == "synthetic_disposable_only":
        reasons.append("synthetic_evidence_only")
    for ctrl in receipt.get("controls") or []:
        if ctrl.get("actual_disposition") in ("not_run", "not_supported"):
            reasons.append(f"incomplete_for_ops:{ctrl.get('id')}")
    if receipt.get("non_covered_cases"):
        reasons.append("non_covered_cases_present")
    return {
        "approved": False,
        "reasons": reasons,
    }
