"""Offline operator deployment and rollback walkthrough verifier (UAD-E17-WP22-T01, #1342).

Validates candidate identities, environment prerequisites/grants, compatibility
order, readiness/drain/retry bounds, backup/restore and rollback decisions,
stop-condition ownership/escalation (UAD-E17-WP22-T01-ST01, #1364),
three-collection/passive-discovery invariants, and deployment/rollback receipts
against ``docs/operations/deployment.md``.

100% offline, Python 3.12+ standard library only, synthetic fixtures only.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOK_REL_PATH = "docs/operations/deployment.md"
FIXTURES_REL_DIR = "tests/fixtures/release/e17-wp22"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ISOLATED_TARGET_RE = re.compile(r"^uad_restore_test_[a-z0-9_]+$")

DISPOSABLE_ENVIRONMENTS = ("staging_disposable", "local_lab_synthetic")
FORBIDDEN_BRANCHES = ("main", "master")
DISPOSITIONS = ("observed_pass", "expected_fail_blocked", "not_run", "not_supported")
THREE_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")

REQUIRED_COMPATIBILITY_ORDER = (
    "schema_expand",
    "api_rollout",
    "dashboard_rollout",
    "collector_rollout",
    "smoke_and_receipt",
)
OPTIONAL_FINAL_STAGE = "schema_contract_optional"
ALL_COMPATIBILITY_STAGES = (*REQUIRED_COMPATIBILITY_ORDER, OPTIONAL_FINAL_STAGE)

KNOWN_COMPATIBILITY_STATES = ("compatible", "additive_expand", "incompatible_contract")

READY_ALLOWED_REVISIONS = ("0002",)
READY_FAIL_CLOSED_REASONS = (
    "old_schema_revision",
    "missing_schema_revision",
    "pending_migrations",
    "schema_revision_blocked",
    "ledger_checksum_mismatch",
    "schema_window_mismatch",
    "database_unavailable",
    "instance_draining",
)

RETRY_POLICY = {
    "max_attempts": 3,
    "initial_delay_seconds": 2,
    "backoff_factor": 2,
    "max_delay_seconds": 8,
    "max_total_wait_seconds": 14,
    "expected_delays_seconds": [2, 4, 8],
    "on_exhaustion": "abort_and_rollback_to_checkpoint",
    "exhaustion_code": "RETRY_BUDGET_EXHAUSTED",
}

FORBIDDEN_CATALOG_KEYS = frozenset(
    {"serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"}
)
FORBIDDEN_WORKLOAD_KEYS = frozenset(
    {"workload_started", "benchmark", "start_compute", "project_attach", "fold_slot_start"}
)

REQUIRED_PINNED_INPUT_PATHS = (
    "docs/architecture/three-collections.md",
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "deploy/api/rollout.yaml",
    "deploy/dashboard/rollout.yaml",
    "deploy/images/image-manifest.json",
    "deploy/postgres/access_matrix.json",
    "config/overlays/staging.json",
    "database/migrate/releases/synthetic/readers.json",
)

REQUIRED_RECEIPT_TOP_KEYS = (
    "receipt_schema_version",
    "receipt_id",
    "work_item",
    "parent_work_item",
    "subtask_work_item",
    "exercise_id",
    "environment",
    "branch_name",
    "operator_role",
    "owner",
    "synthetic_only",
    "contains_real_pii_or_serials",
    "operational_approval_granted",
    "implicit_approval_allowed",
    "runbook_ref",
    "source",
    "candidates",
    "input_digests",
    "prerequisites",
    "compatibility_order",
    "readiness_and_drain",
    "rollback_anchor",
    "rollback_decision",
    "architectural_invariants",
    "checks",
    "non_covered_cases",
    "overall_outcome",
)

STOP_CATALOG: dict[str, dict[str, Any]] = {
    "STOP-MISSING-RECEIPT": {
        "gate_phase": "smoke_and_receipt",
        "expected_disposition": "expected_fail_blocked",
        "owner": "DEVOPS_ENGINEER",
        "escalation_path": "RELEASE_MANAGER",
        "approval_required_to_resume": True,
        "never_assumes_approval": True,
    },
    "STOP-MIGRATION-INCOMPATIBILITY": {
        "gate_phase": "schema_contract",
        "expected_disposition": "expected_fail_blocked",
        "owner": "DATABASE_ENGINEER",
        "escalation_path": "RELEASE_MANAGER -> SRE_ENGINEER",
        "approval_required_to_resume": True,
        "never_assumes_approval": True,
    },
    "STOP-FAILED-HEALTH-CHECK": {
        "gate_phase": "api_rollout",
        "expected_disposition": "expected_fail_blocked",
        "owner": "DEVOPS_ENGINEER",
        "escalation_path": "SRE_ENGINEER -> RELEASE_MANAGER",
        "approval_required_to_resume": False,
        "never_assumes_approval": True,
    },
    "STOP-MISSING-HUMAN-APPROVAL": {
        "gate_phase": "rollback_decision",
        "expected_disposition": "expected_fail_blocked",
        "owner": "RELEASE_MANAGER",
        "escalation_path": "PLATFORM_OPERATOR / SRE_ENGINEER",
        "approval_required_to_resume": True,
        "never_assumes_approval": True,
    },
    "STOP-UNVERIFIED-OR-NON-ISOLATED-RESTORE": {
        "gate_phase": "backup_restore_gate",
        "expected_disposition": "expected_fail_blocked",
        "owner": "DATABASE_ENGINEER",
        "escalation_path": "SRE_ENGINEER -> RELEASE_MANAGER",
        "approval_required_to_resume": True,
        "never_assumes_approval": True,
    },
    "STOP-SCOPE-OR-PRIVACY-VIOLATION": {
        "gate_phase": "preflight",
        "expected_disposition": "not_supported",
        "owner": "SECURITY_ENGINEER",
        "escalation_path": "PLATFORM_SECURITY_LEAD -> PRIVACY_ENGINEER -> RELEASE_MANAGER",
        "approval_required_to_resume": True,
        "never_assumes_approval": True,
    },
}

DECISION_TO_STOP_ID = {
    "block_out_of_scope": "STOP-SCOPE-OR-PRIVACY-VIOLATION",
    "block_missing_receipt": "STOP-MISSING-RECEIPT",
    "block_invalid_input": "STOP-MISSING-RECEIPT",
    "block_unknown_compatibility": "STOP-MIGRATION-INCOMPATIBILITY",
    "block_migration_incompatibility": "STOP-MIGRATION-INCOMPATIBILITY",
    "block_failed_health_check": "STOP-FAILED-HEALTH-CHECK",
    "block_awaiting_human_approval": "STOP-MISSING-HUMAN-APPROVAL",
    "block_unverified_or_non_isolated_restore": "STOP-UNVERIFIED-OR-NON-ISOLATED-RESTORE",
}


class WalkthroughValidationError(ValueError):
    """Fail-closed validation error for operator deployment walkthrough checks."""


@dataclass(frozen=True)
class EvaluationResult:
    """Deterministic decision outcome returned by walkthrough evaluators."""

    decision: str
    rule: str
    disposition_class: str
    stop_id: str | None
    owner: str
    escalation_path: str | None
    state_mutated: bool
    violations: tuple[str, ...]
    operational_approval_granted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "rule": self.rule,
            "disposition_class": self.disposition_class,
            "stop_id": self.stop_id,
            "owner": self.owner,
            "escalation_path": self.escalation_path,
            "state_mutated": self.state_mutated,
            "violations": list(self.violations),
            "operational_approval_granted": self.operational_approval_granted,
        }


def sha256_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    return sha256_of_bytes(path.read_bytes())


def _has_independent_human_approval(approval: Any) -> bool:
    if not isinstance(approval, dict) or approval.get("approved") is not True:
        return False
    approver = str(approval.get("approver_role", "")).strip()
    operator = str(approval.get("operator_role", "")).strip()
    if not approver or not operator:
        return False
    return approver != operator


def _find_forbidden_keys(obj: Any, forbidden: frozenset[str], path: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_path = f"{path}.{key}" if path else str(key)
            if str(key) in forbidden:
                hits.append(key_path)
            hits.extend(_find_forbidden_keys(value, forbidden, key_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys(item, forbidden, f"{path}[{idx}]"))
    return hits


def validate_candidate_identities(candidates: Any, source: Any) -> list[str]:
    """Validate pinned candidate identities and non-floating digest requirements."""
    errors: list[str] = []
    if not isinstance(source, dict):
        return ["source must be a JSON object"]
    if source.get("name") != "universal-asset-discovery":
        errors.append("source.name must be 'universal-asset-discovery'")
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha", ""))):
        errors.append("source.commit_sha must be a 40-hex commit SHA")
    branch = str(source.get("branch", "")).strip()
    if not branch or branch in FORBIDDEN_BRANCHES:
        errors.append("source.branch must be a non-empty non-default branch")

    if not isinstance(candidates, dict):
        errors.append("candidates must be a JSON object")
        return errors

    for service in ("api", "dashboard", "collector"):
        entry = candidates.get(service)
        if not isinstance(entry, dict):
            errors.append(f"candidates.{service} missing")
            continue
        version = str(entry.get("candidate_version", "")).strip()
        if not version or "latest" in version.lower():
            errors.append(f"candidates.{service}.candidate_version must be pinned and non-floating")
        digest = str(entry.get("pinned_digest", ""))
        if not SHA256_RE.fullmatch(digest):
            errors.append(f"candidates.{service}.pinned_digest must be sha256:<64 hex>")
        if service in ("api", "dashboard"):
            if entry.get("run_as_uid") != 65532 or entry.get("run_as_gid") != 65532:
                errors.append(f"candidates.{service} must run as nonroot 65532:65532")
            if entry.get("read_only_root_filesystem") is not True:
                errors.append(f"candidates.{service}.read_only_root_filesystem must be true")
        if service == "collector":
            if entry.get("passive_discovery_only") is not True:
                errors.append("candidates.collector.passive_discovery_only must be true")
            if entry.get("compute_opt_in_default") is not False:
                errors.append("candidates.collector.compute_opt_in_default must be false")

    pg = candidates.get("postgres")
    if not isinstance(pg, dict) or not str(pg.get("image", "")).startswith("postgres:16."):
        errors.append("candidates.postgres.image must pin postgres:16.x")

    mig = candidates.get("schema_migration")
    if not isinstance(mig, dict):
        errors.append("candidates.schema_migration missing")
    else:
        if not str(mig.get("to_revision", "")).strip():
            errors.append("candidates.schema_migration.to_revision missing")
        if not SHA256_RE.fullmatch(str(mig.get("release_checksum", ""))):
            errors.append("candidates.schema_migration.release_checksum must be sha256:<64 hex>")
    return errors


def validate_compatibility_order(
    stages: Any,
    *,
    active_readers: tuple[int, ...] | list[int] = (1, 2),
) -> list[str]:
    """Ensure staged rollout strictly follows expand -> api -> dashboard -> collector -> smoke -> contract."""
    errors: list[str] = []
    if not isinstance(stages, list) or len(stages) < len(REQUIRED_COMPATIBILITY_ORDER):
        return ["compatibility_order must include all 5 required stages in order"]

    names = [str(item.get("stage", "")) if isinstance(item, dict) else "" for item in stages]
    expected_prefix = list(REQUIRED_COMPATIBILITY_ORDER)
    if names[: len(expected_prefix)] != expected_prefix:
        errors.append(
            f"compatibility_order prefix mismatch: expected {expected_prefix}, got {names[:len(expected_prefix)]}"
        )
    if len(names) > len(expected_prefix):
        if len(names) != len(ALL_COMPATIBILITY_STAGES) or names[-1] != OPTIONAL_FINAL_STAGE:
            errors.append("unexpected extra stage in compatibility_order")
        else:
            contract_entry = stages[-1]
            status = contract_entry.get("status") if isinstance(contract_entry, dict) else None
            if status == "applied" and list(active_readers) != [2]:
                errors.append("schema_contract_optional cannot be applied while reader 1 is active")
    return errors


def evaluate_readiness_and_drain(probe_state: dict[str, Any]) -> dict[str, Any]:
    """Evaluate /healthz vs /readyz separation, zero unready traffic, drain, and bounded retry."""
    if not isinstance(probe_state, dict):
        return {
            "liveness_status": 200,
            "readiness_status": 503,
            "reason": "invalid_probe_state",
            "route_traffic": False,
            "stop_id": "STOP-FAILED-HEALTH-CHECK",
        }

    process_alive = probe_state.get("process_alive", True)
    liveness_status = 200 if process_alive else 503

    if not probe_state.get("database_reachable", True):
        return {
            "liveness_status": liveness_status,
            "readiness_status": 503,
            "reason": "database_unavailable",
            "route_traffic": False,
            "mass_restart_triggered": False,
            "stop_id": "STOP-FAILED-HEALTH-CHECK",
        }

    if probe_state.get("draining", False):
        return {
            "liveness_status": liveness_status,
            "readiness_status": 503,
            "reason": "instance_draining",
            "route_traffic": False,
            "retryable": True,
            "retry_after_seconds": 2,
            "stop_id": None,
        }

    rev = probe_state.get("current_revision")
    pending = probe_state.get("pending_migrations") or []
    checksum_valid = probe_state.get("ledger_checksum_valid", True)
    readers = list(probe_state.get("active_readers") or [])

    reason: str | None = None
    if not rev:
        reason = "missing_schema_revision"
    elif rev == "0001":
        reason = "old_schema_revision"
    elif rev == "0003" or rev not in READY_ALLOWED_REVISIONS:
        reason = "schema_revision_blocked"
    elif pending:
        reason = "pending_migrations"
    elif not checksum_valid:
        reason = "ledger_checksum_mismatch"
    elif readers != [1, 2]:
        reason = "schema_window_mismatch"

    if reason is not None:
        return {
            "liveness_status": liveness_status,
            "readiness_status": 503,
            "reason": reason,
            "route_traffic": False,
            "mass_restart_triggered": False,
            "stop_id": "STOP-FAILED-HEALTH-CHECK",
        }

    attempts = int(probe_state.get("retry_attempts_used", 0))
    if attempts > RETRY_POLICY["max_attempts"]:
        return {
            "liveness_status": liveness_status,
            "readiness_status": 503,
            "reason": RETRY_POLICY["exhaustion_code"],
            "route_traffic": False,
            "mass_restart_triggered": False,
            "stop_id": "STOP-FAILED-HEALTH-CHECK",
        }

    return {
        "liveness_status": liveness_status,
        "readiness_status": 200,
        "reason": "ready",
        "route_traffic": True,
        "mass_restart_triggered": False,
        "stop_id": None,
    }


def validate_architectural_invariants(payload: dict[str, Any]) -> list[str]:
    """Validate three-collection separation, lineage, explicit unverified fields, and passive discovery."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]

    if payload.get("three_collections_separated") is not True:
        errors.append("three_collections_separated must be true")
    if payload.get("unit_records_in_user_data_only") is not True:
        errors.append("unit_records_in_user_data_only must be true")
    if payload.get("source_payload_lineage_preserved") is not True:
        errors.append("source_payload_lineage_preserved must be true")
    if payload.get("unverified_fields_explicit") is not True:
        errors.append("unverified_fields_explicit must be true")
    if payload.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only must be true")
    if payload.get("compute_opt_in_default") is not False:
        errors.append("compute_opt_in_default must be false")

    for cat in ("hardware_catalog_sample", "software_catalog_sample"):
        if cat in payload:
            hits = _find_forbidden_keys(payload[cat], FORBIDDEN_CATALOG_KEYS, cat)
            for hit in hits:
                errors.append(f"forbidden unit/raw key in catalog: {hit}")

    workload_hits = _find_forbidden_keys(payload, FORBIDDEN_WORKLOAD_KEYS)
    for hit in workload_hits:
        errors.append(f"forbidden compute workload key during passive discovery: {hit}")

    return errors


def _stop_result(
    decision: str,
    rule: str,
    violations: list[str],
    *,
    disposition_class: str = "expected_fail_blocked",
) -> EvaluationResult:
    stop_id = DECISION_TO_STOP_ID[decision]
    stop_meta = STOP_CATALOG[stop_id]
    return EvaluationResult(
        decision=decision,
        rule=rule,
        disposition_class=disposition_class,
        stop_id=stop_id,
        owner=stop_meta["owner"],
        escalation_path=stop_meta["escalation_path"],
        state_mutated=False,
        violations=tuple(violations),
        operational_approval_granted=False,
    )


def evaluate_deployment_and_rollback_decision(scenario: Any) -> EvaluationResult:
    """Deterministic decision tree matching Sections 7 & 8 of docs/operations/deployment.md."""
    if not isinstance(scenario, dict):
        return _stop_result("block_invalid_input", "input_integrity", ["invalid_scenario"])

    env = scenario.get("environment")
    branch = str(scenario.get("branch_name", "bnext/1342-synthetic-exercise")).strip()
    secret_ref = str(scenario.get("secret_ref_scheme", "secretref://staging/"))
    if (
        env not in DISPOSABLE_ENVIRONMENTS
        or branch in FORBIDDEN_BRANCHES
        or "secretref://production/" in secret_ref
        or scenario.get("live_workload_targeted") is True
    ):
        violations: list[str] = []
        if env not in DISPOSABLE_ENVIRONMENTS:
            violations.append(f"unsupported_environment:{env}")
        if branch in FORBIDDEN_BRANCHES:
            violations.append(f"forbidden_default_branch:{branch}")
        if "secretref://production/" in secret_ref:
            violations.append("forbidden_production_secret_ref")
        if scenario.get("live_workload_targeted") is True:
            violations.append("live_workload_out_of_scope")
        return _stop_result(
            "block_out_of_scope",
            "scope_guard",
            violations,
            disposition_class="not_supported",
        )

    if scenario.get("receipt_present", True) is not True:
        return _stop_result(
            "block_missing_receipt",
            "receipt_presence",
            ["missing_deployment_receipt"],
        )

    last_digest = str(scenario.get("last_compatible_digest", ""))
    if not SHA256_RE.fullmatch(last_digest) or scenario.get("input_digests_verified") is not True:
        violations = []
        if not SHA256_RE.fullmatch(last_digest):
            violations.append("invalid_last_compatible_digest")
        if scenario.get("input_digests_verified") is not True:
            violations.append("input_digest_mismatch")
        return _stop_result("block_invalid_input", "input_integrity", violations)

    if scenario.get("migration_incompatible") is True or scenario.get("checksum_drift_detected") is True:
        violations = []
        if scenario.get("migration_incompatible") is True:
            violations.append("migration_reader_window_or_contract_incompatible")
        if scenario.get("checksum_drift_detected") is True:
            violations.append("checksum_drift_detected")
        return _stop_result("block_migration_incompatibility", "migration_compatibility", violations)

    compat = scenario.get("schema_compatibility")
    if compat not in KNOWN_COMPATIBILITY_STATES:
        return _stop_result(
            "block_unknown_compatibility",
            "unknown_compatibility",
            [f"unknown_schema_compatibility:{compat}"],
        )

    health_ok = scenario.get("health_check_passed", True)
    if health_ok is not True and scenario.get("rollback_requested") is not True:
        return _stop_result(
            "block_failed_health_check",
            "readiness_gate",
            [str(scenario.get("health_failure_reason", "readiness_probe_failed"))],
        )

    smoke_ok = scenario.get("smoke_check_passed")
    if smoke_ok is True and health_ok is True and compat != "incompatible_contract":
        return EvaluationResult(
            decision="no_action_healthy",
            rule="healthy_release",
            disposition_class="observed_pass",
            stop_id=None,
            owner="DEVOPS_ENGINEER",
            escalation_path=None,
            state_mutated=False,
            violations=(),
            operational_approval_granted=False,
        )

    if compat in ("compatible", "additive_expand"):
        return EvaluationResult(
            decision="app_rollback_only",
            rule="compatible_app_rollback",
            disposition_class="observed_pass",
            stop_id=None,
            owner="DEVOPS_ENGINEER",
            escalation_path=None,
            state_mutated=False,
            violations=(),
            operational_approval_granted=False,
        )

    # incompatible_contract path
    destructive = scenario.get("destructive_reversal_required") is True
    approval_ok = _has_independent_human_approval(scenario.get("human_approval"))

    if scenario.get("roll_forward_available") is True and scenario.get("roll_forward_verified") is True:
        if destructive and not approval_ok:
            return _stop_result(
                "block_awaiting_human_approval",
                "human_approval_gate",
                ["independent_human_approval_required"],
            )
        return EvaluationResult(
            decision="db_roll_forward",
            rule="explicit_roll_forward",
            disposition_class="observed_pass",
            stop_id=None,
            owner="DATABASE_ENGINEER",
            escalation_path=None,
            state_mutated=True,
            violations=(),
            operational_approval_granted=False,
        )

    if destructive and not approval_ok:
        return _stop_result(
            "block_awaiting_human_approval",
            "human_approval_gate",
            ["independent_human_approval_required"],
        )

    backup_verified = scenario.get("backup_verified") is True
    backup_digest = str(scenario.get("backup_digest", ""))
    rp_verified = scenario.get("recovery_point_verified") is True
    target = str(scenario.get("isolated_restore_target", ""))
    if (
        not backup_verified
        or not SHA256_RE.fullmatch(backup_digest)
        or not rp_verified
        or not ISOLATED_TARGET_RE.fullmatch(target)
    ):
        violations = []
        if not backup_verified:
            violations.append("backup_not_verified")
        if not SHA256_RE.fullmatch(backup_digest):
            violations.append("invalid_backup_digest")
        if not rp_verified:
            violations.append("recovery_point_unverified")
        if not ISOLATED_TARGET_RE.fullmatch(target):
            violations.append(f"non_isolated_restore_target:{target}")
        return _stop_result(
            "block_unverified_or_non_isolated_restore",
            "backup_and_target_gate",
            violations,
        )

    return EvaluationResult(
        decision="app_rollback_and_db_restore",
        rule="verified_restore_branch",
        disposition_class="observed_pass",
        stop_id=None,
        owner="DATABASE_ENGINEER",
        escalation_path=None,
        state_mutated=True,
        violations=(),
        operational_approval_granted=False,
    )


def compare_receipt_against_runbook(
    receipt: Any,
    *,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Independently compare a synthetic deployment/rollback receipt against docs/operations/deployment.md."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "errors": ["receipt must be a JSON object"],
            "receipt_id": None,
            "checks_verified": 0,
        }

    for key in REQUIRED_RECEIPT_TOP_KEYS:
        if key not in receipt:
            errors.append(f"missing required receipt field: {key}")

    if receipt.get("synthetic_only") is not True:
        errors.append("synthetic_only must be true")
    if receipt.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials must be false")
    if receipt.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted must be false")
    if receipt.get("implicit_approval_allowed") is not False:
        errors.append("implicit_approval_allowed must be false")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        errors.append(f"environment must be disposable: {receipt.get('environment')!r}")
    if str(receipt.get("branch_name", "")).strip() in ("", *FORBIDDEN_BRANCHES):
        errors.append("branch_name must be a non-empty non-default branch")
    if receipt.get("runbook_ref") != RUNBOOK_REL_PATH:
        errors.append(f"runbook_ref must be {RUNBOOK_REL_PATH!r}")

    errors.extend(validate_candidate_identities(receipt.get("candidates"), receipt.get("source")))

    # Re-verify pinned input digests against actual repository files.
    input_digests = receipt.get("input_digests")
    if not isinstance(input_digests, dict):
        errors.append("input_digests must be an object")
    else:
        for req_path in REQUIRED_PINNED_INPUT_PATHS:
            if req_path not in input_digests:
                errors.append(f"missing pinned input digest: {req_path}")
        for rel_path, expected_digest in input_digests.items():
            full_path = repo_root / rel_path
            if not full_path.is_file():
                errors.append(f"pinned input file missing: {rel_path}")
                continue
            actual_digest = sha256_of_path(full_path)
            if actual_digest != expected_digest:
                errors.append(
                    f"input_digest mismatch for {rel_path}: expected {expected_digest}, got {actual_digest}"
                )

    prereqs = receipt.get("prerequisites")
    if not isinstance(prereqs, dict):
        errors.append("prerequisites missing")
    else:
        for flag in (
            "overlay_validated",
            "artifact_identity_verified",
            "required_grants_verified",
            "role_separation_verified",
        ):
            if prereqs.get(flag) is not True:
                errors.append(f"prerequisites.{flag} must be true")

    mig_readers = (
        receipt.get("candidates", {}).get("schema_migration", {}).get("active_readers", [1, 2])
        if isinstance(receipt.get("candidates"), dict)
        else [1, 2]
    )
    errors.extend(
        validate_compatibility_order(
            receipt.get("compatibility_order"),
            active_readers=mig_readers,
        )
    )

    rd = receipt.get("readiness_and_drain")
    if not isinstance(rd, dict):
        errors.append("readiness_and_drain missing")
    else:
        if rd.get("liveness_status") != 200:
            errors.append("readiness_and_drain.liveness_status must be 200")
        if rd.get("candidate_traffic_before_ready") != 0:
            errors.append("readiness_and_drain.candidate_traffic_before_ready must be 0")

    anchor = receipt.get("rollback_anchor")
    if not isinstance(anchor, dict):
        errors.append("rollback_anchor missing")
    else:
        if not SHA256_RE.fullmatch(str(anchor.get("last_compatible_digest", ""))):
            errors.append("rollback_anchor.last_compatible_digest invalid")
        backup = anchor.get("backup")
        if not isinstance(backup, dict) or backup.get("disposable") is not True:
            errors.append("rollback_anchor.backup.disposable must be true")
        elif not SHA256_RE.fullmatch(str(backup.get("backup_digest", ""))):
            errors.append("rollback_anchor.backup.backup_digest invalid")
        rp = anchor.get("recovery_point")
        if not isinstance(rp, dict) or not str(rp.get("recovery_point_id", "")).strip():
            errors.append("rollback_anchor.recovery_point.recovery_point_id missing")
        if not ISOLATED_TARGET_RE.fullmatch(str(anchor.get("isolated_restore_target", ""))):
            errors.append("rollback_anchor.isolated_restore_target must match ^uad_restore_test_[a-z0-9_]+$")

    invariants = receipt.get("architectural_invariants")
    if isinstance(invariants, dict):
        errors.extend(validate_architectural_invariants(invariants))
    else:
        errors.append("architectural_invariants missing")

    decision_block = receipt.get("rollback_decision")
    if not isinstance(decision_block, dict):
        errors.append("rollback_decision missing")
    else:
        stop_id = decision_block.get("stop_id")
        if stop_id is not None:
            if stop_id not in STOP_CATALOG:
                errors.append(f"unknown stop_id: {stop_id!r}")
            else:
                expected_stop = STOP_CATALOG[stop_id]
                if decision_block.get("stop_owner") != expected_stop["owner"]:
                    errors.append(
                        f"stop_owner mismatch for {stop_id}: expected {expected_stop['owner']!r}"
                    )
                if decision_block.get("escalation_path") != expected_stop["escalation_path"]:
                    errors.append(
                        f"escalation_path mismatch for {stop_id}: expected {expected_stop['escalation_path']!r}"
                    )
                if decision_block.get("state_mutated") is not False:
                    errors.append("blocked rollback_decision must have state_mutated=false")

    checks = receipt.get("checks")
    non_covered = receipt.get("non_covered_cases")
    checks_verified = 0
    if not isinstance(checks, list) or not checks:
        errors.append("checks must be a non-empty list")
    else:
        non_covered_ids = {
            item.get("id") for item in (non_covered or []) if isinstance(item, dict)
        }
        for check in checks:
            if not isinstance(check, dict):
                errors.append("each check must be an object")
                continue
            cid = check.get("id")
            exp_disp = check.get("expected_disposition")
            act_disp = check.get("actual_disposition")
            if exp_disp not in DISPOSITIONS or act_disp not in DISPOSITIONS:
                errors.append(f"check {cid!r} has invalid disposition ({exp_disp!r}, {act_disp!r})")
                continue
            if exp_disp != act_disp:
                errors.append(f"check {cid!r} disposition mismatch: expected {exp_disp}, got {act_disp}")
            if act_disp in ("not_run", "not_supported") and cid not in non_covered_ids:
                errors.append(f"check {cid!r} ({act_disp}) missing from non_covered_cases")
            if act_disp == "expected_fail_blocked" and check.get("state_mutated") is not False:
                errors.append(f"negative control {cid!r} must have state_mutated=false")
            checks_verified += 1

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "receipt_id": receipt.get("receipt_id"),
        "overall_outcome": receipt.get("overall_outcome"),
        "checks_verified": checks_verified,
    }


def verify_all_fixtures(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Verify clean receipt, blocked receipt, and all walkthrough/tabletop cases."""
    fixtures_dir = repo_root / FIXTURES_REL_DIR
    clean_receipt = json.loads((fixtures_dir / "clean-deployment-receipt.json").read_text(encoding="utf-8"))
    blocked_receipt = json.loads((fixtures_dir / "blocked-rollback-receipt.json").read_text(encoding="utf-8"))
    cases_doc = json.loads((fixtures_dir / "walkthrough-cases.json").read_text(encoding="utf-8"))

    clean_res = compare_receipt_against_runbook(clean_receipt, repo_root=repo_root)
    blocked_res = compare_receipt_against_runbook(blocked_receipt, repo_root=repo_root)

    case_results: list[dict[str, Any]] = []
    all_cases_passed = True
    for case in cases_doc.get("cases", []):
        cid = case["id"]
        if case["evaluator"] == "decision":
            res = evaluate_deployment_and_rollback_decision(case["input"])
            ok = (
                res.decision == case["expected_decision"]
                and res.disposition_class == case["expected_disposition"]
                and res.stop_id == case.get("expected_stop_id")
                and res.owner == case["expected_owner"]
                and res.state_mutated == case["expected_state_mutated"]
                and res.operational_approval_granted is False
            )
            case_results.append({"id": cid, "passed": ok, "observed": res.to_dict()})
        elif case["evaluator"] == "readiness":
            res = evaluate_readiness_and_drain(case["input"])
            ok = (
                res["liveness_status"] == case["expected_liveness_status"]
                and res["readiness_status"] == case["expected_readiness_status"]
                and res["reason"] == case["expected_reason"]
                and res["route_traffic"] == case["expected_route_traffic"]
                and res["stop_id"] == case.get("expected_stop_id")
            )
            case_results.append({"id": cid, "passed": ok, "observed": res})
        else:
            ok = False
            case_results.append({"id": cid, "passed": False, "observed": {"error": "unknown_evaluator"}})
        if not ok:
            all_cases_passed = False

    overall_valid = clean_res["valid"] and blocked_res["valid"] and all_cases_passed
    return {
        "valid": overall_valid,
        "clean_receipt": clean_res,
        "blocked_receipt": blocked_res,
        "cases_total": len(case_results),
        "cases_passed": sum(1 for item in case_results if item["passed"]),
        "case_results": case_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify UAD operator deployment and rollback receipts offline."
    )
    parser.add_argument("--verify-receipt", type=Path, help="Path to a receipt JSON file.")
    parser.add_argument("--verify-all", action="store_true", help="Verify all fixture receipts and cases.")
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    args = parser.parse_args(argv)

    if not args.verify_receipt and not args.verify_all:
        parser.error("specify --verify-receipt <path> or --verify-all")

    if args.verify_receipt:
        path = args.verify_receipt
        if not path.is_absolute():
            path = REPO_ROOT / path
        if not path.is_file():
            result = {
                "valid": False,
                "errors": [f"STOP-MISSING-RECEIPT: receipt file not found: {args.verify_receipt}"],
                "stop_id": "STOP-MISSING-RECEIPT",
                "owner": STOP_CATALOG["STOP-MISSING-RECEIPT"]["owner"],
                "escalation_path": STOP_CATALOG["STOP-MISSING-RECEIPT"]["escalation_path"],
            }
        else:
            receipt = json.loads(path.read_text(encoding="utf-8"))
            result = compare_receipt_against_runbook(receipt, repo_root=REPO_ROOT)
    else:
        result = verify_all_fixtures(repo_root=REPO_ROOT)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"valid={result['valid']}")
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
