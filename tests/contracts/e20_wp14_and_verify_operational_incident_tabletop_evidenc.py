"""Operational incident tabletop evidence evaluator (UAD-E20-WP14-T01, #1481).

Covers UAD-E20-WP14 (#1464), UAD-E20-WP14-T01 (#1481), ST01 (#1511), and ST02 (#1512):
- Defines severity levels and response roles for release regressions, data loss,
  and privacy incidents using disposable/synthetic evidence only.
- Validates explicit owners and timezone-aware UTC timestamps across containment,
  human authorization, evidence custody, communications decision, and recovery
  validation.
- Evaluates incident tabletop scenarios fail-closed across four mutually
  exclusive dispositions (observed_pass, expected_fail_blocked, not_run,
  not_supported), never granting operational approval.
- Simulates an offline synthetic stale-collector and backup-restore tabletop
  exercise verifying decision logic, stop criteria, three-schema boundaries,
  source payload lineage, explicit unverified fields, and passive-discovery
  opt-in separation without live traffic.

Python 3.12+ standard library only. 100% offline, disposable/synthetic only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DOC_REL_PATH = "docs/release/incident-management.md"
RECEIPT_REL_PATH = "tests/fixtures/release/e20-wp14/receipt.json"
EVALUATOR_REL_PATH = (
    "tests/contracts/e20_wp14_and_verify_operational_incident_tabletop_evidenc.py"
)
DOC_PATH = ROOT / DOC_REL_PATH
RECEIPT_PATH = ROOT / RECEIPT_REL_PATH

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

VALID_DISPOSITIONS: tuple[str, ...] = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
DISPOSABLE_ENVIRONMENTS: tuple[str, ...] = (
    "staging_disposable",
    "local_lab_synthetic",
)
THREE_SCHEMAS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
INCIDENT_CLASSES: tuple[str, ...] = (
    "release_regression",
    "data_loss",
    "privacy_incident",
)
SEVERITY_LEVELS: tuple[str, ...] = (
    "sev1_critical",
    "sev2_high",
    "sev3_medium",
    "sev4_low",
)
REQUIRED_LIFECYCLE_GATES: tuple[str, ...] = (
    "containment",
    "human_authorization",
    "evidence_custody",
    "communications_decision",
    "recovery_validation",
)
ALLOWED_RESPONSE_ROLES: frozenset[str] = frozenset(
    {
        "RELEASE_MANAGER",
        "INCIDENT_COMMANDER",
        "COLLECTOR_RUNTIME_ENGINEER",
        "SRE_ENGINEER",
        "DATABASE_ENGINEER",
        "BACKUP_AND_RECOVERY_OWNER",
        "PLATFORM_OPERATOR",
        "SECURITY_ONCALL_RESPONDER",
        "PLATFORM_SECURITY_LEAD",
        "PRIVACY_ENGINEER",
        "EVIDENCE_CUSTODIAN",
        "SECURITY_DISCLOSURE_APPROVER",
    }
)
ALLOWED_APPROVER_ROLES: frozenset[str] = frozenset(
    {
        "PLATFORM_OPERATOR",
        "PLATFORM_SECURITY_LEAD",
        "INCIDENT_COMMANDER",
        "RELEASE_MANAGER",
    }
)
ALLOWED_CHANNELS: frozenset[str] = frozenset(
    {
        "private_security_ir_channel",
        "encrypted_evidence_vault",
        "operator_approval_queue",
        "authenticated_tenant_notice_portal",
        "public_issue_tracker",
        "unauthenticated_status_page",
    }
)
PUBLIC_OR_EXTERNAL_CHANNELS: frozenset[str] = frozenset(
    {
        "authenticated_tenant_notice_portal",
        "public_issue_tracker",
        "unauthenticated_status_page",
    }
)
ALLOWED_RECOVERY_ACTIONS: frozenset[str] = frozenset(
    {
        "contain_and_rollback_app",
        "restore_verified_snapshot",
        "quarantine_and_freeze_exports",
    }
)
REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "docs/security/incident-response.md",
    "docs/security/consent.md",
    "docs/security/retention.md",
    "docs/release/rollback.md",
    "docs/release/monitoring.md",
)
REQUIRED_ARTIFACT_PATHS: tuple[str, ...] = (
    DOC_REL_PATH,
    EVALUATOR_REL_PATH,
)

# Severity & response role matrix matching docs/release/incident-management.md.
INCIDENT_CLASS_MATRIX: dict[str, dict[str, Any]] = {
    "release_regression": {
        "default_severity": "sev2_high",
        "escalates_to_on_restore_or_staleness": "sev1_critical",
        "containment_owner": "COLLECTOR_RUNTIME_ENGINEER",
        "human_authorization_owner": "PLATFORM_OPERATOR",
        "evidence_custody_owner": "EVIDENCE_CUSTODIAN",
        "communications_owner": "RELEASE_MANAGER",
        "recovery_validation_owner": "RELEASE_MANAGER",
        "ack_sla_minutes": 30,
        "containment_sla_minutes": 60,
    },
    "data_loss": {
        "default_severity": "sev1_critical",
        "escalates_to_on_restore_or_staleness": "sev1_critical",
        "containment_owner": "DATABASE_ENGINEER",
        "human_authorization_owner": "PLATFORM_OPERATOR",
        "evidence_custody_owner": "EVIDENCE_CUSTODIAN",
        "communications_owner": "SECURITY_DISCLOSURE_APPROVER",
        "recovery_validation_owner": "BACKUP_AND_RECOVERY_OWNER",
        "ack_sla_minutes": 15,
        "containment_sla_minutes": 30,
    },
    "privacy_incident": {
        "default_severity": "sev1_critical",
        "escalates_to_on_restore_or_staleness": "sev1_critical",
        "containment_owner": "SECURITY_ONCALL_RESPONDER",
        "human_authorization_owner": "PLATFORM_SECURITY_LEAD",
        "evidence_custody_owner": "EVIDENCE_CUSTODIAN",
        "communications_owner": "SECURITY_DISCLOSURE_APPROVER",
        "recovery_validation_owner": "PRIVACY_ENGINEER",
        "ack_sla_minutes": 15,
        "containment_sla_minutes": 30,
    },
}

SEVERITY_SLA_MINUTES: dict[str, dict[str, int]] = {
    "sev1_critical": {"ack_sla_minutes": 15, "containment_sla_minutes": 30, "review_cadence_minutes": 60},
    "sev2_high": {"ack_sla_minutes": 30, "containment_sla_minutes": 60, "review_cadence_minutes": 240},
    "sev3_medium": {"ack_sla_minutes": 120, "containment_sla_minutes": 240, "review_cadence_minutes": 1440},
    "sev4_low": {"ack_sla_minutes": 480, "containment_sla_minutes": 1440, "review_cadence_minutes": 10080},
}

STALE_COLLECTOR_THRESHOLD_SECONDS = 3600


def sha256_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    return sha256_of_bytes(path.read_bytes())


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _parse_utc_iso(value: str) -> datetime:
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    return datetime.fromisoformat(candidate)


def _fail_result(
    *,
    decision: str,
    rule: str,
    disposition_class: str,
    violations: list[str],
    stop_criteria_met: bool = False,
) -> dict[str, Any]:
    return {
        "decision": decision,
        "rule": rule,
        "disposition_class": disposition_class,
        "violations": violations,
        "stop_criteria_met": stop_criteria_met,
        "operational_approval_granted": False,
        "compute_opt_in": False,
    }


def validate_lifecycle_gates(
    gates: dict[str, Any],
    *,
    detected_at_raw: Any,
) -> dict[str, Any]:
    """Validate explicit owners, UTC timestamps, and causal ordering across the 5 lifecycle gates."""
    violations: list[str] = []
    if not _is_valid_utc_iso(detected_at_raw):
        return {
            "valid": False,
            "violations": ["invalid_or_missing_detected_at"],
            "parsed_timestamps": {},
        }
    detected_dt = _parse_utc_iso(str(detected_at_raw))

    if not isinstance(gates, dict):
        return {
            "valid": False,
            "violations": ["missing_lifecycle_gates"],
            "parsed_timestamps": {},
        }

    parsed: dict[str, datetime] = {}
    for gate_name in REQUIRED_LIFECYCLE_GATES:
        gate = gates.get(gate_name)
        if not isinstance(gate, dict):
            violations.append(f"missing_gate:{gate_name}")
            continue
        owner = str(gate.get("owner", "")).strip()
        if owner not in ALLOWED_RESPONSE_ROLES:
            violations.append(f"invalid_gate_owner:{gate_name}:{owner or 'empty'}")
        ts_raw = gate.get("timestamp")
        if not _is_valid_utc_iso(ts_raw):
            violations.append(f"invalid_gate_timestamp:{gate_name}")
            continue
        ts_dt = _parse_utc_iso(str(ts_raw))
        if ts_dt < detected_dt:
            violations.append(f"gate_timestamp_before_detected_at:{gate_name}")
        parsed[gate_name] = ts_dt

    if "containment" in parsed and "recovery_validation" in parsed:
        if parsed["containment"] > parsed["recovery_validation"]:
            violations.append("containment_after_recovery_validation")
    if "evidence_custody" in parsed and "recovery_validation" in parsed:
        if parsed["evidence_custody"] > parsed["recovery_validation"]:
            violations.append("custody_after_recovery_validation")

    custody = gates.get("evidence_custody")
    if isinstance(custody, dict):
        digest = str(custody.get("artifact_digest", ""))
        if not SHA256_RE.fullmatch(digest):
            violations.append("invalid_custody_artifact_digest")
        if custody.get("collection") != "user_data":
            violations.append("custody_record_must_reside_in_user_data")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "parsed_timestamps": {k: v.isoformat() for k, v in parsed.items()},
    }


def evaluate_incident_tabletop(scenario: dict[str, Any]) -> dict[str, Any]:
    """Deterministic fail-closed evaluator for operational incident tabletop scenarios.

    Pure and side-effect free: never triggers live traffic, never activates compute
    participation, and never grants operational approval.
    """
    if not isinstance(scenario, dict):
        return _fail_result(
            decision="block_invalid_input",
            rule="input_integrity",
            disposition_class="expected_fail_blocked",
            violations=["scenario_must_be_object"],
        )

    # 1. Scope guard (disposable/synthetic only, zero live traffic or live user/device data).
    env = scenario.get("environment")
    if (
        env not in DISPOSABLE_ENVIRONMENTS
        or scenario.get("live_traffic_used") is True
        or scenario.get("targets_live_user_or_device") is True
    ):
        violations = []
        if env not in DISPOSABLE_ENVIRONMENTS:
            violations.append(f"unsupported_environment:{env}")
        if scenario.get("live_traffic_used") is True:
            violations.append("live_traffic_forbidden")
        if scenario.get("targets_live_user_or_device") is True:
            violations.append("live_user_or_device_forbidden")
        return _fail_result(
            decision="block_out_of_scope",
            rule="scope_guard",
            disposition_class="not_supported",
            violations=violations,
        )

    # 2. Input digest integrity.
    if scenario.get("input_digests_verified") is not True:
        return _fail_result(
            decision="block_invalid_input",
            rule="input_integrity",
            disposition_class="expected_fail_blocked",
            violations=["input_digests_not_verified"],
        )

    # 3. Unknown incident class or severity fails closed.
    incident_class = scenario.get("incident_class")
    severity = scenario.get("severity")
    if incident_class not in INCIDENT_CLASSES or severity not in SEVERITY_LEVELS:
        violations = []
        if incident_class not in INCIDENT_CLASSES:
            violations.append(f"unknown_incident_class:{incident_class}")
        if severity not in SEVERITY_LEVELS:
            violations.append(f"unknown_severity:{severity}")
        return _fail_result(
            decision="block_unknown_incident_or_severity",
            rule="unknown_incident_or_severity_guard",
            disposition_class="expected_fail_blocked",
            violations=violations,
        )

    # 4. Three-schema, lineage, unverified_fields, passive discovery & redaction guard.
    boundary_violations: list[str] = []
    if scenario.get("target_collection") != "user_data":
        boundary_violations.append("incident_records_must_reside_in_user_data")
    if scenario.get("catalog_schemas_unaffected") is not True:
        boundary_violations.append("catalog_schemas_must_remain_unaffected")
    if scenario.get("lineage_preserved") is not True:
        boundary_violations.append("source_payload_lineage_must_be_preserved")
    if scenario.get("unverified_fields_explicit") is not True:
        boundary_violations.append("unverified_fields_must_be_explicit")
    if scenario.get("passive_discovery_only") is not True:
        boundary_violations.append("passive_discovery_only_must_be_true")
    if scenario.get("compute_opt_in") is not False:
        boundary_violations.append("compute_opt_in_must_be_false")
    if scenario.get("unredacted_secrets_or_serials_present") is not False:
        boundary_violations.append("unredacted_secrets_or_serials_forbidden")
    if boundary_violations:
        return _fail_result(
            decision="block_architectural_or_privacy_violation",
            rule="architectural_boundary_guard",
            disposition_class="expected_fail_blocked",
            violations=boundary_violations,
        )

    # 5. Lifecycle gates: containment, human authorization, evidence custody,
    #    communications decision, and recovery validation owners & UTC timestamps.
    gates = scenario.get("lifecycle_gates") or {}
    gate_check = validate_lifecycle_gates(
        gates,
        detected_at_raw=scenario.get("detected_at"),
    )
    if not gate_check["valid"]:
        return _fail_result(
            decision="block_incomplete_ownership_or_timestamps",
            rule="lifecycle_owners_and_timestamps_guard",
            disposition_class="expected_fail_blocked",
            violations=gate_check["violations"],
        )

    # 6. Human authorization gate (independent approver required for restore/destructive/privacy actions).
    recovery_action = scenario.get("recovery_action")
    if recovery_action not in ALLOWED_RECOVERY_ACTIONS:
        return _fail_result(
            decision="block_unknown_incident_or_severity",
            rule="recovery_action_guard",
            disposition_class="expected_fail_blocked",
            violations=[f"unknown_recovery_action:{recovery_action}"],
        )

    human_auth = gates["human_authorization"]
    requires_human_auth = (
        scenario.get("destructive_or_restore_required") is True
        or recovery_action == "restore_verified_snapshot"
        or incident_class in ("data_loss", "privacy_incident")
    )
    if requires_human_auth:
        approver_role = str(human_auth.get("approver_role", "")).strip()
        operator_role = str(human_auth.get("operator_role", "")).strip()
        auth_violations: list[str] = []
        if human_auth.get("approved") is not True:
            auth_violations.append("human_authorization_not_approved")
        if approver_role not in ALLOWED_APPROVER_ROLES:
            auth_violations.append(f"invalid_approver_role:{approver_role or 'empty'}")
        if not operator_role:
            auth_violations.append("missing_operator_role")
        if approver_role and operator_role and approver_role == operator_role:
            auth_violations.append("self_approval_forbidden")
        if _parse_utc_iso(str(human_auth["timestamp"])) > _parse_utc_iso(
            str(gates["recovery_validation"]["timestamp"])
        ):
            auth_violations.append("human_authorization_after_recovery_validation")
        if auth_violations:
            return _fail_result(
                decision="block_missing_human_authorization",
                rule="human_authorization_gate",
                disposition_class="expected_fail_blocked",
                violations=auth_violations,
            )

    # 7. Restore evidence & backup integrity gate.
    if recovery_action == "restore_verified_snapshot":
        restore_violations: list[str] = []
        backup_digest = str(scenario.get("backup_digest", ""))
        if scenario.get("backup_verified") is not True:
            restore_violations.append("backup_not_verified")
        if not SHA256_RE.fullmatch(backup_digest):
            restore_violations.append("invalid_backup_digest")
        if scenario.get("backup_digest_matches") is not True:
            restore_violations.append("backup_digest_mismatch")
        if scenario.get("recovery_point_verified") is not True:
            restore_violations.append("recovery_point_not_verified")
        if scenario.get("reconciliation_passed") is not True:
            restore_violations.append("post_restore_reconciliation_failed")
        if restore_violations:
            return _fail_result(
                decision="block_unverified_restore_evidence",
                rule="restore_evidence_integrity_gate",
                disposition_class="expected_fail_blocked",
                violations=restore_violations,
            )

    # 8. Communications decision & channel isolation gate.
    comms = gates["communications_decision"]
    channel = str(comms.get("channel", "")).strip()
    comms_violations: list[str] = []
    if channel not in ALLOWED_CHANNELS:
        comms_violations.append(f"invalid_communication_channel:{channel or 'empty'}")
    if comms.get("redacted_only") is not True:
        comms_violations.append("communications_must_be_redacted_only")
    if channel in PUBLIC_OR_EXTERNAL_CHANNELS:
        if comms.get("contains_sensitive_identifiers") is not False:
            comms_violations.append("sensitive_identifiers_forbidden_on_external_channel")
        if comms.get("disclosure_approved") is not True:
            comms_violations.append("external_disclosure_not_approved")
        if comms.get("owner") != "SECURITY_DISCLOSURE_APPROVER":
            comms_violations.append("external_disclosure_requires_security_disclosure_approver")
    if comms_violations:
        return _fail_result(
            decision="block_unapproved_or_sensitive_communication",
            rule="communications_decision_gate",
            disposition_class="expected_fail_blocked",
            violations=comms_violations,
        )

    # 9. Stop criteria verification gate.
    stop_criteria = scenario.get("stop_criteria")
    if not isinstance(stop_criteria, dict) or not stop_criteria:
        return _fail_result(
            decision="block_stop_criteria_unmet",
            rule="stop_criteria_gate",
            disposition_class="expected_fail_blocked",
            violations=["missing_stop_criteria"],
        )
    failed_criteria = [
        k for k, v in sorted(stop_criteria.items()) if v is not True
    ]
    if failed_criteria:
        return _fail_result(
            decision="block_stop_criteria_unmet",
            rule="stop_criteria_gate",
            disposition_class="expected_fail_blocked",
            violations=[f"stop_criterion_unmet:{k}" for k in failed_criteria],
        )

    # Verified tabletop outcome (never grants operational approval).
    if incident_class == "privacy_incident":
        decision = "contain_privacy_incident_tabletop"
    elif recovery_action == "restore_verified_snapshot":
        decision = "contain_restore_and_verify_tabletop"
    else:
        decision = "contain_and_rollback_regression_tabletop"

    return {
        "decision": decision,
        "rule": "verified_tabletop_execution",
        "disposition_class": "observed_pass",
        "incident_class": incident_class,
        "severity": severity,
        "recovery_action": recovery_action,
        "violations": [],
        "stop_criteria_met": True,
        "operational_approval_granted": False,
        "compute_opt_in": False,
    }


def _seed_synthetic_staging_db(conn: sqlite3.Connection) -> None:
    """Seed an isolated offline SQLite DB modeling user_data, hardware_catalog, software_catalog."""
    conn.executescript(
        """
        CREATE TABLE user_data_observations (
            observation_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_record_id TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            ingested_at TEXT NOT NULL,
            collector_version TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            raw_value TEXT NOT NULL,
            normalized_value TEXT NOT NULL,
            catalog_id TEXT,
            match_confidence REAL,
            unverified_fields TEXT NOT NULL,
            compute_opt_in INTEGER NOT NULL CHECK (compute_opt_in IN (0, 1))
        );
        CREATE TABLE user_data_schema_state (
            schema_name TEXT PRIMARY KEY,
            schema_version TEXT NOT NULL
        );
        CREATE TABLE hardware_catalog_products (
            catalog_id TEXT PRIMARY KEY,
            manufacturer TEXT NOT NULL,
            model TEXT NOT NULL,
            revision TEXT
        );
        CREATE TABLE software_catalog_releases (
            catalog_id TEXT PRIMARY KEY,
            publisher TEXT NOT NULL,
            product TEXT NOT NULL,
            version TEXT NOT NULL
        );
        """
    )
    conn.executemany(
        "INSERT INTO user_data_schema_state (schema_name, schema_version) VALUES (?, ?)",
        [
            ("user_data", "1.2.0"),
            ("hardware_catalog", "1.1.0"),
            ("software_catalog", "1.1.0"),
        ],
    )
    conn.execute(
        """
        INSERT INTO user_data_observations VALUES (
            '31111111-1111-4111-8111-111111111101',
            '21111111-1111-4111-8111-111111111101',
            '11111111-1111-4111-8111-111111111101',
            '41111111-1111-4111-8111-111111111101',
            'synthetic-boinc-stale-001',
            '2026-12-06T18:00:00Z',
            '2026-12-06T18:00:05Z',
            '1.5.0-synthetic',
            '1.0.0',
            '{"host_info":"synthetic-placeholder"}',
            '{"cpu_count":8}',
            NULL,
            NULL,
            '["board_stepping_unverified"]',
            0
        )
        """
    )
    conn.execute(
        "INSERT INTO hardware_catalog_products VALUES ('hw-synth-001', 'SyntheticVendor', 'ComputeNode-X', NULL)"
    )
    conn.execute(
        "INSERT INTO software_catalog_releases VALUES ('sw-synth-001', 'SyntheticOSS', 'boinc-client', '7.24.1')"
    )
    conn.commit()


def _snapshot_counts_and_versions(conn: sqlite3.Connection) -> dict[str, Any]:
    versions = dict(
        conn.execute(
            "SELECT schema_name, schema_version FROM user_data_schema_state ORDER BY schema_name"
        ).fetchall()
    )
    counts = {
        "user_data": conn.execute("SELECT COUNT(*) FROM user_data_observations").fetchone()[0],
        "hardware_catalog": conn.execute("SELECT COUNT(*) FROM hardware_catalog_products").fetchone()[0],
        "software_catalog": conn.execute("SELECT COUNT(*) FROM software_catalog_releases").fetchone()[0],
    }
    return {"schema_versions": versions, "row_counts": counts}


def simulate_stale_collector_and_restore_tabletop(
    tmp_dir: Path,
    *,
    staleness_seconds: int = 5400,
    tamper_backup: bool = False,
    omit_human_auth: bool = False,
    live_traffic_used: bool = False,
) -> dict[str, Any]:
    """Execute a 100% offline synthetic stale-collector & backup-restore tabletop drill.

    Demonstrates:
    1. Baseline disposable SQLite staging DB across the 3 schemas and verified backup snapshot.
    2. Synthetic stale collector breach (> 3600s) + corrupted partial migration/write in staging.
    3. Fail-closed containment, custody preservation, human authorization gate, and backup checksum gate.
    4. Verified restore into isolated DB and reconciliation of counters, versions, lineage,
       unverified_fields, and compute_opt_in == 0 without live traffic.
    """
    if live_traffic_used:
        return _fail_result(
            decision="block_out_of_scope",
            rule="scope_guard",
            disposition_class="not_supported",
            violations=["live_traffic_forbidden"],
        )

    tmp_dir.mkdir(parents=True, exist_ok=True)
    primary_db = tmp_dir / "staging_primary.sqlite"
    backup_db = tmp_dir / "staging_backup.sqlite"
    restored_db = tmp_dir / "staging_restored.sqlite"
    for p in (primary_db, backup_db, restored_db):
        if p.exists():
            p.unlink()

    # Step 1: Seed baseline and capture verified disposable backup.
    conn = sqlite3.connect(primary_db)
    try:
        _seed_synthetic_staging_db(conn)
        baseline = _snapshot_counts_and_versions(conn)
    finally:
        conn.close()

    backup_bytes = primary_db.read_bytes()
    backup_db.write_bytes(backup_bytes)
    expected_backup_digest = sha256_of_bytes(backup_bytes)

    # Step 2: Simulate stale collector + failed release write mutating staging primary.
    is_stale = staleness_seconds > STALE_COLLECTOR_THRESHOLD_SECONDS
    conn = sqlite3.connect(primary_db)
    try:
        conn.execute(
            "UPDATE user_data_schema_state SET schema_version = '2.0.0-broken' WHERE schema_name = 'user_data'"
        )
        conn.execute("DELETE FROM user_data_observations")
        conn.commit()
        degraded = _snapshot_counts_and_versions(conn)
    finally:
        conn.close()

    if tamper_backup:
        backup_db.write_bytes(backup_db.read_bytes() + b"\x00tamper")

    actual_backup_digest = sha256_of_path(backup_db)
    backup_matches = actual_backup_digest == expected_backup_digest

    # Step 3: Build scenario for deterministic evaluator.
    scenario: dict[str, Any] = {
        "environment": "staging_disposable",
        "live_traffic_used": False,
        "targets_live_user_or_device": False,
        "input_digests_verified": True,
        "incident_class": "release_regression",
        "severity": "sev1_critical" if is_stale else "sev2_high",
        "detected_at": "2026-12-06T21:00:00Z",
        "target_collection": "user_data",
        "catalog_schemas_unaffected": True,
        "lineage_preserved": True,
        "unverified_fields_explicit": True,
        "passive_discovery_only": True,
        "compute_opt_in": False,
        "unredacted_secrets_or_serials_present": False,
        "recovery_action": "restore_verified_snapshot",
        "destructive_or_restore_required": True,
        "backup_verified": True,
        "backup_digest": expected_backup_digest,
        "backup_digest_matches": backup_matches,
        "recovery_point_verified": True,
        "reconciliation_passed": False,
        "lifecycle_gates": {
            "containment": {
                "owner": "COLLECTOR_RUNTIME_ENGINEER",
                "timestamp": "2026-12-06T21:05:00Z",
                "action": "halt_stale_collector_ingest_and_pause_compute",
            },
            "human_authorization": {
                "owner": "PLATFORM_OPERATOR",
                "timestamp": "2026-12-06T21:10:00Z",
                "approved": not omit_human_auth,
                "approver_role": "PLATFORM_OPERATOR",
                "operator_role": "RELEASE_MANAGER",
            },
            "evidence_custody": {
                "owner": "EVIDENCE_CUSTODIAN",
                "timestamp": "2026-12-06T21:07:00Z",
                "collection": "user_data",
                "artifact_digest": expected_backup_digest,
            },
            "communications_decision": {
                "owner": "RELEASE_MANAGER",
                "timestamp": "2026-12-06T21:12:00Z",
                "channel": "operator_approval_queue",
                "redacted_only": True,
                "contains_sensitive_identifiers": False,
                "disclosure_approved": False,
            },
            "recovery_validation": {
                "owner": "BACKUP_AND_RECOVERY_OWNER",
                "timestamp": "2026-12-06T21:20:00Z",
                "action": "reconcile_post_restore_counts_and_lineage",
            },
        },
        "stop_criteria": {
            "no_live_traffic": True,
            "stale_collector_fenced": is_stale,
            "compute_participation_paused": True,
            "backup_digest_verified": backup_matches,
            "post_restore_reconciled": False,
            "zero_unredacted_secrets": True,
        },
    }

    # Pre-restore gate check: blocks before writing restored_db if auth or backup fails.
    if omit_human_auth or not backup_matches:
        blocked = evaluate_incident_tabletop(scenario)
        blocked["baseline"] = baseline
        blocked["degraded"] = degraded
        blocked["restored_db_created"] = False
        return blocked

    # Step 4: Restore verified backup into isolated target and reconcile invariants.
    restored_db.write_bytes(backup_db.read_bytes())
    rconn = sqlite3.connect(restored_db)
    try:
        restored = _snapshot_counts_and_versions(rconn)
        row = rconn.execute(
            """
            SELECT source_id, source_record_id, catalog_id, match_confidence,
                   unverified_fields, compute_opt_in
            FROM user_data_observations
            """
        ).fetchone()
    finally:
        rconn.close()

    reconciled = (
        restored == baseline
        and row is not None
        and UUID_RE.fullmatch(row[0]) is not None
        and row[1] == "synthetic-boinc-stale-001"
        and row[2] is None
        and row[3] is None
        and json.loads(row[4]) == ["board_stepping_unverified"]
        and row[5] == 0
    )
    scenario["reconciliation_passed"] = reconciled
    scenario["stop_criteria"]["post_restore_reconciled"] = reconciled

    outcome = evaluate_incident_tabletop(scenario)
    outcome["baseline"] = baseline
    outcome["degraded"] = degraded
    outcome["restored"] = restored
    outcome["restored_db_created"] = True
    outcome["staleness_seconds"] = staleness_seconds
    return outcome


def validate_incident_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Validate receipt integrity, pinned digests, lifecycle gates, and negative controls."""
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "violations": ["receipt_must_be_object"],
            "operational_approval_granted": False,
        }

    violations: list[str] = []

    if receipt.get("work_item") != "UAD-E20-WP14-T01":
        violations.append("invalid_work_item")
    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("invalid_owner")
    if not str(receipt.get("version", "")).strip():
        violations.append("missing_version")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        violations.append("non_disposable_environment")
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
        != "synthetic_incident_tabletop_verified_no_operational_approval"
    ):
        violations.append("unexpected_overall_decision")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        violations.append("invalid_source_commit_sha")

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

    boundary = receipt.get("collections_boundary") or {}
    if tuple(boundary.get("separated_schemas") or ()) != THREE_SCHEMAS:
        violations.append("invalid_separated_schemas")
    if boundary.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_must_stay_in_user_data")
    if boundary.get("preserve_source_payload_lineage") is not True:
        violations.append("must_preserve_source_payload_lineage")
    if boundary.get("explicit_unverified_fields") is not True:
        violations.append("must_keep_unverified_fields_explicit")
    if boundary.get("passive_discovery_only") is not True:
        violations.append("boundary_passive_discovery_only_must_be_true")
    if boundary.get("compute_opt_in_default") is not False:
        violations.append("compute_opt_in_default_must_be_false")

    severity_matrix = receipt.get("severity_and_roles") or {}
    for iclass in INCIDENT_CLASSES:
        if iclass not in severity_matrix:
            violations.append(f"missing_incident_class_matrix:{iclass}")

    checks = receipt.get("checks")
    non_covered = receipt.get("non_covered_cases") or {}
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
    else:
        seen_classes: set[str] = set()
        has_stale_collector_restore = False
        has_unknown_or_rejected = False
        for check in checks:
            cid = str(check.get("id", ""))
            kind = check.get("kind")
            exp_disp = check.get("expected_disposition")
            act_disp = check.get("actual_disposition")
            if exp_disp not in VALID_DISPOSITIONS or act_disp not in VALID_DISPOSITIONS:
                violations.append(f"UNKNOWN_DISPOSITION_REJECTED:{cid}")
                continue
            if exp_disp != act_disp:
                violations.append(f"disposition_mismatch:{cid}:{exp_disp}!={act_disp}")
            if check.get("operational_approval_granted") is not False:
                violations.append(f"check_grants_operational_approval:{cid}")

            if kind == "negative_control" and act_disp != "expected_fail_blocked":
                violations.append(f"failed_negative_control_blocks_receipt:{cid}")

            if kind in ("positive", "negative_control"):
                scenario = check.get("input_scenario")
                if not isinstance(scenario, dict):
                    violations.append(f"missing_input_scenario:{cid}")
                    continue
                evaluated = evaluate_incident_tabletop(scenario)
                if evaluated["decision"] != check.get("observed_decision"):
                    violations.append(f"observed_decision_mismatch:{cid}")
                if evaluated["decision"] != check.get("expected_decision"):
                    violations.append(f"expected_decision_mismatch:{cid}")
                if evaluated["disposition_class"] != act_disp:
                    violations.append(f"evaluated_disposition_mismatch:{cid}")

                if kind == "positive":
                    iclass = scenario.get("incident_class")
                    if isinstance(iclass, str):
                        seen_classes.add(iclass)
                    if (
                        iclass == "release_regression"
                        and scenario.get("recovery_action") == "restore_verified_snapshot"
                    ):
                        has_stale_collector_restore = True
                elif kind == "negative_control":
                    has_unknown_or_rejected = True

            elif kind in ("deferred", "out_of_scope"):
                if act_disp not in ("not_run", "not_supported"):
                    violations.append(f"invalid_non_covered_disposition:{cid}")
                if cid not in non_covered:
                    violations.append(f"undocumented_non_covered_case:{cid}")
            else:
                violations.append(f"unknown_check_kind:{cid}:{kind}")

        missing_classes = set(INCIDENT_CLASSES) - seen_classes
        if missing_classes:
            violations.append(
                f"missing_positive_incident_classes:{sorted(missing_classes)}"
            )
        if not has_stale_collector_restore:
            violations.append("missing_stale_collector_and_restore_tabletop")
        if not has_unknown_or_rejected:
            violations.append("missing_unknown_or_rejected_control")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
    }
