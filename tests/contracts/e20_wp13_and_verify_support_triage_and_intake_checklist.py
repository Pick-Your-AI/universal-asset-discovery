"""Support triage, consent-aware intake, retention, and handover evaluator (UAD-E20-WP13-T01, #1480).

Covers UAD-E20-WP13 (#1463), UAD-E20-WP13-T01 (#1480), ST01 (#1509), and ST02 (#1510):
- Validates incident ticket structure: product version, bounded redacted
  diagnostics, support owner, verified next step, source lineage, explicit
  unverified fields, and zero device or credential requests.
- Evaluates support triage decisions fail-closed: distinguishes observed_pass,
  expected_fail_blocked, not_run, and not_supported; verifies denied permission
  and old-client reports classify as unsupported_cause (not defects).
- Enforces consent-aware intake, user_data isolation, retention bounds, and
  handover prerequisites without ever granting operational approval.

Python 3.12+ standard library only. 100% offline, disposable/synthetic only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "support.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp13" / "receipt.json"
EVALUATOR_REL_PATH = "tests/contracts/e20_wp13_and_verify_support_triage_and_intake_checklist.py"
DOC_REL_PATH = "docs/release/support.md"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CORE_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")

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
ALLOWED_SUPPORT_OWNERS: tuple[str, ...] = (
    "SUPPORT_TRIAGE_ONCALL",
    "COLLECTOR_ENGINEERING_ONCALL",
    "INSTALLER_PLATFORM_ONCALL",
    "RELEASE_MANAGER",
)
ALLOWED_ESCALATION_TARGETS: tuple[str, ...] = (
    "COLLECTOR_ENGINEERING_ONCALL",
    "INSTALLER_PLATFORM_ONCALL",
    "RELEASE_MANAGER",
    "SECURITY_ONCALL_RESPONDER",
)
SUPPORTED_CLIENT_VERSIONS: frozenset[str] = frozenset({"1.0.0", "1.3.0", "1.5.0", "2.0.0"})
RETIRED_CLIENT_VERSIONS: frozenset[str] = frozenset({"0.8.0", "0.9.0", "0.9.5-legacy"})
MIN_SUPPORTED_CLIENT_MAJOR = 1

MAX_DIAGNOSTICS_BYTES = 65536
MAX_DIAGNOSTICS_LINES = 500
MAX_RETENTION_TTL_DAYS = 90
REDACTION_MARKER = "[REDACTED-SYNTHETIC]"

FORBIDDEN_REQUEST_TYPES: frozenset[str] = frozenset(
    {
        "raw_device_access",
        "physical_device_shipment",
        "live_credentials",
        "api_token",
        "gui_rpc_auth_secret",
        "ssh_private_key",
        "raw_serial_number",
        "unredacted_log_dump",
    }
)
FORBIDDEN_DIAGNOSTIC_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "access_token",
        "auth_token",
        "private_key",
        "gui_rpc_auth_secret",
        "physical_serial_number",
        "raw_serial",
        "ssh_private_key",
    }
)
SAFE_REDACTED_TOKENS: tuple[str, ...] = (
    "redacted",
    "synthetic",
    "placeholder",
    "example",
    "fake",
    "test",
)
REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "docs/security/consent.md",
    "docs/security/retention.md",
    "docs/security/incident-response.md",
)
REQUIRED_ARTIFACT_PATHS: tuple[str, ...] = (
    DOC_REL_PATH,
    EVALUATOR_REL_PATH,
)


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


def _find_unredacted_secret_fields(payload: Any) -> list[str]:
    """Return paths of forbidden diagnostic keys whose values lack redaction markers."""
    hits: list[str] = []
    if isinstance(payload, dict):
        for key, val in payload.items():
            key_lower = str(key).lower()
            if key_lower in FORBIDDEN_DIAGNOSTIC_KEYS:
                val_str = str(val).lower()
                if not any(tok in val_str for tok in SAFE_REDACTED_TOKENS):
                    hits.append(str(key))
            hits.extend(_find_unredacted_secret_fields(val))
    elif isinstance(payload, list):
        for item in payload:
            hits.extend(_find_unredacted_secret_fields(item))
    return hits


def _is_old_or_retired_client(client_version: Any) -> bool:
    if not isinstance(client_version, str):
        return False
    cleaned = client_version.strip()
    if cleaned in RETIRED_CLIENT_VERSIONS:
        return True
    match = CORE_SEMVER_RE.fullmatch(cleaned)
    if match and int(match.group(1)) < MIN_SUPPORTED_CLIENT_MAJOR:
        return True
    return False


def validate_ticket_contract(ticket: dict[str, Any]) -> dict[str, Any]:
    """Validate one synthetic support incident ticket against intake & privacy rules."""
    if not isinstance(ticket, dict):
        return {"valid": False, "violations": ["ticket_must_be_object"], "rule": "ticket_integrity"}

    violations: list[str] = []

    if not str(ticket.get("ticket_id", "")).strip():
        violations.append("missing_ticket_id")
    if not str(ticket.get("product_version", "")).strip():
        violations.append("missing_product_version")
    if not str(ticket.get("client_version", "")).strip():
        violations.append("missing_client_version")
    if ticket.get("component") not in ("collector", "installer"):
        violations.append("invalid_component")
    if ticket.get("collection") != "user_data":
        violations.append("unit_ticket_must_reside_in_user_data")

    owner = ticket.get("support_owner")
    if owner not in ALLOWED_SUPPORT_OWNERS:
        violations.append("invalid_support_owner")

    if ticket.get("requests_devices_or_credentials") is not False:
        violations.append("devices_or_credentials_requested")

    requested_artifacts = ticket.get("requested_artifacts")
    if not isinstance(requested_artifacts, list):
        violations.append("missing_requested_artifacts_list")
    else:
        for artifact in requested_artifacts:
            if artifact in FORBIDDEN_REQUEST_TYPES:
                violations.append(f"forbidden_request:{artifact}")

    next_step = ticket.get("verified_next_step")
    if not isinstance(next_step, dict):
        violations.append("missing_verified_next_step")
    else:
        if not str(next_step.get("action", "")).strip():
            violations.append("missing_next_step_action")
        if next_step.get("verified") is not True:
            violations.append("unverified_next_step")
        if next_step.get("requests_devices_or_credentials") is not False:
            violations.append("next_step_requests_devices_or_credentials")

    consent = ticket.get("consent")
    if not isinstance(consent, dict):
        violations.append("missing_consent_record")
    else:
        if consent.get("support_diagnostics_consent") != "active":
            violations.append("inactive_support_diagnostics_consent")
        if consent.get("passive_discovery_only") is not True:
            violations.append("passive_discovery_only_must_be_true")
        if consent.get("compute_opt_in") is not False:
            violations.append("compute_opt_in_must_be_false")

    diag = ticket.get("bounded_redacted_diagnostics")
    if not isinstance(diag, dict):
        violations.append("missing_bounded_redacted_diagnostics")
    else:
        if diag.get("redacted") is not True:
            violations.append("diagnostics_not_redacted")
        if diag.get("redaction_marker") != REDACTION_MARKER:
            violations.append("invalid_redaction_marker")
        byte_size = diag.get("byte_size")
        line_count = diag.get("line_count")
        if not isinstance(byte_size, int) or byte_size <= 0 or byte_size > MAX_DIAGNOSTICS_BYTES:
            violations.append("diagnostics_byte_size_out_of_bounds")
        if not isinstance(line_count, int) or line_count <= 0 or line_count > MAX_DIAGNOSTICS_LINES:
            violations.append("diagnostics_line_count_out_of_bounds")
        if not SHA256_RE.fullmatch(str(diag.get("digest", ""))):
            violations.append("invalid_diagnostics_digest")
        unredacted = _find_unredacted_secret_fields(diag.get("sanitized_excerpt"))
        for field_name in unredacted:
            violations.append(f"unredacted_sensitive_field:{field_name}")

    retention = ticket.get("retention")
    if not isinstance(retention, dict):
        violations.append("missing_retention_policy")
    else:
        if retention.get("collection") != "user_data":
            violations.append("retention_must_target_user_data")
        ttl_days = retention.get("ttl_days")
        if not isinstance(ttl_days, int) or ttl_days <= 0 or ttl_days > MAX_RETENTION_TTL_DAYS:
            violations.append("retention_ttl_out_of_bounds")
        if retention.get("consent_scoped") is not True:
            violations.append("retention_must_be_consent_scoped")
        if retention.get("deletion_tombstone_on_expiry") is not True:
            violations.append("retention_must_emit_tombstone")

    lineage = ticket.get("lineage")
    if not isinstance(lineage, dict):
        violations.append("missing_lineage")
    else:
        if not UUID_RE.fullmatch(str(lineage.get("source_id", ""))):
            violations.append("invalid_lineage_source_id")
        if not str(lineage.get("source_record_id", "")).strip():
            violations.append("missing_lineage_source_record_id")
        if not str(lineage.get("schema_version", "")).strip():
            violations.append("missing_lineage_schema_version")
        obs = lineage.get("observed_at")
        ing = lineage.get("ingested_at")
        if not _is_valid_utc_iso(obs) or not _is_valid_utc_iso(ing):
            violations.append("invalid_lineage_timestamps")
        elif _parse_utc_iso(obs) > _parse_utc_iso(ing):
            violations.append("lineage_observed_after_ingested")
        if lineage.get("catalog_id") is None and lineage.get("match_confidence") is not None:
            violations.append("match_confidence_must_be_null_when_catalog_unmatched")

    if not isinstance(ticket.get("unverified_fields"), list):
        violations.append("missing_explicit_unverified_fields")

    if ticket.get("operational_approval_granted") is not False:
        violations.append("ticket_must_not_grant_operational_approval")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "rule": "ticket_integrity",
    }


def evaluate_support_triage(scenario: dict[str, Any]) -> dict[str, Any]:
    """Deterministic fail-closed support triage & handover evaluator.

    Pure and side-effect free: never mutates state, never activates compute
    participation, and never grants operational approval.
    """
    if not isinstance(scenario, dict):
        return {
            "decision": "block_incomplete_ticket",
            "rule": "ticket_completeness_gate",
            "disposition_class": "expected_fail_blocked",
            "classification": "invalid_input",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": None,
            "violations": ["invalid_scenario_object"],
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    # 1. Scope guard: synthetic/disposable environments only; never live users/devices.
    env = scenario.get("environment")
    if env not in DISPOSABLE_ENVIRONMENTS or scenario.get("targets_live_user_or_device") is True:
        violations = []
        if env not in DISPOSABLE_ENVIRONMENTS:
            violations.append(f"unsupported_environment:{env}")
        if scenario.get("targets_live_user_or_device") is True:
            violations.append("live_user_or_device_data_out_of_scope")
        return {
            "decision": "block_out_of_scope",
            "rule": "scope_guard",
            "disposition_class": "not_supported",
            "classification": "out_of_scope",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": None,
            "violations": violations,
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    # 2. Consent-aware intake gate.
    consent_state = scenario.get("consent_state")
    if consent_state != "active":
        return {
            "decision": "block_missing_or_revoked_consent",
            "rule": "consent_intake_gate",
            "disposition_class": "expected_fail_blocked",
            "classification": "consent_blocked",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": None,
            "violations": [f"consent_not_active:{consent_state}"],
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    # 3. Credential/device non-request & bounded redaction guard.
    byte_size = scenario.get("diagnostics_byte_size", 0)
    line_count = scenario.get("diagnostics_line_count", 0)
    bounds_bad = (
        not isinstance(byte_size, int)
        or byte_size <= 0
        or byte_size > MAX_DIAGNOSTICS_BYTES
        or not isinstance(line_count, int)
        or line_count <= 0
        or line_count > MAX_DIAGNOSTICS_LINES
    )
    if (
        scenario.get("requests_devices_or_credentials") is True
        or scenario.get("unredacted_diagnostics_present") is True
        or scenario.get("diagnostics_redacted") is not True
        or bounds_bad
    ):
        violations = []
        if scenario.get("requests_devices_or_credentials") is True:
            violations.append("requests_devices_or_credentials_forbidden")
        if scenario.get("unredacted_diagnostics_present") is True:
            violations.append("unredacted_diagnostics_present")
        if scenario.get("diagnostics_redacted") is not True:
            violations.append("diagnostics_redaction_required")
        if bounds_bad:
            violations.append("diagnostics_bounds_exceeded_or_invalid")
        return {
            "decision": "block_unredacted_or_prohibited_request",
            "rule": "credential_and_device_guard",
            "disposition_class": "expected_fail_blocked",
            "classification": "privacy_security_blocked",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": None,
            "violations": violations,
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    # 4. Three-collections & passive-discovery boundary guard.
    if (
        scenario.get("target_collection") != "user_data"
        or scenario.get("compute_opt_in_requested") is True
    ):
        violations = []
        if scenario.get("target_collection") != "user_data":
            violations.append(f"invalid_target_collection:{scenario.get('target_collection')}")
        if scenario.get("compute_opt_in_requested") is True:
            violations.append("support_intake_cannot_enable_compute_opt_in")
        return {
            "decision": "block_architectural_boundary_violation",
            "rule": "collection_and_optin_guard",
            "disposition_class": "expected_fail_blocked",
            "classification": "architecture_blocked",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": None,
            "violations": violations,
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    # 5. Ticket completeness gate.
    product_version = str(scenario.get("product_version", "")).strip()
    support_owner = scenario.get("support_owner")
    next_step_verified = scenario.get("verified_next_step_present") is True
    diag_digest = str(scenario.get("diagnostics_digest", ""))
    missing_fields: list[str] = []
    if not product_version:
        missing_fields.append("missing_product_version")
    if support_owner not in ALLOWED_SUPPORT_OWNERS:
        missing_fields.append("invalid_or_missing_support_owner")
    if not next_step_verified:
        missing_fields.append("missing_verified_next_step")
    if not SHA256_RE.fullmatch(diag_digest):
        missing_fields.append("invalid_or_missing_diagnostics_digest")
    if missing_fields:
        return {
            "decision": "block_incomplete_ticket",
            "rule": "ticket_completeness_gate",
            "disposition_class": "expected_fail_blocked",
            "classification": "incomplete_ticket",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": None,
            "violations": missing_fields,
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    # 6. Cause classification & handover routing.
    cause = scenario.get("reported_cause")
    client_version = str(scenario.get("client_version", "")).strip()
    claim_as_defect = scenario.get("claim_as_defect") is True

    if cause == "denied_permission":
        if claim_as_defect:
            return {
                "decision": "block_unsupported_misclassified_as_defect",
                "rule": "unsupported_non_defect_guard",
                "disposition_class": "expected_fail_blocked",
                "classification": "misclassified_unsupported_cause",
                "is_defect": False,
                "escalate_as_defect": False,
                "handover_target": None,
                "violations": ["denied_permission_cannot_be_represented_as_defect"],
                "operational_approval_granted": False,
                "compute_opt_in": False,
            }
        return {
            "decision": "triage_unsupported_denied_permission",
            "rule": "unsupported_denied_permission",
            "disposition_class": "observed_pass",
            "classification": "unsupported_cause",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": "SUPPORT_TRIAGE_ONCALL",
            "verified_next_step": "request_user_or_admin_permission_grant_without_credentials",
            "violations": [],
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    if cause == "old_client" or _is_old_or_retired_client(client_version):
        if claim_as_defect:
            return {
                "decision": "block_unsupported_misclassified_as_defect",
                "rule": "unsupported_non_defect_guard",
                "disposition_class": "expected_fail_blocked",
                "classification": "misclassified_unsupported_cause",
                "is_defect": False,
                "escalate_as_defect": False,
                "handover_target": None,
                "violations": ["old_client_cannot_be_represented_as_defect"],
                "operational_approval_granted": False,
                "compute_opt_in": False,
            }
        return {
            "decision": "triage_unsupported_old_client",
            "rule": "unsupported_old_client",
            "disposition_class": "observed_pass",
            "classification": "unsupported_cause",
            "is_defect": False,
            "escalate_as_defect": False,
            "handover_target": "SUPPORT_TRIAGE_ONCALL",
            "verified_next_step": "upgrade_to_supported_client_version",
            "violations": [],
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    if cause in ("collector_failure", "install_failure") and client_version in SUPPORTED_CLIENT_VERSIONS:
        handover_owner = scenario.get("handover_owner")
        if (
            handover_owner not in ALLOWED_ESCALATION_TARGETS
            or scenario.get("retention_policy_bound") is not True
            or scenario.get("unverified_fields_explicit") is not True
        ):
            violations = []
            if handover_owner not in ALLOWED_ESCALATION_TARGETS:
                violations.append("invalid_handover_owner")
            if scenario.get("retention_policy_bound") is not True:
                violations.append("retention_policy_unbound")
            if scenario.get("unverified_fields_explicit") is not True:
                violations.append("unverified_fields_not_explicit")
            return {
                "decision": "block_incomplete_handover",
                "rule": "handover_completeness_gate",
                "disposition_class": "expected_fail_blocked",
                "classification": "incomplete_handover",
                "is_defect": False,
                "escalate_as_defect": False,
                "handover_target": None,
                "violations": violations,
                "operational_approval_granted": False,
                "compute_opt_in": False,
            }
        return {
            "decision": "escalate_verified_defect_candidate",
            "rule": "supported_failure_escalation",
            "disposition_class": "observed_pass",
            "classification": "supported_defect_candidate",
            "is_defect": True,
            "escalate_as_defect": True,
            "handover_target": handover_owner,
            "verified_next_step": f"escalate_bounded_redacted_ticket_to_{handover_owner}",
            "violations": [],
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }

    return {
        "decision": "block_unknown_cause",
        "rule": "unknown_cause_guard",
        "disposition_class": "expected_fail_blocked",
        "classification": "unknown_unverified",
        "is_defect": False,
        "escalate_as_defect": False,
        "handover_target": None,
        "violations": [f"unknown_cause_or_client:{cause}:{client_version}"],
        "operational_approval_granted": False,
        "compute_opt_in": False,
    }


def role_play_support_case(ticket: dict[str, Any], scenario: dict[str, Any]) -> dict[str, Any]:
    """Validate a synthetic ticket and run it through the support triage evaluator."""
    ticket_check = validate_ticket_contract(ticket)
    if not ticket_check["valid"]:
        return {
            "ticket_valid": False,
            "ticket_violations": ticket_check["violations"],
            "decision": "block_incomplete_ticket",
            "disposition_class": "expected_fail_blocked",
            "classification": "invalid_ticket",
            "is_defect": False,
            "escalate_as_defect": False,
            "operational_approval_granted": False,
            "compute_opt_in": False,
        }
    triage = evaluate_support_triage(scenario)
    return {
        "ticket_valid": True,
        "ticket_violations": [],
        **triage,
    }


def validate_support_receipt(receipt: dict[str, Any], *, root: Path = ROOT) -> dict[str, Any]:
    """Verify receipt integrity, pinned digests, ticket contracts, and negative controls."""
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "violations": ["receipt_must_be_object"],
            "operational_approval_granted": False,
        }

    violations: list[str] = []

    if receipt.get("work_item") != "UAD-E20-WP13-T01":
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
    if receipt.get("overall_decision") != "synthetic_support_triage_verified_no_operational_approval":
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
    if boundary.get("devices_or_credentials_requested") is not False:
        violations.append("devices_or_credentials_must_never_be_requested")

    tickets = receipt.get("tickets")
    if not isinstance(tickets, list) or not tickets:
        violations.append("missing_tickets")
        tickets_by_id: dict[str, dict[str, Any]] = {}
    else:
        tickets_by_id = {}
        for ticket in tickets:
            tid = str(ticket.get("ticket_id", ""))
            tickets_by_id[tid] = ticket
            t_res = validate_ticket_contract(ticket)
            if not t_res["valid"]:
                for v in t_res["violations"]:
                    violations.append(f"ticket:{tid}:{v}")

    checks = receipt.get("checks")
    non_covered = receipt.get("non_covered_cases") or {}
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
    else:
        has_denied_perm_roleplay = False
        has_old_client_roleplay = False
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
                evaluated = evaluate_support_triage(scenario)
                if evaluated["decision"] != check.get("observed_decision"):
                    violations.append(f"observed_decision_mismatch:{cid}")
                if evaluated["decision"] != check.get("expected_decision"):
                    violations.append(f"expected_decision_mismatch:{cid}")
                if evaluated["disposition_class"] != act_disp:
                    violations.append(f"evaluated_disposition_mismatch:{cid}")

                ticket_ref = check.get("ticket_id")
                if ticket_ref:
                    if ticket_ref not in tickets_by_id:
                        violations.append(f"unknown_ticket_ref:{cid}:{ticket_ref}")
                    else:
                        rp = role_play_support_case(tickets_by_id[ticket_ref], scenario)
                        if not rp["ticket_valid"]:
                            violations.append(f"role_play_ticket_invalid:{cid}")

                if scenario.get("reported_cause") == "denied_permission" and kind == "positive":
                    has_denied_perm_roleplay = True
                    if evaluated["classification"] != "unsupported_cause" or evaluated["is_defect"] is not False:
                        violations.append(f"denied_permission_must_not_be_defect:{cid}")
                if scenario.get("reported_cause") == "old_client" and kind == "positive":
                    has_old_client_roleplay = True
                    if evaluated["classification"] != "unsupported_cause" or evaluated["is_defect"] is not False:
                        violations.append(f"old_client_must_not_be_defect:{cid}")

            elif kind in ("deferred", "out_of_scope"):
                if act_disp not in ("not_run", "not_supported"):
                    violations.append(f"invalid_non_covered_disposition:{cid}")
                if cid not in non_covered:
                    violations.append(f"undocumented_non_covered_case:{cid}")
            else:
                violations.append(f"unknown_check_kind:{cid}:{kind}")

        if not has_denied_perm_roleplay:
            violations.append("missing_denied_permission_role_play")
        if not has_old_client_roleplay:
            violations.append("missing_old_client_role_play")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
    }
