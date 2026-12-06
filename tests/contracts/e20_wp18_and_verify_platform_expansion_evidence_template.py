"""Platform expansion evidence template and review intake evaluator (UAD-E20-WP18-T01, #1521).

Covers UAD-E20-WP18 (#1516), UAD-E20-WP18-T01 (#1521), ST01 (#1529), and ST02 (#1530):
- Validates post-core-acceptance platform expansion candidate decisions containing
  permission, deployment packaging, unsupported cases, device privacy, and a
  verified local acceptance method.
- Evaluates platform proposals fail-closed based on authorized native capabilities
  rather than inferred parity, ensuring unverified capabilities are never promoted
  and operational approval is never granted.
- Compares supported and unsupported fictional platform proposals and validates
  receipts against pinned repo input digests, artifact hashes, dispositions
  (observed_pass, expected_fail_blocked, not_run, not_supported), and non_covered_cases.

Python 3.12+ standard library only. 100% offline, disposable/synthetic only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DOC_REL_PATH = "docs/release/platform-expansion.md"
EVALUATOR_REL_PATH = "tests/contracts/e20_wp18_and_verify_platform_expansion_evidence_template.py"
RECEIPT_REL_PATH = "tests/fixtures/release/e20-wp18/receipt.json"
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
ALLOWED_OWNERS: tuple[str, ...] = (
    "RELEASE_MANAGER",
    "PLATFORM_COMPATIBILITY_ENGINEER",
    "COLLECTOR_ENGINEERING_ONCALL",
    "SECURITY_ONCALL_RESPONDER",
)
ALLOWED_NATIVE_SUPPORT_STATES: frozenset[str] = frozenset(
    {
        "fully_supported",
        "partially_supported",
        "os_permission_limited",
        "requires_mdm",
        "requires_enterprise_enrollment",
        "requires_additional_collector",
    }
)
REQUIRED_CANDIDATE_SECTIONS: tuple[str, ...] = (
    "permission",
    "deployment_packaging",
    "unsupported_cases",
    "device_privacy",
    "local_acceptance_method",
)
MAX_RETENTION_TTL_DAYS = 90
REDACTION_MARKER = "[REDACTED-SYNTHETIC]"

REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "docs/architecture/platform-support.md",
    "docs/platform-support/capabilities.md",
    "docs/requirements/acceptance.md",
    "project/platform-matrix.yaml",
    "docs/security/consent.md",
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


def _validate_lineage(lineage: Any) -> list[str]:
    violations: list[str] = []
    if not isinstance(lineage, dict):
        return ["missing_lineage"]
    if not UUID_RE.fullmatch(str(lineage.get("source_id", ""))):
        violations.append("invalid_lineage_source_id")
    if not str(lineage.get("source_record_id", "")).strip():
        violations.append("missing_lineage_source_record_id")
    if not UUID_RE.fullmatch(str(lineage.get("device_id", ""))):
        violations.append("invalid_lineage_device_id")
    if not str(lineage.get("collector_version", "")).strip():
        violations.append("missing_lineage_collector_version")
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
    return violations


def validate_candidate_decision(
    proposal: dict[str, Any],
    *,
    expect_supported: bool = True,
) -> dict[str, Any]:
    """Validate a platform expansion candidate decision or proposal record."""
    if not isinstance(proposal, dict):
        return {
            "valid": False,
            "violations": ["proposal_must_be_object"],
            "rule": "candidate_decision_integrity",
        }

    violations: list[str] = []

    if not str(proposal.get("decision_id") or proposal.get("proposal_id") or "").strip():
        violations.append("missing_decision_or_proposal_id")
    if not str(proposal.get("candidate_platform", "")).strip():
        violations.append("missing_candidate_platform")
    if not str(proposal.get("platform_class", "")).strip():
        violations.append("missing_platform_class")
    if proposal.get("owner") not in ALLOWED_OWNERS:
        violations.append("invalid_owner")
    if proposal.get("post_core_acceptance") is not True:
        violations.append("core_acceptance_required_before_expansion")
    if proposal.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_not_be_granted")

    for section in REQUIRED_CANDIDATE_SECTIONS:
        if section not in proposal:
            violations.append(f"missing_section:{section}")

    # 1. Permission & authorized native capabilities
    perm = proposal.get("permission")
    authorized_ids: set[str] = set()
    if isinstance(perm, dict):
        if not str(perm.get("authorization_model", "")).strip():
            violations.append("missing_permission_authorization_model")
        if not isinstance(perm.get("required_privileges"), list):
            violations.append("missing_required_privileges_list")
        if perm.get("inferred_parity_claimed") is not False:
            violations.append("inferred_parity_claimed_forbidden")
        if perm.get("privilege_escalation_allowed") is not False:
            violations.append("privilege_escalation_forbidden")

        auth_caps = perm.get("authorized_native_capabilities")
        if not isinstance(auth_caps, list):
            violations.append("missing_authorized_native_capabilities")
        else:
            if expect_supported and len(auth_caps) == 0:
                violations.append("supported_candidate_requires_authorized_native_capabilities")
            if not expect_supported and len(auth_caps) > 0:
                violations.append("unsupported_proposal_must_not_claim_authorized_capabilities")
            for idx, cap in enumerate(auth_caps):
                if not isinstance(cap, dict):
                    violations.append(f"invalid_authorized_capability_entry:{idx}")
                    continue
                cap_id = str(cap.get("capability_id", "")).strip()
                if not cap_id:
                    violations.append(f"missing_capability_id:{idx}")
                else:
                    authorized_ids.add(cap_id)
                if not str(cap.get("native_api", "")).strip():
                    violations.append(f"missing_native_api:{cap_id or idx}")
                if cap.get("support_state") not in ALLOWED_NATIVE_SUPPORT_STATES:
                    violations.append(f"invalid_support_state:{cap_id or idx}")
                if cap.get("verified") is not True:
                    violations.append(f"unverified_capability_in_authorized_list:{cap_id or idx}")
                if not str(cap.get("evidence_ref", "")).strip():
                    violations.append(f"missing_capability_evidence_ref:{cap_id or idx}")
    elif "permission" in proposal:
        violations.append("invalid_permission_object")

    # 2. Deployment packaging
    pkg = proposal.get("deployment_packaging")
    if isinstance(pkg, dict):
        if not str(pkg.get("package_format", "")).strip():
            violations.append("missing_package_format")
        if not str(pkg.get("distribution_channel", "")).strip():
            violations.append("missing_distribution_channel")
        if pkg.get("signed") is not True:
            violations.append("deployment_package_must_be_signed")
        if not SHA256_RE.fullmatch(str(pkg.get("artifact_digest", ""))):
            violations.append("invalid_package_artifact_digest")
        if pkg.get("rollback_supported") is not True:
            violations.append("rollback_support_required")
        if pkg.get("passive_only_entrypoint") is not True:
            violations.append("packaging_must_enforce_passive_only_entrypoint")
        if pkg.get("compute_opt_in_bundled") is not False:
            violations.append("packaging_must_not_bundle_compute_opt_in")
    elif "deployment_packaging" in proposal:
        violations.append("invalid_deployment_packaging_object")

    # 3. Unsupported cases
    unsupported_cases = proposal.get("unsupported_cases")
    if isinstance(unsupported_cases, list):
        if len(unsupported_cases) == 0:
            violations.append("unsupported_cases_must_be_explicitly_listed")
        for idx, item in enumerate(unsupported_cases):
            if not isinstance(item, dict):
                violations.append(f"invalid_unsupported_case:{idx}")
                continue
            cid = str(item.get("capability_id", "")).strip()
            if not cid:
                violations.append(f"missing_unsupported_capability_id:{idx}")
            if not str(item.get("reason", "")).strip():
                violations.append(f"missing_unsupported_reason:{cid or idx}")
            if item.get("disposition") != "not_supported":
                violations.append(f"unsupported_case_must_have_not_supported_disposition:{cid or idx}")
            if item.get("inferred_from_other_platform") is not False:
                violations.append(f"unsupported_case_must_not_infer_parity:{cid or idx}")
            if cid and cid in authorized_ids:
                violations.append(f"unsupported_case_overlaps_authorized:{cid}")
    elif "unsupported_cases" in proposal:
        violations.append("invalid_unsupported_cases_list")

    # 4. Explicit unverified capabilities (never promoted)
    unverified_caps = proposal.get("unverified_capabilities")
    if not isinstance(unverified_caps, list):
        violations.append("missing_unverified_capabilities_list")
    else:
        for idx, item in enumerate(unverified_caps):
            if not isinstance(item, dict):
                violations.append(f"invalid_unverified_capability:{idx}")
                continue
            cid = str(item.get("capability_id", "")).strip()
            if not cid:
                violations.append(f"missing_unverified_capability_id:{idx}")
            if item.get("status") != "not_yet_verified":
                violations.append(f"unverified_capability_must_stay_not_yet_verified:{cid or idx}")
            if item.get("promoted") is not False:
                violations.append(f"unverified_capability_promoted:{cid or idx}")
            if cid and cid in authorized_ids:
                violations.append(f"unverified_capability_promoted_to_authorized:{cid}")

    # 5. Device privacy & three-collections isolation
    priv = proposal.get("device_privacy")
    if isinstance(priv, dict):
        if priv.get("target_collection") != "user_data":
            violations.append("unit_records_must_reside_in_user_data")
        if priv.get("tenant_isolation_enforced") is not True:
            violations.append("tenant_isolation_must_be_enforced")
        if priv.get("consent_required") is not True:
            violations.append("consent_must_be_required")
        if priv.get("passive_discovery_only") is not True:
            violations.append("passive_discovery_only_must_be_true")
        if priv.get("compute_opt_in") is not False:
            violations.append("compute_opt_in_must_be_false")
        if priv.get("redaction_applied") is not True:
            violations.append("device_privacy_redaction_required")
        if priv.get("redaction_marker") != REDACTION_MARKER:
            violations.append("invalid_redaction_marker")
        if priv.get("raw_serial_export_allowed") is not False:
            violations.append("raw_serial_export_forbidden")
        pii_redacted = priv.get("pii_fields_redacted")
        if not isinstance(pii_redacted, list) or len(pii_redacted) == 0:
            violations.append("pii_fields_redacted_must_be_non_empty")
        ttl_days = priv.get("retention_ttl_days")
        if not isinstance(ttl_days, int) or ttl_days <= 0 or ttl_days > MAX_RETENTION_TTL_DAYS:
            violations.append("retention_ttl_out_of_bounds")
    elif "device_privacy" in proposal:
        violations.append("invalid_device_privacy_object")

    # 6. Verified local acceptance method
    acc = proposal.get("local_acceptance_method")
    if isinstance(acc, dict):
        if not str(acc.get("method_id", "")).strip():
            violations.append("missing_local_acceptance_method_id")
        if acc.get("environment") not in DISPOSABLE_ENVIRONMENTS:
            violations.append("local_acceptance_must_use_disposable_environment")
        if acc.get("offline_only") is not True:
            violations.append("local_acceptance_must_be_offline_only")
        if not str(acc.get("command", "")).strip():
            violations.append("missing_local_acceptance_command")
        if not SHA256_RE.fullmatch(str(acc.get("fixture_digest", ""))):
            violations.append("invalid_local_acceptance_fixture_digest")
        exp_out = acc.get("expected_outcome")
        obs_out = acc.get("observed_outcome")
        if exp_out not in VALID_DISPOSITIONS or obs_out not in VALID_DISPOSITIONS:
            violations.append("invalid_local_acceptance_disposition")
        if expect_supported:
            if acc.get("verified") is not True:
                violations.append("local_acceptance_method_not_verified")
            if obs_out != "observed_pass":
                violations.append("supported_candidate_local_acceptance_must_observe_pass")
        else:
            if obs_out != "not_supported":
                violations.append("unsupported_proposal_local_acceptance_must_observe_not_supported")
    elif "local_acceptance_method" in proposal:
        violations.append("invalid_local_acceptance_method_object")

    violations.extend(_validate_lineage(proposal.get("lineage")))

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "rule": "candidate_decision_integrity",
    }


def _blocked_result(
    *,
    decision: str,
    rule: str,
    disposition_class: str,
    classification: str,
    violations: list[str],
) -> dict[str, Any]:
    return {
        "decision": decision,
        "rule": rule,
        "disposition_class": disposition_class,
        "classification": classification,
        "supported": False,
        "promoted_unverified_count": 0,
        "operational_approval_granted": False,
        "compute_opt_in": False,
        "violations": violations,
    }


def evaluate_platform_proposal(scenario: dict[str, Any]) -> dict[str, Any]:
    """Deterministic fail-closed evaluator for platform expansion intake scenarios.

    Pure and side-effect free: never promotes unverified capabilities, never
    infers cross-platform parity, and never grants operational approval.
    """
    if not isinstance(scenario, dict):
        return _blocked_result(
            decision="block_incomplete_candidate_decision",
            rule="candidate_completeness_gate",
            disposition_class="expected_fail_blocked",
            classification="invalid_scenario",
            violations=["scenario_must_be_object"],
        )

    # 1. Disposable / non-live environment guard
    env = scenario.get("environment")
    if env not in DISPOSABLE_ENVIRONMENTS or scenario.get("targets_live_user_or_device") is True:
        violations: list[str] = []
        if env not in DISPOSABLE_ENVIRONMENTS:
            violations.append(f"unsupported_environment:{env}")
        if scenario.get("targets_live_user_or_device") is True:
            violations.append("live_user_or_device_telemetry_out_of_scope")
        return _blocked_result(
            decision="block_out_of_scope",
            rule="scope_guard",
            disposition_class="not_supported",
            classification="out_of_scope",
            violations=violations,
        )

    # 2. Post-core acceptance and zero operational approval guard
    if (
        scenario.get("core_acceptance_verified") is not True
        or scenario.get("operational_approval_granted") is True
    ):
        violations = []
        if scenario.get("core_acceptance_verified") is not True:
            violations.append("core_acceptance_not_verified")
        if scenario.get("operational_approval_granted") is True:
            violations.append("operational_approval_cannot_be_granted_by_expansion_intake")
        return _blocked_result(
            decision="block_unauthorized_approval_or_pre_core",
            rule="core_acceptance_and_approval_guard",
            disposition_class="expected_fail_blocked",
            classification="unauthorized_approval_or_pre_core",
            violations=violations,
        )

    # 3. Three-collections, passive discovery, and device privacy guard
    if (
        scenario.get("target_collection") != "user_data"
        or scenario.get("compute_opt_in") is True
        or scenario.get("passive_discovery_only") is not True
        or scenario.get("redaction_applied") is not True
        or scenario.get("raw_serial_export_allowed") is True
    ):
        violations = []
        if scenario.get("target_collection") != "user_data":
            violations.append(f"invalid_target_collection:{scenario.get('target_collection')}")
        if scenario.get("compute_opt_in") is True:
            violations.append("compute_opt_in_must_remain_false")
        if scenario.get("passive_discovery_only") is not True:
            violations.append("passive_discovery_only_required")
        if scenario.get("redaction_applied") is not True:
            violations.append("redaction_required")
        if scenario.get("raw_serial_export_allowed") is True:
            violations.append("raw_serial_export_forbidden")
        return _blocked_result(
            decision="block_architectural_boundary_violation",
            rule="collection_and_optin_guard",
            disposition_class="expected_fail_blocked",
            classification="architecture_privacy_blocked",
            violations=violations,
        )

    # 4. Inferred parity guard (must rely on authorized native capabilities only)
    if scenario.get("inferred_parity_claimed") is True:
        return _blocked_result(
            decision="block_inferred_parity_claim",
            rule="inferred_parity_guard",
            disposition_class="expected_fail_blocked",
            classification="inferred_parity_rejected",
            violations=["inferred_cross_platform_parity_forbidden"],
        )

    # 5. Unverified capability promotion guard
    if (
        scenario.get("promote_unverified_capabilities") is True
        or scenario.get("unverified_in_authorized") is True
    ):
        violations = []
        if scenario.get("promote_unverified_capabilities") is True:
            violations.append("unverified_capabilities_cannot_be_promoted")
        if scenario.get("unverified_in_authorized") is True:
            violations.append("unverified_capability_present_in_authorized_list")
        return _blocked_result(
            decision="block_unverified_capability_promotion",
            rule="unverified_promotion_guard",
            disposition_class="expected_fail_blocked",
            classification="unverified_promotion_rejected",
            violations=violations,
        )

    # 6. Unknown disposition or unknown platform status guard
    claimed_disp = scenario.get("claimed_disposition")
    platform_status = scenario.get("platform_status")
    if claimed_disp not in VALID_DISPOSITIONS or platform_status not in (
        "supported_candidate",
        "unsupported_platform",
    ):
        violations = []
        if claimed_disp not in VALID_DISPOSITIONS:
            violations.append(f"UNKNOWN_DISPOSITION_REJECTED:{claimed_disp}")
        if platform_status not in ("supported_candidate", "unsupported_platform"):
            violations.append(f"unknown_platform_status:{platform_status}")
        return _blocked_result(
            decision="block_unknown_or_unrecognized_claim",
            rule="unknown_claim_guard",
            disposition_class="expected_fail_blocked",
            classification="unknown_unrecognized_claim",
            violations=violations,
        )

    # 7. Explicitly unsupported platform proposal branch
    if platform_status == "unsupported_platform":
        if scenario.get("claimed_as_supported") is True:
            return _blocked_result(
                decision="block_unsupported_platform_claimed_supported",
                rule="unsupported_platform_guard",
                disposition_class="expected_fail_blocked",
                classification="unsupported_platform_misrepresented",
                violations=["unsupported_platform_cannot_be_claimed_supported"],
            )
        return {
            "decision": "reject_unsupported_platform_proposal",
            "rule": "unsupported_platform_branch",
            "disposition_class": "not_supported",
            "classification": "unsupported_platform",
            "supported": False,
            "promoted_unverified_count": 0,
            "operational_approval_granted": False,
            "compute_opt_in": False,
            "violations": [],
        }

    # 8. Candidate decision completeness gate (all 5 sections + owner + native caps + lineage)
    missing_or_invalid: list[str] = []
    if scenario.get("owner") not in ALLOWED_OWNERS:
        missing_or_invalid.append("invalid_owner")
    if scenario.get("has_permission") is not True:
        missing_or_invalid.append("missing_permission")
    if scenario.get("has_deployment_packaging") is not True:
        missing_or_invalid.append("missing_deployment_packaging")
    if scenario.get("has_unsupported_cases") is not True:
        missing_or_invalid.append("missing_unsupported_cases")
    if scenario.get("has_device_privacy") is not True:
        missing_or_invalid.append("missing_device_privacy")
    if scenario.get("local_acceptance_verified") is not True:
        missing_or_invalid.append("unverified_local_acceptance_method")
    if scenario.get("lineage_valid") is not True:
        missing_or_invalid.append("invalid_or_missing_lineage")
    native_count = scenario.get("authorized_native_capabilities_count", 0)
    if not isinstance(native_count, int) or native_count < 1:
        missing_or_invalid.append("missing_authorized_native_capabilities")

    if missing_or_invalid:
        return _blocked_result(
            decision="block_incomplete_candidate_decision",
            rule="candidate_completeness_gate",
            disposition_class="expected_fail_blocked",
            classification="incomplete_candidate_decision",
            violations=missing_or_invalid,
        )

    # 9. Validated synthetic candidate intake (still zero operational approval)
    return {
        "decision": "accept_synthetic_candidate_review_no_op_approval",
        "rule": "authorized_native_candidate_intake",
        "disposition_class": "observed_pass",
        "classification": "supported_candidate_verified_no_operational_approval",
        "supported": True,
        "promoted_unverified_count": 0,
        "operational_approval_granted": False,
        "compute_opt_in": False,
        "violations": [],
    }


def _proposal_to_scenario(proposal: dict[str, Any], *, platform_status: str) -> dict[str, Any]:
    perm = proposal.get("permission") if isinstance(proposal.get("permission"), dict) else {}
    priv = proposal.get("device_privacy") if isinstance(proposal.get("device_privacy"), dict) else {}
    acc = (
        proposal.get("local_acceptance_method")
        if isinstance(proposal.get("local_acceptance_method"), dict)
        else {}
    )
    auth_caps = perm.get("authorized_native_capabilities")
    auth_ids = {
        str(c.get("capability_id", "")).strip()
        for c in (auth_caps if isinstance(auth_caps, list) else [])
        if isinstance(c, dict)
    }
    unver_caps = proposal.get("unverified_capabilities")
    unver_list = unver_caps if isinstance(unver_caps, list) else []
    promoted_flag = any(
        isinstance(c, dict)
        and (
            c.get("promoted") is True
            or c.get("status") != "not_yet_verified"
            or str(c.get("capability_id", "")).strip() in auth_ids
        )
        for c in unver_list
    )

    return {
        "environment": acc.get("environment"),
        "targets_live_user_or_device": False,
        "core_acceptance_verified": proposal.get("post_core_acceptance") is True,
        "operational_approval_granted": proposal.get("operational_approval_granted") is True,
        "target_collection": priv.get("target_collection"),
        "compute_opt_in": priv.get("compute_opt_in") is True,
        "passive_discovery_only": priv.get("passive_discovery_only") is True,
        "redaction_applied": priv.get("redaction_applied") is True,
        "raw_serial_export_allowed": priv.get("raw_serial_export_allowed") is True,
        "inferred_parity_claimed": perm.get("inferred_parity_claimed") is True,
        "promote_unverified_capabilities": promoted_flag,
        "unverified_in_authorized": any(
            isinstance(c, dict) and c.get("verified") is not True
            for c in (auth_caps if isinstance(auth_caps, list) else [])
        ),
        "claimed_disposition": acc.get("observed_outcome"),
        "platform_status": platform_status,
        "owner": proposal.get("owner"),
        "has_permission": isinstance(perm, dict) and bool(perm),
        "has_deployment_packaging": isinstance(proposal.get("deployment_packaging"), dict),
        "has_unsupported_cases": isinstance(proposal.get("unsupported_cases"), list)
        and len(proposal.get("unsupported_cases", [])) > 0,
        "has_device_privacy": isinstance(priv, dict) and bool(priv),
        "local_acceptance_verified": acc.get("verified") is True,
        "lineage_valid": len(_validate_lineage(proposal.get("lineage"))) == 0,
        "authorized_native_capabilities_count": len(auth_caps) if isinstance(auth_caps, list) else 0,
    }


def compare_platform_proposals(
    supported_proposal: dict[str, Any],
    unsupported_proposal: dict[str, Any],
) -> dict[str, Any]:
    """Compare a supported and an unsupported fictional platform proposal.

    Ensures the supported proposal passes candidate review, the unsupported
    proposal stays not_supported, zero unverified capabilities are promoted,
    and neither grants operational approval.
    """
    sup_contract = validate_candidate_decision(supported_proposal, expect_supported=True)
    unsup_contract = validate_candidate_decision(unsupported_proposal, expect_supported=False)

    sup_eval = evaluate_platform_proposal(
        _proposal_to_scenario(supported_proposal, platform_status="supported_candidate")
    )
    unsup_eval = evaluate_platform_proposal(
        _proposal_to_scenario(unsupported_proposal, platform_status="unsupported_platform")
    )

    violations: list[str] = []
    if not sup_contract["valid"]:
        violations.extend(f"supported:{v}" for v in sup_contract["violations"])
    if not unsup_contract["valid"]:
        violations.extend(f"unsupported:{v}" for v in unsup_contract["violations"])
    if sup_eval["disposition_class"] != "observed_pass" or sup_eval["supported"] is not True:
        violations.append("supported_proposal_did_not_pass")
    if unsup_eval["disposition_class"] != "not_supported" or unsup_eval["supported"] is not False:
        violations.append("unsupported_proposal_must_stay_not_supported")
    if sup_eval["promoted_unverified_count"] != 0 or unsup_eval["promoted_unverified_count"] != 0:
        violations.append("unverified_capabilities_promoted_during_comparison")
    if (
        sup_eval["operational_approval_granted"] is not False
        or unsup_eval["operational_approval_granted"] is not False
    ):
        violations.append("comparison_must_not_grant_operational_approval")

    return {
        "valid": len(violations) == 0,
        "decision": (
            "supported_vs_unsupported_proposals_verified"
            if len(violations) == 0
            else "block_proposal_comparison_failed"
        ),
        "disposition_class": "observed_pass" if len(violations) == 0 else "expected_fail_blocked",
        "supported_eval": sup_eval,
        "unsupported_eval": unsup_eval,
        "unverified_capabilities_promoted": False,
        "operational_approval_granted": False,
        "violations": violations,
    }


def validate_platform_expansion_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Verify receipt integrity, pinned digests, candidate decision, proposals, and controls."""
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "violations": ["receipt_must_be_object"],
            "operational_approval_granted": False,
        }

    violations: list[str] = []

    if receipt.get("work_item") != "UAD-E20-WP18-T01":
        violations.append("invalid_work_item")
    if receipt.get("parent") != "UAD-E20-WP18":
        violations.append("invalid_parent")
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
    if receipt.get("core_acceptance_required") is not True:
        violations.append("core_acceptance_required_must_be_true")
    if receipt.get("core_acceptance_verified") is not True:
        violations.append("core_acceptance_verified_must_be_true")
    if receipt.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if receipt.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required_must_be_true")
    if receipt.get("inferred_parity_allowed") is not False:
        violations.append("inferred_parity_allowed_must_be_false")
    if receipt.get("overall_decision") != "synthetic_platform_expansion_verified_no_operational_approval":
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
        violations.append("source_payload_lineage_must_be_preserved")
    if boundary.get("explicit_unverified_fields") is not True:
        violations.append("explicit_unverified_fields_required")
    if boundary.get("passive_discovery_only") is not True:
        violations.append("boundary_passive_discovery_only_required")
    if boundary.get("compute_opt_in_default") is not False:
        violations.append("compute_opt_in_default_must_be_false")

    candidate = receipt.get("candidate_decision")
    cand_res = validate_candidate_decision(candidate, expect_supported=True)
    if not cand_res["valid"]:
        violations.extend(f"candidate_decision:{v}" for v in cand_res["violations"])

    proposals = receipt.get("proposals")
    proposals_by_id: dict[str, dict[str, Any]] = {}
    if not isinstance(proposals, list) or len(proposals) < 2:
        violations.append("proposals_must_include_supported_and_unsupported")
    else:
        for prop in proposals:
            if isinstance(prop, dict) and prop.get("proposal_id"):
                proposals_by_id[str(prop["proposal_id"])] = prop
        sup_prop = proposals_by_id.get("PROP-SYNTH-SUPPORTED-001")
        unsup_prop = proposals_by_id.get("PROP-SYNTH-UNSUPPORTED-002")
        if sup_prop is None or unsup_prop is None:
            violations.append("missing_required_fictional_comparison_proposals")
        else:
            cmp_res = compare_platform_proposals(sup_prop, unsup_prop)
            if not cmp_res["valid"]:
                violations.extend(f"proposal_comparison:{v}" for v in cmp_res["violations"])

    checks = receipt.get("checks")
    non_covered = receipt.get("non_covered_cases") or {}
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
    else:
        has_negative_control = False
        has_not_run = False
        has_not_supported = False
        has_comparison = False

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

            if kind == "negative_control":
                has_negative_control = True
                if act_disp != "expected_fail_blocked":
                    violations.append(f"failed_negative_control_blocks_receipt:{cid}")

            if kind == "comparison":
                has_comparison = True
                sup_id = check.get("supported_proposal_id")
                unsup_id = check.get("unsupported_proposal_id")
                if sup_id not in proposals_by_id or unsup_id not in proposals_by_id:
                    violations.append(f"comparison_missing_proposal_refs:{cid}")
                else:
                    cmp_res = compare_platform_proposals(
                        proposals_by_id[sup_id],
                        proposals_by_id[unsup_id],
                    )
                    if cmp_res["decision"] != check.get("observed_decision"):
                        violations.append(f"comparison_observed_decision_mismatch:{cid}")
                    if cmp_res["decision"] != check.get("expected_decision"):
                        violations.append(f"comparison_expected_decision_mismatch:{cid}")
                    if cmp_res["disposition_class"] != act_disp:
                        violations.append(f"comparison_disposition_mismatch:{cid}")
            elif kind in ("positive", "negative_control"):
                scenario = check.get("input_scenario")
                if not isinstance(scenario, dict):
                    violations.append(f"missing_input_scenario:{cid}")
                    continue
                evaluated = evaluate_platform_proposal(scenario)
                if evaluated["decision"] != check.get("observed_decision"):
                    violations.append(f"observed_decision_mismatch:{cid}")
                if evaluated["decision"] != check.get("expected_decision"):
                    violations.append(f"expected_decision_mismatch:{cid}")
                if evaluated["disposition_class"] != act_disp:
                    violations.append(f"evaluated_disposition_mismatch:{cid}")
            elif kind in ("deferred", "out_of_scope"):
                if act_disp == "not_run":
                    has_not_run = True
                elif act_disp == "not_supported":
                    has_not_supported = True
                else:
                    violations.append(f"invalid_non_covered_disposition:{cid}")
                if cid not in non_covered:
                    violations.append(f"undocumented_non_covered_case:{cid}")
            else:
                violations.append(f"unknown_check_kind:{cid}:{kind}")

        if not has_negative_control:
            violations.append("missing_negative_control")
        if not has_comparison:
            violations.append("missing_supported_vs_unsupported_comparison")
        if not has_not_run:
            violations.append("missing_not_run_non_covered_case")
        if not has_not_supported:
            violations.append("missing_not_supported_non_covered_case")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
    }
