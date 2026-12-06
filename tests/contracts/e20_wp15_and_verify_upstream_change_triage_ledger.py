"""Upstream dependency monitoring & change triage ledger evaluator (UAD-E20-WP15-T01, #1518).

Covers UAD-E20-WP15 (#1513), UAD-E20-WP15-T01 (#1518), ST01 (#1523), and ST02 (#1524):
- Tracks supported dependency versions, advisories, licenses, and release-note
  decisions without automatic promotion or operational approval.
- Distinguishes `new_upstream_change` from `adopted_upgrade` with exact source,
  version, impact, original maintainer, lineage, and explicit unverified fields.
- Replays synthetic advisories with duplicate IDs, incompatible licenses, and
  no fixed release, verifying escalation without substituting guesses.
- Enforces three-collection isolation (`software_catalog` for catalog/upstream
  metadata; `user_data` reserved for unit-specific records), passive discovery
  vs. compute opt-in separation, and fail-closed disposition verification.

Python 3.12+ standard library only. 100% offline, disposable/synthetic only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DOC_REL_PATH = "docs/release/upstream-monitoring.md"
EVALUATOR_REL_PATH = "tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py"
RECEIPT_REL_PATH = "tests/fixtures/release/e20-wp15/receipt.json"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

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
LEDGER_STAGES: tuple[str, ...] = (
    "new_upstream_change",
    "adopted_upgrade",
)
ALLOWED_DECISION_OWNERS: tuple[str, ...] = (
    "RELEASE_MANAGER",
    "SECURITY_ONCALL_RESPONDER",
    "LICENSE_COMPLIANCE_OFFICER",
    "LEGAL_COUNSEL",
    "COLLECTOR_RUNTIME_ENGINEER",
)
ALLOWED_ESCALATION_TARGETS: tuple[str, ...] = (
    "RELEASE_MANAGER",
    "SECURITY_ONCALL_RESPONDER",
    "LICENSE_COMPLIANCE_OFFICER",
    "LEGAL_COUNSEL",
)
ALLOWED_BOUNDARIES: tuple[str, ...] = (
    "api_client_only",
    "linked_library",
    "bundled_distribution",
    "compute_worker_optional",
    "schema_contract_only",
)
ALLOWED_SEVERITIES: tuple[str, ...] = (
    "none",
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
)
ALLOWED_COMPATIBILITY_STATES: tuple[str, ...] = (
    "compatible",
    "incompatible",
    "unknown",
)
ALLOWED_RELEASE_NOTE_DECISIONS: tuple[str, ...] = (
    "hold_triage",
    "adopt_with_review",
    "escalate_duplicate_advisory_id",
    "escalate_incompatible_license",
    "escalate_no_fixed_release",
    "reject_invalid_or_unknown",
    "defer_monitor",
)
INCOMPATIBLE_EMBEDDED_LICENSES: frozenset[str] = frozenset(
    {
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "SSPL-1.0",
        "PROPRIETARY-INCOMPATIBLE-EXAMPLE",
    }
)
UNRESOLVED_TOKENS: frozenset[str] = frozenset(
    {
        "",
        "unknown",
        "?",
        "none",
        "null",
        "noassertion",
        "tbd",
        "n/a",
        "latest",
        "floating",
        "assumed-patched",
        "guessed",
    }
)
FORBIDDEN_UNIT_OR_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "physical_serial_number",
        "raw_serial",
        "installation_id",
        "raw_value",
        "password",
        "passwd",
        "secret",
        "api_key",
        "access_token",
        "auth_token",
        "private_key",
        "ssh_private_key",
        "gui_rpc_auth_secret",
    }
)
REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "third-party/notices/upstream-review.md",
    "docs/security/licenses.md",
    "docs/security/dependency-scanning.md",
    "docs/security/vulnerability-scanning.md",
    "docs/adrs/0003-open-decisions.md",
)
REQUIRED_ARTIFACT_PATHS: tuple[str, ...] = (
    DOC_REL_PATH,
    EVALUATOR_REL_PATH,
)


def sha256_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    return sha256_of_bytes(path.read_bytes())


def canonical_digest(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_of_bytes(encoded)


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


def _is_valid_semver(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if cleaned.lower() in UNRESOLVED_TOKENS:
        return False
    return SEMVER_RE.fullmatch(cleaned) is not None


def _is_unresolved_token(value: Any) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    return value.strip().lower() in UNRESOLVED_TOKENS


def _find_forbidden_keys(payload: Any, *, prefix: str = "") -> list[str]:
    """Return paths of any unit-specific or credential keys at any nesting depth."""
    hits: list[str] = []
    if isinstance(payload, dict):
        for key, val in payload.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in FORBIDDEN_UNIT_OR_SECRET_KEYS:
                hits.append(path)
            hits.extend(_find_forbidden_keys(val, prefix=path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hits.extend(_find_forbidden_keys(item, prefix=f"{prefix}[{idx}]"))
    return hits


def _validate_source_lineage(source: Any, violations: list[str], *, prefix: str = "source") -> None:
    if not isinstance(source, dict):
        violations.append(f"{prefix}_must_be_object")
        return
    for field in ("repository", "release_tag", "source_url", "source_record_id"):
        if not str(source.get(field, "")).strip():
            violations.append(f"{prefix}_missing_{field}")
    if not UUID_RE.fullmatch(str(source.get("source_id", ""))):
        violations.append(f"{prefix}_invalid_source_id")
    if not COMMIT_SHA_RE.fullmatch(str(source.get("pinned_revision", ""))):
        violations.append(f"{prefix}_invalid_pinned_revision")
    if not SHA256_RE.fullmatch(str(source.get("raw_payload_digest", ""))):
        violations.append(f"{prefix}_invalid_raw_payload_digest")
    obs = source.get("observed_at")
    ing = source.get("ingested_at")
    if not _is_valid_utc_iso(obs) or not _is_valid_utc_iso(ing):
        violations.append(f"{prefix}_invalid_timestamps")
    elif _parse_utc_iso(str(obs)) > _parse_utc_iso(str(ing)):
        violations.append(f"{prefix}_observed_after_ingested")


def validate_ledger_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Validate one upstream change triage ledger entry fail-closed."""
    if not isinstance(entry, dict):
        return {"valid": False, "violations": ["entry_must_be_object"]}

    violations: list[str] = []

    forbidden = _find_forbidden_keys(entry)
    for hit in forbidden:
        violations.append(f"collection_boundary_forbidden_field:{hit}")

    if not str(entry.get("entry_id", "")).strip():
        violations.append("missing_entry_id")
    if not str(entry.get("dependency_id", "")).strip():
        violations.append("missing_dependency_id")
    if not str(entry.get("upstream_name", "")).strip():
        violations.append("missing_upstream_name")
    if entry.get("collection") != "software_catalog":
        violations.append("ledger_must_reside_in_software_catalog")
    if entry.get("automatic_promotion") is not False:
        violations.append("automatic_promotion_must_be_false")
    if entry.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_be_false")
    if entry.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if entry.get("compute_opt_in") is not False:
        violations.append("compute_opt_in_must_be_false")

    stage = entry.get("ledger_stage")
    if stage not in LEDGER_STAGES:
        violations.append("invalid_ledger_stage")

    if not str(entry.get("original_maintainer", "")).strip():
        violations.append("missing_original_maintainer")

    _validate_source_lineage(entry.get("source"), violations)

    version_obj = entry.get("version")
    if not isinstance(version_obj, dict):
        violations.append("missing_version_object")
    else:
        if not _is_valid_semver(version_obj.get("supported_baseline")):
            violations.append("invalid_supported_baseline_version")
        if not _is_valid_semver(version_obj.get("candidate_version")):
            violations.append("invalid_candidate_version")
        adopted_ver = version_obj.get("adopted_version")
        if stage == "new_upstream_change" and adopted_ver is not None:
            violations.append("new_upstream_change_must_not_set_adopted_version")
        if stage == "adopted_upgrade":
            if not _is_valid_semver(adopted_ver):
                violations.append("adopted_upgrade_requires_valid_adopted_version")
            elif adopted_ver != version_obj.get("candidate_version"):
                violations.append("adopted_version_must_match_candidate_version")

    impact = entry.get("impact")
    if not isinstance(impact, dict):
        violations.append("missing_impact_object")
    else:
        if impact.get("severity") not in ALLOWED_SEVERITIES:
            violations.append("invalid_impact_severity")
        if impact.get("boundary") not in ALLOWED_BOUNDARIES:
            violations.append("invalid_impact_boundary")
        if not isinstance(impact.get("breaking_change"), bool):
            violations.append("invalid_breaking_change_flag")
        if not str(impact.get("summary", "")).strip():
            violations.append("missing_impact_summary")

    lic = entry.get("license")
    if not isinstance(lic, dict):
        violations.append("missing_license_object")
    else:
        if not str(lic.get("declared_spdx", "")).strip():
            violations.append("missing_declared_spdx")
        if lic.get("compatibility_status") not in ALLOWED_COMPATIBILITY_STATES:
            violations.append("invalid_license_compatibility_status")
        if not str(lic.get("license_text_ref", "")).strip():
            violations.append("missing_license_text_ref")

    decision_obj = entry.get("release_notes_decision")
    if not isinstance(decision_obj, dict):
        violations.append("missing_release_notes_decision")
    else:
        if decision_obj.get("decision") not in ALLOWED_RELEASE_NOTE_DECISIONS:
            violations.append("invalid_release_notes_decision")
        if not str(decision_obj.get("rationale", "")).strip():
            violations.append("missing_decision_rationale")
        if decision_obj.get("decided_by") not in ALLOWED_DECISION_OWNERS:
            violations.append("invalid_decision_owner")
        if not _is_valid_utc_iso(decision_obj.get("decided_at")):
            violations.append("invalid_decided_at")
        if decision_obj.get("automatic_promotion") is not False:
            violations.append("decision_automatic_promotion_must_be_false")

    unverified = entry.get("unverified_fields")
    if not isinstance(unverified, list):
        violations.append("unverified_fields_must_be_list")

    if stage == "adopted_upgrade":
        if isinstance(unverified, list) and len(unverified) > 0:
            violations.append("adopted_upgrade_cannot_have_unverified_fields")
        if isinstance(lic, dict) and lic.get("compatibility_status") != "compatible":
            violations.append("adopted_upgrade_requires_compatible_license")
        if isinstance(decision_obj, dict) and decision_obj.get("decision") != "adopt_with_review":
            violations.append("adopted_upgrade_requires_adopt_with_review_decision")
        review = entry.get("human_review")
        if not isinstance(review, dict) or review.get("approved") is not True:
            violations.append("adopted_upgrade_requires_human_review")
        elif review.get("reviewer_role") not in ALLOWED_DECISION_OWNERS:
            violations.append("invalid_human_reviewer_role")
        elif not _is_valid_utc_iso(review.get("reviewed_at")):
            violations.append("invalid_human_reviewed_at")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "ledger_stage": stage,
    }


def _classify_license(advisory_or_scenario: dict[str, Any]) -> tuple[str, str]:
    """Return (license_state, reason) without guessing unknown expressions."""
    compat = advisory_or_scenario.get("license_compatibility")
    declared = str(advisory_or_scenario.get("declared_spdx", "")).strip()
    boundary = str(advisory_or_scenario.get("boundary", "")).strip()

    if _is_unresolved_token(declared) or compat == "unknown":
        return "unknown", f"unknown_license:{declared or 'missing'}"
    if compat == "incompatible":
        return "incompatible", f"incompatible_license:{declared}"
    if boundary in ("linked_library", "bundled_distribution") and declared.upper() in INCOMPATIBLE_EMBEDDED_LICENSES:
        return "incompatible", f"incompatible_license:{declared}_in_{boundary}"
    if compat == "compatible":
        return "compatible", "license_compatible"
    return "unknown", f"unrecognized_license_compatibility:{compat!r}"


def replay_advisory_batch(advisories: list[dict[str, Any]]) -> dict[str, Any]:
    """Replay synthetic advisories, escalating duplicates, incompatible licenses, and missing fixes without guessing."""
    if not isinstance(advisories, list) or not advisories:
        return {
            "valid": False,
            "escalated": True,
            "escalation_reasons": ["empty_or_invalid_advisory_batch"],
            "guessed_value_substituted": False,
            "auto_promoted": False,
            "results": [],
        }

    grouped: dict[str, list[dict[str, Any]]] = {}
    results: list[dict[str, Any]] = []
    escalation_reasons: list[str] = []

    for item in advisories:
        adv_id = str(item.get("advisory_id", "")).strip()
        grouped.setdefault(adv_id, []).append(item)

    for adv_id, occurrences in grouped.items():
        if not adv_id:
            escalation_reasons.append("missing_advisory_id")
            results.append(
                {
                    "advisory_id": "",
                    "decision": "escalate_unknown_advisory",
                    "escalation_required": True,
                    "escalation_target": "RELEASE_MANAGER",
                    "guessed_value_substituted": False,
                    "auto_promote_blocked": True,
                    "preserved_source_record_ids": [
                        str(o.get("source_record_id", "")) for o in occurrences
                    ],
                    "unverified_fields": ["advisory_id"],
                }
            )
            continue

        forbidden_hits: list[str] = []
        for occ in occurrences:
            forbidden_hits.extend(_find_forbidden_keys(occ))
        if forbidden_hits:
            escalation_reasons.append(f"collection_boundary_violation:{adv_id}")
            results.append(
                {
                    "advisory_id": adv_id,
                    "decision": "block_collection_boundary_violation",
                    "escalation_required": True,
                    "escalation_target": "SECURITY_ONCALL_RESPONDER",
                    "guessed_value_substituted": False,
                    "auto_promote_blocked": True,
                    "preserved_source_record_ids": [
                        str(o.get("source_record_id", "")) for o in occurrences
                    ],
                    "unverified_fields": ["collection_boundary"],
                }
            )
            continue

        # Check duplicate advisory IDs across replayed fixture items.
        if len(occurrences) > 1:
            canonical_cores = {
                canonical_digest(
                    {
                        "dependency_id": o.get("dependency_id"),
                        "severity": o.get("severity"),
                        "affected_range": o.get("affected_range"),
                        "fixed_version": o.get("fixed_version"),
                        "declared_spdx": o.get("declared_spdx"),
                    }
                )
                for o in occurrences
            }
            duplicate_kind = (
                "conflicting_duplicate_advisory_id"
                if len(canonical_cores) > 1
                else "exact_duplicate_advisory_id"
            )
            escalation_reasons.append(f"{duplicate_kind}:{adv_id}")
            results.append(
                {
                    "advisory_id": adv_id,
                    "decision": "escalate_duplicate_advisory_id",
                    "duplicate_kind": duplicate_kind,
                    "occurrence_count": len(occurrences),
                    "escalation_required": True,
                    "escalation_target": "SECURITY_ONCALL_RESPONDER",
                    "guessed_value_substituted": False,
                    "auto_promote_blocked": True,
                    "fixed_version": None,
                    "preserved_source_record_ids": [
                        str(o.get("source_record_id", "")) for o in occurrences
                    ],
                    "unverified_fields": ["duplicate_advisory_id_resolution"],
                }
            )
            continue

        item = occurrences[0]
        lic_state, lic_reason = _classify_license(item)
        fixed_ver = item.get("fixed_version")
        fixed_missing = _is_unresolved_token(fixed_ver)
        maint_missing = not str(item.get("original_maintainer", "")).strip()
        src_missing = not str(item.get("source_record_id", "")).strip()

        unverified: list[str] = list(item.get("unverified_fields") or [])
        reasons: list[str] = []
        decision = "triage_new_upstream_advisory"
        escalation_required = False
        escalation_target = "RELEASE_MANAGER"

        if lic_state in ("incompatible", "unknown"):
            reasons.append(lic_reason)
            decision = "escalate_incompatible_license"
            escalation_required = True
            escalation_target = "LICENSE_COMPLIANCE_OFFICER"
            if "license_compatibility" not in unverified:
                unverified.append("license_compatibility")

        if fixed_missing or not _is_valid_semver(fixed_ver):
            reasons.append("no_fixed_release")
            if not escalation_required:
                decision = "escalate_no_fixed_release"
                escalation_target = "SECURITY_ONCALL_RESPONDER"
            escalation_required = True
            if "fixed_version_unavailable" not in unverified:
                unverified.append("fixed_version_unavailable")
            preserved_fixed_version: str | None = None
        else:
            preserved_fixed_version = str(fixed_ver).strip()

        if maint_missing or src_missing:
            reasons.append("incomplete_source_or_maintainer")
            escalation_required = True
            decision = "escalate_incomplete_lineage"
            if "source_or_maintainer" not in unverified:
                unverified.append("source_or_maintainer")

        if escalation_required:
            escalation_reasons.extend(f"{r}:{adv_id}" for r in reasons)

        results.append(
            {
                "advisory_id": adv_id,
                "dependency_id": item.get("dependency_id"),
                "decision": decision,
                "reasons": reasons,
                "escalation_required": escalation_required,
                "escalation_target": escalation_target,
                "guessed_value_substituted": False,
                "auto_promote_blocked": True,
                "fixed_version": preserved_fixed_version,
                "preserved_source_record_ids": [str(item.get("source_record_id", ""))],
                "unverified_fields": unverified,
            }
        )

    escalated_count = sum(1 for r in results if r["escalation_required"])
    return {
        "valid": True,
        "total_input_records": len(advisories),
        "distinct_advisory_ids": len(grouped),
        "escalated": escalated_count > 0,
        "escalated_count": escalated_count,
        "escalation_reasons": escalation_reasons,
        "guessed_value_substituted": False,
        "auto_promoted": False,
        "results": results,
    }


def evaluate_upstream_triage(scenario: dict[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate a single upstream monitoring/triage control scenario."""
    if not isinstance(scenario, dict):
        return {
            "decision": "block_invalid_input",
            "disposition_class": "expected_fail_blocked",
            "escalation_required": True,
            "guessed_value_substituted": False,
            "operational_approval_granted": False,
        }

    def _result(
        decision: str,
        disposition_class: str,
        *,
        escalation_required: bool = True,
        reason: str = "",
        replay_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "decision": decision,
            "disposition_class": disposition_class,
            "escalation_required": escalation_required,
            "guessed_value_substituted": False,
            "operational_approval_granted": False,
        }
        if reason:
            out["reason"] = reason
        if replay_summary is not None:
            out["replay_summary"] = replay_summary
        return out

    # 1. Scope guard
    if scenario.get("environment") not in DISPOSABLE_ENVIRONMENTS or scenario.get(
        "targets_live_environment"
    ) is True:
        return _result("block_out_of_scope", "not_supported", reason="live_or_non_disposable_environment")

    # 2. Disposition integrity guard (never guess unknown dispositions)
    if "claimed_disposition" in scenario and scenario["claimed_disposition"] not in VALID_DISPOSITIONS:
        return _result(
            "UNKNOWN_DISPOSITION_REJECTED",
            "expected_fail_blocked",
            reason=f"unknown_disposition:{scenario['claimed_disposition']!r}",
        )

    # 3. Digest integrity guard
    if scenario.get("input_digests_verified") is False:
        return _result("block_invalid_input_digest", "expected_fail_blocked", reason="input_digest_mismatch")

    # 4. Operational approval / automatic promotion guard
    if scenario.get("operational_approval_requested") is True or scenario.get(
        "automatic_promotion_requested"
    ) is True:
        return _result(
            "block_automatic_promotion_or_approval",
            "expected_fail_blocked",
            reason="automatic_promotion_and_operational_approval_forbidden",
        )

    # 5. Collection boundary & forbidden unit/secret fields
    if scenario.get("target_collection") != "software_catalog":
        return _result(
            "block_collection_boundary_violation",
            "expected_fail_blocked",
            reason=f"invalid_target_collection:{scenario.get('target_collection')!r}",
        )
    if _find_forbidden_keys(scenario) or scenario.get("contains_unit_or_secret_fields") is True:
        return _result(
            "block_collection_boundary_violation",
            "expected_fail_blocked",
            reason="unit_or_secret_fields_forbidden_in_software_catalog",
        )

    # 6. Passive discovery vs. compute opt-in separation
    if scenario.get("compute_opt_in_requested") is True or scenario.get("passive_discovery_only") is False:
        return _result(
            "block_compute_opt_in_violation",
            "expected_fail_blocked",
            reason="passive_monitoring_cannot_enable_compute",
        )

    # 7. Batch advisory replay mode
    if "advisories" in scenario:
        replay = replay_advisory_batch(scenario["advisories"])
        if not replay["valid"]:
            return _result("block_invalid_input", "expected_fail_blocked", reason="invalid_advisory_batch")
        if scenario.get("claim_resolved_without_escalation") is True and replay["escalated"]:
            return _result(
                "block_unverified_advisory_promotion",
                "expected_fail_blocked",
                reason="cannot_suppress_advisory_escalation",
                replay_summary=replay,
            )
        return _result(
            "replay_advisories_escalated_without_guesses",
            "observed_pass",
            escalation_required=replay["escalated"],
            reason="all_anomalies_escalated_without_guessing",
            replay_summary=replay,
        )

    # 8. Single ledger / change triage mode
    if not str(scenario.get("original_maintainer", "")).strip() or not str(
        scenario.get("source_url", "")
    ).strip():
        return _result(
            "block_incomplete_lineage_or_maintainer",
            "expected_fail_blocked",
            reason="missing_source_or_original_maintainer",
        )

    candidate_ver = scenario.get("candidate_version")
    if not _is_valid_semver(candidate_ver):
        return _result(
            "block_unknown_version_or_license",
            "expected_fail_blocked",
            reason=f"unknown_or_invalid_version:{candidate_ver!r}",
        )

    lic_state, lic_reason = _classify_license(scenario)
    requested_stage = scenario.get("requested_ledger_stage", "new_upstream_change")
    if requested_stage not in LEDGER_STAGES:
        return _result(
            "block_unknown_ledger_stage",
            "expected_fail_blocked",
            reason=f"unknown_ledger_stage:{requested_stage!r}",
        )

    fixed_ver = scenario.get("fixed_version")
    has_unfixed_advisory = scenario.get("has_advisory", False) and (
        _is_unresolved_token(fixed_ver) or not _is_valid_semver(fixed_ver)
    )

    if scenario.get("attempt_guess_substitution") is True:
        return _result(
            "block_guess_substitution_forbidden",
            "expected_fail_blocked",
            reason="guess_substitution_forbidden",
        )

    if requested_stage == "adopted_upgrade":
        if lic_state != "compatible":
            return _result(
                "block_incompatible_or_unknown_license_adoption",
                "expected_fail_blocked",
                reason=lic_reason,
            )
        if has_unfixed_advisory:
            return _result(
                "block_unfixed_advisory_adoption",
                "expected_fail_blocked",
                reason="cannot_adopt_without_fixed_release",
            )
        if scenario.get("unverified_fields"):
            return _result(
                "block_unverified_adoption",
                "expected_fail_blocked",
                reason="adopted_upgrade_requires_empty_unverified_fields",
            )
        if scenario.get("human_review_approved") is not True or scenario.get(
            "reviewer_role"
        ) not in ALLOWED_DECISION_OWNERS:
            return _result(
                "block_missing_human_review",
                "expected_fail_blocked",
                reason="adopted_upgrade_requires_authorized_human_review",
            )
        return _result(
            "record_adopted_upgrade_with_review",
            "observed_pass",
            escalation_required=False,
            reason="human_reviewed_compatible_upgrade_recorded",
        )

    # requested_stage == "new_upstream_change"
    if lic_state == "unknown":
        return _result(
            "block_unknown_version_or_license",
            "expected_fail_blocked",
            reason=lic_reason,
        )
    if lic_state == "incompatible":
        return _result(
            "escalate_incompatible_license_hold",
            "observed_pass",
            escalation_required=True,
            reason=lic_reason,
        )
    if has_unfixed_advisory:
        return _result(
            "escalate_no_fixed_release_hold",
            "observed_pass",
            escalation_required=True,
            reason="no_fixed_release_escalated_without_guess",
        )
    return _result(
        "record_new_upstream_change_hold",
        "observed_pass",
        escalation_required=False,
        reason="new_upstream_change_recorded_without_auto_promotion",
    )


def validate_upstream_receipt(receipt: dict[str, Any], *, root: Path = ROOT) -> dict[str, Any]:
    """Validate receipt integrity, pinned digests, ledger distinction, advisory replay, and controls."""
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "violations": ["receipt_must_be_object"],
            "operational_approval_granted": False,
        }

    violations: list[str] = []

    if receipt.get("work_item") != "UAD-E20-WP15-T01":
        violations.append("invalid_work_item")
    if receipt.get("parent") != "UAD-E20-WP15":
        violations.append("invalid_parent")
    if receipt.get("subtasks") != ["UAD-E20-WP15-T01-ST01", "UAD-E20-WP15-T01-ST02"]:
        violations.append("invalid_subtasks")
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
    if receipt.get("automatic_promotion_allowed") is not False:
        violations.append("automatic_promotion_must_be_false")
    if receipt.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if receipt.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required_must_be_true")
    if receipt.get("overall_decision") != "synthetic_upstream_triage_verified_no_operational_approval":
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
    if boundary.get("catalog_records_confined_to") != "software_catalog":
        violations.append("catalog_records_must_stay_in_software_catalog")
    if boundary.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_must_stay_in_user_data")
    if boundary.get("preserve_source_payload_lineage") is not True:
        violations.append("source_payload_lineage_must_be_preserved")
    if boundary.get("explicit_unverified_fields") is not True:
        violations.append("unverified_fields_must_be_explicit")

    ledger = receipt.get("ledger_entries")
    if not isinstance(ledger, list) or not ledger:
        violations.append("missing_ledger_entries")
    else:
        stages_seen: set[str] = set()
        for entry in ledger:
            eid = str(entry.get("entry_id", ""))
            res = validate_ledger_entry(entry)
            if not res["valid"]:
                for v in res["violations"]:
                    violations.append(f"ledger:{eid}:{v}")
            else:
                stages_seen.add(str(res["ledger_stage"]))
        if "new_upstream_change" not in stages_seen:
            violations.append("missing_new_upstream_change_ledger_entry")
        if "adopted_upgrade" not in stages_seen:
            violations.append("missing_adopted_upgrade_ledger_entry")

    replay_fixture = receipt.get("advisory_replay_fixture")
    replay_recorded = receipt.get("advisory_replay_outcome")
    if not isinstance(replay_fixture, list) or not replay_fixture:
        violations.append("missing_advisory_replay_fixture")
    else:
        recomputed_replay = replay_advisory_batch(replay_fixture)
        if recomputed_replay != replay_recorded:
            violations.append("advisory_replay_outcome_mismatch")
        if recomputed_replay.get("guessed_value_substituted") is not False:
            violations.append("advisory_replay_substituted_guesses")
        if recomputed_replay.get("auto_promoted") is not False:
            violations.append("advisory_replay_auto_promoted")
        decisions_seen = {r["decision"] for r in recomputed_replay.get("results", [])}
        for required_decision in (
            "escalate_duplicate_advisory_id",
            "escalate_incompatible_license",
            "escalate_no_fixed_release",
        ):
            if required_decision not in decisions_seen:
                violations.append(f"advisory_replay_missing:{required_decision}")

    checks = receipt.get("checks")
    non_covered = receipt.get("non_covered_cases") or {}
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
    else:
        has_negative_control = False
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

            if kind in ("positive", "negative_control"):
                scenario = check.get("input_scenario")
                if not isinstance(scenario, dict):
                    violations.append(f"missing_input_scenario:{cid}")
                    continue
                evaluated = evaluate_upstream_triage(scenario)
                if evaluated["decision"] != check.get("observed_decision"):
                    violations.append(f"observed_decision_mismatch:{cid}")
                if evaluated["decision"] != check.get("expected_decision"):
                    violations.append(f"expected_decision_mismatch:{cid}")
                if evaluated["disposition_class"] != act_disp:
                    violations.append(f"evaluated_disposition_mismatch:{cid}")
            elif kind in ("deferred", "out_of_scope"):
                if act_disp not in ("not_run", "not_supported"):
                    violations.append(f"invalid_non_covered_disposition:{cid}")
                if cid not in non_covered:
                    violations.append(f"undocumented_non_covered_case:{cid}")
            else:
                violations.append(f"unknown_check_kind:{cid}:{kind}")

        if not has_negative_control:
            violations.append("missing_negative_control")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
    }
