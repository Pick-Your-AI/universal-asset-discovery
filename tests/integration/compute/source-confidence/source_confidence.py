"""Deterministic Phase 1 passive source-confidence scorer and conflict-preservation engine.

Python 3.12 standard library only. Synthetic replay: no workload, credentials, live
endpoints or execution claims. Every admitted observation keeps its original payload
and provenance; scoring works purely from saved evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path

REQUIRED_PROVENANCE_FIELDS = (
    "source_id",
    "source_record_id",
    "device_id",
    "observation_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
    "normalized_value",
    "catalog_id",
    "match_confidence",
)

NON_EMPTY_PROVENANCE_FIELDS = (
    "source_id",
    "source_record_id",
    "device_id",
    "observation_id",
    "observed_at",
    "ingested_at",
    "collector_version",
)

SCHEMA_VERSION = "1.0.0"

SPECIFICITY_WEIGHTS = {
    "exact_identifier": 0.40,
    "structured_attribute": 0.30,
    "heuristic_label": 0.15,
}

PERMISSION_WEIGHTS = {
    "granted": 0.25,
    "partial": 0.10,
    "denied": 0.0,
    "restricted": 0.0,
}

FRESHNESS_POINTS = {"fresh": 0.20, "aging": 0.05, "stale": 0.0}
VERSION_POINTS = 0.15
CORROBORATION_BONUS = 0.20
CONFLICT_SCORE_CAP = 0.45
HIGH_TIER_THRESHOLD = 0.85
MEDIUM_TIER_THRESHOLD = 0.55


@dataclass
class WorkloadExecutionGuard:
    """Passive Phase 1 gate.

    `invocations` counts workload executions the gate allowed. Phase 1 allows none:
    an observation claiming execution is refused and the counter never moves.
    """

    invocations: int = 0

    def assert_passive(self, observation: dict) -> bool:
        raw = observation.get("raw_value") or {}
        normalized = observation.get("normalized_value") or {}
        if raw.get("workload_started") is True or normalized.get("passive_only") is False:
            return False
        return True


def _parse_iso_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _has_valid_provenance(observation: dict) -> bool:
    for field_name in REQUIRED_PROVENANCE_FIELDS:
        if field_name not in observation:
            return False
    for field_name in NON_EMPTY_PROVENANCE_FIELDS:
        value = observation.get(field_name)
        if not isinstance(value, str) or not value.strip():
            return False
    if observation.get("schema_version") != SCHEMA_VERSION:
        return False
    if not isinstance(observation.get("raw_value"), dict) or not isinstance(
        observation.get("normalized_value"), dict
    ):
        return False
    return True


def _freshness(observed_at: str, reference_time: str, ttl_hours: int) -> tuple[float, str, float]:
    age_hours = (_parse_iso_utc(reference_time) - _parse_iso_utc(observed_at)).total_seconds() / 3600.0
    if age_hours < 0.0:
        age_hours = 0.0
    if age_hours <= ttl_hours:
        return FRESHNESS_POINTS["fresh"], "fresh_observation", age_hours
    if age_hours <= ttl_hours * 7:
        return FRESHNESS_POINTS["aging"], "aging_observation", age_hours
    return FRESHNESS_POINTS["stale"], "stale_observation", age_hours


def _tier_for_score(
    score: float,
    resolved_state: str,
    any_stale: bool,
    any_exact_fresh_granted: bool,
    corroborated: bool,
) -> str:
    if resolved_state in ("unknown", "refused") or score <= 0.0:
        return "none"
    if resolved_state == "conflicting" or any_stale:
        return "low"
    if score >= HIGH_TIER_THRESHOLD and (any_exact_fresh_granted or corroborated):
        return "high"
    if score >= MEDIUM_TIER_THRESHOLD:
        return "medium"
    return "low"


def _refusal(case: dict, reason: str, invocations: int) -> dict:
    return {
        "case_id": case["case_id"],
        "disposition": "refused",
        "rejection_reason": reason,
        "field_name": case["field_name"],
        "device_id": None,
        "resolved_state": "refused",
        "resolved_value": None,
        "confidence_tier": "none",
        "confidence_score": 0.0,
        "independent_source_count": 0,
        "correlated_duplicates_ignored": 0,
        "preserved_observation_count": 0,
        "preserved_observations": [],
        "conflicting_values": [],
        "rationale_codes": [reason],
        "per_observation_evidence": [],
        "workload_invocations": invocations,
    }


def _admitted(
    case: dict,
    *,
    device_id: str,
    resolved_state: str,
    resolved_value,
    confidence_tier: str,
    confidence_score: float,
    independent_source_count: int,
    correlated_duplicates_ignored: int,
    preserved_observations: list,
    conflicting_values: list,
    rationale_codes: list,
    per_observation_evidence: list,
    workload_invocations: int,
) -> dict:
    return {
        "case_id": case["case_id"],
        "disposition": "admitted",
        "rejection_reason": None,
        "field_name": case["field_name"],
        "device_id": device_id,
        "resolved_state": resolved_state,
        "resolved_value": resolved_value,
        "confidence_tier": confidence_tier,
        "confidence_score": confidence_score,
        "independent_source_count": independent_source_count,
        "correlated_duplicates_ignored": correlated_duplicates_ignored,
        "preserved_observation_count": len(preserved_observations),
        "preserved_observations": preserved_observations,
        "conflicting_values": conflicting_values,
        "rationale_codes": rationale_codes,
        "per_observation_evidence": per_observation_evidence,
        "workload_invocations": workload_invocations,
    }


def evaluate_case(case: dict, guard: WorkloadExecutionGuard | None = None) -> dict:
    """Evaluate one replay case deterministically from saved evidence."""
    active_guard = guard or WorkloadExecutionGuard()
    observations: list = case["observations"]
    reference_time: str = case["reference_time"]
    ttl_hours: int = int(case.get("freshness_ttl_hours", 24))
    field_name: str = case["field_name"]

    for observation in observations:
        if not active_guard.assert_passive(observation):
            return _refusal(case, "passive_phase1_violation", active_guard.invocations)
        if not _has_valid_provenance(observation):
            return _refusal(case, "missing_provenance", active_guard.invocations)

    device_ids = {obs["device_id"] for obs in observations}
    if len(device_ids) != 1:
        return _refusal(case, "ambiguous_device_context", active_guard.invocations)
    device_id = next(iter(device_ids))

    rationale: list = []
    per_observation_evidence: list = []
    independent_witnesses: dict = {}
    correlated_duplicates_ignored = 0

    for observation in observations:
        normalized = observation["normalized_value"]
        specificity = normalized.get("specificity", "heuristic_label")
        permission = normalized.get("permission_state", "granted")
        value_state = normalized.get("value_state", "observed")
        value = normalized.get("value")
        lineage_group = normalized.get("lineage_group") or observation["source_id"]
        derived_from = normalized.get("derived_from_record_id")

        specificity_points = SPECIFICITY_WEIGHTS.get(specificity, 0.0)
        permission_points = PERMISSION_WEIGHTS.get(permission, 0.0)
        freshness_points, freshness_code, age_hours = _freshness(
            observation["observed_at"], reference_time, ttl_hours
        )

        codes = [f"specificity:{specificity}", freshness_code, "version_verified"]
        if permission == "granted":
            codes.append("permission_granted")
        elif permission == "partial":
            codes.append("permission_partial")
        else:
            codes.append("permission_denied")

        effective_unknown = (
            permission in ("denied", "restricted")
            or value_state in ("unknown", "unavailable")
            or value is None
        )
        if effective_unknown:
            observation_score = 0.0
            codes.append("unavailable_kept_explicit_unknown")
        else:
            observation_score = round(
                specificity_points + permission_points + freshness_points + VERSION_POINTS, 4
            )

        is_correlated = bool(derived_from) or (lineage_group in independent_witnesses)
        if is_correlated:
            correlated_duplicates_ignored += 1
            codes.append("correlated_duplicate_ignored")
        else:
            independent_witnesses[lineage_group] = {
                "source_id": observation["source_id"],
                "source_record_id": observation["source_record_id"],
                "observed_at": observation["observed_at"],
                "value": None if effective_unknown else value,
                "effective_unknown": effective_unknown,
                "permission": permission,
                "specificity": specificity,
                "freshness_code": freshness_code,
                "base_score": observation_score,
            }

        per_observation_evidence.append(
            {
                "observation_id": observation["observation_id"],
                "source_id": observation["source_id"],
                "source_record_id": observation["source_record_id"],
                "observed_at": observation["observed_at"],
                "ingested_at": observation["ingested_at"],
                "collector_version": observation["collector_version"],
                "schema_version": observation["schema_version"],
                "lineage_group": lineage_group,
                "correlated_duplicate": is_correlated,
                "age_hours": round(age_hours, 2),
                "base_score": observation_score,
                "rationale_codes": codes,
            }
        )
        for code in codes:
            if code not in rationale:
                rationale.append(code)

    non_unknown_witnesses = [
        witness for witness in independent_witnesses.values() if not witness["effective_unknown"]
    ]
    if not non_unknown_witnesses:
        return _admitted(
            case,
            device_id=device_id,
            resolved_state="unknown",
            resolved_value=None,
            confidence_tier="none",
            confidence_score=0.0,
            independent_source_count=len(independent_witnesses),
            correlated_duplicates_ignored=correlated_duplicates_ignored,
            preserved_observations=observations,
            conflicting_values=[],
            rationale_codes=rationale,
            per_observation_evidence=per_observation_evidence,
            workload_invocations=active_guard.invocations,
        )

    distinct_values: list = []
    for witness in non_unknown_witnesses:
        if witness["value"] not in distinct_values:
            distinct_values.append(witness["value"])

    if len(distinct_values) > 1:
        observed_times = {w["observed_at"] for w in non_unknown_witnesses}
        conflict_code = "same_age_conflict" if len(observed_times) == 1 else "source_conflict"
        for code in (conflict_code, "preserved_conflicting_evidence"):
            if code not in rationale:
                rationale.append(code)
        max_base = max(w["base_score"] for w in non_unknown_witnesses)
        return _admitted(
            case,
            device_id=device_id,
            resolved_state="conflicting",
            resolved_value=None,
            confidence_tier="low",
            confidence_score=round(min(max_base, CONFLICT_SCORE_CAP), 4),
            independent_source_count=len(independent_witnesses),
            correlated_duplicates_ignored=correlated_duplicates_ignored,
            preserved_observations=observations,
            conflicting_values=[
                {
                    "source_id": w["source_id"],
                    "source_record_id": w["source_record_id"],
                    "observed_at": w["observed_at"],
                    "value": w["value"],
                }
                for w in non_unknown_witnesses
            ],
            rationale_codes=rationale,
            per_observation_evidence=per_observation_evidence,
            workload_invocations=active_guard.invocations,
        )

    best_base = max(w["base_score"] for w in non_unknown_witnesses)
    fresh_granted_witnesses = [
        w
        for w in non_unknown_witnesses
        if w["permission"] == "granted" and w["freshness_code"] == "fresh_observation"
    ]
    corroboration_bonus = 0.0
    if len(fresh_granted_witnesses) >= 2:
        corroboration_bonus = CORROBORATION_BONUS
        if "independent_corroboration" not in rationale:
            rationale.append("independent_corroboration")

    total_score = round(min(1.0, best_base + corroboration_bonus), 4)
    any_stale = all(w["freshness_code"] == "stale_observation" for w in non_unknown_witnesses)
    any_exact_fresh_granted = any(
        w["specificity"] == "exact_identifier"
        and w["permission"] == "granted"
        and w["freshness_code"] == "fresh_observation"
        for w in non_unknown_witnesses
    )
    tier = _tier_for_score(
        total_score, "observed", any_stale, any_exact_fresh_granted, corroboration_bonus > 0.0
    )

    return _admitted(
        case,
        device_id=device_id,
        resolved_state="observed",
        resolved_value=distinct_values[0],
        confidence_tier=tier,
        confidence_score=total_score,
        independent_source_count=len(independent_witnesses),
        correlated_duplicates_ignored=correlated_duplicates_ignored,
        preserved_observations=observations,
        conflicting_values=[],
        rationale_codes=rationale,
        per_observation_evidence=per_observation_evidence,
        workload_invocations=active_guard.invocations,
    )


def compute_fixture_digest(fixture_path: Path) -> str:
    """Return the SHA-256 hex digest of the fixture file bytes."""
    return hashlib.sha256(fixture_path.read_bytes()).hexdigest()


def run_fixture_replay(fixture_path: Path) -> dict:
    """Replay every case in source-confidence.json and return a deterministic summary."""
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    guard = WorkloadExecutionGuard()
    results = [evaluate_case(case, guard=guard) for case in data["cases"]]
    return {
        "fixture_path": str(fixture_path),
        "fixture_sha256": compute_fixture_digest(fixture_path),
        "case_count": len(results),
        "results": results,
    }
