"""Ingest quality rules: completeness, validity and consistency by source/version (#910).

Standard library only (Python 3.12+). The report is pure and deterministic:
it never mutates, drops, coerces or invents data.

* ``missing`` (field absent), ``unknown`` (field present but explicitly
  unknown) and ``invalid`` (field present but malformed) are counted
  separately, never merged.
* A threshold only flags a source/version as ``below_threshold``; it never
  drops evidence (``evidence_dropped`` is always 0 and every observation is
  counted).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

REQUIRED_FIELDS = (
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

TIMESTAMP_FIELDS = ("observed_at", "ingested_at")


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        return datetime.fromisoformat(normalized).tzinfo is not None
    except ValueError:
        return False


def _normalized_fields(observation: dict) -> list[dict]:
    normalized = observation.get("normalized_value")
    if isinstance(normalized, list):
        return [item for item in normalized if isinstance(item, dict)]
    return []


def _assess_observation(observation: dict) -> dict:
    missing = sorted(f for f in REQUIRED_FIELDS if f not in observation)

    unknown: list[str] = []
    invalid: list[str] = []
    for field in TIMESTAMP_FIELDS:
        value = observation.get(field)
        if value is None:
            unknown.append(field)  # a missing time is unknown, never invented
        elif not _valid_timestamp(value):
            invalid.append(field)

    collector_version = observation.get("collector_version")
    if collector_version is not None and (not isinstance(collector_version, str) or not collector_version.strip()):
        invalid.append("collector_version")

    units: dict[str, str] = {}
    for item in _normalized_fields(observation):
        field_name = str(item.get("field_name") or "unnamed")
        if item.get("value_state") == "unknown" or item.get("value") is None:
            unknown.append(field_name)
        unit = item.get("unit")
        if unit is not None:
            units[field_name] = str(unit)

    quality = observation.get("quality")
    conflict = isinstance(quality, dict) and quality.get("state") == "conflicting"

    return {
        "missing": missing,
        "unknown": sorted(set(unknown)),
        "invalid": sorted(set(invalid)),
        "units": units,
        "conflict": conflict,
        "observed_at_missing": observation.get("observed_at") is None,
    }


def publish_report(
    observations: list[dict],
    *,
    completeness_threshold: float = 0.8,
    validity_threshold: float = 0.9,
    consistency_threshold: float = 0.9,
) -> dict:
    """Publish completeness/validity/consistency outcomes grouped by source/version."""
    buckets: dict[str, list[dict]] = {}
    for observation in observations:
        source = str(observation.get("source_id") or "unknown")
        version = str(observation.get("collector_version") or "unknown")
        buckets.setdefault(f"{source}/{version}", []).append(observation)

    by_source_version: dict[str, dict] = {}
    for key in sorted(buckets):
        bucket = buckets[key]
        assessments = [_assess_observation(o) for o in bucket]
        total = len(bucket)

        missing_count = sum(len(a["missing"]) for a in assessments)
        unknown_count = sum(len(a["unknown"]) for a in assessments)
        invalid_count = sum(len(a["invalid"]) for a in assessments)
        complete = sum(1 for a in assessments if not a["missing"])
        valid = sum(1 for a in assessments if not a["invalid"])
        missing_times = sum(1 for a in assessments if a["observed_at_missing"])
        unresolved_conflicts = sum(1 for a in assessments if a["conflict"])

        # Consistency: distinct units per field name across the bucket.
        unit_sets: dict[str, set[str]] = {}
        for a in assessments:
            for field_name, unit in a["units"].items():
                unit_sets.setdefault(field_name, set()).add(unit)
        unit_conflicts = sum(1 for units in unit_sets.values() if len(units) > 1)
        consistent = total - unresolved_conflicts - unit_conflicts

        completeness_ratio = complete / total if total else 1.0
        validity_ratio = valid / total if total else 1.0
        consistency_ratio = consistent / total if total else 1.0
        below_threshold = (
            completeness_ratio < completeness_threshold
            or validity_ratio < validity_threshold
            or consistency_ratio < consistency_threshold
        )

        by_source_version[key] = {
            "source_id": key.split("/", 1)[0],
            "collector_version": key.split("/", 1)[1],
            "observation_count": total,
            "complete": complete,
            "valid": valid,
            "consistent": consistent,
            "missing_count": missing_count,
            "unknown_count": unknown_count,
            "invalid_count": invalid_count,
            "missing_times": missing_times,
            "unit_conflicts": unit_conflicts,
            "unresolved_conflicts": unresolved_conflicts,
            "below_threshold": below_threshold,
            "evidence_dropped": 0,
        }

    return {
        "contract_version": "1.0.0",
        "total_observations": len(observations),
        "by_source_version": by_source_version,
    }
