"""Output validation against the UAD observation envelope v1 and three-collection isolation."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any

from .errors import OutputValidationError
from .manifest import PluginManifest

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

REQUIRED_ENVELOPE_KEYS = frozenset(
    {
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
    }
)
ALLOWED_ENVELOPE_KEYS = REQUIRED_ENVELOPE_KEYS | frozenset({"quality"})
ALLOWED_QUALITY_STATES = frozenset({"observed", "partial", "unknown", "conflicting"})


def _validate_uuid(value: Any, field: str) -> None:
    if not isinstance(value, str) or not UUID_RE.fullmatch(value):
        raise OutputValidationError("INVALID_UUID", f"{field} must be a lowercase UUID string", field=field)


def _validate_iso_datetime(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise OutputValidationError("INVALID_DATETIME", f"{field} must be an ISO-8601 timestamp", field=field)
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise OutputValidationError("INVALID_DATETIME", f"{field} is not valid ISO-8601: {value!r}", field=field) from exc
    if parsed.tzinfo is None:
        raise OutputValidationError("NAIVE_DATETIME", f"{field} must include timezone offset or 'Z'", field=field)


def validate_observation_output(
    manifest: PluginManifest,
    record: Any,
    *,
    target_collection: str = "user_data",
) -> None:
    """Validate that a collector observation honors v1 envelope and three-collections boundaries."""
    if target_collection not in manifest.target_collections:
        raise OutputValidationError(
            "COLLECTION_BOUNDARY_VIOLATION",
            f"Plugin {manifest.plugin_id!r} cannot emit to {target_collection!r}; allowed: {manifest.target_collections}",
            field="target_collection",
        )
    if target_collection != "user_data":
        raise OutputValidationError(
            "CATALOG_CONTAMINATION_BLOCKED",
            f"Raw/device-bound collector outputs must stay in user_data, never {target_collection!r}",
            field="target_collection",
        )

    if not isinstance(record, dict):
        raise OutputValidationError("INVALID_RECORD_TYPE", "Observation record must be a JSON object")

    extra_keys = sorted(set(record.keys()) - ALLOWED_ENVELOPE_KEYS)
    if extra_keys:
        raise OutputValidationError(
            "UNEXPECTED_ENVELOPE_FIELDS",
            f"Additional properties are forbidden by v1 schema: {', '.join(extra_keys)}",
            field=extra_keys[0],
        )

    missing_keys = sorted(REQUIRED_ENVELOPE_KEYS - set(record.keys()))
    if missing_keys:
        raise OutputValidationError(
            "MISSING_ENVELOPE_FIELDS",
            f"Missing required v1 envelope fields: {', '.join(missing_keys)}",
            field=missing_keys[0],
        )

    for uuid_field in ("source_id", "device_id", "observation_id"):
        _validate_uuid(record[uuid_field], uuid_field)

    source_record_id = record["source_record_id"]
    if not isinstance(source_record_id, str) or not (1 <= len(source_record_id) <= 256):
        raise OutputValidationError(
            "INVALID_SOURCE_RECORD_ID",
            "source_record_id must be a string of length 1..256",
            field="source_record_id",
        )

    _validate_iso_datetime(record["observed_at"], "observed_at")
    _validate_iso_datetime(record["ingested_at"], "ingested_at")

    if record["schema_version"] != "1.0.0":
        raise OutputValidationError(
            "SCHEMA_VERSION_MISMATCH",
            f"schema_version must be '1.0.0', got {record['schema_version']!r}",
            field="schema_version",
        )

    collector_version = record["collector_version"]
    if not isinstance(collector_version, str) or not collector_version.strip():
        raise OutputValidationError(
            "INVALID_COLLECTOR_VERSION",
            "collector_version must be a non-empty string",
            field="collector_version",
        )

    if record["raw_value"] is None:
        raise OutputValidationError(
            "MISSING_RAW_EVIDENCE",
            "raw_value must preserve original source payload rather than being null",
            field="raw_value",
        )

    catalog_id = record["catalog_id"]
    match_confidence = record["match_confidence"]
    if catalog_id is None:
        if match_confidence is not None:
            raise OutputValidationError(
                "UNMATCHED_CONFIDENCE_NON_NULL",
                "match_confidence must be null when catalog_id is null",
                field="match_confidence",
            )
    else:
        _validate_uuid(catalog_id, "catalog_id")
        if match_confidence is not None:
            if isinstance(match_confidence, bool) or not isinstance(match_confidence, (int, float)):
                raise OutputValidationError(
                    "INVALID_MATCH_CONFIDENCE",
                    "match_confidence must be numeric in [0, 1]",
                    field="match_confidence",
                )
            if match_confidence < 0 or match_confidence > 1:
                raise OutputValidationError(
                    "INVALID_MATCH_CONFIDENCE",
                    "match_confidence must be in [0, 1]",
                    field="match_confidence",
                )

    if "quality" in record:
        quality = record["quality"]
        if not isinstance(quality, dict):
            raise OutputValidationError("INVALID_QUALITY", "quality must be an object", field="quality")
        extra_q = sorted(set(quality.keys()) - {"state", "reasons"})
        if extra_q:
            raise OutputValidationError(
                "INVALID_QUALITY_FIELDS",
                f"Unexpected quality fields: {', '.join(extra_q)}",
                field="quality",
            )
        state = quality.get("state")
        if state not in ALLOWED_QUALITY_STATES:
            raise OutputValidationError(
                "INVALID_QUALITY_STATE",
                f"quality.state must be one of {sorted(ALLOWED_QUALITY_STATES)}",
                field="quality.state",
            )
        if "reasons" in quality:
            reasons = quality["reasons"]
            if not isinstance(reasons, list) or not all(isinstance(r, str) and len(r) >= 1 for r in reasons):
                raise OutputValidationError(
                    "INVALID_QUALITY_REASONS",
                    "quality.reasons must be a list of non-empty strings",
                    field="quality.reasons",
                )
