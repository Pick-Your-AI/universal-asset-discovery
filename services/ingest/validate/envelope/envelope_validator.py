"""Envelope, version and per-source payload validation for Phase 1 ingestion.

Python 3.12+ standard library only. Validation is pure: it never mutates,
drops, coerces or invents data.

- Malformed inputs are reported explicitly (`missing_field`, `invalid_uuid`,
  `invalid_timestamp`, `timestamp_skew`, `invalid_type`, `invalid_value`,
  `schema_mismatch`).
- Unknown fields anywhere in the envelope or payload surface are reported as
  `unknown_extension`; they are never silently dropped or coerced.
- Unsupported `schema_version` values are rejected with
  `unsupported_schema_version`.
- Genuinely unknown values stay explicit: `value_state` of `unknown` /
  `unavailable` (or `permission_state` of `denied` / `restricted`) requires
  `value` to be `null` (`explicit_unknown_requires_null`); the validator never
  substitutes `false`, `0` or a default.
- Missing timestamps are never invented (`missing_field`); valid
  `observed_at` / `ingested_at` timestamps are retained as received.
- Any workload/control key in `raw_value`, or `passive_only: false`, is
  rejected with `passive_phase1_violation`.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any
import uuid

SCHEMA_VERSION = "1.0.0"
SUPPORTED_SCHEMA_VERSIONS = ("1.0.0",)

ENVELOPE_REQUIRED = (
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
ENVELOPE_OPTIONAL = ("quality",)
ENVELOPE_FIELDS = ENVELOPE_REQUIRED + ENVELOPE_OPTIONAL

VALUE_STATES = {"observed", "unknown", "unavailable"}
PERMISSION_STATES = {"granted", "partial", "denied", "restricted"}
SPECIFICITY_LEVELS = {"exact_identifier", "structured_attribute", "heuristic_label"}
QUALITY_STATES = {"observed", "partial", "unknown", "conflicting"}

#: Presence of any of these keys in raw_value is a passive-only violation.
CONTROL_KEYS = frozenset(
    {
        "workload_started",
        "project_attach",
        "attach_project",
        "benchmark",
        "run_benchmarks",
        "workload_control",
        "control",
    }
)

MAX_PAYLOAD_BYTES = 8192
MAX_PAYLOAD_DEPTH = 8
MAX_SOURCE_RECORD_ID_LENGTH = 256

_COMMON_NORMALIZED_KEYS = frozenset(
    {
        "field_name",
        "value",
        "value_state",
        "specificity",
        "permission_state",
        "lineage_group",
        "derived_from_record_id",
        "passive_only",
    }
)

SOURCE_PAYLOAD_SCHEMAS = {
    "boinc": {
        "raw_value": frozenset(
            {
                "p_ncpus",
                "p_vendor",
                "p_model",
                "p_fpops",
                "m_nbytes",
                "m_cache",
                "d_total",
                "d_free",
                "os_name",
                "os_version",
                "coproc",
                "gpu_ram",
                "opencl",
                "cuda",
                "error",
            }
        ),
        "normalized_value": _COMMON_NORMALIZED_KEYS,
    },
    "foldingathome": {
        "raw_value": frozenset(
            {
                "cpus",
                "gpus",
                "os",
                "os_version",
                "slot",
                "status",
                "error",
                "cuda",
                "opencl",
            }
        ),
        "normalized_value": _COMMON_NORMALIZED_KEYS,
    },
}


def _error(code: str, path: str, detail: str | None = None) -> dict:
    entry: dict = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    return entry


def _is_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def _payload_size_bytes(value: Any) -> int:
    try:
        encoded = json.dumps(
            value, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
    except (TypeError, ValueError):
        encoded = b""
    return len(encoded)


def _payload_depth(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + max((_payload_depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((_payload_depth(v) for v in value), default=0)
    return 0


def validate_observation(observation: Any, *, source: str) -> dict:
    """Validate one observation; returns {"valid": bool, "errors": [...]}.

    `source` selects the per-source payload schema (registered adapter name).
    The input is never modified and no values are defaulted.
    """
    if not isinstance(observation, dict):
        return {
            "valid": False,
            "errors": [
                _error("invalid_type", "$", "observation must be an object")
            ],
        }

    errors: list[dict] = []
    schema = SOURCE_PAYLOAD_SCHEMAS.get(source)
    if schema is None:
        errors.append(
            _error("unsupported_source", "source", f"unregistered source: {source!r}")
        )

    for key in observation:
        if key not in ENVELOPE_FIELDS:
            errors.append(
                _error(
                    "unknown_extension",
                    key,
                    "unknown envelope field; never silently dropped",
                )
            )

    for field in ENVELOPE_REQUIRED:
        if field not in observation:
            errors.append(
                _error("missing_field", field, "missing value is never invented")
            )

    for field in ("source_id", "device_id", "observation_id"):
        value = observation.get(field)
        if value is not None and not _is_uuid(value):
            errors.append(_error("invalid_uuid", field, f"bad UUID: {value!r}"))

    catalog_id = observation.get("catalog_id")
    if catalog_id is not None and not _is_uuid(catalog_id):
        errors.append(_error("invalid_uuid", "catalog_id", f"bad UUID: {catalog_id!r}"))

    source_record_id = observation.get("source_record_id")
    if source_record_id is not None:
        if not isinstance(source_record_id, str) or not source_record_id.strip():
            errors.append(_error("invalid_value", "source_record_id", "must be a non-empty string"))
        elif len(source_record_id) > MAX_SOURCE_RECORD_ID_LENGTH:
            errors.append(_error("invalid_value", "source_record_id", "exceeds 256 characters"))

    collector_version = observation.get("collector_version")
    if collector_version is not None:
        if not isinstance(collector_version, str) or not collector_version.strip():
            errors.append(_error("invalid_value", "collector_version", "must be a non-empty string"))

    schema_version = observation.get("schema_version")
    if schema_version is not None:
        if not isinstance(schema_version, str):
            errors.append(_error("invalid_type", "schema_version", "must be a string"))
        elif schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            errors.append(
                _error(
                    "unsupported_schema_version",
                    "schema_version",
                    f"{schema_version!r} is not supported (supported: {', '.join(SUPPORTED_SCHEMA_VERSIONS)})",
                )
            )

    observed_at = _parse_utc(observation.get("observed_at"))
    ingested_at = _parse_utc(observation.get("ingested_at"))
    if "observed_at" in observation and observed_at is None:
        errors.append(_error("invalid_timestamp", "observed_at", "must be ISO-8601 UTC"))
    if "ingested_at" in observation and ingested_at is None:
        errors.append(_error("invalid_timestamp", "ingested_at", "must be ISO-8601 UTC"))
    if observed_at is not None and ingested_at is not None and ingested_at < observed_at:
        errors.append(
            _error(
                "timestamp_skew",
                "ingested_at",
                "ingested_at precedes observed_at; valid timestamps are retained, skew is reported",
            )
        )

    match_confidence = observation.get("match_confidence")
    if match_confidence is not None:
        if isinstance(match_confidence, bool) or not isinstance(match_confidence, (int, float)):
            errors.append(_error("invalid_type", "match_confidence", "must be null or a number"))
        elif not 0.0 <= match_confidence <= 1.0:
            errors.append(_error("invalid_value", "match_confidence", "must be within [0, 1]"))

    raw_value = observation.get("raw_value")
    if raw_value is not None and not isinstance(raw_value, dict):
        errors.append(_error("invalid_type", "raw_value", "must be an object"))
    normalized_value = observation.get("normalized_value")
    if normalized_value is not None and not isinstance(normalized_value, dict):
        errors.append(_error("schema_mismatch", "normalized_value", "v1 envelope requires an object"))

    if schema is not None:
        for payload_name, payload, allowed in (
            ("raw_value", raw_value, schema["raw_value"]),
            ("normalized_value", normalized_value, schema["normalized_value"]),
        ):
            if not isinstance(payload, dict):
                continue
            size = _payload_size_bytes(payload)
            if size > MAX_PAYLOAD_BYTES:
                errors.append(
                    _error("payload_too_large", payload_name, f"{size} bytes exceeds {MAX_PAYLOAD_BYTES}")
                )
            depth = _payload_depth(payload)
            if depth > MAX_PAYLOAD_DEPTH:
                errors.append(
                    _error("payload_too_deep", payload_name, f"depth {depth} exceeds {MAX_PAYLOAD_DEPTH}")
                )
            for key in payload:
                if key not in allowed and key not in CONTROL_KEYS:
                    errors.append(
                        _error(
                            "unknown_extension",
                            f"{payload_name}.{key}",
                            "unknown payload field; never silently dropped",
                        )
                    )

        if isinstance(raw_value, dict):
            for key in CONTROL_KEYS:
                if key in raw_value:
                    errors.append(
                        _error(
                            "passive_phase1_violation",
                            f"raw_value.{key}",
                            "workload/control keys are rejected in Phase 1",
                        )
                    )

        if isinstance(normalized_value, dict):
            passive_only = normalized_value.get("passive_only")
            if passive_only is not None and passive_only is not True:
                errors.append(
                    _error(
                        "passive_phase1_violation",
                        "normalized_value.passive_only",
                        "Phase 1 requires passive_only: true",
                    )
                )

            field_name = normalized_value.get("field_name")
            if field_name is not None and (
                not isinstance(field_name, str) or not field_name.strip()
            ):
                errors.append(_error("invalid_value", "normalized_value.field_name", "must be a non-empty string"))

            value_state = normalized_value.get("value_state")
            if value_state is not None and value_state not in VALUE_STATES:
                errors.append(_error("invalid_value", "normalized_value.value_state", f"must be one of {sorted(VALUE_STATES)}"))

            permission_state = normalized_value.get("permission_state")
            if permission_state is not None and permission_state not in PERMISSION_STATES:
                errors.append(_error("invalid_value", "normalized_value.permission_state", f"must be one of {sorted(PERMISSION_STATES)}"))

            specificity = normalized_value.get("specificity")
            if specificity is not None and specificity not in SPECIFICITY_LEVELS:
                errors.append(_error("invalid_value", "normalized_value.specificity", f"must be one of {sorted(SPECIFICITY_LEVELS)}"))

            derived_from = normalized_value.get("derived_from_record_id")
            if derived_from is not None and not isinstance(derived_from, str):
                errors.append(_error("invalid_type", "normalized_value.derived_from_record_id", "must be null or a string"))

            lineage_group = normalized_value.get("lineage_group")
            if lineage_group is not None and not isinstance(lineage_group, str):
                errors.append(_error("invalid_type", "normalized_value.lineage_group", "must be a string"))

            explicitly_unknown = (
                value_state in ("unknown", "unavailable")
                or permission_state in ("denied", "restricted")
            )
            if explicitly_unknown and normalized_value.get("value") is not None:
                errors.append(
                    _error(
                        "explicit_unknown_requires_null",
                        "normalized_value.value",
                        "unknown/unavailable or denied/restricted fields must stay null; never coerced to false or 0",
                    )
                )

    quality = observation.get("quality")
    if quality is not None:
        if not isinstance(quality, dict):
            errors.append(_error("invalid_type", "quality", "must be an object"))
        else:
            for key in quality:
                if key not in ("state", "reasons"):
                    errors.append(_error("unknown_extension", f"quality.{key}", "unknown quality field"))
            state = quality.get("state")
            if state is not None and state not in QUALITY_STATES:
                errors.append(_error("invalid_value", "quality.state", f"must be one of {sorted(QUALITY_STATES)}"))
            reasons = quality.get("reasons")
            if reasons is not None:
                if not isinstance(reasons, list) or not all(
                    isinstance(item, str) and item.strip() for item in reasons
                ):
                    errors.append(_error("invalid_value", "quality.reasons", "must be a list of non-empty strings"))

    return {"valid": not errors, "errors": errors}
