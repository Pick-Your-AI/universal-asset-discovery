"""Benchmark normalization contract (UAD-E06-WP05-T01, #444).

Normalize already-existing measurements only. Standard library only;
Python 3.12+. Passive Phase 1: synthetic replay with no workload,
credentials, live endpoints or execution claim.

Rules:

* Normalization is a pure transform over an admitted observation. The
  contract has no measurement trigger: any ``measure``/``schedule``
  operation refuses with ``unknown_operation``.
* Every normalized reading captures metric ID, unit, source name/version,
  workload, device UUID, conditions and the original observation time.
  Original observation time, ingestion time, device UUID, source record
  and adapter/schema versions are preserved byte-for-byte on every
  admitted observation.
* FLOP rates normalize to base FLOPS with an explicit scale factor
  (MFLOPS/GFLOPS/TFLOPS/...). Comparable readings share
  metric/workload/unit semantics through the ``comparable_key``.
* FAH credit and BOINC throughput are never interchangeable: credit
  readings normalize as ``credit_preserved`` and throughput readings as
  ``throughput_preserved``; their comparable keys stay distinct.
* Unrecognized units normalize as ``unit_unrecognized`` and keep raw
  value and unit as evidence. Old undated measurements normalize as
  ``undated_preserved``; no time is fabricated.
* Negative and NaN values refuse with ``invalid_measurement_value``.
* Fixture tests verify contract mechanics only; no execution claim.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"

FLOP_RATE_SCALES: dict[str, tuple[float, str]] = {
    "FLOPS": (1.0, "FLOPS"),
    "KFLOPS": (1e3, "FLOPS"),
    "MFLOPS": (1e6, "FLOPS"),
    "GFLOPS": (1e9, "FLOPS"),
    "TFLOPS": (1e12, "FLOPS"),
    "PFLOPS": (1e15, "FLOPS"),
}

CREDIT_UNITS = frozenset({"CREDIT", "FAHCREDIT"})
THROUGHPUT_UNITS = frozenset({
    "THROUGHPUT", "BOINCTHROUGHPUT", "WORKUNITSPERDAY", "WU/DAY", "TASKSPERDAY",
})

PRESERVED_FIELDS = (
    "observed_at",
    "ingested_at",
    "device_uuid",
    "source_record",
    "adapter_version",
    "schema_version",
)


def _normalize_unit(unit: str) -> str:
    return unit.strip().upper().replace("-", "").replace(" ", "")


def _value_is_finite(value: Any) -> bool:
    if not isinstance(value, (int, float)):
        return False
    if isinstance(value, bool):
        return False
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return False
    return True


@dataclass
class BenchmarkNormalizer:
    """Pure normalizer over admitted benchmark observations."""

    normalized: list[dict[str, Any]] = field(default_factory=list)

    def normalize(self, operation: dict[str, Any]) -> dict[str, Any]:
        measurement = operation.get("measurement")
        if not isinstance(measurement, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        metric_id = str(measurement.get("metric_id") or "")
        value = measurement.get("value")
        unit = measurement.get("unit")
        workload = measurement.get("workload")
        device_uuid = measurement.get("device_uuid")
        source = measurement.get("source")
        if not metric_id or not isinstance(unit, str) or not isinstance(source, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        if not _value_is_finite(value):
            return {"disposition": "refused", "reason": "invalid_measurement_value"}
        if value < 0:
            return {"disposition": "refused", "reason": "invalid_measurement_value"}
        assert isinstance(value, (int, float)) and not isinstance(value, bool)
        observed_at = measurement.get("observed_at")
        normalized_unit = _normalize_unit(unit)
        raw_evidence: dict[str, Any] = {
            "raw_value": value,
            "raw_unit": unit,
        }
        normalized_value: float = float(value)
        if normalized_unit in FLOP_RATE_SCALES:
            scale, base_unit = FLOP_RATE_SCALES[normalized_unit]
            kind = "flop_rate_normalized"
            normalized_value = float(value) * scale
            final_unit = base_unit
            scale_factor: float | None = scale
        elif normalized_unit in CREDIT_UNITS:
            kind = "credit_preserved"
            final_unit = "credit"
            scale_factor = None
        elif normalized_unit in THROUGHPUT_UNITS:
            kind = "throughput_preserved"
            final_unit = "throughput"
            scale_factor = None
        else:
            kind = "unit_unrecognized"
            final_unit = unit
            scale_factor = None
        if not observed_at:
            kind = "undated_preserved"
            final_unit = unit
            normalized_value = float(value)
            scale_factor = None
        comparable_key = (
            f"{metric_id}|{workload if workload else 'none'}|{final_unit.lower()}"
        )
        record = {
            "metric_id": metric_id,
            "value": value,
            "unit": unit,
            "workload": workload,
            "device_uuid": device_uuid,
            "conditions": measurement.get("conditions"),
            "observed_at": observed_at,
            "source": dict(source),
            "normalized": {
                "kind": kind,
                "normalized_value": normalized_value,
                "normalized_unit": final_unit,
                "scale_factor": scale_factor,
                "raw_evidence": raw_evidence,
            },
            "comparable_key": comparable_key,
        }
        for field_name in PRESERVED_FIELDS:
            if field_name in measurement:
                record[field_name] = measurement[field_name]
        self.normalized.append(record)
        return {"disposition": "accepted", "reason": "ok", "reading": dict(record)}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "normalize":
            return self.normalize(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
