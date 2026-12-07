"""Staged capacity model & doc-parity verifier for UAD-E17-WP20-T01 (#1297).

Stdlib-only Python 3.12+ module implementing:
  - Strict epistemic labeling (`input`, `measured`, `estimate`) with explicit
    units, source traceability, and `unverified_fields`.
  - Three-collection isolation (`user_data` vs tenant-free `hardware_catalog`
    and `software_catalog`), failing closed on unit/tenant identifiers inside
    catalog structures or raw payloads exceeding `limits.max_payload_bytes`.
  - Passive-discovery-only and separate compute opt-in enforcement.
  - Staged capacity calculations separating steady/peak/catch-up/combined
    burst+catch-up event rates, raw payload retention vs normalized record
    growth, index overhead, backup overhead, per-stage saturation constraints,
    and headroom margins.
  - Normative markdown table extraction and doc-sync parity checks against
    `docs/operations/capacity-envelope.md` and
    `tests/fixtures/operations/e17-wp20-capacity-envelope.json`.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DOC_PATH = ROOT / "docs" / "operations" / "capacity-envelope.md"
DEFAULT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "operations" / "e17-wp20-capacity-envelope.json"

SECONDS_PER_DAY = 86_400.0
BYTES_PER_GIB = float(1024**3)
MAX_PAYLOAD_BYTES_CAP = 262_144  # 256 KiB provisional ceiling (docs/security/architecture.md)

ALLOWED_LABEL_KINDS = frozenset({"input", "measured", "estimate"})
ALLOWED_SCENARIO_STATUSES = frozenset({"healthy", "warning_low_headroom", "saturated"})

FORBIDDEN_CATALOG_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "user_id",
        "subject_id",
        "serial_number",
        "unit_serial",
        "raw_value",
        "raw_payload",
    }
)

ERROR_CODES = frozenset(
    {
        "invalid_parameter_unit",
        "missing_label_classification",
        "payload_cap_exceeded",
        "collection_boundary_violation",
        "compute_opt_in_required",
        "non_synthetic_fixture_rejected",
        "missing_lineage_or_traceability",
        "saturation_ceiling_exceeded",
        "doc_parity_mismatch",
    }
)


class CapacityModelError(ValueError):
    """Fail-closed domain error carrying a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"Unknown capacity error code: {code}")
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class LabeledValue:
    """A numeric capacity quantity tagged with epistemic label, unit, and source."""

    value: float
    unit: str
    label_kind: str
    source_ref: str
    unverified: bool = False

    def __post_init__(self) -> None:
        if self.label_kind not in ALLOWED_LABEL_KINDS:
            raise CapacityModelError(
                "missing_label_classification",
                f"label_kind must be one of {sorted(ALLOWED_LABEL_KINDS)}, got {self.label_kind!r}",
            )
        if not self.unit or not isinstance(self.unit, str):
            raise CapacityModelError("invalid_parameter_unit", "unit must be a non-empty string")
        if not self.source_ref or not isinstance(self.source_ref, str):
            raise CapacityModelError(
                "missing_lineage_or_traceability",
                "source_ref must be a non-empty traceability reference",
            )


def _require_non_negative_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CapacityModelError("invalid_parameter_unit", f"{name} must be numeric, got {type(value).__name__}")
    num = float(value)
    if num < 0.0:
        raise CapacityModelError("invalid_parameter_unit", f"{name} must be >= 0, got {num}")
    return num


def _require_positive_number(value: Any, name: str) -> float:
    num = _require_non_negative_number(value, name)
    if num <= 0.0:
        raise CapacityModelError("invalid_parameter_unit", f"{name} must be > 0, got {num}")
    return num


def _scan_forbidden_keys(obj: Any, path: str = "root") -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if str(key) in FORBIDDEN_CATALOG_KEYS:
                raise CapacityModelError(
                    "collection_boundary_violation",
                    f"forbidden unit/tenant key '{key}' found inside catalog scope at {path}.{key}",
                )
            _scan_forbidden_keys(val, f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_forbidden_keys(item, f"{path}[{idx}]")


def validate_fixture_envelope(fixture: dict[str, Any]) -> None:
    """Validate synthetic-only, passive-discovery, three-collection, and lineage rules."""
    if fixture.get("synthetic_only") is not True:
        raise CapacityModelError(
            "non_synthetic_fixture_rejected",
            "fixture must declare synthetic_only=true",
        )
    if fixture.get("real_tenant_telemetry_used") is not False:
        raise CapacityModelError(
            "non_synthetic_fixture_rejected",
            "fixture must declare real_tenant_telemetry_used=false",
        )
    if fixture.get("operational_approval_granted") is not False:
        raise CapacityModelError(
            "non_synthetic_fixture_rejected",
            "synthetic capacity model must keep operational_approval_granted=false",
        )
    if fixture.get("passive_discovery_only") is not True:
        raise CapacityModelError(
            "compute_opt_in_required",
            "capacity model scope must enforce passive_discovery_only=true",
        )
    if fixture.get("compute_opt_in_default") is not False:
        raise CapacityModelError(
            "compute_opt_in_required",
            "compute_opt_in_default must be false",
        )
    if fixture.get("boinc_fah_execution_controls") != "absent":
        raise CapacityModelError(
            "compute_opt_in_required",
            "boinc_fah_execution_controls must be 'absent'",
        )

    catalog = fixture.get("catalog_baseline")
    if not isinstance(catalog, dict):
        raise CapacityModelError(
            "collection_boundary_violation",
            "catalog_baseline must be present as a tenant-free dict",
        )
    if catalog.get("tenant_free") is not True:
        raise CapacityModelError(
            "collection_boundary_violation",
            "catalog_baseline must declare tenant_free=true",
        )
    if set(catalog.get("schemas", [])) != {"hardware_catalog", "software_catalog"}:
        raise CapacityModelError(
            "collection_boundary_violation",
            "catalog_baseline.schemas must equal ['hardware_catalog', 'software_catalog']",
        )
    _scan_forbidden_keys(catalog, "catalog_baseline")

    param_catalog = fixture.get("parameter_catalog")
    if not isinstance(param_catalog, list) or not param_catalog:
        raise CapacityModelError(
            "missing_label_classification",
            "parameter_catalog must be a non-empty list",
        )
    for entry in param_catalog:
        if entry.get("label_kind") not in ALLOWED_LABEL_KINDS:
            raise CapacityModelError(
                "missing_label_classification",
                f"parameter {entry.get('parameter_id')!r} has invalid label_kind {entry.get('label_kind')!r}",
            )
        if not entry.get("unit"):
            raise CapacityModelError(
                "invalid_parameter_unit",
                f"parameter {entry.get('parameter_id')!r} is missing unit",
            )
        if not entry.get("source_ref"):
            raise CapacityModelError(
                "missing_lineage_or_traceability",
                f"parameter {entry.get('parameter_id')!r} is missing source_ref",
            )

    baselines = fixture.get("measured_synthetic_baselines")
    if not isinstance(baselines, dict) or not baselines:
        raise CapacityModelError(
            "missing_lineage_or_traceability",
            "measured_synthetic_baselines must be a non-empty mapping",
        )
    for phase_id, baseline in baselines.items():
        if baseline.get("label_kind") != "measured":
            raise CapacityModelError(
                "missing_label_classification",
                f"baseline {phase_id!r} must have label_kind='measured'",
            )
        lineage = baseline.get("lineage")
        if not isinstance(lineage, dict) or not lineage.get("source_id") or not lineage.get("schema_version"):
            raise CapacityModelError(
                "missing_lineage_or_traceability",
                f"baseline {phase_id!r} missing required lineage metadata",
            )
        unverified = baseline.get("unverified_fields")
        if not isinstance(unverified, list):
            raise CapacityModelError(
                "missing_lineage_or_traceability",
                f"baseline {phase_id!r} must declare explicit unverified_fields list",
            )


def _validate_labeled_inputs(inputs: dict[str, Any], measured: dict[str, Any]) -> None:
    required_input_fields = (
        "devices",
        "sources_per_device",
        "steady_events_per_source_day",
        "peak_multiplier",
        "catchup_multiplier",
        "raw_retention_days",
        "normalized_retention_days",
        "backup_retention_days",
        "index_overhead_ratio",
        "backup_overhead_ratio",
        "target_headroom_pct",
    )
    labels = inputs.get("labels", {})
    for field in required_input_fields:
        if field not in inputs:
            raise CapacityModelError("invalid_parameter_unit", f"missing input field '{field}'")
        if labels.get(field) != "input":
            raise CapacityModelError(
                "missing_label_classification",
                f"input field '{field}' must be explicitly labeled 'input'",
            )

    if measured.get("label_kind") != "measured":
        raise CapacityModelError(
            "missing_label_classification",
            "measured baseline must carry label_kind='measured'",
        )

    compute_fraction = inputs.get("compute_opt_in_fraction", 0.0)
    compute_enabled = inputs.get("compute_opt_in_enabled", False)
    if float(compute_fraction) > 0.0 and compute_enabled is not True:
        raise CapacityModelError(
            "compute_opt_in_required",
            "compute_opt_in_fraction > 0 requires explicit compute_opt_in_enabled=true",
        )


def compute_catalog_storage(catalog_baseline: dict[str, Any]) -> dict[str, Any]:
    """Compute tenant-free hardware_catalog + software_catalog storage footprint."""
    _scan_forbidden_keys(catalog_baseline, "catalog_baseline")
    if catalog_baseline.get("tenant_free") is not True:
        raise CapacityModelError(
            "collection_boundary_violation",
            "catalog_baseline must declare tenant_free=true",
        )
    hw_bytes = _require_non_negative_number(
        catalog_baseline["hardware_catalog_base_bytes"], "hardware_catalog_base_bytes"
    )
    sw_bytes = _require_non_negative_number(
        catalog_baseline["software_catalog_base_bytes"], "software_catalog_base_bytes"
    )
    idx_ratio = _require_non_negative_number(
        catalog_baseline["catalog_index_overhead_ratio"], "catalog_index_overhead_ratio"
    )
    total_bytes = (hw_bytes + sw_bytes) * (1.0 + idx_ratio)
    return {
        "label_kind": "estimate",
        "hardware_catalog_bytes": hw_bytes,
        "software_catalog_bytes": sw_bytes,
        "catalog_total_bytes": total_bytes,
        "catalog_total_gib": round(total_bytes / BYTES_PER_GIB, 4),
    }


def compute_scenario_capacity(
    scenario: dict[str, Any],
    measured_baselines: dict[str, Any],
    catalog_baseline: dict[str, Any],
    *,
    max_payload_bytes_cap: int = MAX_PAYLOAD_BYTES_CAP,
) -> dict[str, Any]:
    """Recompute all staged capacity metrics from scenario inputs and measured synthetic rates."""
    inputs = scenario["inputs"]
    phase_id = scenario["source_phase"]
    if phase_id not in measured_baselines:
        raise CapacityModelError(
            "missing_lineage_or_traceability",
            f"unknown source_phase {phase_id!r}",
        )
    measured = measured_baselines[phase_id]
    _validate_labeled_inputs(inputs, measured)

    devices = _require_non_negative_number(inputs["devices"], "devices")
    sources_per_device = _require_non_negative_number(inputs["sources_per_device"], "sources_per_device")
    steady_events_per_source_day = _require_non_negative_number(
        inputs["steady_events_per_source_day"], "steady_events_per_source_day"
    )
    peak_multiplier = _require_non_negative_number(inputs["peak_multiplier"], "peak_multiplier")
    catchup_multiplier = _require_non_negative_number(inputs["catchup_multiplier"], "catchup_multiplier")
    if peak_multiplier < 1.0:
        raise CapacityModelError("invalid_parameter_unit", "peak_multiplier must be >= 1.0")
    if catchup_multiplier < 1.0:
        raise CapacityModelError("invalid_parameter_unit", "catchup_multiplier must be >= 1.0")

    raw_retention_days = _require_non_negative_number(inputs["raw_retention_days"], "raw_retention_days")
    normalized_retention_days = _require_non_negative_number(
        inputs["normalized_retention_days"], "normalized_retention_days"
    )
    backup_retention_days = _require_non_negative_number(inputs["backup_retention_days"], "backup_retention_days")
    index_overhead_ratio = _require_non_negative_number(inputs["index_overhead_ratio"], "index_overhead_ratio")
    backup_overhead_ratio = _require_non_negative_number(inputs["backup_overhead_ratio"], "backup_overhead_ratio")
    target_headroom_pct = _require_non_negative_number(inputs["target_headroom_pct"], "target_headroom_pct")

    raw_event_bytes = _require_positive_number(measured["raw_event_bytes"], "raw_event_bytes")
    if raw_event_bytes > float(max_payload_bytes_cap):
        raise CapacityModelError(
            "payload_cap_exceeded",
            f"raw_event_bytes {raw_event_bytes} exceeds cap {max_payload_bytes_cap}",
        )
    normalized_record_bytes = _require_positive_number(
        measured["normalized_record_bytes"], "normalized_record_bytes"
    )

    # Throughput stage calculations (no double counting across fan-out & payload size)
    active_source_streams = devices * sources_per_device
    steady_events_per_day = active_source_streams * steady_events_per_source_day
    steady_eps = steady_events_per_day / SECONDS_PER_DAY
    peak_eps = steady_eps * peak_multiplier
    catchup_eps = steady_eps * catchup_multiplier
    # Combined burst + catch-up removes the overlapping 1.0x steady baseline once.
    combined_multiplier = peak_multiplier + catchup_multiplier - 1.0
    combined_burst_catchup_eps = steady_eps * combined_multiplier

    steady_raw_bytes_per_sec = steady_eps * raw_event_bytes
    peak_raw_bytes_per_sec = peak_eps * raw_event_bytes
    combined_raw_bytes_per_sec = combined_burst_catchup_eps * raw_event_bytes

    # Storage calculations inside user_data (raw retention separated from normalized growth)
    raw_daily_bytes = steady_events_per_day * raw_event_bytes
    raw_retained_bytes = raw_daily_bytes * raw_retention_days

    normalized_daily_bytes = steady_events_per_day * normalized_record_bytes
    normalized_retained_bytes = normalized_daily_bytes * normalized_retention_days

    userdata_active_bytes = raw_retained_bytes + normalized_retained_bytes
    userdata_index_bytes = userdata_active_bytes * index_overhead_ratio
    userdata_indexed_bytes = userdata_active_bytes + userdata_index_bytes

    if devices == 0.0 or steady_events_per_day == 0.0:
        backup_bytes = 0.0
    else:
        backup_daily_delta = (raw_daily_bytes + normalized_daily_bytes) * (1.0 + index_overhead_ratio)
        backup_bytes = (userdata_indexed_bytes + backup_daily_delta * backup_retention_days) * backup_overhead_ratio

    total_userdata_bytes = userdata_indexed_bytes + backup_bytes

    catalog_info = compute_catalog_storage(catalog_baseline)
    total_platform_bytes = total_userdata_bytes + catalog_info["catalog_total_bytes"]

    # Stage saturation & headroom evaluation
    ceilings = scenario["ceilings"]
    ingest_eps_ceiling = _require_positive_number(ceilings["ingest_eps_ceiling"], "ingest_eps_ceiling")
    ingest_bps_ceiling = _require_positive_number(
        ceilings["ingest_bytes_per_sec_ceiling"], "ingest_bytes_per_sec_ceiling"
    )
    worker_eps_ceiling = _require_positive_number(ceilings["worker_eps_ceiling"], "worker_eps_ceiling")
    db_write_eps_ceiling = _require_positive_number(ceilings["db_write_eps_ceiling"], "db_write_eps_ceiling")
    storage_bytes_ceiling = _require_positive_number(ceilings["storage_bytes_ceiling"], "storage_bytes_ceiling")

    stage_demands = {
        "ingest_eps": (combined_burst_catchup_eps, ingest_eps_ceiling),
        "ingest_bytes_per_sec": (combined_raw_bytes_per_sec, ingest_bps_ceiling),
        "worker_eps": (combined_burst_catchup_eps, worker_eps_ceiling),
        "db_write_eps": (combined_burst_catchup_eps, db_write_eps_ceiling),
        "storage_bytes": (total_platform_bytes, storage_bytes_ceiling),
    }

    stage_metrics: dict[str, dict[str, Any]] = {}
    binding_constraint = ""
    max_utilization = -1.0
    for constraint_name, (demand, ceiling) in stage_demands.items():
        utilization_pct = (demand / ceiling) * 100.0
        headroom_pct = 100.0 - utilization_pct
        stage_metrics[constraint_name] = {
            "label_kind": "estimate",
            "demand": round(demand, 6),
            "ceiling": round(ceiling, 6),
            "utilization_pct": round(utilization_pct, 2),
            "headroom_pct": round(headroom_pct, 2),
        }
        if utilization_pct > max_utilization:
            max_utilization = utilization_pct
            binding_constraint = constraint_name

    min_headroom_pct = round(100.0 - max_utilization, 2)
    if min_headroom_pct < 0.0:
        status = "saturated"
    elif min_headroom_pct < target_headroom_pct:
        status = "warning_low_headroom"
    else:
        status = "healthy"

    return {
        "scenario_id": scenario["scenario_id"],
        "source_phase": phase_id,
        "output_labels": {
            "steady_eps": "estimate",
            "peak_eps": "estimate",
            "catchup_eps": "estimate",
            "combined_burst_catchup_eps": "estimate",
            "raw_retained_gib": "estimate",
            "normalized_retained_gib": "estimate",
            "index_gib": "estimate",
            "backup_gib": "estimate",
            "total_userdata_gib": "estimate",
            "catalog_gib": "estimate",
            "total_platform_gib": "estimate",
            "saturation_constraint": "estimate",
            "headroom_pct": "estimate",
        },
        "active_source_streams": round(active_source_streams, 2),
        "steady_events_per_day": round(steady_events_per_day, 2),
        "steady_eps": round(steady_eps, 4),
        "peak_eps": round(peak_eps, 4),
        "catchup_eps": round(catchup_eps, 4),
        "combined_burst_catchup_eps": round(combined_burst_catchup_eps, 4),
        "steady_raw_bytes_per_sec": round(steady_raw_bytes_per_sec, 2),
        "peak_raw_bytes_per_sec": round(peak_raw_bytes_per_sec, 2),
        "combined_raw_bytes_per_sec": round(combined_raw_bytes_per_sec, 2),
        "raw_retained_bytes": round(raw_retained_bytes, 2),
        "normalized_retained_bytes": round(normalized_retained_bytes, 2),
        "index_bytes": round(userdata_index_bytes, 2),
        "backup_bytes": round(backup_bytes, 2),
        "total_userdata_bytes": round(total_userdata_bytes, 2),
        "catalog_total_bytes": round(catalog_info["catalog_total_bytes"], 2),
        "total_platform_bytes": round(total_platform_bytes, 2),
        "raw_retained_gib": round(raw_retained_bytes / BYTES_PER_GIB, 4),
        "normalized_retained_gib": round(normalized_retained_bytes / BYTES_PER_GIB, 4),
        "index_gib": round(userdata_index_bytes / BYTES_PER_GIB, 4),
        "backup_gib": round(backup_bytes / BYTES_PER_GIB, 4),
        "total_userdata_gib": round(total_userdata_bytes / BYTES_PER_GIB, 4),
        "catalog_gib": catalog_info["catalog_total_gib"],
        "total_platform_gib": round(total_platform_bytes / BYTES_PER_GIB, 4),
        "saturation_constraint": binding_constraint,
        "headroom_pct": min_headroom_pct,
        "status": status,
        "stage_metrics": stage_metrics,
    }


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of row dicts."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    pattern = re.compile(re.escape(begin) + r"\s*(.*?)\s*" + re.escape(end), re.DOTALL)
    match = pattern.search(markdown_text)
    if match is None:
        raise CapacityModelError("doc_parity_mismatch", f"Missing markdown table markers for '{marker}'")

    lines = [line.strip() for line in match.group(1).splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise CapacityModelError("doc_parity_mismatch", f"Markdown table '{marker}' must have header, separator, and rows")

    def split_row(row_line: str) -> list[str]:
        cells = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = split_row(data_line)
        if len(values) != len(headers):
            raise CapacityModelError(
                "doc_parity_mismatch",
                f"Row width mismatch in '{marker}': expected {len(headers)}, got {len(values)}",
            )
        rows.append(dict(zip(headers, values)))
    return rows


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify exact doc-sync parity between markdown worksheet and recomputed fixture outputs."""
    errors: list[str] = []

    param_rows = parse_markdown_table(markdown_text, "parameter-catalog")
    doc_params = {row["Parameter ID"]: row for row in param_rows}
    for entry in fixture["parameter_catalog"]:
        pid = entry["parameter_id"]
        if pid not in doc_params:
            errors.append(f"parameter_catalog missing '{pid}' in markdown")
            continue
        row = doc_params[pid]
        if row["Label"] != entry["label_kind"]:
            errors.append(f"parameter '{pid}' label mismatch: doc={row['Label']} fixture={entry['label_kind']}")
        if row["Unit"] != entry["unit"]:
            errors.append(f"parameter '{pid}' unit mismatch: doc={row['Unit']} fixture={entry['unit']}")

    phase_rows = parse_markdown_table(markdown_text, "source-phase-rates")
    doc_phases = {row["Source Phase"]: row for row in phase_rows}
    for phase_id, baseline in fixture["measured_synthetic_baselines"].items():
        if phase_id not in doc_phases:
            errors.append(f"source-phase-rates missing '{phase_id}' in markdown")
            continue
        row = doc_phases[phase_id]
        if row["Label"] != baseline["label_kind"]:
            errors.append(f"phase '{phase_id}' label mismatch")
        if int(row["Raw Event Bytes"]) != int(baseline["raw_event_bytes"]):
            errors.append(f"phase '{phase_id}' raw_event_bytes mismatch")
        if int(row["Normalized Record Bytes"]) != int(baseline["normalized_record_bytes"]):
            errors.append(f"phase '{phase_id}' normalized_record_bytes mismatch")

    worksheet_rows = parse_markdown_table(markdown_text, "scenario-worksheet")
    doc_scenarios = {row["Scenario ID"]: row for row in worksheet_rows}
    for scenario in fixture["scenarios"]:
        sid = scenario["scenario_id"]
        if sid not in doc_scenarios:
            errors.append(f"scenario-worksheet missing '{sid}' in markdown")
            continue
        computed = compute_scenario_capacity(
            scenario,
            fixture["measured_synthetic_baselines"],
            fixture["catalog_baseline"],
        )
        row = doc_scenarios[sid]
        checks = (
            ("Devices", str(scenario["inputs"]["devices"])),
            ("Sources/Device", f"{scenario['inputs']['sources_per_device']:.1f}"),
            ("Steady EPS", f"{computed['steady_eps']:.4f}"),
            ("Combined Burst+Catch-Up EPS", f"{computed['combined_burst_catchup_eps']:.4f}"),
            ("Raw Retained (GiB)", f"{computed['raw_retained_gib']:.4f}"),
            ("Normalized Retained (GiB)", f"{computed['normalized_retained_gib']:.4f}"),
            ("Index (GiB)", f"{computed['index_gib']:.4f}"),
            ("Backup (GiB)", f"{computed['backup_gib']:.4f}"),
            ("Catalog (GiB)", f"{computed['catalog_gib']:.4f}"),
            ("Saturation Constraint", computed["saturation_constraint"]),
            ("Headroom (%)", f"{computed['headroom_pct']:.2f}"),
            ("Status", computed["status"]),
        )
        for col, expected_val in checks:
            if row.get(col) != expected_val:
                errors.append(f"scenario '{sid}' column '{col}' mismatch: doc={row.get(col)!r} computed={expected_val!r}")

    code_rows = parse_markdown_table(markdown_text, "failure-and-validation-codes")
    doc_codes = {row["Error Code"] for row in code_rows}
    if doc_codes != ERROR_CODES:
        errors.append(f"failure-and-validation-codes mismatch: doc={sorted(doc_codes)} code={sorted(ERROR_CODES)}")

    return errors


def main(argv: list[str] | None = None) -> int:
    """Recompute all fixture scenarios and verify doc parity."""
    _ = argv
    fixture = json.loads(DEFAULT_FIXTURE_PATH.read_text(encoding="utf-8"))
    validate_fixture_envelope(fixture)

    results = []
    for scenario in fixture["scenarios"]:
        computed = compute_scenario_capacity(
            scenario,
            fixture["measured_synthetic_baselines"],
            fixture["catalog_baseline"],
        )
        expected = scenario["expected_outputs"]
        for key, exp_val in expected.items():
            if computed[key] != exp_val:
                raise CapacityModelError(
                    "doc_parity_mismatch",
                    f"scenario {scenario['scenario_id']} mismatch on {key}: {computed[key]!r} != {exp_val!r}",
                )
        results.append(computed)

    doc_text = DEFAULT_DOC_PATH.read_text(encoding="utf-8")
    errors = verify_doc_parity(doc_text, fixture)
    if errors:
        for err in errors:
            print(f"PARITY ERROR: {err}", file=sys.stderr)
        return 1

    print(json.dumps({"verified_scenarios": len(results), "status": "ok"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
