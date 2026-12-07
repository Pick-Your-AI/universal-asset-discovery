"""Release-window performance comparison dashboard validator and evaluator
(UAD-E17-WP21-T01 #1298, ST01 #1363).

Python 3.12+ standard library only, 100% offline, synthetic fixtures only.

Key invariants:
- Validates `ops/observability/performance-dashboard.json` including panels for
  p50/p95/p99 ingestion and query latency, throughput, retry ratio, queue
  residence, sample size, and baseline version provenance.
- Labels p99 as `"insufficient"` (and suppresses numeric p99) whenever sample
  size falls below the recorded `sample_floors.p99_min_samples` floor.
- Distinguishes empty series (`sample_size == 0`, `"empty"`) and sparse
  intervals (`"unknown"`) from numerical zero; never coerces empty/missing
  series to `0.0`.
- Requires baselines to declare exact `workload` and `component_build`
  metadata and refuses workload mismatches or missing provenance fail-closed.
- Enforces three-collections isolation (`user_data`, `hardware_catalog`,
  `software_catalog`), passive discovery vs. compute opt-in separation, and
  closed-set low-cardinality labels (zero tenant/device/serial identifiers).
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import re
from typing import Any

DEFAULT_DASHBOARD_PATH = Path(__file__).resolve().with_name("performance-dashboard.json")
DEFAULT_FIXTURE_PATH = (
    Path(__file__).resolve().parents[2]
    / "tests"
    / "fixtures"
    / "observability"
    / "e17-wp21-performance-dashboard-fixtures.json"
)

THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)

REQUIRED_PANELS: tuple[str, ...] = (
    "ingestion_latency",
    "query_latency",
    "throughput",
    "retry_ratio",
    "queue_residence",
    "sample_size",
    "baseline_comparison",
)

ESSENTIAL_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "serial",
        "serial_number",
        "unit_serial",
        "user_id",
        "receipt_id",
        "source_record_id",
        "observation_id",
        "email",
        "ip_address",
        "hostname",
        "raw_value",
        "payload",
    }
)

REQUIRED_WORKLOAD_FIELDS: tuple[str, ...] = (
    "workload_id",
    "workload_profile",
    "target_ingestion_rps",
    "target_query_rps",
    "window_seconds",
)

REQUIRED_COMPONENT_BUILD_FIELDS: tuple[str, ...] = (
    "component",
    "component_version",
    "build_id",
    "pinned_commit",
    "pinned_image_digest",
    "schema_version",
    "collector_version",
)

REQUIRED_BASELINE_METRIC_DOMAINS: tuple[str, ...] = (
    "ingestion_latency",
    "query_latency",
    "throughput",
    "retry_ratio",
    "queue_residence",
)

_PINNED_HEX_EXEMPT_KEYS: frozenset[str] = frozenset(
    {"pinned_commit", "pinned_image_digest"}
)


class PerformanceDashboardError(ValueError):
    """Raised fail-closed when dashboard contract or evaluation invariants fail."""


def _is_finite_nonneg_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0.0
    )


def _is_pos_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _compile_forbidden_patterns(
    raw_patterns: dict[str, str],
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for pname, pat in raw_patterns.items():
        if not isinstance(pat, str) or not pat:
            raise PerformanceDashboardError(
                f"forbidden_value_patterns[{pname!r}] must be a non-empty string"
            )
        try:
            compiled.append((pname, re.compile(pat)))
        except re.error as exc:
            raise PerformanceDashboardError(
                f"forbidden_value_patterns[{pname!r}] invalid regex: {exc}"
            ) from exc
    return tuple(compiled)


def scan_for_forbidden_identifiers(
    payload: Any,
    *,
    forbidden_keys: frozenset[str],
    forbidden_patterns: tuple[tuple[str, re.Pattern[str]], ...],
) -> list[str]:
    """Recursively scan payload for forbidden keys or identifying value patterns."""
    findings: list[str] = []

    def _walk(node: Any, path: str, current_key: str = "") -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                key_str = str(key)
                if key_str in forbidden_keys:
                    findings.append(f"{path}.{key_str}: forbidden key {key_str!r}")
                _walk(val, f"{path}.{key_str}", key_str)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]", current_key)
        elif isinstance(node, str):
            for pname, rx in forbidden_patterns:
                if pname == "hex_digest_32" and current_key in _PINNED_HEX_EXEMPT_KEYS:
                    continue
                if rx.search(node):
                    findings.append(f"{path}: matched forbidden pattern {pname!r}")

    _walk(payload, "root")
    return findings


def validate_dashboard_contract(doc: dict[str, Any]) -> list[str]:
    """Validate structure, architectural policies, floors, baselines, and panels."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["dashboard root must be a JSON object"]

    required_top = (
        "schema_version",
        "contract_id",
        "work_item",
        "issue_number",
        "uid",
        "title",
        "synthetic_only",
        "operational_approval_granted",
        "three_collections_policy",
        "passive_discovery_policy",
        "sample_floors",
        "percentile_method",
        "traffic_markers",
        "global_limits",
        "allowed_labels",
        "forbidden_label_keys",
        "forbidden_value_patterns",
        "comparison_rules",
        "baselines",
        "panels",
    )
    for key in required_top:
        if key not in doc:
            errors.append(f"missing required top-level key {key!r}")
    if errors:
        return errors

    if doc.get("synthetic_only") is not True:
        errors.append("synthetic_only must be true")
    if doc.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted must be false")
    if doc.get("percentile_method") != "nearest_rank":
        errors.append("percentile_method must be 'nearest_rank'")

    tcp = doc["three_collections_policy"]
    if not isinstance(tcp, dict):
        errors.append("three_collections_policy must be an object")
    else:
        if tuple(tcp.get("independent_schemas", ())) != THREE_COLLECTIONS:
            errors.append(
                "three_collections_policy.independent_schemas must equal "
                "('user_data', 'hardware_catalog', 'software_catalog')"
            )
        if tcp.get("unit_records_collection") != "user_data":
            errors.append("unit_records_collection must be 'user_data'")
        if tcp.get("export_unit_identifiers_to_dashboard") is not False:
            errors.append("export_unit_identifiers_to_dashboard must be false")
        if tcp.get("preserve_source_payload_lineage") is not True:
            errors.append("preserve_source_payload_lineage must be true")
        if tcp.get("keep_unverified_fields_explicit") is not True:
            errors.append("keep_unverified_fields_explicit must be true")

    pdp = doc["passive_discovery_policy"]
    if not isinstance(pdp, dict):
        errors.append("passive_discovery_policy must be an object")
    else:
        for flag in (
            "passive_discovery_only",
            "compute_opt_in_required",
            "compute_workload_telemetry_requires_opt_in",
        ):
            if pdp.get(flag) is not True:
                errors.append(f"passive_discovery_policy.{flag} must be true")

    floors = doc["sample_floors"]
    if not isinstance(floors, dict):
        errors.append("sample_floors must be an object")
    else:
        p50_min = floors.get("p50_min_samples")
        p95_min = floors.get("p95_min_samples")
        p99_min = floors.get("p99_min_samples")
        sparse_min = floors.get("sparse_interval_min_samples")
        if not (_is_pos_int(p50_min) and _is_pos_int(p95_min) and _is_pos_int(p99_min)):
            errors.append("sample_floors p50/p95/p99 min samples must be positive ints")
        elif not (p50_min <= p95_min <= p99_min):
            errors.append("sample_floors must satisfy p50_min <= p95_min <= p99_min")
        if not _is_pos_int(sparse_min):
            errors.append("sample_floors.sparse_interval_min_samples must be a positive int")
        if floors.get("low_n_label") != "insufficient":
            errors.append("sample_floors.low_n_label must be 'insufficient'")
        if floors.get("empty_series_label") != "empty":
            errors.append("sample_floors.empty_series_label must be 'empty'")
        if floors.get("sparse_interval_label") != "unknown":
            errors.append("sample_floors.sparse_interval_label must be 'unknown'")
        if floors.get("never_coerce_missing_or_empty_to_zero") is not True:
            errors.append("sample_floors.never_coerce_missing_or_empty_to_zero must be true")

    limits = doc["global_limits"]
    if not isinstance(limits, dict):
        errors.append("global_limits must be an object")
    else:
        if not _is_pos_int(limits.get("max_labels_per_panel")):
            errors.append("global_limits.max_labels_per_panel must be a positive int")
        if not _is_pos_int(limits.get("max_label_value_length")):
            errors.append("global_limits.max_label_value_length must be a positive int")
        if limits.get("allow_unknown_label_keys") is not False:
            errors.append("global_limits.allow_unknown_label_keys must be false")
        if limits.get("allow_unknown_label_values") is not False:
            errors.append("global_limits.allow_unknown_label_values must be false")
        if limits.get("reject_identifying_values") is not True:
            errors.append("global_limits.reject_identifying_values must be true")

    forbidden_raw = doc["forbidden_label_keys"]
    if not isinstance(forbidden_raw, list) or not all(
        isinstance(k, str) and k for k in forbidden_raw
    ):
        errors.append("forbidden_label_keys must be a list of non-empty strings")
        forbidden_set: frozenset[str] = frozenset()
    else:
        forbidden_set = frozenset(forbidden_raw)
        missing_forb = sorted(ESSENTIAL_FORBIDDEN_KEYS - forbidden_set)
        if missing_forb:
            errors.append(f"forbidden_label_keys missing required keys: {missing_forb}")

    allowlist = doc["allowed_labels"]
    if not isinstance(allowlist, dict) or not allowlist:
        errors.append("allowed_labels must be a non-empty object")
        allowlist = {}
    else:
        for lkey, lvals in allowlist.items():
            if lkey in forbidden_set:
                errors.append(f"allowed_labels cannot contain forbidden key {lkey!r}")
            if not isinstance(lvals, list) or not lvals or not all(
                isinstance(v, str) and v for v in lvals
            ):
                errors.append(f"allowed_labels[{lkey!r}] must be a non-empty list of strings")

    raw_patterns = doc["forbidden_value_patterns"]
    compiled_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    if not isinstance(raw_patterns, dict) or not raw_patterns:
        errors.append("forbidden_value_patterns must be a non-empty object")
    else:
        try:
            compiled_patterns = _compile_forbidden_patterns(raw_patterns)
        except PerformanceDashboardError as exc:
            errors.append(str(exc))

    baselines = doc["baselines"]
    seen_baselines: set[str] = set()
    if not isinstance(baselines, list) or not baselines:
        errors.append("baselines must be a non-empty list")
    else:
        p99_floor = floors.get("p99_min_samples", 100) if isinstance(floors, dict) else 100
        for idx, base in enumerate(baselines):
            if not isinstance(base, dict):
                errors.append(f"baselines[{idx}] must be an object")
                continue
            bver = base.get("baseline_version")
            if not isinstance(bver, str) or not bver.strip():
                errors.append(f"baselines[{idx}]: missing non-empty baseline_version")
                continue
            if bver in seen_baselines:
                errors.append(f"duplicate baseline_version {bver!r}")
            seen_baselines.add(bver)
            if base.get("synthetic_only") is not True:
                errors.append(f"baseline {bver!r}: synthetic_only must be true")

            workload = base.get("workload")
            if not isinstance(workload, dict):
                errors.append(f"baseline {bver!r}: missing workload object")
            else:
                for wf in REQUIRED_WORKLOAD_FIELDS:
                    if wf not in workload or workload[wf] in (None, ""):
                        errors.append(f"baseline {bver!r}: workload missing {wf!r}")

            cbuild = base.get("component_build")
            if not isinstance(cbuild, dict):
                errors.append(f"baseline {bver!r}: missing component_build object")
            else:
                for cf in REQUIRED_COMPONENT_BUILD_FIELDS:
                    if not isinstance(cbuild.get(cf), str) or not cbuild[cf].strip():
                        errors.append(f"baseline {bver!r}: component_build missing {cf!r}")

            msum = base.get("metrics_summary")
            if not isinstance(msum, dict):
                errors.append(f"baseline {bver!r}: missing metrics_summary object")
            else:
                for dom in REQUIRED_BASELINE_METRIC_DOMAINS:
                    if dom not in msum or not isinstance(msum[dom], dict):
                        errors.append(f"baseline {bver!r}: metrics_summary missing {dom!r}")
                        continue
                    dom_obj = msum[dom]
                    nsamp = dom_obj.get("sample_size")
                    if not _is_pos_int(nsamp) or (
                        dom in ("ingestion_latency", "query_latency", "queue_residence")
                        and isinstance(p99_floor, int)
                        and nsamp < p99_floor
                    ):
                        errors.append(
                            f"baseline {bver!r}.{dom}: sample_size must meet p99_min_samples={p99_floor}"
                        )
                    if dom in ("ingestion_latency", "query_latency", "queue_residence"):
                        if dom_obj.get("p99_status") != "sufficient":
                            errors.append(f"baseline {bver!r}.{dom}: p99_status must be 'sufficient'")
                        for qk in ("p50", "p95", "p99"):
                            if not _is_finite_nonneg_number(dom_obj.get(qk)):
                                errors.append(f"baseline {bver!r}.{dom}: invalid {qk}")
                        if (
                            _is_finite_nonneg_number(dom_obj.get("p50"))
                            and _is_finite_nonneg_number(dom_obj.get("p95"))
                            and _is_finite_nonneg_number(dom_obj.get("p99"))
                            and not (dom_obj["p50"] <= dom_obj["p95"] <= dom_obj["p99"])
                        ):
                            errors.append(
                                f"baseline {bver!r}.{dom}: quantiles must satisfy p50 <= p95 <= p99"
                            )

    panels = doc["panels"]
    if not isinstance(panels, list) or not panels:
        errors.append("panels must be a non-empty list")
    else:
        seen_panel_keys: set[str] = set()
        max_labels = limits.get("max_labels_per_panel", 5) if isinstance(limits, dict) else 5
        for idx, panel in enumerate(panels):
            if not isinstance(panel, dict):
                errors.append(f"panels[{idx}] must be an object")
                continue
            pkey = panel.get("panel_key")
            if not isinstance(pkey, str) or not pkey:
                errors.append(f"panels[{idx}]: missing panel_key")
                continue
            if pkey in seen_panel_keys:
                errors.append(f"duplicate panel_key {pkey!r}")
            seen_panel_keys.add(pkey)
            if not isinstance(panel.get("unit"), str) or not panel["unit"]:
                errors.append(f"panel {pkey!r}: missing unit")
            req_fields = panel.get("required_fields")
            if not isinstance(req_fields, list) or not req_fields:
                errors.append(f"panel {pkey!r}: required_fields must be a non-empty list")
            plabels = panel.get("allowed_labels")
            if not isinstance(plabels, list) or not plabels:
                errors.append(f"panel {pkey!r}: allowed_labels must be a non-empty list")
            else:
                if isinstance(max_labels, int) and len(plabels) > max_labels:
                    errors.append(
                        f"panel {pkey!r}: len(allowed_labels)={len(plabels)} exceeds {max_labels}"
                    )
                for lk in plabels:
                    if lk in forbidden_set:
                        errors.append(f"panel {pkey!r}: forbidden label key {lk!r}")
                    if lk not in allowlist:
                        errors.append(f"panel {pkey!r}: label {lk!r} missing from allowed_labels")

        missing_panels = [pk for pk in REQUIRED_PANELS if pk not in seen_panel_keys]
        if missing_panels:
            errors.append(f"panels missing required panel_key entries: {missing_panels}")

    if compiled_patterns:
        leak_findings = scan_for_forbidden_identifiers(
            {"baselines": baselines, "panels": panels},
            forbidden_keys=forbidden_set,
            forbidden_patterns=compiled_patterns,
        )
        errors.extend(leak_findings)

    return errors


def load_performance_dashboard(
    path: Path | str = DEFAULT_DASHBOARD_PATH,
) -> dict[str, Any]:
    """Load and validate `ops/observability/performance-dashboard.json`."""
    raw = Path(path).read_text(encoding="utf-8")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PerformanceDashboardError(f"Invalid dashboard JSON: {exc}") from exc
    errors = validate_dashboard_contract(doc)
    if errors:
        raise PerformanceDashboardError("; ".join(errors))
    return doc


def _nearest_rank(sorted_values: list[float], quantile: float) -> float:
    idx = max(0, min(len(sorted_values) - 1, math.ceil(quantile * len(sorted_values)) - 1))
    return float(sorted_values[idx])


def compute_percentiles_from_samples(
    samples: list[int | float],
    *,
    p50_floor: int = 1,
    p95_floor: int = 20,
    p99_floor: int = 100,
    sparse_floor: int = 20,
    unit: str = "seconds",
) -> dict[str, Any]:
    """Compute p50/p95/p99 from raw sample list with strict floor and empty-series semantics.

    Never coerces empty series to 0.0 and marks p99 as `"insufficient"` whenever
    `len(samples) < p99_floor`.
    """
    if not isinstance(samples, list):
        raise PerformanceDashboardError("samples must be a list")

    cleaned: list[float] = []
    for idx, val in enumerate(samples):
        if not _is_finite_nonneg_number(val):
            raise PerformanceDashboardError(
                f"Sample[{idx}] must be a finite non-negative number, got {val!r}"
            )
        cleaned.append(float(val))

    n = len(cleaned)
    if n == 0:
        return {
            "unit": unit,
            "sample_size": 0,
            "series_state": "empty",
            "interval_status": "empty",
            "data_completeness": "unknown",
            "p50": None,
            "p95": None,
            "p99": None,
            "p50_status": "insufficient",
            "p95_status": "insufficient",
            "p99_status": "insufficient",
            "p99_label": "insufficient",
            "min": None,
            "max": None,
            "mean": None,
        }

    cleaned.sort()
    p50_ok = n >= p50_floor
    p95_ok = n >= p95_floor
    p99_ok = n >= p99_floor

    p50_val = round(_nearest_rank(cleaned, 0.50), 6) if p50_ok else None
    p95_val = round(_nearest_rank(cleaned, 0.95), 6) if p95_ok else None
    p99_val = round(_nearest_rank(cleaned, 0.99), 6) if p99_ok else None

    if n < sparse_floor:
        interval_status = "sparse"
        data_completeness = "unknown"
    elif n < p99_floor:
        interval_status = "low_n"
        data_completeness = "partial_low_n"
    else:
        interval_status = "complete"
        data_completeness = "complete"

    return {
        "unit": unit,
        "sample_size": n,
        "series_state": "present",
        "interval_status": interval_status,
        "data_completeness": data_completeness,
        "p50": p50_val,
        "p95": p95_val,
        "p99": p99_val,
        "p50_status": "sufficient" if p50_ok else "insufficient",
        "p95_status": "sufficient" if p95_ok else "insufficient",
        "p99_status": "sufficient" if p99_ok else "insufficient",
        "p99_label": "sufficient" if p99_ok else "insufficient",
        "min": round(cleaned[0], 6),
        "max": round(cleaned[-1], 6),
        "mean": round(sum(cleaned) / n, 6),
    }


def compute_percentiles_from_histogram(
    bucket_upper_bounds: list[int | float],
    bucket_counts: list[int],
    *,
    cumulative: bool = False,
    p50_floor: int = 1,
    p95_floor: int = 20,
    p99_floor: int = 100,
    sparse_floor: int = 20,
    unit: str = "seconds",
) -> dict[str, Any]:
    """Estimate p50/p95/p99 from histogram buckets with floor and empty-series enforcement.

    `bucket_upper_bounds` holds strictly increasing finite upper bounds `[b0, b1, ...]`.
    `bucket_counts` has length `len(bucket_upper_bounds) + 1` where the last slot is `+Inf`
    overflow (or `len(bucket_upper_bounds)` if no overflow slot is present).
    """
    if not isinstance(bucket_upper_bounds, list) or not bucket_upper_bounds:
        raise PerformanceDashboardError("bucket_upper_bounds must be a non-empty list")
    if not isinstance(bucket_counts, list) or len(bucket_counts) not in (
        len(bucket_upper_bounds),
        len(bucket_upper_bounds) + 1,
    ):
        raise PerformanceDashboardError(
            "bucket_counts length must match bucket_upper_bounds (+1 optional +Inf slot)"
        )

    bounds: list[float] = []
    prev_b = 0.0
    for b in bucket_upper_bounds:
        if not _is_finite_nonneg_number(b) or float(b) <= prev_b:
            raise PerformanceDashboardError(
                "bucket_upper_bounds must be strictly increasing finite positive numbers"
            )
        bounds.append(float(b))
        prev_b = float(b)

    for c in bucket_counts:
        if not isinstance(c, int) or isinstance(c, bool) or c < 0:
            raise PerformanceDashboardError(f"bucket count must be non-negative int, got {c!r}")

    if cumulative:
        per_bucket: list[int] = []
        prev_c = 0
        for c in bucket_counts:
            if c < prev_c:
                raise PerformanceDashboardError("cumulative bucket_counts must be non-decreasing")
            per_bucket.append(c - prev_c)
            prev_c = c
    else:
        per_bucket = list(bucket_counts)

    n = sum(per_bucket)
    if n == 0:
        return {
            "unit": unit,
            "sample_size": 0,
            "series_state": "empty",
            "interval_status": "empty",
            "data_completeness": "unknown",
            "p50": None,
            "p95": None,
            "p99": None,
            "p50_status": "insufficient",
            "p95_status": "insufficient",
            "p99_status": "insufficient",
            "p99_label": "insufficient",
        }

    def _hist_quantile(q: float) -> float:
        rank = q * n
        running = 0
        for idx, count in enumerate(per_bucket):
            if count == 0:
                continue
            next_running = running + count
            if next_running >= rank:
                lower = 0.0 if idx == 0 else bounds[idx - 1]
                upper = bounds[idx] if idx < len(bounds) else bounds[-1]
                frac = (rank - running) / count
                return round(lower + frac * (upper - lower), 6)
            running = next_running
        return round(bounds[-1], 6)

    p50_ok = n >= p50_floor
    p95_ok = n >= p95_floor
    p99_ok = n >= p99_floor

    if n < sparse_floor:
        interval_status = "sparse"
        data_completeness = "unknown"
    elif n < p99_floor:
        interval_status = "low_n"
        data_completeness = "partial_low_n"
    else:
        interval_status = "complete"
        data_completeness = "complete"

    return {
        "unit": unit,
        "sample_size": n,
        "series_state": "present",
        "interval_status": interval_status,
        "data_completeness": data_completeness,
        "p50": _hist_quantile(0.50) if p50_ok else None,
        "p95": _hist_quantile(0.95) if p95_ok else None,
        "p99": _hist_quantile(0.99) if p99_ok else None,
        "p50_status": "sufficient" if p50_ok else "insufficient",
        "p95_status": "sufficient" if p95_ok else "insufficient",
        "p99_status": "sufficient" if p99_ok else "insufficient",
        "p99_label": "sufficient" if p99_ok else "insufficient",
    }


def _evaluate_latency_input(
    spec: dict[str, Any],
    *,
    p50_floor: int,
    p95_floor: int,
    p99_floor: int,
    sparse_floor: int,
) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise PerformanceDashboardError("latency input must be an object")
    unit = str(spec.get("unit", "seconds"))
    if unit != "seconds":
        raise PerformanceDashboardError(f"Unsupported latency unit {unit!r}; expected 'seconds'")
    if "samples" in spec:
        return compute_percentiles_from_samples(
            spec["samples"],
            p50_floor=p50_floor,
            p95_floor=p95_floor,
            p99_floor=p99_floor,
            sparse_floor=sparse_floor,
            unit=unit,
        )
    if "bucket_upper_bounds" in spec and "bucket_counts" in spec:
        return compute_percentiles_from_histogram(
            spec["bucket_upper_bounds"],
            spec["bucket_counts"],
            cumulative=bool(spec.get("cumulative", False)),
            p50_floor=p50_floor,
            p95_floor=p95_floor,
            p99_floor=p99_floor,
            sparse_floor=sparse_floor,
            unit=unit,
        )
    raise PerformanceDashboardError(
        "latency input must provide 'samples' or ('bucket_upper_bounds', 'bucket_counts')"
    )


def _validate_candidate_labels(
    labels: dict[str, Any],
    dashboard: dict[str, Any],
    forbidden_keys: frozenset[str],
    forbidden_patterns: tuple[tuple[str, re.Pattern[str]], ...],
) -> dict[str, str]:
    if not isinstance(labels, dict):
        raise PerformanceDashboardError("labels must be an object")
    allowlist = dashboard["allowed_labels"]
    max_len = int(dashboard["global_limits"]["max_label_value_length"])
    cleaned: dict[str, str] = {}
    for key, val in labels.items():
        if key in forbidden_keys:
            raise PerformanceDashboardError(f"Forbidden identifier label key {key!r}")
        if key not in allowlist:
            raise PerformanceDashboardError(f"Unapproved label key {key!r}")
        if not isinstance(val, str) or not val:
            raise PerformanceDashboardError(f"Label {key!r} must be a non-empty string")
        if len(val) > max_len:
            raise PerformanceDashboardError(
                f"Label {key!r} value exceeds max length {max_len}"
            )
        for pname, rx in forbidden_patterns:
            if rx.search(val):
                raise PerformanceDashboardError(
                    f"Label {key!r} matched forbidden pattern {pname!r}"
                )
        if val not in allowlist[key]:
            raise PerformanceDashboardError(
                f"Label {key}={val!r} outside bounded allowlist"
            )
        cleaned[key] = val
    return cleaned


def _ratio_delta(candidate: float | None, baseline: float | None) -> float | None:
    if candidate is None or baseline is None or baseline == 0.0:
        return None
    return round((candidate - baseline) / baseline, 6)


def _abs_delta(candidate: float | None, baseline: float | None) -> float | None:
    if candidate is None or baseline is None:
        return None
    return round(candidate - baseline, 6)


def evaluate_release_window_comparison(
    dashboard: dict[str, Any],
    candidate_window: dict[str, Any],
    *,
    baseline_version: str | None = None,
) -> dict[str, Any]:
    """Compare a synthetic candidate release window against a pinned baseline."""
    contract_errors = validate_dashboard_contract(dashboard)
    if contract_errors:
        raise PerformanceDashboardError("; ".join(contract_errors))

    if not isinstance(candidate_window, dict):
        raise PerformanceDashboardError("candidate_window must be an object")

    if candidate_window.get("synthetic_only") is not True:
        raise PerformanceDashboardError(
            "candidate_window.synthetic_only must be true; live user or device data is forbidden"
        )

    if candidate_window.get("compute_participation_requested") is True and (
        candidate_window.get("compute_opt_in") is not True
    ):
        raise PerformanceDashboardError(
            "Passive discovery separation: compute_opt_in must be true before compute telemetry"
        )

    forbidden_keys = frozenset(dashboard["forbidden_label_keys"])
    forbidden_patterns = _compile_forbidden_patterns(dashboard["forbidden_value_patterns"])

    leak_findings = scan_for_forbidden_identifiers(
        candidate_window,
        forbidden_keys=forbidden_keys,
        forbidden_patterns=forbidden_patterns,
    )
    if leak_findings:
        raise PerformanceDashboardError("; ".join(leak_findings))

    labels = _validate_candidate_labels(
        candidate_window.get("labels") or {},
        dashboard,
        forbidden_keys,
        forbidden_patterns,
    )

    target_bver = baseline_version or candidate_window.get("baseline_version")
    if not isinstance(target_bver, str) or not target_bver:
        raise PerformanceDashboardError("Missing baseline_version")

    baselines_by_ver = {b["baseline_version"]: b for b in dashboard["baselines"]}
    if target_bver not in baselines_by_ver:
        raise PerformanceDashboardError(f"Unknown baseline_version {target_bver!r}")
    baseline = baselines_by_ver[target_bver]

    cand_workload = candidate_window.get("workload")
    if not isinstance(cand_workload, dict):
        raise PerformanceDashboardError("candidate_window missing workload object")
    for wf in REQUIRED_WORKLOAD_FIELDS:
        if wf not in cand_workload or cand_workload[wf] in (None, ""):
            raise PerformanceDashboardError(f"candidate_window.workload missing {wf!r}")

    if dashboard["comparison_rules"].get("require_exact_workload_match", True):
        if cand_workload["workload_id"] != baseline["workload"]["workload_id"]:
            raise PerformanceDashboardError(
                f"Workload mismatch: candidate {cand_workload['workload_id']!r} != "
                f"baseline {baseline['workload']['workload_id']!r}"
            )

    cand_build = candidate_window.get("component_build")
    if not isinstance(cand_build, dict):
        raise PerformanceDashboardError("candidate_window missing component_build object")
    for cf in REQUIRED_COMPONENT_BUILD_FIELDS:
        if not isinstance(cand_build.get(cf), str) or not cand_build[cf].strip():
            raise PerformanceDashboardError(
                f"candidate_window.component_build missing {cf!r}"
            )

    floors = dashboard["sample_floors"]
    p50_floor = int(floors["p50_min_samples"])
    p95_floor = int(floors["p95_min_samples"])
    p99_floor = int(floors["p99_min_samples"])
    sparse_floor = int(floors["sparse_interval_min_samples"])

    ing_res = _evaluate_latency_input(
        candidate_window.get("ingestion_latency"),
        p50_floor=p50_floor,
        p95_floor=p95_floor,
        p99_floor=p99_floor,
        sparse_floor=sparse_floor,
    )
    qry_res = _evaluate_latency_input(
        candidate_window.get("query_latency"),
        p50_floor=p50_floor,
        p95_floor=p95_floor,
        p99_floor=p99_floor,
        sparse_floor=sparse_floor,
    )
    qres_res = _evaluate_latency_input(
        candidate_window.get("queue_residence"),
        p50_floor=p50_floor,
        p95_floor=p95_floor,
        p99_floor=p99_floor,
        sparse_floor=sparse_floor,
    )

    # Throughput
    tp_in = candidate_window.get("throughput")
    if not isinstance(tp_in, dict):
        raise PerformanceDashboardError("candidate_window missing throughput object")
    window_sec = tp_in.get("window_seconds", cand_workload["window_seconds"])
    if not _is_finite_nonneg_number(window_sec) or float(window_sec) <= 0.0:
        raise PerformanceDashboardError("throughput.window_seconds must be > 0")
    window_sec_f = float(window_sec)

    ing_events = tp_in.get("ingestion_events_count")
    qry_reqs = tp_in.get("query_requests_count")
    if not isinstance(ing_events, int) or isinstance(ing_events, bool) or ing_events < 0:
        raise PerformanceDashboardError("throughput.ingestion_events_count must be non-negative int")
    if not isinstance(qry_reqs, int) or isinstance(qry_reqs, bool) or qry_reqs < 0:
        raise PerformanceDashboardError("throughput.query_requests_count must be non-negative int")

    tp_sample_size = ing_events + qry_reqs
    if tp_sample_size == 0 and not tp_in.get("explicit_zero_traffic_observed", False):
        tp_state = "empty"
        ing_rps: float | None = None
        qry_rps: float | None = None
    else:
        tp_state = "observed_zero" if tp_sample_size == 0 else "present"
        ing_rps = round(ing_events / window_sec_f, 6)
        qry_rps = round(qry_reqs / window_sec_f, 6)

    # Retry ratio
    rr_in = candidate_window.get("retry_ratio")
    if not isinstance(rr_in, dict):
        raise PerformanceDashboardError("candidate_window missing retry_ratio object")
    retries = rr_in.get("retries_count")
    attempts = rr_in.get("total_attempts")
    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 0:
        raise PerformanceDashboardError("retry_ratio.retries_count must be non-negative int")
    if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 0:
        raise PerformanceDashboardError("retry_ratio.total_attempts must be non-negative int")
    if retries > attempts:
        raise PerformanceDashboardError(
            f"retry_ratio.retries_count ({retries}) cannot exceed total_attempts ({attempts})"
        )

    if attempts == 0:
        rr_state = "empty"
        rr_val: float | None = None
    else:
        rr_state = "present"
        rr_val = round(retries / attempts, 6)

    base_metrics = baseline["metrics_summary"]
    rules = dashboard["comparison_rules"]
    lat_mult = float(rules["latency_regression_multiplier_threshold"])
    qres_mult = float(rules["queue_residence_regression_multiplier_threshold"])
    tp_drop_thresh = float(rules["throughput_drop_ratio_threshold"])
    rr_inc_thresh = float(rules["retry_ratio_absolute_increase_threshold"])

    regressions: list[str] = []
    if ing_res["p95"] is not None and ing_res["p95"] > base_metrics["ingestion_latency"]["p95"] * lat_mult:
        regressions.append("ingestion_latency_p95_regression")
    if ing_res["p99"] is not None and ing_res["p99"] > base_metrics["ingestion_latency"]["p99"] * lat_mult:
        regressions.append("ingestion_latency_p99_regression")
    if qry_res["p95"] is not None and qry_res["p95"] > base_metrics["query_latency"]["p95"] * lat_mult:
        regressions.append("query_latency_p95_regression")
    if qry_res["p99"] is not None and qry_res["p99"] > base_metrics["query_latency"]["p99"] * lat_mult:
        regressions.append("query_latency_p99_regression")
    if qres_res["p95"] is not None and qres_res["p95"] > base_metrics["queue_residence"]["p95"] * qres_mult:
        regressions.append("queue_residence_p95_regression")
    if qres_res["p99"] is not None and qres_res["p99"] > base_metrics["queue_residence"]["p99"] * qres_mult:
        regressions.append("queue_residence_p99_regression")
    if ing_rps is not None and base_metrics["throughput"]["ingestion_events_per_second"] > 0:
        drop = (
            base_metrics["throughput"]["ingestion_events_per_second"] - ing_rps
        ) / base_metrics["throughput"]["ingestion_events_per_second"]
        if drop > tp_drop_thresh:
            regressions.append("ingestion_throughput_regression")
    if rr_val is not None and (rr_val - base_metrics["retry_ratio"]["ratio"]) > rr_inc_thresh:
        regressions.append("retry_ratio_regression")

    domain_states = (
        ing_res["interval_status"],
        qry_res["interval_status"],
        qres_res["interval_status"],
    )
    if all(s == "empty" for s in domain_states) and rr_state == "empty" and tp_state == "empty":
        overall_interval_status = "empty"
        overall_completeness = "unknown"
        overall_p99_status = "insufficient"
    elif any(s == "empty" for s in domain_states) or rr_state == "empty":
        overall_interval_status = "partial_empty"
        overall_completeness = "unknown"
        overall_p99_status = "insufficient"
    elif any(s == "sparse" for s in domain_states):
        overall_interval_status = "sparse"
        overall_completeness = "unknown"
        overall_p99_status = "insufficient"
    elif any(s == "low_n" for s in domain_states):
        overall_interval_status = "low_n"
        overall_completeness = "partial_low_n"
        overall_p99_status = "insufficient"
    else:
        overall_interval_status = "complete"
        overall_completeness = "complete"
        overall_p99_status = "sufficient"

    if regressions:
        comparison_status = "regression_detected"
    elif overall_interval_status in ("empty", "partial_empty"):
        comparison_status = "incomplete_empty_series"
    elif overall_interval_status in ("sparse", "low_n"):
        comparison_status = "incomplete_low_n"
    else:
        comparison_status = "within_baseline_budget"

    total_sample_size = min(ing_res["sample_size"], qry_res["sample_size"], qres_res["sample_size"])

    rendered_panels = {
        "ingestion_latency": {
            **ing_res,
            "baseline_version": target_bver,
            "baseline_p50": base_metrics["ingestion_latency"]["p50"],
            "baseline_p95": base_metrics["ingestion_latency"]["p95"],
            "baseline_p99": base_metrics["ingestion_latency"]["p99"],
            "delta_p50_seconds": _abs_delta(ing_res["p50"], base_metrics["ingestion_latency"]["p50"]),
            "delta_p95_seconds": _abs_delta(ing_res["p95"], base_metrics["ingestion_latency"]["p95"]),
            "delta_p99_seconds": _abs_delta(ing_res["p99"], base_metrics["ingestion_latency"]["p99"]),
            "workload_id": cand_workload["workload_id"],
            "component_build": cand_build,
        },
        "query_latency": {
            **qry_res,
            "baseline_version": target_bver,
            "baseline_p50": base_metrics["query_latency"]["p50"],
            "baseline_p95": base_metrics["query_latency"]["p95"],
            "baseline_p99": base_metrics["query_latency"]["p99"],
            "delta_p50_seconds": _abs_delta(qry_res["p50"], base_metrics["query_latency"]["p50"]),
            "delta_p95_seconds": _abs_delta(qry_res["p95"], base_metrics["query_latency"]["p95"]),
            "delta_p99_seconds": _abs_delta(qry_res["p99"], base_metrics["query_latency"]["p99"]),
            "workload_id": cand_workload["workload_id"],
            "component_build": cand_build,
        },
        "throughput": {
            "unit": "ops_per_second",
            "series_state": tp_state,
            "sample_size": tp_sample_size,
            "ingestion_events_per_second": ing_rps,
            "query_requests_per_second": qry_rps,
            "baseline_version": target_bver,
            "baseline_ingestion_events_per_second": base_metrics["throughput"][
                "ingestion_events_per_second"
            ],
            "baseline_query_requests_per_second": base_metrics["throughput"][
                "query_requests_per_second"
            ],
            "delta_ingestion_ratio": _ratio_delta(
                ing_rps, base_metrics["throughput"]["ingestion_events_per_second"]
            ),
            "delta_query_ratio": _ratio_delta(
                qry_rps, base_metrics["throughput"]["query_requests_per_second"]
            ),
            "workload_id": cand_workload["workload_id"],
            "component_build": cand_build,
        },
        "retry_ratio": {
            "unit": "ratio",
            "series_state": rr_state,
            "sample_size": attempts,
            "retries_count": retries,
            "total_attempts": attempts,
            "ratio": rr_val,
            "baseline_version": target_bver,
            "baseline_ratio": base_metrics["retry_ratio"]["ratio"],
            "delta_ratio": _abs_delta(rr_val, base_metrics["retry_ratio"]["ratio"]),
            "workload_id": cand_workload["workload_id"],
            "component_build": cand_build,
        },
        "queue_residence": {
            **qres_res,
            "baseline_version": target_bver,
            "baseline_p50": base_metrics["queue_residence"]["p50"],
            "baseline_p95": base_metrics["queue_residence"]["p95"],
            "baseline_p99": base_metrics["queue_residence"]["p99"],
            "delta_p50_seconds": _abs_delta(qres_res["p50"], base_metrics["queue_residence"]["p50"]),
            "delta_p95_seconds": _abs_delta(qres_res["p95"], base_metrics["queue_residence"]["p95"]),
            "delta_p99_seconds": _abs_delta(qres_res["p99"], base_metrics["queue_residence"]["p99"]),
            "workload_id": cand_workload["workload_id"],
            "component_build": cand_build,
        },
        "sample_size": {
            "unit": "count",
            "sample_size": total_sample_size,
            "per_domain_sample_sizes": {
                "ingestion_latency": ing_res["sample_size"],
                "query_latency": qry_res["sample_size"],
                "throughput": tp_sample_size,
                "retry_ratio": attempts,
                "queue_residence": qres_res["sample_size"],
            },
            "p99_min_sample_floor": p99_floor,
            "p99_status": overall_p99_status,
            "interval_status": overall_interval_status,
            "data_completeness": overall_completeness,
            "baseline_version": target_bver,
            "traffic_markers": {
                "baseline_marker": target_bver,
                "release_window_marker": candidate_window.get("window_id", "synthetic-window"),
                "completeness_marker": (
                    "empty"
                    if overall_interval_status == "empty"
                    else "unknown"
                    if overall_completeness == "unknown"
                    else "insufficient"
                    if overall_p99_status == "insufficient"
                    else "sufficient"
                ),
            },
        },
        "baseline_comparison": {
            "unit": "metadata",
            "baseline_version": target_bver,
            "workload": baseline["workload"],
            "candidate_workload": cand_workload,
            "baseline_component_build": baseline["component_build"],
            "candidate_component_build": cand_build,
            "comparison_status": comparison_status,
            "regressions": regressions,
            "operational_approval_granted": False,
        },
    }

    return {
        "contract_id": dashboard["contract_id"],
        "window_id": candidate_window.get("window_id", "synthetic-window"),
        "labels": labels,
        "baseline_version": target_bver,
        "comparison_status": comparison_status,
        "regressions": regressions,
        "overall_interval_status": overall_interval_status,
        "overall_p99_status": overall_p99_status,
        "operational_approval_granted": False,
        "rendered_panels": rendered_panels,
    }


def run_fixture_suite(
    fixture_path: Path | str = DEFAULT_FIXTURE_PATH,
    dashboard_path: Path | str = DEFAULT_DASHBOARD_PATH,
) -> dict[str, Any]:
    """Replay synthetic release-window scenarios and verify expectations."""
    dashboard = load_performance_dashboard(dashboard_path)
    fixture = json.loads(Path(fixture_path).read_text(encoding="utf-8"))

    results: list[dict[str, Any]] = []
    failures: list[str] = []

    for scenario in fixture.get("scenarios", []):
        sname = scenario["name"]
        expect_error = bool(scenario.get("expect_error", False))
        try:
            outcome = evaluate_release_window_comparison(
                dashboard,
                scenario["candidate_window"],
                baseline_version=scenario.get("baseline_version"),
            )
            if expect_error:
                failures.append(f"{sname}: expected PerformanceDashboardError but succeeded")
                continue
        except PerformanceDashboardError as exc:
            if not expect_error:
                failures.append(f"{sname}: unexpected PerformanceDashboardError: {exc}")
                continue
            expected_substr = scenario.get("expected_error_substring", "")
            if expected_substr and expected_substr not in str(exc):
                failures.append(
                    f"{sname}: error {str(exc)!r} missing expected substring {expected_substr!r}"
                )
            results.append({"name": sname, "blocked": True, "error": str(exc)})
            continue

        expect = scenario.get("expect", {})
        if (
            "comparison_status" in expect
            and outcome["comparison_status"] != expect["comparison_status"]
        ):
            failures.append(
                f"{sname}: comparison_status={outcome['comparison_status']!r} != "
                f"{expect['comparison_status']!r}"
            )
        if (
            "overall_p99_status" in expect
            and outcome["overall_p99_status"] != expect["overall_p99_status"]
        ):
            failures.append(
                f"{sname}: overall_p99_status={outcome['overall_p99_status']!r} != "
                f"{expect['overall_p99_status']!r}"
            )
        if (
            "overall_interval_status" in expect
            and outcome["overall_interval_status"] != expect["overall_interval_status"]
        ):
            failures.append(
                f"{sname}: overall_interval_status={outcome['overall_interval_status']!r} != "
                f"{expect['overall_interval_status']!r}"
            )
        for req_reg in expect.get("required_regressions", []):
            if req_reg not in outcome["regressions"]:
                failures.append(f"{sname}: missing expected regression {req_reg!r}")
        for panel_key, checks in expect.get("panel_checks", {}).items():
            panel = outcome["rendered_panels"].get(panel_key, {})
            for fk, fv in checks.items():
                if panel.get(fk) != fv:
                    failures.append(
                        f"{sname}.{panel_key}.{fk}: got {panel.get(fk)!r}, expected {fv!r}"
                    )

        results.append(
            {
                "name": sname,
                "blocked": False,
                "comparison_status": outcome["comparison_status"],
                "overall_p99_status": outcome["overall_p99_status"],
                "regressions": outcome["regressions"],
            }
        )

    return {
        "contract_id": dashboard["contract_id"],
        "scenario_count": len(results),
        "scenarios": results,
        "failures": failures,
        "passed": not failures,
    }


if __name__ == "__main__":
    import sys

    summary = run_fixture_suite()
    print(json.dumps(summary, indent=2, sort_keys=True))
    sys.exit(0 if summary["passed"] else 1)
