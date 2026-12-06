"""Passive BOINC observation normalization contract (#370).

Map BOINC host / CPU / GPU / benchmark / availability claims into the E02
observation envelope v2. Raw units are preserved, every value is unverified,
nothing is coerced (no type conversion, rounding, or invented identity /
timestamp / precision), and no mutating RPC is ever issued.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

SCHEMA_VERSION = "2.0.0"
PAYLOAD_SCHEMA_ID = "uad.payload.boinc.host"
PAYLOAD_SCHEMA_VERSION = "1.0.0"

# Mutating/control RPCs the passive adapter must never issue.
FORBIDDEN_RPCS = frozenset(
    {"run_benchmarks", "set_run_mode", "set_gpu_mode", "set_network_mode", "project_attach"}
)

# Required identity/context keys; the normalizer never invents any of these.
REQUIRED_CONTEXT_KEYS = (
    "tenant_id",
    "device_id",
    "observation_id",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "clock",
    "collector_version",
    "consent_event_id",
)


def _claim(value: Any, unit: str | None, source_field: str, source_value: str | None) -> dict:
    return {
        "value": value,
        "unit": unit,
        "source_field": source_field,
        "source_value": source_value,
        "unverified": True,
    }


def _text(element: ET.Element, field: str) -> str | None:
    child = element.find(field)
    return child.text if child is not None else None


def _parse_int(text: str | None) -> int | None:
    if text is None or not text.strip():
        return None
    try:
        return int(text.strip())
    except ValueError:
        return None


def _parse_float(text: str | None) -> float | None:
    if text is None or not text.strip():
        return None
    try:
        return float(text.strip())
    except ValueError:
        return None


def extract_claims(xml_text: str) -> dict:
    """Parse BOINC ``<host_info>`` (+ nested ``<cc_status>``) into typed claims."""
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    cc_status = host_info.find("cc_status")

    def field(name: str) -> str | None:
        return _text(host_info, name)

    # host
    os_name = field("os_name")
    os_version = field("os_version")
    vendor = field("p_vendor")
    model = field("p_model")

    # cpu
    logical_processors = _parse_int(field("p_ncpus"))
    features_raw = field("p_features")
    feature_flags = tuple(f for f in (features_raw or "").split() if f)

    # gpu
    coprocs = host_info.find("coprocs")
    coprocessors = tuple(c.tag for c in coprocs) if coprocs is not None else ()

    # benchmarks
    fpops = _parse_float(field("p_fpops"))
    iops = _parse_float(field("p_iops"))
    membw = _parse_float(field("p_membw"))
    calculated = field("p_calculated")

    # availability
    task_mode = _text(cc_status, "task_mode") if cc_status is not None else None
    gpu_mode = _text(cc_status, "gpu_mode") if cc_status is not None else None
    network_mode = _text(cc_status, "network_mode") if cc_status is not None else None
    suspend_reason = _text(cc_status, "task_suspend_reason") if cc_status is not None else None
    disk_total = _parse_int(field("d_total"))
    disk_free = _parse_int(field("d_free"))

    return {
        "host": {
            "os_name": _claim(os_name, None, "os_name", os_name),
            "os_version": _claim(os_version, None, "os_version", os_version),
            "cpu_vendor": _claim(vendor, None, "p_vendor", vendor),
            "cpu_model": _claim(model, None, "p_model", model),
        },
        "cpu": {
            "logical_processors": _claim(logical_processors, "count", "p_ncpus", field("p_ncpus")),
            "feature_flags": _claim(feature_flags, None, "p_features", features_raw),
        },
        "gpu": {
            "coprocessors": _claim(coprocessors, None, "coprocs", field("coprocs")),
        },
        "benchmarks": {
            "fpops": _claim(fpops, "flops", "p_fpops", field("p_fpops")),
            "iops": _claim(iops, "iops", "p_iops", field("p_iops")),
            "membw": _claim(membw, "bytes_per_second", "p_membw", field("p_membw")),
            "calculated_at": _claim(calculated, "unix_seconds", "p_calculated", calculated),
        },
        "availability": {
            "task_mode": _claim(task_mode, None, "task_mode", task_mode),
            "gpu_mode": _claim(gpu_mode, None, "gpu_mode", gpu_mode),
            "network_mode": _claim(network_mode, None, "network_mode", network_mode),
            "suspend_reason": _claim(suspend_reason, None, "task_suspend_reason", suspend_reason),
            "disk_total_bytes": _claim(disk_total, "bytes", "d_total", field("d_total")),
            "disk_available_bytes": _claim(disk_free, "bytes", "d_free", field("d_free")),
        },
    }


def _validate_context(context: dict) -> None:
    if not isinstance(context, dict):
        raise ValueError("context must be a JSON object")
    missing = [key for key in REQUIRED_CONTEXT_KEYS if key not in context]
    if missing:
        raise ValueError(f"missing context keys: {', '.join(missing)}")
    clock = context["clock"]
    if not isinstance(clock, dict) or "origin" not in clock or "quality" not in clock:
        raise ValueError("clock must be an object with origin and quality")
    observed = context["observed_at"]
    if observed is not None and not isinstance(observed, str):
        raise ValueError("observed_at must be a string or null")


def normalize_observation(raw_xml: str, context: dict) -> dict:
    """Map BOINC claims + provided context into a v2 observation envelope."""
    if not isinstance(raw_xml, str):
        raise ValueError("raw_xml must be a string")
    _validate_context(context)

    schema_dir = str(Path(__file__).resolve().parents[3] / "schemas" / "observations" / "observation-envelope")
    if schema_dir not in sys.path:
        sys.path.insert(0, schema_dir)
    from observation_envelope import idempotency_key  # noqa: PLC0415

    normalized = extract_claims(raw_xml)
    partial = any(
        claim["value"] is None
        for category in normalized.values()
        for claim in category.values()
    )
    quality_state = "partial" if partial else "observed"

    envelope = {
        "tenant_id": context["tenant_id"],
        "device_id": context["device_id"],
        "observation_id": context["observation_id"],
        "idempotency_key": idempotency_key(
            context["tenant_id"], context["source_id"], context["source_record_id"]
        ),
        "source_id": context["source_id"],
        "source_record_id": context["source_record_id"],
        "observed_at": context["observed_at"],
        "ingested_at": context["ingested_at"],
        "clock": {
            "origin": context["clock"]["origin"],
            "quality": context["clock"]["quality"],
            "skew_ms": context["clock"].get("skew_ms"),
        },
        "collector_version": context["collector_version"],
        "schema_version": SCHEMA_VERSION,
        "consent": {
            "purpose": "passive_discovery",
            "consent_event_id": context["consent_event_id"],
        },
        "payload_schema": {
            "id": PAYLOAD_SCHEMA_ID,
            "version": PAYLOAD_SCHEMA_VERSION,
        },
        "raw_value": {"xml": raw_xml},
        "normalized_value": normalized,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state},
    }
    return envelope
