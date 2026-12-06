"""Passive Folding@home observation normalization contract (#432).

Project authorized CPU/GPU, hardware, capacity and health claims from the
Bastet state snapshot into the E02 observation envelope v2 — keyed by client
family and version, preserving raw units, marking every value unverified,
carrying a nullable observed_at, and emitting zero PII/account/workload
mutation. No cross-family assumptions: BOINC-shaped inputs are never parsed
here, and nothing ever mutates slots or starts folding.

Reuses the sibling contracts: snapshot validation (#384), hardware metadata
(#420), computational resource information (#422) and client telemetry
(#424). Standard library only (Python 3.12+).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

SCHEMA_VERSION = "2.0.0"
PAYLOAD_SCHEMA_ID = "uad.payload.foldingathome.bastet"
PAYLOAD_SCHEMA_VERSION = "1.0.0"
CLIENT_FAMILY = "bastet-v8.5"
SUPPORTED_VERSION_PREFIX = "8.5."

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


def _load(name: str, directory: Path):
    module_path = directory / f"{name}.py"
    import importlib.util

    spec = importlib.util.spec_from_file_location(f"uad_{name}", module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SIBLING_MODULES = {
    "hardware-metadata": "fah_hardware_metadata",
    "computational-resource-information": "fah_capacity",
    "client-telemetry": "fah_telemetry",
}


def _sibling(name: str) -> Any:
    return _load(SIBLING_MODULES[name], Path(__file__).resolve().parents[1] / name)


def _envelope_module():
    schema_dir = str(Path(__file__).resolve().parents[3] / "schemas" / "observations" / "observation-envelope")
    if schema_dir not in sys.path:
        sys.path.insert(0, schema_dir)
    from observation_envelope import idempotency_key  # noqa: PLC0415

    return idempotency_key


def _strip_forbidden(payload: Any, telemetry: Any) -> tuple[Any, list[str]]:
    """Deep-copy the snapshot without forbidden telemetry keys; report them."""
    forbidden = telemetry.FORBIDDEN_TELEMETRY_KEYS
    substrings = telemetry.FORBIDDEN_KEY_SUBSTRINGS
    redacted: list[str] = []

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            result = {}
            for key, child in value.items():
                lowered = str(key).lower()
                if key in forbidden or any(token in lowered for token in substrings):
                    redacted.append(str(key))
                    continue
                result[key] = walk(child)
            return result
        if isinstance(value, list):
            return [walk(item) for item in value]
        return value

    return walk(payload), sorted(set(redacted))


def extract_claims(snapshot: dict) -> dict:
    """Project CPU/GPU/hardware/capacity/health claims from the snapshot."""
    if not isinstance(snapshot, dict):
        raise ValueError("expected a Folding@home state snapshot object")
    info = snapshot.get("info")
    if not isinstance(info, dict):
        raise ValueError("snapshot is missing the required 'info' object")

    hardware = _sibling("hardware-metadata")
    capacity = _sibling("computational-resource-information")
    telemetry = _sibling("client-telemetry")

    claims: dict[str, Any] = {}

    cpus = info.get("cpus") if isinstance(info.get("cpus"), int) else None
    claims["cpu"] = {
        "logical_processors": _claim(cpus, "count", "info.cpus", cpus),
        "slot_threads": _slot_threads(snapshot),
    }

    gpus = info.get("gpus")
    gpu_devices = []
    if isinstance(gpus, list):
        for index, gpu in enumerate(gpus):
            if not isinstance(gpu, dict):
                continue
            gpu_devices.append(
                {
                    "index": index,
                    "vendor": _claim(gpu.get("vendor"), None, f"info.gpus[{index}].vendor", gpu.get("vendor")),
                    "description": _claim(gpu.get("description"), None, f"info.gpus[{index}].description", gpu.get("description")),
                    "compute_capability": _claim(
                        gpu.get("compute") if isinstance(gpu.get("compute"), int) else None,
                        "capability", f"info.gpus[{index}].compute", gpu.get("compute"),
                    ),
                    "vram": _claim(
                        gpu.get("memory") if isinstance(gpu.get("memory"), int) else None,
                        gpu.get("memory_unit") or "MB",
                        f"info.gpus[{index}].memory", gpu.get("memory"),
                    ),
                }
            )
    claims["gpu"] = {"devices": gpu_devices}

    metadata = hardware.normalize_hardware(snapshot)
    claims["hardware"] = [
        {
            "kind": item.kind,
            "field": item.field,
            "value": item.value,
            "unit": item.unit,
            "source_field": item.source_field,
            "source_value": item.source_value,
            "unverified": item.unverified,
        }
        for item in metadata.claims
    ]

    capacity_snapshot = capacity.normalize_capacity(snapshot)
    claims["capacity"] = {
        "captured_at": capacity_snapshot.captured_at,
        "expiry": capacity_snapshot.expiry,
        "source_classification": capacity_snapshot.source_classification,
        "hints": [_claim_to_dict(item) for item in capacity_snapshot.hints()],
        "controls": [_claim_to_dict(item) for item in capacity_snapshot.controls()],
        "benchmarks": [_claim_to_dict(item) for item in capacity_snapshot.benchmarks()],
        "unknown_fields": list(capacity_snapshot.unknown_fields),
    }

    claims["meta"] = {
        "client_family": CLIENT_FAMILY,
        "client_version": info.get("version"),
        "unsupported": _unsupported_reasons(info),
    }
    return claims


def _slot_threads(snapshot: dict) -> list[dict]:
    units = snapshot.get("units")
    if not isinstance(units, list):
        return []
    threads = []
    for index, unit in enumerate(units):
        if not isinstance(unit, dict):
            continue
        description = unit.get("description")
        if isinstance(description, str) and description.strip().startswith("cpu:"):
            value_text = description.split(":", 1)[1].strip()
            if value_text.isdigit():
                threads.append(
                    {
                        "slot_id": unit.get("id"),
                        "threads": int(value_text),
                        "source_field": f"units[{index}].description",
                        "source_value": description,
                        "unverified": True,
                    }
                )
    return threads


def _claim_to_dict(claim: Any) -> dict:
    return {
        "kind": claim.kind,
        "field": claim.field,
        "value": claim.value,
        "unit": claim.unit,
        "source_field": claim.source_field,
        "source_value": claim.source_value,
        "unverified": claim.unverified,
    }


def _unsupported_reasons(info: dict) -> list[str]:
    reasons: list[str] = []
    version = info.get("version")
    if isinstance(version, str) and not version.startswith(SUPPORTED_VERSION_PREFIX):
        reasons.append(f"client_version_unsupported:{version}")
    return reasons


def _health_claims(snapshot: dict, observed_at: Any) -> dict:
    telemetry = _sibling("client-telemetry")
    parsed = telemetry.parse_telemetry(snapshot, observed_at)
    if parsed.get("disposition") == "accepted":
        return {"disposition": "accepted", "record": parsed["record"]}
    return {
        "disposition": parsed.get("disposition", "refused"),
        "reason": parsed.get("reason", "unknown"),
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


def normalize_observation(snapshot: dict, context: dict) -> dict:
    """Map Folding@home claims + provided context into a v2 observation envelope."""
    if isinstance(snapshot, str):
        raise ValueError("cross-family input rejected: expected a Folding@home state snapshot object")
    _validate_context(context)

    telemetry = _sibling("client-telemetry")
    stripped, redacted_keys = _strip_forbidden(snapshot, telemetry)

    normalized = extract_claims(snapshot)
    normalized["health"] = _health_claims(snapshot, context["observed_at"])

    partial = any(
        claim["value"] is None
        for category in ("cpu",)
        for claim in normalized[category].values()
        if isinstance(claim, dict) and "unverified" in claim
    )
    for device in normalized["gpu"]["devices"]:
        partial = partial or any(item["value"] is None for item in device.values() if isinstance(item, dict))
    for item in normalized["hardware"]:
        partial = partial or item["value"] is None
    if normalized["health"].get("disposition") != "accepted":
        partial = True
    quality_state = "partial" if partial else "observed"

    envelope = {
        "tenant_id": context["tenant_id"],
        "device_id": context["device_id"],
        "observation_id": context["observation_id"],
        "idempotency_key": _envelope_module()(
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
        "raw_value": {"snapshot": stripped, "redacted_keys": redacted_keys},
        "normalized_value": normalized,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state},
    }
    return envelope
