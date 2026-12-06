"""Passive Folding@home computational resource information contract (#422).

Normalizes the publicly reported resource/availability hints from the Bastet
state snapshot into capacity claims with provenance — kept strictly distinct
from configured controls (slot options) and benchmark claims (ppd/tpf/eta),
which are captured but never treated as capacity.

Captured hints: per-slot CPU thread counts, GPU compute budgets (slot GPU
allocations and reported compute capability), memory/VRAM limits, and
power/idle state — every one an unverified claim with its exact source field.
Battery, sleep, stale-metric and unknown-limit reports never imply that
resources are authorized; nothing here ever mutates slots or starts folding
(no command frames, workload_executed is always False).

Standard library only (Python 3.12+).
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"
DEFAULT_TTL_SECONDS = 300
AUTHORITATIVE_SOURCES = frozenset({"bastet-websocket-state-v8"})

#: info keys this contract reads; anything else is an explicit unknown field.
KNOWN_INFO_KEYS = frozenset(
    {
        "version",
        "cpus",
        "gpus",
        "memory",
        "memory_unit",
        "power",
        "idle",
        "captured_at",
        "expiry",
        "source",
    }
)


class CapacityError(ValueError):
    """Raised on a malformed snapshot or a non-passive frame."""


@dataclass(frozen=True)
class CapacityClaim:
    """One reported entry with provenance and its classification."""

    category: str  # hint | configured_control | benchmark_claim
    kind: str
    field: str
    value: int | float | str | None
    unit: str | None
    source_field: str
    source_value: str | None
    unverified: bool = True


@dataclass(frozen=True)
class CapacitySnapshot:
    """Capacity snapshot schema: time, units, expiry and source classification."""

    captured_at: str
    expiry: str | None
    ttl_seconds: int
    source_classification: str
    claims: tuple[CapacityClaim, ...]
    unknown_fields: tuple[str, ...]
    workload_executed: bool = False

    def hints(self) -> tuple[CapacityClaim, ...]:
        return tuple(claim for claim in self.claims if claim.category == "hint")

    def controls(self) -> tuple[CapacityClaim, ...]:
        return tuple(claim for claim in self.claims if claim.category == "configured_control")

    def benchmarks(self) -> tuple[CapacityClaim, ...]:
        return tuple(claim for claim in self.claims if claim.category == "benchmark_claim")


def _validate_snapshot(snapshot: Any) -> dict:
    """Reuse the sibling client contract's fail-closed snapshot check (#384)."""
    client_dir = str(Path(__file__).resolve().parents[1])
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from client import assert_passive_frame, validate_state_snapshot, BoundaryError  # noqa: PLC0415

    try:
        assert_passive_frame(snapshot)
    except BoundaryError as error:
        raise CapacityError(str(error)) from error
    return validate_state_snapshot(snapshot)


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _claim(category, kind, field, value, unit, source_field, source_value):
    return CapacityClaim(
        category=category,
        kind=kind,
        field=field,
        value=value,
        unit=unit,
        source_field=source_field,
        source_value=None if source_value is None else str(source_value),
    )


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _unit_claims(info: dict, index: int, unit: dict, claims: list[CapacityClaim]) -> None:
    source = f"units[{index}]"
    state = unit.get("state")
    if isinstance(state, str) and state.strip():
        claims.append(
            _claim("hint", "slot_state", "state", state, None, f"{source}.state", state)
        )
    description = unit.get("description")
    if isinstance(description, str) and ":" in description:
        part, value_text = description.split(":", 1)
        value = _int_or_none(value_text.strip())
        if part.strip() == "cpu" and value is not None:
            claims.append(
                _claim("hint", "cpu_threads", "threads", value, "threads",
                       f"{source}.description", description)
            )
        elif part.strip() == "gpu":
            claims.append(
                _claim("hint", "gpu_allocation", "gpu_index", value_text.strip(), None,
                       f"{source}.description", description)
            )
    options = unit.get("options")
    if isinstance(options, dict):
        for key in sorted(options):
            claims.append(
                _claim("configured_control", "slot_option", key, options[key], None,
                       f"{source}.options.{key}", options[key])
            )
    for benchmark, benchmark_unit in (("ppd", "points/day"), ("tpf", "duration"), ("eta", "duration")):
        value = unit.get(benchmark)
        if value is not None:
            claims.append(
                _claim("benchmark_claim", benchmark, benchmark, value, benchmark_unit,
                       f"{source}.{benchmark}", value)
            )


def normalize_capacity(snapshot: Any) -> CapacitySnapshot:
    """Normalize the passive state snapshot into typed capacity claims."""
    validated = _validate_snapshot(snapshot)
    info = validated["info"]
    captured_at = info.get("captured_at")
    if not isinstance(captured_at, str) or not captured_at.strip():
        raise CapacityError("captured_at is required and is never invented")
    try:
        _parse_utc(captured_at)
    except ValueError as error:
        raise CapacityError(f"captured_at must be ISO-8601 UTC: {captured_at!r}") from error
    expiry = info.get("expiry")
    if expiry is not None and not isinstance(expiry, str):
        raise CapacityError("expiry must be an ISO-8601 string or absent")

    source = info.get("source")
    source_classification = (
        "agent_reported" if source in AUTHORITATIVE_SOURCES else "unclassified"
    )

    claims: list[CapacityClaim] = []

    cpus = _int_or_none(info.get("cpus"))
    if cpus is not None:
        claims.append(_claim("hint", "cpu_count", "threads", cpus, "threads", "info.cpus", cpus))
    memory = _int_or_none(info.get("memory"))
    memory_unit = info.get("memory_unit") or "MB"
    claims.append(
        _claim("hint", "memory_limit", "memory", memory, memory_unit, "info.memory", memory)
    )
    power = info.get("power")
    if isinstance(power, dict) and isinstance(power.get("state"), str):
        claims.append(
            _claim("hint", "power_state", "state", power["state"], None,
                   "info.power.state", power["state"])
        )
    idle = info.get("idle")
    if isinstance(idle, dict) and isinstance(idle.get("state"), str):
        claims.append(
            _claim("hint", "idle_state", "state", idle["state"], None,
                   "info.idle.state", idle["state"])
        )
    gpus = info.get("gpus")
    if isinstance(gpus, list):
        for index, gpu in enumerate(gpus):
            if not isinstance(gpu, dict):
                continue
            vram = _int_or_none(gpu.get("memory"))
            vram_unit = gpu.get("memory_unit") or "MB"
            claims.append(
                _claim("hint", "vram_limit", "memory", vram, vram_unit,
                       f"info.gpus[{index}].memory", vram)
            )
            compute = _int_or_none(gpu.get("compute"))
            if compute is not None:
                claims.append(
                    _claim("hint", "compute_capability", "capability", compute, None,
                           f"info.gpus[{index}].compute", compute)
                )

    units = validated.get("units")
    if isinstance(units, list):
        for index, unit in enumerate(units):
            if isinstance(unit, dict):
                _unit_claims(info, index, unit, claims)

    unknown_fields = tuple(sorted(set(info) - KNOWN_INFO_KEYS))
    return CapacitySnapshot(
        captured_at=captured_at,
        expiry=expiry,
        ttl_seconds=DEFAULT_TTL_SECONDS,
        source_classification=source_classification,
        claims=tuple(claims),
        unknown_fields=unknown_fields,
    )


def is_stale(snapshot: CapacitySnapshot, reference_time: str) -> bool:
    """True when the snapshot's expiry (reported or captured_at + ttl) has passed."""
    deadline = (
        _parse_utc(snapshot.expiry)
        if snapshot.expiry
        else _parse_utc(snapshot.captured_at) + timedelta(seconds=snapshot.ttl_seconds)
    )
    return _parse_utc(reference_time) > deadline
