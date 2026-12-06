"""Passive GPU detection for Folding@home v8.5 info.gpus (#416).

Reads source-visible GPU descriptors from the already-received Bastet
state snapshot and classifies them into source-scoped observations with
verified/ambiguous/unmapped identity states. The adapter performs ZERO
native probing and ZERO compute initialization: no CUDA/OpenCL/HIP
imports, no driver calls, no context creation, no benchmarks, no sockets.
Absent metadata stays unknown - it is never fabricated and never read as
"no GPU".

Standard library only (Python 3.12+).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from gpu_models import (
    CAPABILITY_KEYS,
    DRIVER_STATES,
    ClaimState,
    GpuDetectionError,
    GpuObservation,
    MappingState,
    QualityState,
)

#: Native probe/accelerator modules this adapter must never import.
PROBE_MODULES = frozenset(
    {"cuda", "cupy", "pycuda", "pyopencl", "opencl", "hip", "rocm", "torch", "tensorflow"}
)


def _validate_snapshot(snapshot: Any) -> dict:
    """Reuse the sibling client contract's fail-closed snapshot check (#384)."""
    client_dir = str(Path(__file__).resolve().parents[1])
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from client import validate_state_snapshot  # noqa: PLC0415

    return validate_state_snapshot(snapshot)


def _pci_present(entry: dict) -> bool:
    bus = entry.get("pci_bus")
    slot = entry.get("pci_slot")
    return isinstance(bus, str) and bool(bus) and isinstance(slot, str) and bool(slot)


def _driver_state(entry: dict) -> str:
    raw = entry.get("driver")
    if isinstance(raw, str) and raw in DRIVER_STATES:
        return raw
    return "unknown"


def _capability_claims(entry: dict) -> dict[str, str | None]:
    claims: dict[str, str | None] = {}
    for key in CAPABILITY_KEYS:
        value = entry.get(key)
        claims[key] = str(value) if isinstance(value, str) and value else None
    return claims


def parse_gpu_entry(
    entry: Any,
    *,
    ordinal: int,
    source_id: str,
    source_record_id: str | None = None,
) -> GpuObservation:
    """Parse one info.gpus descriptor into a source-scoped observation."""
    if not isinstance(entry, dict):
        raise GpuDetectionError("gpu entry must be a JSON object")
    if ordinal < 0:
        raise GpuDetectionError("gpu ordinal must be non-negative")

    vendor = entry.get("vendor")
    device = entry.get("device")
    if vendor is not None and not isinstance(vendor, str):
        raise GpuDetectionError("gpu vendor must be a string or absent")
    if device is not None and not isinstance(device, str):
        raise GpuDetectionError("gpu device must be a string or absent")

    claims = _capability_claims(entry)
    driver = _driver_state(entry)
    pci_bus = entry.get("pci_bus")
    pci_slot = entry.get("pci_slot")
    pci_bus = pci_bus if isinstance(pci_bus, str) and pci_bus else None
    pci_slot = pci_slot if isinstance(pci_slot, str) and pci_slot else None
    vram = entry.get("vram_bytes")
    vram_bytes = vram if isinstance(vram, int) and vram >= 0 else None

    has_claims = any(value is not None for value in claims.values())
    has_device = isinstance(device, str) and bool(device)
    distinct_pci = pci_bus is not None and pci_slot is not None

    # Identity mapping: distinct PCI + active driver + a device name + at
    # least one reported capability claim is the only VERIFIED state.
    # An entry with no capability claims is never assumed to be a GPU at
    # all; everything ordinal-only stays ambiguous, and nothing
    # identifiable is unmapped.
    if distinct_pci and driver == "active" and has_device and has_claims:
        mapping = MappingState.VERIFIED
    elif has_device or has_claims:
        mapping = MappingState.AMBIGUOUS
    else:
        mapping = MappingState.UNMAPPED

    # Quality and claim state without any native probing.
    if driver == "disabled":
        quality = QualityState.PARTIAL
        claim_state = ClaimState.UNVERIFIED if has_claims else ClaimState.UNKNOWN
    elif not has_claims:
        # Missing accelerator metadata: unknown, never inferred.
        quality = QualityState.UNKNOWN
        claim_state = ClaimState.UNKNOWN
    else:
        quality = QualityState.OBSERVED
        claim_state = ClaimState.REPORTED if has_claims else ClaimState.UNKNOWN

    unknown_fields: list[str] = []
    if not has_claims:
        unknown_fields.append("capabilities")
    if not has_device:
        unknown_fields.append("device")
    if driver == "unknown":
        unknown_fields.append("driver_state")
    if not distinct_pci:
        unknown_fields.append("pci_id")
    if vram_bytes is None:
        unknown_fields.append("vram_bytes")

    unverified_fields: list[str] = []
    if has_claims and (claim_state is ClaimState.UNVERIFIED or mapping is not MappingState.VERIFIED):
        unverified_fields.append("capabilities")

    return GpuObservation(
        source_id=source_id,
        source_record_id=source_record_id,
        instance_alias=f"{source_id}::gpu::{ordinal}",
        ordinal=ordinal,
        kind="physical",
        vendor=vendor,
        device=device,
        capability_claims=claims,
        driver_state=driver,
        pci_bus=pci_bus,
        pci_slot=pci_slot,
        vram_bytes=vram_bytes,
        mapping_state=mapping,
        quality_state=quality,
        claim_state=claim_state,
        unknown_fields=tuple(unknown_fields),
        unverified_fields=tuple(unverified_fields),
    )


def parse_configured_pool(
    pool: Any,
    *,
    ordinal: int,
    source_id: str,
    source_record_id: str | None = None,
) -> GpuObservation:
    """Parse one `gpus` branch pool entry as a configured pool, never a device.

    v8.5 uses dynamic pools, not v7 static slots. Pool entries are
    configuration objects and stay UNMAPPED; they are never merged with or
    substituted for physical descriptors.
    """
    if not isinstance(pool, dict):
        raise GpuDetectionError("pool entry must be a JSON object")
    return GpuObservation(
        source_id=source_id,
        source_record_id=source_record_id,
        instance_alias=f"{source_id}::pool::{ordinal}",
        ordinal=ordinal,
        kind="configured_pool",
        vendor=None,
        device=pool.get("name") if isinstance(pool.get("name"), str) else None,
        capability_claims={},
        driver_state="unknown",
        pci_bus=None,
        pci_slot=None,
        vram_bytes=None,
        mapping_state=MappingState.UNMAPPED,
        quality_state=QualityState.UNKNOWN,
        claim_state=ClaimState.UNKNOWN,
        unknown_fields=("capabilities", "pci_id", "driver_state", "vram_bytes"),
        unverified_fields=(),
    )


def read_info_gpus(
    snapshot: Any,
    *,
    source_id: str = "fah-local",
    source_record_id: str | None = None,
) -> list[GpuObservation]:
    """Parse the passive snapshot's info.gpus branch into observations.

    The snapshot must pass the sibling client contract's fail-closed
    validation. An absent or empty info.gpus branch yields an empty list:
    absence means unknown, never "no GPU".
    """
    validated = _validate_snapshot(snapshot)
    info = validated["info"]
    gpus = info.get("gpus") if isinstance(info, dict) else None
    if gpus is None or gpus == {} or gpus == []:
        return []

    if isinstance(gpus, list):
        return [
            parse_gpu_entry(
                entry, ordinal=index, source_id=source_id, source_record_id=source_record_id
            )
            for index, entry in enumerate(gpus)
        ]
    if isinstance(gpus, dict):
        return [
            parse_gpu_entry(
                value, ordinal=index, source_id=source_id, source_record_id=source_record_id
            )
            for index, value in enumerate(sorted(gpus.values(), key=lambda v: str(v)))
        ]
    raise GpuDetectionError("info.gpus must be an object or array")


def read_configured_pools(
    snapshot: Any,
    *,
    source_id: str = "fah-local",
    source_record_id: str | None = None,
) -> list[GpuObservation]:
    """Parse the passive snapshot's `gpus` branch (dynamic pools)."""
    validated = _validate_snapshot(snapshot)
    pools = validated.get("gpus")
    if pools is None or pools == {} or pools == []:
        return []
    if isinstance(pools, list):
        entries = pools
    elif isinstance(pools, dict):
        entries = sorted(pools.values(), key=lambda v: str(v))
    else:
        raise GpuDetectionError("gpus branch must be an object or array")
    return [
        parse_configured_pool(
            pool, ordinal=index, source_id=source_id, source_record_id=source_record_id
        )
        for index, pool in enumerate(entries)
    ]


def assert_no_probe_modules_loaded() -> None:
    """Fail when any native accelerator probe module is imported."""
    loaded = sorted(PROBE_MODULES & set(sys.modules))
    if loaded:
        raise GpuDetectionError(f"native probe modules loaded: {loaded}")
