"""Passive CPU detection for Folding@home v8.5 ``info`` (#414).

Reads the already-received Bastet state snapshot's ``info`` branch and
extracts CPU count / thread / architecture fields as typed claims. The adapter
performs ZERO active benchmarking or workload calls and ZERO native probing;
absent/unreported fields stay ``unknown`` and are never fabricated.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from cpu_models import (
    VENDOR_MARKERS,
    CpuObservation,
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


def derive_vendor(brand: str | None) -> str | None:
    """Derive a normalized vendor from the reported brand string, never probing."""
    if brand is None:
        return None
    for marker, vendor in VENDOR_MARKERS.items():
        if marker in brand:
            return vendor
    return None


def detect_cpu(
    snapshot: Any,
    *,
    source_id: str = "fah-local",
    source_record_id: str | None = None,
) -> CpuObservation:
    """Extract CPU claims from the passive snapshot's ``info`` branch."""
    validated = _validate_snapshot(snapshot)
    info = validated["info"]

    architecture = info.get("cpu")
    architecture = architecture if isinstance(architecture, str) and architecture else None

    brand = info.get("cpu_brand")
    brand = brand if isinstance(brand, str) and brand else None

    cpus = info.get("cpus")
    logical_processors = cpus if isinstance(cpus, int) and cpus >= 0 else None

    vendor = derive_vendor(brand)

    unknown_fields: list[str] = []
    if logical_processors is None:
        unknown_fields.append("cpus")
    if architecture is None:
        unknown_fields.append("cpu")
    if brand is None:
        unknown_fields.append("cpu_brand")

    has_any = logical_processors is not None or architecture is not None or brand is not None
    if not has_any:
        quality = QualityState.UNKNOWN
    elif unknown_fields:
        quality = QualityState.PARTIAL
    else:
        quality = QualityState.OBSERVED

    return CpuObservation(
        source_id=source_id,
        source_record_id=source_record_id,
        architecture=architecture,
        vendor=vendor,
        brand=brand,
        logical_processors=logical_processors,
        physical_cores=None,
        quality_state=quality,
        unknown_fields=tuple(unknown_fields),
        workload_executed=False,
    )


def assert_no_probe_modules_loaded() -> None:
    """Fail when any native accelerator probe module is imported."""
    loaded = sorted(PROBE_MODULES & set(sys.modules))
    if loaded:
        raise RuntimeError(f"native probe modules loaded: {loaded}")
