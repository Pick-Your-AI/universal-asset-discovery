"""CPU detection models for passive Folding@home v8.5 discovery (#414).

Unique module names within ``collectors/foldingathome``: this package does not
reuse the names of the sibling client contract (``client.py``), the
discovery-only gate (``discovery_gate.py``), or the GPU detector
(``gpu_models.py`` / ``gpu_detector.py``). Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

#: ``info.cpu_brand`` substrings -> normalized vendor. Never probed; a brand
#: that matches nothing stays ``unknown`` (vendor ``None``).
VENDOR_MARKERS = {
    "Intel": "Intel",
    "AMD": "AMD",
    "Apple": "Apple",
    "ARM": "ARM",
    "Arm": "ARM",
    "QEMU": "QEMU",
    "KVM": "KVM",
    "Microsoft": "Microsoft",
}


class QualityState(str, Enum):
    OBSERVED = "observed"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class CpuObservation:
    """Typed CPU claims read from the passive Bastet ``info`` branch."""

    source_id: str
    source_record_id: str | None
    architecture: str | None  # info.cpu (e.g. "amd64", "x86_64", "aarch64")
    vendor: str | None  # derived from cpu_brand only, never probed
    brand: str | None  # info.cpu_brand, verbatim
    logical_processors: int | None  # info.cpus (threads), never cores
    physical_cores: None  # never inferred from the thread count
    quality_state: QualityState
    unknown_fields: tuple[str, ...]
    workload_executed: bool = False
