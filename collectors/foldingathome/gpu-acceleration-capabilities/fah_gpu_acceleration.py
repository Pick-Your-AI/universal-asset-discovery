"""Passive Folding@home GPU acceleration capabilities contract (#418).

Represent the vendor backend, driver, and acceleration readiness for the
reported CUDA / OpenCL / HIP support claims with positive/negative/unknown
states — only on evidence, never from a test kernel. Each claim carries an
explicit unverified provenance and a documented support/evidence URL. No
active probing and no folding command is ever issued.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

#: Capability keys the v8.5 daemon reports; anything else is ignored.
CAPABILITY_KEYS = ("cuda", "opencl", "hip")

#: Capability label -> documented support/evidence URL.
CAPABILITY_EVIDENCE = {
    "cuda": {"label": "CUDA", "evidence_url": "https://developer.nvidia.com/cuda-gpus"},
    "opencl": {"label": "OpenCL", "evidence_url": "https://www.khronos.org/opencl/"},
    "hip": {"label": "HIP", "evidence_url": "https://rocm.docs.amd.com/"},
}

#: Folding/control commands the passive adapter must never send.
FORBIDDEN_COMMANDS = frozenset(
    {"state", "config", "link", "dump", "reset", "viz", "log", "fold", "pause", "finish"}
)

#: Native probe modules the adapter must never import.
PROBE_MODULES = frozenset(
    {"cuda", "cupy", "pycuda", "pyopencl", "opencl", "hip", "rocm", "torch", "tensorflow"}
)

#: Unit identity / raw payload keys that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id",
     "uuid", "gpu_uuid", "device_uuid", "raw_value", "raw_payload"}
)


class Readiness(str, Enum):
    POSITIVE = "positive"
    NEGATIVE = "negative"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AccelerationClaim:
    """One capability claim with readiness and documented evidence."""

    capability: str  # cuda | opencl | hip
    label: str  # CUDA | OpenCL | HIP
    vendor: str | None  # GPU vendor, when known
    driver_state: str  # active | disabled | unknown
    readiness: Readiness
    reported_value: str | None  # source-reported value (e.g. version string)
    evidence_url: str
    unverified: bool = True  # reported, never independently probed


@dataclass(frozen=True)
class GpuAcceleration:
    """Passive acceleration-capability result for one GPU descriptor."""

    claims: tuple[AccelerationClaim, ...]
    gpu_present: bool  # a vendor/device is reported
    backend_visible: bool  # at least one POSITIVE capability is reported
    workload_executed: bool = False


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _readiness(value: str | None, driver_state: str, reported: bool) -> Readiness:
    """Derive readiness strictly from reported evidence."""
    if not reported:
        return Readiness.UNKNOWN  # key absent: untested
    if driver_state == "active":
        return Readiness.POSITIVE if value is not None else Readiness.NEGATIVE
    if driver_state == "disabled":
        return Readiness.NEGATIVE
    # driver state unknown: cannot confirm even a reported value
    return Readiness.UNKNOWN


def collect_acceleration(gpu_entry: Any) -> GpuAcceleration:
    """Parse CUDA/OpenCL/HIP acceleration claims from one GPU descriptor."""
    if not isinstance(gpu_entry, dict):
        raise ValueError("gpu entry must be a JSON object")

    vendor = _clean(gpu_entry.get("vendor"))
    device = _clean(gpu_entry.get("device"))
    driver_state = gpu_entry.get("driver")
    driver_state = driver_state if driver_state in ("active", "disabled") else "unknown"

    gpu_present = vendor is not None or device is not None

    claims: list[AccelerationClaim] = []
    backend_visible = False

    for key in CAPABILITY_KEYS:
        meta = CAPABILITY_EVIDENCE[key]
        reported = key in gpu_entry
        value = _clean(gpu_entry.get(key))
        readiness = _readiness(value, driver_state, reported)
        if readiness is Readiness.POSITIVE:
            backend_visible = True
        claims.append(
            AccelerationClaim(
                capability=key,
                label=meta["label"],
                vendor=vendor,
                driver_state=driver_state,
                readiness=readiness,
                reported_value=value,
                evidence_url=meta["evidence_url"],
                unverified=True,
            )
        )

    return GpuAcceleration(
        claims=tuple(claims),
        gpu_present=gpu_present,
        backend_visible=backend_visible,
        workload_executed=False,
    )


def assert_no_probe_modules_loaded() -> None:
    """Fail when any native accelerator probe module is imported."""
    import sys

    loaded = sorted(PROBE_MODULES & set(sys.modules))
    if loaded:
        raise RuntimeError(f"native probe modules loaded: {loaded}")
