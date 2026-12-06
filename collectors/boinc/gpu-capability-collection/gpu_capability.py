"""Passive BOINC ``<coprocs>`` GPU capability collection contract (#362).

Read reported GPU capability signals — backend/runtime (CUDA / OpenCL / HIP /
Metal), OpenCL runtime version, and available/total VRAM in bytes — as typed
claims. Every capability is ``unverified`` (reported, never probed); no active
CUDA/OpenCL/ROCm kernel probing or workload init occurs; absent/unparseable
values stay unknown/partial; and no GPU UUID/serial/``host_cpid`` leaks into
``hardware_catalog``. Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"
VRAM_UNIT = "bytes"

# coprocessor element tag -> (vendor, backend/API).
BACKEND_MAP = {
    "coproc_cuda": ("NVIDIA", "CUDA"),
    "coproc_ati": ("AMD", "OpenCL"),
    "coproc_intel_gpu": ("Intel", "OpenCL"),
    "coproc_apple_gpu": ("Apple", "Metal"),
}

# Identifiers that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)


@dataclass(frozen=True)
class GpuCapabilityClaim:
    """One reported GPU capability, source-scoped and never actively probed."""

    backend: str | None  # CUDA / OpenCL / Metal / None (unmapped)
    runtime: str | None  # type attribute (CUDA / OpenCL / HIP / Metal / ...)
    opencl_version: str | None  # opencl_device_version
    available_vram_bytes: int | None
    total_vram_bytes: int | None
    unverified: bool  # always True: reported, never re-verified by probing
    source_tag: str
    unmapped: bool


@dataclass(frozen=True)
class GpuCapability:
    """Passive GPU capability result."""

    claims: tuple[GpuCapabilityClaim, ...]
    unknown: bool
    partial: bool
    workload_executed: bool = False


def _text(element: ET.Element, field: str) -> str | None:
    child = element.find(field)
    return child.text if child is not None else None


def _parse_bytes(text: str | None) -> tuple[int | None, bool]:
    """Return (bytes, is_partial). Partial marks unparseable-but-present input."""
    if text is None:
        return None, False
    value = text.strip()
    if not value:
        return None, False
    try:
        return int(value), False
    except ValueError:
        return None, True


def collect_gpu_capabilities(xml_text: str) -> GpuCapability:
    """Collect passive GPU capability signals from a ``<host_info>`` reply."""
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    coprocs = host_info.find("coprocs")
    if coprocs is None or len(list(coprocs)) == 0:
        return GpuCapability(claims=(), unknown=True, partial=False)

    claims: list[GpuCapabilityClaim] = []
    partial = False

    for coproc in coprocs:
        tag = coproc.tag.strip()
        vendor, backend = BACKEND_MAP.get(tag, (None, None))
        unmapped = tag not in BACKEND_MAP
        runtime = coproc.attrib.get("type")
        runtime = runtime.strip() if runtime and runtime.strip() else None

        opencl_version = _text(coproc, "opencl_device_version")
        opencl_version = opencl_version.strip() if opencl_version and opencl_version.strip() else None

        available, available_partial = _parse_bytes(_text(coproc, "available_ram"))
        total, total_partial = _parse_bytes(_text(coproc, "total_ram"))
        partial = partial or available_partial or total_partial

        claims.append(
            GpuCapabilityClaim(
                backend=backend,
                runtime=runtime,
                opencl_version=opencl_version,
                available_vram_bytes=available,
                total_vram_bytes=total,
                unverified=True,
                source_tag=tag,
                unmapped=unmapped,
            )
        )

    return GpuCapability(claims=tuple(claims), unknown=False, partial=partial)
