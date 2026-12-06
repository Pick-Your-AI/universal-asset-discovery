"""Passive BOINC ``<coprocs>`` GPU discovery contract (#358).

Read reported coprocessors with per-device, source-scoped identity. Vendor /
backend mapping is documented; unmapped accelerator records are preserved
(never assumed absent); VRAM is reported in bytes; multi-GPU hosts emit one
claim per device (never merged); absent or unparseable values stay unknown or
partial. The adapter never probes CUDA/OpenCL/ROCm, never initializes a
workload, and never leaks a GPU UUID/serial/``host_cpid`` into catalog output.
Standard library only (Python 3.12+).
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
    "coproc_ati": ("AMD", "CAL/OpenCL"),
    "coproc_intel_gpu": ("Intel", "OpenCL"),
    "coproc_apple_gpu": ("Apple", "Metal"),
}

# Identifiers that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)


@dataclass(frozen=True)
class GpuClaim:
    """One per-device GPU observation, source-scoped by type and ordinal."""

    vendor: str | None
    backend: str | None
    ordinal: int
    count: int | None
    name: str | None
    available_ram_bytes: int | None
    opencl_device_version: str | None
    source_tag: str
    unmapped: bool


@dataclass(frozen=True)
class GpuDiscovery:
    """Result of passive ``<coprocs>`` discovery."""

    claims: tuple[GpuClaim, ...]
    unknown: bool
    partial: bool
    workload_executed: bool = False


def _text(element: ET.Element, field: str) -> str | None:
    child = element.find(field)
    return child.text if child is not None else None


def _parse_int(text: str | None) -> tuple[int | None, bool]:
    """Return (value, is_partial). Partial marks unparseable-but-present input."""
    if text is None:
        return None, False
    value = text.strip()
    if not value:
        return None, False
    try:
        return int(value), False
    except ValueError:
        return None, True


def discover_gpus(xml_text: str) -> GpuDiscovery:
    """Discover GPU claims from a passive ``<host_info>`` reply.

    Accepts a bare ``<host_info>...</host_info>`` fragment or a full
    ``<boinc_gui_rpc_reply>`` envelope, with or without the trailing ``ETX``
    (``0x03``) frame terminator.
    """
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    coprocs = host_info.find("coprocs")
    if coprocs is None or len(list(coprocs)) == 0:
        return GpuDiscovery(claims=(), unknown=True, partial=False)

    claims: list[GpuClaim] = []
    partial = False

    for coproc in coprocs:
        tag = coproc.tag.strip()
        vendor, backend = BACKEND_MAP.get(tag, (None, None))
        unmapped = tag not in BACKEND_MAP

        count, count_partial = _parse_int(_text(coproc, "count"))
        partial = partial or count_partial

        ram, ram_partial = _parse_int(_text(coproc, "available_ram"))
        partial = partial or ram_partial

        name = _text(coproc, "name")
        name = name.strip() if name is not None and name.strip() else None
        opencl_version = _text(coproc, "opencl_device_version")

        device_count = count if count is not None and count >= 1 else 1
        for ordinal in range(device_count):
            claims.append(
                GpuClaim(
                    vendor=vendor,
                    backend=backend,
                    ordinal=ordinal,
                    count=count,
                    name=name,
                    available_ram_bytes=ram,
                    opencl_device_version=opencl_version.strip() if opencl_version else None,
                    source_tag=tag,
                    unmapped=unmapped,
                )
            )

    return GpuDiscovery(claims=tuple(claims), unknown=False, partial=partial)
