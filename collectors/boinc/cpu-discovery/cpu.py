"""Passive BOINC CPU discovery contract (#356).

Extract exposed CPU count/vendor/model/features from an allowlisted
``<get_host_info>`` reply as observed claims. Vendor spelling is normalized
with the raw lineage preserved; logical units are kept distinct from cores
(never inferred); topology and SKU are never inferred from a model string;
missing/unknown values stay ``None``; no workload is executed; and no
privacy-gated identifier (``host_cpid``/serial) leaks into catalog output.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

# Raw BOINC vendor string -> normalized spelling. Unknown vendors pass through
# unchanged; nothing is invented.
VENDOR_MAP = {
    "AuthenticAMD": "AMD",
    "AMD": "AMD",
    "GenuineIntel": "Intel",
    "Intel": "Intel",
    "ARM": "ARM",
    "Arm": "ARM",
    "arm": "ARM",
    "Apple": "Apple",
    "QEMU": "QEMU",
    "KVM": "KVM",
    "Microsoft": "Microsoft",
    "VIA": "VIA",
    "CentaurHauls": "VIA",
}

# Privacy-gated identifiers that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset({"host_cpid", "domain_name", "ip_addr"})


@dataclass(frozen=True)
class CpuDiscovery:
    """Observed CPU claims. Fields not present in the source stay ``None``."""

    vendor: str | None = None
    vendor_raw: str | None = None
    model: str | None = None
    feature_flags: tuple[str, ...] = ()
    logical_processors: int | None = None
    physical_cores: None = None  # never inferred from logical count
    sku: None = None  # never inferred from the model string
    cpu_fpops: float | None = None
    cpu_iops: float | None = None
    workload_executed: bool = False  # passive discovery never runs benchmarks


def normalize_vendor(raw: str | None) -> str | None:
    """Return the normalized vendor spelling, preserving raw lineage elsewhere."""
    if raw is None:
        return None
    value = raw.strip()
    return VENDOR_MAP.get(value, value) if value else None


def _child_text(host_info: ET.Element, field: str) -> str | None:
    child = host_info.find(field)
    return child.text if child is not None else None


def _parse_int(text: str | None) -> int | None:
    if text is None:
        return None
    value = text.strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_float(text: str | None) -> float | None:
    if text is None:
        return None
    value = text.strip()
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _parse_features(text: str | None) -> tuple[str, ...]:
    if text is None:
        return ()
    return tuple(flag for flag in text.split() if flag)


def discover_cpu(xml_text: str) -> CpuDiscovery:
    """Discover CPU claims from a passive ``<host_info>`` reply.

    Accepts a bare ``<host_info>...</host_info>`` fragment or a full
    ``<boinc_gui_rpc_reply>`` envelope, with or without the trailing ``ETX``
    (``0x03``) frame terminator.
    """
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    vendor_raw = _child_text(host_info, "p_vendor")
    model = _child_text(host_info, "p_model")
    model = model.strip() if model is not None and model.strip() else None

    return CpuDiscovery(
        vendor=normalize_vendor(vendor_raw),
        vendor_raw=vendor_raw.strip() if vendor_raw is not None else None,
        model=model,
        feature_flags=_parse_features(_child_text(host_info, "p_features")),
        logical_processors=_parse_int(_child_text(host_info, "p_ncpus")),
        physical_cores=None,
        sku=None,
        cpu_fpops=_parse_float(_child_text(host_info, "p_fpops")),
        cpu_iops=_parse_float(_child_text(host_info, "p_iops")),
        workload_executed=False,
    )
