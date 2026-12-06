"""Passive BOINC CPU capability collection contract (#360).

Map only the exposed ``p_features`` feature flags with a normalization table,
and read the reported ``p_fpops`` / ``p_iops`` benchmark scores with explicit
units and sample context. Unknown flags are ``unknown`` (never ``unsupported``);
contradictory flags are flagged; no benchmark is ever triggered; and no
privacy-gated identifier leaks. Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

FLOPS_UNIT = "flops"
IOPS_UNIT = "iops"

# Known CPU feature flag -> normalized semantics. Flags outside this table are
# preserved as unknown, never treated as unsupported.
FEATURE_NORMALIZATION = {
    "mmx": "MMX",
    "sse": "SSE",
    "sse2": "SSE2",
    "sse3": "SSE3",
    "ssse3": "SSSE3",
    "sse4_1": "SSE4.1",
    "sse4_2": "SSE4.2",
    "avx": "AVX",
    "avx2": "AVX2",
    "fma": "FMA3",
    "avx512f": "AVX-512 Foundation",
    "aes": "AES-NI",
    "pclmulqdq": "PCLMULQDQ",
    "asimd": "NEON (Advanced SIMD)",
    "fp": "Floating-point",
    "crc32": "CRC32",
    "sha1": "SHA1",
    "sha2": "SHA2",
}

# Feature -> prerequisite feature. A reported flag whose prerequisite is
# missing is marked contradictory (never trusted as a hardware tier).
FLAG_DEPENDENCIES = {
    "avx2": "avx",
    "avx512f": "avx2",
}

# Identifiers that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)


@dataclass(frozen=True)
class FeatureClaim:
    """One per-field feature claim with evidence and normalization."""

    flag: str
    normalized: str | None  # normalized semantics, or None when unknown
    known: bool
    contradictory: bool


@dataclass(frozen=True)
class BenchmarkScore:
    """A reported FLOPS/IOPS score with explicit unit and sample context."""

    value: float
    unit: str
    calculated_at: str | None
    unverified: bool = True  # passive: reported, never independently re-run


@dataclass(frozen=True)
class CpuCapability:
    """Passive CPU capability result."""

    features: tuple[FeatureClaim, ...]
    benchmarks: tuple[BenchmarkScore, ...]
    unknown_flags: tuple[str, ...]
    partial: bool
    workload_executed: bool = False


def _text(element: ET.Element, field: str) -> str | None:
    child = element.find(field)
    return child.text if child is not None else None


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


def collect_capabilities(xml_text: str) -> CpuCapability:
    """Collect passive CPU capability signals from a ``<host_info>`` reply."""
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    raw_features = _text(host_info, "p_features")
    flag_list = [flag for flag in (raw_features or "").split() if flag]
    flag_set = set(flag_list)

    features: list[FeatureClaim] = []
    unknown: list[str] = []
    partial = False

    for flag in flag_list:
        known = flag in FEATURE_NORMALIZATION
        normalized = FEATURE_NORMALIZATION.get(flag)
        contradictory = flag in FLAG_DEPENDENCIES and FLAG_DEPENDENCIES[flag] not in flag_set
        if not known:
            unknown.append(flag)
            partial = True
        if contradictory:
            partial = True
        features.append(
            FeatureClaim(flag=flag, normalized=normalized, known=known, contradictory=contradictory)
        )

    benchmarks: list[BenchmarkScore] = []
    calculated_at = _text(host_info, "p_calculated")
    fpops = _parse_float(_text(host_info, "p_fpops"))
    iops = _parse_float(_text(host_info, "p_iops"))
    if fpops is not None:
        benchmarks.append(
            BenchmarkScore(value=fpops, unit=FLOPS_UNIT, calculated_at=calculated_at, unverified=True)
        )
    if iops is not None:
        benchmarks.append(
            BenchmarkScore(value=iops, unit=IOPS_UNIT, calculated_at=calculated_at, unverified=True)
        )

    return CpuCapability(
        features=tuple(features),
        benchmarks=tuple(benchmarks),
        unknown_flags=tuple(unknown),
        partial=partial,
        workload_executed=False,
    )
