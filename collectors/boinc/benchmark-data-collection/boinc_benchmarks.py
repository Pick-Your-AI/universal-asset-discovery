"""Passive BOINC benchmark data collection contract (#364).

Read existing benchmark figures — ``p_fpops`` (floating-point ops/sec),
``p_iops`` (integer ops/sec), ``p_membw`` (memory bandwidth), and the
``p_calculated`` sample timestamp — only when the source exposes them. Each
claim preserves its origin and unit and is ``unverified`` (reported, never
re-run). A freshness policy marks stale scores, disabled/absent metrics are
reported without launching a run, and no benchmark is ever executed or
triggered. Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
import time
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

# Benchmark source field -> (metric, unit).
BENCHMARK_SPECS = (
    ("p_fpops", "fpops", "flops"),
    ("p_iops", "iops", "iops"),
    ("p_membw", "membw", "bytes_per_second"),
)

# Scores older than this many seconds are reported as stale.
STALE_AFTER_SECONDS = 90 * 24 * 3600  # 90 days

# Mutating/control RPCs the passive adapter must never trigger.
FORBIDDEN_RPCS = frozenset(
    {"run_benchmarks", "set_run_mode", "set_gpu_mode", "set_network_mode", "project_attach"}
)

# Identifiers that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)


@dataclass(frozen=True)
class BenchmarkClaim:
    """One reported benchmark figure with provenance, unit, and freshness."""

    metric: str  # fpops | iops | membw
    value: float | None
    unit: str  # flops | iops | bytes_per_second
    source_field: str  # p_fpops | p_iops | p_membw
    source_value: str | None  # raw reported value (provenance)
    calculated_at: str | None  # p_calculated (sample timestamp, provenance)
    stale: bool  # True when older than STALE_AFTER_SECONDS
    unverified: bool = True  # passive: reported, never re-run


@dataclass(frozen=True)
class BenchmarkCollection:
    """Passive benchmark collection result."""

    claims: tuple[BenchmarkClaim, ...]
    disabled: bool  # True when no benchmark figures are reported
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


def collect_benchmarks(xml_text: str, *, now: float | None = None) -> BenchmarkCollection:
    """Collect passive benchmark claims from a ``<host_info>`` reply.

    ``now`` is an epoch-seconds reference for the freshness policy; it defaults
    to the current time and can be injected for deterministic tests.
    """
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    now = time.time() if now is None else now
    calculated_at = _text(host_info, "p_calculated")
    calculated_at = calculated_at.strip() if calculated_at and calculated_at.strip() else None
    calculated_epoch = _parse_float(calculated_at)

    claims: list[BenchmarkClaim] = []
    reported = False

    for source_field, metric, unit in BENCHMARK_SPECS:
        raw = _text(host_info, source_field)
        raw = raw.strip() if raw and raw.strip() else None
        value = _parse_float(raw)
        stale = False
        if value is not None:
            reported = True
            if calculated_epoch is not None:
                stale = (now - calculated_epoch) > STALE_AFTER_SECONDS
        claims.append(
            BenchmarkClaim(
                metric=metric,
                value=value,
                unit=unit,
                source_field=source_field,
                source_value=raw,
                calculated_at=calculated_at,
                stale=stale,
                unverified=True,
            )
        )

    return BenchmarkCollection(
        claims=tuple(claims),
        disabled=not reported,
        workload_executed=False,
    )
