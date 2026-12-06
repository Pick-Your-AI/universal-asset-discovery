"""Passive BOINC resource availability contract (#366).

Treat the read-only activity/policy snapshot as observed availability, never
as authorization or a capacity promise. Parse the reported preference/schedule
modes (``task_mode`` / ``gpu_mode`` / ``network_mode``), the idle-throttle /
suspend reason, and disk quota as typed, unverified claims. Project/task
details are omitted; client preferences are never mutated; no execution is
triggered. Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
import time
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

# BOINC run-mode integer -> label. Reported, never altered.
RUN_MODE_LABELS = {"1": "always", "2": "auto", "3": "never"}

# Mutating/control RPCs the passive adapter must never issue.
FORBIDDEN_RPCS = frozenset(
    {"set_run_mode", "set_gpu_mode", "set_network_mode", "set_global_prefs_override", "run_benchmarks"}
)

# Identifiers that must never reach hardware_catalog.
PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)


@dataclass(frozen=True)
class ResourceAvailability:
    """Scoped availability status with observed time and unknown reasons."""

    task_mode: str | None  # always | auto | never | None (unknown)
    gpu_mode: str | None
    network_mode: str | None
    suspend_state: str  # none | battery | suspended | paused | ambiguous | unknown
    suspend_reason: str | None  # label or None
    disk_available_bytes: int | None
    disk_total_bytes: int | None
    observed_at: float  # epoch-seconds observation reference
    unknown_fields: tuple[str, ...]
    transition_requested: bool = False  # never mutated
    unverified: bool = True  # reported, never re-confirmed


def _text(element: ET.Element, field: str) -> str | None:
    child = element.find(field)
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


def _mode_label(raw: str | None) -> str | None:
    if raw is None:
        return None
    value = raw.strip()
    return RUN_MODE_LABELS.get(value)


def classify_suspend(raw: str | None) -> tuple[str, str | None]:
    """Classify the suspend reason into a state and label."""
    if raw is None:
        return "unknown", None
    value = raw.strip()
    if value == "0":
        return "none", "none"
    if value == "1":
        return "battery", "batteries"
    if value in ("16384", "32768"):
        return "battery", "battery_charging_or_overheated"
    if value == "4":
        return "suspended", "user_request"
    try:
        int(value)
    except ValueError:
        return "ambiguous", None
    return "paused", "idle_throttle_or_quota"


def collect_availability(xml_text: str, *, now: float | None = None) -> ResourceAvailability:
    """Collect passive resource availability from a ``<host_info>`` / ``<cc_status>`` reply."""
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    now = time.time() if now is None else now

    cc_status = host_info.find("cc_status")
    task_raw = _text(cc_status, "task_mode") if cc_status is not None else None
    gpu_raw = _text(cc_status, "gpu_mode") if cc_status is not None else None
    net_raw = _text(cc_status, "network_mode") if cc_status is not None else None
    suspend_raw = _text(cc_status, "task_suspend_reason") if cc_status is not None else None

    suspend_state, suspend_reason = classify_suspend(suspend_raw)

    disk_total = _parse_int(_text(host_info, "d_total"))
    disk_free = _parse_int(_text(host_info, "d_free"))

    unknown_fields: list[str] = []
    task_label = _mode_label(task_raw)
    gpu_label = _mode_label(gpu_raw)
    net_label = _mode_label(net_raw)
    if task_label is None:
        unknown_fields.append("task_mode")
    if gpu_label is None:
        unknown_fields.append("gpu_mode")
    if net_label is None:
        unknown_fields.append("network_mode")
    if suspend_state in ("unknown", "ambiguous"):
        unknown_fields.append("task_suspend_reason")
    if disk_total is None:
        unknown_fields.append("d_total")
    if disk_free is None:
        unknown_fields.append("d_free")

    return ResourceAvailability(
        task_mode=task_label,
        gpu_mode=gpu_label,
        network_mode=net_label,
        suspend_state=suspend_state,
        suspend_reason=suspend_reason,
        disk_available_bytes=disk_free,
        disk_total_bytes=disk_total,
        observed_at=now,
        unknown_fields=tuple(unknown_fields),
        transition_requested=False,
        unverified=True,
    )
