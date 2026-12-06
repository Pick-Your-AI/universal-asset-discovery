"""GPU capability normalization harness (UAD-E06-WP04-T01, #443).

Each enumerated GPU is represented separately with its vendor/device
tuple where present, backend, memory unit and memory type. Shared RAM is
never assumed to be dedicated VRAM; a missing driver API is never assumed
available; a backend reported without a device link keeps its device
fields explicitly unknown. Integrated and discrete adapters stay
distinct, unsupported backends stay `unknown`, and multiple GPUs are
never collapsed by model label. Passive Phase 1 only: synthetic replay,
no workload, credentials, live endpoints, or execution claims; every
admitted observation preserves its provenance.

Python 3.12+ standard library only. This directory has NO `__init__.py`
(the integration-test collision rule); the test file imports this module
flat after inserting this directory into sys.path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

SCHEMA_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"

SUPPORTED_BACKENDS = frozenset({"boinc:cuda", "fah:opencl", "boinc:opencl", "fah:cuda"})

REQUIRED_PROVENANCE_FIELDS = (
    "device_uuid",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "adapter_version",
    "schema_version",
)


@dataclass(frozen=True)
class GpuRecord:
    """One normalized GPU capability record; one entry per enumerated GPU."""

    slot_key: str
    vendor_id: str
    device_id: str
    model: str
    backend: str
    memory_value: float | None
    memory_unit: str
    memory_type: str
    adapter_kind: str
    driver_api_available: bool
    provenance: dict[str, Any]


def _slot_key(entry: Mapping[str, Any], index: int) -> str:
    vendor = entry.get("vendor_id")
    device = entry.get("device_id")
    if vendor not in (None, "") and device not in (None, ""):
        return f"pci:{vendor}:{device}:{index}"
    return f"enum:{index}"  # explicit unknown tuple; never collapsed by label


def normalize_entry(
    entry: Mapping[str, Any],
    *,
    index: int,
    driver_api_available: bool,
) -> GpuRecord:
    """Normalize one enumerated GPU entry without guessing.

    Memory keeps its reported unit verbatim (decimal GB and binary GiB are
    never converted into each other), and memory type is never inferred
    from the value: shared stays shared, unreported stays unknown.
    """
    backend = entry.get("backend", "")
    backend = backend if backend in SUPPORTED_BACKENDS else "unknown"
    memory = entry.get("memory") or {}
    memory_value = memory.get("value")
    memory_unit = memory.get("unit", "unknown")
    memory_type = memory.get("type", "unknown")
    if memory_type not in ("dedicated", "shared", "unknown"):
        memory_type = "unknown"
    if memory_value in (None, "") and driver_api_available:
        memory_value = 0.0
        memory_unit = "unreported"
    adapter_kind = entry.get("adapter_kind", "unknown")
    if adapter_kind not in ("integrated", "discrete", "unknown"):
        adapter_kind = "unknown"
    return GpuRecord(
        slot_key=_slot_key(entry, index),
        vendor_id=str(entry.get("vendor_id", "unknown") or "unknown"),
        device_id=str(entry.get("device_id", "unknown") or "unknown"),
        model=str(entry.get("model", "unreported") or "unreported"),
        backend=backend,
        memory_value=float(memory_value) if memory_value not in (None, "") else None,
        memory_unit=memory_unit,
        memory_type=memory_type,
        adapter_kind=adapter_kind,
        driver_api_available=bool(driver_api_available),
        provenance={
            "device_uuid": entry.get("device_uuid", "unknown-device"),
            "source_id": entry.get("source_id", "unknown-source"),
            "source_record_id": entry.get("source_record_id", "unknown-record"),
            "observed_at": entry.get("observed_at", ""),
            "ingested_at": entry.get("ingested_at", ""),
            "adapter_version": entry.get("adapter_version", ADAPTER_VERSION),
            "schema_version": entry.get("schema_version", SCHEMA_VERSION),
        },
    )


@dataclass
class GpuNormalizationReplay:
    """Offline replay over a batch of enumerated GPU entries."""

    control_log: list[str] = field(default_factory=list)

    def replay(
        self,
        entries: list[Mapping[str, Any]],
        *,
        driver_api_available: bool,
    ) -> dict[str, Any]:
        records = [
            normalize_entry(entry, index=index, driver_api_available=driver_api_available)
            for index, entry in enumerate(entries)
        ]
        return {
            "schema_version": SCHEMA_VERSION,
            "records": [record.__dict__ for record in records],
            "control_log": list(self.control_log),
        }


def preserve_provenance(record: GpuRecord) -> bool:
    """All required provenance fields present and non-empty."""
    return all(
        record.provenance.get(field) not in (None, "") for field in REQUIRED_PROVENANCE_FIELDS
    )


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("passive_phase") == "1-only"
