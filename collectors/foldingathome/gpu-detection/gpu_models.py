"""GPU detection models for passive Folding@home v8.5 discovery (#416).

Unique module names within collectors/foldingathome: this package does not
reuse the names of the sibling client contract (client.py) or the
discovery-only gate (discovery_gate.py). Standard library only
(Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

#: Capability keys the v8.5 daemon reports; anything else is ignored.
CAPABILITY_KEYS = ("cuda", "opencl", "hip")

#: Driver states the adapter distinguishes. Anything unverifiable is unknown.
DRIVER_STATES = frozenset({"active", "disabled", "unknown"})


class MappingState(str, Enum):
    """Whether a source entry maps to a distinct physical device.

    VERIFIED   - distinct PCI identifiers and an active driver; identity
                 is unambiguous within this snapshot.
    AMBIGUOUS  - ordinal-only identity (no PCI identifiers, or the driver
                 is disabled so the listing cannot be confirmed). Identical
                 devices without PCI identifiers are never merged and never
                 assumed distinct.
    UNMAPPED   - nothing identifiable (no device name and no capability
                 claims); configured pools also stay unmapped and are never
                 treated as physical devices.
    """

    VERIFIED = "verified"
    AMBIGUOUS = "ambiguous"
    UNMAPPED = "unmapped"


class QualityState(str, Enum):
    """Observation quality per the user_data envelope rules."""

    OBSERVED = "observed"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class ClaimState(str, Enum):
    """Catalog state of a source-reported capability claim.

    Snapshot claims are source-reported and never independently probed:
    without distinct PCI identifiers or an active driver they stay
    unverified; absent claims stay unknown.
    """

    REPORTED = "reported"
    UNVERIFIED = "unverified"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class GpuObservation:
    """Source-visible GPU descriptor read from the passive snapshot.

    Instance aliases are source-scoped: stable within one snapshot ordinal
    space only, never assumed stable across snapshots or machines. No GPU
    UUID, serial, tenant or raw payload field exists here; unit identity
    belongs exclusively to user_data.
    """

    source_id: str
    source_record_id: str | None
    instance_alias: str
    ordinal: int
    kind: str  # "physical" | "configured_pool"
    vendor: str | None
    device: str | None
    capability_claims: dict[str, str | None]
    driver_state: str
    pci_bus: str | None
    pci_slot: str | None
    vram_bytes: int | None
    mapping_state: MappingState
    quality_state: QualityState
    claim_state: ClaimState
    unknown_fields: tuple[str, ...]
    unverified_fields: tuple[str, ...]


class GpuDetectionError(ValueError):
    """Raised when a snapshot or GPU entry violates the detection contract."""


#: Keys that must never enter hardware_catalog from a GPU record. Unit
#: identity (UUID/serial), tenant scoping and raw payloads stay in user_data.
FORBIDDEN_CATALOG_KEYS: frozenset[str] = frozenset(
    {
        "serial_number",
        "unit_serial",
        "uuid",
        "gpu_uuid",
        "device_uuid",
        "device_id",
        "tenant_id",
        "raw_value",
        "raw_payload",
    }
)


class GpuCatalogAdmissionError(ValueError):
    """Raised when a catalog claim carries unit/tenant/raw identity keys."""


def _find_forbidden_keys(payload: Any, forbidden: frozenset[str]) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in forbidden:
                found.append(str(key))
            found.extend(_find_forbidden_keys(value, forbidden))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(_find_forbidden_keys(item, forbidden))
    return found


def to_catalog_claim(observation: GpuObservation) -> dict[str, Any]:
    """Build a hardware_catalog GPU claim with no unit identity fields.

    The claim carries product/spec-level facts only (vendor, model,
    source-reported capability claims with explicit claim states, PCI
    catalog identifiers, quality state). Instance aliases, ordinals, VRAM
    bytes of the specific unit, and everything else unit-scoped is omitted.
    """
    if observation.kind != "physical":
        raise GpuCatalogAdmissionError(
            "configured pools are not physical devices and have no catalog claim"
        )
    claim: dict[str, Any] = {
        "source": observation.source_id,
        "kind": "gpu",
        "vendor": observation.vendor,
        "model": observation.device,
        "capability_claims": {
            key: {"value": value, "state": observation.claim_state.value}
            for key, value in observation.capability_claims.items()
        },
        "driver_state": observation.driver_state,
        "pci_bus": observation.pci_bus,
        "pci_slot": observation.pci_slot,
        "quality_state": observation.quality_state.value,
        "mapping_state": observation.mapping_state.value,
        "unverified_fields": list(observation.unverified_fields),
    }
    assert_catalog_admissible(claim)
    return claim


def assert_catalog_admissible(claim: dict[str, Any]) -> None:
    """Fail closed when a catalog claim carries unit/tenant/raw identity keys."""
    leaked = _find_forbidden_keys(claim, FORBIDDEN_CATALOG_KEYS)
    if leaked:
        raise GpuCatalogAdmissionError(
            "catalog claim carries forbidden unit/tenant/raw keys: "
            + ", ".join(sorted(set(leaked)))
        )
