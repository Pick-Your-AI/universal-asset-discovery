"""Hardware capability detection package (UAD-E03-WP05-T01, #300)."""

from .hardware_capability_detection import (
    CONTRACT_VERSION,
    PROBE_MODULES,
    SUPPORT_STATES,
    VERIFICATION_STATES,
    CapabilityAdapter,
    CapabilityClaim,
    CapabilityReport,
    MockCpuAdapter,
    MockGpuAdapter,
    MockMemoryAdapter,
    assert_no_probe_modules,
    collect_capabilities,
    unknown_claim,
)

__all__ = [
    "CONTRACT_VERSION",
    "PROBE_MODULES",
    "SUPPORT_STATES",
    "VERIFICATION_STATES",
    "CapabilityAdapter",
    "CapabilityClaim",
    "CapabilityReport",
    "MockCpuAdapter",
    "MockGpuAdapter",
    "MockMemoryAdapter",
    "assert_no_probe_modules",
    "collect_capabilities",
    "unknown_claim",
]
