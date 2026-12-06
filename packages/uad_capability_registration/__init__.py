"""UAD capability registration (E03-WP17, issue #346)."""

from .capability_registration import (
    APPROVED_COLLECTORS,
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    CapabilityManifest,
    CapabilityRegistrationError,
    CapabilityRegistry,
    PluginVersion,
    Registration,
    RegistrationOutcome,
    load_document,
    validate_document,
)

__all__ = [
    "APPROVED_COLLECTORS",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "CapabilityManifest",
    "CapabilityRegistrationError",
    "CapabilityRegistry",
    "PluginVersion",
    "Registration",
    "RegistrationOutcome",
    "load_document",
    "validate_document",
]
