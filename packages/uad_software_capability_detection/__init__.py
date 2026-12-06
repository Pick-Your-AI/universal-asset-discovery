"""UAD software capability detection (E03-WP06, issue #302)."""

from .software_capability_detection import (
    AUTHORIZED_SOURCES,
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    DetectionResult,
    Occurrence,
    SoftwareCapabilityDetector,
    SoftwareDetectionError,
    StoredOccurrence,
    is_private_user_path,
    load_document,
    validate_document,
)

__all__ = [
    "AUTHORIZED_SOURCES",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "DetectionResult",
    "Occurrence",
    "SoftwareCapabilityDetector",
    "SoftwareDetectionError",
    "StoredOccurrence",
    "is_private_user_path",
    "load_document",
    "validate_document",
]
