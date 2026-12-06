"""UAD collector version management (E03-WP16, issue #344)."""

from .collector_version_management import (
    COMPATIBILITY_MATRIX,
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    Assessment,
    CollectorLedger,
    CollectorRecord,
    QuarantineEntry,
    Version,
    VersionError,
    assess,
    assess_record,
    native_schema,
)

__all__ = [
    "COMPATIBILITY_MATRIX",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "Assessment",
    "CollectorLedger",
    "CollectorRecord",
    "QuarantineEntry",
    "Version",
    "VersionError",
    "assess",
    "assess_record",
    "native_schema",
]
