"""Platform abstraction for the Universal Asset & Computational Discovery Platform.

Importable, standard-library-only contract (Python 3.12+) abstracting OS
identity and read-only service adapters across Linux, Windows and macOS,
with explicit mobile/unavailable reporting and typed, normalized platform
errors that never attempt elevation (``UAD-E03-WP04-T01`` / #298).
"""

from .platform_abstraction import (
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    AdapterCapabilities,
    EscalationRefusedError,
    NormalizedPlatformError,
    Platform,
    PlatformAbstractionError,
    PlatformErrorCode,
    PlatformIdentity,
    PlatformWriteRefusedError,
    PrivilegeCheckResult,
    PrivilegeGuard,
    PrivilegeSnapshot,
    ServiceAdapter,
    ServiceQueryResult,
    ShellFallbackRefusedError,
    SyntheticServiceAdapter,
    TARGET_COLLECTION,
    apply,
    detect_platform,
    normalize_platform_error,
)

__all__ = [
    "AdapterCapabilities",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "EscalationRefusedError",
    "NormalizedPlatformError",
    "Platform",
    "PlatformAbstractionError",
    "PlatformErrorCode",
    "PlatformIdentity",
    "PlatformWriteRefusedError",
    "PrivilegeCheckResult",
    "PrivilegeGuard",
    "PrivilegeSnapshot",
    "ServiceAdapter",
    "ServiceQueryResult",
    "ShellFallbackRefusedError",
    "SyntheticServiceAdapter",
    "TARGET_COLLECTION",
    "apply",
    "detect_platform",
    "normalize_platform_error",
]
