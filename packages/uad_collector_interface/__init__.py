"""Common collector interface for the Universal Asset & Computational Discovery Platform.

Importable, standard-library-only contract (Python 3.12+) defining the
``probe`` / ``collect`` / ``cancel`` / ``health`` surface with bounded typed
results, deadline/cancellation context, backpressure, partial data, and an
explicit timeout-vs-unsupported distinction (``UAD-E03-WP02-T01`` / #294).
"""

from .interface import (
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    DEFAULT_MAX_PAYLOAD_BYTES,
    DEFAULT_MAX_RECORDS,
    BackpressureError,
    Bounds,
    CancelResult,
    CollectResult,
    Collector,
    CollectorCancelledError,
    CollectorContext,
    CollectorContractError,
    CollectorState,
    CollectorTimeoutError,
    HealthResult,
    OperationStatus,
    ProbeResult,
    UnsupportedOperationError,
    raise_for_status,
)
from .stub import StubCollector

__all__ = [
    "BackpressureError",
    "Bounds",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "CancelResult",
    "CollectResult",
    "Collector",
    "CollectorCancelledError",
    "CollectorContext",
    "CollectorContractError",
    "CollectorState",
    "CollectorTimeoutError",
    "DEFAULT_MAX_PAYLOAD_BYTES",
    "DEFAULT_MAX_RECORDS",
    "HealthResult",
    "OperationStatus",
    "ProbeResult",
    "StubCollector",
    "UnsupportedOperationError",
    "raise_for_status",
]
