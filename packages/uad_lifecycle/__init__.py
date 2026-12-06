"""Agent lifecycle contract for the Universal Asset & Computational Discovery Platform.

Importable, standard-library-only package (Python 3.12+) defining the
``start`` / ``ready`` / ``drain`` / ``suspend`` / ``teardown`` state machine
with mid-batch stop/opt-out handling, buffered-data preservation, and
deterministic interrupted-restart recovery (``UAD-E03-WP03-T01`` / #296).
"""

from .lifecycle import (
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    AgentLifecycle,
    BufferedRecord,
    CancelResult,
    DrainCrash,
    DrainResult,
    LifecycleError,
    LifecycleState,
    StopResult,
)

__all__ = [
    "AgentLifecycle",
    "BufferedRecord",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "CancelResult",
    "DrainCrash",
    "DrainResult",
    "LifecycleError",
    "LifecycleState",
    "StopResult",
]
