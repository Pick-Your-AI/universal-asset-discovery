"""UAD agent rollback (E03-WP14, issue #318)."""

from .agent_rollback import (
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    AgentRollbackError,
    AgentVersion,
    MockTransport,
    QuarantineEntry,
    QueueRecord,
    RollbackJournal,
    RollbackManager,
    SendOutcome,
    is_compatible,
)

__all__ = [
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "AgentRollbackError",
    "AgentVersion",
    "MockTransport",
    "QuarantineEntry",
    "QueueRecord",
    "RollbackJournal",
    "RollbackManager",
    "SendOutcome",
    "is_compatible",
]
