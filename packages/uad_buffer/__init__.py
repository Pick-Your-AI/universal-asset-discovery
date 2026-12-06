"""Local observation buffering for the Universal Asset & Computational Discovery Platform.

Importable, standard-library-only contract (Python 3.12+) defining the
bounded, recoverable observation queue with stable observation IDs, atomic
journal writes, invalid-record quarantine, minimized raw storage and
payload-free logging (``UAD-E03-WP09-T01`` / #308).
"""

from .observation_buffer import (
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    AckResult,
    AppendResult,
    BufferError,
    BufferFullError,
    BufferLogSink,
    BufferStore,
    BufferWriteError,
    DequeueResult,
    DuplicateObservationError,
    InvalidObservationRecordError,
    ObservationBuffer,
    RecoveryReport,
    TARGET_COLLECTION,
    UnknownAckError,
    apply,
    payload_fingerprint,
    stable_observation_id,
)

__all__ = [
    "AckResult",
    "AppendResult",
    "BufferError",
    "BufferFullError",
    "BufferLogSink",
    "BufferStore",
    "BufferWriteError",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "DequeueResult",
    "DuplicateObservationError",
    "InvalidObservationRecordError",
    "ObservationBuffer",
    "RecoveryReport",
    "TARGET_COLLECTION",
    "UnknownAckError",
    "apply",
    "payload_fingerprint",
    "stable_observation_id",
]
