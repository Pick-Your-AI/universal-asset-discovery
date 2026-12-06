"""Dead-letter quarantine package (E12-WP14-T01, #906).

This directory is hyphenated and can never be imported as a dotted
package; consumers import the module flat (`from dead_letter import ...`)
after inserting this directory into sys.path. This file exists for the
deliverable's package shape and mirrors those exports.
"""

from __future__ import annotations

import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from dead_letter import (  # noqa: E402, F401
    ACCESS_ROLES,
    MAX_PAYLOAD_BYTES,
    MAX_REQUEUE_ATTEMPTS,
    POLICY_VERSION,
    REDACTED,
    AuditEvent,
    DeadLetterAccessError,
    DeadLetterError,
    DeadLetterRecord,
    DeadLetterStore,
    RequeueDenied,
    RequeueResult,
    from_retry_dead_letter,
    synthetic_digest,
)

__all__ = [
    "ACCESS_ROLES",
    "MAX_PAYLOAD_BYTES",
    "MAX_REQUEUE_ATTEMPTS",
    "POLICY_VERSION",
    "REDACTED",
    "AuditEvent",
    "DeadLetterAccessError",
    "DeadLetterError",
    "DeadLetterRecord",
    "DeadLetterStore",
    "RequeueDenied",
    "RequeueResult",
    "from_retry_dead_letter",
    "synthetic_digest",
]
