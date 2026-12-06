"""Offline sync spool package (E12-WP15-T01, #907).

services/ingest follows the repo's flat-import convention: this directory
is never dotted-imported; consumers insert this directory into sys.path
and `from offline_sync import ...`. This file exists for the deliverable's
package shape and mirrors those exports.
"""

from __future__ import annotations

import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from offline_sync import (  # noqa: E402, F401
    POLICY_VERSION,
    REVOCATION_ACTIONS,
    DrainResult,
    OfflineSpool,
    SpoolError,
    SpoolFullError,
    SpooledRecord,
    WriteResult,
    check_fixture_metadata,
    spool_idempotency_key,
    synthetic_decrypt,
    synthetic_encrypt,
)

__all__ = [
    "POLICY_VERSION",
    "REVOCATION_ACTIONS",
    "DrainResult",
    "OfflineSpool",
    "SpoolError",
    "SpoolFullError",
    "SpooledRecord",
    "WriteResult",
    "check_fixture_metadata",
    "spool_idempotency_key",
    "synthetic_decrypt",
    "synthetic_encrypt",
]
