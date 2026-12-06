"""Evidence attribution: source and proof summary for individual facts (#975).

Standard library only (Python 3.12+). Flat module (no ``__init__.py``) so a
full-repo pytest run never collides on a bare ``attribution`` module name.

- Exposes ``confidence`` (evidence tier), ``timestamps`` and a ``policy_decision``
  (the #282 deterministic choice, with explicit ties) for one field.
- Withholds forbidden raw/identity fields (serial, UUID, tenant, account,
  network, raw payload) from the summary and records them in ``withheld_fields``.
- Reports an expired raw reference explicitly (``raw_ref_status: "expired"``)
  rather than leaking the reference.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"

FORBIDDEN_FIELDS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "uuid",
        "gpu_uuid",
        "device_uuid",
        "device_id",
        "tenant_id",
        "account_id",
        "username",
        "hostname",
        "ip_addr",
        "mac_addr",
        "raw_value",
        "raw_payload",
    }
)

_PACKAGES_DIR = str(Path(__file__).resolve().parents[4] / "packages")
if _PACKAGES_DIR not in sys.path:
    sys.path.insert(0, _PACKAGES_DIR)
from uad_conflict_resolution.conflict_resolution import arbitrate  # noqa: E402


def build_attribution(field_name: str, claims: list[dict], *, now: int | None = None) -> dict:
    """Summarize source/proof for one field, withholding forbidden raw fields."""
    withheld = sorted(
        {key for claim in claims for key in claim if str(key).lower() in FORBIDDEN_FIELDS}
    )

    sanitized = [
        {key: value for key, value in claim.items() if str(key).lower() not in FORBIDDEN_FIELDS}
        for claim in claims
    ]

    choice = arbitrate(sanitized)
    preferred = next(claim for claim in sanitized if claim["claim_id"] == choice["claim_id"])

    raw_ref_status = "available"
    for claim in claims:
        raw_ref = claim.get("raw_ref")
        if isinstance(raw_ref, dict) and raw_ref.get("expires_at") is not None:
            if now is not None and raw_ref["expires_at"] < now:
                raw_ref_status = "expired"

    return {
        "field": field_name,
        "value": preferred.get("value"),
        "confidence": preferred.get("confidence_tier"),
        "timestamps": {
            "observed_at": preferred.get("observed_at"),
            "ingested_at": preferred.get("ingested_at"),
        },
        "policy_decision": {
            "preferred_claim_id": choice["claim_id"],
            "tie": choice["tie"],
            "decided_by": choice["decided_by"],
        },
        "sources": [
            {
                "source_id": claim.get("source_id"),
                "source_type": claim.get("source_type", "unknown"),
                "recorded_at": claim.get("recorded_at"),
            }
            for claim in sanitized
        ],
        "raw_ref_status": raw_ref_status,
        "withheld_fields": withheld,
    }
