"""Licensing metadata contract (UAD-E10-WP13-T01, #722).

Store declared license claims separately from concluded review, attribution,
source revision and redistribution/commercial decision. Standard library
only; Python 3.12+.

Rules:

* A claim records the declared license, its origin (submitted, observed or
  inferred), attribution, source revision and a reference to the license
  text. Declared claims are never conflated with conclusions: a review
  writes ``concluded_review`` separately and never mutates the declaration.
* Public access is not a grant: ``public_access: true`` never produces an
  approved redistribution decision. Every record starts with the decision
  ``held``; only an explicit, reviewed decision changes it.
* Unknown or custom licenses hold redistribution decisions: no automatic
  approval exists anywhere. Source text and claim remain traceable via
  ``claim_text_ref`` and ``source_revision``.
* A marketing label is not a license: claims carrying only a marketing
  label are recorded with ``license_kind: marketing_label_only`` and keep
  the decision held.
* ``software_catalog`` stores product/release/package licensing claims only.
  Tenant, device, installation, serial and user keys are refused at any
  depth.
* Fixture tests verify contract mechanics only; they claim no legal advice
  or compliance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

VALID_SOURCES = ("submitted", "observed", "inferred")
VALID_DECISIONS = ("held", "approved", "denied")
VALID_LICENSE_KINDS = ("declared", "missing", "unknown", "custom", "marketing_label_only")

FORBIDDEN_KEY_SUBSTRINGS = ("tenant", "device", "install", "serial", "user")

_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def find_forbidden_keys(payload: Any) -> list[str]:
    """Forbidden keys at any depth: tenant/device/installation/serial/user."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(key, str):
                lowered = key.lower().replace("-", "_")
                if any(sub in lowered for sub in FORBIDDEN_KEY_SUBSTRINGS):
                    found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class LicensingStore:
    """In-memory reference store for licensing claims and reviews."""

    claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    review_counters: dict[str, int] = field(default_factory=dict)

    # -- claim submission -----------------------------------------------------------

    def submit_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        license_claim_id = str(operation.get("license_claim_id") or "")
        product_id = str(operation.get("product_id") or "")
        source = operation.get("source")
        declared = operation.get("declared_license")
        if not license_claim_id or not _ID_RE.fullmatch(license_claim_id) or not product_id:
            return {"disposition": "refused", "reason": "invalid_shape"}
        if source not in VALID_SOURCES:
            return {"disposition": "refused", "reason": "invalid_source"}
        if license_claim_id in self.claims:
            return {"disposition": "refused", "reason": "duplicate_claim"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_keys_found", "keys": forbidden}
        if not isinstance(declared, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        record = {
            "license_claim_id": license_claim_id,
            "product_id": product_id,
            "source": source,
            "declared_license": {
                "spdx": declared.get("spdx"),
                "custom_text_ref": declared.get("custom_text_ref"),
                "marketing_label": declared.get("marketing_label"),
            },
            "license_kind": self._classify_declared(declared),
            "public_access": bool(operation.get("public_access", False)),
            "attribution": list(operation.get("attribution") or []),
            "source_revision": operation.get("source_revision"),
            "claim_text_ref": operation.get("claim_text_ref"),
            "concluded_review": None,
            "redistribution_decision": {
                "decision": "held",
                "reason": "no review yet; public access is not a grant",
                "actor": None,
                "at": None,
            },
        }
        self.claims[license_claim_id] = record
        return {"disposition": "accepted", "reason": "ok", "claim": dict(record)}

    @staticmethod
    def _classify_declared(declared: dict[str, Any]) -> str:
        spdx = declared.get("spdx")
        custom = declared.get("custom_text_ref")
        marketing = declared.get("marketing_label")
        if spdx:
            return "declared"
        if custom:
            return "custom"
        if marketing:
            return "marketing_label_only"
        return "missing"

    # -- concluded review ------------------------------------------------------------

    def record_review(self, operation: dict[str, Any]) -> dict[str, Any]:
        license_claim_id = str(operation.get("license_claim_id") or "")
        record = self.claims.get(license_claim_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_claim"}
        if record["concluded_review"] is not None:
            return {"disposition": "refused", "reason": "duplicate_review"}
        concluded = operation.get("concluded")
        if not isinstance(concluded, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        kind = concluded.get("license_kind")
        if kind not in VALID_LICENSE_KINDS:
            return {"disposition": "refused", "reason": "invalid_license_kind"}
        # Reviews never mutate the declared claim.
        review = {
            "review_id": f"rev-{self.review_counters.get('n', 0) + 1}",
            "license_claim_id": license_claim_id,
            "reviewer": operation.get("reviewer"),
            "at": operation.get("at"),
            "concluded": dict(concluded),
            "attribution": list(operation.get("attribution") or []),
        }
        self.review_counters["n"] = self.review_counters.get("n", 0) + 1
        record["concluded_review"] = review
        # Unknown, custom, missing and marketing-label conclusions hold the
        # decision: never auto-approve.
        return {"disposition": "accepted", "reason": "ok", "claim": dict(record)}

    # -- explicit redistribution/commercial decision -----------------------------------

    def set_decision(self, operation: dict[str, Any]) -> dict[str, Any]:
        license_claim_id = str(operation.get("license_claim_id") or "")
        record = self.claims.get(license_claim_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_claim"}
        if record["concluded_review"] is None:
            return {"disposition": "refused", "reason": "decision_without_review"}
        decision = operation.get("decision")
        if decision not in VALID_DECISIONS:
            return {"disposition": "refused", "reason": "invalid_decision"}
        record["redistribution_decision"] = {
            "decision": decision,
            "reason": operation.get("reason"),
            "actor": operation.get("actor"),
            "at": operation.get("at"),
        }
        return {"disposition": "accepted", "reason": "ok", "claim": dict(record)}

    def view_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        license_claim_id = str(operation.get("license_claim_id") or "")
        record = self.claims.get(license_claim_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_claim"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "claim": dict(record),
            "public_access_is_not_a_grant": True,
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "submit_claim":
            return self.submit_claim(operation)
        if op_type == "record_review":
            return self.record_review(operation)
        if op_type == "set_decision":
            return self.set_decision(operation)
        if op_type == "view_claim":
            return self.view_claim(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
