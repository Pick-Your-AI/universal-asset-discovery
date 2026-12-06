"""Hardware revision catalog contract (#532).

Tracks board/stepping/silicon revision identifiers with source scope,
validity dates and uncertain mapping. hardware_catalog stores products,
revisions and provenance — never individual unit serials or user/device
observations. Revision claims from different sources are kept in parallel:
conflicting sources survive, no default revision is inferred from the first
observed unit, and model-level facts remain available when the revision is
unknown. Unproven specs and licensing states stay explicit; unapproved
source bytes are never published.

Standard library only (Python 3.12+). Documents conform to
`hardware-revisions.schema.json`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

SCOPES = ("board", "stepping", "silicon")
VERIFICATION_STATES = ("unverified", "verified")
LICENSE_STATES = ("unverified", "verified", "proprietary", "open")

CLAIM_REQUIRED_FIELDS = ("revision", "source", "source_claim_id", "scope", "evidence")
CLAIM_OPTIONAL_FIELDS = (
    "verification_state",
    "license_state",
    "observed_at",
    "valid_from",
    "valid_until",
    "uncertain",
)
CLAIM_FIELDS = CLAIM_REQUIRED_FIELDS + CLAIM_OPTIONAL_FIELDS
DOCUMENT_REQUIRED_FIELDS = ("schema_version", "product_model", "revision_claims")

#: Substrings that must never appear as keys: unit serials, users, tenants.
FORBIDDEN_KEY_SUBSTRINGS = (
    "serial",
    "unit",
    "user",
    "tenant",
    "device",
    "owner",
    "account",
    "hostname",
    "mac_address",
    "ip_addr",
    "email",
)


class RevisionError(ValueError):
    """Raised on a malformed claim, document or forbidden key."""


@dataclass(frozen=True)
class RevisionClaim:
    revision: str
    source: str
    source_claim_id: str
    scope: str
    evidence: str
    verification_state: str = "unverified"
    license_state: str = "unverified"
    observed_at: str | None = None
    valid_from: str | None = None
    valid_until: str | None = None
    uncertain: bool = False

    def to_dict(self) -> dict:
        return {
            "revision": self.revision,
            "source": self.source,
            "source_claim_id": self.source_claim_id,
            "scope": self.scope,
            "evidence": self.evidence,
            "verification_state": self.verification_state,
            "license_state": self.license_state,
            "observed_at": self.observed_at,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "uncertain": self.uncertain,
        }


def find_forbidden_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS):
                found.append(str(key))
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def validate_claim_dict(claim: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(claim, dict):
        return ["revision claim must be an object"]
    unknown = sorted(set(claim) - set(CLAIM_FIELDS))
    if unknown:
        problems.append(f"unknown claim fields: {', '.join(unknown)}")
    for field in CLAIM_REQUIRED_FIELDS:
        value = claim.get(field)
        if not isinstance(value, str) or not value:
            problems.append(f"claim {field} must be a non-empty string")
    if claim.get("scope") not in SCOPES:
        problems.append(f"claim scope must be one of {', '.join(SCOPES)}")
    if claim.get("verification_state", "unverified") not in VERIFICATION_STATES:
        problems.append(f"verification_state must be one of {', '.join(VERIFICATION_STATES)}")
    if claim.get("license_state", "unverified") not in LICENSE_STATES:
        problems.append(f"license_state must be one of {', '.join(LICENSE_STATES)}")
    for field in ("observed_at", "valid_from", "valid_until"):
        value = claim.get(field)
        if value is not None and not isinstance(value, str):
            problems.append(f"{field} must be a string or null")
    if not isinstance(claim.get("uncertain", False), bool):
        problems.append("uncertain must be boolean")
    forbidden = find_forbidden_keys(claim)
    if forbidden:
        problems.append("forbidden keys: " + ", ".join(forbidden))
    return problems


def validate_document(document: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["document must be an object"]
    unknown = sorted(set(document) - set(DOCUMENT_REQUIRED_FIELDS))
    if unknown:
        problems.append(f"unknown document fields: {', '.join(unknown)}")
    if document.get("schema_version") != CONTRACT_VERSION_STR:
        problems.append(f"schema_version must be {CONTRACT_VERSION_STR!r}")
    if not isinstance(document.get("product_model"), str) or not document["product_model"]:
        problems.append("product_model must be a non-empty string")
    claims = document.get("revision_claims")
    if not isinstance(claims, list):
        problems.append("revision_claims must be an array")
    else:
        seen: set[tuple[str, str]] = set()
        for index, claim in enumerate(claims):
            claim_problems = validate_claim_dict(claim)
            for message in claim_problems:
                problems.append(f"revision_claims[{index}]: {message}")
            if isinstance(claim, dict):
                key = (claim.get("source", ""), claim.get("source_claim_id", ""))
                if key in seen:
                    problems.append(f"revision_claims[{index}]: duplicate source claim id {key[1]!r}")
                seen.add(key)
    forbidden = find_forbidden_keys(document)
    if forbidden:
        problems.append("forbidden keys: " + ", ".join(forbidden))
    return problems


def _in_window(claim: RevisionClaim, at: str | None) -> bool:
    if at is None:
        return True
    if claim.valid_from is not None and at < claim.valid_from:
        return False
    if claim.valid_until is not None and at >= claim.valid_until:
        return False
    return True


class HardwareRevisionLedger:
    """Model-level revision facts: parallel claims, conflicts and corrections.

    No default revision is ever inferred from the first observed unit:
    consensus requires explicit, agreeing, non-uncertain claims.
    """

    def __init__(self) -> None:
        self._models: dict[str, list[RevisionClaim]] = {}

    def add_claim(self, product_model: str, claim: dict | RevisionClaim) -> RevisionClaim:
        if not isinstance(product_model, str) or not product_model:
            raise RevisionError("product_model must be a non-empty string")
        if isinstance(claim, RevisionClaim):
            problems = validate_claim_dict(claim.to_dict())
            parsed = claim
        elif isinstance(claim, dict):
            problems = validate_claim_dict(claim)
            parsed = RevisionClaim(**{field: claim[field] for field in CLAIM_REQUIRED_FIELDS},
                                    **{field: claim[field] for field in CLAIM_OPTIONAL_FIELDS if field in claim})
        else:
            raise RevisionError("claim must be a RevisionClaim or an object")
        if problems:
            raise RevisionError("; ".join(problems))

        entries = self._models.setdefault(product_model, [])
        for index, existing in enumerate(entries):
            if (existing.source, existing.source_claim_id) == (parsed.source, parsed.source_claim_id):
                # Source correction: the same source claim id is replaced,
                # other parallel claims survive untouched.
                entries[index] = parsed
                return parsed
        entries.append(parsed)
        return parsed

    def claims(self, product_model: str, at: str | None = None) -> tuple[RevisionClaim, ...]:
        return tuple(claim for claim in self._models.get(product_model, ()) if _in_window(claim, at))

    def revisions(self, product_model: str, scope: str | None = None, at: str | None = None) -> tuple[str, ...]:
        values = {
            claim.revision
            for claim in self.claims(product_model, at)
            if scope is None or claim.scope == scope
        }
        return tuple(sorted(values))

    def consensus_revision(self, product_model: str, scope: str, at: str | None = None) -> str | None:
        scoped = [claim for claim in self.claims(product_model, at) if claim.scope == scope]
        if not scoped:
            return None
        values = {claim.revision for claim in scoped}
        if len(values) != 1 or any(claim.uncertain for claim in scoped):
            return None
        return next(iter(values))

    def to_document(self, product_model: str) -> dict:
        return {
            "schema_version": CONTRACT_VERSION_STR,
            "product_model": product_model,
            "revision_claims": [claim.to_dict() for claim in self._models.get(product_model, ())],
        }

    def documents(self) -> dict[str, dict]:
        return {model: self.to_document(model) for model in sorted(self._models)}


def load_document(document: dict) -> HardwareRevisionLedger:
    problems = validate_document(document)
    if problems:
        raise RevisionError("; ".join(problems))
    ledger = HardwareRevisionLedger()
    for claim in document.get("revision_claims", []):
        ledger.add_claim(document["product_model"], claim)
    return ledger
