"""Lifecycle information store and screener for UAD software catalog v1 (#729).

Models release phases and status (prerelease, maintained, archived,
yanked, restored) with provenance, as-of times, and clear screening for
prerelease/yanked releases. Rules:

* Status changes are traceable: every change is appended as its own
  record with from/to status, as-of time, claim origin and source; history
  is never overwritten.
* Simultaneous branch cohorts (LTS, rolling) can carry different
  lifecycle states for the same product/version; each resolves on its own
  and none overwrites the other.
* No EOL date is inferred: lifecycle status never synthesizes an
  end-of-life date; EOL dates belong to the end-of-life-information
  contract (#728).
* Submitted, observed and inferred claims stay distinct; resolution
  reports the claim origin of every change.
* software_catalog stores product/release/package claims, never device
  installations: tenant, device, installation, user and serial keys are
  refused at any depth (the #714 forbidden-key scan).

Standard library only; Python 3.12+. This directory has NO __init__.py;
tests import the module flat via sys.path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

STATUSES = ("prerelease", "maintained", "archived", "yanked", "restored", "unknown")
SCREENED_STATUSES = frozenset({"prerelease", "yanked"})
CLAIM_ORIGINS = ("submitted", "observed", "inferred")

FORBIDDEN_KEY_TOKENS = ("tenant", "device", "installation", "serial", "user")

REQUIRED_CLAIM_FIELDS = ("product", "version", "status", "claim_origin", "source", "as_of")


class LifecycleError(Exception):
    def __init__(self, disposition: str, audit_reason: str) -> None:
        self.disposition = disposition
        self.audit_reason = audit_reason
        super().__init__(disposition)


def scan_forbidden_keys(value: Any, path: str = "") -> list[str]:
    """Return every key path containing a forbidden token, at any depth."""
    hits: list[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_lower = str(key).lower()
            if any(token in key_lower for token in FORBIDDEN_KEY_TOKENS):
                hits.append(f"{path}.{key}" if path else str(key))
            hits.extend(scan_forbidden_keys(child, f"{path}.{key}" if path else str(key)))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            hits.extend(scan_forbidden_keys(child, f"{path}[{index}]"))
    return hits


def _validate_claim(claim: Mapping[str, Any]) -> None:
    forbidden = scan_forbidden_keys(claim)
    if forbidden:
        raise LifecycleError("forbidden_keys", ",".join(forbidden))
    for field in REQUIRED_CLAIM_FIELDS:
        if claim.get(field) in (None, ""):
            raise LifecycleError("invalid_claim", f"missing:{field}")
    if claim["status"] not in STATUSES:
        raise LifecycleError("invalid_status", str(claim["status"]))
    if claim["claim_origin"] not in CLAIM_ORIGINS:
        raise LifecycleError("invalid_claim_origin", str(claim["claim_origin"]))


@dataclass(frozen=True)
class StatusChange:
    """One traceable status change; history entries are never overwritten."""

    from_status: str
    to_status: str
    as_of: str
    claim_origin: str
    source: str
    cohort: str | None


@dataclass
class LifecycleRegistry:
    """Per-(product, version, cohort) lifecycle state with full history."""

    history: dict[tuple[str, str, str | None], list[StatusChange]] = field(default_factory=dict)
    claims: dict[tuple[str, str, str | None], dict[str, Any]] = field(default_factory=dict)

    def _key(self, claim: Mapping[str, Any]) -> tuple[str, str, str | None]:
        return (str(claim["product"]), str(claim["version"]), claim.get("cohort"))

    def apply(self, claim: Mapping[str, Any]) -> StatusChange:
        """Apply one status claim; appends a change record, never overwrites."""
        _validate_claim(claim)
        key = self._key(claim)
        previous = self.claims.get(key, {}).get("status", "unknown")
        change = StatusChange(
            from_status=previous,
            to_status=str(claim["status"]),
            as_of=str(claim["as_of"]),
            claim_origin=str(claim["claim_origin"]),
            source=str(claim["source"]),
            cohort=claim.get("cohort"),
        )
        self.history.setdefault(key, []).append(change)
        self.claims[key] = dict(claim)
        return change

    def resolve(self, product: str, version: str, cohort: str | None = None) -> dict[str, Any]:
        key = (product, version, cohort)
        claim = self.claims.get(key)
        if claim is None:
            return {
                "product": product,
                "version": version,
                "cohort": cohort,
                "status": "unknown",
                "screened": False,
                "claim_origin": "inferred",
                "history": [],
            }
        return {
            "product": product,
            "version": version,
            "cohort": cohort,
            "status": claim["status"],
            "screened": claim["status"] in SCREENED_STATUSES,
            "claim_origin": claim["claim_origin"],
            "as_of": claim["as_of"],
            "history": [change.__dict__ for change in self.history[key]],
        }


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("collection") == COLLECTION
