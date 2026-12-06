"""Platform compatibility store and resolver for UAD software catalog v1 (#717).

Tracks declared and tested platform/OS ranges separately, with source,
bound, release/build and architecture. Rules:

* Advertised (declared) claims are never promoted into observed outcomes:
  a declared-only range resolves as ``declared_supported``, a tested range
  as ``observed_supported`` — distinct outcomes.
* An unknown minimum OS stays explicit (``unknown_min_os``); an untested
  platform resolves ``unknown``, never guessed.
* Bounds are explicit: ``inclusive`` (default) vs ``exclusive``; the
  minimum inclusive boundary admits the boundary OS itself.
* Contradictory data is evidence-linked and qualified: conflicting tested
  claims resolve ``contradictory`` with every source listed.
* A stale test (tested claim older than a newer declared claim) is
  reported with ``stale_evidence: true`` and never promoted.
* Submitted, observed and inferred claims stay distinct; resolution
  reports the claim origin of the deciding evidence.
* software_catalog stores product/release/package claims, never device
  installations: tenant, device, installation, user and serial keys are
  refused at any depth (the #714 forbidden-key scan).

Standard library only; Python 3.12+. This directory has NO __init__.py;
tests import the module flat via sys.path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

CLAIM_KINDS = ("declared", "tested")
CLAIM_ORIGINS = ("submitted", "observed", "inferred")
BOUNDS = ("inclusive", "exclusive")

FORBIDDEN_KEY_TOKENS = ("tenant", "device", "installation", "serial", "user")

REQUIRED_CLAIM_FIELDS = ("product", "release", "kind", "os", "min_os", "source", "claim_origin", "as_of")


class CompatibilityError(Exception):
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
        raise CompatibilityError("forbidden_keys", ",".join(forbidden))
    for field in REQUIRED_CLAIM_FIELDS:
        if field not in claim:
            raise CompatibilityError("invalid_claim", f"missing:{field}")
        if field != "min_os" and claim[field] in (None, ""):
            raise CompatibilityError("invalid_claim", f"empty:{field}")
    if claim["kind"] not in CLAIM_KINDS:
        raise CompatibilityError("invalid_kind", str(claim["kind"]))
    if claim["claim_origin"] not in CLAIM_ORIGINS:
        raise CompatibilityError("invalid_claim_origin", str(claim["claim_origin"]))
    if claim.get("bound", "inclusive") not in BOUNDS:
        raise CompatibilityError("invalid_bound", str(claim.get("bound")))


def _os_key(os: str) -> tuple[int, ...]:
    """Orderable OS version key: major.minor.patch components, zero-padded."""
    parts = []
    for chunk in str(os).split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


@dataclass
class CompatibilityStore:
    """Per-(product, release) platform/OS range claims."""

    claims: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)

    def admit(self, claim: Mapping[str, Any]) -> None:
        _validate_claim(claim)
        key = (str(claim["product"]), str(claim["release"]))
        record = dict(claim)
        record["bound"] = claim.get("bound", "inclusive")
        record.setdefault("architecture", None)
        record.setdefault("build", None)
        record.setdefault("variants", [])
        self.claims.setdefault(key, []).append(record)

    def resolve(
        self,
        product: str,
        release: str,
        os_family: str,
        os_version: str,
        architecture: str | None = None,
    ) -> dict[str, Any]:
        """Resolve one platform/OS question with explicit outcomes."""
        key = (product, release)
        records = self.claims.get(key, [])
        if not records:
            return {"outcome": "unknown", "reason": "no_claims", "evidence": []}

        applicable: list[dict[str, Any]] = []
        for record in records:
            if record.get("architecture") and record["architecture"] != architecture:
                continue
            variants = record.get("variants") or []
            family_matches = record["os"] == os_family or os_family in variants
            if not family_matches:
                continue
            if variants and os_family not in variants and record["os"] != os_family:
                continue
            applicable.append(record)

        # Untested platform: no applicable claim at all.
        if not applicable:
            return {"outcome": "unknown", "reason": "untested_platform", "evidence": []}

        tested_applicable = [r for r in applicable if r["kind"] == "tested"]
        if tested_applicable:
            outcomes = {
                self._outcome_for(record, os_version) for record in tested_applicable
            }
            if len(outcomes) > 1:
                return {
                    "outcome": "contradictory",
                    "reason": "conflicting_tested_claims",
                    "evidence": [
                        {"source": r["source"], "as_of": r["as_of"], "claim_origin": r["claim_origin"]}
                        for r in tested_applicable
                    ],
                }
            newest_tested = max(tested_applicable, key=lambda r: r["as_of"])
            stale = any(
                r["kind"] == "declared" and r["as_of"] > newest_tested["as_of"]
                for r in applicable
            )
            outcome = outcomes.pop()
            return {
                "outcome": outcome,
                "reason": "tested_evidence",
                "claim_origin": newest_tested["claim_origin"],
                "stale_evidence": stale,
                "evidence": [
                    {"source": r["source"], "as_of": r["as_of"], "claim_origin": r["claim_origin"]}
                    for r in tested_applicable
                ],
            }

        # Declared-only: advertised, never promoted to observed.
        return {
            "outcome": "declared_supported",
            "reason": "declared_only",
            "claim_origin": max((r["claim_origin"] for r in applicable), default="inferred"),
            "evidence": [
                {"source": r["source"], "as_of": r["as_of"], "claim_origin": r["claim_origin"]}
                for r in applicable
            ],
        }

    def _outcome_for(self, record: Mapping[str, Any], os_version: str) -> str:
        min_os = record.get("min_os")
        if min_os in (None, ""):
            return "unknown_min_os"
        os_key = _os_key(os_version)
        min_key = _os_key(str(min_os))
        if os_key < min_key:
            return "unsupported"
        if os_key == min_key and record.get("bound") == "exclusive":
            return "unsupported"
        return "observed_supported"


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("collection") == COLLECTION
