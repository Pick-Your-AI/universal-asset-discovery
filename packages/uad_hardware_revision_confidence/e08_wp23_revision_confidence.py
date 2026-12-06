"""Revision confidence contract (UAD-E08-WP23-T01, #601).

Records confidence per hardware revision match from exact identifier
granularity, provenance independence/validity, and contradicting evidence
with explicit thresholds and rationale. Standard library only; Python 3.12+.

Invariants:
1. ``hardware_catalog`` stores product models, revisions, and provenance —
   never individual unit serials, device UUIDs, or user/tenant observations.
2. Weak model-only facts (name-only or alias-only without an exact model
   identifier) never qualify a revision (``weak_model_only_cap = 0.0``).
3. A model may resolve with high confidence (``1.0``) from an exact model
   identifier while its revision remains ``unknown_revision`` (``0.0``) when
   revision granularity or non-uncertain provenance is absent.
4. Contradicting evidence or tied provenance sources within a scope withhold
   consensus and cap confidence at ``0.0`` (``ambiguous_contradiction``);
   tied candidates are preserved and never auto-merged.
5. Scopes (``board``, ``stepping``, ``silicon``) are isolated: conflict or
   missing evidence in one scope never alters confidence in another.
6. Unproven specs (``verification_state: "unverified"``) and licensing states
   (``license_state``) stay explicit and cap confidence below ``verified_min``.
7. Unapproved source bytes are refused (``unapproved_source_bytes``) and never
   published in outputs.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
ALGORITHM_REVISION = "1.0.0"
COLLECTION = "hardware_catalog"

VALID_SCOPES = ("board", "stepping", "silicon")
VALID_VERIFICATION_STATES = ("unverified", "verified")
VALID_LICENSE_STATES = ("unverified", "verified", "proprietary", "open")

VALID_MODEL_IDENTIFIER_TYPES = ("pci", "usb", "smbios_product")
VALID_REVISION_IDENTIFIER_TYPES = (
    "smbios_board_revision",
    "pci_revision_id",
    "cpuid_stepping",
    "silicon_stepping",
)

THRESHOLDS: dict[str, float] = {
    "verified_min": 0.90,
    "qualified_min": 0.70,
    "unverified_max": 0.85,
    "contradiction_cap": 0.0,
    "weak_model_only_cap": 0.0,
    "unknown_cap": 0.0,
}

UNKNOWN_REVISION_TOKENS = frozenset({
    "",
    "unknown",
    "unspecified",
    "not specified",
    "to be filled by o.e.m.",
    "default string",
    "n/a",
    "na",
    "??",
    "?",
})

FORBIDDEN_KEYS = frozenset({
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "host_id",
    "hostname",
    "mac_address",
    "ip_addr",
    "email",
    "owner",
    "account",
    "unit_id",
})

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "unit_", "_unit", "tenant", "user_")

RAW_BYTE_KEYS = frozenset({
    "raw_source_bytes",
    "source_bytes",
    "unapproved_bytes",
    "raw_bytes",
    "source_payload_bytes",
    "raw_payload",
})


def _is_pci_identifier_dict(node: dict[str, Any]) -> bool:
    """Return True only for structural PCI/revision identifier objects."""
    kind = node.get("type")
    if kind in ("pci", "pci_revision_id"):
        return True
    return (
        "vendor_id" in node
        and "device_id" in node
        and "observation_id" not in node
        and "source_claim_id" not in node
    )


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, or tenant/user telemetry keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        pci_structural = _is_pci_identifier_dict(payload)
        for key, value in payload.items():
            if value is not None:
                lowered = str(key).lower()
                if lowered == "device_id" and not pci_structural:
                    found.append(str(key))
                elif lowered in FORBIDDEN_KEYS or any(
                    token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
                ):
                    found.append(str(key))
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def has_unapproved_source_bytes(payload: Any) -> bool:
    """Return True if raw source bytes appear without explicit approval."""
    if isinstance(payload, dict):
        approved = payload.get("source_bytes_approved") is True
        if payload.get("publish_source_bytes") is True and not approved:
            return True
        for key, value in payload.items():
            if str(key).lower() in RAW_BYTE_KEYS and value is not None and not approved:
                return True
            if has_unapproved_source_bytes(value):
                return True
    elif isinstance(payload, list):
        return any(has_unapproved_source_bytes(item) for item in payload)
    return False


def _norm_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _model_identifier_key(identifier: dict[str, Any]) -> tuple[str, str] | None:
    kind = identifier.get("type")
    if kind == "pci":
        vendor = _norm_str(identifier.get("vendor_id"))
        device = _norm_str(identifier.get("device_id"))
        if not vendor or not device:
            return None
        base = f"{vendor.lower()}:{device.lower()}"
        sub_v = identifier.get("subsystem_vendor")
        sub_d = identifier.get("subsystem_device")
        if sub_v is None and sub_d is None:
            return ("pci", base)
        sub_vs = _norm_str(sub_v)
        sub_ds = _norm_str(sub_d)
        if sub_vs and sub_ds:
            return ("pci", f"{base}:{sub_vs.lower()}:{sub_ds.lower()}")
        return None
    if kind == "usb":
        vendor = _norm_str(identifier.get("vendor_id"))
        product = _norm_str(identifier.get("product_id"))
        if vendor and product:
            return ("usb", f"{vendor.lower()}:{product.lower()}")
        return None
    if kind == "smbios_product":
        manufacturer = _norm_str(identifier.get("manufacturer"))
        product = _norm_str(identifier.get("product"))
        if manufacturer and product:
            return ("smbios_product", f"{manufacturer.lower()}|{product.lower()}")
        return None
    return None


def _revision_identifier_key(identifier: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return (kind, normalized_key, raw_revision_token) or None if invalid."""
    kind = identifier.get("type")
    if kind == "smbios_board_revision":
        manufacturer = _norm_str(identifier.get("manufacturer"))
        product = _norm_str(identifier.get("product"))
        board_rev = _norm_str(identifier.get("board_revision"))
        if manufacturer and product and board_rev:
            key = f"{manufacturer.lower()}|{product.lower()}|{board_rev.lower()}"
            return (kind, key, board_rev)
        return None
    if kind == "pci_revision_id":
        vendor = _norm_str(identifier.get("vendor_id"))
        device = _norm_str(identifier.get("device_id"))
        rev_id = _norm_str(identifier.get("revision_id"))
        if not vendor or not device or not rev_id:
            return None
        sub_v = _norm_str(identifier.get("subsystem_vendor")) or "*"
        sub_d = _norm_str(identifier.get("subsystem_device")) or "*"
        key = (
            f"{vendor.lower()}:{device.lower()}:"
            f"{sub_v.lower()}:{sub_d.lower()}:{rev_id.lower()}"
        )
        return (kind, key, rev_id)
    if kind == "cpuid_stepping":
        vendor = _norm_str(identifier.get("vendor"))
        family = _norm_str(identifier.get("family"))
        model = _norm_str(identifier.get("model"))
        stepping = _norm_str(identifier.get("stepping"))
        if vendor and family and model and stepping:
            key = f"{vendor.lower()}:{family.lower()}:{model.lower()}:{stepping.lower()}"
            return (kind, key, stepping)
        return None
    if kind == "silicon_stepping":
        vendor = _norm_str(identifier.get("vendor"))
        part = _norm_str(identifier.get("part"))
        stepping = _norm_str(identifier.get("stepping"))
        if vendor and part and stepping:
            key = f"{vendor.lower()}:{part.lower()}:{stepping.lower()}"
            return (kind, key, stepping)
        return None
    return None


def _is_unknown_revision_token(token: str | None) -> bool:
    if token is None:
        return True
    lowered = token.strip().lower()
    if lowered in UNKNOWN_REVISION_TOKENS:
        return True
    return "?" in lowered


def _in_window(claim: dict[str, Any], at: str | None) -> bool:
    if at is None:
        return True
    valid_from = claim.get("valid_from")
    valid_until = claim.get("valid_until")
    if valid_from is not None and at < valid_from:
        return False
    if valid_until is not None and at >= valid_until:
        return False
    return True


def _compute_independent_claims(claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Annotate each claim with whether it provides independent provenance."""
    sorted_claims = sorted(
        claims,
        key=lambda c: (
            0 if not c.get("derived_from") else 1,
            0 if c["verification_state"] == "verified" else 1,
            c["source_id"],
            c["source_claim_id"],
        ),
    )
    all_claim_ids = {c["source_claim_id"] for c in sorted_claims}
    all_sources = {c["source_id"] for c in sorted_claims}
    accepted_sources: set[str] = set()
    annotated: list[dict[str, Any]] = []
    for claim in sorted_claims:
        derived = set(claim.get("derived_from", []))
        is_derived = bool(derived & (all_claim_ids | all_sources))
        is_independent = (
            not is_derived
            and claim["source_id"] not in accepted_sources
        )
        if is_independent:
            accepted_sources.add(claim["source_id"])
        annotated.append({
            "source_id": claim["source_id"],
            "source_claim_id": claim["source_claim_id"],
            "revision_label": claim["revision_label"],
            "verification_state": claim["verification_state"],
            "license_state": claim["license_state"],
            "evidence": claim["evidence"],
            "uncertain": claim["uncertain"],
            "derived_from": list(claim.get("derived_from", [])),
            "independent": is_independent,
        })
    return annotated


@dataclass
class RevisionConfidenceEngine:
    """Deterministic read-only evaluator for hardware revision match confidence."""

    models: dict[str, dict[str, Any]] = field(default_factory=dict)
    revisions: dict[str, dict[str, Any]] = field(default_factory=dict)
    provenance: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)

    def register_model(self, operation: dict[str, Any]) -> dict[str, Any]:
        model = operation.get("model")
        if not isinstance(model, dict):
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        model_id = _norm_str(model.get("model_id"))
        name = _norm_str(model.get("name"))
        if not model_id or not name:
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        if model_id in self.models:
            return {"disposition": "refused", "reason": "duplicate_model"}
        identifiers = model.get("identifiers", [])
        if not isinstance(identifiers, list):
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        parsed_ids: list[tuple[str, str]] = []
        raw_ids: list[dict[str, Any]] = []
        for ident in identifiers:
            if not isinstance(ident, dict):
                return {"disposition": "refused", "reason": "invalid_identifier_shape"}
            parsed = _model_identifier_key(ident)
            if parsed is None:
                return {"disposition": "refused", "reason": "invalid_identifier_shape"}
            parsed_ids.append(parsed)
            raw_ids.append(copy.deepcopy(ident))
        self.models[model_id] = {
            "model_id": model_id,
            "name": name,
            "normalized_name": name.casefold(),
            "identifiers": raw_ids,
            "identifier_keys": parsed_ids,
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "model": {
                "model_id": model_id,
                "name": name,
                "identifiers": copy.deepcopy(raw_ids),
            },
        }

    def register_revision(self, operation: dict[str, Any]) -> dict[str, Any]:
        rev = operation.get("revision")
        if not isinstance(rev, dict):
            return {"disposition": "refused", "reason": "invalid_revision_shape"}
        revision_id = _norm_str(rev.get("revision_id"))
        model_id = _norm_str(rev.get("model_id"))
        scope = rev.get("scope")
        revision_label = _norm_str(rev.get("revision_label"))
        if not revision_id or not model_id or not revision_label:
            return {"disposition": "refused", "reason": "invalid_revision_shape"}
        if scope not in VALID_SCOPES:
            return {"disposition": "refused", "reason": "invalid_scope"}
        if model_id not in self.models:
            return {"disposition": "refused", "reason": "unknown_model"}
        if revision_id in self.revisions:
            return {"disposition": "refused", "reason": "duplicate_revision"}
        identifiers = rev.get("identifiers", [])
        if not isinstance(identifiers, list):
            return {"disposition": "refused", "reason": "invalid_revision_shape"}
        parsed_keys: list[tuple[str, str, str]] = []
        raw_ids: list[dict[str, Any]] = []
        for ident in identifiers:
            if not isinstance(ident, dict):
                return {"disposition": "refused", "reason": "invalid_identifier_shape"}
            parsed = _revision_identifier_key(ident)
            if parsed is None:
                return {"disposition": "refused", "reason": "invalid_identifier_shape"}
            parsed_keys.append(parsed)
            raw_ids.append(copy.deepcopy(ident))
        self.revisions[revision_id] = {
            "revision_id": revision_id,
            "model_id": model_id,
            "scope": scope,
            "revision_label": revision_label,
            "identifiers": raw_ids,
            "identifier_keys": parsed_keys,
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "revision": {
                "revision_id": revision_id,
                "model_id": model_id,
                "scope": scope,
                "revision_label": revision_label,
                "identifiers": copy.deepcopy(raw_ids),
            },
        }

    def record_provenance(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        model_id = _norm_str(claim.get("model_id"))
        scope = claim.get("scope")
        revision_label = _norm_str(claim.get("revision_label"))
        source_id = _norm_str(claim.get("source_id"))
        source_claim_id = _norm_str(claim.get("source_claim_id"))
        evidence = _norm_str(claim.get("evidence"))
        if not (model_id and revision_label and source_id and source_claim_id and evidence):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        if scope not in VALID_SCOPES:
            return {"disposition": "refused", "reason": "invalid_scope"}
        if model_id not in self.models:
            return {"disposition": "refused", "reason": "unknown_model"}
        verification_state = claim.get("verification_state", "unverified")
        if verification_state not in VALID_VERIFICATION_STATES:
            return {"disposition": "refused", "reason": "invalid_verification_state"}
        license_state = claim.get("license_state", "unverified")
        if license_state not in VALID_LICENSE_STATES:
            return {"disposition": "refused", "reason": "invalid_license_state"}
        uncertain = claim.get("uncertain", False)
        if not isinstance(uncertain, bool):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        derived_from = claim.get("derived_from", [])
        if not isinstance(derived_from, list) or not all(
            isinstance(item, str) and item.strip() for item in derived_from
        ):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        for date_field in ("observed_at", "valid_from", "valid_until"):
            val = claim.get(date_field)
            if val is not None and not isinstance(val, str):
                return {"disposition": "refused", "reason": "invalid_claim_shape"}

        record = {
            "model_id": model_id,
            "scope": scope,
            "revision_label": revision_label,
            "source_id": source_id,
            "source_claim_id": source_claim_id,
            "evidence": evidence,
            "verification_state": verification_state,
            "license_state": license_state,
            "observed_at": claim.get("observed_at"),
            "valid_from": claim.get("valid_from"),
            "valid_until": claim.get("valid_until"),
            "uncertain": uncertain,
            "derived_from": list(derived_from),
        }
        bucket = self.provenance.setdefault((model_id, scope), [])
        for idx, existing in enumerate(bucket):
            if (existing["source_id"], existing["source_claim_id"]) == (source_id, source_claim_id):
                bucket[idx] = record
                return {"disposition": "accepted", "reason": "ok", "claim": copy.deepcopy(record)}
        bucket.append(record)
        return {"disposition": "accepted", "reason": "ok", "claim": copy.deepcopy(record)}

    def _resolve_model(self, observation: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        raw_ids = observation.get("model_identifiers", [])
        if raw_ids:
            keys: list[tuple[str, str]] = []
            for ident in raw_ids:
                if not isinstance(ident, dict):
                    return ({}, "invalid_identifier_shape")
                parsed = _model_identifier_key(ident)
                if parsed is None:
                    return ({}, "invalid_identifier_shape")
                keys.append(parsed)
            matched_models = sorted(
                mid for mid, model in self.models.items()
                if any(k in model["identifier_keys"] for k in keys)
            )
            if len(matched_models) == 1:
                return ({
                    "model_id": matched_models[0],
                    "outcome": "resolved",
                    "granularity": "exact_model_identifier",
                    "confidence": 1.0,
                }, None)
            if len(matched_models) > 1:
                return ({
                    "model_id": None,
                    "outcome": "ambiguous_model",
                    "granularity": "exact_model_identifier",
                    "confidence": 0.0,
                }, None)

        if _norm_str(observation.get("alias")):
            return ({
                "model_id": None,
                "outcome": "weak_model_only",
                "granularity": "alias_only",
                "confidence": 0.5,
            }, None)

        if _norm_str(observation.get("name")):
            return ({
                "model_id": None,
                "outcome": "weak_model_only",
                "granularity": "name_only",
                "confidence": 0.0,
            }, None)

        return ({
            "model_id": None,
            "outcome": "unresolved_unknown",
            "granularity": "none",
            "confidence": 0.0,
        }, None)

    def _build_revision_match(
        self,
        *,
        scope: str,
        outcome: str,
        revision_id: str | None,
        revision_label: str | None,
        confidence: float,
        confidence_tier: str,
        granularity: str,
        verification_state: str,
        license_state: str,
        qualified: bool,
        needs_review: bool,
        auto_merge_allowed: bool,
        tied_candidates: list[dict[str, Any]],
        provenance_sources: list[dict[str, Any]],
        contradicting_evidence: list[dict[str, Any]],
        rationale: list[str],
    ) -> dict[str, Any]:
        return {
            "scope": scope,
            "outcome": outcome,
            "revision_id": revision_id,
            "revision_label": revision_label,
            "confidence": round(confidence, 4),
            "confidence_tier": confidence_tier,
            "granularity": granularity,
            "verification_state": verification_state,
            "license_state": license_state,
            "qualified": qualified,
            "needs_review": needs_review,
            "auto_merge_allowed": auto_merge_allowed,
            "tied_candidates": tied_candidates,
            "provenance_sources": provenance_sources,
            "contradicting_evidence": contradicting_evidence,
            "thresholds": dict(THRESHOLDS),
            "algorithm_revision": ALGORITHM_REVISION,
            "rationale": rationale,
        }

    def evaluate_revision_confidence(self, operation: dict[str, Any]) -> dict[str, Any]:
        observation = operation.get("observation")
        if not isinstance(observation, dict):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        observation_id = _norm_str(observation.get("observation_id"))
        scope = observation.get("scope")
        if not observation_id:
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        if scope not in VALID_SCOPES:
            return {"disposition": "refused", "reason": "invalid_scope"}
        if not isinstance(observation.get("model_identifiers", []), list):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        now = observation.get("now")
        if now is not None and not isinstance(now, str):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}

        model_match, err = self._resolve_model(observation)
        if err is not None:
            return {"disposition": "refused", "reason": err}

        rev_ident = observation.get("revision_identifier")
        if rev_ident is not None and not isinstance(rev_ident, dict):
            return {"disposition": "refused", "reason": "invalid_identifier_shape"}

        # Validate revision identifier shape early even on weak model-only inputs.
        parsed_rev_ident: tuple[str, str, str] | None = None
        if rev_ident is not None:
            parsed_rev_ident = _revision_identifier_key(rev_ident)
            if parsed_rev_ident is None:
                return {"disposition": "refused", "reason": "invalid_identifier_shape"}

        # Rule 1: Weak model-only facts NEVER qualify a revision.
        if model_match["outcome"] != "resolved":
            reason_text = (
                f"model match outcome '{model_match['outcome']}' "
                f"(granularity '{model_match['granularity']}') is weak or unresolved; "
                f"weak model-only facts never qualify a revision (weak_model_only_cap=0.0)"
            )
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="disqualified_weak_model",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["weak_model_only_cap"],
                    confidence_tier="disqualified",
                    granularity=(
                        "weak_model_only"
                        if model_match["granularity"] in ("alias_only", "name_only")
                        else "none"
                    ),
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=[],
                    provenance_sources=[],
                    contradicting_evidence=[],
                    rationale=[reason_text],
                ),
            }

        model_id = model_match["model_id"]
        assert model_id is not None

        # Collect in-window provenance claims for (model_id, scope).
        all_claims = self.provenance.get((model_id, scope), [])
        active_claims = [c for c in all_claims if _in_window(c, now)]

        # Rule 2: Missing or unknown/uncertain revision identifier -> unknown revision
        # while model_match stays resolved with confidence 1.0.
        if parsed_rev_ident is None or _is_unknown_revision_token(parsed_rev_ident[2]):
            rationale = [
                f"model '{model_id}' resolved with exact model identifier (model confidence 1.0)",
                (
                    f"no exact non-uncertain {scope} revision identifier supplied; "
                    f"revision remains unknown (unknown_cap=0.0) without inferring a default"
                ),
            ]
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="unknown_revision",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["unknown_cap"],
                    confidence_tier="unknown",
                    granularity="exact_model_identifier",
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=[],
                    provenance_sources=[],
                    contradicting_evidence=[],
                    rationale=rationale,
                ),
            }

        # Match observation's exact revision identifier against registered revisions
        # for (model_id, scope).
        matching_revs = sorted(
            (
                rev for rev in self.revisions.values()
                if rev["model_id"] == model_id
                and rev["scope"] == scope
                and parsed_rev_ident in rev["identifier_keys"]
            ),
            key=lambda r: r["revision_id"],
        )

        if not matching_revs:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="unknown_revision",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["unknown_cap"],
                    confidence_tier="unknown",
                    granularity="exact_model_identifier",
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=[],
                    provenance_sources=[],
                    contradicting_evidence=[],
                    rationale=[
                        f"model '{model_id}' resolved with confidence 1.0, but revision identifier "
                        f"'{parsed_rev_ident[2]}' is not registered in catalog scope '{scope}'"
                    ],
                ),
            }

        if len(matching_revs) > 1:
            tied = [
                {"revision_id": r["revision_id"], "revision_label": r["revision_label"]}
                for r in matching_revs
            ]
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="ambiguous_contradiction",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["contradiction_cap"],
                    confidence_tier="conflicted",
                    granularity="exact_revision_identifier",
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=tied,
                    provenance_sources=[],
                    contradicting_evidence=[],
                    rationale=[
                        f"revision identifier matches multiple registered {scope} revisions "
                        f"for model '{model_id}'; tied candidates are never auto-merged"
                    ],
                ),
            }

        target_rev = matching_revs[0]
        target_label = target_rev["revision_label"]

        # Rule 3: No active in-window provenance claims -> unknown revision.
        if not active_claims:
            rationale = [
                f"exact {scope} revision identifier matched '{target_label}', "
                f"but no active in-window provenance claims back this revision"
            ]
            if all_claims:
                rationale.append("existing provenance claims are outside the evaluation validity window")
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="unknown_revision",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["unknown_cap"],
                    confidence_tier="unknown",
                    granularity="exact_revision_identifier",
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=[],
                    provenance_sources=[],
                    contradicting_evidence=[],
                    rationale=rationale,
                ),
            }

        # Rule 4: Uncertain claims withhold consensus/qualification.
        uncertain_claims = [c for c in active_claims if c["uncertain"]]
        if uncertain_claims:
            annotated = _compute_independent_claims(active_claims)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="unknown_revision",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["unknown_cap"],
                    confidence_tier="unknown",
                    granularity="exact_revision_identifier",
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=[],
                    provenance_sources=annotated,
                    contradicting_evidence=[],
                    rationale=[
                        f"provenance contains uncertain claim(s) for {scope} revision; "
                        f"uncertain mappings withhold qualification (unknown_cap=0.0)"
                    ],
                ),
            }

        # Rule 5: Contradicting provenance sources (or tied sources claiming distinct
        # revisions, or provenance disagreeing with matched revision identifier).
        claimed_labels = sorted({c["revision_label"] for c in active_claims})
        annotated = _compute_independent_claims(active_claims)
        if len(claimed_labels) > 1 or claimed_labels != [target_label]:
            tied = sorted(
                (
                    {
                        "revision_label": label,
                        "sources": sorted(
                            c["source_id"] for c in active_claims if c["revision_label"] == label
                        ),
                    }
                    for label in sorted(set(claimed_labels) | {target_label})
                ),
                key=lambda item: item["revision_label"],
            )
            contradictions = [
                {
                    "source_id": c["source_id"],
                    "source_claim_id": c["source_claim_id"],
                    "claimed_revision_label": c["revision_label"],
                    "observed_revision_label": target_label,
                    "evidence": c["evidence"],
                }
                for c in sorted(active_claims, key=lambda x: (x["source_id"], x["source_claim_id"]))
            ]
            return {
                "disposition": "accepted",
                "reason": "ok",
                "model_match": model_match,
                "revision_match": self._build_revision_match(
                    scope=scope,
                    outcome="ambiguous_contradiction",
                    revision_id=None,
                    revision_label=None,
                    confidence=THRESHOLDS["contradiction_cap"],
                    confidence_tier="conflicted",
                    granularity="exact_revision_identifier",
                    verification_state="unverified",
                    license_state="unverified",
                    qualified=False,
                    needs_review=True,
                    auto_merge_allowed=False,
                    tied_candidates=tied,
                    provenance_sources=annotated,
                    contradicting_evidence=contradictions,
                    rationale=[
                        f"contradicting provenance for {scope} revision ({', '.join(claimed_labels)}) "
                        f"vs observed '{target_label}'; tied provenance sources withhold consensus "
                        f"(contradiction_cap=0.0) and never auto-merge"
                    ],
                ),
            }

        # Rule 6: Unanimous in-window provenance matches exact revision identifier.
        independent_claims = [c for c in annotated if c["independent"]]
        independent_verified = [
            c for c in independent_claims if c["verification_state"] == "verified"
        ]
        all_licenses = sorted({c["license_state"] for c in active_claims})
        has_unverified_license = "unverified" in all_licenses
        effective_license = (
            "unverified"
            if has_unverified_license
            else (all_licenses[0] if len(all_licenses) == 1 else "verified")
        )
        has_verified_spec = bool(independent_verified)
        effective_verification = (
            "verified" if (has_verified_spec and not has_unverified_license) else "unverified"
        )

        rationale = [
            f"exact {scope} revision identifier matched '{target_label}' (+0.60 granularity)"
        ]
        dependent_count = len(annotated) - len(independent_claims)
        if dependent_count > 0:
            rationale.append(
                f"{dependent_count} dependent provenance claim(s) excluded from independent corroboration"
            )

        if effective_verification == "verified":
            base = 0.60 + 0.30
            extra = 0.10 if len(independent_verified) >= 2 else 0.0
            score = min(1.0, base + extra)
            tier = "verified"
            outcome = "resolved"
            needs_review = False
            auto_merge = True
            rationale.append(
                f"{len(independent_verified)} independent verified provenance source(s) "
                f"with explicit license_state '{effective_license}' "
                f"-> confidence {score:.2f} >= verified_min ({THRESHOLDS['verified_min']:.2f})"
            )
        else:
            ind_count = len(independent_claims)
            score = min(THRESHOLDS["unverified_max"], 0.60 + (0.25 if ind_count >= 2 else 0.15))
            tier = "provisional"
            outcome = "resolved_unverified"
            needs_review = True
            auto_merge = False
            rationale.append(
                f"{ind_count} independent provenance source(s) with "
                f"verification_state='unverified' or license_state='{effective_license}' "
                f"caps confidence at {score:.2f} <= unverified_max ({THRESHOLDS['unverified_max']:.2f}); "
                f"qualified (>={THRESHOLDS['qualified_min']:.2f}) with explicit review required"
            )

        return {
            "disposition": "accepted",
            "reason": "ok",
            "model_match": model_match,
            "revision_match": self._build_revision_match(
                scope=scope,
                outcome=outcome,
                revision_id=target_rev["revision_id"],
                revision_label=target_label,
                confidence=score,
                confidence_tier=tier,
                granularity="exact_revision_identifier",
                verification_state=effective_verification,
                license_state=effective_license,
                qualified=score >= THRESHOLDS["qualified_min"],
                needs_review=needs_review,
                auto_merge_allowed=auto_merge,
                tied_candidates=[],
                provenance_sources=annotated,
                contradicting_evidence=[],
                rationale=rationale,
            ),
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return {"disposition": "refused", "reason": "invalid_operation_shape"}
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        if has_unapproved_source_bytes(operation):
            return {"disposition": "refused", "reason": "unapproved_source_bytes"}

        op_type = operation.get("operation", "evaluate_revision_confidence")
        if op_type == "register_model":
            return self.register_model(operation)
        if op_type == "register_revision":
            return self.register_revision(operation)
        if op_type == "record_provenance":
            return self.record_provenance(operation)
        if op_type == "evaluate_revision_confidence":
            return self.evaluate_revision_confidence(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
