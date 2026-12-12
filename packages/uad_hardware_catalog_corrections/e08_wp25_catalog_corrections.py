"""Hardware catalog corrections contract (UAD-E08-WP25-T01, #603).

Implements scoped, peer-reviewed correction events that supersede erroneous
``hardware_catalog`` claims by appending new claim versions while keeping
immutable lineage intact. Standard library only; Python 3.12+.

Core invariants:

1. ``hardware_catalog`` stores products, revisions, specifications, and
   provenance — never individual unit serials, user/device observations, or
   tenant keys.
2. Unproven specs and licensing states remain explicit; unapproved source bytes
   are never published and are refused on any operation.
3. Correction events are strictly scoped to ``(subject_id, scope, attribute)``
   and require peer review by a distinct authorized reviewer before application.
4. Optimistic version concurrency (``expected_version``) guarantees stale
   correction versions and concurrent edits fail safely without mutating state.
5. Contradictory revised sources and source-date regressions are refused
   explicitly rather than silently overwriting independent verified evidence.
6. Steward-authorized rollback creates a new restorative claim version and
   immutable audit entry while keeping all before/after versions traceable.
"""

from __future__ import annotations

import copy
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
ALGORITHM_REVISION = "1.0.0"

HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

AUTHORITY_ROLES = frozenset({
    "catalog_viewer",
    "catalog_contributor",
    "catalog_reviewer",
    "catalog_steward",
})
PROPOSE_ROLES = frozenset({"catalog_contributor", "catalog_reviewer", "catalog_steward"})
REVIEW_ROLES = frozenset({"catalog_reviewer", "catalog_steward"})
PUBLISH_ROLES = frozenset({"catalog_reviewer", "catalog_steward"})
ROLLBACK_ROLES = frozenset({"catalog_steward"})

VALID_SCOPES = frozenset({
    "product",
    "board",
    "stepping",
    "silicon",
    "specification",
    "identifier",
    "license",
})
VALID_SUBJECT_KINDS = frozenset({
    "product",
    "revision",
    "specification",
    "identifier",
    "alias",
    "license",
})
VALID_REASON_CODES = frozenset({
    "errata_update",
    "typo_fix",
    "spec_clarification",
    "license_update",
    "source_retraction",
    "reclassification",
})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_LICENSE_STATES = frozenset({"cleared", "synthetic", "unverified", "unknown", "restricted"})
PUBLISHABLE_LICENSE_STATES = frozenset({"cleared", "synthetic"})
VALID_REVIEW_DECISIONS = frozenset({"approve", "reject"})

SMBIOS_PLACEHOLDERS = frozenset({
    "to be filled by o.e.m.",
    "not specified",
    "default string",
    "",
})

SOURCE_BYTE_KEYS = frozenset({
    "raw_source_bytes",
    "source_bytes",
    "unapproved_source_bytes",
    "publish_source_bytes",
    "raw_payload_bytes",
})

FORBIDDEN_KEYS = frozenset({
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "observation_id",
    "user_observation",
    "device_observation",
    "installation_id",
    "installed_at",
    "installed_on",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
})

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def normalize_form(raw: str) -> str:
    """Normalize text with NFC and whitespace collapse while keeping case and punctuation."""
    normalized = unicodedata.normalize("NFC", raw)
    return " ".join(normalized.split())


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _parse_iso_utc(value: Any) -> datetime | None:
    """Parse a ``YYYY-MM-DDTHH:MM:SS[.fff]Z`` timestamp to an aware UTC datetime.

    Returns ``None`` when the value does not match the form or names an
    impossible date or time (``2026-02-30``, ``25:00``). Timestamps are compared
    as datetimes, never as strings, so mixed fractional precision orders
    correctly.
    """
    if not isinstance(value, str) or not ISO_DT_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _is_iso_utc(value: Any) -> bool:
    return _parse_iso_utc(value) is not None


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_pci_identifier_dict(payload: dict[str, Any], parent_key: str | None) -> bool:
    return payload.get("type") == "pci" or parent_key == "pci"


def find_source_byte_keys(payload: Any) -> list[str]:
    """Recursively detect unapproved raw source byte fields."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key.lower() in SOURCE_BYTE_KEYS and value is not None:
                found.append(key)
            found.extend(find_source_byte_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_source_byte_keys(item))
    return sorted(set(found))


def find_forbidden_keys(payload: Any, *, _parent_key: str | None = None) -> list[str]:
    """Recursively detect unit serial, device observation, or tenant keys.

    ``device_id`` is permitted strictly as a 4-hex structural PCI field inside a
    PCI identifier mapping; everywhere else it is rejected.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        is_pci = _is_pci_identifier_dict(payload, _parent_key)
        for key, value in payload.items():
            lowered = key.lower()
            exempt_pci_device = (
                is_pci
                and lowered == "device_id"
                and isinstance(value, str)
                and bool(HEX4_RE.fullmatch(value))
            )
            if not exempt_pci_device and value is not None:
                if lowered in FORBIDDEN_KEYS or any(
                    tok in lowered for tok in FORBIDDEN_KEY_SUBSTRINGS
                ):
                    found.append(key)
            found.extend(find_forbidden_keys(value, _parent_key=lowered))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item, _parent_key=_parent_key))
    return sorted(set(found))


def _contains_smbios_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return normalize_form(value).lower() in SMBIOS_PLACEHOLDERS
    if isinstance(value, dict):
        return any(_contains_smbios_placeholder(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_smbios_placeholder(v) for v in value)
    return False


def _validate_provenance(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    source_id = raw.get("source_id")
    source_record_id = raw.get("source_record_id")
    recorded_at = raw.get("recorded_at")
    if (
        not _is_nonempty_str(source_id)
        or not _is_nonempty_str(source_record_id)
        or not _is_iso_utc(recorded_at)
    ):
        return None
    normalized: dict[str, Any] = {
        "source_id": source_id.strip(),
        "source_record_id": source_record_id.strip(),
        "recorded_at": recorded_at,
    }
    if raw.get("source_revision") is not None:
        if not _is_nonempty_str(raw["source_revision"]):
            return None
        normalized["source_revision"] = raw["source_revision"].strip()
    return normalized


def _validate_revised_sources(raw: Any) -> list[dict[str, Any]] | None:
    if raw is None:
        return []
    if not isinstance(raw, list):
        return None
    validated: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            return None
        prov = _validate_provenance(item)
        if prov is None or "value" not in item:
            return None
        v_state = item.get("verification_state", "unverified")
        l_state = item.get("license_state", "unverified")
        if v_state not in VALID_VERIFICATION_STATES or l_state not in VALID_LICENSE_STATES:
            return None
        entry: dict[str, Any] = {
            **prov,
            "value": copy.deepcopy(item["value"]),
            "unit": item.get("unit"),
            "condition": item.get("condition"),
            "verification_state": v_state,
            "license_state": l_state,
        }
        validated.append(entry)
    return validated


def _validate_evidence(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "missing_evidence"
    prov = _validate_provenance(raw)
    if prov is None:
        return None, "invalid_evidence_shape"
    license_state = raw.get("license_state", "unverified")
    if license_state not in VALID_LICENSE_STATES:
        return None, "invalid_license_state"
    verification_state = raw.get("verification_state", "unverified")
    if verification_state not in VALID_VERIFICATION_STATES:
        return None, "invalid_verification_state"

    revised_sources = _validate_revised_sources(raw.get("revised_sources"))
    if revised_sources is None:
        return None, "invalid_evidence_shape"

    supersedes_sc = raw.get("supersedes_source_claims", [])
    if not isinstance(supersedes_sc, list) or any(
        not _is_nonempty_str(sc_id) for sc_id in supersedes_sc
    ):
        return None, "invalid_evidence_shape"

    normalized: dict[str, Any] = {
        **prov,
        "license_state": license_state,
        "verification_state": verification_state,
        "revised_sources": revised_sources,
        "supersedes_source_claims": sorted({sc_id.strip() for sc_id in supersedes_sc}),
    }
    if raw.get("note") is not None:
        normalized["note"] = str(raw["note"])
    return normalized, None


def _comparable_claim_tuple(
    value: Any,
    unit: str | None,
    condition: str | None,
) -> tuple[Any, str | None, str | None]:
    return (value, unit, condition)


@dataclass
class HardwareCatalogCorrectionEngine:
    """Scoped, peer-reviewed correction engine with immutable lineage tracking."""

    actors: dict[str, dict[str, Any]] = field(default_factory=dict)
    immutable_claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    claim_lifecycle: dict[str, dict[str, Any]] = field(default_factory=dict)
    publications: dict[str, dict[str, Any]] = field(default_factory=dict)
    slot_active_claim: dict[tuple[str, str, str], str] = field(default_factory=dict)
    slot_versions: dict[tuple[str, str, str], int] = field(default_factory=dict)
    slot_lineage: dict[tuple[str, str, str], list[str]] = field(default_factory=dict)
    source_claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_claim_status: dict[str, dict[str, Any]] = field(default_factory=dict)
    corrections: dict[str, dict[str, Any]] = field(default_factory=dict)
    rollback_history: list[dict[str, Any]] = field(default_factory=list)
    _claim_counter: int = 0
    _correction_counter: int = 0
    _rollback_counter: int = 0

    def _refuse(self, reason: str, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {"disposition": "refused", "reason": reason}
        payload.update(extra)
        return payload

    def _next_claim_id(self) -> str:
        self._claim_counter += 1
        return f"claim-ver-{self._claim_counter}"

    def _next_correction_id(self) -> str:
        self._correction_counter += 1
        return f"corr-{self._correction_counter}"

    def _next_rollback_id(self) -> str:
        self._rollback_counter += 1
        return f"rollback-{self._rollback_counter}"

    def _materialize_claim(self, claim_id: str) -> dict[str, Any]:
        """Combine an immutable claim snapshot with its lifecycle & publication metadata."""
        base = copy.deepcopy(self.immutable_claims[claim_id])
        lifecycle = self.claim_lifecycle[claim_id]
        pub = self.publications.get(claim_id)
        base["status"] = lifecycle["status"]
        base["superseded_by_claim_id"] = lifecycle["superseded_by_claim_id"]
        base["superseded_by_correction_id"] = lifecycle["superseded_by_correction_id"]
        base["published"] = pub is not None
        if pub is not None:
            base["publication"] = copy.deepcopy(pub)
        return base

    def _authorize_actor(
        self,
        actor_id: Any,
        allowed_roles: frozenset[str],
    ) -> tuple[dict[str, Any] | None, str | None]:
        if not _is_nonempty_str(actor_id):
            return None, "invalid_authority_actor"
        actor = self.actors.get(actor_id.strip())
        if actor is None:
            return None, "unknown_actor"
        if actor["role"] not in allowed_roles:
            return None, "insufficient_authority"
        return actor, None

    def _check_contradictions(
        self,
        slot: tuple[str, str, str],
        proposed_tuple: tuple[Any, str | None, str | None],
        evidence: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Detect internal revised-source conflicts or unaddressed active verified claims."""
        revised_sources = evidence["revised_sources"]
        if revised_sources:
            seen_tuples: list[tuple[Any, str | None, str | None]] = [proposed_tuple]
            disagreeing: list[dict[str, Any]] = []
            for rs in revised_sources:
                rs_tuple = _comparable_claim_tuple(rs["value"], rs["unit"], rs["condition"])
                if rs_tuple not in seen_tuples:
                    disagreeing.append({
                        "source_id": rs["source_id"],
                        "source_record_id": rs["source_record_id"],
                        "value": copy.deepcopy(rs["value"]),
                        "unit": rs["unit"],
                        "condition": rs["condition"],
                    })
            if disagreeing:
                return {
                    "reason": "contradictory_revised_source",
                    "conflicting_sources": disagreeing,
                }

        superseded_ids = set(evidence["supersedes_source_claims"])
        conflicting_active: list[dict[str, Any]] = []
        for sc_id, sc in self.source_claims.items():
            if (sc["subject_id"], sc["scope"], sc["attribute"]) != slot:
                continue
            sc_status = self.source_claim_status[sc_id]["status"]
            if sc_status != "active":
                continue
            if sc_id in superseded_ids:
                continue
            if sc["provenance"]["source_id"] == evidence["source_id"]:
                continue
            if sc["verification_state"] != "verified":
                continue
            sc_tuple = _comparable_claim_tuple(sc["value"], sc.get("unit"), sc.get("condition"))
            if sc_tuple != proposed_tuple:
                conflicting_active.append({
                    "source_claim_id": sc_id,
                    "source_id": sc["provenance"]["source_id"],
                    "value": copy.deepcopy(sc["value"]),
                    "unit": sc.get("unit"),
                    "condition": sc.get("condition"),
                })

        if conflicting_active:
            return {
                "reason": "contradictory_revised_source",
                "conflicting_sources": conflicting_active,
            }
        return None

    def register_actor(self, operation: dict[str, Any]) -> dict[str, Any]:
        actor = operation.get("actor")
        if not isinstance(actor, dict):
            return self._refuse("invalid_actor_shape")
        actor_id = actor.get("actor_id")
        role = actor.get("role")
        if not _is_nonempty_str(actor_id) or not _is_nonempty_str(role):
            return self._refuse("invalid_actor_shape")
        role_clean = role.strip()
        if role_clean not in AUTHORITY_ROLES:
            return self._refuse("unknown_authority_role")

        display_name = actor.get("display_name", actor_id.strip())
        if not _is_nonempty_str(display_name):
            return self._refuse("invalid_actor_shape")
        synthetic = actor.get("synthetic", True)
        if not isinstance(synthetic, bool):
            return self._refuse("invalid_actor_shape")

        record = {
            "actor_id": actor_id.strip(),
            "role": role_clean,
            "display_name": normalize_form(display_name),
            "synthetic": synthetic,
        }
        existing = self.actors.get(record["actor_id"])
        if existing is not None:
            if existing == record:
                return {"disposition": "accepted", "reason": "duplicate", "actor": copy.deepcopy(existing)}
            return self._refuse("actor_id_conflict")

        self.actors[record["actor_id"]] = record
        return {"disposition": "accepted", "reason": "ok", "actor": copy.deepcopy(record)}

    def register_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return self._refuse("invalid_claim_shape")

        claim_id = claim.get("claim_id")
        subject_id = claim.get("subject_id")
        subject_kind = claim.get("subject_kind")
        scope = claim.get("scope")
        attribute = claim.get("attribute")
        if (
            not _is_nonempty_str(claim_id)
            or not _is_nonempty_str(subject_id)
            or subject_kind not in VALID_SUBJECT_KINDS
            or scope not in VALID_SCOPES
            or not _is_nonempty_str(attribute)
            or "value" not in claim
            or claim["value"] is None
        ):
            return self._refuse("invalid_claim_shape")

        if _contains_smbios_placeholder(subject_id) or _contains_smbios_placeholder(claim["value"]):
            return self._refuse("invalid_claim_shape")

        verification_state = claim.get("verification_state", "unverified")
        if verification_state not in VALID_VERIFICATION_STATES:
            return self._refuse("invalid_verification_state")

        license_state = claim.get("license_state", "unverified")
        if license_state not in VALID_LICENSE_STATES:
            return self._refuse("invalid_license_state")

        published = claim.get("published", False)
        if not isinstance(published, bool):
            return self._refuse("invalid_claim_shape")
        if published and license_state not in PUBLISHABLE_LICENSE_STATES:
            return self._refuse("unapproved_license_state")

        provenance = _validate_provenance(claim.get("provenance"))
        if provenance is None:
            return self._refuse("invalid_claim_shape")

        unit = claim.get("unit")
        if unit is not None and not _is_nonempty_str(unit):
            return self._refuse("invalid_claim_shape")
        condition = claim.get("condition")
        if condition is not None and not _is_nonempty_str(condition):
            return self._refuse("invalid_claim_shape")

        cid = claim_id.strip()
        slot = (subject_id.strip(), scope, attribute.strip())

        snapshot = {
            "claim_id": cid,
            "subject_id": slot[0],
            "subject_kind": subject_kind,
            "scope": slot[1],
            "attribute": slot[2],
            "value": copy.deepcopy(claim["value"]),
            "unit": unit.strip() if isinstance(unit, str) else None,
            "condition": condition.strip() if isinstance(condition, str) else None,
            "verification_state": verification_state,
            "license_state": license_state,
            "version": 1,
            "provenance": provenance,
            "supersedes_claim_id": None,
            "created_by_correction_id": None,
            "restores_claim_id": None,
            "reverts_correction_id": None,
        }

        existing = self.immutable_claims.get(cid)
        if existing is not None:
            pub_match = (cid in self.publications) == published
            if existing == snapshot and pub_match:
                return {
                    "disposition": "accepted",
                    "reason": "duplicate",
                    "claim": self._materialize_claim(cid),
                }
            return self._refuse("claim_id_conflict")

        if slot in self.slot_active_claim:
            return self._refuse("slot_already_initialized", active_claim_id=self.slot_active_claim[slot])

        self.immutable_claims[cid] = snapshot
        self.claim_lifecycle[cid] = {
            "status": "active",
            "superseded_by_claim_id": None,
            "superseded_by_correction_id": None,
        }
        if published:
            self.publications[cid] = {
                "published_by": provenance["source_id"],
                "published_at": provenance["recorded_at"],
                "license_state": license_state,
            }

        self.slot_active_claim[slot] = cid
        self.slot_versions[slot] = 1
        self.slot_lineage[slot] = [cid]

        auto_sc_id = f"sc:{cid}"
        self.source_claims[auto_sc_id] = {
            "source_claim_id": auto_sc_id,
            "subject_id": slot[0],
            "scope": slot[1],
            "attribute": slot[2],
            "value": copy.deepcopy(snapshot["value"]),
            "unit": snapshot["unit"],
            "condition": snapshot["condition"],
            "verification_state": verification_state,
            "license_state": license_state,
            "provenance": copy.deepcopy(provenance),
        }
        self.source_claim_status[auto_sc_id] = {
            "status": "active",
            "superseded_by_correction_id": None,
        }

        return {
            "disposition": "accepted",
            "reason": "ok",
            "claim": self._materialize_claim(cid),
        }

    def register_source_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        sc = operation.get("source_claim")
        if not isinstance(sc, dict):
            return self._refuse("invalid_source_claim_shape")
        sc_id = sc.get("source_claim_id")
        subject_id = sc.get("subject_id")
        scope = sc.get("scope")
        attribute = sc.get("attribute")
        if (
            not _is_nonempty_str(sc_id)
            or not _is_nonempty_str(subject_id)
            or scope not in VALID_SCOPES
            or not _is_nonempty_str(attribute)
            or "value" not in sc
            or sc["value"] is None
        ):
            return self._refuse("invalid_source_claim_shape")

        verification_state = sc.get("verification_state", "unverified")
        if verification_state not in VALID_VERIFICATION_STATES:
            return self._refuse("invalid_verification_state")
        license_state = sc.get("license_state", "unverified")
        if license_state not in VALID_LICENSE_STATES:
            return self._refuse("invalid_license_state")
        provenance = _validate_provenance(sc.get("provenance"))
        if provenance is None:
            return self._refuse("invalid_source_claim_shape")

        unit = sc.get("unit")
        if unit is not None and not _is_nonempty_str(unit):
            return self._refuse("invalid_source_claim_shape")
        condition = sc.get("condition")
        if condition is not None and not _is_nonempty_str(condition):
            return self._refuse("invalid_source_claim_shape")

        record = {
            "source_claim_id": sc_id.strip(),
            "subject_id": subject_id.strip(),
            "scope": scope,
            "attribute": attribute.strip(),
            "value": copy.deepcopy(sc["value"]),
            "unit": unit.strip() if isinstance(unit, str) else None,
            "condition": condition.strip() if isinstance(condition, str) else None,
            "verification_state": verification_state,
            "license_state": license_state,
            "provenance": provenance,
        }
        existing = self.source_claims.get(record["source_claim_id"])
        if existing is not None:
            if existing == record:
                return {"disposition": "accepted", "reason": "duplicate", "source_claim": copy.deepcopy(existing)}
            return self._refuse("source_claim_id_conflict")

        self.source_claims[record["source_claim_id"]] = record
        self.source_claim_status[record["source_claim_id"]] = {
            "status": "active",
            "superseded_by_correction_id": None,
        }
        return {"disposition": "accepted", "reason": "ok", "source_claim": copy.deepcopy(record)}

    def publish_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim_id = operation.get("claim_id")
        actor_id = operation.get("actor_id")
        published_at = operation.get("published_at")
        if not _is_nonempty_str(claim_id) or not _is_iso_utc(published_at):
            return self._refuse("invalid_publish_shape")

        actor, err = self._authorize_actor(actor_id, PUBLISH_ROLES)
        if err is not None or actor is None:
            return self._refuse(err or "insufficient_authority")

        cid = claim_id.strip()
        claim = self.immutable_claims.get(cid)
        if claim is None:
            return self._refuse("unknown_claim")
        if self.claim_lifecycle[cid]["status"] != "active":
            return self._refuse("inactive_claim")
        if claim["license_state"] not in PUBLISHABLE_LICENSE_STATES:
            return self._refuse("unapproved_license_state")

        self.publications[cid] = {
            "published_by": actor["actor_id"],
            "published_role": actor["role"],
            "published_at": published_at,
            "license_state": claim["license_state"],
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "claim": self._materialize_claim(cid),
        }

    def propose_correction(self, operation: dict[str, Any]) -> dict[str, Any]:
        target_claim_id = operation.get("target_claim_id")
        subject_id = operation.get("subject_id")
        scope = operation.get("scope")
        attribute = operation.get("attribute")
        expected_version = operation.get("expected_version")
        reason_code = operation.get("reason_code")
        reason = operation.get("reason")
        submitted_by = operation.get("submitted_by")
        submitted_at = operation.get("submitted_at")
        requested_cid = operation.get("correction_id")

        if (
            not _is_nonempty_str(target_claim_id)
            or not _is_nonempty_str(subject_id)
            or scope not in VALID_SCOPES
            or not _is_nonempty_str(attribute)
            or not _is_positive_int(expected_version)
            or "proposed_value" not in operation
            or operation["proposed_value"] is None
            or reason_code not in VALID_REASON_CODES
            or not _is_nonempty_str(reason)
            or not _is_iso_utc(submitted_at)
        ):
            return self._refuse("invalid_correction_shape")

        if requested_cid is not None and not _is_nonempty_str(requested_cid):
            return self._refuse("invalid_correction_shape")
        if _contains_smbios_placeholder(operation["proposed_value"]):
            return self._refuse("invalid_correction_shape")

        actor, err = self._authorize_actor(submitted_by, PROPOSE_ROLES)
        if err is not None or actor is None:
            return self._refuse(err or "insufficient_authority")

        target_cid = target_claim_id.strip()
        target_claim = self.immutable_claims.get(target_cid)
        if target_claim is None:
            return self._refuse("unknown_claim")

        req_slot = (subject_id.strip(), scope, attribute.strip())
        claim_slot = (target_claim["subject_id"], target_claim["scope"], target_claim["attribute"])
        if req_slot != claim_slot:
            return self._refuse(
                "scope_mismatch",
                expected_scope=claim_slot,
                provided_scope=req_slot,
            )

        current_version = self.slot_versions[claim_slot]
        active_cid = self.slot_active_claim[claim_slot]
        if target_cid != active_cid or expected_version != current_version:
            return self._refuse(
                "stale_correction_version",
                expected_version=expected_version,
                current_version=current_version,
                active_claim_id=active_cid,
            )

        evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err is not None or evidence is None:
            return self._refuse(ev_err or "missing_evidence")

        if (
            evidence["source_id"] == target_claim["provenance"]["source_id"]
            and _parse_iso_utc(evidence["recorded_at"])
            < _parse_iso_utc(target_claim["provenance"]["recorded_at"])
        ):
            return self._refuse("source_date_regression")

        proposed_v_state = operation.get(
            "proposed_verification_state",
            target_claim["verification_state"],
        )
        if proposed_v_state not in VALID_VERIFICATION_STATES:
            return self._refuse("invalid_verification_state")
        if proposed_v_state == "verified" and evidence["verification_state"] != "verified":
            return self._refuse("unverified_evidence_cannot_verify")

        proposed_l_state = operation.get("proposed_license_state", target_claim["license_state"])
        if proposed_l_state not in VALID_LICENSE_STATES:
            return self._refuse("invalid_license_state")

        publish_after = operation.get("publish", False)
        if not isinstance(publish_after, bool):
            return self._refuse("invalid_correction_shape")
        if publish_after and proposed_l_state not in PUBLISHABLE_LICENSE_STATES:
            return self._refuse("unapproved_license_state")

        proposed_unit = operation.get("proposed_unit", target_claim["unit"])
        if proposed_unit is not None and not _is_nonempty_str(proposed_unit):
            return self._refuse("invalid_correction_shape")
        proposed_condition = operation.get("proposed_condition", target_claim["condition"])
        if proposed_condition is not None and not _is_nonempty_str(proposed_condition):
            return self._refuse("invalid_correction_shape")

        proposed_tuple = _comparable_claim_tuple(
            operation["proposed_value"],
            proposed_unit.strip() if isinstance(proposed_unit, str) else None,
            proposed_condition.strip() if isinstance(proposed_condition, str) else None,
        )
        contradiction = self._check_contradictions(claim_slot, proposed_tuple, evidence)
        if contradiction is not None:
            return self._refuse(**contradiction)

        correction_id = requested_cid.strip() if isinstance(requested_cid, str) else self._next_correction_id()
        if correction_id in self.corrections:
            return self._refuse("duplicate_correction_id")

        before_snapshot = self._materialize_claim(target_cid)
        record = {
            "correction_id": correction_id,
            "status": "pending_review",
            "subject_id": claim_slot[0],
            "subject_kind": target_claim["subject_kind"],
            "scope": claim_slot[1],
            "attribute": claim_slot[2],
            "before_claim_id": target_cid,
            "after_claim_id": None,
            "expected_version": expected_version,
            "resulting_version": None,
            "proposed_value": copy.deepcopy(operation["proposed_value"]),
            "proposed_unit": proposed_tuple[1],
            "proposed_condition": proposed_tuple[2],
            "proposed_verification_state": proposed_v_state,
            "proposed_license_state": proposed_l_state,
            "publish": publish_after,
            "reason_code": reason_code,
            "reason": reason.strip(),
            "evidence": evidence,
            "submitted_by": actor["actor_id"],
            "submitted_role": actor["role"],
            "submitted_at": submitted_at,
            "reviewed_by": None,
            "reviewer_role": None,
            "reviewed_at": None,
            "review_note": None,
            "applied_by": None,
            "applied_role": None,
            "applied_at": None,
            "before_snapshot": before_snapshot,
            "after_snapshot": None,
            "algorithm_revision": ALGORITHM_REVISION,
        }
        self.corrections[correction_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "correction_id": correction_id,
            "status": "pending_review",
            "scope": claim_slot[1],
            "expected_version": expected_version,
            "before_claim_id": target_cid,
            "before_record": copy.deepcopy(before_snapshot),
        }

    def review_correction(self, operation: dict[str, Any]) -> dict[str, Any]:
        correction_id = operation.get("correction_id")
        reviewed_by = operation.get("reviewed_by")
        reviewed_at = operation.get("reviewed_at")
        decision = operation.get("decision")
        if (
            not _is_nonempty_str(correction_id)
            or not _is_iso_utc(reviewed_at)
            or decision not in VALID_REVIEW_DECISIONS
        ):
            return self._refuse("invalid_review_shape")

        actor, err = self._authorize_actor(reviewed_by, REVIEW_ROLES)
        if err is not None or actor is None:
            return self._refuse(err or "insufficient_authority")

        corr = self.corrections.get(correction_id.strip())
        if corr is None:
            return self._refuse("unknown_correction")
        if corr["status"] != "pending_review":
            return self._refuse("invalid_correction_state", status=corr["status"])
        if actor["actor_id"] == corr["submitted_by"]:
            return self._refuse("self_review_forbidden")

        note = operation.get("review_note")
        if decision == "reject":
            corr["status"] = "rejected"
            corr["reviewed_by"] = actor["actor_id"]
            corr["reviewer_role"] = actor["role"]
            corr["reviewed_at"] = reviewed_at
            corr["review_note"] = str(note) if note is not None else None
            return {
                "disposition": "accepted",
                "reason": "ok",
                "correction_id": corr["correction_id"],
                "status": "rejected",
                "reviewed_by": actor["actor_id"],
                "reviewer_role": actor["role"],
            }

        slot = (corr["subject_id"], corr["scope"], corr["attribute"])
        current_version = self.slot_versions[slot]
        if current_version != corr["expected_version"]:
            corr["status"] = "conflict_stale"
            return self._refuse(
                "stale_correction_version",
                expected_version=corr["expected_version"],
                current_version=current_version,
                active_claim_id=self.slot_active_claim[slot],
            )

        corr["status"] = "approved"
        corr["reviewed_by"] = actor["actor_id"]
        corr["reviewer_role"] = actor["role"]
        corr["reviewed_at"] = reviewed_at
        corr["review_note"] = str(note) if note is not None else None
        return {
            "disposition": "accepted",
            "reason": "ok",
            "correction_id": corr["correction_id"],
            "status": "approved",
            "reviewed_by": actor["actor_id"],
            "reviewer_role": actor["role"],
            "expected_version": corr["expected_version"],
        }

    def apply_correction(self, operation: dict[str, Any]) -> dict[str, Any]:
        correction_id = operation.get("correction_id")
        applied_by = operation.get("applied_by")
        applied_at = operation.get("applied_at")
        if not _is_nonempty_str(correction_id) or not _is_iso_utc(applied_at):
            return self._refuse("invalid_apply_shape")

        actor, err = self._authorize_actor(applied_by, REVIEW_ROLES)
        if err is not None or actor is None:
            return self._refuse(err or "insufficient_authority")

        corr = self.corrections.get(correction_id.strip())
        if corr is None:
            return self._refuse("unknown_correction")
        if corr["status"] == "pending_review":
            return self._refuse("peer_review_required")
        if corr["status"] == "applied":
            return self._refuse("already_applied")
        if corr["status"] != "approved":
            return self._refuse("invalid_correction_state", status=corr["status"])

        slot = (corr["subject_id"], corr["scope"], corr["attribute"])
        current_version = self.slot_versions[slot]
        active_cid = self.slot_active_claim[slot]
        if current_version != corr["expected_version"] or active_cid != corr["before_claim_id"]:
            corr["status"] = "conflict_stale"
            return self._refuse(
                "stale_correction_version",
                expected_version=corr["expected_version"],
                current_version=current_version,
                active_claim_id=active_cid,
            )

        proposed_tuple = _comparable_claim_tuple(
            corr["proposed_value"],
            corr["proposed_unit"],
            corr["proposed_condition"],
        )
        contradiction = self._check_contradictions(slot, proposed_tuple, corr["evidence"])
        if contradiction is not None:
            return self._refuse(**contradiction)

        before_cid = corr["before_claim_id"]
        new_cid = self._next_claim_id()
        new_version = current_version + 1
        new_snapshot = {
            "claim_id": new_cid,
            "subject_id": corr["subject_id"],
            "subject_kind": corr["subject_kind"],
            "scope": corr["scope"],
            "attribute": corr["attribute"],
            "value": copy.deepcopy(corr["proposed_value"]),
            "unit": corr["proposed_unit"],
            "condition": corr["proposed_condition"],
            "verification_state": corr["proposed_verification_state"],
            "license_state": corr["proposed_license_state"],
            "version": new_version,
            "provenance": copy.deepcopy({
                "source_id": corr["evidence"]["source_id"],
                "source_record_id": corr["evidence"]["source_record_id"],
                "recorded_at": corr["evidence"]["recorded_at"],
                **(
                    {"source_revision": corr["evidence"]["source_revision"]}
                    if "source_revision" in corr["evidence"]
                    else {}
                ),
            }),
            "supersedes_claim_id": before_cid,
            "created_by_correction_id": corr["correction_id"],
            "restores_claim_id": None,
            "reverts_correction_id": None,
        }

        self.immutable_claims[new_cid] = new_snapshot
        self.claim_lifecycle[new_cid] = {
            "status": "active",
            "superseded_by_claim_id": None,
            "superseded_by_correction_id": None,
        }
        self.claim_lifecycle[before_cid]["status"] = "superseded"
        self.claim_lifecycle[before_cid]["superseded_by_claim_id"] = new_cid
        self.claim_lifecycle[before_cid]["superseded_by_correction_id"] = corr["correction_id"]

        if corr["publish"]:
            self.publications[new_cid] = {
                "published_by": actor["actor_id"],
                "published_role": actor["role"],
                "published_at": applied_at,
                "license_state": corr["proposed_license_state"],
            }

        for sc_id in corr["evidence"]["supersedes_source_claims"]:
            if sc_id in self.source_claim_status:
                self.source_claim_status[sc_id]["status"] = "superseded"
                self.source_claim_status[sc_id]["superseded_by_correction_id"] = corr["correction_id"]

        before_sc_id = f"sc:{before_cid}"
        if (
            before_sc_id in self.source_claims
            and self.source_claims[before_sc_id]["provenance"]["source_id"] == corr["evidence"]["source_id"]
        ):
            self.source_claim_status[before_sc_id]["status"] = "superseded"
            self.source_claim_status[before_sc_id]["superseded_by_correction_id"] = corr["correction_id"]

        new_sc_id = f"sc:{new_cid}"
        self.source_claims[new_sc_id] = {
            "source_claim_id": new_sc_id,
            "subject_id": corr["subject_id"],
            "scope": corr["scope"],
            "attribute": corr["attribute"],
            "value": copy.deepcopy(corr["proposed_value"]),
            "unit": corr["proposed_unit"],
            "condition": corr["proposed_condition"],
            "verification_state": corr["proposed_verification_state"],
            "license_state": corr["proposed_license_state"],
            "provenance": copy.deepcopy(new_snapshot["provenance"]),
        }
        self.source_claim_status[new_sc_id] = {
            "status": "active",
            "superseded_by_correction_id": None,
        }

        self.slot_active_claim[slot] = new_cid
        self.slot_versions[slot] = new_version
        self.slot_lineage[slot].append(new_cid)

        after_record = self._materialize_claim(new_cid)
        before_record = self._materialize_claim(before_cid)
        corr["status"] = "applied"
        corr["after_claim_id"] = new_cid
        corr["resulting_version"] = new_version
        corr["applied_by"] = actor["actor_id"]
        corr["applied_role"] = actor["role"]
        corr["applied_at"] = applied_at
        corr["after_snapshot"] = copy.deepcopy(after_record)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "correction_id": corr["correction_id"],
            "status": "applied",
            "scope": corr["scope"],
            "version": new_version,
            "before_claim_id": before_cid,
            "after_claim_id": new_cid,
            "reason_code": corr["reason_code"],
            "source_id": corr["evidence"]["source_id"],
            "before_record": before_record,
            "after_record": after_record,
        }

    def rollback_correction(self, operation: dict[str, Any]) -> dict[str, Any]:
        correction_id = operation.get("correction_id")
        rolled_back_by = operation.get("rolled_back_by")
        rolled_back_at = operation.get("rolled_back_at")
        reason = operation.get("reason")
        expected_version = operation.get("expected_version")
        if (
            not _is_nonempty_str(correction_id)
            or not _is_iso_utc(rolled_back_at)
            or not _is_nonempty_str(reason)
        ):
            return self._refuse("invalid_rollback_shape")
        if expected_version is not None and not _is_positive_int(expected_version):
            return self._refuse("invalid_rollback_shape")

        actor, err = self._authorize_actor(rolled_back_by, ROLLBACK_ROLES)
        if err is not None or actor is None:
            return self._refuse(err or "insufficient_authority")

        corr = self.corrections.get(correction_id.strip())
        if corr is None:
            return self._refuse("unknown_correction")
        if corr["status"] == "rolled_back":
            return self._refuse("already_rolled_back")
        if corr["status"] != "applied":
            return self._refuse("invalid_correction_state", status=corr["status"])

        slot = (corr["subject_id"], corr["scope"], corr["attribute"])
        current_version = self.slot_versions[slot]
        active_cid = self.slot_active_claim[slot]
        if (
            active_cid != corr["after_claim_id"]
            or current_version != corr["resulting_version"]
            or (expected_version is not None and expected_version != current_version)
        ):
            return self._refuse(
                "stale_correction_version",
                expected_version=expected_version if expected_version is not None else corr["resulting_version"],
                current_version=current_version,
                active_claim_id=active_cid,
            )

        reverted_cid = corr["after_claim_id"]
        prior_cid = corr["before_claim_id"]
        prior_immutable = self.immutable_claims[prior_cid]
        restored_cid = self._next_claim_id()
        restored_version = current_version + 1

        restored_snapshot = {
            "claim_id": restored_cid,
            "subject_id": prior_immutable["subject_id"],
            "subject_kind": prior_immutable["subject_kind"],
            "scope": prior_immutable["scope"],
            "attribute": prior_immutable["attribute"],
            "value": copy.deepcopy(prior_immutable["value"]),
            "unit": prior_immutable["unit"],
            "condition": prior_immutable["condition"],
            "verification_state": prior_immutable["verification_state"],
            "license_state": prior_immutable["license_state"],
            "version": restored_version,
            "provenance": copy.deepcopy(prior_immutable["provenance"]),
            "supersedes_claim_id": reverted_cid,
            "created_by_correction_id": None,
            "restores_claim_id": prior_cid,
            "reverts_correction_id": corr["correction_id"],
        }

        self.immutable_claims[restored_cid] = restored_snapshot
        self.claim_lifecycle[restored_cid] = {
            "status": "active",
            "superseded_by_claim_id": None,
            "superseded_by_correction_id": None,
        }
        self.claim_lifecycle[reverted_cid]["status"] = "rolled_back"
        self.claim_lifecycle[reverted_cid]["superseded_by_claim_id"] = restored_cid

        new_sc_id = f"sc:{reverted_cid}"
        if new_sc_id in self.source_claim_status:
            self.source_claim_status[new_sc_id]["status"] = "rolled_back"
        prior_sc_id = f"sc:{prior_cid}"
        if prior_sc_id in self.source_claim_status:
            self.source_claim_status[prior_sc_id]["status"] = "active"
            self.source_claim_status[prior_sc_id]["superseded_by_correction_id"] = None
        for sc_id in corr["evidence"]["supersedes_source_claims"]:
            if sc_id in self.source_claim_status:
                if self.source_claim_status[sc_id]["superseded_by_correction_id"] == corr["correction_id"]:
                    self.source_claim_status[sc_id]["status"] = "active"
                    self.source_claim_status[sc_id]["superseded_by_correction_id"] = None

        self.slot_active_claim[slot] = restored_cid
        self.slot_versions[slot] = restored_version
        self.slot_lineage[slot].append(restored_cid)

        corr["status"] = "rolled_back"
        rollback_id = self._next_rollback_id()
        audit_entry = {
            "rollback_id": rollback_id,
            "correction_id": corr["correction_id"],
            "reverted_claim_id": reverted_cid,
            "restored_from_claim_id": prior_cid,
            "restored_claim_id": restored_cid,
            "version": restored_version,
            "rolled_back_by": actor["actor_id"],
            "rolled_back_role": actor["role"],
            "rolled_back_at": rolled_back_at,
            "reason": reason.strip(),
        }
        self.rollback_history.append(audit_entry)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "rollback_id": rollback_id,
            "correction_id": corr["correction_id"],
            "status": "rolled_back",
            "version": restored_version,
            "reverted_claim_id": reverted_cid,
            "restored_from_claim_id": prior_cid,
            "restored_claim_id": restored_cid,
            "before_record": self._materialize_claim(reverted_cid),
            "after_record": self._materialize_claim(restored_cid),
        }

    def trace_correction(self, operation: dict[str, Any]) -> dict[str, Any]:
        correction_id = operation.get("correction_id")
        if not _is_nonempty_str(correction_id):
            return self._refuse("invalid_lookup_shape")
        corr = self.corrections.get(correction_id.strip())
        if corr is None:
            return self._refuse("unknown_correction")

        slot = (corr["subject_id"], corr["scope"], corr["attribute"])
        lineage_ids = self.slot_lineage.get(slot, [])
        lineage_chain = [self._materialize_claim(cid) for cid in lineage_ids]
        rollbacks = [r for r in self.rollback_history if r["correction_id"] == corr["correction_id"]]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "correction": copy.deepcopy(corr),
            "before_record": self._materialize_claim(corr["before_claim_id"]),
            "after_record": (
                self._materialize_claim(corr["after_claim_id"])
                if corr["after_claim_id"] is not None
                else None
            ),
            "lineage_chain": lineage_chain,
            "rollbacks": copy.deepcopy(rollbacks),
        }

    def trace_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim_id = operation.get("claim_id")
        subject_id = operation.get("subject_id")
        scope = operation.get("scope")
        attribute = operation.get("attribute")

        if _is_nonempty_str(claim_id):
            cid = claim_id.strip()
            claim = self.immutable_claims.get(cid)
            if claim is None:
                return self._refuse("unknown_claim")
            slot = (claim["subject_id"], claim["scope"], claim["attribute"])
        elif _is_nonempty_str(subject_id) and scope in VALID_SCOPES and _is_nonempty_str(attribute):
            slot = (subject_id.strip(), scope, attribute.strip())
            if slot not in self.slot_active_claim:
                return self._refuse("unknown_claim")
        else:
            return self._refuse("invalid_lookup_shape")

        active_cid = self.slot_active_claim[slot]
        lineage_ids = self.slot_lineage[slot]
        lineage_chain = [self._materialize_claim(cid) for cid in lineage_ids]
        immutable_snapshots = [copy.deepcopy(self.immutable_claims[cid]) for cid in lineage_ids]
        slot_corrections = [
            copy.deepcopy(c)
            for c in self.corrections.values()
            if (c["subject_id"], c["scope"], c["attribute"]) == slot
        ]
        slot_corr_ids = {c["correction_id"] for c in slot_corrections}
        slot_rollbacks = [
            copy.deepcopy(r) for r in self.rollback_history if r["correction_id"] in slot_corr_ids
        ]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "active_claim": self._materialize_claim(active_cid),
            "current_version": self.slot_versions[slot],
            "lineage_chain": lineage_chain,
            "immutable_snapshots": immutable_snapshots,
            "corrections": slot_corrections,
            "rollbacks": slot_rollbacks,
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a versioned correction operation inside ``hardware_catalog``."""
        if not isinstance(operation, dict):
            return self._refuse("invalid_operation_shape")
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return self._refuse("forbidden_target_collection")

        source_byte_keys = find_source_byte_keys(operation)
        if source_byte_keys:
            return self._refuse("unapproved_source_bytes", forbidden_fields=source_byte_keys)

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return self._refuse("forbidden_unit_or_tenant_identifier", forbidden_fields=forbidden)

        op_type = operation.get("operation")
        handlers = {
            "register_actor": self.register_actor,
            "register_claim": self.register_claim,
            "register_source_claim": self.register_source_claim,
            "publish_claim": self.publish_claim,
            "propose_correction": self.propose_correction,
            "review_correction": self.review_correction,
            "apply_correction": self.apply_correction,
            "rollback_correction": self.rollback_correction,
            "trace_correction": self.trace_correction,
            "trace_claim": self.trace_claim,
        }
        handler = handlers.get(op_type)
        if handler is None:
            return self._refuse("unknown_operation")
        return handler(operation)
