"""Reference resolver and validator for UAD SKU Catalog v1 (#530).

Maintains documented commercial SKU variants linked to functional product models
with market, capacity, OEM channel, and bundle qualifiers where meaningful.

Core rules:
* Multiple SKUs can map to the same ``model_id``; distinct market/regional,
  capacity, OEM channel, or bundle variants yield distinct ``sku_id`` (uuid5)
  identities and are never collapsed.
* Lookup/replay normalizes leading/trailing and repeated internal whitespace
  and case without stripping hyphens, regional suffixes, or variant tokens.
  Undocumented regional suffixes and random unit/listing identifiers resolve
  to ``unknown`` and are never guessed or fuzzy-matched.
* Serial numbers, marketplace listing IDs, unit/device/tenant keys, and
  unapproved source bytes are refused at admission; ``register_sku`` also
  rejects serial-like or listing-ID-like ``sku_code`` patterns.
* Unproven specs (``verification_state``) and licensing states
  (``license_state``) remain explicit; publishing requires curation and cannot
  proceed when evidence rights are ``not_cleared``.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import re
from typing import Any
import unicodedata
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
SKU_NAMESPACE = uuid.UUID("b8d3f2a1-6c4e-4b9a-8f1d-3e7a9c2b5d18")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

SERIAL_OR_LISTING_VALUE_RE = re.compile(
    r"^(?:SN|S/N|SERIAL|UNIT[-_]?SN|UNIT[-_]?ID|LISTING[-_]?ID|LISTING|AUCTION|OFFER)[:\-_#/\s]",
    re.IGNORECASE,
)

VALID_CURATION_STATUSES = ("curated", "disputed")
VALID_VERIFICATION_STATES = ("verified", "unverified", "unknown")
VALID_LICENSE_STATES = (
    "unverified",
    "verified",
    "cleared",
    "proprietary",
    "open",
    "unknown",
)
VALID_EVIDENCE_RIGHTS = ("cleared", "synthetic", "not_cleared", "unknown")

FORBIDDEN_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "system_serial",
    "listing_id",
    "marketplace_listing_id",
    "auction_id",
    "offer_id",
    "seller_listing_id",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "installed_at",
    "host_id",
    "hostname",
    "mac_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "owner_id",
    "account_id",
    "ip_address",
    "raw_value",
    "raw_payload",
    "raw_source_bytes",
    "publish_source_bytes",
    "source_bytes",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install", "listing_id")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect serial, listing-ID, unit, device, tenant, or raw-bytes keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if (
                key in FORBIDDEN_KEYS
                or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)
            ) and value is not None:
                found.append(str(key))
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def collapse_whitespace(raw: str) -> str:
    """NFC-normalize, trim, and collapse internal whitespace runs to single spaces."""
    return " ".join(unicodedata.normalize("NFC", raw).split())


def normalize_sku_code(raw: str) -> str:
    """Normalize SKU code for lookup without altering hyphens, suffixes, or tokens."""
    return collapse_whitespace(raw).upper()


def _normalize_optional_qualifier(value: Any) -> tuple[str | None, bool]:
    """Validate and normalize an optional variant qualifier string."""
    if value is None:
        return None, True
    if not isinstance(value, str):
        return None, False
    cleaned = collapse_whitespace(value)
    if not cleaned:
        return None, False
    return cleaned, True


def _sku_id(
    model_id: str,
    normalized_sku_code: str,
    market: str | None,
    capacity: str | None,
    oem_channel: str | None,
    bundle_qualifier: str | None,
) -> str:
    key = "\x1f".join([
        model_id,
        normalized_sku_code,
        (market or "").upper(),
        (capacity or "").upper(),
        (oem_channel or "").upper(),
        (bundle_qualifier or "").upper(),
    ])
    return str(uuid.uuid5(SKU_NAMESPACE, key))


def _is_serial_or_listing_value(value: str) -> bool:
    return bool(SERIAL_OR_LISTING_VALUE_RE.match(collapse_whitespace(value)))


def _validate_evidence(evidence: Any) -> tuple[list[dict[str, Any]], str | None]:
    if not isinstance(evidence, list) or not evidence:
        return [], "missing_evidence"
    validated: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict):
            return [], "invalid_evidence_shape"
        source_id = item.get("source_id")
        if not isinstance(source_id, str) or not source_id.strip():
            return [], "invalid_evidence_shape"
        recorded_at = item.get("recorded_at")
        if not _is_iso_utc(recorded_at):
            return [], "invalid_evidence_shape"
        source_type = item.get("source_type", "catalog_entry")
        if not isinstance(source_type, str) or not source_type.strip():
            return [], "invalid_evidence_shape"
        rights = item.get("rights", "unknown")
        if rights not in VALID_EVIDENCE_RIGHTS:
            return [], "invalid_evidence_shape"
        validated.append({
            "source_id": source_id.strip(),
            "source_type": source_type.strip(),
            "recorded_at": recorded_at,
            "rights": rights,
        })
    return validated, None


def _validate_spec_claims(spec_claims: Any) -> tuple[list[dict[str, Any]], bool]:
    if not isinstance(spec_claims, list):
        return [], False
    validated: list[dict[str, Any]] = []
    for claim in spec_claims:
        if not isinstance(claim, dict):
            return [], False
        field_name = claim.get("field")
        if not isinstance(field_name, str) or not field_name.strip():
            return [], False
        state = claim.get("verification_state", "unverified")
        if state not in VALID_VERIFICATION_STATES:
            return [], False
        validated.append({
            "field": field_name.strip(),
            "value": claim.get("value"),
            "verification_state": state,
        })
    return validated, True


@dataclass
class SkuCatalogStore:
    """In-memory reference catalog for commercial hardware SKU variants."""

    skus: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_sku(self, operation: dict[str, Any]) -> dict[str, Any]:
        model_id = operation.get("model_id")
        raw_sku_code = operation.get("sku_code")
        registered_at = operation.get("registered_at")
        if (
            not isinstance(model_id, str)
            or not model_id.strip()
            or not isinstance(raw_sku_code, str)
            or not collapse_whitespace(raw_sku_code)
            or not _is_iso_utc(registered_at)
        ):
            return {"disposition": "refused", "reason": "invalid_sku_shape"}

        model_id = model_id.strip()
        trimmed_raw = collapse_whitespace(raw_sku_code)
        if _is_serial_or_listing_value(trimmed_raw):
            return {"disposition": "refused", "reason": "serial_or_listing_id_misuse"}

        manufacturer_id, mfr_ok = _normalize_optional_qualifier(
            operation.get("manufacturer_id")
        )
        market, market_ok = _normalize_optional_qualifier(operation.get("market"))
        capacity, capacity_ok = _normalize_optional_qualifier(operation.get("capacity"))
        oem_channel, oem_ok = _normalize_optional_qualifier(
            operation.get("oem_channel")
        )
        bundle_qualifier, bundle_ok = _normalize_optional_qualifier(
            operation.get("bundle_qualifier")
        )
        if not (mfr_ok and market_ok and capacity_ok and oem_ok and bundle_ok):
            return {"disposition": "refused", "reason": "invalid_sku_shape"}

        license_state = operation.get("license_state", "unverified")
        if license_state not in VALID_LICENSE_STATES:
            return {"disposition": "refused", "reason": "invalid_sku_shape"}

        validated_evidence, ev_error = _validate_evidence(operation.get("evidence", []))
        if ev_error is not None:
            return {"disposition": "refused", "reason": ev_error}

        validated_claims, claims_ok = _validate_spec_claims(
            operation.get("spec_claims", [])
        )
        if not claims_ok:
            return {"disposition": "refused", "reason": "invalid_sku_shape"}

        normalized_code = normalize_sku_code(raw_sku_code)
        sku_id = _sku_id(
            model_id,
            normalized_code,
            market,
            capacity,
            oem_channel,
            bundle_qualifier,
        )
        if sku_id in self.skus:
            return {"disposition": "refused", "reason": "duplicate_sku"}

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "sku": {
                "sku_id": sku_id,
                "model_id": model_id,
                "manufacturer_id": manufacturer_id,
                "raw_sku_code": raw_sku_code,
                "normalized_sku_code": normalized_code,
                "market": market,
                "capacity": capacity,
                "oem_channel": oem_channel,
                "bundle_qualifier": bundle_qualifier,
                "registered_at": registered_at,
                "license_state": license_state,
                "spec_claims": validated_claims,
                "evidence": validated_evidence,
                "published": False,
                "curation": None,
            },
        }
        self.skus[sku_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": copy.deepcopy(record)}

    def publish_sku(self, operation: dict[str, Any]) -> dict[str, Any]:
        sku_id = str(operation.get("sku_id") or "")
        record = self.skus.get(sku_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_sku"}

        curated_by = operation.get("curated_by")
        curation_status = operation.get("curation_status")
        curated_at = operation.get("curated_at")
        if (
            not isinstance(curated_by, str)
            or not curated_by.strip()
            or curation_status not in VALID_CURATION_STATUSES
            or not _is_iso_utc(curated_at)
        ):
            return {"disposition": "refused", "reason": "curation_required"}

        if any(ev.get("rights") == "not_cleared" for ev in record["sku"]["evidence"]):
            return {"disposition": "refused", "reason": "unapproved_source_rights"}

        record["sku"]["published"] = True
        record["sku"]["curation"] = {
            "curated_by": curated_by.strip(),
            "curation_status": curation_status,
            "curated_at": curated_at,
        }
        return {"disposition": "accepted", "reason": "ok", "record": copy.deepcopy(record)}

    def resolve_sku(self, operation: dict[str, Any]) -> dict[str, Any]:
        raw_sku_code = operation.get("sku_code")
        if not isinstance(raw_sku_code, str) or not collapse_whitespace(raw_sku_code):
            return {"disposition": "refused", "reason": "invalid_lookup_shape"}

        collapsed = collapse_whitespace(raw_sku_code)
        normalized_code = normalize_sku_code(raw_sku_code)
        whitespace_normalized = unicodedata.normalize("NFC", raw_sku_code) != collapsed

        if _is_serial_or_listing_value(collapsed):
            return {
                "disposition": "accepted",
                "reason": "ok",
                "match": {
                    "outcome": "unknown",
                    "reason": "serial_or_listing_id_not_a_sku",
                    "raw_sku_code": raw_sku_code,
                    "normalized_sku_code": normalized_code,
                    "whitespace_normalized": whitespace_normalized,
                    "sku_id": None,
                    "model_id": None,
                    "candidates": [],
                },
            }

        filters: dict[str, str | None] = {}
        for key in ("model_id", "market", "capacity", "oem_channel", "bundle_qualifier"):
            if key in operation and operation[key] is not None:
                val, ok = _normalize_optional_qualifier(operation[key])
                if not ok:
                    return {"disposition": "refused", "reason": "invalid_lookup_shape"}
                filters[key] = val

        matches: list[dict[str, Any]] = []
        for record in self.skus.values():
            sku = record["sku"]
            if sku["normalized_sku_code"] != normalized_code:
                continue
            if not all(
                (sku[k] or "").upper() == (v or "").upper()
                for k, v in filters.items()
            ):
                continue
            matches.append(record)

        if not matches:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "match": {
                    "outcome": "unknown",
                    "reason": "no_matching_sku",
                    "raw_sku_code": raw_sku_code,
                    "normalized_sku_code": normalized_code,
                    "whitespace_normalized": whitespace_normalized,
                    "sku_id": None,
                    "model_id": None,
                    "candidates": [],
                },
            }

        if len(matches) == 1:
            matched_record = matches[0]
            sku = matched_record["sku"]
            return {
                "disposition": "accepted",
                "reason": "ok",
                "match": {
                    "outcome": "exact",
                    "reason": (
                        "exact_match_whitespace_normalized"
                        if whitespace_normalized
                        else "exact_match"
                    ),
                    "raw_sku_code": raw_sku_code,
                    "normalized_sku_code": normalized_code,
                    "whitespace_normalized": whitespace_normalized,
                    "sku_id": sku["sku_id"],
                    "model_id": sku["model_id"],
                    "candidates": [sku["sku_id"]],
                    "record": copy.deepcopy(matched_record),
                },
            }

        return {
            "disposition": "accepted",
            "reason": "ok",
            "match": {
                "outcome": "ambiguous",
                "reason": "multiple_variant_matches",
                "raw_sku_code": raw_sku_code,
                "normalized_sku_code": normalized_code,
                "whitespace_normalized": whitespace_normalized,
                "sku_id": None,
                "model_id": None,
                "candidates": sorted(m["sku"]["sku_id"] for m in matches),
            },
        }

    def list_model_skus(self, operation: dict[str, Any]) -> dict[str, Any]:
        model_id = operation.get("model_id")
        if not isinstance(model_id, str) or not model_id.strip():
            return {"disposition": "refused", "reason": "invalid_lookup_shape"}
        target_model = model_id.strip()
        records = [
            copy.deepcopy(rec)
            for rec in self.skus.values()
            if rec["sku"]["model_id"] == target_model
        ]
        records.sort(key=lambda r: r["sku"]["sku_id"])
        return {
            "disposition": "accepted",
            "reason": "ok",
            "model_id": target_model,
            "sku_ids": [r["sku"]["sku_id"] for r in records],
            "records": records,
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

        op_type = operation.get("operation", "register_sku")
        if op_type == "register_sku":
            return self.register_sku(operation)
        if op_type == "publish_sku":
            return self.publish_sku(operation)
        if op_type == "resolve_sku":
            return self.resolve_sku(operation)
        if op_type == "list_model_skus":
            return self.list_model_skus(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
