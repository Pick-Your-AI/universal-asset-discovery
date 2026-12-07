"""Reference contract implementation and validator for UAD Hardware Specifications v1 (#598).

Implements UAD-E08-WP20-T01:
- Typed specification claims with raw value, raw unit, normalized value/unit,
  explicit condition scope, source_revision, and status within ``hardware_catalog``.
- Unit normalization preserves raw values using exact ``decimal.Decimal`` math.
- Comparable conditions only: distinct conditions (e.g. base vs boost clock)
  never conflict or average; incompatible dimensions (e.g. W vs Wh) and
  ambiguous capacity standards (SI decimal vs IEC binary) fail closed.
- Contradictions under comparable conditions are flagged explicitly
  (``consensus_status: "contradictory"``, ``resolved_value: None``), never averaged.
- Unknown claims stay explicitly ``unknown`` with ``null`` values; numeric gaps
  are never filled from product family averages.
- Collection boundary (zero unit serials, device/tenant/user IDs, or live
  observations) and Decision 5A rights-cleared provenance with zero published
  source bytes.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
import json
import math
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
SPEC_SUBJECT_NAMESPACE = uuid.UUID("7a4c2e19-5b8d-4f3a-9e21-3c6b8d1f4a02")

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_SUBJECT_TYPES = frozenset({"product", "revision"})
VALID_SPEC_TYPES = frozenset(
    {"power", "energy", "frequency", "capacity", "count", "boolean", "string"}
)
VALID_CLAIM_STATUSES = frozenset({"verified", "unverified", "unknown"})
VALID_UNIT_STANDARDS = frozenset({"si_decimal", "iec_binary"})
VALID_CURATION_STATUSES = frozenset({"curated", "disputed"})

VALID_RIGHTS = frozenset({"cleared", "synthetic", "not_cleared", "unknown"})
PUBLISHABLE_RIGHTS = frozenset({"cleared", "synthetic"})
APPROVED_LICENSE_STATES = frozenset({
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
})
HOLDABLE_UNAPPROVED_LICENSE_STATES = frozenset({
    "unapproved_proprietary",
    "unknown_license",
})
REJECTED_LICENSE_STATES = frozenset({"restricted_scrape"})
ALL_LICENSE_STATES = (
    APPROVED_LICENSE_STATES | HOLDABLE_UNAPPROVED_LICENSE_STATES | REJECTED_LICENSE_STATES
)

POWER_FACTORS: dict[str, Decimal] = {
    "mW": Decimal("0.001"),
    "W": Decimal("1"),
    "kW": Decimal("1000"),
}
ENERGY_FACTORS: dict[str, Decimal] = {
    "mWh": Decimal("0.001"),
    "Wh": Decimal("1"),
    "kWh": Decimal("1000"),
}
FREQUENCY_FACTORS: dict[str, Decimal] = {
    "Hz": Decimal("1"),
    "kHz": Decimal("1000"),
    "MHz": Decimal("1000000"),
    "GHz": Decimal("1000000000"),
}
SI_CAPACITY_FACTORS: dict[str, Decimal] = {
    "B": Decimal(1),
    "KB": Decimal(10**3),
    "MB": Decimal(10**6),
    "GB": Decimal(10**9),
    "TB": Decimal(10**12),
    "PB": Decimal(10**15),
}
IEC_CAPACITY_FACTORS: dict[str, Decimal] = {
    "B": Decimal(1),
    "KiB": Decimal(1024),
    "MiB": Decimal(1024**2),
    "GiB": Decimal(1024**3),
    "TiB": Decimal(1024**4),
    "PiB": Decimal(1024**5),
}

UNIT_CANONICAL: dict[str, str | None] = {
    "power": "W",
    "energy": "Wh",
    "frequency": "Hz",
    "capacity": "byte",
    "count": "count",
    "boolean": None,
    "string": None,
}

UNIT_DIMENSION_LOOKUP: dict[str, tuple[str, str | None]] = {
    **{unit: ("power", None) for unit in POWER_FACTORS},
    **{unit: ("energy", None) for unit in ENERGY_FACTORS},
    **{unit: ("frequency", None) for unit in FREQUENCY_FACTORS},
    "B": ("capacity", None),
    **{unit: ("capacity", "si_decimal") for unit in SI_CAPACITY_FACTORS if unit != "B"},
    **{unit: ("capacity", "iec_binary") for unit in IEC_CAPACITY_FACTORS if unit != "B"},
    "count": ("count", None),
}

FORBIDDEN_KEYS = frozenset({
    "tenant_id",
    "user_id",
    "principal_id",
    "device_id",
    "device_uuid",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "installed_at",
    "host_id",
    "hostname",
    "mac_address",
    "ip_addr",
    "ip_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "email",
    "unit_id",
    "unit_uuid",
    "unit_serial",
    "physical_serial",
    "serial_number",
    "raw_payload",
    "raw_observation_payload",
    "device_observation",
    "unit_observation",
    "runtime_observation",
    "telemetry_observation",
})
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")

SOURCE_BYTE_KEYS = frozenset({
    "raw_source_bytes",
    "source_bytes",
    "raw_html",
    "raw_pdf_bytes",
    "source_payload_bytes",
})

FAMILY_AVG_TRUE_KEYS = frozenset({
    "fill_from_family_average",
    "use_family_average",
    "allow_family_average_fill",
    "infer_from_family",
})


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_iso_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"disposition": "refused", "reason": reason}
    out.update(extra)
    return out


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serials, tenant/user/device keys, or live observations."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).strip().lower()
            if lowered in FORBIDDEN_KEYS or any(
                sub in lowered for sub in FORBIDDEN_KEY_SUBSTRINGS
            ):
                found.append(str(key))
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def find_unapproved_source_bytes(payload: Any) -> list[str]:
    """Detect raw source bytes or attempts to publish source bytes."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).strip().lower()
            if lowered in SOURCE_BYTE_KEYS:
                found.append(str(key))
            if lowered in ("publish_source_bytes", "source_bytes_published") and value is True:
                found.append(str(key))
            found.extend(find_unapproved_source_bytes(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_unapproved_source_bytes(item))
    return sorted(set(found))


def has_family_average_attempt(payload: Any) -> bool:
    """Detect explicit attempts to backfill missing numeric specs from family averages."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).strip().lower()
            if lowered in FAMILY_AVG_TRUE_KEYS and value is True:
                return True
            if lowered in ("claim_origin", "derived_from", "source_type", "status"):
                if isinstance(value, str) and value.strip().lower() in (
                    "family_average",
                    "inferred_from_family",
                ):
                    return True
            if has_family_average_attempt(value):
                return True
    elif isinstance(payload, list):
        return any(has_family_average_attempt(item) for item in payload)
    return False


def _format_decimal_plain(value: Decimal) -> str:
    """Format Decimal deterministically without scientific notation or trailing zeros."""
    if value == 0:
        return "0"
    text = format(value.normalize(), "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _parse_non_negative_decimal(raw: Any) -> Decimal | None:
    """Parse int/float/str into a finite non-negative Decimal, rejecting bool/NaN/Inf."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        dec = Decimal(raw)
    elif isinstance(raw, float):
        if not math.isfinite(raw):
            return None
        dec = Decimal(str(raw))
    elif isinstance(raw, str):
        stripped = raw.strip()
        if not stripped or stripped != raw:
            return None
        try:
            dec = Decimal(stripped)
        except InvalidOperation:
            return None
        if not dec.is_finite():
            return None
    else:
        return None
    if dec < 0:
        return None
    return dec


def _validate_evidence_list(
    raw_evidence: Any,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(raw_evidence, list) or len(raw_evidence) == 0:
        return None, _refuse("missing_evidence")

    parsed: list[dict[str, Any]] = []
    for item in raw_evidence:
        if not isinstance(item, dict):
            return None, _refuse("invalid_evidence_shape")
        issuer_id = item.get("issuer_id") or item.get("source_id")
        kind = item.get("kind") or item.get("source_type")
        source = item.get("source")
        rights = item.get("rights")
        license_state = item.get("license_state")
        terms = item.get("terms")
        retrieved_at = item.get("retrieved_at") or item.get("recorded_at")

        if (
            not _is_nonempty_str(issuer_id)
            or not _is_nonempty_str(kind)
            or not _is_nonempty_str(source)
            or rights not in VALID_RIGHTS
            or license_state not in ALL_LICENSE_STATES
            or not _is_iso_utc(retrieved_at)
        ):
            if license_state in REJECTED_LICENSE_STATES:
                return None, _refuse("unapproved_license_state")
            return None, _refuse("invalid_evidence_shape")

        if license_state in REJECTED_LICENSE_STATES:
            return None, _refuse("unapproved_license_state")
        if rights == "cleared" and not _is_nonempty_str(terms):
            return None, _refuse("cleared_rights_require_terms")
        if rights in PUBLISHABLE_RIGHTS and license_state not in APPROVED_LICENSE_STATES:
            return None, _refuse("invalid_evidence_shape")
        if rights not in PUBLISHABLE_RIGHTS and license_state in APPROVED_LICENSE_STATES:
            return None, _refuse("invalid_evidence_shape")

        parsed.append({
            "issuer_id": issuer_id.strip(),
            "kind": kind.strip(),
            "source": source.strip(),
            "rights": rights,
            "license_state": license_state,
            "terms": terms.strip() if isinstance(terms, str) and terms.strip() else None,
            "retrieved_at": retrieved_at,
            "source_bytes_published": False,
        })
    return parsed, None


def _normalize_condition(raw_condition: Any) -> tuple[dict[str, Any] | None, str | None, str | None]:
    if not isinstance(raw_condition, dict) or len(raw_condition) == 0:
        return None, None, "invalid_condition"

    normalized: dict[str, Any] = {}
    for key, value in raw_condition.items():
        if not _is_nonempty_str(key):
            return None, None, "invalid_condition"
        norm_key = key.strip()
        if isinstance(value, bool):
            normalized[norm_key] = value
        elif isinstance(value, int):
            normalized[norm_key] = value
        elif isinstance(value, float):
            if not math.isfinite(value):
                return None, None, "invalid_condition"
            normalized[norm_key] = value
        elif _is_nonempty_str(value):
            normalized[norm_key] = value.strip()
        else:
            return None, None, "invalid_condition"

    condition_key = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return normalized, condition_key, None


def normalize_and_validate_claim(
    raw_claim: Any,
    default_license_state: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate a typed specification claim and normalize units while preserving raw values."""
    if not isinstance(raw_claim, dict):
        return None, _refuse("invalid_spec_claim")

    claim_id = raw_claim.get("claim_id")
    spec_name = raw_claim.get("spec_name")
    spec_type = raw_claim.get("spec_type")
    raw_value = raw_claim.get("value")
    raw_unit = raw_claim.get("unit")
    unit_standard = raw_claim.get("unit_standard")
    source_id = raw_claim.get("source_id")
    source_revision = raw_claim.get("source_revision")
    status = raw_claim.get("status", "unverified")
    license_state = raw_claim.get("license_state", default_license_state)
    recorded_at = raw_claim.get("recorded_at")

    if (
        not _is_nonempty_str(claim_id)
        or not _is_nonempty_str(spec_name)
        or spec_type not in VALID_SPEC_TYPES
        or not _is_nonempty_str(source_id)
        or not _is_nonempty_str(source_revision)
        or status not in VALID_CLAIM_STATUSES
        or not _is_iso_utc(recorded_at)
    ):
        return None, _refuse("invalid_spec_claim")

    if license_state in REJECTED_LICENSE_STATES:
        return None, _refuse("unapproved_license_state")
    if license_state not in ALL_LICENSE_STATES:
        return None, _refuse("invalid_spec_claim")

    condition, condition_key, cond_err = _normalize_condition(raw_claim.get("condition"))
    if cond_err is not None or condition is None or condition_key is None:
        return None, _refuse("invalid_condition")

    if raw_unit is not None and not _is_nonempty_str(raw_unit):
        return None, _refuse("invalid_unit")
    cleaned_unit = raw_unit.strip() if isinstance(raw_unit, str) else None

    if unit_standard is not None and unit_standard not in VALID_UNIT_STANDARDS:
        return None, _refuse("ambiguous_unit_standard")

    # Validate unit compatibility regardless of whether status is unknown or known.
    resolved_standard: str | None = None
    canonical_unit = UNIT_CANONICAL[spec_type]

    if spec_type in ("power", "energy", "frequency", "capacity"):
        if cleaned_unit is not None:
            lookup = UNIT_DIMENSION_LOOKUP.get(cleaned_unit)
            if lookup is None:
                return None, _refuse("invalid_unit")
            unit_dim, implied_std = lookup
            if unit_dim != spec_type:
                return None, _refuse("incompatible_unit_dimension")
            if spec_type == "capacity":
                if implied_std is not None and unit_standard is not None and unit_standard != implied_std:
                    return None, _refuse("ambiguous_unit_standard")
                resolved_standard = unit_standard or implied_std or "si_decimal"
            elif unit_standard is not None:
                return None, _refuse("invalid_spec_claim")
        elif status != "unknown":
            return None, _refuse("invalid_unit")
    elif spec_type == "count":
        if cleaned_unit is not None:
            lookup = UNIT_DIMENSION_LOOKUP.get(cleaned_unit)
            if lookup is None:
                return None, _refuse("invalid_unit")
            if lookup[0] != "count":
                return None, _refuse("incompatible_unit_dimension")
        if unit_standard is not None:
            return None, _refuse("invalid_spec_claim")
    else:
        if cleaned_unit is not None or unit_standard is not None:
            return None, _refuse("invalid_unit")

    # Enforce unknown vs non-unknown value rules.
    if status == "unknown":
        if raw_value is not None:
            return None, _refuse("unknown_claim_must_have_null_value")
        normalized_value: Any = None
    else:
        if raw_value is None:
            return None, _refuse("non_unknown_claim_requires_value")
        if spec_type == "power":
            dec = _parse_non_negative_decimal(raw_value)
            if dec is None:
                return None, _refuse("invalid_spec_value")
            normalized_value = _format_decimal_plain(dec * POWER_FACTORS[cleaned_unit])  # type: ignore[index]
        elif spec_type == "energy":
            dec = _parse_non_negative_decimal(raw_value)
            if dec is None:
                return None, _refuse("invalid_spec_value")
            normalized_value = _format_decimal_plain(dec * ENERGY_FACTORS[cleaned_unit])  # type: ignore[index]
        elif spec_type == "frequency":
            dec = _parse_non_negative_decimal(raw_value)
            if dec is None:
                return None, _refuse("invalid_spec_value")
            normalized_value = _format_decimal_plain(dec * FREQUENCY_FACTORS[cleaned_unit])  # type: ignore[index]
        elif spec_type == "capacity":
            dec = _parse_non_negative_decimal(raw_value)
            if dec is None:
                return None, _refuse("invalid_spec_value")
            factors = SI_CAPACITY_FACTORS if resolved_standard == "si_decimal" else IEC_CAPACITY_FACTORS
            normalized_value = _format_decimal_plain(dec * factors[cleaned_unit])  # type: ignore[index]
        elif spec_type == "count":
            if isinstance(raw_value, bool) or not isinstance(raw_value, int) or raw_value < 0:
                return None, _refuse("invalid_spec_value")
            normalized_value = raw_value
            if cleaned_unit is None:
                cleaned_unit = "count"
        elif spec_type == "boolean":
            if not isinstance(raw_value, bool):
                return None, _refuse("invalid_spec_value")
            normalized_value = raw_value
        else:  # string
            if not _is_nonempty_str(raw_value):
                return None, _refuse("invalid_spec_value")
            normalized_value = raw_value.strip()

    return {
        "claim_id": claim_id.strip(),
        "spec_name": spec_name.strip(),
        "spec_type": spec_type,
        "raw_value": raw_value,
        "raw_unit": cleaned_unit,
        "normalized_value": normalized_value,
        "normalized_unit": canonical_unit,
        "unit_standard": resolved_standard,
        "condition": condition,
        "condition_key": condition_key,
        "source_id": source_id.strip(),
        "source_revision": source_revision.strip(),
        "status": status,
        "license_state": license_state,
        "recorded_at": recorded_at,
    }, None


def compute_spec_resolutions(
    spec_claims: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    """Group claims by comparable (spec_name, spec_type, condition_key) and flag contradictions."""
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for claim in spec_claims:
        key = (claim["spec_name"], claim["spec_type"], claim["condition_key"])
        grouped.setdefault(key, []).append(claim)

    resolutions: list[dict[str, Any]] = []
    has_contradiction = False

    for (spec_name, spec_type, condition_key), claims in sorted(grouped.items()):
        condition = copy.deepcopy(claims[0]["condition"])
        canonical_unit = UNIT_CANONICAL[spec_type]
        claim_ids = [c["claim_id"] for c in claims]
        source_ids = sorted({c["source_id"] for c in claims})
        non_null = [c for c in claims if c["status"] != "unknown"]

        if not non_null:
            resolutions.append({
                "spec_name": spec_name,
                "spec_type": spec_type,
                "condition": condition,
                "condition_key": condition_key,
                "consensus_status": "unknown",
                "resolved_value": None,
                "resolved_unit": canonical_unit,
                "contradiction_flagged": False,
                "family_average_used": False,
                "claim_count": len(claims),
                "claim_ids": claim_ids,
                "source_ids": source_ids,
                "conflicting_values": [],
            })
            continue

        buckets: dict[tuple[str, str | None, str | None], list[dict[str, Any]]] = {}
        for item in non_null:
            val_token = json.dumps(item["normalized_value"])
            bkey = (val_token, item["normalized_unit"], item["unit_standard"])
            buckets.setdefault(bkey, []).append(item)

        # If all non-null entries share identical normalized_value and normalized_unit,
        # they agree (even if capacity standard was B vs B). If normalized_value differs
        # (e.g. 1 TB = 1000000000000 byte vs 1 TiB = 1099511627776 byte), flag contradiction.
        distinct_val_units = {
            (json.dumps(item["normalized_value"]), item["normalized_unit"])
            for item in non_null
        }
        if len(distinct_val_units) > 1:
            has_contradiction = True
            conflicting_values: list[dict[str, Any]] = []
            for _, items in buckets.items():
                first = items[0]
                conflicting_values.append({
                    "normalized_value": first["normalized_value"],
                    "normalized_unit": first["normalized_unit"],
                    "unit_standard": first["unit_standard"],
                    "raw_entries": [
                        {
                            "claim_id": entry["claim_id"],
                            "source_id": entry["source_id"],
                            "source_revision": entry["source_revision"],
                            "raw_value": entry["raw_value"],
                            "raw_unit": entry["raw_unit"],
                            "status": entry["status"],
                        }
                        for entry in items
                    ],
                })
            resolutions.append({
                "spec_name": spec_name,
                "spec_type": spec_type,
                "condition": condition,
                "condition_key": condition_key,
                "consensus_status": "contradictory",
                "resolved_value": None,
                "resolved_unit": canonical_unit,
                "contradiction_flagged": True,
                "family_average_used": False,
                "claim_count": len(claims),
                "claim_ids": claim_ids,
                "source_ids": source_ids,
                "conflicting_values": conflicting_values,
            })
            continue

        sole = non_null[0]
        all_verified = all(c["status"] == "verified" for c in non_null)
        resolutions.append({
            "spec_name": spec_name,
            "spec_type": spec_type,
            "condition": condition,
            "condition_key": condition_key,
            "consensus_status": "verified" if all_verified else "unverified",
            "resolved_value": sole["normalized_value"],
            "resolved_unit": canonical_unit,
            "contradiction_flagged": False,
            "family_average_used": False,
            "claim_count": len(claims),
            "claim_ids": claim_ids,
            "source_ids": source_ids,
            "conflicting_values": [],
        })

    return resolutions, has_contradiction


def _subject_uuid(subject_type: str, subject_id: str) -> str:
    return str(uuid.uuid5(SPEC_SUBJECT_NAMESPACE, f"{subject_type}:{subject_id}"))


@dataclass
class HardwareSpecificationStore:
    """In-memory reference contract store for typed hardware specification claims."""

    subjects: dict[str, dict[str, Any]] = field(default_factory=dict)

    def _preflight(self, operation: dict[str, Any], *, require_collection: bool) -> dict[str, Any] | None:
        if not isinstance(operation, dict):
            return _refuse("invalid_operation")

        target_collection = operation.get("target_collection")
        if require_collection:
            if target_collection != COLLECTION:
                return _refuse("forbidden_target_collection")
        elif target_collection is not None and target_collection != COLLECTION:
            return _refuse("forbidden_target_collection")

        source_bytes = find_unapproved_source_bytes(operation)
        if source_bytes:
            return _refuse("unapproved_source_bytes_refused", forbidden_fields=source_bytes)

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse("forbidden_unit_or_tenant_identifier", forbidden_fields=forbidden)

        if has_family_average_attempt(operation):
            return _refuse("family_average_fill_forbidden")

        return None

    def register_subject(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._preflight(operation, require_collection=True)
        if err is not None:
            return err

        subject_id = operation.get("subject_id")
        subject_type = operation.get("subject_type")
        manufacturer_id = operation.get("manufacturer_id")
        model_slug = operation.get("model_slug")
        product_family_id = operation.get("product_family_id")
        revision_id = operation.get("revision_id")
        registered_at = operation.get("registered_at")
        license_state = operation.get("license_state")

        if (
            not _is_nonempty_str(subject_id)
            or subject_type not in VALID_SUBJECT_TYPES
            or not _is_nonempty_str(manufacturer_id)
            or not _is_nonempty_str(model_slug)
            or not _is_iso_utc(registered_at)
            or license_state not in ALL_LICENSE_STATES
        ):
            if license_state in REJECTED_LICENSE_STATES:
                return _refuse("unapproved_license_state")
            return _refuse("invalid_subject_shape")

        if license_state in REJECTED_LICENSE_STATES:
            return _refuse("unapproved_license_state")

        if product_family_id is not None and not _is_nonempty_str(product_family_id):
            return _refuse("invalid_subject_shape")
        if subject_type == "revision" and not _is_nonempty_str(revision_id):
            return _refuse("invalid_subject_shape")
        if subject_type == "product" and revision_id is not None and not _is_nonempty_str(revision_id):
            return _refuse("invalid_subject_shape")

        clean_subject_id = subject_id.strip()
        if clean_subject_id in self.subjects:
            return _refuse("duplicate_subject")

        evidence, ev_err = _validate_evidence_list(operation.get("evidence"))
        if ev_err is not None or evidence is None:
            return ev_err  # type: ignore[return-value]

        raw_claims = operation.get("spec_claims", [])
        if not isinstance(raw_claims, list):
            return _refuse("invalid_spec_claim")

        parsed_claims: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()
        for raw_claim in raw_claims:
            parsed, claim_err = normalize_and_validate_claim(raw_claim, license_state)
            if claim_err is not None or parsed is None:
                return claim_err  # type: ignore[return-value]
            ckey = (parsed["source_id"], parsed["claim_id"])
            if ckey in seen_keys:
                return _refuse("duplicate_claim")
            seen_keys.add(ckey)
            parsed_claims.append(parsed)

        resolutions, has_contradiction = compute_spec_resolutions(parsed_claims)
        all_ev_cleared = all(
            ev["rights"] in PUBLISHABLE_RIGHTS and ev["license_state"] in APPROVED_LICENSE_STATES
            for ev in evidence
        )
        rights_cleared = (
            license_state in APPROVED_LICENSE_STATES
            and all_ev_cleared
            and all(c["license_state"] in APPROVED_LICENSE_STATES for c in parsed_claims)
        )

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "subject": {
                "subject_id": clean_subject_id,
                "subject_uuid": _subject_uuid(subject_type, clean_subject_id),
                "subject_type": subject_type,
                "manufacturer_id": manufacturer_id.strip(),
                "model_slug": model_slug.strip(),
                "product_family_id": (
                    product_family_id.strip() if isinstance(product_family_id, str) else None
                ),
                "revision_id": revision_id.strip() if isinstance(revision_id, str) else None,
                "registered_at": registered_at,
                "license_state": license_state,
                "rights_cleared": rights_cleared,
                "source_bytes_published": False,
                "published": False,
                "curation": None,
                "evidence": evidence,
                "spec_claims": parsed_claims,
                "spec_resolutions": resolutions,
                "has_contradictory_specs": has_contradiction,
            },
        }
        self.subjects[clean_subject_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": copy.deepcopy(record),
        }

    def record_spec_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._preflight(operation, require_collection=True)
        if err is not None:
            return err

        subject_id = operation.get("subject_id")
        if not _is_nonempty_str(subject_id):
            return _refuse("unknown_subject")
        clean_subject_id = subject_id.strip()
        record = self.subjects.get(clean_subject_id)
        if record is None:
            return _refuse("unknown_subject")

        subject = record["subject"]
        raw_claim = operation.get("claim")
        if raw_claim is None:
            return _refuse("invalid_spec_claim")

        extra_evidence: list[dict[str, Any]] = []
        if "evidence" in operation:
            parsed_ev, ev_err = _validate_evidence_list(operation.get("evidence"))
            if ev_err is not None or parsed_ev is None:
                return ev_err  # type: ignore[return-value]
            extra_evidence = parsed_ev

        parsed_claim, claim_err = normalize_and_validate_claim(
            raw_claim, subject["license_state"]
        )
        if claim_err is not None or parsed_claim is None:
            return claim_err  # type: ignore[return-value]

        # In-place source correction when (source_id, claim_id) matches; parallel claims survive.
        claims = subject["spec_claims"]
        replaced = False
        for idx, existing in enumerate(claims):
            if (existing["source_id"], existing["claim_id"]) == (
                parsed_claim["source_id"],
                parsed_claim["claim_id"],
            ):
                claims[idx] = parsed_claim
                replaced = True
                break
        if not replaced:
            claims.append(parsed_claim)

        if extra_evidence:
            subject["evidence"].extend(extra_evidence)

        resolutions, has_contradiction = compute_spec_resolutions(claims)
        subject["spec_resolutions"] = resolutions
        subject["has_contradictory_specs"] = has_contradiction
        subject["rights_cleared"] = (
            subject["license_state"] in APPROVED_LICENSE_STATES
            and all(
                ev["rights"] in PUBLISHABLE_RIGHTS
                and ev["license_state"] in APPROVED_LICENSE_STATES
                for ev in subject["evidence"]
            )
            and all(c["license_state"] in APPROVED_LICENSE_STATES for c in claims)
        )

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "claim": copy.deepcopy(parsed_claim),
            "record": copy.deepcopy(record),
        }

    def resolve_specifications(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._preflight(operation, require_collection=False)
        if err is not None:
            return err

        subject_id = operation.get("subject_id")
        if not _is_nonempty_str(subject_id):
            return _refuse("unknown_subject")
        record = self.subjects.get(subject_id.strip())
        if record is None:
            return _refuse("unknown_subject")

        spec_name = operation.get("spec_name")
        if spec_name is not None and not _is_nonempty_str(spec_name):
            return _refuse("invalid_spec_claim")

        filter_cond_key: str | None = None
        if "condition" in operation and operation["condition"] is not None:
            _, filter_cond_key, cond_err = _normalize_condition(operation["condition"])
            if cond_err is not None:
                return _refuse("invalid_condition")

        subject = record["subject"]
        # Never interpolate or borrow values from sibling subjects in product_family_id.
        resolutions = [
            copy.deepcopy(res)
            for res in subject["spec_resolutions"]
            if (spec_name is None or res["spec_name"] == spec_name.strip())
            and (filter_cond_key is None or res["condition_key"] == filter_cond_key)
        ]

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "resolution": {
                "subject_id": subject["subject_id"],
                "product_family_id": subject["product_family_id"],
                "family_average_used": False,
                "resolutions": resolutions,
                "has_contradictory_specs": subject["has_contradictory_specs"],
            },
            "record": copy.deepcopy(record),
        }

    def compare_spec_claims(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._preflight(operation, require_collection=False)
        if err is not None:
            return err

        subject_id = operation.get("subject_id")
        claim_id_a = operation.get("claim_id_a")
        claim_id_b = operation.get("claim_id_b")
        if (
            not _is_nonempty_str(subject_id)
            or not _is_nonempty_str(claim_id_a)
            or not _is_nonempty_str(claim_id_b)
        ):
            return _refuse("unknown_claim")

        record = self.subjects.get(subject_id.strip())
        if record is None:
            return _refuse("unknown_subject")

        by_id = {c["claim_id"]: c for c in record["subject"]["spec_claims"]}
        claim_a = by_id.get(claim_id_a.strip())
        claim_b = by_id.get(claim_id_b.strip())
        if claim_a is None or claim_b is None:
            return _refuse("unknown_claim")

        if claim_a["spec_type"] != claim_b["spec_type"]:
            return _refuse("incompatible_unit_dimension")
        if claim_a["spec_name"] != claim_b["spec_name"]:
            return _refuse("non_comparable_spec_name")
        if claim_a["condition_key"] != claim_b["condition_key"]:
            return _refuse("non_comparable_conditions")

        if claim_a["status"] == "unknown" or claim_b["status"] == "unknown":
            outcome = "unknown"
            comparable = True
        elif (
            json.dumps(claim_a["normalized_value"]) == json.dumps(claim_b["normalized_value"])
            and claim_a["normalized_unit"] == claim_b["normalized_unit"]
        ):
            outcome = "equivalent"
            comparable = True
        else:
            outcome = "contradictory"
            comparable = True

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "comparison": {
                "subject_id": record["subject"]["subject_id"],
                "spec_name": claim_a["spec_name"],
                "spec_type": claim_a["spec_type"],
                "condition_key": claim_a["condition_key"],
                "comparable": comparable,
                "outcome": outcome,
                "averaged": False,
                "claim_a": copy.deepcopy(claim_a),
                "claim_b": copy.deepcopy(claim_b),
            },
        }

    def publish_subject(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._preflight(operation, require_collection=True)
        if err is not None:
            return err

        subject_id = operation.get("subject_id")
        if not _is_nonempty_str(subject_id):
            return _refuse("unknown_subject")
        record = self.subjects.get(subject_id.strip())
        if record is None:
            return _refuse("unknown_subject")

        curated_by = operation.get("curated_by")
        curation_status = operation.get("curation_status")
        curated_at = operation.get("curated_at")
        if (
            not _is_nonempty_str(curated_by)
            or curation_status not in VALID_CURATION_STATUSES
            or not _is_iso_utc(curated_at)
        ):
            return _refuse("curation_required")

        subject = record["subject"]
        if not subject["rights_cleared"]:
            return _refuse("unapproved_license_state")

        if subject["has_contradictory_specs"] and curation_status == "curated":
            return _refuse("contradictory_spec_conflict")

        subject["published"] = True
        subject["curation"] = {
            "curated_by": curated_by.strip(),
            "curation_status": curation_status,
            "curated_at": curated_at,
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": copy.deepcopy(record),
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return _refuse("invalid_operation")
        op_name = operation.get("operation")
        if op_name == "register_subject":
            return self.register_subject(operation)
        if op_name == "record_spec_claim":
            return self.record_spec_claim(operation)
        if op_name == "resolve_specifications":
            return self.resolve_specifications(operation)
        if op_name == "compare_spec_claims":
            return self.compare_spec_claims(operation)
        if op_name == "publish_subject":
            return self.publish_subject(operation)
        return _refuse("unknown_operation")
