"""Hardware catalog verification contract (UAD-E08-WP26-T01, #604).

Builds and publishes a deterministic claim checklist with reviewed sources, exact
``Decimal`` unit checks, explicit redistribution decisions, product and revision
levels, and explicit unresolved fields. Standard library only; Python 3.12+.

Core invariants:

1. ``hardware_catalog`` stores products, revisions, specifications, and
   provenance — never individual unit serials, user/device observations, or
   tenant keys.
2. Each verified field carries exactly one eligible stable ``evidence_locator``
   backed by an available, digest-verified, reviewed source with cleared or
   synthetic redistribution rights.
3. Disputed claims, source digest changes, unavailable sources, unapproved
   licenses, failed unit checks, unproven specs, and unsupported revision
   assertions remain explicit in ``unresolved_fields`` and block clean
   publication.
4. Unapproved source bytes are refused at any depth and
   ``source_bytes_published`` is always ``False``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlparse

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
ALGORITHM_REVISION = "1.0.0"

HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")
SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
ID_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

CLAIM_ORIGINS = frozenset({"submitted", "observed", "inferred"})
EVIDENCE_ORIGINS = frozenset({"submitted", "observed"})
CLAIM_LEVELS = frozenset({"product", "revision"})
REVISION_SCOPES = frozenset({"board", "stepping", "silicon"})
VALID_SCOPES = frozenset({
    "product",
    "board",
    "stepping",
    "silicon",
    "specification",
    "identifier",
    "license",
})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_LICENSE_STATES = frozenset({
    "cleared",
    "synthetic",
    "unverified",
    "unknown",
    "restricted",
    "unapproved_proprietary",
})
PUBLISHABLE_LICENSE_STATES = frozenset({"cleared", "synthetic"})
VALID_REDISTRIBUTION_STATUSES = frozenset({
    "approved",
    "synthetic_only",
    "restricted",
    "unapproved",
    "unknown",
})
PUBLISHABLE_REDISTRIBUTION_STATUSES = frozenset({"approved", "synthetic_only"})
VALID_AVAILABILITY = frozenset({"available", "unavailable"})
SPEC_TYPES = frozenset({
    "power",
    "energy",
    "frequency",
    "capacity",
    "count",
    "boolean",
    "string",
})

UNIT_SCALE_TABLES: dict[str, tuple[str, dict[str, Decimal]]] = {
    "power": (
        "W",
        {
            "mW": Decimal("0.001"),
            "W": Decimal("1"),
            "kW": Decimal("1000"),
        },
    ),
    "energy": (
        "Wh",
        {
            "mWh": Decimal("0.001"),
            "Wh": Decimal("1"),
            "kWh": Decimal("1000"),
        },
    ),
    "frequency": (
        "Hz",
        {
            "Hz": Decimal("1"),
            "kHz": Decimal("1000"),
            "MHz": Decimal("1000000"),
            "GHz": Decimal("1000000000"),
        },
    ),
}

CAPACITY_TABLES: dict[str, dict[str, Decimal]] = {
    "si_decimal": {
        "B": Decimal("1"),
        "KB": Decimal("1000"),
        "MB": Decimal("1000000"),
        "GB": Decimal("1000000000"),
        "TB": Decimal("1000000000000"),
        "PB": Decimal("1000000000000000"),
    },
    "iec_binary": {
        "B": Decimal("1"),
        "KiB": Decimal("1024"),
        "MiB": Decimal("1048576"),
        "GiB": Decimal("1073741824"),
        "TiB": Decimal("1099511627776"),
        "PiB": Decimal("1125899906842624"),
    },
}

SMBIOS_PLACEHOLDERS = frozenset({
    "to be filled by o.e.m.",
    "not specified",
    "default string",
    "system product name",
    "system manufacturer",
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

VOLATILE_LOCATOR_QUERY_TOKENS = (
    "token=",
    "session=",
    "sig=",
    "signature=",
    "expires=",
    "x-amz-signature=",
    "auth=",
)
PLACEHOLDER_LOCATOR_TOKENS = ("placeholder", "tbd", "todo", "unknown")

BLOCKER_PRIORITY = (
    "unapproved_license",
    "source_digest_changed",
    "source_unavailable",
    "unsupported_revision_assertion",
    "disputed_claims",
    "unit_check_failed",
    "unproven_spec",
    "missing_evidence_locator",
    "smbios_placeholder",
    "no_verified_fields",
)


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _canonical_digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _normalize_sha256(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    m = SHA256_RE.fullmatch(raw.strip())
    if not m:
        return None
    return f"sha256:{m.group(1).lower()}"


def _format_decimal(value: Decimal) -> str:
    normalized = value.normalize()
    text = format(normalized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text == "-0" else text


def _is_pci_context(obj: dict[str, Any], parent_key: str) -> bool:
    if obj.get("type") == "pci" or "pci" in parent_key.lower():
        dev = obj.get("device_id")
        if isinstance(dev, str) and HEX4_RE.fullmatch(dev.strip()):
            return True
    return False


def find_forbidden_keys(
    payload: Any,
    path: str = "",
    *,
    parent_key: str = "",
) -> list[str]:
    """Return sorted dotted paths of any unit, device, tenant, or observation keys."""
    hits: list[str] = []
    if isinstance(payload, dict):
        pci_ok = _is_pci_context(payload, parent_key)
        for key, value in payload.items():
            key_str = str(key)
            key_lower = key_str.lower()
            child_path = f"{path}.{key_str}" if path else key_str
            if key_lower == "device_id" and pci_ok:
                continue
            if key_lower in FORBIDDEN_KEYS or any(
                sub in key_lower for sub in FORBIDDEN_KEY_SUBSTRINGS
            ):
                hits.append(child_path)
            else:
                hits.extend(find_forbidden_keys(value, child_path, parent_key=key_str))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hits.extend(find_forbidden_keys(item, f"{path}[{idx}]", parent_key=parent_key))
    return sorted(set(hits))


def find_source_byte_keys(payload: Any, path: str = "") -> list[str]:
    """Return sorted dotted paths of forbidden raw source byte fields."""
    hits: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            key_lower = key_str.lower()
            child_path = f"{path}.{key_str}" if path else key_str
            if key_lower in SOURCE_BYTE_KEYS:
                if key_lower == "publish_source_bytes" and value is False:
                    continue
                hits.append(child_path)
            else:
                hits.extend(find_source_byte_keys(value, child_path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hits.extend(find_source_byte_keys(item, f"{path}[{idx}]"))
    return sorted(set(hits))


def _contains_smbios_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        norm = unicodedata.normalize("NFKC", value).strip().lower()
        return norm in SMBIOS_PLACEHOLDERS
    if isinstance(value, dict):
        return any(_contains_smbios_placeholder(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_smbios_placeholder(v) for v in value)
    return False


def _is_stable_evidence_locator(locator: Any) -> tuple[bool, str | None]:
    """Validate that an evidence locator is a stable non-volatile URI/URN."""
    if not _is_nonempty_str(locator):
        return False, "missing_evidence_locator"
    text = locator.strip()
    if any(ch.isspace() for ch in text):
        return False, "missing_evidence_locator"
    lower = text.lower()
    if any(tok in lower for tok in VOLATILE_LOCATOR_QUERY_TOKENS):
        return False, "missing_evidence_locator"
    if any(tok in lower for tok in PLACEHOLDER_LOCATOR_TOKENS):
        return False, "missing_evidence_locator"
    parsed = urlparse(text)
    if parsed.scheme in {"https", "catalog"}:
        if not parsed.netloc or (not parsed.path and not parsed.fragment):
            return False, "missing_evidence_locator"
        return True, None
    if parsed.scheme == "urn" and len(parsed.path.strip()) >= 3:
        return True, None
    return False, "missing_evidence_locator"


def _condition_key(condition: Any) -> tuple[dict[str, Any], str] | None:
    if condition is None:
        return {}, "{}"
    if isinstance(condition, dict):
        clean = {str(k): copy.deepcopy(v) for k, v in condition.items()}
        return clean, _canonical_json(clean)
    return None


def _parse_decimal(raw: Any) -> Decimal | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, Decimal)):
        return Decimal(raw)
    if isinstance(raw, float):
        return Decimal(str(raw))
    if isinstance(raw, str) and raw.strip():
        try:
            val = Decimal(raw.strip())
        except InvalidOperation:
            return None
        if not val.is_finite():
            return None
        return val
    return None


def normalize_unit_claim(
    *,
    spec_type: str | None,
    value: Any,
    unit: str | None,
    unit_standard: str | None,
    verification_state: str,
) -> dict[str, Any]:
    """Validate and normalize a hardware specification unit claim using exact Decimal math."""
    if verification_state == "unknown":
        if value is not None:
            return {
                "status": "failed",
                "reason": "unknown_claim_must_have_null_value",
                "spec_type": spec_type,
                "raw_value": copy.deepcopy(value),
                "raw_unit": unit,
                "normalized_value": None,
                "normalized_unit": None,
                "unit_standard": unit_standard,
            }
        return {
            "status": "not_applicable",
            "reason": "unknown_value",
            "spec_type": spec_type,
            "raw_value": None,
            "raw_unit": unit,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": unit_standard,
        }

    if spec_type is None and unit is None:
        return {
            "status": "not_applicable",
            "reason": "non_dimensional_claim",
            "spec_type": None,
            "raw_value": copy.deepcopy(value),
            "raw_unit": None,
            "normalized_value": copy.deepcopy(value),
            "normalized_unit": None,
            "unit_standard": None,
        }

    if spec_type not in SPEC_TYPES:
        return {
            "status": "failed",
            "reason": "invalid_unit",
            "spec_type": spec_type,
            "raw_value": copy.deepcopy(value),
            "raw_unit": unit,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": unit_standard,
        }

    if spec_type in {"count", "boolean", "string"}:
        return _normalize_non_scaled_spec(spec_type, value, unit, unit_standard)

    if not _is_nonempty_str(unit):
        return {
            "status": "failed",
            "reason": "invalid_unit",
            "spec_type": spec_type,
            "raw_value": copy.deepcopy(value),
            "raw_unit": unit,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": unit_standard,
        }
    unit_clean = unit.strip()
    num = _parse_decimal(value)
    if num is None or num < 0:
        return {
            "status": "failed",
            "reason": "invalid_spec_value",
            "spec_type": spec_type,
            "raw_value": copy.deepcopy(value),
            "raw_unit": unit_clean,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": unit_standard,
        }

    if spec_type == "capacity":
        return _normalize_capacity(num, value, unit_clean, unit_standard)

    norm_unit, table = UNIT_SCALE_TABLES[spec_type]
    if unit_clean in table:
        scaled = num * table[unit_clean]
        return {
            "status": "passed",
            "reason": "ok",
            "spec_type": spec_type,
            "raw_value": copy.deepcopy(value),
            "raw_unit": unit_clean,
            "normalized_value": _format_decimal(scaled),
            "normalized_unit": norm_unit,
            "unit_standard": unit_standard or "si",
        }

    other_units = {
        u
        for other_type, (_, other_tbl) in UNIT_SCALE_TABLES.items()
        if other_type != spec_type
        for u in other_tbl
    } | set(CAPACITY_TABLES["si_decimal"]) | set(CAPACITY_TABLES["iec_binary"])
    reason = "incompatible_unit_dimension" if unit_clean in other_units else "invalid_unit"
    return {
        "status": "failed",
        "reason": reason,
        "spec_type": spec_type,
        "raw_value": copy.deepcopy(value),
        "raw_unit": unit_clean,
        "normalized_value": None,
        "normalized_unit": None,
        "unit_standard": unit_standard,
    }


def _normalize_non_scaled_spec(
    spec_type: str,
    value: Any,
    unit: str | None,
    unit_standard: str | None,
) -> dict[str, Any]:
    if unit is not None:
        return {
            "status": "failed",
            "reason": "incompatible_unit_dimension",
            "spec_type": spec_type,
            "raw_value": copy.deepcopy(value),
            "raw_unit": unit,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": unit_standard,
        }
    valid = (
        (spec_type == "boolean" and isinstance(value, bool))
        or (spec_type == "count" and isinstance(value, int) and not isinstance(value, bool) and value >= 0)
        or (spec_type == "string" and _is_nonempty_str(value))
    )
    if not valid:
        return {
            "status": "failed",
            "reason": "invalid_spec_value",
            "spec_type": spec_type,
            "raw_value": copy.deepcopy(value),
            "raw_unit": None,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": None,
        }
    return {
        "status": "passed",
        "reason": "ok",
        "spec_type": spec_type,
        "raw_value": copy.deepcopy(value),
        "raw_unit": None,
        "normalized_value": value.strip() if isinstance(value, str) else value,
        "normalized_unit": None,
        "unit_standard": None,
    }


def _normalize_capacity(
    num: Decimal,
    raw_value: Any,
    unit_clean: str,
    unit_standard: str | None,
) -> dict[str, Any]:
    si_tbl = CAPACITY_TABLES["si_decimal"]
    iec_tbl = CAPACITY_TABLES["iec_binary"]
    if unit_standard is not None and unit_standard not in CAPACITY_TABLES:
        return {
            "status": "failed",
            "reason": "ambiguous_unit_standard",
            "spec_type": "capacity",
            "raw_value": copy.deepcopy(raw_value),
            "raw_unit": unit_clean,
            "normalized_value": None,
            "normalized_unit": None,
            "unit_standard": unit_standard,
        }
    if unit_clean in si_tbl and unit_clean in iec_tbl:
        std = unit_standard or "si_decimal"
        return {
            "status": "passed",
            "reason": "ok",
            "spec_type": "capacity",
            "raw_value": copy.deepcopy(raw_value),
            "raw_unit": unit_clean,
            "normalized_value": _format_decimal(num),
            "normalized_unit": "byte",
            "unit_standard": std,
        }
    if unit_clean in si_tbl:
        if unit_standard == "iec_binary":
            return {
                "status": "failed",
                "reason": "ambiguous_unit_standard",
                "spec_type": "capacity",
                "raw_value": copy.deepcopy(raw_value),
                "raw_unit": unit_clean,
                "normalized_value": None,
                "normalized_unit": None,
                "unit_standard": unit_standard,
            }
        return {
            "status": "passed",
            "reason": "ok",
            "spec_type": "capacity",
            "raw_value": copy.deepcopy(raw_value),
            "raw_unit": unit_clean,
            "normalized_value": _format_decimal(num * si_tbl[unit_clean]),
            "normalized_unit": "byte",
            "unit_standard": "si_decimal",
        }
    if unit_clean in iec_tbl:
        if unit_standard == "si_decimal":
            return {
                "status": "failed",
                "reason": "ambiguous_unit_standard",
                "spec_type": "capacity",
                "raw_value": copy.deepcopy(raw_value),
                "raw_unit": unit_clean,
                "normalized_value": None,
                "normalized_unit": None,
                "unit_standard": unit_standard,
            }
        return {
            "status": "passed",
            "reason": "ok",
            "spec_type": "capacity",
            "raw_value": copy.deepcopy(raw_value),
            "raw_unit": unit_clean,
            "normalized_value": _format_decimal(num * iec_tbl[unit_clean]),
            "normalized_unit": "byte",
            "unit_standard": "iec_binary",
        }
    other_units = {
        u for _, tbl in UNIT_SCALE_TABLES.values() for u in tbl
    }
    reason = "incompatible_unit_dimension" if unit_clean in other_units else "invalid_unit"
    return {
        "status": "failed",
        "reason": reason,
        "spec_type": "capacity",
        "raw_value": copy.deepcopy(raw_value),
        "raw_unit": unit_clean,
        "normalized_value": None,
        "normalized_unit": None,
        "unit_standard": unit_standard,
    }


def _evaluate_source_eligibility(source: dict[str, Any]) -> tuple[bool, list[str]]:
    """Determine whether a reviewed source is currently eligible for verified claims."""
    reasons: list[str] = []
    if source["availability"] != "available":
        reasons.append("source_unavailable")
    if source["observed_digest"] != source["expected_digest"]:
        reasons.append("source_digest_changed")
    ok_loc, loc_reason = _is_stable_evidence_locator(source["evidence_locator"])
    if not ok_loc and loc_reason:
        reasons.append(loc_reason)
    if source["license_state"] not in PUBLISHABLE_LICENSE_STATES:
        reasons.append("unapproved_license")
    elif source["license_state"] == "cleared" and not _is_nonempty_str(source.get("terms")):
        reasons.append("unapproved_license")
    if source["redistribution_status"] not in PUBLISHABLE_REDISTRIBUTION_STATUSES:
        reasons.append("unapproved_license")
    elif (
        source["redistribution_status"] == "approved"
        and source["license_state"] == "cleared"
        and not _is_nonempty_str(source.get("terms"))
    ):
        reasons.append("unapproved_license")
    return len(reasons) == 0, sorted(set(reasons))


def _validate_source_payload(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_source_shape"
    source_id = raw.get("source_id")
    pinned_ref = raw.get("pinned_ref")
    reviewed_by = raw.get("reviewed_by")
    retrieved_at = raw.get("retrieved_at")
    reviewed_at = raw.get("reviewed_at")
    if (
        not _is_nonempty_str(source_id)
        or not _is_nonempty_str(pinned_ref)
        or not _is_nonempty_str(reviewed_by)
        or not _is_iso_utc(retrieved_at)
        or not _is_iso_utc(reviewed_at)
    ):
        return None, "invalid_source_shape"

    expected_digest = _normalize_sha256(raw.get("expected_digest"))
    if expected_digest is None:
        return None, "invalid_source_digest"
    observed_raw = raw.get("observed_digest", expected_digest)
    observed_digest = _normalize_sha256(observed_raw)
    if observed_digest is None:
        return None, "invalid_source_digest"

    availability = raw.get("availability", "available")
    if availability not in VALID_AVAILABILITY:
        return None, "invalid_source_shape"

    license_state = raw.get("license_state")
    if license_state not in VALID_LICENSE_STATES:
        return None, "invalid_license_state"
    redistribution_status = raw.get("redistribution_status")
    if redistribution_status not in VALID_REDISTRIBUTION_STATUSES:
        return None, "invalid_redistribution_status"

    locator = raw.get("evidence_locator")
    if not isinstance(locator, str):
        return None, "invalid_source_shape"

    terms = raw.get("terms")
    if terms is not None and not isinstance(terms, str):
        return None, "invalid_source_shape"

    source: dict[str, Any] = {
        "source_id": source_id.strip(),
        "evidence_locator": locator.strip(),
        "pinned_ref": pinned_ref.strip(),
        "expected_digest": expected_digest,
        "observed_digest": observed_digest,
        "digest_matches": observed_digest == expected_digest,
        "availability": availability,
        "unavailable_reason": (
            raw.get("unavailable_reason").strip()
            if _is_nonempty_str(raw.get("unavailable_reason"))
            else None
        ),
        "retrieved_at": retrieved_at,
        "reviewed_by": reviewed_by.strip(),
        "reviewed_at": reviewed_at,
        "license_state": license_state,
        "redistribution_status": redistribution_status,
        "spdx_license": (
            raw.get("spdx_license").strip()
            if _is_nonempty_str(raw.get("spdx_license"))
            else None
        ),
        "terms": terms.strip() if isinstance(terms, str) and terms.strip() else None,
        "ingestion_stage_id": (
            raw.get("ingestion_stage_id").strip()
            if _is_nonempty_str(raw.get("ingestion_stage_id"))
            else None
        ),
        "snapshot_id": (
            raw.get("snapshot_id").strip()
            if _is_nonempty_str(raw.get("snapshot_id"))
            else None
        ),
    }
    eligible, reasons = _evaluate_source_eligibility(source)
    source["eligible"] = eligible
    source["ineligibility_reasons"] = reasons
    return source, None


def _validate_subject_payload(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_subject_shape"
    product_id = raw.get("product_id")
    manufacturer_id = raw.get("manufacturer_id")
    model_slug = raw.get("model_slug")
    if (
        not _is_nonempty_str(product_id)
        or not _is_nonempty_str(manufacturer_id)
        or not _is_nonempty_str(model_slug)
    ):
        return None, "invalid_subject_shape"
    if _contains_smbios_placeholder(model_slug) or _contains_smbios_placeholder(
        raw.get("display_name")
    ):
        return None, "smbios_placeholder"

    revisions_raw = raw.get("revisions", [])
    if not isinstance(revisions_raw, list):
        return None, "invalid_subject_shape"
    revisions: dict[str, dict[str, Any]] = {}
    for item in revisions_raw:
        if not isinstance(item, dict):
            return None, "invalid_subject_shape"
        rev_id = item.get("revision_id")
        scope = item.get("scope")
        rev_label = item.get("revision_label")
        if (
            not _is_nonempty_str(rev_id)
            or scope not in REVISION_SCOPES
            or (rev_label is not None and not isinstance(rev_label, str))
        ):
            return None, "invalid_subject_shape"
        if _contains_smbios_placeholder(rev_label):
            return None, "smbios_placeholder"
        supported = item.get("supported", True)
        if not isinstance(supported, bool):
            return None, "invalid_subject_shape"
        rev_status = item.get("revision_status", "resolved" if supported else "unsupported")
        if rev_status not in {"resolved", "unresolved", "unsupported"}:
            return None, "invalid_subject_shape"
        revisions[rev_id.strip()] = {
            "revision_id": rev_id.strip(),
            "product_id": product_id.strip(),
            "scope": scope,
            "revision_label": rev_label.strip() if isinstance(rev_label, str) else None,
            "supported": supported,
            "revision_status": rev_status,
        }

    return {
        "product_id": product_id.strip(),
        "manufacturer_id": manufacturer_id.strip(),
        "model_slug": model_slug.strip(),
        "display_name": (
            raw.get("display_name").strip()
            if _is_nonempty_str(raw.get("display_name"))
            else model_slug.strip()
        ),
        "revisions": revisions,
    }, None


def _validate_claim_payload(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_claim_shape"
    claim_id = raw.get("claim_id")
    level = raw.get("level")
    product_id = raw.get("product_id")
    scope = raw.get("scope")
    attribute = raw.get("attribute")
    claim_origin = raw.get("claim_origin")
    verification_state = raw.get("verification_state")
    source_id = raw.get("source_id")
    source_record_id = raw.get("source_record_id")
    recorded_at = raw.get("recorded_at")
    if (
        not _is_nonempty_str(claim_id)
        or not ID_RE.fullmatch(claim_id.strip())
        or level not in CLAIM_LEVELS
        or not _is_nonempty_str(product_id)
        or scope not in VALID_SCOPES
        or not _is_nonempty_str(attribute)
        or "value" not in raw
        or claim_origin not in CLAIM_ORIGINS
        or verification_state not in VALID_VERIFICATION_STATES
        or not _is_nonempty_str(source_id)
        or not _is_nonempty_str(source_record_id)
        or not _is_iso_utc(recorded_at)
    ):
        return None, "invalid_claim_shape"

    cond_parsed = _condition_key(raw.get("condition"))
    if cond_parsed is None:
        return None, "invalid_claim_shape"
    condition, condition_key = cond_parsed

    license_state = raw.get("license_state")
    if license_state is not None and license_state not in VALID_LICENSE_STATES:
        return None, "invalid_license_state"

    revision_id_raw = raw.get("revision_id")
    if revision_id_raw is not None and not _is_nonempty_str(revision_id_raw):
        return None, "invalid_claim_shape"
    revision_scope_raw = raw.get("revision_scope")
    if revision_scope_raw is not None and not isinstance(revision_scope_raw, str):
        return None, "invalid_claim_shape"

    unit = raw.get("unit")
    if unit is not None and not isinstance(unit, str):
        return None, "invalid_claim_shape"
    unit_standard = raw.get("unit_standard")
    if unit_standard is not None and not isinstance(unit_standard, str):
        return None, "invalid_claim_shape"
    spec_type = raw.get("spec_type")
    if spec_type is not None and not isinstance(spec_type, str):
        return None, "invalid_claim_shape"

    locator = raw.get("evidence_locator", "")
    if not isinstance(locator, str):
        return None, "invalid_claim_shape"

    return {
        "claim_id": claim_id.strip(),
        "level": level,
        "product_id": product_id.strip(),
        "revision_id": revision_id_raw.strip() if isinstance(revision_id_raw, str) else None,
        "revision_scope": (
            revision_scope_raw.strip() if isinstance(revision_scope_raw, str) else None
        ),
        "scope": scope,
        "attribute": attribute.strip(),
        "value": copy.deepcopy(raw["value"]),
        "spec_type": spec_type.strip() if isinstance(spec_type, str) else None,
        "unit": unit.strip() if isinstance(unit, str) else None,
        "unit_standard": unit_standard.strip() if isinstance(unit_standard, str) else None,
        "condition": condition,
        "condition_key": condition_key,
        "claim_origin": claim_origin,
        "verification_state": verification_state,
        "license_state": license_state,
        "source_id": source_id.strip(),
        "source_record_id": source_record_id.strip(),
        "evidence_locator": locator.strip(),
        "recorded_at": recorded_at,
    }, None


def _pick_primary_blocker(blockers: list[str]) -> str:
    for code in BLOCKER_PRIORITY:
        if code in blockers:
            return code
    return blockers[0] if blockers else "unresolved_fields_present"


@dataclass
class HardwareCatalogVerificationEngine:
    """Deterministic engine for hardware catalog claim checklists and verification."""

    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_history: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    subjects: dict[str, dict[str, Any]] = field(default_factory=dict)
    checklists: dict[str, dict[str, Any]] = field(default_factory=dict)
    publications: dict[str, dict[str, Any]] = field(default_factory=dict)

    def _refuse(self, reason: str, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "disposition": "refused",
            "reason": reason,
            "source_bytes_published": False,
        }
        payload.update(extra)
        return payload

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Execute a catalog verification operation under ``hardware_catalog`` boundaries."""
        if not isinstance(operation, dict):
            return self._refuse("invalid_operation_shape")

        source_byte_hits = find_source_byte_keys(operation)
        if source_byte_hits:
            return self._refuse("unapproved_source_bytes", forbidden_fields=source_byte_hits)

        forbidden_hits = find_forbidden_keys(operation)
        if forbidden_hits:
            return self._refuse(
                "forbidden_unit_or_tenant_identifier",
                forbidden_fields=forbidden_hits,
            )

        op_name = operation.get("operation")
        if not _is_nonempty_str(op_name):
            return self._refuse("invalid_operation_shape")

        target_collection = operation.get("target_collection")
        read_only_ops = {"get_checklist", "audit_checklist"}
        if op_name in read_only_ops:
            if target_collection is not None and target_collection != COLLECTION:
                return self._refuse("forbidden_target_collection")
        else:
            if target_collection != COLLECTION:
                return self._refuse("forbidden_target_collection")

        dispatch = {
            "register_source": self._op_register_source,
            "update_source": self._op_update_source,
            "register_subject": self._op_register_subject,
            "build_checklist": self._op_build_checklist,
            "publish_checklist": self._op_publish_checklist,
            "get_checklist": self._op_get_checklist,
            "audit_checklist": self._op_audit_checklist,
        }
        handler = dispatch.get(op_name)
        if handler is None:
            return self._refuse("unknown_operation")
        return handler(operation)

    def _op_register_source(self, op: dict[str, Any]) -> dict[str, Any]:
        source, err = _validate_source_payload(op.get("source"))
        if err or source is None:
            return self._refuse(err or "invalid_source_shape")
        sid = source["source_id"]
        if sid in self.sources:
            existing = copy.deepcopy(self.sources[sid])
            if existing == source:
                return {
                    "disposition": "accepted",
                    "reason": "duplicate",
                    "collection": COLLECTION,
                    "source_bytes_published": False,
                    "source": copy.deepcopy(source),
                }
            return self._refuse("duplicate_source_id")
        self.sources[sid] = copy.deepcopy(source)
        self.source_history[sid] = [
            {
                "event": "registered",
                "recorded_at": source["reviewed_at"],
                "expected_digest": source["expected_digest"],
                "observed_digest": source["observed_digest"],
                "availability": source["availability"],
                "license_state": source["license_state"],
                "redistribution_status": source["redistribution_status"],
                "eligible": source["eligible"],
            }
        ]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "source": copy.deepcopy(source),
        }

    def _op_update_source(self, op: dict[str, Any]) -> dict[str, Any]:
        sid = op.get("source_id")
        updated_at = op.get("updated_at")
        if not _is_nonempty_str(sid) or not _is_iso_utc(updated_at):
            return self._refuse("invalid_source_shape")
        sid_clean = sid.strip()
        if sid_clean not in self.sources:
            return self._refuse("unknown_source")
        current = copy.deepcopy(self.sources[sid_clean])

        if "observed_digest" in op:
            obs_digest = _normalize_sha256(op.get("observed_digest"))
            if obs_digest is None:
                return self._refuse("invalid_source_digest")
            current["observed_digest"] = obs_digest
            current["digest_matches"] = obs_digest == current["expected_digest"]
        if "availability" in op:
            if op["availability"] not in VALID_AVAILABILITY:
                return self._refuse("invalid_source_shape")
            current["availability"] = op["availability"]
            current["unavailable_reason"] = (
                op.get("unavailable_reason").strip()
                if _is_nonempty_str(op.get("unavailable_reason"))
                else None
            )
        if "license_state" in op:
            if op["license_state"] not in VALID_LICENSE_STATES:
                return self._refuse("invalid_license_state")
            current["license_state"] = op["license_state"]
        if "redistribution_status" in op:
            if op["redistribution_status"] not in VALID_REDISTRIBUTION_STATUSES:
                return self._refuse("invalid_redistribution_status")
            current["redistribution_status"] = op["redistribution_status"]
        if "terms" in op:
            terms = op["terms"]
            current["terms"] = terms.strip() if isinstance(terms, str) and terms.strip() else None

        eligible, reasons = _evaluate_source_eligibility(current)
        current["eligible"] = eligible
        current["ineligibility_reasons"] = reasons
        self.sources[sid_clean] = copy.deepcopy(current)
        self.source_history[sid_clean].append({
            "event": "updated",
            "recorded_at": updated_at,
            "expected_digest": current["expected_digest"],
            "observed_digest": current["observed_digest"],
            "availability": current["availability"],
            "license_state": current["license_state"],
            "redistribution_status": current["redistribution_status"],
            "eligible": current["eligible"],
        })
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "source": copy.deepcopy(current),
        }

    def _op_register_subject(self, op: dict[str, Any]) -> dict[str, Any]:
        subject, err = _validate_subject_payload(op.get("subject"))
        if err or subject is None:
            return self._refuse(err or "invalid_subject_shape")
        pid = subject["product_id"]
        if pid in self.subjects:
            if self.subjects[pid] == subject:
                return {
                    "disposition": "accepted",
                    "reason": "duplicate",
                    "collection": COLLECTION,
                    "source_bytes_published": False,
                    "subject": copy.deepcopy(subject),
                }
            return self._refuse("duplicate_subject_id")
        self.subjects[pid] = copy.deepcopy(subject)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "subject": copy.deepcopy(subject),
        }

    def _resolve_inline_context(
        self,
        op: dict[str, Any],
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], str | None]:
        """Combine registered subjects/sources with optional inline catalog/sources."""
        merged_subjects = copy.deepcopy(self.subjects)
        catalog_raw = op.get("catalog")
        if catalog_raw is not None:
            if not isinstance(catalog_raw, dict):
                return {}, {}, "invalid_checklist_shape"
            products = catalog_raw.get("products", [])
            if not isinstance(products, list):
                return {}, {}, "invalid_checklist_shape"
            for prod in products:
                subj, err = _validate_subject_payload(prod)
                if err or subj is None:
                    return {}, {}, err or "invalid_subject_shape"
                merged_subjects[subj["product_id"]] = subj

        merged_sources = copy.deepcopy(self.sources)
        inline_sources = op.get("sources")
        if inline_sources is not None:
            if not isinstance(inline_sources, list):
                return {}, {}, "invalid_checklist_shape"
            for item in inline_sources:
                src, err = _validate_source_payload(item)
                if err or src is None:
                    return {}, {}, err or "invalid_source_shape"
                merged_sources[src["source_id"]] = src

        return merged_subjects, merged_sources, None

    def _evaluate_claim_checks(
        self,
        claim: dict[str, Any],
        subjects: dict[str, dict[str, Any]],
        sources: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        issues: list[str] = []
        unit_check = normalize_unit_claim(
            spec_type=claim["spec_type"],
            value=claim["value"],
            unit=claim["unit"],
            unit_standard=claim["unit_standard"],
            verification_state=claim["verification_state"],
        )
        if unit_check["status"] == "failed":
            issues.append("unit_check_failed")

        # Level & revision assertion checks
        product = subjects.get(claim["product_id"])
        if claim["level"] == "product":
            if claim["revision_id"] is not None or claim["scope"] in REVISION_SCOPES:
                issues.append("unsupported_revision_assertion")
        else:
            rev_id = claim["revision_id"]
            rev_scope = claim["revision_scope"] or (
                claim["scope"] if claim["scope"] in REVISION_SCOPES else None
            )
            if not rev_id or rev_scope not in REVISION_SCOPES:
                issues.append("unsupported_revision_assertion")
            elif product is None or rev_id not in product["revisions"]:
                issues.append("unsupported_revision_assertion")
            else:
                rev_meta = product["revisions"][rev_id]
                if (
                    not rev_meta["supported"]
                    or rev_meta["revision_status"] != "resolved"
                    or rev_meta["scope"] != rev_scope
                ):
                    issues.append("unsupported_revision_assertion")
            if claim["claim_origin"] == "inferred":
                issues.append("unsupported_revision_assertion")

        if _contains_smbios_placeholder(claim["value"]):
            issues.append("smbios_placeholder")

        source = sources.get(claim["source_id"])
        if source is None:
            issues.append("source_unavailable")
        else:
            issues.extend(source["ineligibility_reasons"])

        ok_loc, loc_reason = _is_stable_evidence_locator(claim["evidence_locator"])
        if not ok_loc and loc_reason:
            issues.append(loc_reason)
        elif source is not None and not _locator_matches_source(
            claim["evidence_locator"],
            source["evidence_locator"],
        ):
            issues.append("missing_evidence_locator")

        if claim["license_state"] is not None:
            if claim["license_state"] not in PUBLISHABLE_LICENSE_STATES:
                issues.append("unapproved_license")

        if claim["claim_origin"] == "inferred":
            issues.append("unproven_spec")
        if claim["verification_state"] != "verified":
            issues.append("unproven_spec")

        unique_issues = sorted(set(issues))
        return {
            "claim": claim,
            "source": source,
            "unit_check": unit_check,
            "issues": unique_issues,
            "eligible": len(unique_issues) == 0,
        }

    def _op_build_checklist(self, op: dict[str, Any]) -> dict[str, Any]:
        checklist_id = op.get("checklist_id")
        subject_ref = op.get("subject")
        claims_raw = op.get("claims")
        built_by = op.get("built_by")
        built_at = op.get("built_at")
        if (
            not _is_nonempty_str(checklist_id)
            or not ID_RE.fullmatch(checklist_id.strip())
            or not isinstance(subject_ref, dict)
            or not _is_nonempty_str(subject_ref.get("product_id"))
            or not isinstance(claims_raw, list)
            or len(claims_raw) == 0
            or not _is_nonempty_str(built_by)
            or not _is_iso_utc(built_at)
        ):
            return self._refuse("invalid_checklist_shape")

        cid_clean = checklist_id.strip()
        if cid_clean in self.checklists:
            return self._refuse("duplicate_checklist_id")

        subjects, sources, ctx_err = self._resolve_inline_context(op)
        if ctx_err:
            return self._refuse(ctx_err)

        subject_pid = subject_ref["product_id"].strip()
        subject_rev = (
            subject_ref["revision_id"].strip()
            if _is_nonempty_str(subject_ref.get("revision_id"))
            else None
        )
        if subject_pid not in subjects:
            return self._refuse("unknown_subject")

        seen_claim_ids: set[str] = set()
        evaluated: list[dict[str, Any]] = []
        for raw_claim in claims_raw:
            claim, err = _validate_claim_payload(raw_claim)
            if err or claim is None:
                return self._refuse(err or "invalid_claim_shape")
            if claim["claim_id"] in seen_claim_ids:
                return self._refuse("duplicate_claim_id")
            seen_claim_ids.add(claim["claim_id"])
            if claim["product_id"] != subject_pid:
                return self._refuse("scope_mismatch")
            evaluated.append(self._evaluate_claim_checks(claim, subjects, sources))

        checklist = self._assemble_checklist(
            checklist_id=cid_clean,
            subject_pid=subject_pid,
            subject_rev=subject_rev,
            built_by=built_by.strip(),
            built_at=built_at,
            evaluated=evaluated,
            sources=sources,
        )
        self.checklists[cid_clean] = copy.deepcopy(checklist)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "checklist": copy.deepcopy(checklist),
        }

    def _assemble_checklist(
        self,
        *,
        checklist_id: str,
        subject_pid: str,
        subject_rev: str | None,
        built_by: str,
        built_at: str,
        evaluated: list[dict[str, Any]],
        sources: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for item in evaluated:
            c = item["claim"]
            slot = (
                c["level"],
                c["product_id"],
                c["revision_id"],
                c["scope"],
                c["attribute"],
                c["condition_key"],
            )
            grouped.setdefault(slot, []).append(item)

        verified_fields: list[dict[str, Any]] = []
        unresolved_fields: list[dict[str, Any]] = []
        unsupported_assertions: list[dict[str, Any]] = []
        all_blockers: set[str] = set()
        used_source_ids: set[str] = set()
        unit_checks: list[dict[str, Any]] = []

        for item in sorted(evaluated, key=lambda x: x["claim"]["claim_id"]):
            c = item["claim"]
            used_source_ids.add(c["source_id"])
            unit_checks.append({
                "claim_id": c["claim_id"],
                "field_key": _format_field_key(c),
                **item["unit_check"],
            })
            if any(
                code in item["issues"]
                for code in ("unsupported_revision_assertion", "smbios_placeholder")
            ):
                unsupported_assertions.append({
                    "claim_id": c["claim_id"],
                    "level": c["level"],
                    "product_id": c["product_id"],
                    "revision_id": c["revision_id"],
                    "scope": c["scope"],
                    "attribute": c["attribute"],
                    "reasons": [
                        r
                        for r in item["issues"]
                        if r in {"unsupported_revision_assertion", "smbios_placeholder"}
                    ],
                })

        for slot in sorted(grouped.keys(), key=lambda s: tuple("" if v is None else str(v) for v in s)):
            items = grouped[slot]
            vf, uf, slot_blockers = _resolve_field_slot(slot, items)
            all_blockers.update(slot_blockers)
            if vf is not None:
                verified_fields.append(vf)
            if uf is not None:
                unresolved_fields.append(uf)

        reviewed_sources = _build_reviewed_sources(used_source_ids, sources)
        redistribution_decision = _build_redistribution_decision(reviewed_sources, evaluated)
        if not redistribution_decision["allowed"]:
            all_blockers.update(redistribution_decision["reasons"])

        levels = _summarize_levels(verified_fields, unresolved_fields)
        blocking_reasons = sorted(all_blockers)

        if verified_fields and not unresolved_fields and not blocking_reasons:
            checklist_status = "verified"
        elif verified_fields:
            checklist_status = "partial_unresolved"
        else:
            checklist_status = "blocked"

        body = {
            "checklist_id": checklist_id,
            "contract_version": CONTRACT_VERSION,
            "algorithm_revision": ALGORITHM_REVISION,
            "collection": COLLECTION,
            "subject": {"product_id": subject_pid, "revision_id": subject_rev},
            "built_by": built_by,
            "built_at": built_at,
            "checklist_status": checklist_status,
            "reviewed_sources": reviewed_sources,
            "unit_checks": unit_checks,
            "redistribution_decision": redistribution_decision,
            "levels": levels,
            "verified_fields": verified_fields,
            "unresolved_fields": unresolved_fields,
            "unsupported_assertions": unsupported_assertions,
            "blocking_reasons": blocking_reasons,
            "source_bytes_published": False,
        }
        body["checklist_digest"] = _canonical_digest(body)
        body["published"] = False
        body["publication"] = None
        return body

    def _op_publish_checklist(self, op: dict[str, Any]) -> dict[str, Any]:
        cid = op.get("checklist_id")
        published_by = op.get("published_by")
        published_at = op.get("published_at")
        allow_unresolved = op.get("allow_unresolved", False)
        if (
            not _is_nonempty_str(cid)
            or not _is_nonempty_str(published_by)
            or not _is_iso_utc(published_at)
            or not isinstance(allow_unresolved, bool)
        ):
            return self._refuse("invalid_publish_shape")

        cid_clean = cid.strip()
        checklist = self.checklists.get(cid_clean)
        if checklist is None:
            return self._refuse("unknown_checklist")

        if checklist["published"]:
            existing_pub = checklist["publication"]
            if (
                existing_pub
                and existing_pub["published_by"] == published_by.strip()
                and existing_pub["allow_unresolved"] == allow_unresolved
            ):
                return {
                    "disposition": "accepted",
                    "reason": "duplicate",
                    "collection": COLLECTION,
                    "source_bytes_published": False,
                    "checklist": copy.deepcopy(checklist),
                    "publication": copy.deepcopy(existing_pub),
                }
            return self._refuse("already_published")

        # Re-check current registered sources against verified fields to catch
        # post-build source digest changes, unavailability, or license revocations.
        live_blockers: set[str] = set()
        for vf in checklist["verified_fields"]:
            for sid in vf["supporting_sources"]:
                live_src = self.sources.get(sid)
                if live_src is not None and not live_src["eligible"]:
                    live_blockers.update(live_src["ineligibility_reasons"])

        if live_blockers:
            sorted_live = sorted(live_blockers)
            return self._refuse(
                _pick_primary_blocker(sorted_live),
                blocking_reasons=sorted_live,
                unresolved_fields=copy.deepcopy(checklist["unresolved_fields"]),
            )

        if not allow_unresolved:
            blockers = list(checklist["blocking_reasons"])
            if not checklist["verified_fields"] and "no_verified_fields" not in blockers:
                blockers.append("no_verified_fields")
            if blockers:
                return self._refuse(
                    _pick_primary_blocker(blockers),
                    blocking_reasons=sorted(set(blockers)),
                    unresolved_fields=copy.deepcopy(checklist["unresolved_fields"]),
                )
        else:
            if not checklist["verified_fields"]:
                blockers = list(checklist["blocking_reasons"]) or ["no_verified_fields"]
                return self._refuse(
                    _pick_primary_blocker(blockers),
                    blocking_reasons=sorted(set(blockers)),
                    unresolved_fields=copy.deepcopy(checklist["unresolved_fields"]),
                )

        publication = {
            "checklist_id": cid_clean,
            "published_by": published_by.strip(),
            "published_at": published_at,
            "allow_unresolved": allow_unresolved,
            "published_verified_field_count": len(checklist["verified_fields"]),
            "recorded_unresolved_field_count": len(checklist["unresolved_fields"]),
            "source_bytes_published": False,
        }
        checklist["published"] = True
        checklist["publication"] = publication
        self.publications[cid_clean] = copy.deepcopy(publication)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "checklist": copy.deepcopy(checklist),
            "publication": copy.deepcopy(publication),
        }

    def _op_get_checklist(self, op: dict[str, Any]) -> dict[str, Any]:
        cid = op.get("checklist_id")
        if not _is_nonempty_str(cid):
            return self._refuse("invalid_lookup_shape")
        checklist = self.checklists.get(cid.strip())
        if checklist is None:
            return self._refuse("unknown_checklist")
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "checklist": copy.deepcopy(checklist),
        }

    def _op_audit_checklist(self, op: dict[str, Any]) -> dict[str, Any]:
        cid = op.get("checklist_id")
        if not _is_nonempty_str(cid):
            return self._refuse("invalid_lookup_shape")
        checklist = self.checklists.get(cid.strip())
        if checklist is None:
            return self._refuse("unknown_checklist")

        locators_ok = all(
            isinstance(vf.get("evidence_locator"), str)
            and _is_stable_evidence_locator(vf["evidence_locator"])[0]
            and len(vf.get("supporting_sources", [])) >= 1
            for vf in checklist["verified_fields"]
        )
        disputed_unresolved = all(
            vf.get("status") == "verified" for vf in checklist["verified_fields"]
        ) and all(
            uf.get("evidence_locator") is None and uf.get("status") == "unresolved"
            for uf in checklist["unresolved_fields"]
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "audit": {
                "checklist_id": checklist["checklist_id"],
                "checklist_status": checklist["checklist_status"],
                "every_verified_field_has_one_eligible_locator": locators_ok,
                "disputed_claims_unresolved": disputed_unresolved,
                "verified_field_count": len(checklist["verified_fields"]),
                "unresolved_field_count": len(checklist["unresolved_fields"]),
                "unit_identifiers_present": False,
                "source_bytes_published": False,
                "checklist_digest": checklist["checklist_digest"],
            },
        }


def _locator_matches_source(claim_locator: str, source_locator: str) -> bool:
    c_parsed = urlparse(claim_locator)
    s_parsed = urlparse(source_locator)
    if c_parsed.scheme != s_parsed.scheme:
        return False
    if c_parsed.scheme == "urn":
        return claim_locator == source_locator or claim_locator.startswith(source_locator)
    return c_parsed.netloc == s_parsed.netloc and c_parsed.path.startswith(s_parsed.path)


def _format_field_key(claim: dict[str, Any]) -> str:
    rev_part = claim["revision_id"] or "-"
    return (
        f"{claim['level']}:{claim['product_id']}:{rev_part}:"
        f"{claim['scope']}:{claim['attribute']}:{claim['condition_key']}"
    )


def _comparable_claim_value(item: dict[str, Any]) -> Any:
    uc = item["unit_check"]
    if uc["status"] == "passed":
        return (uc["normalized_value"], uc["normalized_unit"])
    return item["claim"]["value"]


def _resolve_field_slot(
    slot: tuple[Any, ...],
    items: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, set[str]]:
    level, product_id, revision_id, scope, attribute, _ = slot
    condition = copy.deepcopy(items[0]["claim"]["condition"])
    field_key = _format_field_key(items[0]["claim"])

    non_inferred = [it for it in items if it["claim"]["claim_origin"] != "inferred"]
    slot_issues: set[str] = set()
    if non_inferred:
        for it in non_inferred:
            slot_issues.update(it["issues"])
    else:
        for it in items:
            slot_issues.update(it["issues"])

    comparable_values = [_comparable_claim_value(it) for it in non_inferred]
    distinct_values = {_canonical_json(val) for val in comparable_values}
    has_dispute = len(distinct_values) > 1
    if has_dispute:
        slot_issues.add("disputed_claims")

    eligible_items = [it for it in items if it["eligible"]]
    if not has_dispute and not slot_issues and eligible_items:
        ordered = sorted(
            eligible_items,
            key=lambda it: (it["claim"]["source_id"], it["claim"]["claim_id"]),
        )
        primary = ordered[0]
        primary_claim = primary["claim"]
        primary_src = primary["source"]
        verified_entry = {
            "field_key": field_key,
            "status": "verified",
            "level": level,
            "product_id": product_id,
            "revision_id": revision_id,
            "scope": scope,
            "attribute": attribute,
            "condition": condition,
            "value": copy.deepcopy(primary_claim["value"]),
            "unit_check": copy.deepcopy(primary["unit_check"]),
            "evidence_locator": primary_claim["evidence_locator"],
            "supporting_claim_ids": sorted(it["claim"]["claim_id"] for it in ordered),
            "supporting_sources": sorted({it["claim"]["source_id"] for it in ordered}),
            "license_state": primary_src["license_state"] if primary_src else None,
            "redistribution_status": (
                primary_src["redistribution_status"] if primary_src else None
            ),
            "source_digest": primary_src["expected_digest"] if primary_src else None,
            "pinned_ref": primary_src["pinned_ref"] if primary_src else None,
        }
        return verified_entry, None, set()

    competing_values = [
        {
            "claim_id": it["claim"]["claim_id"],
            "source_id": it["claim"]["source_id"],
            "claim_origin": it["claim"]["claim_origin"],
            "value": copy.deepcopy(it["claim"]["value"]),
            "unit": it["claim"]["unit"],
            "normalized_value": it["unit_check"]["normalized_value"],
            "normalized_unit": it["unit_check"]["normalized_unit"],
            "issues": it["issues"],
        }
        for it in sorted(items, key=lambda x: x["claim"]["claim_id"])
    ]
    unresolved_entry = {
        "field_key": field_key,
        "status": "unresolved",
        "level": level,
        "product_id": product_id,
        "revision_id": revision_id,
        "scope": scope,
        "attribute": attribute,
        "condition": condition,
        "evidence_locator": None,
        "unresolved_reasons": sorted(slot_issues) or ["unproven_spec"],
        "claims": competing_values,
        "published": False,
    }
    return None, unresolved_entry, slot_issues


def _build_reviewed_sources(
    used_source_ids: set[str],
    sources: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for sid in sorted(used_source_ids):
        src = sources.get(sid)
        if src is None:
            summaries.append({
                "source_id": sid,
                "evidence_locator": None,
                "pinned_ref": None,
                "expected_digest": None,
                "observed_digest": None,
                "digest_matches": False,
                "availability": "unavailable",
                "license_state": "unknown",
                "redistribution_status": "unknown",
                "reviewed_by": None,
                "reviewed_at": None,
                "eligible": False,
                "ineligibility_reasons": ["source_unavailable"],
            })
        else:
            summaries.append({
                "source_id": sid,
                "evidence_locator": src["evidence_locator"],
                "pinned_ref": src["pinned_ref"],
                "expected_digest": src["expected_digest"],
                "observed_digest": src["observed_digest"],
                "digest_matches": src["digest_matches"],
                "availability": src["availability"],
                "license_state": src["license_state"],
                "redistribution_status": src["redistribution_status"],
                "reviewed_by": src["reviewed_by"],
                "reviewed_at": src["reviewed_at"],
                "eligible": src["eligible"],
                "ineligibility_reasons": list(src["ineligibility_reasons"]),
            })
    return summaries


def _build_redistribution_decision(
    reviewed_sources: list[dict[str, Any]],
    evaluated: list[dict[str, Any]],
) -> dict[str, Any]:
    license_states = {src["license_state"] for src in reviewed_sources}
    for item in evaluated:
        if item["claim"]["license_state"] is not None:
            license_states.add(item["claim"]["license_state"])
    redistribution_statuses = {src["redistribution_status"] for src in reviewed_sources}

    reasons: set[str] = set()
    for src in reviewed_sources:
        if "unapproved_license" in src["ineligibility_reasons"]:
            reasons.add("unapproved_license")
    for item in evaluated:
        if "unapproved_license" in item["issues"]:
            reasons.add("unapproved_license")

    if reasons:
        decision = "blocked"
        allowed = False
    elif license_states == {"cleared"} and redistribution_statuses == {"approved"}:
        decision = "approved"
        allowed = True
    else:
        decision = "synthetic_only"
        allowed = True

    return {
        "decision": decision,
        "allowed": allowed,
        "license_states": sorted(license_states),
        "redistribution_statuses": sorted(redistribution_statuses),
        "reasons": sorted(reasons),
        "source_bytes_published": False,
    }


def _summarize_levels(
    verified_fields: list[dict[str, Any]],
    unresolved_fields: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    summary: dict[str, dict[str, Any]] = {}
    for lvl in ("product", "revision"):
        v_keys = [vf["field_key"] for vf in verified_fields if vf["level"] == lvl]
        u_keys = [uf["field_key"] for uf in unresolved_fields if uf["level"] == lvl]
        summary[lvl] = {
            "verified_count": len(v_keys),
            "unresolved_count": len(u_keys),
            "verified_field_keys": v_keys,
            "unresolved_field_keys": u_keys,
        }
    return summary
