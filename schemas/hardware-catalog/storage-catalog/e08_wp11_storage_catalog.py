"""Reference validator and store for UAD Storage Catalog v1 (UAD-E08-WP11-T01, #589).

Models storage drive and component product interface/protocol, form factor,
exact advertised decimal capacity, and revision/firmware-specific claims in
``hardware_catalog`` without live health or per-unit telemetry.

Key invariants:
* Interface/protocol (NVMe vs. SATA vs. SAS/USB) and bus interface are modeled
  independently of physical form factor (M.2 2280, 2.5-inch, U.2, AIC, etc.).
  Protocol is never inferred from form factor.
* Exact advertised capacities are validated with ``decimal.Decimal`` against
  explicit integer byte counts (SI base-10 vs. IEC base-2 kept unambiguous).
  Spreadsheet rounding, GiB-as-GB mislabeling, and IEEE-754 floats are
  refused.
* Firmware- and hardware-revision claims attach to a product SKU with explicit
  ``revision_scope``, ``verification_state``, ``license_state``, and source
  provenance; parallel conflicting claims survive until explicitly corrected
  by the originating ``(source_id, claim_id)``.
* ``hardware_catalog`` stores products, revisions, and provenance only:
  unit serials, tenant/user/device identifiers, live SMART/health telemetry,
  and unapproved source bytes are refused at any depth.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
STORAGE_NAMESPACE = uuid.UUID("c8f1d4a2-7b3e-4e95-8a1c-3f5d7b9e2a11")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
DECIMAL_STR_RE = re.compile(r"^\d+(?:\.\d+)?$")

VALID_PROTOCOLS = frozenset({"nvme", "sata", "sas", "scsi", "usb_uas", "unknown"})
VALID_BUS_INTERFACES = frozenset({"pcie", "sata", "sas", "usb", "unknown"})
PROTOCOL_ALLOWED_BUSES: dict[str, frozenset[str]] = {
    "nvme": frozenset({"pcie", "unknown"}),
    "sata": frozenset({"sata", "sas", "unknown"}),
    "sas": frozenset({"sas", "unknown"}),
    "scsi": frozenset({"sas", "pcie", "usb", "unknown"}),
    "usb_uas": frozenset({"usb", "unknown"}),
    "unknown": frozenset({"pcie", "sata", "sas", "usb", "unknown"}),
}

VALID_FORM_FACTORS = frozenset({
    "m2_2230",
    "m2_2242",
    "m2_2260",
    "m2_2280",
    "m2_22110",
    "2_5_inch",
    "3_5_inch",
    "u2",
    "u3",
    "edsff_e1_s",
    "edsff_e1_l",
    "edsff_e3_s",
    "edsff_e3_l",
    "aic_pcie",
    "msata",
    "external_enclosure",
    "unknown",
})

VALID_MEDIA_TYPES = frozenset({
    "ssd_nand",
    "hdd_magnetic",
    "sshd_hybrid",
    "optane_3dxpoint",
    "unknown",
})

SI_UNIT_MULTIPLIERS: dict[str, int] = {
    "B": 1,
    "KB": 10**3,
    "MB": 10**6,
    "GB": 10**9,
    "TB": 10**12,
    "PB": 10**15,
}

IEC_UNIT_MULTIPLIERS: dict[str, int] = {
    "B": 1,
    "KiB": 2**10,
    "MiB": 2**20,
    "GiB": 2**30,
    "TiB": 2**40,
    "PiB": 2**50,
}

VALID_CAPACITY_STANDARDS = frozenset({"si_decimal", "iec_binary"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_CURATION_STATUSES = frozenset({"curated", "disputed"})
VALID_REVISION_SCOPES = frozenset({
    "hardware_revision",
    "controller_revision",
    "nand_revision",
    "firmware_revision",
})
VALID_CLAIM_KINDS = frozenset({
    "capability",
    "erratum",
    "spec_delta",
    "compatibility",
    "endurance_rating",
})

APPROVED_LICENSE_STATES = frozenset({
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
})
UNAPPROVED_LICENSE_STATES = frozenset({
    "unapproved_proprietary",
    "unknown_license",
    "restricted_scrape",
})
ALL_LICENSE_STATES = APPROVED_LICENSE_STATES | UNAPPROVED_LICENSE_STATES

SOURCE_BYTES_KEYS = frozenset({
    "raw_source_bytes",
    "source_bytes",
    "publish_source_bytes",
    "raw_payload",
    "raw_value",
})

LIVE_HEALTH_KEYS = frozenset({
    "smart_attributes",
    "smart_health",
    "smart_status",
    "smart_log",
    "health_status",
    "live_health",
    "drive_health",
    "unit_health",
    "wear_level",
    "wear_level_pct",
    "percentage_used",
    "remaining_life_pct",
    "available_spare",
    "temperature_c",
    "composite_temp_c",
    "power_on_hours",
    "power_cycles",
    "power_cycle_count",
    "reallocated_sectors",
    "media_errors",
    "uncorrectable_errors",
    "tbw_consumed",
    "host_bytes_written",
    "unsafe_shutdowns",
    "critical_warning",
})

LIVE_HEALTH_SUBSTRINGS = (
    "smart_",
    "live_health",
    "wear_level",
    "power_on_hours",
    "media_errors",
    "reallocated_",
    "remaining_life",
    "tbw_consumed",
    "unsafe_shutdown",
)

FORBIDDEN_UNIT_OR_TENANT_KEYS = frozenset({
    "serial_number",
    "unit_serial",
    "physical_serial",
    "drive_serial",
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
    "ip_addr",
    "email",
    "owner_id",
    "account_id",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "wwid",
})

FORBIDDEN_UNIT_SUBSTRINGS = (
    "serial",
    "install",
    "tenant",
    "unit_id",
    "physical_unit",
)


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _scan_keys(payload: Any, exact: frozenset[str], substrings: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            is_match = lowered in exact or any(tok in lowered for tok in substrings)
            if is_match and value is not None:
                if key == "publish_source_bytes" and value is False:
                    pass
                else:
                    found.append(str(key))
            found.extend(_scan_keys(value, exact, substrings))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(_scan_keys(item, exact, substrings))
    return sorted(set(found))


def find_source_bytes_keys(payload: Any) -> list[str]:
    """Recursively detect unapproved source-byte or raw-payload keys."""
    return _scan_keys(payload, SOURCE_BYTES_KEYS, ("source_bytes",))


def find_live_health_keys(payload: Any) -> list[str]:
    """Recursively detect live unit SMART/health/telemetry keys."""
    return _scan_keys(payload, LIVE_HEALTH_KEYS, LIVE_HEALTH_SUBSTRINGS)


def find_forbidden_unit_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, installation, or tenant keys."""
    return _scan_keys(payload, FORBIDDEN_UNIT_OR_TENANT_KEYS, FORBIDDEN_UNIT_SUBSTRINGS)


def find_forbidden_keys(payload: Any) -> list[str]:
    """Return all forbidden keys across source-bytes, live-health, and unit/tenant checks."""
    combined = set(find_source_bytes_keys(payload))
    combined.update(find_live_health_keys(payload))
    combined.update(find_forbidden_unit_keys(payload))
    return sorted(combined)


def _product_id(
    manufacturer_id: str,
    model_slug: str,
    protocol: str,
    bus_interface: str,
    form_factor: str,
    advertised_bytes: int,
) -> str:
    key = "\x1f".join((
        manufacturer_id,
        model_slug,
        protocol,
        bus_interface,
        form_factor,
        str(advertised_bytes),
    ))
    return str(uuid.uuid5(STORAGE_NAMESPACE, key))


def _refusal(reason: str, forbidden_fields: list[str] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"disposition": "refused", "reason": reason}
    if forbidden_fields:
        result["forbidden_fields"] = forbidden_fields
    return result


def validate_capacity(capacity: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Validate exact advertised decimal/binary capacity without float or spreadsheet rounding.

    Returns ``(normalized_capacity, None)`` on success or ``(None, refusal_reason)``.
    """
    if not isinstance(capacity, dict):
        return None, "invalid_capacity_shape"

    raw_val = capacity.get("advertised_value")
    if isinstance(raw_val, float):
        return None, "float_capacity_rejected"
    if isinstance(raw_val, bool):
        return None, "invalid_capacity_shape"
    if isinstance(raw_val, int):
        if raw_val <= 0:
            return None, "invalid_capacity_shape"
        val_str = str(raw_val)
    elif isinstance(raw_val, str):
        val_str = raw_val.strip()
        if not DECIMAL_STR_RE.fullmatch(val_str):
            return None, "invalid_capacity_shape"
    else:
        return None, "invalid_capacity_shape"

    unit = capacity.get("advertised_unit")
    standard = capacity.get("capacity_standard", "si_decimal")
    if standard not in VALID_CAPACITY_STANDARDS:
        return None, "invalid_capacity_shape"

    multipliers = SI_UNIT_MULTIPLIERS if standard == "si_decimal" else IEC_UNIT_MULTIPLIERS
    if not isinstance(unit, str) or unit not in multipliers:
        if isinstance(unit, str) and (unit in SI_UNIT_MULTIPLIERS or unit in IEC_UNIT_MULTIPLIERS):
            return None, "ambiguous_capacity_unit"
        return None, "invalid_capacity_shape"

    advertised_bytes = capacity.get("advertised_bytes")
    if isinstance(advertised_bytes, bool) or not isinstance(advertised_bytes, int) or advertised_bytes <= 0:
        return None, "invalid_capacity_shape"

    try:
        dec_value = Decimal(val_str)
    except InvalidOperation:
        return None, "invalid_capacity_shape"

    if dec_value <= 0:
        return None, "invalid_capacity_shape"

    computed = dec_value * Decimal(multipliers[unit])
    if computed != computed.to_integral_value():
        return None, "invalid_capacity_shape"
    computed_bytes = int(computed)

    if computed_bytes != advertised_bytes:
        return None, "capacity_rounding_mismatch"

    return {
        "advertised_value": val_str,
        "advertised_unit": unit,
        "capacity_standard": standard,
        "advertised_bytes": advertised_bytes,
        "exact_label": f"{val_str} {unit}",
    }, None


def _validate_evidence_list(evidence: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(evidence, list) or not evidence:
        return None, "missing_evidence"
    validated: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict):
            return None, "invalid_evidence_shape"
        source_id = str(item.get("source_id") or "").strip()
        source_type = str(item.get("source_type") or "catalog_entry").strip()
        license_state = item.get("license_state")
        recorded_at = item.get("recorded_at")
        if not source_id or not source_type or not _is_iso_utc(recorded_at):
            return None, "invalid_evidence_shape"
        if license_state not in ALL_LICENSE_STATES:
            return None, "unapproved_license_state"
        if license_state == "restricted_scrape":
            return None, "unapproved_license_state"
        validated.append({
            "source_id": source_id,
            "source_type": source_type,
            "license_state": license_state,
            "recorded_at": recorded_at,
        })
    return validated, None


def _validate_spec_claims(spec_claims: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if spec_claims is None:
        return [], None
    if not isinstance(spec_claims, list):
        return None, "invalid_product_shape"
    validated: list[dict[str, Any]] = []
    for claim in spec_claims:
        if not isinstance(claim, dict):
            return None, "invalid_product_shape"
        field_name = str(claim.get("field") or "").strip()
        state = claim.get("verification_state", "unverified")
        unit = claim.get("unit")
        if not field_name or state not in VALID_VERIFICATION_STATES:
            return None, "invalid_product_shape"
        if unit is not None and (not isinstance(unit, str) or not unit.strip()):
            return None, "invalid_product_shape"
        value = claim.get("value")
        if state == "unknown" and value is not None:
            return None, "invalid_product_shape"
        validated.append({
            "field": field_name,
            "value": value,
            "unit": unit,
            "verification_state": state,
        })
    return validated, None


def _validate_part_references(part_refs: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if part_refs is None:
        return [], None
    if not isinstance(part_refs, list):
        return None, "invalid_product_shape"
    validated: list[dict[str, Any]] = []
    for item in part_refs:
        if not isinstance(item, dict):
            return None, "invalid_product_shape"
        part_number = str(item.get("part_number") or "").strip()
        source_id = str(item.get("source_id") or "").strip()
        recorded_at = item.get("recorded_at")
        if not part_number or not source_id or not _is_iso_utc(recorded_at):
            return None, "invalid_product_shape"
        validated.append({
            "part_number": part_number,
            "source_id": source_id,
            "recorded_at": recorded_at,
        })
    return validated, None


def _validate_revision_claim(claim: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(claim, dict):
        return None, "invalid_revision_claim"
    claim_id = str(claim.get("claim_id") or "").strip()
    revision_scope = claim.get("revision_scope")
    revision_id = str(claim.get("revision_id") or "").strip()
    claim_kind = claim.get("claim_kind", "capability")
    field_name = str(claim.get("field") or "").strip()
    unit = claim.get("unit")
    verification_state = claim.get("verification_state", "unverified")
    license_state = claim.get("license_state")
    source_id = str(claim.get("source_id") or "").strip()
    recorded_at = claim.get("recorded_at")
    valid_from = claim.get("valid_from")
    valid_until = claim.get("valid_until")
    uncertain = claim.get("uncertain", False)

    if (
        not claim_id
        or revision_scope not in VALID_REVISION_SCOPES
        or not revision_id
        or claim_kind not in VALID_CLAIM_KINDS
        or not field_name
        or verification_state not in VALID_VERIFICATION_STATES
        or not source_id
        or not _is_iso_utc(recorded_at)
        or not isinstance(uncertain, bool)
    ):
        return None, "invalid_revision_claim"

    if unit is not None and (not isinstance(unit, str) or not unit.strip()):
        return None, "invalid_revision_claim"

    if license_state not in ALL_LICENSE_STATES:
        return None, "unapproved_license_state"
    if license_state == "restricted_scrape":
        return None, "unapproved_license_state"

    for bound in (valid_from, valid_until):
        if bound is not None and not isinstance(bound, str):
            return None, "invalid_revision_claim"

    value = claim.get("value")
    if verification_state == "unknown" and value is not None:
        return None, "invalid_revision_claim"

    published_claim = (
        license_state in APPROVED_LICENSE_STATES
        and verification_state == "verified"
        and not uncertain
        and bool(claim.get("curated", False))
    )

    return {
        "claim_id": claim_id,
        "revision_scope": revision_scope,
        "revision_id": revision_id,
        "claim_kind": claim_kind,
        "field": field_name,
        "value": value,
        "unit": unit,
        "verification_state": verification_state,
        "license_state": license_state,
        "source_id": source_id,
        "recorded_at": recorded_at,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "uncertain": uncertain,
        "published_claim": published_claim,
    }, None


def validate_record(record: Any) -> list[str]:
    """Validate a complete storage catalog record conforming to schema.v1.json."""
    problems: list[str] = []
    if not isinstance(record, dict):
        return ["record must be an object"]
    expected_top = {"contract_version", "collection", "product"}
    if set(record) != expected_top:
        problems.append(f"top-level keys must be {sorted(expected_top)}")
    if record.get("contract_version") != CONTRACT_VERSION:
        problems.append(f"contract_version must be {CONTRACT_VERSION!r}")
    if record.get("collection") != COLLECTION:
        problems.append(f"collection must be {COLLECTION!r}")

    forbidden = find_forbidden_keys(record)
    if forbidden:
        problems.append("forbidden keys: " + ", ".join(forbidden))

    product = record.get("product")
    if not isinstance(product, dict):
        return problems + ["product must be an object"]

    req_product = {
        "product_id",
        "manufacturer_id",
        "family_id",
        "model_slug",
        "effective_name",
        "registered_at",
        "interface",
        "form_factor",
        "media_type",
        "capacity",
        "hardware_revision",
        "revision_status",
        "part_references",
        "spec_claims",
        "revision_claims",
        "license_state",
        "evidence",
        "published",
        "curation",
    }
    if set(product) != req_product:
        problems.append("product fields do not match schema.v1.json")

    iface = product.get("interface")
    if not isinstance(iface, dict) or iface.get("protocol") not in VALID_PROTOCOLS:
        problems.append("invalid interface.protocol")
    elif iface.get("bus_interface") not in PROTOCOL_ALLOWED_BUSES[iface["protocol"]]:
        problems.append("invalid interface.bus_interface for protocol")

    if product.get("form_factor") not in VALID_FORM_FACTORS:
        problems.append("invalid form_factor")
    if product.get("media_type") not in VALID_MEDIA_TYPES:
        problems.append("invalid media_type")

    cap_norm, cap_err = validate_capacity(product.get("capacity"))
    if cap_err:
        problems.append(f"capacity error: {cap_err}")
    elif cap_norm is not None and product.get("capacity", {}).get("exact_label") != cap_norm["exact_label"]:
        problems.append("capacity exact_label mismatch")

    if product.get("license_state") not in ALL_LICENSE_STATES:
        problems.append("invalid license_state")

    if product.get("published") is True:
        if product.get("license_state") not in APPROVED_LICENSE_STATES:
            problems.append("published product requires approved license_state")
        curation = product.get("curation")
        if (
            not isinstance(curation, dict)
            or not str(curation.get("curated_by") or "").strip()
            or curation.get("curation_status") not in VALID_CURATION_STATUSES
            or not _is_iso_utc(curation.get("curated_at"))
        ):
            problems.append("published product requires valid curation")

    return problems


@dataclass
class StorageCatalogStore:
    """In-memory reference store for UAD Storage Catalog v1."""

    products: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        manufacturer_id = str(operation.get("manufacturer_id") or "").strip()
        family_id = str(operation.get("family_id") or "").strip()
        model_slug = str(operation.get("model_slug") or "").strip().lower()
        effective_name = str(operation.get("effective_name") or "").strip()
        registered_at = operation.get("registered_at")
        if (
            not manufacturer_id
            or not family_id
            or not model_slug
            or not effective_name
            or not _is_iso_utc(registered_at)
        ):
            return _refusal("invalid_product_shape")

        protocol = operation.get("protocol")
        bus_interface = operation.get("bus_interface")
        interface_spec = operation.get("interface_spec")
        if protocol not in VALID_PROTOCOLS or bus_interface not in VALID_BUS_INTERFACES:
            return _refusal("invalid_product_shape")
        if bus_interface not in PROTOCOL_ALLOWED_BUSES[protocol]:
            return _refusal("invalid_interface_combination")
        if interface_spec is not None and (not isinstance(interface_spec, str) or not interface_spec.strip()):
            return _refusal("invalid_product_shape")

        form_factor = operation.get("form_factor")
        media_type = operation.get("media_type", "unknown")
        if form_factor not in VALID_FORM_FACTORS or media_type not in VALID_MEDIA_TYPES:
            return _refusal("invalid_product_shape")

        capacity, cap_error = validate_capacity(operation.get("capacity"))
        if cap_error or capacity is None:
            return _refusal(cap_error or "invalid_capacity_shape")

        license_state = operation.get("license_state")
        if license_state not in ALL_LICENSE_STATES or license_state == "restricted_scrape":
            return _refusal("unapproved_license_state")

        evidence, ev_error = _validate_evidence_list(operation.get("evidence"))
        if ev_error or evidence is None:
            return _refusal(ev_error or "invalid_evidence_shape")

        if license_state in APPROVED_LICENSE_STATES and any(
            item["license_state"] not in APPROVED_LICENSE_STATES for item in evidence
        ):
            return _refusal("unapproved_license_state")

        spec_claims, spec_error = _validate_spec_claims(operation.get("spec_claims"))
        if spec_error or spec_claims is None:
            return _refusal(spec_error or "invalid_product_shape")

        part_refs, part_error = _validate_part_references(operation.get("part_references"))
        if part_error or part_refs is None:
            return _refusal(part_error or "invalid_product_shape")

        hardware_revision = operation.get("hardware_revision")
        if hardware_revision is not None and (not isinstance(hardware_revision, str) or not hardware_revision.strip()):
            return _refusal("invalid_product_shape")

        product_id = _product_id(
            manufacturer_id=manufacturer_id,
            model_slug=model_slug,
            protocol=protocol,
            bus_interface=bus_interface,
            form_factor=form_factor,
            advertised_bytes=capacity["advertised_bytes"],
        )
        if product_id in self.products:
            return _refusal("duplicate_product")

        publish_requested = bool(operation.get("published", False))
        if publish_requested and license_state not in APPROVED_LICENSE_STATES:
            return _refusal("unapproved_license_state")

        curation_input = operation.get("curation")
        curation: dict[str, Any] | None = None
        if publish_requested:
            if not isinstance(curation_input, dict):
                return _refusal("curation_required")
            curated_by = str(curation_input.get("curated_by") or "").strip()
            curation_status = curation_input.get("curation_status")
            curated_at = curation_input.get("curated_at")
            if not curated_by or curation_status not in VALID_CURATION_STATUSES or not _is_iso_utc(curated_at):
                return _refusal("curation_required")
            curation = {
                "curated_by": curated_by,
                "curation_status": curation_status,
                "curated_at": curated_at,
            }

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "product": {
                "product_id": product_id,
                "manufacturer_id": manufacturer_id,
                "family_id": family_id,
                "model_slug": model_slug,
                "effective_name": effective_name,
                "registered_at": registered_at,
                "interface": {
                    "protocol": protocol,
                    "bus_interface": bus_interface,
                    "interface_spec": interface_spec,
                },
                "form_factor": form_factor,
                "media_type": media_type,
                "capacity": capacity,
                "hardware_revision": hardware_revision,
                "revision_status": "verified" if hardware_revision else "unresolved",
                "part_references": part_refs,
                "spec_claims": spec_claims,
                "revision_claims": [],
                "license_state": license_state,
                "evidence": evidence,
                "published": publish_requested,
                "curation": curation,
            },
        }
        self.products[product_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def publish_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("product_id") or "")
        record = self.products.get(product_id)
        if record is None:
            return _refusal("unknown_product")

        if record["product"]["license_state"] not in APPROVED_LICENSE_STATES:
            return _refusal("unapproved_license_state")

        curated_by = str(operation.get("curated_by") or "").strip()
        curation_status = operation.get("curation_status")
        curated_at = operation.get("curated_at")
        if not curated_by or curation_status not in VALID_CURATION_STATUSES or not _is_iso_utc(curated_at):
            return _refusal("curation_required")

        record["product"]["published"] = True
        record["product"]["curation"] = {
            "curated_by": curated_by,
            "curation_status": curation_status,
            "curated_at": curated_at,
        }
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_revision_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("product_id") or "")
        record = self.products.get(product_id)
        if record is None:
            return _refusal("unknown_product")

        claim, err = _validate_revision_claim(operation.get("claim"))
        if err or claim is None:
            return _refusal(err or "invalid_revision_claim")

        claims = record["product"]["revision_claims"]
        for index, existing in enumerate(claims):
            if (existing["source_id"], existing["claim_id"]) == (claim["source_id"], claim["claim_id"]):
                claims[index] = claim
                return {"disposition": "accepted", "reason": "ok", "record": record}
        claims.append(claim)
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_part_reference(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("product_id") or "")
        record = self.products.get(product_id)
        if record is None:
            return _refusal("unknown_product")

        part_number = str(operation.get("part_number") or "").strip()
        source_id = str(operation.get("source_id") or "").strip()
        recorded_at = operation.get("recorded_at")
        if not part_number or not source_id or not _is_iso_utc(recorded_at):
            return _refusal("invalid_product_shape")

        record["product"]["part_references"].append({
            "part_number": part_number,
            "source_id": source_id,
            "recorded_at": recorded_at,
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def find_products(
        self,
        *,
        protocol: str | None = None,
        form_factor: str | None = None,
        advertised_bytes: int | None = None,
    ) -> list[dict[str, Any]]:
        matches: list[dict[str, Any]] = []
        for record in self.products.values():
            prod = record["product"]
            if protocol is not None and prod["interface"]["protocol"] != protocol:
                continue
            if form_factor is not None and prod["form_factor"] != form_factor:
                continue
            if advertised_bytes is not None and prod["capacity"]["advertised_bytes"] != advertised_bytes:
                continue
            matches.append(record)
        return matches

    def revision_claims_for(
        self,
        product_id: str,
        *,
        revision_scope: str | None = None,
        revision_id: str | None = None,
        at: str | None = None,
    ) -> list[dict[str, Any]]:
        record = self.products.get(product_id)
        if record is None:
            return []
        result: list[dict[str, Any]] = []
        for claim in record["product"]["revision_claims"]:
            if revision_scope is not None and claim["revision_scope"] != revision_scope:
                continue
            if revision_id is not None and claim["revision_id"] != revision_id:
                continue
            if at is not None:
                if claim["valid_from"] is not None and at < claim["valid_from"]:
                    continue
                if claim["valid_until"] is not None and at >= claim["valid_until"]:
                    continue
            result.append(claim)
        return result

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a storage catalog fixture operation."""
        if not isinstance(operation, dict):
            return _refusal("invalid_product_shape")

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return _refusal("forbidden_target_collection")

        source_bytes_keys = find_source_bytes_keys(operation)
        if source_bytes_keys:
            return _refusal("unapproved_source_bytes", source_bytes_keys)

        live_health_keys = find_live_health_keys(operation)
        if live_health_keys:
            return _refusal("forbidden_live_health_data", live_health_keys)

        unit_keys = find_forbidden_unit_keys(operation)
        if unit_keys:
            return _refusal("forbidden_unit_or_tenant_identifier", unit_keys)

        op_type = operation.get("operation", "register_product")
        if op_type == "register_product":
            return self.register_product(operation)
        if op_type == "publish_product":
            return self.publish_product(operation)
        if op_type == "record_revision_claim":
            return self.record_revision_claim(operation)
        if op_type == "record_part_reference":
            return self.record_part_reference(operation)
        return _refusal("unknown_operation")
