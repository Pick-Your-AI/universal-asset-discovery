"""Reference contract, validator, and store for UAD Memory Catalog v1 (#588).

Describes product-level memory specifications (memory technology, module
family, capacity with explicit byte units, distinct MT/s transfer rate and
MHz I/O clock frequency, form factor, and ECC claim) in ``hardware_catalog``
without individual stick serials or user/device observations.

Core invariants:

* MT/s and MHz are distinct: transfer rate is strictly in ``MT/s`` and I/O bus
  clock frequency is strictly in ``MHz``. DDR/LPDDR entries where MHz is
  mislabelled as the MT/s transfer rate (or units are swapped) are refused.
* Byte units are explicit: numeric capacities require an explicit byte unit
  (IEC binary ``B/KiB/MiB/GiB/TiB`` or SI decimal ``KB/MB/GB/TB``). Bit units
  (e.g. ``Gb``, ``Gibit``), rate units, and missing units are refused.
* Unknown ECC stays unasserted: when ECC support is unknown or omitted,
  ``ecc_claim`` records ``support="unknown"``, ``asserted=False``, and
  ``verification_state="unknown"``.
* Collection boundary & licensing: stick serials, device/tenant/slot keys,
  raw observations, and unapproved source bytes are refused at any depth.
  Unproven specs and licensing states remain explicit; publication requires
  both curation and cleared rights.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
CANONICAL_CLASS_ID = "hw.class.memory.dram"
ENTITY_ROLE = "constituent_component"
MEMORY_NAMESPACE = uuid.UUID("4f8c2a19-7d3e-4b65-a1c8-9e2d4f6a8013")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_MEMORY_TECHNOLOGIES = frozenset({
    "DDR3",
    "DDR4",
    "DDR5",
    "LPDDR4",
    "LPDDR4X",
    "LPDDR5",
    "LPDDR5X",
    "GDDR6",
    "GDDR6X",
    "HBM2",
    "HBM2E",
    "HBM3",
    "SDRAM",
    "SRAM",
    "unknown",
})

DDR_DOUBLE_RATE_TECHNOLOGIES = frozenset({
    "DDR3",
    "DDR4",
    "DDR5",
    "LPDDR4",
    "LPDDR4X",
    "LPDDR5",
    "LPDDR5X",
})

SOCKETED_FORM_FACTORS = frozenset({
    "DIMM",
    "UDIMM",
    "RDIMM",
    "LRDIMM",
    "SODIMM",
    "CAMM2",
    "LPCAMM2",
    "MRDIMM",
})

SOLDERED_FORM_FACTORS = frozenset({
    "soldered_on_board",
    "soldered_on_package",
})

VALID_FORM_FACTORS = SOCKETED_FORM_FACTORS | SOLDERED_FORM_FACTORS | frozenset({"unknown"})
VALID_MOUNTING_TYPES = frozenset({"socketed", "soldered", "unknown"})

VALID_ECC_SUPPORTS = frozenset({"ecc", "non_ecc", "on_die_ecc_only", "unknown"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_CURATION_STATUSES = frozenset({"curated", "disputed"})

APPROVED_LICENSE_STATES = frozenset({
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
})
QUARANTINED_LICENSE_STATES = frozenset({"unknown_license"})
REJECTED_LICENSE_STATES = frozenset({"unapproved_proprietary", "restricted_scrape"})

BYTE_UNIT_TABLE: dict[str, tuple[str, int, int]] = {
    "B": ("IEC_binary", 2, 1),
    "KiB": ("IEC_binary", 2, 1024),
    "MiB": ("IEC_binary", 2, 1024**2),
    "GiB": ("IEC_binary", 2, 1024**3),
    "TiB": ("IEC_binary", 2, 1024**4),
    "KB": ("SI_decimal", 10, 1000),
    "MB": ("SI_decimal", 10, 1000**2),
    "GB": ("SI_decimal", 10, 1000**3),
    "TB": ("SI_decimal", 10, 1000**4),
}

FORBIDDEN_KEYS = frozenset({
    "serial_number",
    "stick_serial",
    "module_serial",
    "dimm_serial",
    "unit_serial",
    "physical_serial",
    "unit_id",
    "physical_unit",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "installed_at",
    "slot_id",
    "dimm_slot",
    "slot_location",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
    "raw_observation_payload",
})

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install", "tenant", "device")

SPEED_GRADE_MHZ_MISLABEL_RE = re.compile(
    r"^\s*(\d+(?:\.\d+)?)\s*mhz\b",
    re.IGNORECASE,
)
ANY_MHZ_TOKEN_RE = re.compile(r"\b\d+(?:\.\d+)?\s*mhz\b", re.IGNORECASE)


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _is_positive_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect stick serial, device, tenant, or installation keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if (
                lowered in FORBIDDEN_KEYS
                or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)
            ) and value is not None:
                found.append(str(key))
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _memory_product_id(manufacturer_id: str, module_family: str, model_slug: str) -> str:
    return str(
        uuid.uuid5(
            MEMORY_NAMESPACE,
            f"{manufacturer_id}\x1f{module_family}\x1f{model_slug}",
        )
    )


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"disposition": "refused", "reason": reason}
    result.update(extra)
    return result


def _validate_evidence(evidence: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(evidence, list) or not evidence:
        return None, "missing_evidence"
    validated: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict) or not str(item.get("source_id") or "").strip():
            return None, "invalid_evidence_shape"
        if not _is_iso_utc(item.get("recorded_at")):
            return None, "invalid_evidence_shape"
        validated.append({
            "source_id": str(item["source_id"]).strip(),
            "source_type": str(item.get("source_type") or "catalog_entry").strip(),
            "recorded_at": item["recorded_at"],
        })
    return validated, None


def _validate_licensing(operation: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    if operation.get("raw_source_bytes") is not None or operation.get("publish_source_bytes") is True:
        return None, "unapproved_source_bytes_or_license"

    licensing = operation.get("licensing")
    if not isinstance(licensing, dict):
        return None, "missing_licensing"
    if licensing.get("raw_source_bytes") is not None or licensing.get("publish_source_bytes") is True:
        return None, "unapproved_source_bytes_or_license"
    if licensing.get("source_bytes_published") is True:
        return None, "unapproved_source_bytes_or_license"

    license_state = licensing.get("license_state")
    if license_state in REJECTED_LICENSE_STATES:
        return None, "unapproved_source_bytes_or_license"
    if license_state in APPROVED_LICENSE_STATES:
        if licensing.get("rights_cleared") is not True:
            return None, "unapproved_source_bytes_or_license"
        rights_cleared = True
    elif license_state in QUARANTINED_LICENSE_STATES:
        if licensing.get("rights_cleared") is True:
            return None, "unapproved_source_bytes_or_license"
        rights_cleared = False
    else:
        return None, "unapproved_source_bytes_or_license"

    provenance = licensing.get("provenance")
    if not isinstance(provenance, dict):
        return None, "incomplete_licensing_provenance"
    for field_name in ("source_id", "source_type", "rights_basis"):
        if not isinstance(provenance.get(field_name), str) or not provenance[field_name].strip():
            return None, "incomplete_licensing_provenance"
    if not _is_iso_utc(provenance.get("recorded_at")):
        return None, "incomplete_licensing_provenance"

    return {
        "license_state": license_state,
        "rights_cleared": rights_cleared,
        "source_bytes_published": False,
        "provenance": {
            "source_id": provenance["source_id"].strip(),
            "source_type": provenance["source_type"].strip(),
            "rights_basis": provenance["rights_basis"].strip(),
            "recorded_at": provenance["recorded_at"],
        },
    }, None


def _validate_capacity(raw_capacity: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw_capacity, dict):
        return None, "incompatible_capacity_unit"

    verification_state = raw_capacity.get("verification_state", "unverified")
    if verification_state not in VALID_VERIFICATION_STATES:
        return None, "invalid_capacity"

    value = raw_capacity.get("value")
    unit = raw_capacity.get("unit")

    if verification_state == "unknown" and value is None and unit is None:
        return {
            "value": None,
            "unit": None,
            "unit_standard": "unknown",
            "byte_base": None,
            "capacity_bytes": None,
            "verification_state": "unknown",
        }, None

    if not isinstance(unit, str) or unit not in BYTE_UNIT_TABLE:
        return None, "incompatible_capacity_unit"

    if not _is_positive_number(value):
        return None, "invalid_capacity"

    unit_standard, byte_base, multiplier = BYTE_UNIT_TABLE[unit]

    declared_standard = raw_capacity.get("unit_standard")
    if declared_standard is not None and declared_standard != unit_standard:
        return None, "incompatible_capacity_unit"

    declared_base = raw_capacity.get("byte_base")
    if declared_base is not None and (isinstance(declared_base, bool) or declared_base != byte_base):
        return None, "incompatible_capacity_unit"

    exact_bytes = value * multiplier
    if isinstance(exact_bytes, float):
        if not exact_bytes.is_integer():
            return None, "invalid_capacity"
        exact_bytes = int(exact_bytes)

    declared_bytes = raw_capacity.get("capacity_bytes")
    if declared_bytes is not None and (
        isinstance(declared_bytes, bool) or declared_bytes != exact_bytes
    ):
        return None, "incompatible_capacity_unit"

    return {
        "value": value,
        "unit": unit,
        "unit_standard": unit_standard,
        "byte_base": byte_base,
        "capacity_bytes": exact_bytes,
        "verification_state": verification_state,
    }, None


def _validate_speed(raw_speed: Any, technology: str) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw_speed, dict):
        return None, "invalid_speed_notation"

    # Reject raw ambiguous speed strings that report MHz as the module speed
    raw_notation = raw_speed.get("raw_notation")
    if isinstance(raw_notation, str) and SPEED_GRADE_MHZ_MISLABEL_RE.match(raw_notation):
        return None, "mislabelled_mhz_speed"

    raw_transfer = raw_speed.get("transfer_rate")
    if not isinstance(raw_transfer, dict):
        return None, "invalid_speed_notation"

    tr_unit = raw_transfer.get("unit")
    if tr_unit != "MT/s":
        if tr_unit == "MHz":
            return None, "mislabelled_mhz_speed"
        return None, "invalid_speed_notation"

    tr_state = raw_transfer.get("verification_state", "unverified")
    if tr_state not in VALID_VERIFICATION_STATES:
        return None, "invalid_speed_notation"
    tr_value = raw_transfer.get("value")
    if tr_state == "unknown" and tr_value is None:
        normalized_transfer = {
            "value": None,
            "unit": "MT/s",
            "verification_state": "unknown",
        }
    elif _is_positive_number(tr_value) and tr_state != "unknown":
        normalized_transfer = {
            "value": tr_value,
            "unit": "MT/s",
            "verification_state": tr_state,
        }
    else:
        return None, "invalid_speed_notation"

    raw_clock = raw_speed.get("clock_frequency")
    if raw_clock is None:
        normalized_clock = {
            "value": None,
            "unit": "MHz",
            "clock_domain": "io_bus_clock",
            "verification_state": "unknown",
        }
    elif not isinstance(raw_clock, dict):
        return None, "invalid_speed_notation"
    else:
        clk_unit = raw_clock.get("unit")
        if clk_unit != "MHz":
            return None, "mislabelled_mhz_speed"
        clk_state = raw_clock.get("verification_state", "unverified")
        if clk_state not in VALID_VERIFICATION_STATES:
            return None, "invalid_speed_notation"
        clk_value = raw_clock.get("value")
        if clk_state == "unknown" and clk_value is None:
            normalized_clock = {
                "value": None,
                "unit": "MHz",
                "clock_domain": "io_bus_clock",
                "verification_state": "unknown",
            }
        elif _is_positive_number(clk_value) and clk_state != "unknown":
            normalized_clock = {
                "value": clk_value,
                "unit": "MHz",
                "clock_domain": "io_bus_clock",
                "verification_state": clk_state,
            }
        else:
            return None, "invalid_speed_notation"

    tr_num = normalized_transfer["value"]
    clk_num = normalized_clock["value"]
    if tr_num is not None and clk_num is not None and technology in DDR_DOUBLE_RATE_TECHNOLOGIES:
        # For DDR/LPDDR, transfer_rate (MT/s) == 2 * io_bus_clock (MHz), allowing
        # standard integer rounding on 1/3 fractions such as 2133/1066 or 2666/1333.
        if abs(tr_num - 2 * clk_num) > 2:
            return None, "mislabelled_mhz_speed"

    grade_label = raw_speed.get("speed_grade_label")
    if grade_label is not None:
        if not isinstance(grade_label, str) or not grade_label.strip():
            return None, "invalid_speed_notation"
        grade_label = grade_label.strip()
        if ANY_MHZ_TOKEN_RE.search(grade_label):
            return None, "mislabelled_mhz_speed"

    return {
        "transfer_rate": normalized_transfer,
        "clock_frequency": normalized_clock,
        "speed_grade_label": grade_label,
    }, None


def _validate_ecc_claim(raw_ecc: Any) -> tuple[dict[str, Any] | None, str | None]:
    if raw_ecc is None:
        return {
            "support": "unknown",
            "asserted": False,
            "verification_state": "unknown",
        }, None

    if not isinstance(raw_ecc, dict):
        return None, "invalid_ecc_claim"

    support = raw_ecc.get("support", "unknown")
    if support not in VALID_ECC_SUPPORTS:
        return None, "invalid_ecc_claim"

    asserted_raw = raw_ecc.get("asserted")
    if asserted_raw is not None and not isinstance(asserted_raw, bool):
        return None, "invalid_ecc_claim"

    verification_state = raw_ecc.get(
        "verification_state",
        "unknown" if support == "unknown" else "unverified",
    )
    if verification_state not in VALID_VERIFICATION_STATES:
        return None, "invalid_ecc_claim"

    if support == "unknown":
        if asserted_raw is True or verification_state != "unknown":
            return None, "invalid_ecc_claim"
        return {
            "support": "unknown",
            "asserted": False,
            "verification_state": "unknown",
        }, None

    if verification_state == "unknown" or asserted_raw is False:
        return None, "invalid_ecc_claim"

    return {
        "support": support,
        "asserted": True,
        "verification_state": verification_state,
    }, None


def _validate_form_factor_and_mounting(
    form_factor: Any, mounting_type: Any
) -> tuple[tuple[str, str] | None, str | None]:
    if form_factor not in VALID_FORM_FACTORS:
        return None, "invalid_form_factor"

    if mounting_type is None:
        if form_factor in SOCKETED_FORM_FACTORS:
            resolved_mounting = "socketed"
        elif form_factor in SOLDERED_FORM_FACTORS:
            resolved_mounting = "soldered"
        else:
            resolved_mounting = "unknown"
    elif mounting_type not in VALID_MOUNTING_TYPES:
        return None, "incompatible_form_factor_mounting"
    else:
        resolved_mounting = mounting_type

    if form_factor in SOCKETED_FORM_FACTORS and resolved_mounting == "soldered":
        return None, "incompatible_form_factor_mounting"
    if form_factor in SOLDERED_FORM_FACTORS and resolved_mounting == "socketed":
        return None, "incompatible_form_factor_mounting"

    return (form_factor, resolved_mounting), None


def validate_memory_record(document: Any) -> list[str]:
    """Validate a canonical Memory Catalog record dictionary offline."""
    errors: list[str] = []
    if not isinstance(document, dict):
        return ["document must be an object"]

    forbidden = find_forbidden_keys(document)
    if forbidden:
        errors.append("forbidden keys: " + ", ".join(forbidden))

    if document.get("contract_version") != CONTRACT_VERSION:
        errors.append(f"contract_version must be {CONTRACT_VERSION!r}")
    if document.get("collection") != COLLECTION:
        errors.append(f"collection must be {COLLECTION!r}")

    product = document.get("memory_product")
    if not isinstance(product, dict):
        errors.append("memory_product must be an object")
        return errors

    if product.get("canonical_class_id") != CANONICAL_CLASS_ID:
        errors.append(f"canonical_class_id must be {CANONICAL_CLASS_ID!r}")
    if product.get("entity_role") != ENTITY_ROLE:
        errors.append(f"entity_role must be {ENTITY_ROLE!r}")

    for req_str in ("manufacturer_id", "module_family", "model_slug", "model_name"):
        if not isinstance(product.get(req_str), str) or not product[req_str].strip():
            errors.append(f"{req_str} must be a non-empty string")

    try:
        uuid.UUID(str(product.get("memory_product_id") or ""))
    except ValueError:
        errors.append("memory_product_id must be a valid UUID")

    _, ev_err = _validate_evidence(product.get("evidence"))
    if ev_err:
        errors.append(ev_err)

    rev_status = product.get("revision_status")
    rev_id = product.get("revision_id")
    if rev_status == "unresolved" and rev_id is not None:
        errors.append("unresolved revision must have null revision_id")
    elif rev_status == "verified" and (not isinstance(rev_id, str) or not rev_id.strip()):
        errors.append("verified revision must have non-empty revision_id")
    elif rev_status not in ("verified", "unresolved"):
        errors.append("revision_status must be 'verified' or 'unresolved'")

    technology = product.get("memory_technology")
    if technology not in VALID_MEMORY_TECHNOLOGIES:
        errors.append(f"invalid memory_technology: {technology!r}")

    _, ff_err = _validate_form_factor_and_mounting(
        product.get("form_factor"), product.get("mounting_type")
    )
    if ff_err:
        errors.append(ff_err)

    _, cap_err = _validate_capacity(product.get("capacity"))
    if cap_err:
        errors.append(cap_err)

    if isinstance(technology, str):
        _, spd_err = _validate_speed(product.get("speed"), technology)
        if spd_err:
            errors.append(spd_err)

    ecc_obj = product.get("ecc_claim")
    if not isinstance(ecc_obj, dict):
        errors.append("ecc_claim must be an object")
    else:
        _, ecc_err = _validate_ecc_claim(ecc_obj)
        if ecc_err:
            errors.append(ecc_err)

    licensing = product.get("licensing")
    if not isinstance(licensing, dict):
        errors.append("licensing must be an object")
    else:
        if licensing.get("source_bytes_published") is not False:
            errors.append("source_bytes_published must be false")
        if product.get("published") is True:
            if licensing.get("rights_cleared") is not True or licensing.get("license_state") not in APPROVED_LICENSE_STATES:
                errors.append("published record requires rights_cleared licensing")
            curation = product.get("curation")
            if not isinstance(curation, dict) or curation.get("curation_status") not in VALID_CURATION_STATUSES:
                errors.append("published record requires valid curation")

    return errors


@dataclass
class MemoryCatalogStore:
    """In-memory reference catalog for product-level memory records in hardware_catalog."""

    products: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_memory_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        manufacturer_id = str(operation.get("manufacturer_id") or "").strip()
        module_family = str(operation.get("module_family") or "").strip()
        model_slug = str(operation.get("model_slug") or "").strip().lower()
        model_name = str(operation.get("model_name") or "").strip()
        if not manufacturer_id or not module_family or not model_slug or not model_name:
            return _refuse("invalid_memory_product_shape")

        memory_product_id = _memory_product_id(manufacturer_id, module_family, model_slug)
        if memory_product_id in self.products:
            return _refuse("duplicate_memory_product")

        technology = operation.get("memory_technology")
        if technology not in VALID_MEMORY_TECHNOLOGIES:
            return _refuse("invalid_memory_technology")

        ff_pair, ff_err = _validate_form_factor_and_mounting(
            operation.get("form_factor"), operation.get("mounting_type")
        )
        if ff_err or ff_pair is None:
            return _refuse(ff_err or "invalid_form_factor")
        form_factor, mounting_type = ff_pair

        capacity_obj, cap_err = _validate_capacity(operation.get("capacity"))
        if cap_err or capacity_obj is None:
            return _refuse(cap_err or "incompatible_capacity_unit")

        speed_obj, spd_err = _validate_speed(operation.get("speed"), technology)
        if spd_err or speed_obj is None:
            return _refuse(spd_err or "invalid_speed_notation")

        ecc_obj, ecc_err = _validate_ecc_claim(operation.get("ecc_claim"))
        if ecc_err or ecc_obj is None:
            return _refuse(ecc_err or "invalid_ecc_claim")

        evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err or evidence is None:
            return _refuse(ev_err or "missing_evidence")

        licensing, lic_err = _validate_licensing(operation)
        if lic_err or licensing is None:
            return _refuse(lic_err or "unapproved_source_bytes_or_license")

        revision_id_raw = operation.get("revision_id")
        if isinstance(revision_id_raw, str) and revision_id_raw.strip():
            revision_status = "verified"
            revision_id: str | None = revision_id_raw.strip()
        elif revision_id_raw is None or revision_id_raw == "":
            revision_status = "unresolved"
            revision_id = None
        else:
            return _refuse("invalid_memory_product_shape")

        raw_specs = operation.get("spec_claims", [])
        if not isinstance(raw_specs, list):
            return _refuse("invalid_memory_product_shape")
        validated_specs: list[dict[str, Any]] = []
        for spec in raw_specs:
            if not isinstance(spec, dict) or not str(spec.get("field") or "").strip():
                return _refuse("invalid_memory_product_shape")
            state = spec.get("verification_state", "unverified")
            if state not in VALID_VERIFICATION_STATES:
                return _refuse("invalid_memory_product_shape")
            validated_specs.append({
                "field": str(spec["field"]).strip(),
                "value": spec.get("value"),
                "verification_state": state,
            })

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "memory_product": {
                "memory_product_id": memory_product_id,
                "canonical_class_id": CANONICAL_CLASS_ID,
                "entity_role": ENTITY_ROLE,
                "manufacturer_id": manufacturer_id,
                "module_family": module_family,
                "model_slug": model_slug,
                "model_name": model_name,
                "revision_status": revision_status,
                "revision_id": revision_id,
                "memory_technology": technology,
                "form_factor": form_factor,
                "mounting_type": mounting_type,
                "capacity": capacity_obj,
                "speed": speed_obj,
                "ecc_claim": ecc_obj,
                "part_references": [],
                "spec_claims": validated_specs,
                "evidence": evidence,
                "licensing": licensing,
                "published": False,
                "curation": None,
            },
        }
        self.products[memory_product_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def publish_memory_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("memory_product_id") or "")
        record = self.products.get(product_id)
        if record is None:
            return _refuse("unknown_memory_product")

        licensing = record["memory_product"]["licensing"]
        if (
            licensing["rights_cleared"] is not True
            or licensing["license_state"] not in APPROVED_LICENSE_STATES
            or licensing["source_bytes_published"] is not False
        ):
            return _refuse("unapproved_source_bytes_or_license")

        curated_by = str(operation.get("curated_by") or "").strip()
        curation_status = operation.get("curation_status")
        curated_at = operation.get("curated_at")
        if (
            not curated_by
            or curation_status not in VALID_CURATION_STATUSES
            or not _is_iso_utc(curated_at)
        ):
            return _refuse("curation_required")

        record["memory_product"]["published"] = True
        record["memory_product"]["curation"] = {
            "curated_by": curated_by,
            "curation_status": curation_status,
            "curated_at": curated_at,
        }
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_part_reference(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("memory_product_id") or "")
        record = self.products.get(product_id)
        if record is None:
            return _refuse("unknown_memory_product")

        part_number = str(operation.get("part_number") or "").strip()
        source_id = str(operation.get("source_id") or "").strip()
        recorded_at = operation.get("recorded_at")
        if not part_number or not source_id or not _is_iso_utc(recorded_at):
            return _refuse("invalid_part_reference")

        record["memory_product"]["part_references"].append({
            "part_number": part_number,
            "source_id": source_id,
            "recorded_at": recorded_at,
        })
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return _refuse("invalid_memory_product_shape")

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return _refuse("forbidden_target_collection")

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse("forbidden_unit_or_tenant_identifier", forbidden_fields=forbidden)

        op_type = operation.get("operation", "register_memory_product")
        if op_type == "register_memory_product":
            return self.register_memory_product(operation)
        if op_type == "publish_memory_product":
            return self.publish_memory_product(operation)
        if op_type == "record_part_reference":
            return self.record_part_reference(operation)
        return _refuse("unknown_operation")
