"""Reference validator for UAD USB Identifiers v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

from usb_ids import (
    DEVICE_CLASS_SCOPES,
    TRANSPORT_MODES,
    decode_bcd_release,
    normalize_bcd_device,
    normalize_hex_field,
    to_canonical_identifier,
)

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
USB_NAMESPACE = uuid.UUID("3e8f1c6d-7a4b-4f2e-9d5a-1c8e3b7f6a42")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_RIGHTS = {"cleared", "synthetic"}
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

FORBIDDEN_KEYS = {
    "tenant_id",
    "user_id",
    "device_id",
    "device_uuid",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "hostname",
    "mac_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "raw_value",
    "raw_payload",
    "serial_number",
    "unit_serial",
    "physical_serial",
    "i_serial_number",
    "iserial",
    "iserialnumber",
    "bus_number",
    "port_number",
    "bus_port",
    "device_path",
    "bus_address",
    "physical_location",
    "usb_path",
    "sysfs_path",
}

VALID_INTERFACE_CONTEXT_KEYS = {
    "interface_number",
    "interface_class",
    "interface_subclass",
    "interface_protocol",
}


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit, serial, bus-port, user or raw-observation keys.

    Exact names from the universal hardware catalog model plus USB-specific
    iSerial and bus/port/path keys, and any key whose name contains
    ``serial`` at any depth.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in FORBIDDEN_KEYS or "serial" in key.lower():
                if value is not None:
                    found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class UsbIdentifierStore:
    """In-memory reference store: normalization, raw evidence, model identity."""

    identities: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a usb-identifiers fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "normalize_usb_identity")
        if op_type == "normalize_usb_identity":
            return self.normalize_usb_identity(operation)
        if op_type == "register_usb_identity":
            return self.register_usb_identity(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def _normalize_fields(
        self, request: dict[str, Any]
    ) -> dict[str, Any]:
        """Normalize the identity fields; failures come back as refusal records."""
        vendor = request.get("usb_vendor_id")
        product = request.get("usb_product_id")
        if not isinstance(vendor, str) or not isinstance(product, str):
            if isinstance(vendor, str) and not isinstance(product, str):
                return {
                    "disposition": "refused",
                    "reason": "vendor_only_does_not_resolve",
                }
            return {"disposition": "refused", "reason": "missing_usb_identity_fields"}
        try:
            vendor_norm = normalize_hex_field(vendor, "usb_vendor_id")
            product_norm = normalize_hex_field(product, "usb_product_id")
        except ValueError as error:
            return {
                "disposition": "refused",
                "reason": f"invalid_usb_hex_field:{error.args[0]}",
            }
        if vendor_norm == "0000":
            return {
                "disposition": "refused",
                "reason": "invalid_usb_vendor_identifier:zero_vid",
            }
        if product_norm == "0000":
            return {
                "disposition": "refused",
                "reason": "invalid_usb_product_identifier:zero_pid",
            }

        fields: dict[str, Any] = {}
        for key, width in (
            ("b_device_class", 2),
            ("b_device_subclass", 2),
            ("b_device_protocol", 2),
        ):
            raw = request.get(key)
            if raw is not None:
                try:
                    fields[key] = normalize_hex_field(raw, key, width=width)
                except ValueError as error:
                    return {
                        "disposition": "refused",
                        "reason": f"invalid_usb_hex_field:{error.args[0]}",
                    }
            else:
                fields[key] = None

        bcd_raw = request.get("bcd_device")
        bcd_norm: str | None = None
        if bcd_raw is not None:
            try:
                bcd_norm = normalize_bcd_device(bcd_raw)
            except ValueError as error:
                return {
                    "disposition": "refused",
                    "reason": f"invalid_usb_hex_field:{error.args[0]}",
                }

        return {
            "usb_vendor_id": vendor_norm,
            "usb_product_id": product_norm,
            "b_device_class": fields["b_device_class"],
            "b_device_subclass": fields["b_device_subclass"],
            "b_device_protocol": fields["b_device_protocol"],
            "bcd_device": bcd_norm,
        }

    def _raw_evidence_conflicts(
        self, normalized: dict[str, Any], raw_evidence: Any
    ) -> str | None:
        """Return the first field whose raw evidence contradicts the normalized value."""
        if raw_evidence is None:
            return None
        if not isinstance(raw_evidence, dict):
            return "raw_evidence"
        for field, raw in raw_evidence.items():
            if field not in (
                "usb_vendor_id",
                "usb_product_id",
                "b_device_class",
                "b_device_subclass",
                "b_device_protocol",
                "bcd_device",
            ):
                return field
            expected = normalized.get(field)
            if expected is None:
                return field
            width = 2 if field.startswith("b_device") else 4
            try:
                actual = normalize_hex_field(raw, field, width=width)
            except ValueError:
                return field
            if actual != expected:
                return field
        return None

    def _validate_interface_contexts(self, value: Any) -> Any:
        """Validate optional interface contexts; they never drive identity.

        Returns a normalized context list or a refusal record.
        """
        if value is None:
            return []
        if not isinstance(value, list):
            return {"disposition": "refused", "reason": "invalid_interface_contexts"}
        contexts: list[dict[str, Any]] = []
        for context in value:
            if not isinstance(context, dict):
                return {"disposition": "refused", "reason": "invalid_interface_contexts"}
            unknown = set(context) - VALID_INTERFACE_CONTEXT_KEYS
            if unknown:
                return {"disposition": "refused", "reason": "invalid_interface_contexts"}
            normalized: dict[str, Any] = {}
            for key in VALID_INTERFACE_CONTEXT_KEYS:
                raw = context.get(key)
                if raw is None:
                    normalized[key] = None
                    continue
                try:
                    if key == "interface_number":
                        if not isinstance(raw, str) or not raw.isdigit():
                            return {
                                "disposition": "refused",
                                "reason": "invalid_interface_contexts",
                            }
                        normalized[key] = int(raw)
                    else:
                        normalized[key] = normalize_hex_field(raw, key, width=2)
                except ValueError:
                    return {"disposition": "refused", "reason": "invalid_interface_contexts"}
            contexts.append(normalized)
        return contexts

    def normalize_usb_identity(self, request: dict[str, Any]) -> dict[str, Any]:
        """Normalize raw USB fields and return the canonical identifier."""
        outcome = self._normalize_fields(request)
        if "disposition" in outcome:
            return outcome
        canonical = to_canonical_identifier(
            outcome["usb_vendor_id"], outcome["usb_product_id"]
        )
        bcd = outcome["bcd_device"]
        raw_evidence = {
            key: request[key]
            for key in (
                "usb_vendor_id",
                "usb_product_id",
                "b_device_class",
                "b_device_subclass",
                "b_device_protocol",
                "bcd_device",
            )
            if request.get(key) is not None
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "usb_vendor_id": outcome["usb_vendor_id"],
                "usb_product_id": outcome["usb_product_id"],
                "b_device_class": outcome["b_device_class"],
                "b_device_subclass": outcome["b_device_subclass"],
                "b_device_protocol": outcome["b_device_protocol"],
                "bcd_device": bcd,
                "bcd_device_release": decode_bcd_release(bcd) if bcd else None,
                "canonical_identifier": canonical,
                "raw_evidence": raw_evidence,
            },
        }

    def register_usb_identity(self, request: dict[str, Any]) -> dict[str, Any]:
        """Store a USB identity with raw evidence, rights-cleared provenance and a
        stable model identity that never merges shared PIDs across contexts."""
        outcome = self._normalize_fields(request)
        if "disposition" in outcome:
            return outcome

        conflict = self._raw_evidence_conflicts(outcome, request.get("raw_evidence"))
        if conflict is not None:
            return {
                "disposition": "refused",
                "reason": "normalization_contradiction",
                "field": conflict,
            }

        interface_contexts = self._validate_interface_contexts(
            request.get("interface_contexts")
        )
        if isinstance(interface_contexts, dict) and "disposition" in interface_contexts:
            return interface_contexts

        evidence = request.get("evidence", [])
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_rights_evidence"}
        for item in evidence:
            if not isinstance(item, dict):
                return {"disposition": "refused", "reason": "invalid_rights_evidence"}
            rights = item.get("rights")
            if rights not in VALID_RIGHTS:
                return {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}
            if rights == "cleared" and (
                item.get("terms") is None or not str(item["terms"]).strip()
            ):
                return {"disposition": "refused", "reason": "cleared_rights_require_terms"}
            if not _is_iso_utc(item.get("retrieved_at")):
                return {"disposition": "refused", "reason": "invalid_rights_evidence"}
            if not str(item.get("kind", "")).strip() or not str(item.get("source", "")).strip():
                return {"disposition": "refused", "reason": "invalid_rights_evidence"}

        claims_in = request.get("claims", [])
        if not isinstance(claims_in, list):
            return {"disposition": "refused", "reason": "invalid_claims_shape"}
        validated_claims: list[dict[str, Any]] = []
        for idx, claim in enumerate(claims_in, 1):
            origin = claim.get("claim_origin")
            if origin not in VALID_CLAIM_ORIGINS:
                return {"disposition": "refused", "reason": "invalid_claim_origin"}
            if not _is_iso_utc(claim.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_claim_timestamp"}
            validated_claims.append(
                {
                    "claim_id": str(claim.get("claim_id") or f"claim-{idx}"),
                    "field": str(claim["field"]),
                    "value": claim.get("value"),
                    "claim_origin": origin,
                    "source_id": str(claim["source_id"]),
                    "recorded_at": claim["recorded_at"],
                }
            )

        transport_mode = request.get("transport_mode", "unresolved")
        if transport_mode not in TRANSPORT_MODES:
            return {"disposition": "refused", "reason": "invalid_transport_mode"}
        firmware_mode = request.get("firmware_mode", "unresolved")
        if firmware_mode not in TRANSPORT_MODES:
            return {"disposition": "refused", "reason": "invalid_firmware_mode"}

        device_class = outcome["b_device_class"]
        if device_class == "00":
            class_scope = "interface_defined"
        elif device_class is not None:
            class_scope = "device"
        else:
            class_scope = "unresolved"

        canonical = to_canonical_identifier(
            outcome["usb_vendor_id"], outcome["usb_product_id"]
        )
        model_key = (
            f"{outcome['usb_vendor_id']}|{outcome['usb_product_id']}|"
            f"{device_class or ''}|{outcome['b_device_subclass'] or ''}|"
            f"{outcome['b_device_protocol'] or ''}|{outcome['bcd_device'] or ''}"
        )
        device_model_id = str(uuid.uuid5(USB_NAMESPACE, model_key))

        raw_evidence = {
            key: request[key]
            for key in (
                "usb_vendor_id",
                "usb_product_id",
                "b_device_class",
                "b_device_subclass",
                "b_device_protocol",
                "bcd_device",
            )
            if request.get(key) is not None
        }

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "usb_identity": {
                "device_model_id": device_model_id,
                "canonical_identifier": canonical,
                "usb_vendor_id": outcome["usb_vendor_id"],
                "usb_product_id": outcome["usb_product_id"],
                "b_device_class": outcome["b_device_class"],
                "b_device_subclass": outcome["b_device_subclass"],
                "b_device_protocol": outcome["b_device_protocol"],
                "device_class_scope": class_scope,
                "bcd_device": outcome["bcd_device"],
                "bcd_device_release": (
                    decode_bcd_release(outcome["bcd_device"])
                    if outcome["bcd_device"]
                    else None
                ),
                "transport_mode": transport_mode,
                "firmware_mode": firmware_mode,
                "interface_contexts": interface_contexts,
                "raw_evidence": raw_evidence,
                "evidence": [dict(item) for item in evidence],
                "claims": validated_claims,
            },
        }
        self.identities[device_model_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }
