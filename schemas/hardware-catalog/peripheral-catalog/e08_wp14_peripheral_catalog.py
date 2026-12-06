"""Reference contract implementation and validator for UAD Peripheral Catalog v1 (#592).

Implements UAD-E08-WP14-T01:
- Describes peripheral device class, transport, optional hardware revision,
  and vendor model within ``hardware_catalog``.
- Handles composite USB interfaces without splitting products by interface
  alone: multiple interfaces map deterministically to one product identity.
- Keeps unknown models unresolved when an identifier is shared or generic
  (never guesses or auto-binds to the first registered model).
- Preserves distinct issuer evidence and rebrand attributions side-by-side.
- Enforces collection boundary (zero unit serials, device UUIDs, bus/port
  locations, user/tenant keys, or raw observations) and Decision 5A rights-
  cleared provenance with explicit unproven specs and zero source bytes.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
PERIPHERAL_NAMESPACE = uuid.UUID("4c2e9a81-7d3f-4e6a-b1c5-8f2a9d4e3b71")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX_PREFIX_RE = re.compile(r"^0[xX]")
NON_SLUG_RE = re.compile(r"[^a-z0-9]+")

VALID_TAXONOMY_REVISIONS = frozenset({"1.0.0", "1.1.0"})

DEVICE_CLASS_TO_CANONICAL: dict[str, str] = {
    "keyboard": "hw.class.peripheral.keyboard",
    "mouse": "hw.class.peripheral.mouse",
    "hub": "hw.class.peripheral.hub",
    "composite_peripheral": "hw.class.peripheral.composite",
    "wireless_receiver": "hw.class.peripheral.wireless_receiver",
    "dock": "hw.class.peripheral.dock",
    "audio": "hw.class.peripheral.audio",
    "camera": "hw.class.peripheral.camera",
    "printer": "hw.class.peripheral.printer",
    "scanner": "hw.class.peripheral.scanner",
    "smartcard_reader": "hw.class.peripheral.smartcard_reader",
    "display_accessory": "hw.class.peripheral.display_accessory",
    "storage_enclosure": "hw.class.peripheral.storage_enclosure",
    "input_controller": "hw.class.peripheral.input_controller",
    "unknown": "hw.class.unknown",
}

VALID_TRANSPORTS = frozenset({
    "usb",
    "bluetooth",
    "bluetooth_le",
    "thunderbolt",
    "ps2",
    "proprietary_rf",
    "nfc",
    "serial_uart",
    "unresolved",
})

VALID_IDENTIFIER_SHARING = frozenset({"unique", "shared", "generic"})
VALID_REVISION_STATUSES = frozenset({"verified", "unverified", "unresolved"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_RIGHTS = frozenset({"cleared", "synthetic"})
APPROVED_LICENSE_STATES = frozenset({
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
})
VALID_CLAIM_ORIGINS = frozenset({"submitted", "observed", "inferred"})
VALID_REBRAND_RELATIONSHIPS = frozenset({"original_designer", "oem_rebrander"})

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
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "raw_value",
    "raw_payload",
    "raw_observation_payload",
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
})
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")

VALID_INTERFACE_KEYS = frozenset({
    "interface_number",
    "interface_class",
    "interface_subclass",
    "interface_protocol",
    "interface_role",
})


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _slugify(value: str) -> str:
    slug = NON_SLUG_RE.sub("-", value.strip().lower()).strip("-")
    return slug


def normalize_hex_field(raw: Any, field_name: str, width: int = 4) -> str:
    """Normalize a hex field (strip, drop 0x, lowercase, zero-pad to width)."""
    if not isinstance(raw, str):
        raise ValueError(field_name)
    value = HEX_PREFIX_RE.sub("", raw.strip())
    if not re.fullmatch(rf"[0-9a-fA-F]{{1,{width}}}", value):
        raise ValueError(field_name)
    return value.lower().rjust(width, "0")


def decode_bcd_release(bcd: str) -> str | None:
    """Decode strict BCD (all nibbles 0-9) into major.minor, else None."""
    if len(bcd) != 4 or not all(ch in "0123456789" for ch in bcd):
        return None
    return f"{int(bcd[0:2]):d}.{bcd[2:4]}"


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serials, device/tenant IDs, bus/port keys, or raw observations."""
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


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"disposition": "refused", "reason": reason}
    out.update(extra)
    return out


def _validate_evidence_list(evidence: Any) -> list[dict[str, Any]] | dict[str, Any]:
    if not isinstance(evidence, list) or not evidence:
        return _refuse("missing_rights_evidence")
    validated: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict):
            return _refuse("invalid_rights_evidence")
        if item.get("publish_source_bytes") is True or item.get("raw_source_bytes") is not None:
            return _refuse("unapproved_source_bytes_or_license")
        rights = item.get("rights")
        if rights not in VALID_RIGHTS:
            return _refuse("unapproved_source_bytes_or_license")
        license_state = item.get("license_state")
        if license_state not in APPROVED_LICENSE_STATES:
            return _refuse("unapproved_source_bytes_or_license")
        terms = item.get("terms")
        if rights == "cleared" and (not isinstance(terms, str) or not terms.strip()):
            return _refuse("cleared_rights_require_terms")
        if terms is not None and not isinstance(terms, str):
            return _refuse("invalid_rights_evidence")
        issuer_id = item.get("issuer_id")
        kind = item.get("kind")
        source = item.get("source")
        if not (
            isinstance(issuer_id, str)
            and issuer_id.strip()
            and isinstance(kind, str)
            and kind.strip()
            and isinstance(source, str)
            and source.strip()
            and _is_iso_utc(item.get("retrieved_at"))
        ):
            return _refuse("invalid_rights_evidence")
        validated.append({
            "issuer_id": issuer_id.strip(),
            "kind": kind.strip(),
            "source": source.strip(),
            "rights": rights,
            "license_state": license_state,
            "terms": terms.strip() if isinstance(terms, str) else None,
            "retrieved_at": item["retrieved_at"],
            "source_bytes_published": False,
        })
    return validated


def _validate_interfaces(value: Any) -> list[dict[str, Any]] | dict[str, Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        return _refuse("invalid_interface_descriptor")
    interfaces: list[dict[str, Any]] = []
    for entry in value:
        if not isinstance(entry, dict):
            return _refuse("invalid_interface_descriptor")
        unknown = set(entry) - VALID_INTERFACE_KEYS
        if unknown:
            return _refuse("invalid_interface_descriptor")
        raw_num = entry.get("interface_number")
        if isinstance(raw_num, bool):
            return _refuse("invalid_interface_descriptor")
        if isinstance(raw_num, int):
            iface_num = raw_num
        elif isinstance(raw_num, str) and raw_num.isdigit():
            iface_num = int(raw_num)
        else:
            return _refuse("invalid_interface_descriptor")
        if iface_num < 0 or iface_num > 255:
            return _refuse("invalid_interface_descriptor")

        raw_cls = entry.get("interface_class")
        try:
            iface_cls = normalize_hex_field(raw_cls, "interface_class", width=2)
        except ValueError:
            return _refuse("invalid_interface_descriptor")

        sub_raw = entry.get("interface_subclass")
        proto_raw = entry.get("interface_protocol")
        try:
            iface_sub = (
                normalize_hex_field(sub_raw, "interface_subclass", width=2)
                if sub_raw is not None
                else None
            )
            iface_proto = (
                normalize_hex_field(proto_raw, "interface_protocol", width=2)
                if proto_raw is not None
                else None
            )
        except ValueError:
            return _refuse("invalid_interface_descriptor")

        role = entry.get("interface_role")
        if role is not None and (not isinstance(role, str) or not role.strip()):
            return _refuse("invalid_interface_descriptor")

        interfaces.append({
            "interface_number": iface_num,
            "interface_class": iface_cls,
            "interface_subclass": iface_sub,
            "interface_protocol": iface_proto,
            "interface_role": role.strip() if isinstance(role, str) else None,
        })
    return interfaces


def _merge_interfaces(
    existing: list[dict[str, Any]], incoming: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Merge interface descriptors deterministically without duplicating identical entries."""
    seen = {
        (
            item["interface_number"],
            item["interface_class"],
            item["interface_subclass"],
            item["interface_protocol"],
            item["interface_role"],
        )
        for item in existing
    }
    merged = [dict(item) for item in existing]
    for item in incoming:
        key = (
            item["interface_number"],
            item["interface_class"],
            item["interface_subclass"],
            item["interface_protocol"],
            item["interface_role"],
        )
        if key not in seen:
            seen.add(key)
            merged.append(dict(item))
    merged.sort(key=lambda item: (item["interface_number"], item["interface_class"]))
    return merged


def _merge_evidence(
    existing: list[dict[str, Any]], incoming: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Preserve distinct issuer evidence without duplicating identical records."""
    seen = {
        (item["issuer_id"], item["kind"], item["source"], item["retrieved_at"])
        for item in existing
    }
    merged = [dict(item) for item in existing]
    for item in incoming:
        key = (item["issuer_id"], item["kind"], item["source"], item["retrieved_at"])
        if key not in seen:
            seen.add(key)
            merged.append(dict(item))
    return merged


@dataclass
class PeripheralCatalogStore:
    """In-memory reference store for peripheral catalog identities and resolution."""

    products: dict[str, dict[str, Any]] = field(default_factory=dict)
    unresolved_entries: list[dict[str, Any]] = field(default_factory=list)
    identifier_index: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    shared_identifiers: set[tuple[str, str]] = field(default_factory=set)
    rebrand_index: dict[tuple[str, str, str, str], list[str]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a peripheral-catalog operation."""
        if not isinstance(operation, dict):
            return _refuse("invalid_operation_payload")

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return _refuse("forbidden_target_collection")

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse("forbidden_unit_or_tenant_identifier", forbidden_fields=forbidden)

        if operation.get("raw_source_bytes") is not None or operation.get("publish_source_bytes") is True:
            return _refuse("unapproved_source_bytes_or_license")

        op_type = operation.get("operation", "register_peripheral")
        if op_type == "register_peripheral":
            return self.register_peripheral(operation)
        if op_type == "attach_interfaces":
            return self.attach_interfaces(operation)
        if op_type == "record_rebrand_attribution":
            return self.record_rebrand_attribution(operation)
        if op_type == "resolve_peripheral":
            return self.resolve_peripheral(operation)
        return _refuse("unknown_operation")

    def _extract_identity(self, request: dict[str, Any]) -> dict[str, Any]:
        """Normalize transport and identifier fields."""
        raw_transport = request.get("transport")
        if raw_transport is None:
            if request.get("usb_vendor_id") is not None or request.get("usb_product_id") is not None:
                transport = "usb"
            else:
                transport = "unresolved"
        elif isinstance(raw_transport, str):
            transport = raw_transport.strip().lower()
        else:
            return _refuse("invalid_transport")

        if transport not in VALID_TRANSPORTS:
            return _refuse("invalid_transport")

        usb_descriptor: dict[str, Any] | None = None
        raw_evidence: dict[str, str] = {}
        identifier_namespace: str
        canonical_identifier: str

        if transport == "usb":
            vid_raw = request.get("usb_vendor_id")
            pid_raw = request.get("usb_product_id")
            if vid_raw is None and pid_raw is None:
                return _refuse("missing_peripheral_identity_fields")
            if vid_raw is not None and pid_raw is None:
                return _refuse("vendor_only_does_not_resolve")
            if not isinstance(vid_raw, str) or not isinstance(pid_raw, str):
                field_name = "usb_vendor_id" if not isinstance(vid_raw, str) else "usb_product_id"
                return _refuse(f"invalid_usb_hex_field:{field_name}")
            try:
                vid = normalize_hex_field(vid_raw, "usb_vendor_id", width=4)
                pid = normalize_hex_field(pid_raw, "usb_product_id", width=4)
            except ValueError as exc:
                return _refuse(f"invalid_usb_hex_field:{exc.args[0]}")
            if vid == "0000":
                return _refuse("invalid_usb_vendor_identifier:zero_vid")
            if pid == "0000":
                return _refuse("invalid_usb_product_identifier:zero_pid")

            raw_evidence["usb_vendor_id"] = vid_raw
            raw_evidence["usb_product_id"] = pid_raw

            dev_fields: dict[str, str | None] = {}
            for key in ("b_device_class", "b_device_subclass", "b_device_protocol"):
                raw_val = request.get(key)
                if raw_val is not None:
                    try:
                        dev_fields[key] = normalize_hex_field(raw_val, key, width=2)
                    except ValueError as exc:
                        return _refuse(f"invalid_usb_hex_field:{exc.args[0]}")
                    raw_evidence[key] = str(raw_val)
                else:
                    dev_fields[key] = None

            bcd_raw = request.get("bcd_device")
            bcd_norm: str | None = None
            if bcd_raw is not None:
                try:
                    bcd_norm = normalize_hex_field(bcd_raw, "bcd_device", width=4)
                except ValueError as exc:
                    return _refuse(f"invalid_usb_hex_field:{exc.args[0]}")
                raw_evidence["bcd_device"] = str(bcd_raw)

            b_cls = dev_fields["b_device_class"]
            if b_cls == "00":
                class_scope = "interface_defined"
            elif b_cls is not None:
                class_scope = "device"
            else:
                class_scope = "unresolved"

            usb_descriptor = {
                "usb_vendor_id": vid,
                "usb_product_id": pid,
                "b_device_class": b_cls,
                "b_device_subclass": dev_fields["b_device_subclass"],
                "b_device_protocol": dev_fields["b_device_protocol"],
                "device_class_scope": class_scope,
                "bcd_device": bcd_norm,
                "bcd_device_release": decode_bcd_release(bcd_norm) if bcd_norm else None,
            }
            identifier_namespace = "usb"
            canonical_identifier = f"{vid}:{pid}"
        else:
            raw_id = request.get("canonical_identifier")
            if not isinstance(raw_id, str) or not raw_id.strip():
                return _refuse("missing_peripheral_identity_fields")
            ns_raw = request.get("identifier_namespace")
            if ns_raw is not None:
                if not isinstance(ns_raw, str) or not ns_raw.strip():
                    return _refuse("invalid_identifier_namespace")
                identifier_namespace = ns_raw.strip().lower()
            else:
                identifier_namespace = transport
            canonical_identifier = raw_id.strip().lower()
            raw_evidence["canonical_identifier"] = raw_id

        supplied_raw = request.get("raw_evidence")
        if supplied_raw is not None:
            if not isinstance(supplied_raw, dict):
                return _refuse("normalization_contradiction", field="raw_evidence")
            for k, v in supplied_raw.items():
                if k in ("usb_vendor_id", "usb_product_id", "bcd_device", "b_device_class", "b_device_subclass", "b_device_protocol"):
                    if usb_descriptor is None or usb_descriptor.get(k) is None:
                        return _refuse("normalization_contradiction", field=k)
                    width = 2 if k.startswith("b_device") else 4
                    try:
                        if normalize_hex_field(v, k, width=width) != usb_descriptor[k]:
                            return _refuse("normalization_contradiction", field=k)
                    except ValueError:
                        return _refuse("normalization_contradiction", field=k)
                    raw_evidence[k] = str(v)
                else:
                    return _refuse("normalization_contradiction", field=k)

        return {
            "transport": transport,
            "identifier_namespace": identifier_namespace,
            "canonical_identifier": canonical_identifier,
            "usb_descriptor": usb_descriptor,
            "raw_evidence": raw_evidence,
        }

    def register_peripheral(self, request: dict[str, Any]) -> dict[str, Any]:
        """Register a peripheral product/revision or unresolved shared-identifier entry."""
        taxonomy_rev = request.get("taxonomy_revision", "1.1.0")
        if taxonomy_rev not in VALID_TAXONOMY_REVISIONS:
            return _refuse("unknown_taxonomy_revision")

        raw_class = request.get("device_class")
        if raw_class is None:
            raw_class_str = "unknown"
        elif isinstance(raw_class, str):
            raw_class_str = raw_class.strip()
        else:
            return _refuse("invalid_device_class")

        class_key = raw_class_str.lower() if raw_class_str else "unknown"
        if class_key in DEVICE_CLASS_TO_CANONICAL and class_key != "unknown":
            device_class = class_key
            canonical_class_id = DEVICE_CLASS_TO_CANONICAL[class_key]
            classification_state = "classified"
        else:
            device_class = "unknown"
            canonical_class_id = "hw.class.unknown"
            classification_state = "unclassified"

        ident = self._extract_identity(request)
        if "disposition" in ident:
            return ident

        sharing = request.get("identifier_sharing", "unique")
        if sharing not in VALID_IDENTIFIER_SHARING:
            return _refuse("invalid_identifier_sharing")

        interfaces = _validate_interfaces(request.get("interfaces"))
        if isinstance(interfaces, dict) and "disposition" in interfaces:
            return interfaces

        evidence = _validate_evidence_list(request.get("evidence"))
        if isinstance(evidence, dict) and "disposition" in evidence:
            return evidence

        claims_in = request.get("claims", [])
        if not isinstance(claims_in, list):
            return _refuse("invalid_claims_shape")
        validated_claims: list[dict[str, Any]] = []
        for idx, claim in enumerate(claims_in, 1):
            if not isinstance(claim, dict):
                return _refuse("invalid_claims_shape")
            origin = claim.get("claim_origin")
            if origin not in VALID_CLAIM_ORIGINS:
                return _refuse("invalid_claim_origin")
            if not _is_iso_utc(claim.get("recorded_at")):
                return _refuse("invalid_claim_timestamp")
            if not str(claim.get("field", "")).strip() or not str(claim.get("source_id", "")).strip():
                return _refuse("invalid_claims_shape")
            validated_claims.append({
                "claim_id": str(claim.get("claim_id") or f"claim-{idx}"),
                "field": str(claim["field"]).strip(),
                "value": claim.get("value"),
                "claim_origin": origin,
                "source_id": str(claim["source_id"]).strip(),
                "recorded_at": claim["recorded_at"],
            })

        spec_claims_in = request.get("spec_claims", [])
        if not isinstance(spec_claims_in, list):
            return _refuse("invalid_spec_claim")
        validated_specs: list[dict[str, Any]] = []
        for spec in spec_claims_in:
            if not isinstance(spec, dict) or not str(spec.get("field", "")).strip():
                return _refuse("invalid_spec_claim")
            ver_state = spec.get("verification_state", "unverified")
            if ver_state not in VALID_VERIFICATION_STATES:
                return _refuse("invalid_spec_claim")
            unit = spec.get("unit")
            if unit is not None and not isinstance(unit, str):
                return _refuse("invalid_spec_claim")
            validated_specs.append({
                "field": str(spec["field"]).strip(),
                "value": spec.get("value"),
                "unit": unit,
                "verification_state": ver_state,
            })

        hw_rev_raw = request.get("hardware_revision")
        if hw_rev_raw is not None and not isinstance(hw_rev_raw, str):
            return _refuse("invalid_revision_state")
        hardware_revision = hw_rev_raw.strip() if isinstance(hw_rev_raw, str) and hw_rev_raw.strip() else None

        rev_status_in = request.get("revision_status")
        if hardware_revision is None:
            if rev_status_in is not None and rev_status_in != "unresolved":
                return _refuse("invalid_revision_state")
            revision_status = "unresolved"
        else:
            if rev_status_in is None:
                revision_status = "unverified"
            elif rev_status_in in ("verified", "unverified"):
                revision_status = rev_status_in
            else:
                return _refuse("invalid_revision_state")

        vendor_id_raw = request.get("vendor_id")
        vendor_id = vendor_id_raw.strip() if isinstance(vendor_id_raw, str) and vendor_id_raw.strip() else None
        vendor_name_raw = request.get("vendor_name")
        if vendor_name_raw is not None and not isinstance(vendor_name_raw, str):
            return _refuse("invalid_vendor_fields")
        vendor_name = vendor_name_raw.strip() if isinstance(vendor_name_raw, str) and vendor_name_raw.strip() else None

        vendor_model_raw = request.get("vendor_model")
        if vendor_model_raw is not None and not isinstance(vendor_model_raw, str):
            return _refuse("invalid_vendor_fields")
        vendor_model = (
            vendor_model_raw.strip()
            if isinstance(vendor_model_raw, str) and vendor_model_raw.strip()
            else None
        )

        if vendor_model is not None and vendor_id is None:
            return _refuse("missing_vendor_for_model")

        ns_key = (ident["identifier_namespace"], ident["canonical_identifier"])
        if sharing in ("shared", "generic"):
            self.shared_identifiers.add(ns_key)

        if vendor_model is None:
            # Unknown model always remains unresolved (especially when identifier is shared).
            record = {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "peripheral": {
                    "peripheral_product_id": None,
                    "taxonomy_revision": taxonomy_rev,
                    "device_class": device_class,
                    "canonical_class_id": canonical_class_id,
                    "classification_state": classification_state,
                    "raw_class_input": raw_class_str,
                    "transport": ident["transport"],
                    "identifier_namespace": ident["identifier_namespace"],
                    "canonical_identifier": ident["canonical_identifier"],
                    "identifier_sharing": sharing,
                    "usb_descriptor": ident["usb_descriptor"],
                    "interfaces": interfaces,
                    "vendor_id": vendor_id,
                    "vendor_name": vendor_name,
                    "vendor_model": None,
                    "model_slug": None,
                    "model_resolution": "unresolved",
                    "hardware_revision": hardware_revision,
                    "revision_status": revision_status,
                    "rebrand_attributions": [],
                    "spec_claims": validated_specs,
                    "raw_evidence": ident["raw_evidence"],
                    "evidence": evidence,
                    "claims": validated_claims,
                },
            }
            self.unresolved_entries.append(record)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "record": record,
            }

        model_slug = _slugify(vendor_model)
        if not model_slug:
            return _refuse("invalid_vendor_fields")

        product_key = (
            f"{ident['transport']}|{ident['identifier_namespace']}|"
            f"{ident['canonical_identifier']}|{vendor_id}|{model_slug}|"
            f"{hardware_revision or ''}"
        )
        product_id = str(uuid.uuid5(PERIPHERAL_NAMESPACE, product_key))

        if product_id in self.products:
            existing = self.products[product_id]
            p = existing["peripheral"]
            p["interfaces"] = _merge_interfaces(p["interfaces"], interfaces)
            p["evidence"] = _merge_evidence(p["evidence"], evidence)
            p["claims"].extend(validated_claims)
            p["spec_claims"].extend(validated_specs)
            if sharing in ("shared", "generic"):
                p["identifier_sharing"] = sharing
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "record": existing,
            }

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "peripheral": {
                "peripheral_product_id": product_id,
                "taxonomy_revision": taxonomy_rev,
                "device_class": device_class,
                "canonical_class_id": canonical_class_id,
                "classification_state": classification_state,
                "raw_class_input": raw_class_str,
                "transport": ident["transport"],
                "identifier_namespace": ident["identifier_namespace"],
                "canonical_identifier": ident["canonical_identifier"],
                "identifier_sharing": sharing,
                "usb_descriptor": ident["usb_descriptor"],
                "interfaces": _merge_interfaces([], interfaces),
                "vendor_id": vendor_id,
                "vendor_name": vendor_name,
                "vendor_model": vendor_model,
                "model_slug": model_slug,
                "model_resolution": "resolved",
                "hardware_revision": hardware_revision,
                "revision_status": revision_status,
                "rebrand_attributions": [],
                "spec_claims": validated_specs,
                "raw_evidence": ident["raw_evidence"],
                "evidence": evidence,
                "claims": validated_claims,
            },
        }
        self.products[product_id] = record
        id_list = self.identifier_index.setdefault(ns_key, [])
        if product_id not in id_list:
            id_list.append(product_id)
        if len(id_list) > 1:
            self.shared_identifiers.add(ns_key)
            for pid_ref in id_list:
                if self.products[pid_ref]["peripheral"]["identifier_sharing"] == "unique":
                    self.products[pid_ref]["peripheral"]["identifier_sharing"] = "shared"

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }

    def attach_interfaces(self, request: dict[str, Any]) -> dict[str, Any]:
        """Attach additional interfaces to an existing peripheral product without splitting it."""
        product_id = str(request.get("peripheral_product_id") or "").strip()
        record = self.products.get(product_id)
        if record is None:
            return _refuse("unknown_peripheral_product")

        interfaces = _validate_interfaces(request.get("interfaces"))
        if isinstance(interfaces, dict) and "disposition" in interfaces:
            return interfaces
        if not interfaces:
            return _refuse("invalid_interface_descriptor")

        evidence = _validate_evidence_list(request.get("evidence"))
        if isinstance(evidence, dict) and "disposition" in evidence:
            return evidence

        p = record["peripheral"]
        p["interfaces"] = _merge_interfaces(p["interfaces"], interfaces)
        p["evidence"] = _merge_evidence(p["evidence"], evidence)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }

    def record_rebrand_attribution(self, request: dict[str, Any]) -> dict[str, Any]:
        """Record an OEM/rebrand attribution with distinct issuer evidence."""
        product_id = str(request.get("peripheral_product_id") or "").strip()
        record = self.products.get(product_id)
        if record is None:
            return _refuse("unknown_peripheral_product")

        brand_vendor_id = str(request.get("brand_vendor_id") or "").strip()
        brand_model_name = str(request.get("brand_model_name") or "").strip()
        relationship = request.get("relationship")
        recorded_at = request.get("recorded_at")
        if (
            not brand_vendor_id
            or not brand_model_name
            or relationship not in VALID_REBRAND_RELATIONSHIPS
            or not _is_iso_utc(recorded_at)
        ):
            return _refuse("invalid_rebrand_attribution")

        brand_vendor_name_raw = request.get("brand_vendor_name")
        if brand_vendor_name_raw is not None and not isinstance(brand_vendor_name_raw, str):
            return _refuse("invalid_rebrand_attribution")
        brand_vendor_name = (
            brand_vendor_name_raw.strip()
            if isinstance(brand_vendor_name_raw, str) and brand_vendor_name_raw.strip()
            else None
        )

        evidence = _validate_evidence_list(request.get("evidence"))
        if isinstance(evidence, dict) and "disposition" in evidence:
            return evidence

        p = record["peripheral"]
        primary_issuer = evidence[0]["issuer_id"]
        p["rebrand_attributions"].append({
            "brand_vendor_id": brand_vendor_id,
            "brand_vendor_name": brand_vendor_name,
            "brand_model_name": brand_model_name,
            "relationship": relationship,
            "issuer_id": primary_issuer,
            "recorded_at": recorded_at,
        })
        p["evidence"] = _merge_evidence(p["evidence"], evidence)

        rebrand_key = (
            p["identifier_namespace"],
            p["canonical_identifier"],
            brand_vendor_id,
            _slugify(brand_model_name),
        )
        r_list = self.rebrand_index.setdefault(rebrand_key, [])
        if product_id not in r_list:
            r_list.append(product_id)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }

    def resolve_peripheral(self, request: dict[str, Any]) -> dict[str, Any]:
        """Read-only deterministic lookup against registered peripheral products."""
        ident = self._extract_identity(request)
        if "disposition" in ident:
            return ident

        interfaces = _validate_interfaces(request.get("interfaces"))
        if isinstance(interfaces, dict) and "disposition" in interfaces:
            return interfaces

        ns_key = (ident["identifier_namespace"], ident["canonical_identifier"])
        candidate_ids = list(self.identifier_index.get(ns_key, []))
        is_shared = ns_key in self.shared_identifiers or len(candidate_ids) > 1

        vendor_id_raw = request.get("vendor_id")
        vendor_id = vendor_id_raw.strip() if isinstance(vendor_id_raw, str) and vendor_id_raw.strip() else None
        vendor_model_raw = request.get("vendor_model")
        vendor_model = (
            vendor_model_raw.strip()
            if isinstance(vendor_model_raw, str) and vendor_model_raw.strip()
            else None
        )
        hw_rev_raw = request.get("hardware_revision")
        hardware_revision = (
            hw_rev_raw.strip()
            if isinstance(hw_rev_raw, str) and hw_rev_raw.strip()
            else None
        )

        if not candidate_ids:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "resolution": {
                    "outcome": "unresolved",
                    "model_resolution": "unresolved",
                    "reason_code": "no_matching_product",
                    "peripheral_product_id": None,
                    "identifier_namespace": ident["identifier_namespace"],
                    "canonical_identifier": ident["canonical_identifier"],
                    "identifier_shared": is_shared,
                    "candidate_product_ids": [],
                    "matched_interfaces": [],
                },
            }

        if vendor_model is None:
            if is_shared:
                return {
                    "disposition": "accepted",
                    "reason": "ok",
                    "collection": COLLECTION,
                    "resolution": {
                        "outcome": "unresolved",
                        "model_resolution": "unresolved",
                        "reason_code": "shared_identifier_unknown_model",
                        "peripheral_product_id": None,
                        "identifier_namespace": ident["identifier_namespace"],
                        "canonical_identifier": ident["canonical_identifier"],
                        "identifier_shared": True,
                        "candidate_product_ids": sorted(candidate_ids),
                        "matched_interfaces": [],
                    },
                }
            # Unique identifier, single product
            only_id = candidate_ids[0]
            only_product = self.products[only_id]["peripheral"]
            if hardware_revision is not None and only_product["hardware_revision"] != hardware_revision:
                return {
                    "disposition": "accepted",
                    "reason": "ok",
                    "collection": COLLECTION,
                    "resolution": {
                        "outcome": "unresolved",
                        "model_resolution": "unresolved",
                        "reason_code": "revision_mismatch",
                        "peripheral_product_id": None,
                        "identifier_namespace": ident["identifier_namespace"],
                        "canonical_identifier": ident["canonical_identifier"],
                        "identifier_shared": False,
                        "candidate_product_ids": [only_id],
                        "matched_interfaces": [],
                    },
                }
            matched_ifaces = self._match_interfaces(only_product["interfaces"], interfaces)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "resolution": {
                    "outcome": "resolved",
                    "model_resolution": "resolved",
                    "reason_code": "unique_identifier_match",
                    "peripheral_product_id": only_id,
                    "identifier_namespace": ident["identifier_namespace"],
                    "canonical_identifier": ident["canonical_identifier"],
                    "identifier_shared": False,
                    "candidate_product_ids": [only_id],
                    "matched_interfaces": matched_ifaces,
                },
            }

        target_slug = _slugify(vendor_model)
        matched_ids: list[str] = []
        for pid in candidate_ids:
            p = self.products[pid]["peripheral"]
            if hardware_revision is not None and p["hardware_revision"] != hardware_revision:
                continue
            primary_match = p["model_slug"] == target_slug and (
                vendor_id is None or p["vendor_id"] == vendor_id
            )
            rebrand_match = any(
                _slugify(attr["brand_model_name"]) == target_slug
                and (vendor_id is None or attr["brand_vendor_id"] == vendor_id)
                for attr in p["rebrand_attributions"]
            )
            if primary_match or rebrand_match:
                matched_ids.append(pid)

        if len(matched_ids) == 1:
            pid = matched_ids[0]
            matched_ifaces = self._match_interfaces(
                self.products[pid]["peripheral"]["interfaces"], interfaces
            )
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "resolution": {
                    "outcome": "resolved",
                    "model_resolution": "resolved",
                    "reason_code": "matched_by_model_and_identifier",
                    "peripheral_product_id": pid,
                    "identifier_namespace": ident["identifier_namespace"],
                    "canonical_identifier": ident["canonical_identifier"],
                    "identifier_shared": is_shared,
                    "candidate_product_ids": [pid],
                    "matched_interfaces": matched_ifaces,
                },
            }
        if len(matched_ids) > 1:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "resolution": {
                    "outcome": "ambiguous",
                    "model_resolution": "unresolved",
                    "reason_code": "ambiguous_candidates",
                    "peripheral_product_id": None,
                    "identifier_namespace": ident["identifier_namespace"],
                    "canonical_identifier": ident["canonical_identifier"],
                    "identifier_shared": is_shared,
                    "candidate_product_ids": sorted(matched_ids),
                    "matched_interfaces": [],
                },
            }

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "resolution": {
                "outcome": "unresolved",
                "model_resolution": "unresolved",
                "reason_code": "model_not_found_for_identifier",
                "peripheral_product_id": None,
                "identifier_namespace": ident["identifier_namespace"],
                "canonical_identifier": ident["canonical_identifier"],
                "identifier_shared": is_shared,
                "candidate_product_ids": sorted(candidate_ids),
                "matched_interfaces": [],
            },
        }

    @staticmethod
    def _match_interfaces(
        product_interfaces: list[dict[str, Any]],
        query_interfaces: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not query_interfaces:
            return [dict(item) for item in product_interfaces]
        product_by_key = {
            (item["interface_number"], item["interface_class"]): item
            for item in product_interfaces
        }
        matched: list[dict[str, Any]] = []
        for q in query_interfaces:
            hit = product_by_key.get((q["interface_number"], q["interface_class"]))
            if hit is not None:
                matched.append(dict(hit))
        return matched
