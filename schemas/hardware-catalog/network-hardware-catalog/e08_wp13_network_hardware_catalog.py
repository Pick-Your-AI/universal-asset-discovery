"""Reference store and validator for UAD Network Hardware Catalog v1 (#591).

Implements UAD-E08-WP13-T01:
* Distinguishes network controller chips (``controller_chip``) from physical
  network adapters (``network_adapter``) and optional board products
  (``board_product``). One shared controller chip can back multiple products
  with completely different advertised ports and modes.
* Records source-specific maximums side-by-side without collapsing differing
  source claims or conflating advertised maximums with observed link speeds.
* Tracks claimed Wi-Fi bands and modes with explicit verification states
  (``verified``, ``unverified``, ``unknown``); unproven specs stay explicit.
* Quarantines MAC-like data (MAC-48 / EUI-64 patterns or MAC/BSSID keys)
  without admitting any MAC bytes into published catalog records.
* Refuses SSIDs, observed link speeds, unit serials, tenant/device IDs, and
  unapproved source bytes or uncleared license states.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"

CONTROLLER_NAMESPACE = uuid.UUID("3d8e7a14-6b2c-4f91-8c0a-5e2b7d9a1401")
PRODUCT_NAMESPACE = uuid.UUID("8f4a2c19-7d3e-4b65-a910-4c6e8b2d5f02")
QUARANTINE_NAMESPACE = uuid.UUID("c7b2e190-5a4d-4832-9e1f-7a8b6c4d2e03")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
PCI_ID_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}(?::[0-9a-f]{4}:[0-9a-f]{4})?$")
USB_ID_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$")

# MAC-48 (colon, hyphen, Cisco dot) and EUI-64 (colon, hyphen), exact or embedded.
# Designed to avoid false positives on UUIDs (8-4-4-4-12) and ISO timestamps.
MAC_LIKE_PATTERNS = (
    re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?:$|[^0-9a-fA-F])"),
    re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}(?:$|[^0-9a-fA-F])"),
    re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}(?:$|[^0-9a-fA-F])"),
    re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{2}:){7}[0-9a-fA-F]{2}(?:$|[^0-9a-fA-F])"),
    re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{2}-){7}[0-9a-fA-F]{2}(?:$|[^0-9a-fA-F])"),
)

APPROVED_LICENSE_STATES = frozenset({
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_PRODUCT_KINDS = frozenset({"network_adapter", "board_product"})
VALID_PORT_TYPES = frozenset({
    "rj45",
    "sfp",
    "sfp_plus",
    "sfp28",
    "qsfp_plus",
    "qsfp28",
    "qsfp_dd",
    "osfp",
    "sma_antenna",
    "mhf4_antenna",
    "backplane_kr",
})
VALID_MEDIA_TYPES = frozenset({"copper", "fiber", "wireless_rf", "backplane", "multi_media"})
VALID_WIFI_BANDS = frozenset({"2.4GHz", "5GHz", "6GHz", "60GHz"})
VALID_MAXIMUM_SCOPES = frozenset({"controller_silicon", "product_advertised"})

FORBIDDEN_UNIT_OR_TENANT_KEYS = frozenset({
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
    "installation_id",
    "installed_at",
    "host_id",
    "hostname",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "raw_value",
    "raw_payload",
})
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")

MAC_LIKE_KEYS = frozenset({
    "mac_address",
    "mac",
    "bssid",
    "permanent_mac",
    "burned_in_address",
    "bia",
    "if_phys_address",
    "ether_addr",
})

FORBIDDEN_OBSERVATION_SPEC_KEYS = frozenset({
    "ssid",
    "essid",
    "wifi_ssid",
    "network_ssid",
    "observed_link_speed",
    "observed_speed_mbps",
    "current_link_speed",
    "negotiated_link_speed",
    "observed_rssi",
    "rx_bitrate",
    "tx_bitrate",
    "ip_address",
    "ipv4_address",
    "ipv6_address",
})

TAXONOMY_CLASS_BY_KIND = {
    "controller_chip": "hw.class.network.controller_chip",
    "network_adapter": "hw.class.network.adapter",
    "board_product": "hw.class.network.board_product",
}


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _contains_mac_like_string(text: str) -> bool:
    return any(rx.search(text) for rx in MAC_LIKE_PATTERNS)


def find_forbidden_unit_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, installation, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if (
                lowered in FORBIDDEN_UNIT_OR_TENANT_KEYS
                or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)
            ) and value is not None:
                found.append(str(key))
            found.extend(find_forbidden_unit_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_unit_keys(item))
    return sorted(set(found))


def find_forbidden_observation_specs(payload: Any, path: str = "") -> list[str]:
    """Recursively detect SSIDs, observed link speeds, and IP observation fields."""
    found: list[str] = []
    if isinstance(payload, dict):
        field_name = payload.get("field")
        if isinstance(field_name, str):
            norm_field = field_name.strip().lower()
            if norm_field in FORBIDDEN_OBSERVATION_SPEC_KEYS:
                found.append(f"{path}.field:{norm_field}" if path else f"field:{norm_field}")
        for key, value in payload.items():
            lowered = str(key).lower()
            subpath = f"{path}.{key}" if path else str(key)
            if lowered in FORBIDDEN_OBSERVATION_SPEC_KEYS and value is not None:
                found.append(subpath)
            found.extend(find_forbidden_observation_specs(value, subpath))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            found.extend(find_forbidden_observation_specs(item, f"{path}[{idx}]"))
    return sorted(set(found))


def find_mac_like_data(payload: Any, path: str = "") -> list[str]:
    """Recursively detect MAC-like keys, spec field names, or MAC-48/EUI-64 values."""
    found: list[str] = []
    if isinstance(payload, dict):
        field_name = payload.get("field")
        if isinstance(field_name, str) and field_name.strip().lower() in MAC_LIKE_KEYS:
            found.append(f"{path}.field:{field_name.strip().lower()}" if path else f"field:{field_name.strip().lower()}")
        for key, value in payload.items():
            lowered = str(key).lower()
            subpath = f"{path}.{key}" if path else str(key)
            if lowered in MAC_LIKE_KEYS and value is not None:
                found.append(subpath)
            found.extend(find_mac_like_data(value, subpath))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            found.extend(find_mac_like_data(item, f"{path}[{idx}]"))
    elif isinstance(payload, str):
        if _contains_mac_like_string(payload):
            found.append(path or "<root>")
    return sorted(set(found))


def _controller_id(manufacturer_id: str, controller_slug: str) -> str:
    return str(
        uuid.uuid5(CONTROLLER_NAMESPACE, f"{manufacturer_id}\x1f{controller_slug}")
    )


def _product_id(manufacturer_id: str, product_kind: str, product_slug: str) -> str:
    return str(
        uuid.uuid5(
            PRODUCT_NAMESPACE, f"{manufacturer_id}\x1f{product_kind}\x1f{product_slug}"
        )
    )


def _validate_licensing(operation: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Enforce Decision 5A rights-cleared licensing and zero unapproved source bytes."""
    if operation.get("raw_source_bytes") is not None or operation.get("publish_source_bytes") is True:
        return None, {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}

    licensing = operation.get("licensing")
    if not isinstance(licensing, dict):
        return None, {"disposition": "refused", "reason": "missing_licensing"}

    if licensing.get("publish_source_bytes") is True or licensing.get("raw_source_bytes") is not None:
        return None, {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}

    license_state = licensing.get("license_state")
    if license_state not in APPROVED_LICENSE_STATES or licensing.get("rights_cleared") is not True:
        return None, {"disposition": "refused", "reason": "unapproved_source_bytes_or_license"}

    return {
        "license_state": license_state,
        "rights_cleared": True,
        "source_bytes_published": False,
    }, None


def _validate_evidence(evidence: Any) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(evidence, list) or not evidence:
        return None, {"disposition": "refused", "reason": "missing_evidence"}
    validated: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict) or not str(item.get("source_id", "")).strip():
            return None, {"disposition": "refused", "reason": "invalid_evidence_shape"}
        if not _is_iso_utc(item.get("recorded_at")):
            return None, {"disposition": "refused", "reason": "invalid_evidence_shape"}
        validated.append({
            "source_id": str(item["source_id"]).strip(),
            "source_type": str(item.get("source_type") or "catalog_entry").strip(),
            "recorded_at": item["recorded_at"],
        })
    return validated, None


def _validate_spec_claims(claims: Any) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if claims is None:
        return [], None
    if not isinstance(claims, list):
        return None, {"disposition": "refused", "reason": "invalid_spec_claim"}
    validated: list[dict[str, Any]] = []
    for claim in claims:
        if not isinstance(claim, dict) or not str(claim.get("field", "")).strip():
            return None, {"disposition": "refused", "reason": "invalid_spec_claim"}
        state = claim.get("verification_state", "unverified")
        if state not in VALID_VERIFICATION_STATES:
            return None, {"disposition": "refused", "reason": "invalid_spec_claim"}
        validated.append({
            "field": str(claim["field"]).strip(),
            "value": claim.get("value"),
            "verification_state": state,
        })
    return validated, None


def _validate_source_maximum(
    item: Any, default_scope: str
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(item, dict):
        return None, {"disposition": "refused", "reason": "invalid_source_maximum"}
    metric = str(item.get("metric") or "").strip()
    unit = str(item.get("unit") or "").strip()
    source_id = str(item.get("source_id") or "").strip()
    value = item.get("value")
    scope = item.get("scope", default_scope)
    state = item.get("verification_state", "unverified")
    if (
        not metric
        or not unit
        or not source_id
        or isinstance(value, bool)
        or not isinstance(value, (int, float))
        or value <= 0
        or scope not in VALID_MAXIMUM_SCOPES
        or state not in VALID_VERIFICATION_STATES
        or not _is_iso_utc(item.get("recorded_at"))
    ):
        return None, {"disposition": "refused", "reason": "invalid_source_maximum"}
    return {
        "metric": metric,
        "value": value,
        "unit": unit,
        "scope": scope,
        "source_id": source_id,
        "recorded_at": item["recorded_at"],
        "verification_state": state,
    }, None


def _validate_wifi_band(item: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(item, dict):
        return None, {"disposition": "refused", "reason": "invalid_wifi_band_claim"}
    band = item.get("band")
    standards = item.get("standards")
    source_id = str(item.get("source_id") or "").strip()
    state = item.get("verification_state", "unverified")
    max_width = item.get("max_channel_width_mhz")
    streams = item.get("spatial_streams")
    if (
        band not in VALID_WIFI_BANDS
        or not isinstance(standards, list)
        or not standards
        or not all(isinstance(s, str) and s.strip() for s in standards)
        or not source_id
        or state not in VALID_VERIFICATION_STATES
        or not _is_iso_utc(item.get("recorded_at"))
    ):
        return None, {"disposition": "refused", "reason": "invalid_wifi_band_claim"}
    if max_width is not None and (isinstance(max_width, bool) or not isinstance(max_width, int) or max_width < 20):
        return None, {"disposition": "refused", "reason": "invalid_wifi_band_claim"}
    if streams is not None and (not isinstance(streams, str) or not streams.strip()):
        return None, {"disposition": "refused", "reason": "invalid_wifi_band_claim"}
    return {
        "band": band,
        "standards": [s.strip() for s in standards],
        "max_channel_width_mhz": max_width,
        "spatial_streams": streams.strip() if isinstance(streams, str) else None,
        "source_id": source_id,
        "recorded_at": item["recorded_at"],
        "verification_state": state,
    }, None


def _validate_advertised_ports(ports: Any) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(ports, list) or not ports:
        return None, {"disposition": "refused", "reason": "missing_advertised_ports"}
    validated: list[dict[str, Any]] = []
    for port in ports:
        if not isinstance(port, dict):
            return None, {"disposition": "refused", "reason": "invalid_advertised_port"}
        port_type = port.get("port_type")
        count = port.get("count")
        media_type = port.get("media_type")
        speeds = port.get("advertised_speeds_mbps")
        modes = port.get("advertised_modes", [])
        source_id = str(port.get("source_id") or "").strip()
        state = port.get("verification_state", "unverified")
        if (
            port_type not in VALID_PORT_TYPES
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 1
            or media_type not in VALID_MEDIA_TYPES
            or not isinstance(speeds, list)
            or not speeds
            or not all(not isinstance(s, bool) and isinstance(s, (int, float)) and s > 0 for s in speeds)
            or not isinstance(modes, list)
            or not all(isinstance(m, str) and m.strip() for m in modes)
            or not source_id
            or state not in VALID_VERIFICATION_STATES
        ):
            return None, {"disposition": "refused", "reason": "invalid_advertised_port"}
        validated.append({
            "port_type": port_type,
            "count": count,
            "media_type": media_type,
            "advertised_speeds_mbps": list(speeds),
            "advertised_modes": [m.strip() for m in modes],
            "source_id": source_id,
            "verification_state": state,
        })
    return validated, None


@dataclass
class NetworkHardwareCatalogStore:
    """In-memory reference store for network controllers, adapters, and board products."""

    controllers: dict[str, dict[str, Any]] = field(default_factory=dict)
    products: dict[str, dict[str, Any]] = field(default_factory=dict)
    quarantine: list[dict[str, Any]] = field(default_factory=list)

    def _first_source_id(self, operation: dict[str, Any]) -> str | None:
        if isinstance(operation.get("source_id"), str) and operation["source_id"].strip():
            return operation["source_id"].strip()
        evidence = operation.get("evidence")
        if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict):
            sid = evidence[0].get("source_id")
            if isinstance(sid, str) and sid.strip():
                return sid.strip()
        return None

    def _quarantine_mac(
        self, operation: dict[str, Any], op_name: str, fields: list[str]
    ) -> dict[str, Any]:
        source_id = self._first_source_id(operation)
        quarantined_at = (
            operation.get("registered_at")
            or operation.get("recorded_at")
            or operation.get("quarantined_at")
        )
        if not _is_iso_utc(quarantined_at):
            quarantined_at = None
        seed = f"{op_name}\x1f{source_id or ''}\x1f{','.join(fields)}\x1f{len(self.quarantine)}"
        quarantine_id = str(uuid.uuid5(QUARANTINE_NAMESPACE, seed))
        envelope = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "quarantine": {
                "quarantine_id": quarantine_id,
                "reason": "quarantined_mac_like_data",
                "quarantined_fields": fields,
                "redacted_placeholder": "[REDACTED_MAC_LIKE]",
                "operation": op_name,
                "source_id": source_id,
                "quarantined_at": quarantined_at,
                "admitted_to_catalog": False,
            },
        }
        self.quarantine.append(envelope)
        return {
            "disposition": "quarantined",
            "reason": "quarantined_mac_like_data",
            "collection": COLLECTION,
            "quarantined_fields": fields,
            "quarantine_record": envelope,
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Validate and apply a network hardware catalog operation."""
        if not isinstance(operation, dict):
            return {"disposition": "refused", "reason": "invalid_operation_shape"}

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden_unit = find_forbidden_unit_keys(operation)
        if forbidden_unit:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden_unit,
            }

        op_name = str(operation.get("operation") or "")

        mac_fields = find_mac_like_data(operation)
        if mac_fields:
            return self._quarantine_mac(operation, op_name or "unknown", mac_fields)

        forbidden_obs = find_forbidden_observation_specs(operation)
        if forbidden_obs:
            return {
                "disposition": "refused",
                "reason": "forbidden_observation_spec",
                "forbidden_fields": forbidden_obs,
            }

        if op_name == "register_controller_chip":
            return self.register_controller_chip(operation)
        if op_name == "register_network_product":
            return self.register_network_product(operation)
        if op_name == "record_source_maximum":
            return self.record_source_maximum(operation)
        if op_name == "record_wifi_band_claim":
            return self.record_wifi_band_claim(operation)
        if op_name == "query_products_by_controller":
            return self.query_products_by_controller(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def register_controller_chip(self, operation: dict[str, Any]) -> dict[str, Any]:
        licensing, err = _validate_licensing(operation)
        if err:
            return err
        evidence, err = _validate_evidence(operation.get("evidence"))
        if err:
            return err

        manufacturer_id = str(operation.get("manufacturer_id") or "").strip()
        controller_slug = str(operation.get("controller_slug") or "").strip().lower()
        effective_name = str(operation.get("effective_name") or "").strip()
        registered_at = operation.get("registered_at")
        if not manufacturer_id or not controller_slug or not effective_name or not _is_iso_utc(registered_at):
            return {"disposition": "refused", "reason": "invalid_controller_shape"}

        controller_id = _controller_id(manufacturer_id, controller_slug)
        if controller_id in self.controllers:
            return {"disposition": "refused", "reason": "duplicate_controller"}

        revision_id = operation.get("revision_id")
        if revision_id is not None:
            if not isinstance(revision_id, str) or not revision_id.strip():
                return {"disposition": "refused", "reason": "invalid_controller_shape"}
            revision_id = revision_id.strip()
            revision_status = "verified"
        else:
            revision_status = "unresolved"

        pci_id = operation.get("pci_vendor_device")
        if pci_id is not None:
            if not isinstance(pci_id, str) or not PCI_ID_RE.fullmatch(pci_id.strip().lower()):
                return {"disposition": "refused", "reason": "invalid_bus_identifier"}
            pci_id = pci_id.strip().lower()

        usb_id = operation.get("usb_vendor_product")
        if usb_id is not None:
            if not isinstance(usb_id, str) or not USB_ID_RE.fullmatch(usb_id.strip().lower()):
                return {"disposition": "refused", "reason": "invalid_bus_identifier"}
            usb_id = usb_id.strip().lower()

        standards = operation.get("supported_standards", [])
        if not isinstance(standards, list) or not all(isinstance(s, str) and s.strip() for s in standards):
            return {"disposition": "refused", "reason": "invalid_controller_shape"}

        raw_maximums = operation.get("source_maximums", [])
        if not isinstance(raw_maximums, list):
            return {"disposition": "refused", "reason": "invalid_source_maximum"}
        maximums: list[dict[str, Any]] = []
        for item in raw_maximums:
            validated_max, err = _validate_source_maximum(item, "controller_silicon")
            if err:
                return err
            maximums.append(validated_max)  # type: ignore[arg-type]

        raw_bands = operation.get("claimed_wifi_bands", [])
        if not isinstance(raw_bands, list):
            return {"disposition": "refused", "reason": "invalid_wifi_band_claim"}
        wifi_bands: list[dict[str, Any]] = []
        for item in raw_bands:
            validated_band, err = _validate_wifi_band(item)
            if err:
                return err
            wifi_bands.append(validated_band)  # type: ignore[arg-type]

        spec_claims, err = _validate_spec_claims(operation.get("spec_claims", []))
        if err:
            return err

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "entity_kind": "controller_chip",
            "controller": {
                "controller_id": controller_id,
                "taxonomy_class_id": TAXONOMY_CLASS_BY_KIND["controller_chip"],
                "manufacturer_id": manufacturer_id,
                "controller_slug": controller_slug,
                "effective_name": effective_name,
                "revision_status": revision_status,
                "revision_id": revision_id,
                "pci_vendor_device": pci_id,
                "usb_vendor_product": usb_id,
                "supported_standards": [s.strip() for s in standards],
                "source_maximums": maximums,
                "claimed_wifi_bands": wifi_bands,
                "spec_claims": spec_claims,
                "evidence": evidence,
                "licensing": licensing,
                "registered_at": registered_at,
            },
        }
        self.controllers[controller_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }

    def register_network_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        licensing, err = _validate_licensing(operation)
        if err:
            return err
        evidence, err = _validate_evidence(operation.get("evidence"))
        if err:
            return err

        product_kind = operation.get("product_kind")
        if product_kind not in VALID_PRODUCT_KINDS:
            return {"disposition": "refused", "reason": "invalid_product_kind"}

        manufacturer_id = str(operation.get("manufacturer_id") or "").strip()
        product_slug = str(operation.get("product_slug") or "").strip().lower()
        effective_name = str(operation.get("effective_name") or "").strip()
        controller_id = str(operation.get("controller_id") or "").strip()
        registered_at = operation.get("registered_at")
        if (
            not manufacturer_id
            or not product_slug
            or not effective_name
            or not controller_id
            or not _is_iso_utc(registered_at)
        ):
            return {"disposition": "refused", "reason": "invalid_product_shape"}

        if controller_id not in self.controllers:
            return {"disposition": "refused", "reason": "unknown_controller"}

        product_id = _product_id(manufacturer_id, product_kind, product_slug)
        if product_id in self.products:
            return {"disposition": "refused", "reason": "duplicate_product"}

        ports, err = _validate_advertised_ports(operation.get("advertised_ports"))
        if err:
            return err

        modes = operation.get("advertised_modes", [])
        if not isinstance(modes, list) or not all(isinstance(m, str) and m.strip() for m in modes):
            return {"disposition": "refused", "reason": "invalid_product_shape"}

        raw_bands = operation.get("claimed_wifi_bands", [])
        if not isinstance(raw_bands, list):
            return {"disposition": "refused", "reason": "invalid_wifi_band_claim"}
        wifi_bands: list[dict[str, Any]] = []
        for item in raw_bands:
            validated_band, err = _validate_wifi_band(item)
            if err:
                return err
            wifi_bands.append(validated_band)  # type: ignore[arg-type]

        raw_maximums = operation.get("source_maximums", [])
        if not isinstance(raw_maximums, list):
            return {"disposition": "refused", "reason": "invalid_source_maximum"}
        maximums: list[dict[str, Any]] = []
        for item in raw_maximums:
            validated_max, err = _validate_source_maximum(item, "product_advertised")
            if err:
                return err
            maximums.append(validated_max)  # type: ignore[arg-type]

        spec_claims, err = _validate_spec_claims(operation.get("spec_claims", []))
        if err:
            return err

        revision_id = operation.get("revision_id")
        if revision_id is not None:
            if not isinstance(revision_id, str) or not revision_id.strip():
                return {"disposition": "refused", "reason": "invalid_product_shape"}
            revision_id = revision_id.strip()
            revision_status = "verified"
        else:
            revision_status = "unresolved"

        model_id = operation.get("model_id")
        family_id = operation.get("family_id")
        form_factor = operation.get("form_factor")
        for opt_val in (model_id, family_id, form_factor):
            if opt_val is not None and (not isinstance(opt_val, str) or not opt_val.strip()):
                return {"disposition": "refused", "reason": "invalid_product_shape"}

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "entity_kind": product_kind,
            "product": {
                "product_id": product_id,
                "taxonomy_class_id": TAXONOMY_CLASS_BY_KIND[product_kind],
                "product_kind": product_kind,
                "manufacturer_id": manufacturer_id,
                "product_slug": product_slug,
                "effective_name": effective_name,
                "controller_id": controller_id,
                "model_id": model_id.strip() if isinstance(model_id, str) else None,
                "family_id": family_id.strip() if isinstance(family_id, str) else None,
                "form_factor": form_factor.strip() if isinstance(form_factor, str) else None,
                "revision_status": revision_status,
                "revision_id": revision_id,
                "advertised_ports": ports,
                "advertised_modes": [m.strip() for m in modes],
                "claimed_wifi_bands": wifi_bands,
                "source_maximums": maximums,
                "spec_claims": spec_claims,
                "evidence": evidence,
                "licensing": licensing,
                "registered_at": registered_at,
            },
        }
        self.products[product_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }

    def _resolve_target(
        self, target_kind: Any, target_id: Any
    ) -> tuple[dict[str, Any] | None, str | None]:
        if target_kind == "controller_chip":
            rec = self.controllers.get(str(target_id or ""))
            return (rec["controller"], "controller_silicon") if rec else (None, None)
        if target_kind in VALID_PRODUCT_KINDS or target_kind == "network_product":
            rec = self.products.get(str(target_id or ""))
            return (rec["product"], "product_advertised") if rec else (None, None)
        return None, None

    def record_source_maximum(self, operation: dict[str, Any]) -> dict[str, Any]:
        target_kind = operation.get("target_kind")
        target_id = operation.get("target_id")
        target_obj, default_scope = self._resolve_target(target_kind, target_id)
        if target_obj is None or default_scope is None:
            return {"disposition": "refused", "reason": "unknown_catalog_target"}

        claim, err = _validate_source_maximum(operation.get("maximum"), default_scope)
        if err:
            return err

        target_obj["source_maximums"].append(claim)
        envelope = (
            self.controllers[str(target_id)]
            if target_kind == "controller_chip"
            else self.products[str(target_id)]
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": envelope,
        }

    def record_wifi_band_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        target_kind = operation.get("target_kind")
        target_id = operation.get("target_id")
        target_obj, _ = self._resolve_target(target_kind, target_id)
        if target_obj is None:
            return {"disposition": "refused", "reason": "unknown_catalog_target"}

        band_claim, err = _validate_wifi_band(operation.get("wifi_band"))
        if err:
            return err

        target_obj["claimed_wifi_bands"].append(band_claim)
        envelope = (
            self.controllers[str(target_id)]
            if target_kind == "controller_chip"
            else self.products[str(target_id)]
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": envelope,
        }

    def query_products_by_controller(self, operation: dict[str, Any]) -> dict[str, Any]:
        controller_id = str(operation.get("controller_id") or "").strip()
        controller = self.controllers.get(controller_id)
        if controller is None:
            return {"disposition": "refused", "reason": "unknown_controller"}
        linked = [
            rec
            for rec in self.products.values()
            if rec["product"]["controller_id"] == controller_id
        ]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "controller": controller,
            "products": linked,
        }
