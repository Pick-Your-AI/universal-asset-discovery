"""Reference resolver and validator for UAD Manufacturer Catalog v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
MANUFACTURER_NAMESPACE = uuid.UUID("b4f0d2e5-8c3a-4b6e-9a1d-5e2f7c3a9b01")
DEVICE_MODEL_NAMESPACE = uuid.UUID("b4f0d2e5-8c3a-4b6e-9a1d-5e2f7c3a9b02")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX16_RE = re.compile(r"^[0-9a-f]{4}$")

VALID_NAMESPACE_KINDS = {"pci_vendor_id", "usb_vid", "smbios_manufacturer"}
VALID_ALIAS_TYPES = {"legal", "brand"}
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}
VALID_VERIFICATION_STATUS = {"verified", "unverified", "disputed"}
VALID_EVENT_TYPES = {
    "initial_registration",
    "acquisition",
    "transfer",
    "spin_off",
    "joint_branding",
    "oem_branding",
}
VALID_MODEL_RELATIONSHIPS = {"original_designer", "oem_rebrander"}

FORBIDDEN_PRIVATE_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "host_id",
    "installed_at",
    "installation_id",
}


def normalize_short_name(name: str) -> str:
    """Normalized manufacturer short name used for collision checks, never identity."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, installation, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in FORBIDDEN_PRIVATE_KEYS and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _valid_namespace_value(kind: str, value: str) -> bool:
    if kind in {"pci_vendor_id", "usb_vid"}:
        return bool(HEX16_RE.fullmatch(value))
    if kind == "smbios_manufacturer":
        return bool(value.strip())
    return False


@dataclass
class ManufacturerCatalogStore:
    """In-memory reference catalog enforcing collection isolation, evidence-scoped
    namespaces, verification, ownership history, and device-model attribution."""

    manufacturers: dict[str, dict[str, Any]] = field(default_factory=dict)
    manufacturers_by_namespace: dict[tuple[str, str], str] = field(default_factory=dict)
    device_models: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a manufacturer catalog fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_manufacturer")
        if op_type == "register_manufacturer":
            return self.register_manufacturer(operation)
        if op_type == "record_alias":
            return self.record_alias(operation)
        if op_type == "record_ownership_event":
            return self.record_ownership_event(operation)
        if op_type == "attribute_device_model":
            return self.attribute_device_model(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def _scope(self, operation: dict[str, Any]) -> tuple[str, str] | None:
        """Resolve the (kind, value) namespace scope a follow-up operation targets."""
        namespace = operation.get("namespace")
        if not isinstance(namespace, dict):
            return None
        kind = str(namespace.get("kind", "")).strip().lower()
        value = str(namespace.get("value", "")).strip().lower()
        if kind not in VALID_NAMESPACE_KINDS or not value:
            return None
        return kind, value

    def _manufacturer_for_scope(
        self, operation: dict[str, Any]
    ) -> dict[str, Any] | None:
        scope = self._scope(operation)
        if scope is None:
            return None
        manufacturer_id = self.manufacturers_by_namespace.get(scope)
        if manufacturer_id is None:
            return None
        return self.manufacturers[manufacturer_id]

    def _ok(
        self, manufacturer: dict[str, Any], attribution: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "manufacturer": manufacturer,
                "device_model_attribution": attribution,
            },
        }

    def register_manufacturer(self, request: dict[str, Any]) -> dict[str, Any]:
        """Create a canonical manufacturer identity keyed by evidence ID namespaces."""
        display_name = str(request.get("display_name", "")).strip()
        normalized = normalize_short_name(display_name)
        if not display_name or not normalized:
            return {"disposition": "refused", "reason": "missing_manufacturer_identity_fields"}

        namespaces_in = request.get("id_namespaces")
        if not isinstance(namespaces_in, list) or not namespaces_in:
            return {"disposition": "refused", "reason": "missing_manufacturer_identity_fields"}

        scopes: list[tuple[str, str]] = []
        for entry in namespaces_in:
            if not isinstance(entry, dict):
                return {"disposition": "refused", "reason": "invalid_id_namespace"}
            kind = str(entry.get("kind", "")).strip().lower()
            value = str(entry.get("value", "")).strip().lower()
            if kind not in VALID_NAMESPACE_KINDS or not _valid_namespace_value(kind, value):
                return {
                    "disposition": "refused",
                    "reason": "invalid_id_namespace_value",
                    "namespace": {"kind": kind, "value": value},
                }
            scopes.append((kind, value))
        if len(set(scopes)) != len(scopes):
            return {"disposition": "refused", "reason": "duplicate_id_namespace"}

        ver = request.get("namespace_verification", {})
        ver_status = ver.get("status", "unverified")
        verified_at = ver.get("verified_at")
        evidence = ver.get("evidence", [])
        if ver_status not in VALID_VERIFICATION_STATUS:
            return {"disposition": "refused", "reason": "invalid_verification_status"}
        if ver_status == "verified":
            if not _is_iso_utc(verified_at) or not isinstance(evidence, list) or not evidence:
                return {
                    "disposition": "refused",
                    "reason": "missing_verification_evidence_or_timestamp",
                }
            for ev in evidence:
                if not isinstance(ev, dict) or not _is_iso_utc(ev.get("recorded_at")):
                    return {
                        "disposition": "refused",
                        "reason": "missing_verification_evidence_or_timestamp",
                    }

        aliases_in = request.get("aliases", [])
        if not isinstance(aliases_in, list):
            return {"disposition": "refused", "reason": "invalid_aliases_shape"}
        validated_aliases: list[dict[str, Any]] = []
        for alias in aliases_in:
            if not self._validate_alias_entry(alias):
                return {"disposition": "refused", "reason": "invalid_alias_entry"}
            validated_aliases.append(
                {
                    "alias": str(alias["alias"]),
                    "alias_type": alias["alias_type"],
                    "claim_origin": alias["claim_origin"],
                    "source_id": str(alias["source_id"]),
                    "recorded_at": alias["recorded_at"],
                }
            )

        events_in = request.get("ownership_events", [])
        if not isinstance(events_in, list):
            return {"disposition": "refused", "reason": "invalid_ownership_events_shape"}
        for event in events_in:
            if not self._validate_ownership_event(event):
                return {"disposition": "refused", "reason": "invalid_ownership_event"}
        validated_events = [self._canonical_event(event) for event in events_in]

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

        existing_id: str | None = None
        for scope in scopes:
            candidate = self.manufacturers_by_namespace.get(scope)
            if candidate is not None:
                existing_id = candidate
                break

        if existing_id is None:
            manufacturer_id = str(
                uuid.uuid5(
                    MANUFACTURER_NAMESPACE,
                    "|".join(f"{kind}:{value}" for kind, value in scopes),
                )
            )
            manufacturer_record = {
                "manufacturer_id": manufacturer_id,
                "display_name": display_name,
                "normalized_short_name": normalized,
                "legal_name": request.get("legal_name"),
                "id_namespaces": [{"kind": kind, "value": value} for kind, value in scopes],
                "aliases": validated_aliases,
                "namespace_verification": {
                    "status": ver_status,
                    "verified_at": verified_at,
                    "evidence": list(evidence),
                },
                "ownership_events": validated_events,
                "claims": validated_claims,
            }
            self.manufacturers[manufacturer_id] = manufacturer_record
            for scope in scopes:
                self.manufacturers_by_namespace[scope] = manufacturer_id
        else:
            manufacturer_id = existing_id
            manufacturer_record = self.manufacturers[manufacturer_id]
            manufacturer_record["aliases"].extend(validated_aliases)
            manufacturer_record["claims"].extend(validated_claims)

        return self._ok(self.manufacturers[manufacturer_id])

    def _validate_alias_entry(self, alias: Any) -> bool:
        return (
            isinstance(alias, dict)
            and str(alias.get("alias", "")).strip() != ""
            and alias.get("alias_type") in VALID_ALIAS_TYPES
            and alias.get("claim_origin") in VALID_CLAIM_ORIGINS
            and str(alias.get("source_id", "")).strip() != ""
            and _is_iso_utc(alias.get("recorded_at"))
        )

    def _validate_ownership_event(self, event: Any) -> bool:
        if not isinstance(event, dict):
            return False
        event_type = event.get("event_type")
        if event_type not in VALID_EVENT_TYPES:
            return False
        if event.get("claim_origin") not in VALID_CLAIM_ORIGINS:
            return False
        if not _is_iso_utc(event.get("effective_at")):
            return False
        if not str(event.get("owner_entity", "")).strip():
            return False
        if not str(event.get("evidence_ref", "")).strip():
            return False
        if event_type in {"joint_branding", "oem_branding"} and not str(
            event.get("counterpart_entity", "")
        ).strip():
            return False
        return True

    def _canonical_event(self, event: dict[str, Any]) -> dict[str, Any]:
        return {
            "event_id": str(event["event_id"]),
            "event_type": event["event_type"],
            "owner_entity": str(event["owner_entity"]),
            "predecessor_entity": event.get("predecessor_entity"),
            "counterpart_entity": event.get("counterpart_entity"),
            "effective_at": event["effective_at"],
            "evidence_ref": str(event["evidence_ref"]),
            "claim_origin": event["claim_origin"],
        }

    def record_alias(self, request: dict[str, Any]) -> dict[str, Any]:
        """Append an attributed legal/brand alias to an existing manufacturer."""
        manufacturer = self._manufacturer_for_scope(request)
        if manufacturer is None:
            return {"disposition": "refused", "reason": "unknown_manufacturer_scope"}

        alias = request.get("alias_entry")
        if not isinstance(alias, dict) or not self._validate_alias_entry(alias):
            return {"disposition": "refused", "reason": "invalid_alias_entry"}

        manufacturer["aliases"].append(
            {
                "alias": str(alias["alias"]),
                "alias_type": alias["alias_type"],
                "claim_origin": alias["claim_origin"],
                "source_id": str(alias["source_id"]),
                "recorded_at": alias["recorded_at"],
            }
        )
        return self._ok(manufacturer)

    def record_ownership_event(self, request: dict[str, Any]) -> dict[str, Any]:
        """Append an ownership, acquisition, joint-branding, or OEM-branding event
        without changing the canonical manufacturer_id."""
        manufacturer = self._manufacturer_for_scope(request)
        if manufacturer is None:
            return {"disposition": "refused", "reason": "unknown_manufacturer_scope"}

        event = request.get("ownership_event")
        if not isinstance(event, dict) or not self._validate_ownership_event(event):
            return {"disposition": "refused", "reason": "invalid_ownership_event"}

        manufacturer["ownership_events"].append(self._canonical_event(event))
        return self._ok(manufacturer)

    def attribute_device_model(self, request: dict[str, Any]) -> dict[str, Any]:
        """Attribute a device model to a manufacturer. OEM rebrands keep the same
        model_title but receive a distinct device_model_id with rebrand lineage."""
        manufacturer = self._manufacturer_for_scope(request)
        if manufacturer is None:
            return {"disposition": "refused", "reason": "unknown_manufacturer_scope"}

        model_title = str(request.get("model_title", "")).strip()
        relationship = request.get("relationship", "original_designer")
        if not model_title:
            return {"disposition": "refused", "reason": "missing_model_title"}
        if relationship not in VALID_MODEL_RELATIONSHIPS:
            return {"disposition": "refused", "reason": "invalid_model_relationship"}

        rebranded_from_scope = request.get("rebranded_from")
        rebranded_from_model_id: str | None = None
        if relationship == "oem_rebrander":
            if not isinstance(rebranded_from_scope, dict):
                return {"disposition": "refused", "reason": "missing_rebrand_source"}
            source_scope = self._scope({"namespace": rebranded_from_scope.get("namespace")})
            if source_scope is None:
                return {"disposition": "refused", "reason": "unknown_rebrand_source_model"}
            source_manufacturer_id = self.manufacturers_by_namespace.get(source_scope)
            source_title = str(rebranded_from_scope.get("model_title", "")).strip()
            if source_manufacturer_id is None:
                return {"disposition": "refused", "reason": "unknown_rebrand_source_model"}
            rebranded_from_model_id = str(
                uuid.uuid5(
                    DEVICE_MODEL_NAMESPACE,
                    f"{source_manufacturer_id}|{source_title}",
                )
            )
            if rebranded_from_model_id not in self.device_models:
                return {"disposition": "refused", "reason": "unknown_rebrand_source_model"}

        manufacturer_id = manufacturer["manufacturer_id"]
        device_model_id = str(
            uuid.uuid5(DEVICE_MODEL_NAMESPACE, f"{manufacturer_id}|{model_title}")
        )
        attribution = {
            "device_model_id": device_model_id,
            "model_title": model_title,
            "manufacturer_id": manufacturer_id,
            "relationship": relationship,
            "rebranded_from_device_model_id": rebranded_from_model_id,
        }
        self.device_models[device_model_id] = attribution
        return self._ok(manufacturer, attribution)
