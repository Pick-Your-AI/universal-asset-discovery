"""Reference resolver and validator for UAD Publisher Catalog v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
PUBLISHER_NAMESPACE = uuid.UUID("7f3d41e2-6f4b-4b2a-9a10-2e1c4a9c2001")
PRODUCT_NAMESPACE = uuid.UUID("7f3d41e2-6f4b-4b2a-9a10-2e1c4a9c2002")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
VALID_ROLES = {"author", "packager", "distributor"}
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}
VALID_VERIFICATION_STATUS = {"verified", "unverified", "disputed"}
VALID_EVENT_TYPES = {"initial_registration", "acquisition", "transfer", "spin_off"}

FORBIDDEN_PRIVATE_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "installed_at",
    "installation_id",
    "host_id",
}

# Aligned with the universal software catalog model contract.json
# forbidden_substrings: any key whose name contains these tokens is unit
# telemetry at any depth.
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect device installation, unit serial, or tenant keys.

    Exact names from FORBIDDEN_PRIVATE_KEYS plus any key whose name contains
    a forbidden substring (``serial``, ``install``) at any depth, matching
    the universal software catalog model.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_lower = key.lower()
            if (key in FORBIDDEN_PRIVATE_KEYS or any(
                token in key_lower for token in FORBIDDEN_KEY_SUBSTRINGS
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


@dataclass
class PublisherCatalogStore:
    """In-memory reference catalog enforcing ecosystem isolation, verification, and lineage."""

    publishers: dict[str, dict[str, Any]] = field(default_factory=dict)
    publishers_by_scope: dict[tuple[str, str], str] = field(default_factory=dict)
    products: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a publisher catalog fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_installation_or_tenant_data",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_publisher")
        if op_type == "register_publisher":
            return self.register_publisher(operation)
        if op_type == "record_ownership_event":
            return self.record_ownership_event(operation)
        if op_type == "attribute_product":
            return self.attribute_product(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def register_publisher(self, request: dict[str, Any]) -> dict[str, Any]:
        """Create or update a canonical publisher identity scoped by (ecosystem, namespace)."""
        display_name = str(request.get("display_name", "")).strip()
        ecosystem = str(request.get("ecosystem", "")).strip().lower()
        namespace = str(request.get("namespace", "")).strip().lower()
        roles = request.get("roles", [])

        if not display_name or not ecosystem or not namespace:
            return {"disposition": "refused", "reason": "missing_publisher_identity_fields"}

        if not isinstance(roles, list) or not roles or not set(roles) <= VALID_ROLES:
            return {"disposition": "refused", "reason": "invalid_publisher_roles"}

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

        scope_key = (ecosystem, namespace)
        existing_id = self.publishers_by_scope.get(scope_key)
        if existing_id is None:
            publisher_id = str(
                uuid.uuid5(PUBLISHER_NAMESPACE, f"{ecosystem}|{namespace}")
            )
            ownership_events = request.get("ownership_events", [])
            publisher_record = {
                "publisher_id": publisher_id,
                "display_name": display_name,
                "ecosystem": ecosystem,
                "namespace": namespace,
                "roles": list(dict.fromkeys(roles)),
                "namespace_verification": {
                    "status": ver_status,
                    "verified_at": verified_at,
                    "evidence": list(evidence),
                },
                "ownership_events": list(ownership_events),
                "claims": validated_claims,
            }
            self.publishers[publisher_id] = publisher_record
            self.publishers_by_scope[scope_key] = publisher_id
        else:
            publisher_id = existing_id
            publisher_record = self.publishers[publisher_id]
            publisher_record["claims"].extend(validated_claims)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "publisher": publisher_record,
                "product_attribution": None,
            },
        }

    def record_ownership_event(self, request: dict[str, Any]) -> dict[str, Any]:
        """Append an independent ownership or acquisition event without mutating publisher_id."""
        ecosystem = str(request.get("ecosystem", "")).strip().lower()
        namespace = str(request.get("namespace", "")).strip().lower()
        publisher_id = self.publishers_by_scope.get((ecosystem, namespace))
        if publisher_id is None:
            return {"disposition": "refused", "reason": "unknown_publisher_scope"}

        event = request.get("ownership_event", {})
        if event.get("event_type") not in VALID_EVENT_TYPES:
            return {"disposition": "refused", "reason": "invalid_ownership_event_type"}
        if event.get("claim_origin") not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}
        if not _is_iso_utc(event.get("effective_at")):
            return {"disposition": "refused", "reason": "invalid_ownership_effective_at"}
        if not str(event.get("owner_entity", "")).strip() or not str(
            event.get("evidence_ref", "")
        ).strip():
            return {"disposition": "refused", "reason": "missing_ownership_evidence"}

        publisher = self.publishers[publisher_id]
        publisher["ownership_events"].append(dict(event))

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "publisher": publisher,
                "product_attribution": None,
            },
        }

    def attribute_product(self, request: dict[str, Any]) -> dict[str, Any]:
        """Attribute a software product (including forks with identical titles) to a publisher."""
        ecosystem = str(request.get("ecosystem", "")).strip().lower()
        namespace = str(request.get("namespace", "")).strip().lower()
        publisher_id = self.publishers_by_scope.get((ecosystem, namespace))
        if publisher_id is None:
            return {"disposition": "refused", "reason": "unknown_publisher_scope"}

        product_title = str(request.get("product_title", "")).strip()
        relationship = request.get("relationship", "upstream_author")
        if not product_title:
            return {"disposition": "refused", "reason": "missing_product_title"}
        if relationship not in {"upstream_author", "fork_maintainer", "downstream_packager"}:
            return {"disposition": "refused", "reason": "invalid_product_relationship"}

        forked_from_scope = request.get("forked_from")
        forked_from_product_id: str | None = None
        if forked_from_scope is not None:
            parent_pub_id = self.publishers_by_scope.get(
                (
                    str(forked_from_scope["ecosystem"]).strip().lower(),
                    str(forked_from_scope["namespace"]).strip().lower(),
                )
            )
            parent_title = str(forked_from_scope["product_title"]).strip()
            forked_from_product_id = str(
                uuid.uuid5(PRODUCT_NAMESPACE, f"{parent_pub_id}|{parent_title}")
            )
            if forked_from_product_id not in self.products:
                return {"disposition": "refused", "reason": "unknown_fork_parent_product"}

        product_id = str(uuid.uuid5(PRODUCT_NAMESPACE, f"{publisher_id}|{product_title}"))
        attribution = {
            "product_id": product_id,
            "product_title": product_title,
            "publisher_id": publisher_id,
            "relationship": relationship,
            "forked_from_product_id": forked_from_product_id,
        }
        self.products[product_id] = attribution

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "publisher": self.publishers[publisher_id],
                "product_attribution": attribution,
            },
        }
