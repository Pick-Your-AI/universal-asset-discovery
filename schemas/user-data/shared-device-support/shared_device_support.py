"""Shared device support (UAD-E07-WP08-T01, #513).

Distinguishes asset-level device facts from per-user sessions on shared
devices. Standard library only; Python 3.12+.

Rules:

* Asset-level facts (inventory, shared catalog references) are visible to
  every account that holds an active association on the device — and to
  nobody else.
* Per-user sightings are bound to the recording account and isolated: a
  user's views and historical reads never contain another user's sightings,
  before or after reassignment.
* Guest entries fail closed: recording a sighting requires an active
  association (``unauthorized_actor``); inventory and sighting reads for
  unassociated or unknown accounts give one identical refusal
  (``cross_user_or_unknown``).
* Removing one association leaves the device's other associations, asset
  facts and every account's private sightings unchanged; the removed account
  loses all access.
* Shared catalog references are immutable: the first link is permanent,
  changing it refuses with ``catalog_ref_immutable``, and re-linking the same
  value is idempotent.
* Associations reuse the merged user-device association ledger (#512); the
  ledger's authorization (tenant admin or device administrator) applies to
  grants, revokes and catalog-reference links.

Fixture tests verify contract mechanics only; they claim no policy or legal
compliance.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_ASSOCIATION_DIR = str(_HERE.parent / "user-device-association")
if _ASSOCIATION_DIR not in sys.path:
    sys.path.insert(0, _ASSOCIATION_DIR)
from user_device_association import (  # noqa: E402
    TENANT_ADMIN_ROLES,
    AssociationError,
    AssociationLedger,
    UnknownDevice,
)

CONTRACT_VERSION = "1.0.0"
COLLECTION = "user_data"

VALID_REF_KINDS = ("hardware_catalog_id", "software_catalog_id")


@dataclass
class SharedDeviceStore:
    """Shared-device store: asset facts, immutable catalog refs, private sightings."""

    accounts: dict[tuple[str, str], str]
    devices: dict[str, dict[str, Any]]
    tenant_roles: dict[tuple[str, str], str]
    inventory: dict[str, dict[str, Any]] = field(default_factory=dict)
    catalog_refs: dict[str, dict[str, str]] = field(default_factory=dict)
    sightings: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    ledger: AssociationLedger = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        device_view = {
            device_uuid: {
                "tenant_id": device["tenant_id"],
                "status": device.get("status", "registered"),
                "history": list(device.get("history", [])),
            }
            for device_uuid, device in self.devices.items()
        }
        self.ledger = AssociationLedger(self.accounts, device_view, self.tenant_roles)

    # -- helpers ------------------------------------------------------------------

    def _active_for(self, tenant_id: str, device_uuid: str, account_id: str) -> bool:
        try:
            active = self.ledger.active(tenant_id, device_uuid)
        except AssociationError:
            return False
        return any(a["account_id"] == account_id for a in active)

    def _device_tenant(self, tenant_id: str, device_uuid: str) -> str | None:
        device = self.devices.get(device_uuid)
        if device is None or device["tenant_id"] != tenant_id:
            return None
        return device["tenant_id"]

    def _may_admin(self, tenant_id: str, device_uuid: str, account_id: str) -> bool:
        if self.tenant_roles.get((tenant_id, account_id)) in TENANT_ADMIN_ROLES:
            return True
        return self.ledger._may_grant(tenant_id, device_uuid, account_id)

    # -- seeding -------------------------------------------------------------------

    def seed_device(self, operation: dict[str, Any]) -> dict[str, Any]:
        device_uuid = str(operation.get("device_uuid") or "")
        tenant_id = str(operation.get("tenant_id") or "")
        if device_uuid not in self.devices or self.devices[device_uuid]["tenant_id"] != tenant_id:
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        inventory = operation.get("inventory")
        if not isinstance(inventory, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        self.inventory[device_uuid] = {
            "device_uuid": device_uuid,
            "tenant_id": tenant_id,
            "inventory": dict(inventory),
        }
        self.catalog_refs.setdefault(device_uuid, {})
        return {"disposition": "accepted", "reason": "ok", "inventory": dict(self.inventory[device_uuid])}

    # -- associations (delegated to #512) ---------------------------------------------

    def grant(self, operation: dict[str, Any]) -> dict[str, Any]:
        try:
            association_id = self.ledger.grant(
                str(operation.get("tenant_id") or ""),
                str(operation.get("device_uuid") or ""),
                str(operation.get("account_id") or ""),
                str(operation.get("role") or ""),
                str(operation.get("actor") or ""),
                str(operation.get("reason") or ""),
                str(operation.get("at") or ""),
            )
        except UnknownDevice:
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        except AssociationError:
            return {"disposition": "refused", "reason": "unauthorized_role"}
        return {"disposition": "accepted", "reason": "ok", "association_id": association_id}

    def revoke(self, operation: dict[str, Any]) -> dict[str, Any]:
        try:
            self.ledger.revoke(
                str(operation.get("tenant_id") or ""),
                str(operation.get("association_id") or ""),
                str(operation.get("actor") or ""),
                str(operation.get("reason") or ""),
                str(operation.get("at") or ""),
            )
        except AssociationError:
            return {"disposition": "refused", "reason": "unauthorized_role"}
        return {"disposition": "accepted", "reason": "ok"}

    # -- per-user sightings -------------------------------------------------------------

    def record_sighting(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        tenant_id = str(claim.get("tenant_id") or "")
        account_id = str(claim.get("account_id") or "")
        device_uuid = str(operation.get("device_uuid") or "")
        if self._device_tenant(tenant_id, device_uuid) is None:
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        if not self._active_for(tenant_id, device_uuid, account_id):
            return {"disposition": "refused", "reason": "unauthorized_actor"}
        data = operation.get("data")
        if not isinstance(data, dict) or not data:
            return {"disposition": "refused", "reason": "invalid_shape"}
        sighting = {
            "sighting_id": str(operation.get("sighting_id") or f"sg-{len(self.sightings.get(device_uuid, [])) + 1}"),
            "device_uuid": device_uuid,
            "tenant_id": tenant_id,
            "account_id": account_id,
            "data": dict(data),
            "recorded_at": operation.get("recorded_at"),
        }
        self.sightings.setdefault(device_uuid, []).append(sighting)
        return {"disposition": "accepted", "reason": "ok", "sighting": dict(sighting)}

    def view_inventory(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        tenant_id = str(claim.get("tenant_id") or "")
        account_id = str(claim.get("account_id") or "")
        device_uuid = str(operation.get("device_uuid") or "")
        if self._device_tenant(tenant_id, device_uuid) is None:
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        if not self._active_for(tenant_id, device_uuid, account_id):
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "asset_facts": {
                "device_uuid": device_uuid,
                "inventory": dict(self.inventory.get(device_uuid, {}).get("inventory", {})),
                "catalog_refs": dict(self.catalog_refs.get(device_uuid, {})),
            },
        }

    def view_sightings(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        tenant_id = str(claim.get("tenant_id") or "")
        account_id = str(claim.get("account_id") or "")
        device_uuid = str(operation.get("device_uuid") or "")
        if self._device_tenant(tenant_id, device_uuid) is None:
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        if not self._active_for(tenant_id, device_uuid, account_id):
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        own = [
            sighting for sighting in self.sightings.get(device_uuid, [])
            if sighting["account_id"] == account_id
        ]
        return {"disposition": "accepted", "reason": "ok", "sightings": [dict(s) for s in own]}

    def link_catalog_ref(self, operation: dict[str, Any]) -> dict[str, Any]:
        claim = operation.get("claim")
        if not isinstance(claim, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        tenant_id = str(claim.get("tenant_id") or "")
        account_id = str(claim.get("account_id") or "")
        device_uuid = str(operation.get("device_uuid") or "")
        if self._device_tenant(tenant_id, device_uuid) is None:
            return {"disposition": "refused", "reason": "cross_user_or_unknown"}
        if not self._may_admin(tenant_id, device_uuid, account_id):
            return {"disposition": "refused", "reason": "unauthorized_role"}
        ref_kind = operation.get("ref_kind")
        ref_value = operation.get("ref_value")
        if ref_kind not in VALID_REF_KINDS or not isinstance(ref_value, str) or not ref_value.strip():
            return {"disposition": "refused", "reason": "invalid_shape"}
        refs = self.catalog_refs.setdefault(device_uuid, {})
        existing = refs.get(ref_kind)
        if existing is not None and existing != ref_value:
            return {"disposition": "refused", "reason": "catalog_ref_immutable"}
        refs[ref_kind] = ref_value
        return {"disposition": "accepted", "reason": "ok", "catalog_refs": dict(refs)}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "seed_device":
            return self.seed_device(operation)
        if op_type == "grant":
            return self.grant(operation)
        if op_type == "revoke":
            return self.revoke(operation)
        if op_type == "record_sighting":
            return self.record_sighting(operation)
        if op_type == "view_inventory":
            return self.view_inventory(operation)
        if op_type == "view_sightings":
            return self.view_sightings(operation)
        if op_type == "link_catalog_ref":
            return self.link_catalog_ref(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
