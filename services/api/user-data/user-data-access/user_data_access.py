"""Scoped user_data access: owner/operator roles, purpose and sensitive-field projection (#519 / UAD-E07-WP14-T01).

Stdlib-only Python 3.12 versioned contract, not a database binding. DDL, row-level
security and retention wiring belong to the PostgreSQL/API owners (#496). Builds on,
without changing them:
  - #496 organization and tenant model (schemas/user-data/organization-and-tenant-model/):
    the tenant is the data boundary; rows outside the caller's tenant are never candidates
  - #512 user-device association (schemas/user-data/user-device-association/): a
    ``member`` sees only devices on which they hold an active association
  - E13-01 error envelopes (services/api/architecture/contracts/)

Rules (all fail closed):
  1. Membership is read at every request. The claim's tenant, role and membership
     version must equal the account's current, active membership; a claim issued
     before a membership change (lower version) or naming another role is refused
     as unauthenticated (re-authenticate), never evaluated with the claimed role.
  2. List and detail use the same visibility function, evaluated at the server's
     clock (never a caller-supplied time): detail returns a record only if the same
     caller's list would contain it.
  3. A record the caller cannot see, whether it belongs to another tenant, is not
     associated with a member, or does not exist, gives the same 404 envelope. The
     specific reason goes only to the internal audit log.
  4. Fields are projected: the caller sees the intersection of the field classes of
     their role and of the request's purpose. A purpose the role may not use is 403.
  5. The database view contract (view_columns, view_sql) is generated from the same
     tables, so the app and database column projections cannot drift.

Fixture tests verify contract mechanics only; they claim no policy or legal compliance.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]   # services/api/user-data/user-data-access -> repo root
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import build_error_envelope  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    spec.loader.exec_module(module)
    return module


association = _load("user_data_access_user_device_association_512",
                    "schemas/user-data/user-device-association/user_device_association.py")

CONTRACT_VERSION = "1.0.0"

#: Field classes of a device record. ``tenant_id`` is never projected: the caller's
#: tenant is implied by their membership.
FIELD_CLASSES: dict[str, tuple[str, ...]] = {
    "core": ("device_uuid", "status", "last_seen_at"),
    "inventory": ("os_name", "cpu_model", "gpu_model"),
    "network": ("hostname", "ip_address"),
    "personal": ("local_username",),
    "unit_identifier": ("serial_number",),
}

#: Tenant roles -> field classes they may ever see, and whether the role is limited
#: to devices it is associated with (#512).
ROLE_RULES: dict[str, dict] = {
    "owner": {"classes": ("core", "inventory", "network", "personal", "unit_identifier"), "associated_only": False},
    "admin": {"classes": ("core", "inventory", "network", "unit_identifier"), "associated_only": False},
    "operator": {"classes": ("core", "inventory", "network"), "associated_only": False},
    "member": {"classes": ("core", "inventory", "personal"), "associated_only": True},
}

#: Purposes -> field classes they need, and the roles that may use them.
PURPOSE_RULES: dict[str, dict] = {
    "inventory_view": {"classes": ("core", "inventory"), "roles": ("owner", "admin", "operator", "member")},
    "troubleshooting": {"classes": ("core", "inventory", "network"), "roles": ("owner", "admin", "operator")},
    "asset_audit": {"classes": ("core", "inventory", "unit_identifier"), "roles": ("owner", "admin")},
    "account_support": {"classes": ("core", "personal"), "roles": ("owner", "member")},
}

ACTIVE_ASSOCIATION_ROLES = association.ROLES


class AccessDenied(Exception):
    """Generic external refusal; ``reason`` is internal only."""

    def __init__(self, code: str, reason: str):
        super().__init__(code)
        self.code, self.reason = code, reason


@dataclass(frozen=True)
class Claim:
    account_id: str
    tenant_id: str
    role: str
    membership_version: int


def projected_fields(role: str, purpose: str) -> tuple[str, ...]:
    classes = set(ROLE_RULES[role]["classes"]) & set(PURPOSE_RULES[purpose]["classes"])
    return tuple(sorted(f for c in classes for f in FIELD_CLASSES[c]))


def view_columns(role: str, purpose: str) -> tuple[str, ...]:
    """Database view columns for (role, purpose): the same projection as the app."""
    return projected_fields(role, purpose)


def view_sql(role: str, purpose: str) -> str:
    """CREATE VIEW for the database contract. Tenant rows are filtered by the table's
    forced RLS policy (#496); the view only narrows the columns. Members additionally
    join their active associations."""
    columns = ", ".join(f"d.{c}" for c in view_columns(role, purpose))
    name = f"user_data.devices_{role}_{purpose}"
    body = f"SELECT {columns} FROM user_data.devices d"
    if ROLE_RULES[role]["associated_only"]:
        body += (" WHERE EXISTS (SELECT 1 FROM user_data.user_device_associations a"
                 " WHERE a.tenant_id = d.tenant_id AND a.device_uuid = d.device_uuid"
                 " AND a.account_id = current_setting('uad.account_id', true) AND a.revoked_at IS NULL)")
    return f"CREATE VIEW {name} WITH (security_barrier = true) AS {body};"


class UserDataAccess:
    """Reference service over in-memory stores.

    ``devices``: device records (each with ``tenant_id``); ``memberships``:
    (tenant_id, account_id) -> {"role", "version", "active"}; ``ledger``: a #512
    AssociationLedger for member scoping; ``clock``: the server clock (ISO-8601 UTC).
    The evaluation time is always the server's, never supplied by the caller, so a
    caller cannot ask for a time before an association was revoked.
    """

    def __init__(self, devices, memberships, ledger, clock):
        self.devices = devices
        self.memberships = memberships
        self.ledger = ledger
        self.clock = clock
        self.audit: list[dict] = []

    # -- authorization ---------------------------------------------------------------
    def _membership(self, claim: Claim):
        current = self.memberships.get((claim.tenant_id, claim.account_id))
        if current is None or not current["active"]:
            raise AccessDenied("UAD_AUTH_FORBIDDEN", "no_active_membership")
        if claim.membership_version != current["version"]:
            raise AccessDenied("UAD_AUTH_UNAUTHENTICATED", "stale_claim")
        if claim.role != current["role"] or current["role"] not in ROLE_RULES:
            raise AccessDenied("UAD_AUTH_UNAUTHENTICATED", "claim_role_mismatch")
        return current

    def _purpose(self, role, purpose):
        rule = PURPOSE_RULES.get(purpose)
        if rule is None:
            raise AccessDenied("UAD_AUTH_FORBIDDEN", "unknown_purpose")
        if role not in rule["roles"]:
            raise AccessDenied("UAD_AUTH_FORBIDDEN", "purpose_not_permitted_for_role")

    def _visible(self, claim: Claim, role: str):
        """The one visibility function used by list and detail, at the server's time."""
        at = self.clock()
        rows = [d for d in self.devices if d["tenant_id"] == claim.tenant_id]
        if ROLE_RULES[role]["associated_only"]:
            associated = {a["device_uuid"] for a in self.ledger.associations
                          if a["tenant_id"] == claim.tenant_id and a["account_id"] == claim.account_id
                          and a["role"] in ACTIVE_ASSOCIATION_ROLES
                          and datetime.fromisoformat(a["granted_at"]) <= datetime.fromisoformat(at)
                          and (a["revoked_at"] is None or datetime.fromisoformat(a["revoked_at"]) > datetime.fromisoformat(at))}
            rows = [d for d in rows if d["device_uuid"] in associated]
        return sorted(rows, key=lambda d: d["device_uuid"])

    def _authorize(self, claim, purpose):
        role = self._membership(claim)["role"]
        self._purpose(role, purpose)
        return role, projected_fields(role, purpose)

    @staticmethod
    def _project(record, fields):
        return {f: copy.deepcopy(record.get(f)) for f in fields}

    # -- operations ----------------------------------------------------------------------
    def list_devices(self, claim: Claim, purpose: str, request_id: str):
        try:
            role, fields = self._authorize(claim, purpose)
        except AccessDenied as denied:
            return self._deny(denied, request_id, "list", claim)
        items = [self._project(d, fields) for d in self._visible(claim, role)]
        self.audit.append({"event": "list", "account_id": claim.account_id, "tenant_id": claim.tenant_id,
                           "purpose": purpose, "count": len(items)})
        return 200, {"contract_version": CONTRACT_VERSION, "purpose": purpose, "fields": list(fields),
                     "count": len(items), "items": items}

    def get_device(self, claim: Claim, purpose: str, device_uuid: str, request_id: str):
        try:
            role, fields = self._authorize(claim, purpose)
        except AccessDenied as denied:
            return self._deny(denied, request_id, "detail", claim)
        record = next((d for d in self._visible(claim, role) if d["device_uuid"] == device_uuid), None)
        if record is None:
            owner = next((d["tenant_id"] for d in self.devices if d["device_uuid"] == device_uuid), None)
            reason = ("unknown_id" if owner is None else
                      "cross_tenant_id" if owner != claim.tenant_id else "not_associated")
            return self._deny(AccessDenied("UAD_RESOURCE_NOT_FOUND", reason), request_id, "detail", claim)
        self.audit.append({"event": "detail", "account_id": claim.account_id, "tenant_id": claim.tenant_id,
                           "purpose": purpose, "device_uuid": device_uuid})
        return 200, {"contract_version": CONTRACT_VERSION, "purpose": purpose, "fields": list(fields),
                     "item": self._project(record, fields)}

    def _deny(self, denied: AccessDenied, request_id, operation, claim):
        self.audit.append({"event": f"{operation}_denied", "account_id": claim.account_id,
                           "tenant_id": claim.tenant_id, "code": denied.code, "reason": denied.reason})
        envelope = build_error_envelope(request_id=request_id, code=denied.code)
        return envelope["error"]["http_status"], envelope


# -- fixture runner ------------------------------------------------------------------------
def build_service(fixture: dict, membership_changes=(), clock=None):
    memberships = {(m["tenant_id"], m["account_id"]): {"role": m["role"], "version": m["version"], "active": m["active"]}
                   for m in fixture["memberships"]}
    for change in membership_changes:
        memberships[(change["tenant_id"], change["account_id"])] = {
            "role": change["role"], "version": change["version"], "active": change["active"]}
    accounts = {(a["tenant_id"], a["account_id"]): "active" for a in fixture["associations_seed"]["accounts"]}
    devices_512 = {d["device_uuid"]: {"tenant_id": d["tenant_id"], "status": "registered", "history": []}
                   for d in fixture["devices"]}
    tenant_roles = {(m["tenant_id"], m["account_id"]): m["role"] for m in fixture["memberships"]}
    ledger = association.AssociationLedger(accounts, devices_512, tenant_roles)
    for grant in fixture["associations_seed"]["grants"]:
        ref = ledger.grant(grant["tenant_id"], grant["device_uuid"], grant["account_id"], grant["role"],
                           grant["actor"], grant["reason"], grant["at"])
        if grant.get("revoked_at"):
            ledger.revoke(grant["tenant_id"], ref, grant["actor"], "fixture revoke", grant["revoked_at"])
    return UserDataAccess(copy.deepcopy(fixture["devices"]), memberships, ledger, clock)


def run_case(case: dict, fixture: dict):
    """Returns (status, body, service) for one fixture case. The case's ``at`` is the
    server clock at the request; it is not passed as a request argument."""
    request = case["request"]
    service = build_service(fixture, case.get("membership_changes", ()), clock=lambda: request["at"])
    claim = Claim(**request["claim"])
    if request["op"] == "list":
        status, body = service.list_devices(claim, request["purpose"], f"req-{case['case_id']}")
    else:
        status, body = service.get_device(claim, request["purpose"], request["device_uuid"], f"req-{case['case_id']}")
    return status, body, service


def load_fixture(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
