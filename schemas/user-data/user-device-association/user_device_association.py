"""User-device association (UAD-E07-WP07-T01, #512). Standard library only, Python 3.12+.

Tenant-local, time-bounded associations between accounts (#497) and registered devices (#499),
with a role and grant lineage on every record instead of one mutable owner column.

* Roles: ``primary_user``, ``shared_user``, ``administrator`` (the roles of #237). Several
  accounts and several roles can be associated with a device at once; each grant is its own
  record. At most one active ``primary_user`` per device, and at most one active grant per
  account, device and role.
* A grant needs an ``active`` account and a ``registered`` device in the same tenant, a reason,
  and a grantor who is a tenant owner or admin or holds an active ``administrator`` grant on the
  device. Another tenant's device UUID is refused exactly like an unknown one.
* A revoke ends one grant (``revoked_at``, actor, reason). It deletes nothing: other grants,
  the association history and the device's own history stay unchanged.
* A re-grant after a revoke is a new record whose ``re_grant_of`` points to the revoked one.

Associations describe use of a device. Data-access rights (owner and observer) are the separate
user-device relationship contract (#245).
"""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROLES = ("primary_user", "shared_user", "administrator")
TENANT_ADMIN_ROLES = ("owner", "admin")


class AssociationError(Exception):
    pass


class UnknownDevice(AssociationError):
    """Device not registered in this tenant (also used for other tenants' devices)."""


def _t(value):
    return datetime.fromisoformat(value)


class AssociationLedger:
    def __init__(self, accounts: dict, devices: dict, tenant_roles: dict):
        self.accounts = accounts            # (tenant_id, account_id) -> account state (#497)
        self.devices = devices              # device_uuid -> {"tenant_id", "status", "history"} (#499); read only
        self.tenant_roles = tenant_roles    # (tenant_id, account_id) -> tenant role
        self.associations: list[dict] = []
        self._n = 0

    def _device(self, tenant_id, device_uuid, need_registered=True):
        device = self.devices.get(device_uuid)
        if device is None or device["tenant_id"] != tenant_id:
            raise UnknownDevice(device_uuid)
        if need_registered and device["status"] != "registered":
            raise AssociationError(f"device is {device['status']}; no new grants")
        return device

    def active(self, tenant_id, device_uuid, at=None):
        self._device(tenant_id, device_uuid, need_registered=False)
        return [a for a in self.associations if a["tenant_id"] == tenant_id and a["device_uuid"] == device_uuid
                and a["revoked_at"] is None and (at is None or _t(a["granted_at"]) <= _t(at))]

    def _may_grant(self, tenant_id, device_uuid, actor):
        if self.tenant_roles.get((tenant_id, actor)) in TENANT_ADMIN_ROLES:
            return True
        return any(a["account_id"] == actor and a["role"] == "administrator" for a in self.active(tenant_id, device_uuid))

    def grant(self, tenant_id, device_uuid, account_id, role, actor, reason, at) -> str:
        self._device(tenant_id, device_uuid)
        if role not in ROLES:
            raise AssociationError(f"unknown role {role}")
        if self.accounts.get((tenant_id, account_id)) != "active":
            raise AssociationError("account is not active in this tenant")
        if not reason:
            raise AssociationError("a reason is required")
        if not self._may_grant(tenant_id, device_uuid, actor):
            raise AssociationError("grantor is not a tenant admin or a device administrator")
        current = self.active(tenant_id, device_uuid)
        if any(a["account_id"] == account_id and a["role"] == role for a in current):
            raise AssociationError("this account already holds this role on the device")
        if role == "primary_user" and any(a["role"] == "primary_user" for a in current):
            raise AssociationError("the device already has an active primary user")
        previous = [a for a in self.associations if (a["tenant_id"], a["device_uuid"], a["account_id"], a["role"])
                    == (tenant_id, device_uuid, account_id, role) and a["revoked_at"] is not None]
        self._n += 1
        record = {"association_id": f"assoc-{self._n}", "tenant_id": tenant_id, "device_uuid": device_uuid,
                  "account_id": account_id, "role": role, "granted_by": actor, "granted_at": at, "reason": reason,
                  "revoked_at": None, "revoked_by": None, "revoke_reason": None,
                  "re_grant_of": previous[-1]["association_id"] if previous else None}
        self.associations.append(record)
        return record["association_id"]

    def revoke(self, tenant_id, association_id, actor, reason, at) -> None:
        record = next((a for a in self.associations if a["association_id"] == association_id), None)
        if record is None or record["tenant_id"] != tenant_id:
            raise AssociationError("association not found in tenant")
        if record["revoked_at"] is not None:
            raise AssociationError("association already revoked")
        if not reason:
            raise AssociationError("a reason is required")
        if not self._may_grant(tenant_id, record["device_uuid"], actor):
            raise AssociationError("revoker is not a tenant admin or a device administrator")
        record.update(revoked_at=at, revoked_by=actor, revoke_reason=reason)

    def history(self, tenant_id, device_uuid):
        self._device(tenant_id, device_uuid, need_registered=False)
        return [dict(a) for a in self.associations if a["tenant_id"] == tenant_id and a["device_uuid"] == device_uuid]

    def lineage(self, association_id):
        chain, current = [], next((a for a in self.associations if a["association_id"] == association_id), None)
        while current is not None:
            chain.append(current["association_id"])
            current = next((a for a in self.associations if a["association_id"] == current["re_grant_of"]), None)
        return chain


def run_case(case: dict, fixture: dict) -> list[str]:
    accounts = {(a["tenant_id"], a["account_id"]): a["state"] for a in fixture["accounts"]}
    devices = {d["device_uuid"]: {"tenant_id": d["tenant_id"], "status": d["status"], "history": list(d["history"])}
               for d in fixture["devices"]}
    roles = {(r["tenant_id"], r["account_id"]): r["role"] for r in fixture["tenant_roles"]}
    ledger = AssociationLedger(accounts, devices, roles)
    before = json.dumps({k: v["history"] for k, v in devices.items()}, sort_keys=True)
    refs, failures = {}, []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "grant":
                refs[step["as"]] = ledger.grant(step["tenant"], step["device"], step["account"], step["role"],
                                                step["actor"], step["reason"], step["at"])
                result = None
            elif op == "revoke":
                result = ledger.revoke(step["tenant"], refs[step["association"]], step["actor"], step["reason"], step["at"])
            elif op == "active":
                result = sorted([a["account_id"], a["role"]] for a in ledger.active(step["tenant"], step["device"], step.get("at")))
            elif op == "history":
                names = {v: k for k, v in refs.items()}
                result = [[names[a["association_id"]], a["role"], a["revoked_at"] is not None] for a in ledger.history(step["tenant"], step["device"])]
            elif op == "lineage":
                names = {v: k for k, v in refs.items()}
                result = [names[a] for a in ledger.lineage(refs[step["association"]])]
            else:
                failures.append(f"{where}: unknown op")
                continue
        except AssociationError as error:
            if step.get("expect_error") != type(error).__name__:
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    if json.dumps({k: v["history"] for k, v in devices.items()}, sort_keys=True) != before:
        failures.append(f"{case['name']}: device history changed")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture)]


if __name__ == "__main__":
    default = HERE.parents[2] / "tests/fixtures/uad/tenant-device/user-device-association.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
