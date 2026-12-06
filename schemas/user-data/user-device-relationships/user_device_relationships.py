"""User-device relationships (UAD-E02-WP07-T01, #245). Standard library only, Python 3.12+.

Owner and authorized-observer access to a device's data, kept as an append-only log of
grant and revocation events, separate from inventory (devices and observations are only
read). Rules:

* Tenant scope: a device belongs to one tenant; every grant, revocation, query and audit is
  made in that tenant. Another tenant's device is reported as unknown, like a missing one.
* Grants go only to active tenant members. A device has at most one active owner; changing
  owners is a transfer (revoke the old owner and grant the new one in one step).
* Effective dates: a relationship is active from its grant until its revocation.
  ``history_from`` sets the earliest observation it may see. It defaults to the grant time;
  only the current owner may grant an observer earlier history, never earlier than the
  owner's own ``history_from``. A new owner after a transfer starts at the transfer time.
* Visibility needs an active relationship and an active membership at query time. Revoked
  or former members see nothing. Revocation never deletes observations or touches other
  members' relationships; the full history stays in the audit log.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


class RelationshipError(Exception):
    pass


class UnknownDevice(RelationshipError):
    """Device not in this tenant (also used for other tenants' devices)."""


class NotAMember(RelationshipError):
    pass


class OwnerExists(RelationshipError):
    pass


class NotAllowed(RelationshipError):
    pass


def _t(value: str) -> datetime:
    return datetime.fromisoformat(value)


@dataclass(frozen=True)
class AccessEvent:
    sequence: int
    tenant_id: str
    relationship_id: str
    device_id: str
    member_id: str
    kind: str              # owner | authorized_observer
    action: str            # granted | revoked
    history_from: str | None
    occurred_at: str
    actor_member_id: str
    reason: str


@dataclass
class _Relationship:
    relationship_id: str
    tenant_id: str
    device_id: str
    member_id: str
    kind: str
    history_from: str
    granted_at: str
    revoked_at: str | None = None


@dataclass
class Directory:
    """Read-only view of inventory and membership: devices and tenant members."""
    devices: dict = field(default_factory=dict)   # device_id -> tenant_id
    members: dict = field(default_factory=dict)   # (tenant_id, member_id) -> (effective_from, effective_to|None)

    def member_active(self, tenant_id, member_id, at) -> bool:
        window = self.members.get((tenant_id, member_id))
        if not window:
            return False
        start, end = window
        return _t(start) <= _t(at) and (end is None or _t(at) < _t(end))


class RelationshipLedger:
    def __init__(self, directory: Directory):
        self.directory = directory
        self.events: list[AccessEvent] = []
        self._relationships: dict[str, _Relationship] = {}

    def _device(self, tenant_id, device_id):
        if self.directory.devices.get(device_id) != tenant_id:
            raise UnknownDevice(device_id)

    def _active(self, tenant_id, device_id, at, kind=None, member_id=None):
        return [r for r in self._relationships.values()
                if r.tenant_id == tenant_id and r.device_id == device_id
                and _t(r.granted_at) <= _t(at) and (r.revoked_at is None or _t(at) < _t(r.revoked_at))
                and (kind is None or r.kind == kind) and (member_id is None or r.member_id == member_id)]

    def _record(self, rel, action, at, actor, reason):
        self.events.append(AccessEvent(len(self.events) + 1, rel.tenant_id, rel.relationship_id, rel.device_id,
                                       rel.member_id, rel.kind, action,
                                       rel.history_from if action == "granted" else None, at, actor, reason))

    def grant(self, tenant_id, relationship_id, device_id, member_id, kind, at, actor, reason, history_from=None):
        self._device(tenant_id, device_id)
        if kind not in ("owner", "authorized_observer"):
            raise RelationshipError(f"unknown kind {kind}")
        if not self.directory.member_active(tenant_id, member_id, at):
            raise NotAMember(member_id)
        if relationship_id in self._relationships:
            raise RelationshipError(f"relationship {relationship_id} exists")
        owners = self._active(tenant_id, device_id, at, kind="owner")
        history_from = history_from or at
        if kind == "owner":
            if owners:
                raise OwnerExists("device already has an active owner; use transfer")
            if _t(history_from) < _t(at) and actor != "enrollment":
                raise NotAllowed("only enrollment may give the first owner earlier history")
        elif _t(history_from) < _t(at):
            owner = owners[0] if owners else None
            if owner is None or actor != owner.member_id:
                raise NotAllowed("only the current owner may grant earlier history")
            if _t(history_from) < _t(owner.history_from):
                raise NotAllowed("an observer cannot see further back than the owner")
        rel = _Relationship(relationship_id, tenant_id, device_id, member_id, kind, history_from, at)
        self._relationships[relationship_id] = rel
        self._record(rel, "granted", at, actor, reason)
        return relationship_id

    def revoke(self, tenant_id, relationship_id, at, actor, reason):
        rel = self._relationships.get(relationship_id)
        if rel is None or rel.tenant_id != tenant_id:
            raise UnknownDevice(relationship_id)
        if rel.revoked_at is not None:
            raise RelationshipError("relationship already revoked")
        rel.revoked_at = at
        self._record(rel, "revoked", at, actor, reason)

    def transfer_owner(self, tenant_id, device_id, new_relationship_id, new_member_id, at, actor, reason):
        self._device(tenant_id, device_id)
        if not self.directory.member_active(tenant_id, new_member_id, at):
            raise NotAMember(new_member_id)
        for owner in self._active(tenant_id, device_id, at, kind="owner"):
            self.revoke(tenant_id, owner.relationship_id, at, actor, reason)
        return self.grant(tenant_id, new_relationship_id, device_id, new_member_id, "owner", at, actor, reason)

    def visible_observations(self, tenant_id, member_id, device_id, at, observations):
        self._device(tenant_id, device_id)
        if not self.directory.member_active(tenant_id, member_id, at):
            return []
        windows = [_t(r.history_from) for r in self._active(tenant_id, device_id, at, member_id=member_id)]
        if not windows:
            return []
        start = min(windows)
        return [o["observation_id"] for o in observations
                if o["tenant_id"] == tenant_id and o["device_id"] == device_id
                and start <= _t(o["observed_at"]) <= _t(at)]

    def history(self, tenant_id, device_id):
        """All relationships of a device in this tenant, current and past (for auditors)."""
        self._device(tenant_id, device_id)
        return [{"relationship_id": r.relationship_id, "member_id": r.member_id, "kind": r.kind,
                 "granted_at": r.granted_at, "revoked_at": r.revoked_at, "history_from": r.history_from}
                for r in self._relationships.values() if r.tenant_id == tenant_id and r.device_id == device_id]

    def audit(self, tenant_id, device_id):
        self._device(tenant_id, device_id)
        return [e for e in self.events if e.tenant_id == tenant_id and e.device_id == device_id]


def run_scenario(scenario: dict, directory_data: dict, observations: list) -> list[str]:
    directory = Directory(devices=dict(directory_data["devices"]),
                          members={(m["tenant_id"], m["member_id"]): (m["effective_from"], m["effective_to"])
                                   for m in directory_data["members"]})
    store = [dict(o) for o in observations]
    before = json.dumps(store, sort_keys=True)
    ledger, failures, name = RelationshipLedger(directory), [], scenario["name"]
    for index, step in enumerate(scenario["steps"]):
        where = f"{name} step {index} ({step['op']})"
        a = {k: v for k, v in step.items() if k not in ("op", "expect", "expect_error")}
        try:
            op = step["op"]
            if op == "grant":
                result = ledger.grant(a["tenant"], a["relationship"], a["device"], a["member"], a["kind"], a["at"],
                                      a["actor"], a["reason"], a.get("history_from"))
            elif op == "revoke":
                result = ledger.revoke(a["tenant"], a["relationship"], a["at"], a["actor"], a["reason"])
            elif op == "transfer":
                result = ledger.transfer_owner(a["tenant"], a["device"], a["relationship"], a["member"], a["at"],
                                               a["actor"], a["reason"])
            elif op == "visible":
                result = ledger.visible_observations(a["tenant"], a["member"], a["device"], a["at"], store)
            elif op == "audit_members":
                result = [(e.member_id, e.action) for e in ledger.audit(a["tenant"], a["device"])]
                result = [list(x) for x in result]
            elif op == "history_members":
                result = [[h["member_id"], h["kind"], h["revoked_at"] is not None] for h in ledger.history(a["tenant"], a["device"])]
            else:
                failures.append(f"{where}: unknown op")
                continue
        except RelationshipError as error:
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
    if json.dumps(store, sort_keys=True) != before:
        failures.append(f"{name}: observations were changed")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for s in fixture["scenarios"] for f in run_scenario(s, fixture["directory"], fixture["observations"])]


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/user-device.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
