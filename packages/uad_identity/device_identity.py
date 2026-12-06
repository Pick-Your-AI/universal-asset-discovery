"""Canonical device identity (UAD-E02-WP06-T01, #243). Standard library only, Python 3.12+.

Rules:

* The server issues each device UUID. It is immutable and belongs to one tenant for life.
  A UUID is never issued twice, across all tenants, including retired and merged devices.
* Source matches are opaque and scoped: the server keeps only an HMAC of
  (tenant, source, source-local id). The raw local id is never stored, and the same local id
  in two tenants gives unrelated tokens, so nothing can match across tenants.
* No hardware fingerprinting: no API takes hardware attributes, and no identity is derived
  from them.
* Enrollment, credential rotation, reinstall, retirement (reset) and merge corrections are
  append-only events with their evidence. Merges never delete or rename a UUID.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable


class IdentityError(Exception):
    """Base class for identity contract violations."""


class UnknownDevice(IdentityError):
    """Device not found in this tenant. Also raised for another tenant's device, so its existence does not leak."""


class SourceConflict(IdentityError):
    """A scoped source token is already bound to a different active device in the tenant."""


class UuidExhausted(IdentityError):
    """The UUID generator kept returning already-issued values."""


@dataclass(frozen=True)
class IdentityEvent:
    kind: str
    tenant_id: str
    device_id: str
    at: str
    evidence: dict


@dataclass
class _Device:
    device_id: str
    tenant_id: str
    enrollment_id: str
    credential_generation: int = 1
    status: str = "active"          # active | retired | merged
    merged_into: str | None = None
    tokens: set = field(default_factory=set)


class DeviceRegistry:
    MAX_UUID_ATTEMPTS = 8

    def __init__(self, secret: bytes, uuid_factory: Callable[[], str] | None = None):
        if len(secret) < 16:
            raise ValueError("secret must be at least 16 bytes")
        self._secret = secret
        self._new_uuid = uuid_factory or (lambda: str(uuid.uuid4()))
        self._issued: set[str] = set()
        self._devices: dict[str, _Device] = {}
        self._bindings: dict[tuple[str, str], str] = {}   # (tenant_id, token) -> device_id
        self.events: list[IdentityEvent] = []

    # -- helpers -----------------------------------------------------------------------------
    def scoped_token(self, tenant_id: str, source_id: str, local_id: str) -> str:
        message = "\x1f".join((tenant_id, source_id, local_id)).encode("utf-8")
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def _issue_uuid(self) -> str:
        for _ in range(self.MAX_UUID_ATTEMPTS):
            candidate = str(uuid.UUID(self._new_uuid()))
            if candidate not in self._issued:
                self._issued.add(candidate)
                return candidate
            self._record("uuid_collision_rejected", "", candidate, "", {"candidate": candidate})
        raise UuidExhausted(f"no unused UUID after {self.MAX_UUID_ATTEMPTS} attempts")

    def _device(self, tenant_id: str, device_id: str) -> _Device:
        device = self._devices.get(device_id)
        if device is None or device.tenant_id != tenant_id:
            raise UnknownDevice(device_id)
        return device

    def _record(self, kind, tenant_id, device_id, at, evidence):
        self.events.append(IdentityEvent(kind, tenant_id, device_id, at, dict(evidence)))

    def _canonical(self, device_id: str) -> str:
        while self._devices[device_id].status == "merged":
            device_id = self._devices[device_id].merged_into
        return device_id

    # -- operations --------------------------------------------------------------------------
    def enroll(self, tenant_id: str, enrollment_id: str, at: str) -> str:
        device_id = self._issue_uuid()
        self._devices[device_id] = _Device(device_id, tenant_id, enrollment_id)
        self._record("enrolled", tenant_id, device_id, at, {"enrollment_id": enrollment_id})
        return device_id

    def bind_source(self, tenant_id: str, device_id: str, source_id: str, local_id: str, at: str) -> str:
        device = self._device(tenant_id, device_id)
        token = self.scoped_token(tenant_id, source_id, local_id)
        owner = self._bindings.get((tenant_id, token))
        if owner and owner != device_id and self._devices[owner].status == "active":
            raise SourceConflict(f"source match already bound to another device in tenant {tenant_id}")
        self._bindings[(tenant_id, token)] = device_id
        device.tokens.add(token)
        self._record("source_bound", tenant_id, device_id, at, {"source_id": source_id, "token": token})
        return token

    def resolve(self, tenant_id: str, source_id: str, local_id: str) -> str | None:
        """Return the active device for this scoped source match in this tenant, or None."""
        owner = self._bindings.get((tenant_id, self.scoped_token(tenant_id, source_id, local_id)))
        if owner is None:
            return None
        owner = self._canonical(owner)
        return owner if self._devices[owner].status == "active" else None

    def rotate_credential(self, tenant_id: str, device_id: str, at: str) -> int:
        device = self._device(tenant_id, device_id)
        if device.status != "active":
            raise IdentityError(f"cannot rotate a {device.status} device")
        device.credential_generation += 1
        self._record("credential_rotated", tenant_id, device_id, at,
                     {"generation": device.credential_generation})
        return device.credential_generation

    def reinstall(self, tenant_id: str, enrollment_id: str, at: str,
                  source_id: str, local_id: str) -> tuple[str, str | None]:
        """A reinstalled agent has lost its credential, so it gets a new UUID.

        If its scoped source match already belongs to an active device in the same tenant,
        that device is recorded as a merge candidate. Nothing is merged automatically.
        """
        previous = self.resolve(tenant_id, source_id, local_id)
        device_id = self.enroll(tenant_id, enrollment_id, at)
        token = self.scoped_token(tenant_id, source_id, local_id)
        self._devices[device_id].tokens.add(token)
        if previous is None:
            self._bindings[(tenant_id, token)] = device_id
        else:
            self._record("merge_candidate", tenant_id, device_id, at,
                         {"candidate": previous, "source_id": source_id, "token": token})
        return device_id, previous

    def retire(self, tenant_id: str, device_id: str, at: str, reason: str) -> None:
        """Reset: the UUID is retired for good and its source matches stop resolving."""
        device = self._device(tenant_id, device_id)
        device.status = "retired"
        self._record("retired", tenant_id, device_id, at, {"reason": reason})

    def merge(self, tenant_id: str, survivor_id: str, merged_id: str, at: str,
              actor: str, evidence: dict) -> None:
        if not evidence or not actor:
            raise IdentityError("a merge correction needs an actor and evidence")
        survivor = self._device(tenant_id, survivor_id)
        merged = self._device(tenant_id, merged_id)
        if survivor_id == merged_id or survivor.status != "active" or merged.status != "active":
            raise IdentityError("merge needs two different active devices")
        merged.status, merged.merged_into = "merged", survivor_id
        for token in merged.tokens:
            self._bindings[(tenant_id, token)] = survivor_id
        self._record("merged", tenant_id, merged_id, at,
                     {"survivor": survivor_id, "actor": actor, **evidence})

    def undo_merge(self, tenant_id: str, merged_id: str, at: str, actor: str, evidence: dict) -> None:
        if not evidence or not actor:
            raise IdentityError("an undo correction needs an actor and evidence")
        merged = self._device(tenant_id, merged_id)
        if merged.status != "merged":
            raise IdentityError("device is not merged")
        survivor = merged.merged_into
        merged.status, merged.merged_into = "active", None
        for token in merged.tokens:
            self._bindings[(tenant_id, token)] = merged_id
        self._record("merge_undone", tenant_id, merged_id, at,
                     {"former_survivor": survivor, "actor": actor, **evidence})

    def lookup(self, tenant_id: str, device_id: str) -> dict:
        device = self._device(tenant_id, device_id)
        return {"device_id": device.device_id, "tenant_id": device.tenant_id, "status": device.status,
                "canonical_device_id": self._canonical(device_id),
                "credential_generation": device.credential_generation}

    def history(self, tenant_id: str, device_id: str) -> list[IdentityEvent]:
        self._device(tenant_id, device_id)
        return [e for e in self.events if e.tenant_id == tenant_id and e.device_id == device_id]


def run_scenario(scenario: dict, secret: bytes) -> list[str]:
    """Run one fixture scenario. Return failures; an empty list means it behaved as declared."""
    sequence = iter(scenario.get("uuid_sequence", []))
    factory = (lambda: next(sequence)) if "uuid_sequence" in scenario else None
    registry = DeviceRegistry(secret, factory)
    refs: dict[str, str] = {}
    failures = []
    name = scenario["name"]

    def ref(value):
        return refs.get(value, value) if isinstance(value, str) else value

    for index, step in enumerate(scenario["steps"]):
        where = f"{name} step {index} ({step['op']})"
        args = {k: ref(v) for k, v in step.items() if k not in {"op", "as", "expect", "expect_error"}}
        try:
            if step["op"] == "assert_distinct":
                values = [refs[r] for r in step["refs"]]
                if len(set(values)) != len(values):
                    failures.append(f"{where}: expected distinct devices, got {values}")
                continue
            if step["op"] == "assert_tenant":
                actual = registry.lookup(args["tenant"], args["device"])["tenant_id"]
                result = actual
            elif step["op"] == "enroll":
                result = registry.enroll(args["tenant"], args["enrollment"], args["at"])
            elif step["op"] == "bind":
                result = registry.bind_source(args["tenant"], args["device"], args["source"],
                                              args["local_id"], args["at"])
            elif step["op"] == "resolve":
                result = registry.resolve(args["tenant"], args["source"], args["local_id"])
            elif step["op"] == "rotate":
                result = registry.rotate_credential(args["tenant"], args["device"], args["at"])
            elif step["op"] == "reinstall":
                result = registry.reinstall(args["tenant"], args["enrollment"], args["at"],
                                            args["source"], args["local_id"])
                refs[step["as"]] = result[0]
                result = result[1]
            elif step["op"] == "retire":
                result = registry.retire(args["tenant"], args["device"], args["at"], args["reason"])
            elif step["op"] == "merge":
                result = registry.merge(args["tenant"], args["survivor"], args["merged"], args["at"],
                                        args["actor"], args["evidence"])
            elif step["op"] == "undo_merge":
                result = registry.undo_merge(args["tenant"], args["merged"], args["at"],
                                             args["actor"], args["evidence"])
            elif step["op"] == "canonical":
                result = registry.lookup(args["tenant"], args["device"])["canonical_device_id"]
            else:
                failures.append(f"{where}: unknown op")
                continue
        except IdentityError as error:
            if step.get("expect_error") != type(error).__name__:
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
            continue
        if "as" in step and step["op"] != "reinstall":
            refs[step["as"]] = result
        if "expect" in step and result != ref(step["expect"]):
            failures.append(f"{where}: expected {ref(step['expect'])}, got {result}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    return [failure for scenario in fixture["scenarios"] for failure in run_scenario(scenario, secret)]


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/device-id.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
