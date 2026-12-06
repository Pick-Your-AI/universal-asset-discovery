"""User identity model (UAD-E07-WP01-T01, #495). Standard library only, Python 3.12+.

* Principal key: an opaque UUID issued by the platform, scoped to one tenant, immutable and
  never reused. Kinds: ``human`` and ``service``.
* External provider subjects are bindings, not keys: one binding = (tenant, issuer, subject).
  The same subject from two issuers, or the same issuer and subject in two tenants, are
  independent principals. Nothing links them automatically.
* Profile claims (email, display name) are mutable, versioned and never used to find or
  merge principals. The same email in two tenants, or twice in one tenant, never joins
  identities.
* Missing ``iss`` or ``sub`` never provisions a principal.
* Lifecycle: ``active`` <-> ``suspended``; ``deactivated`` is terminal. A suspended or
  deactivated principal never gets access; a deactivated principal's binding is kept and a
  new sign-in with it is refused instead of silently creating a new principal.
* Service principals bind only to the service issuer and never to a human subject; human
  principals never bind to the service issuer.
* Identity data stays in user_data: ``catalog_leaks()`` rejects principal, subject, issuer,
  email or user fields in hardware or software catalog records.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

SERVICE_ISSUER = "uad-service"
IDENTITY_FIELDS = ("principal_id", "user_id", "subject", "sub", "issuer", "iss", "email", "display_name")


class IdentityError(Exception):
    pass


class MissingClaims(IdentityError):
    pass


class DeactivatedPrincipal(IdentityError):
    pass


class BindingConflict(IdentityError):
    pass


class UnknownPrincipal(IdentityError):
    pass


@dataclass
class _Principal:
    tenant_id: str
    principal_id: str
    kind: str
    status: str = "active"
    profiles: list = field(default_factory=list)   # versioned claims, append-only


class IdentityDirectory:
    def __init__(self, uuid_factory: Callable[[], str] | None = None):
        self._new_id = uuid_factory or (lambda: str(uuid.uuid4()))
        self._principals: dict[tuple[str, str], _Principal] = {}
        self._bindings: dict[tuple[str, str, str], str] = {}   # (tenant, issuer, subject) -> principal_id
        self._issued: set[str] = set()
        self.events: list[dict] = []

    def _issue(self) -> str:
        for _ in range(8):
            candidate = str(uuid.UUID(self._new_id()))
            if candidate not in self._issued:
                self._issued.add(candidate)
                return candidate
        raise IdentityError("could not issue an unused principal id")

    def _principal(self, tenant_id, principal_id) -> _Principal:
        principal = self._principals.get((tenant_id, principal_id))
        if principal is None:
            raise UnknownPrincipal(principal_id)
        return principal

    def _log(self, kind, tenant_id, principal_id, **detail):
        self.events.append({"event": kind, "tenant_id": tenant_id, "principal_id": principal_id, **detail})

    def resolve(self, tenant_id: str, claims: dict, at: str) -> dict:
        """Find the principal for (tenant, iss, sub), provisioning a human principal on first sight."""
        issuer, subject = claims.get("iss"), claims.get("sub")
        if not tenant_id or not issuer or not subject:
            raise MissingClaims("tenant, iss and sub are required; no identity is created without them")
        if issuer == SERVICE_ISSUER:
            raise BindingConflict("the service issuer cannot sign in human users")
        key = (tenant_id, issuer, subject)
        principal_id = self._bindings.get(key)
        if principal_id is None:
            principal_id = self._issue()
            self._principals[(tenant_id, principal_id)] = _Principal(tenant_id, principal_id, "human")
            self._bindings[key] = principal_id
            self._log("provisioned", tenant_id, principal_id, issuer=issuer, at=at)
        principal = self._principal(tenant_id, principal_id)
        if principal.status == "deactivated":
            raise DeactivatedPrincipal("principal is deactivated; an administrator must decide")
        profile = {k: claims[k] for k in ("email", "display_name") if claims.get(k)}
        if profile and (not principal.profiles or principal.profiles[-1]["claims"] != profile):
            principal.profiles.append({"version": len(principal.profiles) + 1, "claims": profile, "recorded_at": at})
        return {"principal_id": principal_id, "kind": principal.kind, "status": principal.status,
                "access": principal.status == "active"}

    def create_service_principal(self, tenant_id: str, service_name: str, at: str) -> str:
        key = (tenant_id, SERVICE_ISSUER, service_name)
        if key in self._bindings:
            raise BindingConflict("service already has a principal in this tenant")
        principal_id = self._issue()
        self._principals[(tenant_id, principal_id)] = _Principal(tenant_id, principal_id, "service")
        self._bindings[key] = principal_id
        self._log("service_provisioned", tenant_id, principal_id, service=service_name, at=at)
        return principal_id

    def bind(self, tenant_id, principal_id, issuer, subject, actor, evidence, at) -> None:
        """Explicit administrator link of another provider subject to an existing principal."""
        if not issuer or not subject or not actor or not evidence:
            raise MissingClaims("binding needs issuer, subject, actor and evidence")
        principal = self._principal(tenant_id, principal_id)
        if (issuer == SERVICE_ISSUER) != (principal.kind == "service"):
            raise BindingConflict("service and human identities never share bindings")
        owner = self._bindings.get((tenant_id, issuer, subject))
        if owner is not None and owner != principal_id:
            raise BindingConflict("subject already bound to another principal in this tenant")
        self._bindings[(tenant_id, issuer, subject)] = principal_id
        self._log("bound", tenant_id, principal_id, issuer=issuer, actor=actor, at=at)

    def set_status(self, tenant_id, principal_id, status, actor, at) -> None:
        principal = self._principal(tenant_id, principal_id)
        allowed = {"active": {"suspended", "deactivated"}, "suspended": {"active", "deactivated"}, "deactivated": set()}
        if status not in allowed[principal.status]:
            raise IdentityError(f"cannot move from {principal.status} to {status}")
        principal.status = status
        self._log(status, tenant_id, principal_id, actor=actor, at=at)

    def principal_count(self) -> int:
        return len(self._principals)

    def profile_history(self, tenant_id, principal_id) -> list:
        return [dict(p) for p in self._principal(tenant_id, principal_id).profiles]


def catalog_leaks(catalog: dict, path: str = "$") -> list[str]:
    found = []
    if isinstance(catalog, dict):
        for key, value in catalog.items():
            if key.lower() in IDENTITY_FIELDS:
                found.append(f"{path}.{key}")
            found += catalog_leaks(value, f"{path}.{key}")
    elif isinstance(catalog, list):
        for index, item in enumerate(catalog):
            found += catalog_leaks(item, f"{path}[{index}]")
    return found


def run_case(case: dict) -> list[str]:
    sequence = iter(case.get("principal_ids", []))
    directory = IdentityDirectory((lambda: next(sequence)) if "principal_ids" in case else None)
    refs, failures = {}, []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        ref = lambda value: refs.get(value, value) if isinstance(value, str) else value
        try:
            op = step["op"]
            if op == "resolve":
                resolved = directory.resolve(step["tenant"], step["claims"], step["at"])
                if "as" in step:
                    refs[step["as"]] = resolved["principal_id"]
                expect = step.get("expect", {})
                # Compare the listed fields; "principal_ref" names an earlier result that must be the same principal.
                result = {k: resolved[k] for k in expect if k != "principal_ref"}
                if "principal_ref" in expect:
                    same = refs.get(expect["principal_ref"]) == resolved["principal_id"]
                    result["principal_ref"] = expect["principal_ref"] if same else resolved["principal_id"]
            elif op == "service":
                refs[step["as"]] = directory.create_service_principal(step["tenant"], step["service"], step["at"])
                result = None
            elif op == "bind":
                result = directory.bind(step["tenant"], ref(step["principal"]), step["issuer"], step["subject"],
                                        step["actor"], step["evidence"], step["at"])
            elif op == "status":
                result = directory.set_status(step["tenant"], ref(step["principal"]), step["status"], step["actor"], step["at"])
            elif op == "count":
                result = directory.principal_count()
            elif op == "distinct":
                values = [refs[r] for r in step["refs"]]
                result = len(set(values)) == len(values)
            elif op == "same":
                result = refs[step["refs"][0]] == refs[step["refs"][1]]
            elif op == "profile_versions":
                result = [p["claims"] for p in directory.profile_history(step["tenant"], ref(step["principal"]))]
            else:
                failures.append(f"{where}: unknown op")
                continue
        except IdentityError as error:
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
    return failures


def run_fixture(path: Path | str, root: Path | str | None = None) -> list[str]:
    path = Path(path)
    fixture = json.loads(path.read_text(encoding="utf-8"))
    failures = [f for case in fixture["cases"] for f in run_case(case)]
    root = Path(root) if root else path.resolve().parents[4]
    for source in fixture.get("catalog_sources", []):
        leaks = catalog_leaks(json.loads((root / source).read_text(encoding="utf-8")).get("catalog", {}))
        if leaks:
            failures.append(f"{source}: identity fields in catalog: {leaks}")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/uad/tenant-device/user-identity-model.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
