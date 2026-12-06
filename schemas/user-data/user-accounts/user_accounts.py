"""User accounts (UAD-E07-WP03-T01, #497). Standard library only, Python 3.12+.

Tenant-scoped accounts on top of the user identity model (#495) and the organization and tenant
model (#496). No passwords or tokens are ever accepted or stored; sign-in is federated.

* Invitation: a tenant owner or admin invites an address with a reason. Only a SHA-256 of the
  normalized address is kept. A second pending invitation for the same address is refused.
* Activation: the invitee signs in through an identity provider; the #495 directory finds or
  creates the principal for (tenant, iss, sub). The provider must assert ``email_verified: true``
  for the invited address; missing or false verification refuses activation and links nothing.
  An invitation is used once and expires.
* Federated linkage: an account links one or more (iss, sub) pairs. A sign-in through a new
  issuer is a different principal with no account; it is linked only by an explicit admin
  action with evidence. Email and display name never find, link or merge accounts.
* States: ``invited`` -> ``active`` <-> ``suspended``; ``deactivated`` is terminal. Every change
  records actor, reason and time. Only ``active`` accounts may ``query`` or ``enroll``.
* Everything is tenant-scoped: another tenant's account is not found.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADMIN_ROLES = ("owner", "admin")
ACTIONS = ("query", "enroll")
CREDENTIAL_FIELDS = ("password", "passwd", "token", "access_token", "refresh_token", "id_token", "secret", "api_key")


def _load_identity_model():
    name = "uad_user_identity_model_for_accounts"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, HERE.parent / "user-identity-model" / "user_identity_model.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


class AccountError(Exception):
    pass


def address_hash(address: str) -> str:
    return "sha256:" + hashlib.sha256(address.strip().lower().encode("utf-8")).hexdigest()


def _t(value):
    return datetime.fromisoformat(value)


class AccountService:
    def __init__(self, roles: dict, directory=None):
        self.roles = roles                                   # (tenant_id, principal_id) -> role
        self.directory = directory or _load_identity_model().IdentityDirectory()
        self.accounts: dict[str, dict] = {}
        self.invitations: dict[str, dict] = {}
        self.audit: list[dict] = []
        self._n = 0

    @staticmethod
    def _no_credentials(payload: dict):
        bad = sorted(k for k in payload if k.lower() in CREDENTIAL_FIELDS)
        if bad:
            raise AccountError(f"credentials are never accepted: {bad}")

    def _admin(self, tenant_id, actor):
        if self.roles.get((tenant_id, actor)) not in ADMIN_ROLES:
            raise AccountError("only a tenant owner or admin may do this")

    def _account(self, tenant_id, account_id):
        account = self.accounts.get(account_id)
        if account is None or account["tenant_id"] != tenant_id:
            raise AccountError("account not found in tenant")
        return account

    def _change(self, account, state, actor, reason, at):
        if not reason:
            raise AccountError("a reason is required")
        account["history"].append({"from": account["state"], "to": state, "actor": actor, "reason": reason, "at": at})
        account["state"] = state
        self.audit.append({"event": state, "tenant_id": account["tenant_id"], "account_id": account["account_id"], "actor": actor, "at": at})

    def invite(self, tenant_id, invitation_id, address, actor, reason, expires_at, at, **extra) -> dict:
        self._no_credentials(extra)
        self._admin(tenant_id, actor)
        if not reason:
            raise AccountError("a reason is required")
        digest = address_hash(address)
        for inv in self.invitations.values():
            if inv["tenant_id"] == tenant_id and inv["address_hash"] == digest and inv["state"] == "pending" \
                    and _t(at) < _t(inv["expires_at"]):
                raise AccountError(f"duplicate invitation: {inv['invitation_id']} is still pending")
        self._n += 1
        account_id = f"acct-{self._n}"
        self.accounts[account_id] = {"tenant_id": tenant_id, "account_id": account_id, "state": "invited",
                                     "federated_links": [], "invited_by": actor, "history": []}
        self.invitations[invitation_id] = {"invitation_id": invitation_id, "tenant_id": tenant_id, "address_hash": digest,
                                           "account_id": account_id, "state": "pending", "expires_at": expires_at,
                                           "invited_by": actor, "reason": reason, "created_at": at}
        self.audit.append({"event": "invited", "tenant_id": tenant_id, "account_id": account_id, "actor": actor, "at": at})
        return {"account_id": account_id, "state": "invited"}

    def revoke_invitation(self, tenant_id, invitation_id, actor, reason, at) -> None:
        self._admin(tenant_id, actor)
        inv = self.invitations.get(invitation_id)
        if inv is None or inv["tenant_id"] != tenant_id or inv["state"] != "pending":
            raise AccountError("no pending invitation to revoke")
        inv["state"] = "revoked"
        self._change(self._account(tenant_id, inv["account_id"]), "deactivated", actor, reason, at)

    def activate(self, tenant_id, invitation_id, claims: dict, at) -> dict:
        self._no_credentials(claims)
        inv = self.invitations.get(invitation_id)
        if inv is None or inv["tenant_id"] != tenant_id:
            raise AccountError("invitation not found in tenant")
        if inv["state"] != "pending":
            raise AccountError(f"invitation is {inv['state']}")
        if _t(at) >= _t(inv["expires_at"]):
            raise AccountError("invitation expired")
        if claims.get("email_verified") is not True:
            raise AccountError("the identity provider did not verify the email; nothing is linked")
        if not claims.get("email") or address_hash(claims["email"]) != inv["address_hash"]:
            raise AccountError("verified email does not match the invitation")
        principal = self.directory.resolve(tenant_id, {k: claims[k] for k in ("iss", "sub", "email", "display_name") if k in claims}, at)
        if self.account_for(tenant_id, principal["principal_id"]) is not None:
            raise AccountError("this identity already has an account in the tenant")
        account = self._account(tenant_id, inv["account_id"])
        account["federated_links"].append({"principal_id": principal["principal_id"], "issuer": claims["iss"],
                                           "linked_at": at, "linked_by": "invitation", "ended_at": None})
        inv["state"] = "used"
        self._change(account, "active", principal["principal_id"], "invitation accepted", at)
        return {"account_id": account["account_id"], "state": "active", "principal_id": principal["principal_id"]}

    def sign_in(self, tenant_id, claims, at) -> dict:
        """Resolve a federated sign-in to its principal and, if linked, its account. Never links."""
        self._no_credentials(claims)
        principal = self.directory.resolve(tenant_id, {k: claims[k] for k in ("iss", "sub", "email", "display_name") if k in claims}, at)
        account = self.account_for(tenant_id, principal["principal_id"])
        return {"principal_id": principal["principal_id"], "account_id": account["account_id"] if account else None}

    def link_identity(self, tenant_id, account_id, principal_id, issuer, actor, reason, evidence, at) -> None:
        self._admin(tenant_id, actor)
        if not reason or not evidence:
            raise AccountError("linking needs a reason and evidence")
        account = self._account(tenant_id, account_id)
        other = self.account_for(tenant_id, principal_id)
        if other is not None and other["account_id"] != account_id:
            raise AccountError("that identity belongs to another account")
        account["federated_links"].append({"principal_id": principal_id, "issuer": issuer, "linked_at": at,
                                           "linked_by": actor, "reason": reason, "evidence": evidence, "ended_at": None})
        self.audit.append({"event": "linked", "tenant_id": tenant_id, "account_id": account_id, "actor": actor, "at": at})

    def account_for(self, tenant_id, principal_id):
        for account in self.accounts.values():
            if account["tenant_id"] == tenant_id and any(l["principal_id"] == principal_id and l["ended_at"] is None
                                                         for l in account["federated_links"]):
                return account
        return None

    def set_state(self, tenant_id, account_id, state, actor, reason, at) -> None:
        self._admin(tenant_id, actor)
        account = self._account(tenant_id, account_id)
        allowed = {"active": {"suspended", "deactivated"}, "suspended": {"active", "deactivated"}, "invited": {"deactivated"}, "deactivated": set()}
        if state not in allowed[account["state"]]:
            raise AccountError(f"cannot move from {account['state']} to {state}")
        self._change(account, state, actor, reason, at)

    def authorize(self, tenant_id, principal_id, action) -> bool:
        if action not in ACTIONS:
            return False
        account = self.account_for(tenant_id, principal_id)
        return account is not None and account["state"] == "active"


def run_case(case: dict, roles: list) -> list[str]:
    service = AccountService({(r["tenant_id"], r["principal_id"]): r["role"] for r in roles})
    refs, failures = {}, []

    def ref(value):
        return refs.get(value, value) if isinstance(value, str) else value

    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "invite":
                result = service.invite(step["tenant"], step["invitation"], step["address"], step["actor"], step["reason"],
                                        step["expires_at"], step["at"], **step.get("extra", {}))
                refs[step["as"]] = result["account_id"]
            elif op == "revoke_invitation":
                result = service.revoke_invitation(step["tenant"], step["invitation"], step["actor"], step["reason"], step["at"])
            elif op == "activate":
                result = service.activate(step["tenant"], step["invitation"], step["claims"], step["at"])
                refs[step["as"]] = result["principal_id"]
                result = {"account": next(k for k, v in refs.items() if v == result["account_id"]), "state": result["state"]}
            elif op == "sign_in":
                result = service.sign_in(step["tenant"], step["claims"], step["at"])
                refs[step["as"]] = result["principal_id"]
                result = {"account": next((k for k, v in refs.items() if v == result["account_id"]), None) if result["account_id"] else None}
            elif op == "link":
                result = service.link_identity(step["tenant"], ref(step["account"]), ref(step["principal"]), step["issuer"],
                                               step["actor"], step["reason"], step["evidence"], step["at"])
            elif op == "state":
                result = service.set_state(step["tenant"], ref(step["account"]), step["state"], step["actor"], step["reason"], step["at"])
            elif op == "authorize":
                result = {a: service.authorize(step["tenant"], ref(step["principal"]), a) for a in step["actions"]}
            elif op == "account_state":
                result = service._account(step["tenant"], ref(step["account"]))["state"]
            elif op == "distinct":
                values = [ref(r) for r in step["refs"]]
                result = len(set(values)) == len(values)
            elif op == "count_accounts":
                result = len(service.accounts)
            else:
                failures.append(f"{where}: unknown op")
                continue
        except AccountError as error:
            if not step.get("expect_error"):
                failures.append(f"{where}: unexpected error: {error}")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if step.get("expect_error"):
            failures.append(f"{where}: expected an error, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    stored = json.dumps([service.accounts, service.invitations, service.audit])
    for address in case.get("addresses_never_stored", []):
        if address.lower() in stored.lower():
            failures.append(f"{case['name']}: an invitee address is stored in plain text")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture["roles"])]


if __name__ == "__main__":
    default = HERE.parents[2] / "tests/fixtures/uad/tenant-device/user-accounts.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
