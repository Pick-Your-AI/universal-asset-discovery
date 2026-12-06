"""Agent authentication contract (UAD-E03-WP12-T01, #314).

Tenant-bound, least-privilege, revocable agent identity with OS credential
storage. Standard library only; Python 3.12+.

Rules:

* Enrollment provisions a short-lived credential for one tenant-bound agent
  with the single least-privilege role ``collector``. Credentials live in OS
  credential storage (the contract records the storage backend reference
  only); the raw token is returned once at provisioning and never again.
* Submission verifies tenant binding, credential hash, expiry and revocation.
  A cross-tenant token, an expired credential and a revoked agent are all
  refused with stable codes.
* Renewal requires the current valid token and rotates it: the old token is
  invalidated and the new one is short-lived again.
* Revocation requires a tenant administrator and is permanent: a revoked
  agent can neither submit nor renew.
* No secrets in envelopes or logs: envelopes carrying secret keys are
  refused, and every diagnostic is redacted — no result or refusal ever
  contains the token. All tokens are synthetic fake strings
  (``fake-token-<hex8>``); no real key material exists anywhere.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

CONTRACT_VERSION = "1.0.0"
SHORT_TTL_SECONDS = 3600
VALID_ROLES = ("collector",)

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")

SECRET_KEYS = frozenset({
    "token", "secret", "credential", "password", "api_key", "private_key",
})
SECRET_KEY_SUBSTRINGS = ("token", "secret", "password")


def _utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not ISO_DT_RE.fullmatch(value):
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _fake_token(agent_id: str, tenant_id: str, nonce: str) -> str:
    """Synthetic fake token; deterministic but never real key material."""
    digest = hashlib.sha256(f"{agent_id}\x1f{tenant_id}\x1f{nonce}".encode("utf-8")).hexdigest()
    return f"fake-token-{digest[:12]}"


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def find_secret_keys(payload: Any) -> list[str]:
    """Secret keys at any depth — they never belong in envelopes or logs."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in SECRET_KEYS or any(
                token in lowered for token in SECRET_KEY_SUBSTRINGS
            )) and value is not None:
                found.append(key)
            found.extend(find_secret_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_secret_keys(item))
    return sorted(set(found))


@dataclass
class AgentAuthStore:
    """In-memory reference store for tenant-bound agent credentials."""

    tenant_admins: dict[str, list[str]] = field(default_factory=dict)
    agents: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_tenant_admin(self, operation: dict[str, Any]) -> dict[str, Any]:
        tenant_id = str(operation.get("tenant_id") or "")
        account_id = str(operation.get("account_id") or "")
        if not tenant_id or not account_id:
            return {"disposition": "refused", "reason": "invalid_shape"}
        admins = self.tenant_admins.setdefault(tenant_id, [])
        if account_id not in admins:
            admins.append(account_id)
        return {"disposition": "accepted", "reason": "ok"}

    def enroll(self, operation: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(operation.get("agent_id") or "")
        tenant_id = str(operation.get("tenant_id") or "")
        role = operation.get("role", "collector")
        issued_at = _utc(operation.get("issued_at"))
        if not agent_id or not tenant_id or issued_at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        if role not in VALID_ROLES:
            return {"disposition": "refused", "reason": "invalid_role"}
        if agent_id in self.agents:
            return {"disposition": "refused", "reason": "duplicate_enrollment"}
        nonce = str(operation.get("nonce") or "enroll")
        token = _fake_token(agent_id, tenant_id, nonce)
        expires_at = issued_at + timedelta(seconds=SHORT_TTL_SECONDS)
        self.agents[agent_id] = {
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "role": role,
            "status": "enrolled",
            "token_hash": _token_hash(token),
            "issued_at": issued_at.isoformat(),
            "expires_at": expires_at.isoformat(),
            "os_credential_storage": None,
        }
        # Provisioning response carries the token exactly once; envelopes and
        # logs never do.
        return {
            "disposition": "accepted",
            "reason": "ok",
            "provisioning": {
                "agent_id": agent_id,
                "tenant_id": tenant_id,
                "token": token,
                "expires_at": expires_at.isoformat(),
                "ttl_seconds": SHORT_TTL_SECONDS,
            },
        }

    def store_os_credential(self, operation: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(operation.get("agent_id") or "")
        agent = self.agents.get(agent_id)
        if agent is None:
            return {"disposition": "refused", "reason": "unknown_agent"}
        backend = str(operation.get("backend") or "system_keychain")
        agent["os_credential_storage"] = backend
        return {
            "disposition": "accepted",
            "reason": "ok",
            "credential_reference": {"agent_id": agent_id, "backend": backend},
        }

    def _verify(self, operation: dict[str, Any], at: datetime) -> tuple[dict[str, Any] | None, str | None]:
        agent_id = str(operation.get("agent_id") or "")
        tenant_id = str(operation.get("tenant_id") or "")
        token = operation.get("token")
        agent = self.agents.get(agent_id)
        if agent is None or agent["tenant_id"] != tenant_id:
            return None, "cross_tenant_credential"
        if agent["status"] == "revoked":
            return None, "revoked_agent"
        if not isinstance(token, str) or not hmac.compare_digest(_token_hash(token), agent["token_hash"]):
            return None, "invalid_credential"
        expires_at = _utc(agent["expires_at"])
        if expires_at is None or at >= expires_at:
            return None, "expired_credential"
        return agent, None

    def submit(self, operation: dict[str, Any]) -> dict[str, Any]:
        at = _utc(operation.get("at"))
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        envelope = operation.get("envelope")
        if not isinstance(envelope, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        secret_keys = find_secret_keys(envelope)
        if secret_keys:
            return {
                "disposition": "refused",
                "reason": "secret_in_envelope",
                "redacted_fields": secret_keys,
            }
        agent, refusal = self._verify(operation, at)
        if refusal is not None:
            return {"disposition": "refused", "reason": refusal}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "diagnostic": {
                "agent_id": operation.get("agent_id"),
                "tenant_id": operation.get("tenant_id"),
                "at": operation.get("at"),
            },
        }

    def renew(self, operation: dict[str, Any]) -> dict[str, Any]:
        at = _utc(operation.get("at"))
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        agent, refusal = self._verify(operation, at)
        if refusal is not None:
            return {"disposition": "refused", "reason": refusal}
        assert agent is not None
        nonce = str(operation.get("nonce") or "renew")
        token = _fake_token(agent["agent_id"], agent["tenant_id"], nonce)
        expires_at = at + timedelta(seconds=SHORT_TTL_SECONDS)
        agent["token_hash"] = _token_hash(token)
        agent["issued_at"] = at.isoformat()
        agent["expires_at"] = expires_at.isoformat()
        return {
            "disposition": "accepted",
            "reason": "ok",
            "provisioning": {
                "agent_id": agent["agent_id"],
                "tenant_id": agent["tenant_id"],
                "token": token,
                "expires_at": expires_at.isoformat(),
                "ttl_seconds": SHORT_TTL_SECONDS,
            },
        }

    def revoke(self, operation: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(operation.get("agent_id") or "")
        tenant_id = str(operation.get("tenant_id") or "")
        actor = str(operation.get("actor") or "")
        agent = self.agents.get(agent_id)
        if agent is None or agent["tenant_id"] != tenant_id:
            return {"disposition": "refused", "reason": "cross_tenant_credential"}
        if actor not in self.tenant_admins.get(tenant_id, []):
            return {"disposition": "refused", "reason": "unauthorized_revoker"}
        agent["status"] = "revoked"
        return {"disposition": "accepted", "reason": "ok", "diagnostic": {"agent_id": agent_id}}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "register_tenant_admin":
            return self.register_tenant_admin(operation)
        if op_type == "enroll":
            return self.enroll(operation)
        if op_type == "store_os_credential":
            return self.store_os_credential(operation)
        if op_type == "submit":
            return self.submit(operation)
        if op_type == "renew":
            return self.renew(operation)
        if op_type == "revoke":
            return self.revoke(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}


def assert_no_secret_in_diagnostic(result: dict[str, Any], token: str | None = None) -> None:
    """Redaction assertion: no result or refusal may contain the token."""
    serialized = str(result)
    if "token" in result.get("provisioning", {}):
        serialized = serialized.replace(result["provisioning"]["token"], "")
    if token is not None:
        assert token not in serialized, f"secret leaked into diagnostic: {result!r}"
    if "diagnostic" in result:
        assert "token" not in str(result["diagnostic"]).lower()
        assert "secret" not in str(result["diagnostic"]).lower()
