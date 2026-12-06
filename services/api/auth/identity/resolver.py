"""Python stdlib token verifier, stub identity store, and typed API principal resolver."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from typing import Any, Protocol

from .models import (
    ApiPrincipal,
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    InteractiveUserPrincipal,
    PrincipalType,
    SigningKeyRecord,
    ensure_utc,
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_INTERACTIVE_ONLY_CLAIMS = frozenset({"session_id", "auth_method"})
_COLLECTOR_ONLY_CLAIMS = frozenset({"collector_id", "device_id", "credential_id", "collector_type"})


class IdentityLookupError(RuntimeError):
    """Raised when the backing identity/revocation store fails."""


class IdentityStore(Protocol):
    """Interface for session and collector credential revocation lookups."""

    def lookup(self, credential_id: str) -> IdentityRecord | None:
        """Fetch identity record by session_id or credential_id; raise on backend failure."""


class StubIdentityStore:
    """Deterministic offline identity store for contract testing."""

    def __init__(
        self,
        records: dict[str, IdentityRecord] | None = None,
        *,
        fail_lookup: bool = False,
    ) -> None:
        self._records: dict[str, IdentityRecord] = dict(records or {})
        self.fail_lookup = fail_lookup

    def register(self, record: IdentityRecord) -> None:
        self._records[record.credential_id] = record

    def revoke(self, credential_id: str) -> None:
        existing = self._records.get(credential_id)
        if existing is not None:
            self._records[credential_id] = IdentityRecord(
                credential_id=existing.credential_id,
                principal_type=existing.principal_type,
                tenant_id=existing.tenant_id,
                revoked=True,
                subject_id=existing.subject_id,
                device_id=existing.device_id,
            )

    def lookup(self, credential_id: str) -> IdentityRecord | None:
        if self.fail_lookup:
            raise IdentityLookupError("Simulated identity store lookup failure")
        return self._records.get(credential_id)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def sign_identity_token(claims: dict[str, Any], *, kid: str, secret: bytes) -> str:
    """Create an HMAC-SHA256 signed token for offline stub/contract verification."""
    header = {"alg": "HS256", "typ": "UAD+JWT", "kid": kid}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


class PrincipalResolver:
    """Verifies signed credentials and translates them into typed API principals."""

    def __init__(
        self,
        *,
        expected_issuer: str,
        expected_audience: str,
        keyring: dict[str, SigningKeyRecord],
        identity_store: IdentityStore,
        max_clock_skew_seconds: int = 30,
        max_rollover_grace_seconds: int = 3600,
    ) -> None:
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self.keyring = dict(keyring)
        self.identity_store = identity_store
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.max_rollover_grace_seconds = max_rollover_grace_seconds

    def resolve(self, token: str | None, *, now: datetime | None = None) -> ApiPrincipal:
        """Verify token integrity, bounded key rollover, claims, and store state."""
        current_time = ensure_utc(now or datetime.now(timezone.utc))
        claims = self._verify_token(token, current_time)
        return self._translate_claims(claims)

    def _verify_token(self, token: str | None, now: datetime) -> dict[str, Any]:
        if not token or not isinstance(token, str):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "missing_token")
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "malformed_token")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            provided_sig = _b64url_decode(sig_b64)
        except (ValueError, UnicodeDecodeError) as exc:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_decode_failed") from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "invalid_token_objects")
        if header.get("alg") != "HS256":
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "unsupported_alg")

        kid = header.get("kid")
        key_record = self.keyring.get(kid) if isinstance(kid, str) else None
        if key_record is None:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "unknown_kid")
        if not key_record.is_valid_at(now, self.max_rollover_grace_seconds):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "key_rollover_expired")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(key_record.secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "invalid_signature")

        if claims.get("iss") != self.expected_issuer:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "issuer_mismatch")

        aud = claims.get("aud")
        aud_valid = aud == self.expected_audience or (
            isinstance(aud, list) and self.expected_audience in aud
        )
        if not aud_valid:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "audience_mismatch")

        exp = claims.get("exp")
        iat = claims.get("iat")
        if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "missing_temporal_claims")

        now_ts = now.timestamp()
        if now_ts > float(exp) + self.max_clock_skew_seconds:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_expired")
        nbf = claims.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)) or now_ts + self.max_clock_skew_seconds < float(nbf):
                raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_not_yet_valid")

        return claims

    def _translate_claims(self, claims: dict[str, Any]) -> ApiPrincipal:
        raw_kind = claims.get("principal_type")
        try:
            principal_type = PrincipalType(raw_kind)
        except ValueError as exc:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "invalid_principal_type") from exc

        tenant_id = claims.get("tenant_id")
        if not isinstance(tenant_id, str) or not UUID_RE.fullmatch(tenant_id):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "invalid_tenant_claim")

        raw_scopes = claims.get("scopes", [])
        if not isinstance(raw_scopes, list) or not all(isinstance(s, str) and s for s in raw_scopes):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "invalid_scopes_claim")
        scopes = frozenset(raw_scopes)

        issued_at = datetime.fromtimestamp(float(claims["iat"]), tz=timezone.utc)
        expires_at = datetime.fromtimestamp(float(claims["exp"]), tz=timezone.utc)
        issuer = str(claims["iss"])
        audience = self.expected_audience

        if principal_type == PrincipalType.INTERACTIVE_USER:
            if any(k in claims for k in _COLLECTOR_ONLY_CLAIMS):
                raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "mixed_principal_claims")
            subject_id = claims.get("sub")
            session_id = claims.get("session_id")
            auth_method = claims.get("auth_method")
            if not all(isinstance(v, str) and v for v in (subject_id, session_id, auth_method)):
                raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "missing_interactive_claims")
            record = self._lookup_and_verify_record(
                credential_id=session_id,
                expected_type=PrincipalType.INTERACTIVE_USER,
                expected_tenant_id=tenant_id,
                expected_subject_id=subject_id,
            )
            return InteractiveUserPrincipal(
                principal_id=f"user:{record.subject_id}",
                subject_id=str(subject_id),
                tenant_id=tenant_id,
                session_id=str(session_id),
                auth_method=str(auth_method),
                scopes=scopes,
                issuer=issuer,
                audience=audience,
                issued_at=issued_at,
                expires_at=expires_at,
            )

        if any(k in claims for k in _INTERACTIVE_ONLY_CLAIMS):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "mixed_principal_claims")
        collector_id = claims.get("collector_id")
        device_id = claims.get("device_id")
        credential_id = claims.get("credential_id")
        collector_type = claims.get("collector_type")
        if not all(
            isinstance(v, str) and v
            for v in (collector_id, device_id, credential_id, collector_type)
        ):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "missing_collector_claims")
        if not UUID_RE.fullmatch(str(device_id)):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "invalid_device_uuid")
        self._lookup_and_verify_record(
            credential_id=str(credential_id),
            expected_type=PrincipalType.COLLECTOR_SERVICE,
            expected_tenant_id=tenant_id,
            expected_device_id=str(device_id),
        )
        return CollectorServicePrincipal(
            principal_id=f"collector:{collector_id}",
            collector_id=str(collector_id),
            device_id=str(device_id),
            tenant_id=tenant_id,
            credential_id=str(credential_id),
            collector_type=str(collector_type),
            scopes=scopes,
            issuer=issuer,
            audience=audience,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def _lookup_and_verify_record(
        self,
        *,
        credential_id: str,
        expected_type: PrincipalType,
        expected_tenant_id: str,
        expected_subject_id: str | None = None,
        expected_device_id: str | None = None,
    ) -> IdentityRecord:
        try:
            record = self.identity_store.lookup(credential_id)
        except Exception as exc:  # Fail closed on any lookup failure
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "identity_lookup_failed") from exc

        if record is None:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_not_found")
        if record.revoked:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_revoked")
        if record.principal_type != expected_type:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "stored_principal_type_mismatch")
        if record.tenant_id != expected_tenant_id:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "stored_tenant_mismatch")
        if expected_subject_id is not None and record.subject_id != expected_subject_id:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "stored_subject_mismatch")
        if expected_device_id is not None and record.device_id != expected_device_id:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "stored_device_mismatch")
        return record


def authorize_principal(
    principal: ApiPrincipal,
    *,
    allowed_principal_types: frozenset[PrincipalType] | set[PrincipalType] | None = None,
    required_tenant_id: str | None = None,
    required_scopes: frozenset[str] | set[str] = frozenset(),
    required_device_id: str | None = None,
) -> ApiPrincipal:
    """Enforce principal kind, tenant boundary, device binding, and scopes without leaking details."""
    if allowed_principal_types is not None and principal.principal_type not in allowed_principal_types:
        raise IdentityResolutionError("UAD_AUTH_FORBIDDEN", "principal_type_not_allowed")

    if required_tenant_id is not None and principal.tenant_id != required_tenant_id:
        raise IdentityResolutionError("UAD_AUTH_TENANT_MISMATCH", "tenant_mismatch")

    if required_device_id is not None:
        if not isinstance(principal, CollectorServicePrincipal):
            raise IdentityResolutionError("UAD_AUTH_FORBIDDEN", "device_binding_requires_collector")
        if principal.device_id != required_device_id:
            raise IdentityResolutionError("UAD_AUTH_FORBIDDEN", "device_id_mismatch")

    if not frozenset(required_scopes).issubset(principal.scopes):
        raise IdentityResolutionError("UAD_AUTH_FORBIDDEN", "missing_required_scopes")

    return principal
