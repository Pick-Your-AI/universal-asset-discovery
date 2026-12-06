"""Ingestion authentication with enrolled, scoped collector credentials (UAD-E12-WP03-T01, #855).

Contract: docs/architecture/contracts/e12-03-auth-collector.md.
Standard library only (Python 3.12+). Builds on, without changing them:
  - #498 device enrollment (schemas/user-data/device-enrollment/): the enrollment
    record is the only source of tenant and device authority
  - #913 typed principals (services/api/auth/identity/): signature, kid rollover,
    issuer, audience, exp/nbf, claim separation and the stored-binding checks
  - #854 observations endpoint: CollectorIngestAuthenticator has the resolver
    interface the endpoint takes, so it plugs in unchanged

A collector credential belongs to exactly one enrollment. Its binding
(tenant_id, device_id) is read from that enrollment record at every request,
never copied onto the credential and never taken from the token.

Order of checks for one assertion (a short-lived signed token naming a credential):
  1. #913 PrincipalResolver: signature and kid, iss, aud, exp and nbf, claim kinds;
     the identity store it consults answers with the ENROLLMENT's tenant and device,
     so a token claiming another tenant or device fails as stored_*_mismatch
  2. collector principal only
  3. assertion lifetime: exp - iat within MAX_ASSERTION_TTL_SECONDS, iat not in the future
  4. credential lifetime: not_before, expires_at, retire_at after a rotation, revoked_at
  5. enrollment: exists in the credential's tenant, status enrolled, collector type matches
     (its tenant and device already equal the token's: step 1 compared them)
  6. scopes in the token are a subset of the scopes granted to the credential
  7. the route's required scope (ingest:write)
Failures 1 and 3-6 are 401 UAD_AUTH_UNAUTHENTICATED; 2 and 7 are 403 UAD_AUTH_FORBIDDEN
as in #913. With this store an interactive session token already fails in step 1
(401 credential_not_found: the store holds collector credentials only), so step 2
is defence in depth. The external envelope is the #913 generic one; the specific reason goes
only to the internal audit log, which never holds the assertion or key bytes.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    PrincipalResolver,
    PrincipalType,
    authorize_principal,
)

# Provisional bounds, not measured.
MAX_ASSERTION_TTL_SECONDS = 300          # a collector assertion lives at most 5 minutes
MAX_CREDENTIAL_TTL_SECONDS = 7 * 86400   # a credential must be rotated within 7 days
MAX_ROTATION_OVERLAP_SECONDS = 3600      # old and new credential both valid at most 1 hour (= #913 max kid grace)
REQUIRED_SCOPE = "ingest:write"
GRANTABLE_SCOPES = frozenset({"ingest:write", "devices:write"})
ACTIVE_ENROLLMENT = "enrolled"


class CredentialError(Exception):
    """Refused administrative operation (issue, rotate, revoke). Not a request denial."""


@dataclass(frozen=True)
class CollectorCredential:
    credential_id: str
    enrollment_id: str
    tenant_id: str          # the enrollment's tenant: the key for finding the enrollment, never trusted alone
    scopes: frozenset[str]
    not_before: datetime
    expires_at: datetime
    retire_at: datetime | None = None
    revoked_at: datetime | None = None
    rotated_from: str | None = None


@dataclass
class CollectorCredentialStore:
    """Credentials for #498 enrollments. ``enrollments`` is the #498 EnrollmentService
    (or anything with ``_enrollment(tenant_id, enrollment_id)`` that raises for an
    unknown or foreign record)."""

    enrollments: object
    credentials: dict[str, CollectorCredential] = field(default_factory=dict)
    fail_lookup: bool = False
    log: list[dict] = field(default_factory=list)

    def enrollment(self, credential: CollectorCredential) -> dict:
        return self.enrollments._enrollment(credential.tenant_id, credential.enrollment_id)

    def issue(self, credential_id, tenant_id, enrollment_id, scopes, now, ttl_seconds, rotated_from=None):
        if credential_id in self.credentials:
            raise CredentialError("credential id already used")
        try:
            record = self.enrollments._enrollment(tenant_id, enrollment_id)
        except Exception as error:
            raise CredentialError("unknown enrollment") from error
        if record["status"] != ACTIVE_ENROLLMENT:
            raise CredentialError(f"enrollment is {record['status']}")
        scopes = frozenset(scopes)
        if not scopes or not scopes <= GRANTABLE_SCOPES:
            raise CredentialError(f"scopes must be a non-empty subset of {sorted(GRANTABLE_SCOPES)}")
        if not 0 < ttl_seconds <= MAX_CREDENTIAL_TTL_SECONDS:
            raise CredentialError(f"credential lifetime must be 1 to {MAX_CREDENTIAL_TTL_SECONDS} seconds")
        credential = CollectorCredential(credential_id, enrollment_id, tenant_id, scopes, now,
                                         now + timedelta(seconds=ttl_seconds), rotated_from=rotated_from)
        self.credentials[credential_id] = credential
        self.log.append({"event": "credential_issued", "credential_id": credential_id,
                         "enrollment_id": enrollment_id, "at": now.isoformat()})
        return credential

    def rotate(self, old_id, new_id, now, overlap_seconds, ttl_seconds):
        """New credential for the same enrollment; the old one stays valid for the overlap only."""
        old = self.credentials.get(old_id)
        if old is None or old.revoked_at is not None or old.retire_at is not None or now >= old.expires_at:
            raise CredentialError("only an active, unrotated credential can be rotated")
        if not 0 <= overlap_seconds <= MAX_ROTATION_OVERLAP_SECONDS:
            raise CredentialError(f"rotation overlap must be 0 to {MAX_ROTATION_OVERLAP_SECONDS} seconds")
        new = self.issue(new_id, old.tenant_id, old.enrollment_id, old.scopes, now, ttl_seconds, rotated_from=old_id)
        retire_at = min(now + timedelta(seconds=overlap_seconds), old.expires_at)
        self.credentials[old_id] = replace(old, retire_at=retire_at)
        self.log.append({"event": "credential_rotated", "credential_id": old_id, "replaced_by": new_id,
                         "retire_at": retire_at.isoformat(), "at": now.isoformat()})
        return new

    def revoke(self, credential_id, now):
        credential = self.credentials.get(credential_id)
        if credential is None:
            raise CredentialError("unknown credential")
        if credential.revoked_at is None:
            self.credentials[credential_id] = replace(credential, revoked_at=now)
        self.log.append({"event": "credential_revoked", "credential_id": credential_id, "at": now.isoformat()})

    def lookup(self, credential_id: str) -> IdentityRecord | None:
        """#913 IdentityStore interface. Tenant and device come from the enrollment record.

        ``revoked`` is left False here on purpose: revocation, expiry, rotation and
        enrollment status are checked after resolution so each keeps its own audit reason.
        """
        if self.fail_lookup:
            raise RuntimeError("synthetic credential store failure")
        credential = self.credentials.get(credential_id)
        if credential is None:
            return None
        enrollment = self.enrollment(credential)   # raises for unknown or foreign: the resolver fails closed
        return IdentityRecord(credential_id=credential_id, principal_type=PrincipalType.COLLECTOR_SERVICE,
                              tenant_id=enrollment["tenant_id"], device_id=enrollment["device_id"])


class CollectorIngestAuthenticator:
    """Resolver for collector ingestion. ``resolve(token, now=...)`` returns a
    CollectorServicePrincipal whose tenant and device are the enrollment's, or raises
    IdentityResolutionError (generic message; ``audit_reason`` internal)."""

    def __init__(self, *, store: CollectorCredentialStore, keyring, expected_issuer, expected_audience,
                 max_clock_skew_seconds=30):
        self.store = store
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.resolver = PrincipalResolver(expected_issuer=expected_issuer, expected_audience=expected_audience,
                                          keyring=keyring, identity_store=store,
                                          max_clock_skew_seconds=max_clock_skew_seconds)
        self.audit: list[dict] = []

    def _deny(self, error, now):
        self.audit.append({"event": "ingest_auth_denied", "reason": error.audit_reason,
                           "code": error.error_code, "at": now.isoformat()})

    def resolve(self, token, *, now: datetime):
        try:
            principal = self._resolve(token, now)
        except IdentityResolutionError as error:
            self._deny(error, now)
            raise
        self.audit.append({"event": "ingest_auth_accepted", "credential_id": principal.credential_id,
                           "tenant_id": principal.tenant_id, "device_id": principal.device_id,
                           "at": now.isoformat()})
        return principal

    def authenticate(self, authorization_header, *, now: datetime, request_id: str):
        """Bearer header -> (principal, None) or (None, (http_status, E13-01 error envelope))."""
        token = authorization_header[7:] if (authorization_header or "").startswith("Bearer ") else None
        try:
            principal = self.resolve(token, now=now)              # audits its own denials
        except IdentityResolutionError as error:
            return None, (error.http_status, error.to_error_envelope(request_id))
        try:                                                      # 7
            authorize_principal(principal, allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
                                required_scopes={REQUIRED_SCOPE})
        except IdentityResolutionError as error:
            self._deny(error, now)
            return None, (error.http_status, error.to_error_envelope(request_id))
        return principal, None

    def _resolve(self, token, now):
        principal = self.resolver.resolve(token, now=now)                                    # 1
        if not isinstance(principal, CollectorServicePrincipal):                             # 2
            raise IdentityResolutionError("UAD_AUTH_FORBIDDEN", "principal_type_not_allowed")
        skew = timedelta(seconds=self.max_clock_skew_seconds)
        if (principal.expires_at - principal.issued_at).total_seconds() > MAX_ASSERTION_TTL_SECONDS:   # 3
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "assertion_lifetime_too_long")
        if principal.issued_at > now + skew:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "assertion_issued_in_future")

        credential = self.store.credentials.get(principal.credential_id)                     # 4
        if credential is None:  # removed between the lookup and here
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_not_found")
        if credential.revoked_at is not None and credential.revoked_at <= now:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_revoked")
        if now < credential.not_before or principal.issued_at < credential.not_before - skew:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_not_yet_valid")
        if now >= credential.expires_at:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_expired")
        if credential.retire_at is not None and now >= credential.retire_at:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_retired_after_rotation")

        try:                                                                                  # 5
            enrollment = self.store.enrollment(credential)
        except Exception as error:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "enrollment_lookup_failed") from error
        if enrollment["status"] != ACTIVE_ENROLLMENT:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", f"enrollment_{enrollment['status']}")
        if enrollment["collector"].get("type") != principal.collector_type:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "collector_type_mismatch")

        if not principal.scopes <= credential.scopes:                                         # 6
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "scope_exceeds_grant")
        return principal
