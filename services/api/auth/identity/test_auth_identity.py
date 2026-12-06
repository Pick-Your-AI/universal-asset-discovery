"""Tests for E13-02 auth identity resolution, bounded key rollover, and non-leaking denials."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity.errors import validate_error_envelope  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    InteractiveUserPrincipal,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    authorize_principal,
    sign_identity_token,
)

FIXTURES_PATH = Path(__file__).resolve().with_name("fixtures.json")
REQ_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


class TestAuthIdentityResolver(unittest.TestCase):
    """Positive and negative tests for session/collector resolution and authorization."""

    def setUp(self) -> None:
        self.fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
        self.now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.issuer = self.fixtures["issuer"]
        self.audience = self.fixtures["audience"]
        self.tenant_a = self.fixtures["tenants"]["tenant_a"]
        self.tenant_b = self.fixtures["tenants"]["tenant_b"]
        self.device_a = self.fixtures["devices"]["device_a"]
        self.device_b = self.fixtures["devices"]["device_b"]

        self.active_secret = b"synthetic-active-signing-key-32b"
        self.rollover_secret = b"synthetic-rollover-signing-k-32b"
        self.retired_secret = b"synthetic-retired-signing-ky-32b"

        self.keyring = {
            "kid-active": SigningKeyRecord(
                kid="kid-active",
                secret=self.active_secret,
                not_before=self.now - timedelta(hours=1),
                expires_at=self.now + timedelta(hours=24),
                rollover_grace_seconds=900,
            ),
            "kid-rollover": SigningKeyRecord(
                kid="kid-rollover",
                secret=self.rollover_secret,
                not_before=self.now - timedelta(hours=24),
                expires_at=self.now - timedelta(minutes=10),
                rollover_grace_seconds=1800,
            ),
            "kid-retired": SigningKeyRecord(
                kid="kid-retired",
                secret=self.retired_secret,
                not_before=self.now - timedelta(hours=48),
                expires_at=self.now - timedelta(hours=2),
                rollover_grace_seconds=600,
            ),
        }

        self.store = StubIdentityStore(
            {
                "sess-synthetic-01": IdentityRecord(
                    credential_id="sess-synthetic-01",
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=self.tenant_a,
                    subject_id="synthetic-user-01",
                ),
                "cred-synthetic-01": IdentityRecord(
                    credential_id="cred-synthetic-01",
                    principal_type=PrincipalType.COLLECTOR_SERVICE,
                    tenant_id=self.tenant_a,
                    device_id=self.device_a,
                ),
            }
        )

        self.resolver = PrincipalResolver(
            expected_issuer=self.issuer,
            expected_audience=self.audience,
            keyring=self.keyring,
            identity_store=self.store,
            max_clock_skew_seconds=30,
            max_rollover_grace_seconds=3600,
        )

    def _base_claims(self, base: dict, *, offset_exp: int = 600) -> dict:
        return {
            **base,
            "iss": self.issuer,
            "aud": self.audience,
            "iat": int(self.now.timestamp()) - 60,
            "exp": int(self.now.timestamp()) + offset_exp,
        }

    def _assert_non_leaking_error(
        self,
        err: IdentityResolutionError,
        *,
        expected_code: str,
        expected_audit_reason: str,
        forbidden_substrings: tuple[str, ...] = (),
    ) -> None:
        self.assertEqual(err.error_code, expected_code)
        self.assertEqual(err.audit_reason, expected_audit_reason)
        envelope = err.to_error_envelope(REQ_ID)
        validate_error_envelope(envelope)
        serialized = json.dumps(envelope)
        self.assertNotIn(expected_audit_reason, serialized)
        for secret_hint in forbidden_substrings:
            self.assertNotIn(secret_hint, serialized)

    def test_resolves_interactive_user_and_collector_principals(self) -> None:
        user_token = sign_identity_token(
            self._base_claims(self.fixtures["interactive_session"]),
            kid="kid-active",
            secret=self.active_secret,
        )
        user_principal = self.resolver.resolve(user_token, now=self.now)
        self.assertIsInstance(user_principal, InteractiveUserPrincipal)
        self.assertEqual(user_principal.principal_type, PrincipalType.INTERACTIVE_USER)
        self.assertEqual(user_principal.tenant_id, self.tenant_a)
        self.assertIn("tenant:read", user_principal.scopes)

        collector_token = sign_identity_token(
            self._base_claims(self.fixtures["collector_credential"]),
            kid="kid-active",
            secret=self.active_secret,
        )
        collector_principal = self.resolver.resolve(collector_token, now=self.now)
        self.assertIsInstance(collector_principal, CollectorServicePrincipal)
        self.assertEqual(collector_principal.principal_type, PrincipalType.COLLECTOR_SERVICE)
        self.assertEqual(collector_principal.device_id, self.device_a)

    def test_bounded_key_rollover_accepts_within_grace_and_rejects_retired(self) -> None:
        claims = self._base_claims(self.fixtures["interactive_session"])
        rollover_token = sign_identity_token(
            claims, kid="kid-rollover", secret=self.rollover_secret
        )
        principal = self.resolver.resolve(rollover_token, now=self.now)
        self.assertIsInstance(principal, InteractiveUserPrincipal)

        retired_token = sign_identity_token(
            claims, kid="kid-retired", secret=self.retired_secret
        )
        with self.assertRaises(IdentityResolutionError) as ctx:
            self.resolver.resolve(retired_token, now=self.now)
        self._assert_non_leaking_error(
            ctx.exception,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_audit_reason="key_rollover_expired",
            forbidden_substrings=("kid-retired", "rollover"),
        )

    def test_denies_expired_and_wrong_audience_without_leaking_details(self) -> None:
        expired_claims = self._base_claims(
            self.fixtures["interactive_session"], offset_exp=-120
        )
        expired_token = sign_identity_token(
            expired_claims, kid="kid-active", secret=self.active_secret
        )
        with self.assertRaises(IdentityResolutionError) as ctx1:
            self.resolver.resolve(expired_token, now=self.now)
        self._assert_non_leaking_error(
            ctx1.exception,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_audit_reason="token_expired",
            forbidden_substrings=("expired", "exp", "sess-synthetic-01"),
        )

        wrong_aud_claims = self._base_claims(self.fixtures["collector_credential"])
        wrong_aud_claims["aud"] = "https://wrong-service.synthetic.invalid"
        wrong_aud_token = sign_identity_token(
            wrong_aud_claims, kid="kid-active", secret=self.active_secret
        )
        with self.assertRaises(IdentityResolutionError) as ctx2:
            self.resolver.resolve(wrong_aud_token, now=self.now)
        self._assert_non_leaking_error(
            ctx2.exception,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_audit_reason="audience_mismatch",
            forbidden_substrings=("wrong-service", "audience", "cred-synthetic-01"),
        )

    def test_denies_revoked_credential_and_failed_lookup(self) -> None:
        self.store.revoke("cred-synthetic-01")
        collector_token = sign_identity_token(
            self._base_claims(self.fixtures["collector_credential"]),
            kid="kid-active",
            secret=self.active_secret,
        )
        with self.assertRaises(IdentityResolutionError) as ctx1:
            self.resolver.resolve(collector_token, now=self.now)
        self._assert_non_leaking_error(
            ctx1.exception,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_audit_reason="credential_revoked",
            forbidden_substrings=("revoked", "cred-synthetic-01"),
        )

        # Fail closed on lookup failure
        self.store.fail_lookup = True
        user_token = sign_identity_token(
            self._base_claims(self.fixtures["interactive_session"]),
            kid="kid-active",
            secret=self.active_secret,
        )
        with self.assertRaises(IdentityResolutionError) as ctx2:
            self.resolver.resolve(user_token, now=self.now)
        self._assert_non_leaking_error(
            ctx2.exception,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_audit_reason="identity_lookup_failed",
            forbidden_substrings=("Simulated identity store", "lookup"),
        )

    def test_rejects_mixed_interactive_and_collector_claims(self) -> None:
        mixed_claims = self._base_claims(self.fixtures["interactive_session"])
        mixed_claims["device_id"] = self.device_a
        mixed_token = sign_identity_token(
            mixed_claims, kid="kid-active", secret=self.active_secret
        )
        with self.assertRaises(IdentityResolutionError) as ctx:
            self.resolver.resolve(mixed_token, now=self.now)
        self._assert_non_leaking_error(
            ctx.exception,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_audit_reason="mixed_principal_claims",
            forbidden_substrings=("device_id", "mixed"),
        )

    def test_tenant_mismatch_missing_scopes_and_principal_type_distinction(self) -> None:
        user_token = sign_identity_token(
            self._base_claims(self.fixtures["interactive_session"]),
            kid="kid-active",
            secret=self.active_secret,
        )
        user_principal = self.resolver.resolve(user_token, now=self.now)

        collector_token = sign_identity_token(
            self._base_claims(self.fixtures["collector_credential"]),
            kid="kid-active",
            secret=self.active_secret,
        )
        collector_principal = self.resolver.resolve(collector_token, now=self.now)

        # Positive authorization
        authorize_principal(
            user_principal,
            allowed_principal_types={PrincipalType.INTERACTIVE_USER},
            required_tenant_id=self.tenant_a,
            required_scopes={"tenant:read"},
        )
        authorize_principal(
            collector_principal,
            allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
            required_tenant_id=self.tenant_a,
            required_scopes={"ingest:write"},
            required_device_id=self.device_a,
        )

        # Negative: tenant mismatch
        with self.assertRaises(IdentityResolutionError) as err_tenant:
            authorize_principal(
                user_principal,
                required_tenant_id=self.tenant_b,
                required_scopes={"tenant:read"},
            )
        self._assert_non_leaking_error(
            err_tenant.exception,
            expected_code="UAD_AUTH_TENANT_MISMATCH",
            expected_audit_reason="tenant_mismatch",
            forbidden_substrings=(self.tenant_a, self.tenant_b),
        )

        # Negative: missing scope
        with self.assertRaises(IdentityResolutionError) as err_scope:
            authorize_principal(
                user_principal,
                required_tenant_id=self.tenant_a,
                required_scopes={"privacy:delete"},
            )
        self._assert_non_leaking_error(
            err_scope.exception,
            expected_code="UAD_AUTH_FORBIDDEN",
            expected_audit_reason="missing_required_scopes",
            forbidden_substrings=("privacy:delete",),
        )

        # Negative: interactive user cannot use collector-only endpoint, and vice versa
        with self.assertRaises(IdentityResolutionError) as err_kind1:
            authorize_principal(
                user_principal,
                allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
                required_tenant_id=self.tenant_a,
            )
        self._assert_non_leaking_error(
            err_kind1.exception,
            expected_code="UAD_AUTH_FORBIDDEN",
            expected_audit_reason="principal_type_not_allowed",
            forbidden_substrings=("collector_service", "interactive_user"),
        )

        with self.assertRaises(IdentityResolutionError) as err_kind2:
            authorize_principal(
                collector_principal,
                allowed_principal_types={PrincipalType.INTERACTIVE_USER},
                required_tenant_id=self.tenant_a,
            )
        self._assert_non_leaking_error(
            err_kind2.exception,
            expected_code="UAD_AUTH_FORBIDDEN",
            expected_audit_reason="principal_type_not_allowed",
            forbidden_substrings=("collector_service", "interactive_user"),
        )

        # Negative: collector device mismatch
        with self.assertRaises(IdentityResolutionError) as err_dev:
            authorize_principal(
                collector_principal,
                allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
                required_tenant_id=self.tenant_a,
                required_device_id=self.device_b,
            )
        self._assert_non_leaking_error(
            err_dev.exception,
            expected_code="UAD_AUTH_FORBIDDEN",
            expected_audit_reason="device_id_mismatch",
            forbidden_substrings=(self.device_a, self.device_b),
        )


if __name__ == "__main__":
    unittest.main()
