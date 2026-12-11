"""Offline tests for ``RemoteJwksOidcVerifier`` JWKS refresh and its cooldown.

The remote JWKS fetch is replaced with an in-process fake provider so the tests
need no network. They cover recovery after the provider re-uses a kid with a
new key, recovery after the locally stamped key window lapses, and the
rate limit on refreshes triggered by failing (possibly unauthenticated) tokens.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
for _candidate in (str(ROOT), str(ROOT / "packages")):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from services.api.auth.identity.models import (  # noqa: E402
    IdentityRecord,
    IdentityResolutionError,
    PrincipalType,
)
from services.api.auth.identity.resolver import StubIdentityStore  # noqa: E402
from services.runtime import pg_backend  # noqa: E402
from services.runtime.oidc_jwks import (  # noqa: E402
    JwkKeyring,
    JwkRecord,
    b64url_encode,
    generate_es256_keypair,
    sign_jwt,
)

TENANT = "11111111-1111-4111-8111-111111111111"
SUBJECT = "22222222-2222-4222-8222-222222222222"
ISSUER = "http://oidc.test"
AUDIENCE = "uad-api"
KID = "alpha-es256"


class _FakeProvider:
    """Stands in for the remote JWKS endpoint; ``restart`` mints a new key under the same kid."""

    def __init__(self) -> None:
        self.fetches = 0
        self.fail = False
        self.wall: datetime | None = None
        self.restart()

    def restart(self) -> None:
        self.private_key, self.public_key = generate_es256_keypair(KID)

    def fetch(self, oidc_url: str, *, timeout: float = 5.0) -> JwkKeyring:
        self.fetches += 1
        if self.fail:
            raise OSError("provider unreachable")
        now = self.wall or datetime.now(timezone.utc)
        return JwkKeyring(
            [
                JwkRecord(
                    kid=KID,
                    alg="ES256",
                    public_key=self.public_key,
                    not_before=now - timedelta(hours=1),
                    expires_at=now + timedelta(days=7),
                    rollover_grace_seconds=3600,
                )
            ]
        )

    def token(self, at: datetime) -> str:
        iat = int(at.timestamp())
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": iat,
            "exp": iat + 3600,
            "principal_type": "interactive_user",
            "tenant_id": TENANT,
            "sub": SUBJECT,
            "session_id": "s1",
            "auth_method": "pwd",
            "scopes": ["inventory:read"],
        }
        return sign_jwt(claims, private_key=self.private_key)


class _Clock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


@pytest.fixture()
def provider(monkeypatch: pytest.MonkeyPatch) -> _FakeProvider:
    fake = _FakeProvider()
    monkeypatch.setattr(pg_backend, "fetch_oidc_keyring", fake.fetch)
    return fake


def _verifier(clock: _Clock, cooldown: float = 30.0) -> pg_backend.RemoteJwksOidcVerifier:
    store = StubIdentityStore(
        {"s1": IdentityRecord("s1", PrincipalType.INTERACTIVE_USER, TENANT, subject_id=SUBJECT)}
    )
    return pg_backend.RemoteJwksOidcVerifier(
        oidc_url="http://oidc.test/",
        expected_issuer=ISSUER,
        expected_audience=AUDIENCE,
        identity_store=store,
        refresh_cooldown_seconds=cooldown,
        monotonic=clock,
    )


def _garbage_token(kid: str) -> str:
    header = b64url_encode(json.dumps({"alg": "ES256", "kid": kid}).encode("utf-8"))
    payload = b64url_encode(b"{}")
    return f"{header}.{payload}.{b64url_encode(b'x' * 64)}"


def test_provider_restart_with_same_kid_recovers_after_refresh(provider: _FakeProvider) -> None:
    verifier = _verifier(_Clock())
    now = datetime.now(timezone.utc)
    assert verifier.resolve(provider.token(now)).subject_id == SUBJECT
    assert provider.fetches == 1

    provider.restart()
    principal = verifier.resolve(provider.token(now))
    assert principal.subject_id == SUBJECT
    assert provider.fetches == 2


def test_lapsed_local_key_window_recovers_after_refresh(provider: _FakeProvider) -> None:
    verifier = _verifier(_Clock())
    later = datetime.now(timezone.utc) + timedelta(days=7, hours=2)
    # The keyring fetched at startup is past expires_at + grace at ``later``;
    # a fetch made at ``later`` stamps a window that covers it.
    provider.wall = later
    principal = verifier.resolve(provider.token(later), now=later)
    assert principal.subject_id == SUBJECT
    assert provider.fetches == 2


def test_failing_tokens_refresh_at_most_once_per_cooldown(provider: _FakeProvider) -> None:
    clock = _Clock()
    verifier = _verifier(clock, cooldown=30.0)
    assert provider.fetches == 1

    for i in range(50):
        with pytest.raises(IdentityResolutionError) as excinfo:
            verifier.resolve(_garbage_token(f"bogus-{i}"))
        assert excinfo.value.audit_reason == "unknown_kid"
    assert provider.fetches == 2

    clock.value += 29.0
    with pytest.raises(IdentityResolutionError):
        verifier.resolve(_garbage_token("bogus-late"))
    assert provider.fetches == 2

    clock.value += 2.0
    with pytest.raises(IdentityResolutionError):
        verifier.resolve(_garbage_token("bogus-after-cooldown"))
    assert provider.fetches == 3

    # A legitimate rotation inside the cooldown window is picked up once it ends.
    provider.restart()
    now = datetime.now(timezone.utc)
    with pytest.raises(IdentityResolutionError) as excinfo:
        verifier.resolve(provider.token(now))
    assert excinfo.value.audit_reason == "invalid_signature"
    clock.value += 31.0
    assert verifier.resolve(provider.token(now)).subject_id == SUBJECT
    assert provider.fetches == 4


def test_failed_refresh_counts_toward_cooldown_and_keeps_original_denial(
    provider: _FakeProvider,
) -> None:
    clock = _Clock()
    verifier = _verifier(clock)
    provider.fail = True
    for _ in range(5):
        with pytest.raises(IdentityResolutionError) as excinfo:
            verifier.resolve(_garbage_token("bogus"))
        assert excinfo.value.audit_reason == "unknown_kid"
    assert provider.fetches == 2


def test_non_key_failures_do_not_refresh(provider: _FakeProvider) -> None:
    verifier = _verifier(_Clock())
    with pytest.raises(IdentityResolutionError) as excinfo:
        verifier.resolve("not.a-token")
    assert excinfo.value.audit_reason == "malformed_token"
    assert provider.fetches == 1
