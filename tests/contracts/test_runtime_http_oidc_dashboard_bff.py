"""Offline in-process contract tests for Phase B PR 3: OIDC JWKS, API HTTP router, and Dashboard BFF."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
_SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
for _candidate in (str(ROOT), str(ROOT / "packages"), str(_SHELL_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

import dashboard_a11y  # noqa: E402
import dashboard_security  # noqa: E402
from apps.dashboard_bff.server import DashboardBffApp, SESSION_COOKIE_NAME  # noqa: E402
from services.api.architecture.contracts import (  # noqa: E402
    PROBLEM_MEDIA_TYPE,
    ROUTE_RULES,
    validate_problem_document,
)
from services.api.auth.identity.models import (  # noqa: E402
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    InteractiveUserPrincipal,
    PrincipalType,
)
from services.api.auth.identity.resolver import StubIdentityStore  # noqa: E402
from services.api.auth.policy import (  # noqa: E402
    AuthorizationPolicyEngine,
    EnrollmentRecord,
    MembershipRecord,
    StubEnrollmentStore,
    StubMembershipStore,
    StubObjectStore,
)
from services.api.limits.budgets.limits_budgets import BudgetLimiter  # noqa: E402
from services.ingest.http.observations import observations_endpoint as obs_http  # noqa: E402
from services.runtime.http_server import (  # noqa: E402
    ApiRuntimeApp,
    InMemoryObservationSink,
    InMemoryTenantStore,
)
from services.runtime.oidc_jwks import (  # noqa: E402
    JwkKeyring,
    JwkRecord,
    OidcJwtVerifier,
    OidcStubProvider,
    b64url_decode,
    b64url_encode,
    generate_es256_keypair,
    generate_rs256_keypair,
    public_key_from_jwk,
    sign_jwt,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
ISSUER = "https://oidc.uad.synthetic.example"
AUDIENCE = "uad-api"
TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TENANT_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
DEVICE_A = "11111111-1111-4111-8111-111111111111"
DEVICE_B = "22222222-2222-4222-8222-222222222222"
REQ_ID = "req-runtime-test-0001"


def _make_runtime_fixture():
    es_priv, es_pub = generate_es256_keypair("kid-es-active")
    rs_priv, rs_pub = generate_rs256_keypair("kid-rs-active", use_cache=True)

    keyring = JwkKeyring(
        [
            JwkRecord(
                kid="kid-es-active",
                alg="ES256",
                public_key=es_pub,
                private_key=es_priv,
                not_before=NOW - timedelta(hours=1),
                expires_at=NOW + timedelta(hours=24),
                rollover_grace_seconds=600,
            ),
            JwkRecord(
                kid="kid-rs-active",
                alg="RS256",
                public_key=rs_pub,
                private_key=rs_priv,
                not_before=NOW - timedelta(hours=1),
                expires_at=NOW + timedelta(hours=24),
                rollover_grace_seconds=600,
            ),
        ]
    )

    identity_store = StubIdentityStore(
        {
            "sess-user-a": IdentityRecord(
                credential_id="sess-user-a",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=TENANT_A,
                subject_id="user-a",
            ),
            "sess-user-b": IdentityRecord(
                credential_id="sess-user-b",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=TENANT_B,
                subject_id="user-b",
            ),
            "cred-col-a": IdentityRecord(
                credential_id="cred-col-a",
                principal_type=PrincipalType.COLLECTOR_SERVICE,
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
            ),
            "cred-revoked": IdentityRecord(
                credential_id="cred-revoked",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=TENANT_A,
                subject_id="user-revoked",
                revoked=True,
            ),
        }
    )

    membership_store = StubMembershipStore(
        {
            "user-a": MembershipRecord(
                subject_id="user-a",
                tenant_id=TENANT_A,
                role="admin",
            ),
            "user-b": MembershipRecord(
                subject_id="user-b",
                tenant_id=TENANT_B,
                role="admin",
            ),
        }
    )
    enrollment_store = StubEnrollmentStore(
        {
            "cred-col-a": EnrollmentRecord(
                credential_id="cred-col-a",
                collector_id="col-a",
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
                enrolled=True,
            )
        }
    )
    policy_engine = AuthorizationPolicyEngine(
        object_store=StubObjectStore(),
        membership_store=membership_store,
        enrollment_store=enrollment_store,
        now=NOW,
    )
    verifier = OidcJwtVerifier(
        expected_issuer=ISSUER,
        expected_audience=AUDIENCE,
        keyring=keyring,
        identity_store=identity_store,
    )
    provider = OidcStubProvider(
        issuer=ISSUER,
        audience=AUDIENCE,
        keyring=keyring,
        clock=lambda: NOW,
        clients={
            "dashboard-client": {
                "alg": "ES256",
                "claims": {
                    "principal_type": "interactive_user",
                    "sub": "user-a",
                    "session_id": "sess-user-a",
                    "auth_method": "oidc_pkce",
                    "tenant_id": TENANT_A,
                    "scopes": [
                        "tenant:read",
                        "tenant:write",
                        "tenant:admin",
                        "catalog:read",
                        "consent:read",
                        "consent:write",
                        "privacy:export",
                        "privacy:delete",
                    ],
                },
            },
            "collector-client": {
                "alg": "RS256",
                "claims": {
                    "principal_type": "collector_service",
                    "collector_id": "col-a",
                    "device_id": DEVICE_A,
                    "credential_id": "cred-col-a",
                    "collector_type": "osquery",
                    "tenant_id": TENANT_A,
                    "scopes": ["tenant:read", "ingest:write", "catalog:read"],
                },
            },
        },
    )
    return {
        "es_priv": es_priv,
        "es_pub": es_pub,
        "rs_priv": rs_priv,
        "rs_pub": rs_pub,
        "keyring": keyring,
        "identity_store": identity_store,
        "policy_engine": policy_engine,
        "verifier": verifier,
        "provider": provider,
    }


def _user_claims(tenant_id: str = TENANT_A, sub: str = "user-a", session_id: str = "sess-user-a") -> dict:
    iat = int(NOW.timestamp()) - 60
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": iat,
        "nbf": iat,
        "exp": iat + 3600,
        "principal_type": "interactive_user",
        "sub": sub,
        "session_id": session_id,
        "auth_method": "oidc_pkce",
        "tenant_id": tenant_id,
        "scopes": [
            "tenant:read",
            "tenant:write",
            "tenant:admin",
            "catalog:read",
            "consent:read",
            "consent:write",
            "privacy:export",
            "privacy:delete",
        ],
    }


def _collector_claims(tenant_id: str = TENANT_A, device_id: str = DEVICE_A) -> dict:
    iat = int(NOW.timestamp()) - 60
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": iat,
        "nbf": iat,
        "exp": iat + 3600,
        "principal_type": "collector_service",
        "collector_id": "col-a",
        "device_id": device_id,
        "credential_id": "cred-col-a",
        "collector_type": "osquery",
        "tenant_id": tenant_id,
        "scopes": ["tenant:read", "ingest:write", "catalog:read"],
    }


# ---------------------------------------------------------------------------
# 1. ES256 & RS256 keygen, JWKS export, rotation & OidcStubProvider
# ---------------------------------------------------------------------------

def test_es256_and_rs256_keygen_jwks_and_roundtrip() -> None:
    es_priv, es_pub = generate_es256_keypair("kid-es-fresh")
    rs_priv, rs_pub = generate_rs256_keypair("kid-rs-fresh")

    es_jwk = es_pub.to_jwk()
    rs_jwk = rs_pub.to_jwk()
    assert es_jwk["kty"] == "EC"
    assert es_jwk["crv"] == "P-256"
    assert es_jwk["alg"] == "ES256"
    assert es_jwk["use"] == "sig"
    assert es_jwk["kid"] == "kid-es-fresh"
    assert len(b64url_decode(es_jwk["x"])) == 32
    assert len(b64url_decode(es_jwk["y"])) == 32

    assert rs_jwk["kty"] == "RSA"
    assert rs_jwk["alg"] == "RS256"
    assert rs_jwk["use"] == "sig"
    assert rs_jwk["kid"] == "kid-rs-fresh"
    assert rs_pub.n.bit_length() == 2048

    assert public_key_from_jwk(es_jwk) == es_pub
    assert public_key_from_jwk(rs_jwk) == rs_pub

    payload = b"synthetic-jws-signing-input"
    es_sig = es_priv.sign(payload)
    assert len(es_sig) == 64
    assert es_pub.verify(payload, es_sig)
    assert not es_pub.verify(payload + b"x", es_sig)

    rs_sig = rs_priv.sign(payload)
    assert len(rs_sig) == 256
    assert rs_pub.verify(payload, rs_sig)
    assert not rs_pub.verify(payload + b"x", rs_sig)


def test_jwk_keyring_rotation_and_rollover_grace_expiry() -> None:
    fx = _make_runtime_fixture()
    keyring: JwkKeyring = fx["keyring"]
    verifier: OidcJwtVerifier = fx["verifier"]

    token_old = sign_jwt(_user_claims(), private_key=fx["es_priv"], kid="kid-es-active")

    # Rotate to a new ES256 key with 300s grace on old key
    new_priv, new_pub = generate_es256_keypair("kid-es-next")
    keyring.rotate(
        JwkRecord(
            kid="kid-es-next",
            alg="ES256",
            public_key=new_pub,
            private_key=new_priv,
            not_before=NOW,
            expires_at=NOW + timedelta(hours=24),
            rollover_grace_seconds=300,
        ),
        retire_kid="kid-es-active",
        now=NOW,
        grace_seconds=300,
    )

    # Within grace window (NOW + 120s): old and new tokens both resolve
    principal_old = verifier.resolve(token_old, now=NOW + timedelta(seconds=120))
    assert isinstance(principal_old, InteractiveUserPrincipal)
    token_new = sign_jwt(_user_claims(), private_key=new_priv, kid="kid-es-next")
    principal_new = verifier.resolve(token_new, now=NOW + timedelta(seconds=120))
    assert principal_new.subject_id == "user-a"

    # Past grace window (NOW + 301s): old kid fails closed & disappears from JWKS
    with pytest.raises(IdentityResolutionError) as exc_info:
        verifier.resolve(token_old, now=NOW + timedelta(seconds=301))
    assert exc_info.value.error_code == "UAD_AUTH_UNAUTHENTICATED"
    assert exc_info.value.audit_reason == "key_rollover_expired"

    jwks_after = keyring.to_jwks(now=NOW + timedelta(seconds=301))
    exported_kids = {k["kid"] for k in jwks_after["keys"]}
    assert "kid-es-active" not in exported_kids
    assert "kid-es-next" in exported_kids


def test_oidc_stub_provider_discovery_jwks_and_token_endpoint() -> None:
    fx = _make_runtime_fixture()
    provider: OidcStubProvider = fx["provider"]
    verifier: OidcJwtVerifier = fx["verifier"]

    status, _, raw_disc = provider.dispatch("GET", "/.well-known/openid-configuration")
    assert status == 200
    disc = json.loads(raw_disc)
    assert disc["issuer"] == ISSUER
    assert disc["id_token_signing_alg_values_supported"] == ["ES256", "RS256"]

    status, _, raw_jwks = provider.dispatch("GET", "/.well-known/jwks.json")
    assert status == 200
    jwks = json.loads(raw_jwks)
    assert {k["alg"] for k in jwks["keys"]} == {"ES256", "RS256"}

    # Issue ES256 interactive token
    st, _, raw_tok = provider.dispatch(
        "POST",
        "/oauth/token",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"grant_type": "client_credentials", "client_id": "dashboard-client"}).encode(),
    )
    assert st == 200
    tok_doc = json.loads(raw_tok)
    principal = verifier.resolve(tok_doc["access_token"], now=NOW)
    assert isinstance(principal, InteractiveUserPrincipal)
    assert principal.tenant_id == TENANT_A

    # Issue RS256 collector token
    st, _, raw_col = provider.dispatch(
        "POST",
        "/oauth/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=b"grant_type=client_credentials&client_id=collector-client",
    )
    assert st == 200
    col_doc = json.loads(raw_col)
    col_principal = verifier.resolve(col_doc["access_token"], now=NOW)
    assert isinstance(col_principal, CollectorServicePrincipal)
    assert col_principal.device_id == DEVICE_A

    # Negative controls on /oauth/token
    st_bad_client, _, _ = provider.dispatch(
        "POST",
        "/oauth/token",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"grant_type": "client_credentials", "client_id": "unknown"}).encode(),
    )
    assert st_bad_client == 401


# ---------------------------------------------------------------------------
# 2. All 11 OIDC negative controls -> 401 scrubbed RFC 9457 ProblemDocument
# ---------------------------------------------------------------------------

def test_all_11_oidc_negative_controls_fail_closed_with_scrubbed_401() -> None:
    fx = _make_runtime_fixture()
    verifier: OidcJwtVerifier = fx["verifier"]
    app = ApiRuntimeApp(
        verifier=verifier,
        policy_engine=fx["policy_engine"],
        clock=lambda: NOW,
    )

    def _raw_jwt(header: dict, claims: dict, sig: bytes) -> str:
        h = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
        p = b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        return f"{h}.{p}.{b64url_encode(sig)}"

    base_claims = _user_claims()

    # 1. alg=none
    tok_alg_none = _raw_jwt({"alg": "none", "typ": "JWT", "kid": "kid-es-active"}, base_claims, b"none")

    # 2. HS256 key-confusion attack using public JWK bytes
    hs_header = b64url_encode(json.dumps({"alg": "HS256", "kid": "kid-rs-active"}).encode())
    hs_payload = b64url_encode(json.dumps(base_claims).encode())
    hs_sig = hmac.new(
        json.dumps(fx["rs_pub"].to_jwk()).encode(),
        f"{hs_header}.{hs_payload}".encode(),
        hashlib.sha256,
    ).digest()
    tok_hs256 = f"{hs_header}.{hs_payload}.{b64url_encode(hs_sig)}"

    # 3. Bad signature
    good_es = sign_jwt(base_claims, private_key=fx["es_priv"], kid="kid-es-active")
    h_part, p_part, s_part = good_es.split(".")
    bad_sig_bytes = bytes([b ^ 0xFF for b in b64url_decode(s_part)])
    tok_bad_sig = f"{h_part}.{p_part}.{b64url_encode(bad_sig_bytes)}"

    # 4. Wrong aud
    tok_wrong_aud = sign_jwt({**base_claims, "aud": "other-api"}, private_key=fx["es_priv"], kid="kid-es-active")

    # 5. Wrong iss
    tok_wrong_iss = sign_jwt({**base_claims, "iss": "https://evil.example"}, private_key=fx["es_priv"], kid="kid-es-active")

    # 6. Expired exp
    tok_expired = sign_jwt(
        {**base_claims, "exp": int(NOW.timestamp()) - 120},
        private_key=fx["es_priv"],
        kid="kid-es-active",
    )

    # 7. Future nbf
    tok_future_nbf = sign_jwt(
        {**base_claims, "nbf": int(NOW.timestamp()) + 120},
        private_key=fx["es_priv"],
        kid="kid-es-active",
    )

    # 8. Missing / non-UUID tenant_id
    tok_bad_tenant = sign_jwt(
        {**base_claims, "tenant_id": "not-a-uuid"},
        private_key=fx["es_priv"],
        kid="kid-es-active",
    )

    # 9. Unknown kid
    tok_unknown_kid = sign_jwt(base_claims, private_key=fx["es_priv"], kid="kid-unknown")

    # 10a. Revoked IdentityStore credential
    tok_revoked = sign_jwt(
        {**base_claims, "sub": "user-revoked", "session_id": "cred-revoked"},
        private_key=fx["es_priv"],
        kid="kid-es-active",
    )

    # 11. Mixed interactive + collector claims
    tok_mixed = sign_jwt(
        {**base_claims, "collector_id": "col-a"},
        private_key=fx["es_priv"],
        kid="kid-es-active",
    )

    cases = [
        ("alg_none", tok_alg_none, "unsupported_alg"),
        ("hs256_confusion", tok_hs256, "unsupported_alg"),
        ("bad_sig", tok_bad_sig, "invalid_signature"),
        ("wrong_aud", tok_wrong_aud, "audience_mismatch"),
        ("wrong_iss", tok_wrong_iss, "issuer_mismatch"),
        ("expired_exp", tok_expired, "token_expired"),
        ("future_nbf", tok_future_nbf, "token_not_yet_valid"),
        ("non_uuid_tenant", tok_bad_tenant, "invalid_tenant_claim"),
        ("unknown_kid", tok_unknown_kid, "unknown_kid"),
        ("revoked_store", tok_revoked, "credential_revoked"),
        ("mixed_claims", tok_mixed, "mixed_principal_claims"),
    ]

    for label, tok, expected_reason in cases:
        with pytest.raises(IdentityResolutionError) as exc_info:
            verifier.resolve(tok, now=NOW)
        assert exc_info.value.audit_reason == expected_reason, label

        resp = app.dispatch(
            "GET",
            f"/api/v1/tenants/{TENANT_A}/devices",
            headers={
                "X-Request-Id": REQ_ID,
                "Authorization": f"Bearer {tok}",
            },
        )
        assert resp.status == 401, label
        assert resp.headers["Content-Type"] == PROBLEM_MEDIA_TYPE
        doc = resp.json()
        validate_problem_document(doc)
        assert doc["code"] == "UAD_AUTH_UNAUTHENTICATED"
        assert doc["details"] == {}
        assert expected_reason not in json.dumps(doc)

    # 10b. Failing IdentityStore lookup fails closed with 401 without leaking internal error
    fx["identity_store"].fail_lookup = True
    resp_fail = app.dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_A}/devices",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {good_es}"},
    )
    assert resp_fail.status == 401
    doc_fail = resp_fail.json()
    validate_problem_document(doc_fail)
    assert "Simulated" not in json.dumps(doc_fail)
    assert "identity_lookup_failed" not in json.dumps(doc_fail)


def test_malformed_tokens_and_non_finite_temporal_claims_fail_closed_with_401() -> None:
    fx = _make_runtime_fixture()
    verifier: OidcJwtVerifier = fx["verifier"]
    app = ApiRuntimeApp(
        verifier=verifier,
        policy_engine=fx["policy_engine"],
        clock=lambda: NOW,
    )
    base_claims = _user_claims()

    def _signed(**overrides: object) -> str:
        return sign_jwt({**base_claims, **overrides}, private_key=fx["es_priv"], kid="kid-es-active")

    # Unsigned token whose header nests deeper than the JSON decoder's recursion limit.
    depth = 20000
    tok_deep_header = ".".join(
        (
            b64url_encode(b"[" * depth + b"]" * depth),
            b64url_encode(b"{}"),
            b64url_encode(b"x" * 64),
        )
    )

    cases = [
        ("deep_nested_header", tok_deep_header, "token_decode_failed"),
        ("exp_nan", _signed(exp=float("nan")), "missing_temporal_claims"),
        ("exp_infinity", _signed(exp=float("inf")), "missing_temporal_claims"),
        ("exp_huge_float", _signed(exp=1e30), "missing_temporal_claims"),
        ("exp_huge_int", _signed(exp=10**400), "missing_temporal_claims"),
        ("iat_nan", _signed(iat=float("nan")), "missing_temporal_claims"),
        ("iat_huge_float", _signed(iat=1e30), "missing_temporal_claims"),
        ("nbf_nan", _signed(nbf=float("nan")), "token_not_yet_valid"),
        ("nbf_negative_infinity", _signed(nbf=float("-inf")), "token_not_yet_valid"),
    ]

    for label, tok, expected_reason in cases:
        with pytest.raises(IdentityResolutionError) as exc_info:
            verifier.resolve(tok, now=NOW)
        assert exc_info.value.audit_reason == expected_reason, label

        resp = app.dispatch(
            "GET",
            f"/api/v1/tenants/{TENANT_A}/devices",
            headers={
                "X-Request-Id": REQ_ID,
                "Authorization": f"Bearer {tok}",
            },
        )
        assert resp.status == 401, label
        doc = resp.json()
        validate_problem_document(doc)
        assert doc["code"] == "UAD_AUTH_UNAUTHENTICATED"
        assert expected_reason not in json.dumps(doc)


# ---------------------------------------------------------------------------
# 3. ApiRuntimeApp.dispatch positive + negative controls
# ---------------------------------------------------------------------------

def test_api_runtime_operational_and_request_id_enforcement() -> None:
    fx = _make_runtime_fixture()
    ready_flag = [True]
    app = ApiRuntimeApp(
        verifier=fx["verifier"],
        policy_engine=fx["policy_engine"],
        clock=lambda: NOW,
        readiness_check=lambda: ready_flag[0],
    )

    h = app.dispatch("GET", "/healthz")
    assert h.status == 200
    assert h.json() == {"status": "ok"}

    r = app.dispatch("GET", "/readyz")
    assert r.status == 200
    assert r.json() == {"status": "ready"}

    ready_flag[0] = False
    r_down = app.dispatch("GET", "/readyz")
    assert r_down.status == 503
    validate_problem_document(r_down.json())
    assert r_down.json()["code"] == "UAD_DEPENDENCY_UNAVAILABLE"

    m = app.dispatch("GET", "/api/v1/meta")
    assert m.status == 200
    assert len(m.json()["routes"]) == len(ROUTE_RULES) + 1

    # Missing X-Request-Id fails closed with 400 ProblemDocument
    tok = sign_jwt(_user_claims(), private_key=fx["es_priv"], kid="kid-es-active")
    no_rid = app.dispatch(
        "GET",
        "/api/v1/hardware/catalog",
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert no_rid.status == 400
    assert no_rid.headers["Content-Type"] == PROBLEM_MEDIA_TYPE
    validate_problem_document(no_rid.json())
    assert no_rid.json()["code"] == "UAD_REQ_REQUEST_ID_REQUIRED"


def test_api_runtime_route_rules_catalog_shared_plane_and_tenant_isolation() -> None:
    fx = _make_runtime_fixture()
    tenant_store = InMemoryTenantStore()
    tenant_store.seed("devices", TENANT_A, {"id": "dev-a-1", "display_name": "Alpha Host"})
    tenant_store.seed("devices", TENANT_B, {"id": "dev-b-1", "display_name": "Beta Host"})

    app = ApiRuntimeApp(
        verifier=fx["verifier"],
        policy_engine=fx["policy_engine"],
        tenant_backend=tenant_store,
        clock=lambda: NOW,
    )

    user_tok_a = sign_jwt(_user_claims(TENANT_A), private_key=fx["es_priv"], kid="kid-es-active")
    col_tok_a = sign_jwt(_collector_claims(TENANT_A), private_key=fx["rs_priv"], kid="kid-rs-active")

    # Shared catalog plane works with unset tenant across all OpenAPI subpaths
    for cat_path in (
        "/api/v1/hardware/catalog",
        "/api/v1/hardware/catalog/products",
        "/api/v1/hardware/catalog/revisions",
        "/api/v1/software/catalog",
        "/api/v1/software/catalog/products",
        "/api/v1/software/catalog/releases",
        "/api/v1/software/catalog/packages",
        "/api/v1/software/catalog/licenses",
    ):
        res = app.dispatch(
            "GET",
            cat_path,
            headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {user_tok_a}"},
        )
        assert res.status == 200, (cat_path, res.body)

    # Shared catalog plane rejects tenant context in header or query
    res_leak_hdr = app.dispatch(
        "GET",
        "/api/v1/hardware/catalog/products",
        headers={
            "X-Request-Id": REQ_ID,
            "Authorization": f"Bearer {user_tok_a}",
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert res_leak_hdr.status == 403
    assert res_leak_hdr.json()["code"] == "UAD_AUTH_TENANT_MISMATCH"

    res_leak_q = app.dispatch(
        "GET",
        f"/api/v1/software/catalog/products?tenant_id={TENANT_A}",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {user_tok_a}"},
    )
    assert res_leak_q.status == 403
    assert res_leak_q.json()["code"] == "UAD_AUTH_TENANT_MISMATCH"

    # Private tenant isolation: Tenant A reads only Tenant A devices
    dev_a = app.dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_A}/devices",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {user_tok_a}"},
    )
    assert dev_a.status == 200
    assert [i["id"] for i in dev_a.json()["items"]] == ["dev-a-1"]

    # Tenant A attempting to access Tenant B route fails with 403 UAD_AUTH_TENANT_MISMATCH
    cross_tenant = app.dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_B}/devices",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {user_tok_a}"},
    )
    assert cross_tenant.status == 403
    assert cross_tenant.json()["code"] == "UAD_AUTH_TENANT_MISMATCH"

    # Interactive user allowed on consents/exports/deletions; collector denied 403
    for priv_route in ("consents", "exports", "deletions"):
        ok_user = app.dispatch(
            "GET",
            f"/api/v1/tenants/{TENANT_A}/{priv_route}",
            headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {user_tok_a}"},
        )
        assert ok_user.status == 200, priv_route
        deny_col = app.dispatch(
            "GET",
            f"/api/v1/tenants/{TENANT_A}/{priv_route}",
            headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {col_tok_a}"},
        )
        assert deny_col.status == 403, priv_route
        assert deny_col.json()["code"] == "UAD_AUTH_FORBIDDEN"

    # Collector device-bound POST /observations & /installations
    ok_col_obs = app.dispatch(
        "POST",
        f"/api/v1/tenants/{TENANT_A}/observations",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {col_tok_a}"},
        body=json.dumps({"device_id": DEVICE_A, "summary": "cpu_check"}).encode(),
    )
    assert ok_col_obs.status == 201

    wrong_dev_obs = app.dispatch(
        "POST",
        f"/api/v1/tenants/{TENANT_A}/observations",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {col_tok_a}"},
        body=json.dumps({"device_id": DEVICE_B, "summary": "cpu_check"}).encode(),
    )
    assert wrong_dev_obs.status == 403
    assert wrong_dev_obs.json()["code"] == "UAD_AUTH_FORBIDDEN"

    # Interactive user blocked from POST /observations
    deny_user_obs = app.dispatch(
        "POST",
        f"/api/v1/tenants/{TENANT_A}/observations",
        headers={"X-Request-Id": REQ_ID, "Authorization": f"Bearer {user_tok_a}"},
        body=json.dumps({"device_id": DEVICE_A}).encode(),
    )
    assert deny_user_obs.status == 403
    assert deny_user_obs.json()["code"] == "UAD_AUTH_FORBIDDEN"


def test_api_runtime_budget_limiter_429_and_observations_batch() -> None:
    fx = _make_runtime_fixture()
    sink = InMemoryObservationSink()
    limiter = BudgetLimiter(
        clock=lambda: NOW.timestamp(),
        limits={
            "catalog_read": {"rate": 100.0, "burst": 20},
            "ingestion": {"rate": 1.0, "burst": 1},
        },
    )
    app = ApiRuntimeApp(
        verifier=fx["verifier"],
        policy_engine=fx["policy_engine"],
        budget_limiter=limiter,
        clock=lambda: NOW,
    )
    # Attach custom observation sink via endpoint
    app.observations_endpoint.sink = sink

    col_tok = sign_jwt(_collector_claims(TENANT_A), private_key=fx["rs_priv"], kid="kid-rs-active")
    user_tok_a = sign_jwt(_user_claims(TENANT_A), private_key=fx["es_priv"], kid="kid-es-active")
    user_tok_b = sign_jwt(
        _user_claims(TENANT_B, sub="user-b", session_id="sess-user-b"),
        private_key=fx["es_priv"],
        kid="kid-es-active",
    )

    v2_fixture = json.loads((ROOT / "tests/fixtures/planning/e02/envelope.json").read_text())
    valid_obs = dict(v2_fixture["cases"][0]["envelope"])
    valid_obs.update(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        source_record_id="src-rec-1",
        observation_id=str(uuid.uuid4()),
    )
    valid_obs["idempotency_key"] = obs_http.envelope_v2.idempotency_key(
        TENANT_A, valid_obs["source_id"], valid_obs["source_record_id"]
    )
    batch_body = json.dumps(
        {
            "batch_version": "1.0.0",
            "batch_id": str(uuid.uuid4()),
            "observations": [valid_obs],
        }
    ).encode("utf-8")

    # First batch consumes ingestion burst=1 -> 202 Accepted
    res_ok = app.dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "X-Request-Id": REQ_ID,
            "Authorization": f"Bearer {col_tok}",
            "Content-Type": "application/json",
        },
        body=batch_body,
    )
    assert res_ok.status == 202, res_ok.body
    assert res_ok.json()["receipt"]["counts"]["accepted"] == 1
    assert sink.count() == 1

    # Second immediate batch hits BudgetLimiter -> 429 UAD_RATE_LIMITED with Retry-After
    res_429 = app.dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "X-Request-Id": REQ_ID,
            "Authorization": f"Bearer {col_tok}",
            "Content-Type": "application/json",
            "X-Rate-Limit-Remaining": "999",
        },
        body=batch_body,
    )
    assert res_429.status == 429
    assert "Retry-After" in res_429.headers
    doc_429 = res_429.json()
    validate_problem_document(doc_429)
    assert doc_429["code"] == "UAD_RATE_LIMITED"

    # Tenant B's ingestion budget is completely independent
    res_b_ok = app.dispatch(
        "POST",
        f"/api/v1/tenants/{TENANT_B}/consents",
        headers={
            "X-Request-Id": REQ_ID,
            "Authorization": f"Bearer {user_tok_b}",
            "Content-Type": "application/json",
        },
        body=json.dumps({"purpose": "passive_discovery"}).encode("utf-8"),
    )
    assert res_b_ok.status == 201

    # Interactive user blocked from POST /v1/observations:batch -> 403
    res_user_ingest = app.dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "X-Request-Id": REQ_ID,
            "Authorization": f"Bearer {user_tok_a}",
            "Content-Type": "application/json",
        },
        body=batch_body,
    )
    assert res_user_ingest.status == 403
    assert res_user_ingest.json()["code"] == "UAD_AUTH_FORBIDDEN"

    # Mixed-tenant record inside POST /v1/observations:batch -> 403 UAD_AUTH_TENANT_MISMATCH
    app_mixed = ApiRuntimeApp(
        verifier=fx["verifier"],
        policy_engine=fx["policy_engine"],
        clock=lambda: NOW,
    )
    mixed_obs = dict(valid_obs)
    mixed_obs["tenant_id"] = TENANT_B
    mixed_body = json.dumps(
        {
            "batch_version": "1.0.0",
            "batch_id": str(uuid.uuid4()),
            "observations": [mixed_obs],
        }
    ).encode("utf-8")
    res_mixed = app_mixed.dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "X-Request-Id": REQ_ID,
            "Authorization": f"Bearer {col_tok}",
            "Content-Type": "application/json",
        },
        body=mixed_body,
    )
    assert res_mixed.status == 403
    assert res_mixed.json()["code"] == "UAD_AUTH_TENANT_MISMATCH"


# ---------------------------------------------------------------------------
# 4. DashboardBffApp.dispatch SSR, landmarks, a11y, cookie, POST /bff/tenant
# ---------------------------------------------------------------------------

def test_dashboard_bff_ssr_landmarks_a11y_badges_and_static_assets() -> None:
    bff = DashboardBffApp(
        default_tenant_id=TENANT_A,
        authorized_tenants={TENANT_A, TENANT_B},
        tenant_labels={TENANT_A: "Alpha Lab", TENANT_B: "Beta Lab"},
        clock=lambda: NOW,
    )

    # Static assets
    css_resp = bff.dispatch("GET", "/static/styles.css")
    assert css_resp.status == 200
    assert "44px" in css_resp.text()
    assert "640px" in css_resp.text()

    # Brand kit: every custom property the stylesheet uses is defined there or in the kit's tokens.
    tokens_resp = bff.dispatch("GET", "/static/tokens.css")
    fonts_resp = bff.dispatch("GET", "/static/fonts.css")
    for resp in (tokens_resp, fonts_resp):
        assert resp.status == 200
        assert resp.headers["Content-Type"] == "text/css; charset=utf-8"
    used = set(re.findall(r"var\((--[a-z0-9-]+)", css_resp.text()))
    kit_props, local_props = (
        set(re.findall(r"^\s*(--[a-z0-9-]+):", resp.text(), re.M)) for resp in (tokens_resp, css_resp)
    )
    defined = kit_props | local_props
    # A local property named like a kit one silently overrides it, or is overridden by its themes.
    assert not kit_props & local_props, sorted(kit_props & local_props)
    assert {"--font-body", "--font-display", "--color-bg"} <= used
    assert used <= defined, sorted(used - defined)

    # The fonts are self-hosted: every file fonts.css loads is served from this origin.
    font_files = re.findall(r'url\("([^"]+)"\)', fonts_resp.text())
    assert len(font_files) == 4
    for font_file in font_files:
        font_resp = bff.dispatch("GET", f"/static/{font_file}")
        assert font_resp.status == 200
        assert font_resp.headers["Content-Type"] == "font/woff2"
        assert font_resp.body[:4] == b"wOF2"
    for unlisted in ("OFL-DMSans.txt", "../server.py", "missing.css"):
        assert bff.dispatch("GET", f"/static/{unlisted}").status == 404

    page = bff.dispatch("GET", "/catalog/hardware").text()
    sheets = re.findall(r'<link rel="stylesheet" href="([^"]+)">', page)
    assert sheets == ["/static/fonts.css", "/static/tokens.css", "/static/styles.css"]

    js_resp = bff.dispatch("GET", "/static/app.js")
    assert js_resp.status == 200
    assert "localStorage" not in js_resp.text()

    private_routes = (
        "/inventory",
        "/inventory/devices",
        "/inventory/software",
        "/inventory/observations",
        "/privacy/consents",
        "/privacy/exports",
        "/privacy/deletions",
        "/admin",
    )
    shared_routes = (
        "/catalog/hardware",
        "/catalog/software",
        "/search",
        "/search?scope=catalog&q=dell",
    )

    cookie_pair = None
    for path in private_routes + shared_routes:
        headers = {"Cookie": cookie_pair} if cookie_pair else {}
        resp = bff.dispatch("GET", path, headers=headers)
        assert resp.status == 200, (path, resp.status, resp.text()[:300])
        if cookie_pair is None:
            set_cookie = resp.headers["Set-Cookie"]
            assert f"{SESSION_COOKIE_NAME}=" in set_cookie
            assert "HttpOnly" in set_cookie
            assert "SameSite=Strict" in set_cookie
            cookie_pair = set_cookie.split(";", 1)[0]

        html = resp.text()
        # Exact landmarks from dashboard_a11y.LANDMARKS
        for lm in dashboard_a11y.LANDMARKS:
            assert f'role="{lm["role"]}"' in html
            if "id" in lm:
                assert f'id="{lm["id"]}"' in html

        # Skip link is the first focusable <a> inside <body>
        body_html = html.split("<body>", 1)[1]
        first_link = re.search(r"<a\b[^>]*>", body_html)
        assert first_link is not None
        assert f'href="{dashboard_a11y.SKIP_LINK["href"]}"' in first_link.group(0)
        assert dashboard_a11y.SKIP_LINK["text"] in html

        # Live regions from dashboard_a11y.LIVE_REGIONS
        for region in dashboard_a11y.LIVE_REGIONS:
            assert f'id="{region["id"]}"' in html
            assert f'role="{region["role"]}"' in html
            assert f'aria-live="{region["aria_live"]}"' in html

        # Non-color-only plane badges
        if path in private_routes:
            assert "Private Tenant Inventory" in html
            assert 'data-plane="private_user_device"' in html
        else:
            assert "Shared Public Catalog" in html
            assert 'data-plane="shared_catalog"' in html

        # Zero tenant_id UUIDs in rendered HTML or URLs
        assert TENANT_A not in html
        assert TENANT_B not in html
        assert "/tenants/" not in html


def test_dashboard_bff_tenant_swap_cookie_and_url_isolation() -> None:
    bff = DashboardBffApp(
        default_tenant_id=TENANT_A,
        authorized_tenants={TENANT_A, TENANT_B},
        tenant_labels={TENANT_A: "Alpha Lab", TENANT_B: "Beta Lab"},
        clock=lambda: NOW,
    )

    sess, cookie_val = bff.create_session(tenant_id=TENANT_A)
    cookie_hdr = f"{SESSION_COOKIE_NAME}={cookie_val}"

    # Seed private cache for tenant A; verify swap_tenant purges it
    sess.shell_session.cache_put(tenant_id=TENANT_A, key="overview", value={"items": 3})
    assert sess.shell_session.private_cache_tenants == (TENANT_A,)

    # Reject tenant_id in browser URL
    bad_url = bff.dispatch("GET", f"/inventory?tenant_id={TENANT_A}", headers={"Cookie": cookie_hdr})
    assert bad_url.status == 400
    assert TENANT_A not in bad_url.text()

    bad_search = bff.dispatch("GET", f"/search?tenant_id={TENANT_A}", headers={"Cookie": cookie_hdr})
    assert bad_search.status == 400

    # Tampered session cookie rejected fail-closed
    tampered = bff.dispatch("GET", "/inventory", headers={"Cookie": f"{SESSION_COOKIE_NAME}=bad.sig"})
    assert tampered.status == 401

    # POST /bff/tenant swaps tenant cleanly and purges private cache
    swap_ok = bff.dispatch(
        "POST",
        "/bff/tenant",
        headers={
            "Cookie": cookie_hdr,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body=json.dumps({"tenant_id": TENANT_B}).encode("utf-8"),
    )
    assert swap_ok.status == 200
    assert swap_ok.json()["active_tenant_label"] == "Beta Lab"
    assert "HttpOnly" in swap_ok.headers["Set-Cookie"]
    assert "SameSite=Strict" in swap_ok.headers["Set-Cookie"]
    assert sess.shell_session.tenant_id == TENANT_B
    assert sess.shell_session.private_cache_tenants == ()

    # Unauthorized tenant swap fails closed with 403 and keeps Tenant B active
    swap_deny = bff.dispatch(
        "POST",
        "/bff/tenant",
        headers={"Cookie": cookie_hdr, "Content-Type": "application/json"},
        body=json.dumps({"tenant_id": TENANT_C}).encode("utf-8"),
    )
    assert swap_deny.status == 403
    assert swap_deny.json()["code"] == "UAD_AUTH_FORBIDDEN"
    assert sess.shell_session.tenant_id == TENANT_B


def test_new_runtime_files_contain_no_hardcoded_keys_or_jwts() -> None:
    pem_marker = "BEGIN " + "PRIVATE KEY"
    jwt_prefix = "ey" + "J"
    jwt_re = re.compile(jwt_prefix + r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
    files_to_check = (
        ROOT / "services/runtime/__init__.py",
        ROOT / "services/runtime/oidc_jwks.py",
        ROOT / "services/runtime/http_server.py",
        ROOT / "apps/dashboard_bff/server.py",
        ROOT / "apps/dashboard_bff/static/styles.css",
        ROOT / "apps/dashboard_bff/static/app.js",
        Path(__file__).resolve(),
    )
    for fpath in files_to_check:
        text = fpath.read_text(encoding="utf-8")
        assert pem_marker not in text, str(fpath)
        assert not jwt_re.search(text), str(fpath)
        dashboard_security.assert_no_private_keys({"source_path": fpath.name}, where=fpath.name)
