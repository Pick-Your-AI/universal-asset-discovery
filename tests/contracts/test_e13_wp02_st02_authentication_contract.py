"""Offline stdlib-only contract verification suite for UAD-E13-WP02-T01-ST02 (#944).

Verifies the authentication and typed API principal contract
(``docs/architecture/contracts/e13-02-auth-identity.md``) and parent T01
implementation (``services/api/auth/identity/``, #913) against the sibling ST01
synthetic fixtures (``tests/fixtures/uad/e13/auth/identity/``, #943) and parent
T01 fixture file (``services/api/auth/identity/fixtures.json``).

Package-specific invariant:
    Deny expired and wrong-audience identities; distinguish interactive users
    from collector credentials without leaking details.

Python 3.12+ stdlib-only (plus pytest runner), 100% offline, synthetic data only.
"""
from __future__ import annotations

import ast
import base64
import copy
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import secrets
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_module(path: Path, name: str, *, package: str | None = None, source: str | None = None) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    if package is not None:
        mod.__package__ = package
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(path)
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


IDENTITY_DIR = ROOT / "services" / "api" / "auth" / "identity"
RESOLVER_PATH = IDENTITY_DIR / "resolver.py"
MODELS_PATH = IDENTITY_DIR / "models.py"
ERRORS_PATH = IDENTITY_DIR / "errors.py"
INIT_PATH = IDENTITY_DIR / "__init__.py"
PARENT_FIXTURE_PATH = IDENTITY_DIR / "fixtures.json"
PARENT_TESTS_PATH = IDENTITY_DIR / "test_auth_identity.py"

E13_01_API_ERRORS_PATH = ROOT / "services" / "api" / "architecture" / "contracts" / "api_errors.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-02-auth-identity.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "auth" / "identity"
CASES_PATH = FIXTURE_DIR / "cases.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"

INVARIANT_STATEMENT = (
    "Deny expired and wrong-audience identities; distinguish interactive users "
    "from collector credentials without leaking details."
)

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
from services.api.auth.identity.errors import (  # noqa: E402
    CATEGORY_ALLOWED_STATUSES,
    ERROR_CATALOG as IDENTITY_ERROR_CATALOG,
    FORBIDDEN_ERROR_DETAIL_KEYS,
    SCHEMA_VERSION as IDENTITY_ERROR_SCHEMA_VERSION,
    ContractValidationError,
    build_error_envelope,
    validate_error_envelope,
)

e13_01_api_errors = _load_module(E13_01_API_ERRORS_PATH, "uad_e13_wp02_st02_e13_01_api_errors")

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
NEGATIVE_CONTROLS: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))

BASE_TIME = datetime.fromisoformat(CASES_DATA["base_time"])
NAMES: dict[str, str] = CASES_DATA["names"]

# Ephemeral runtime-only synthetic signing keys (never persisted in fixtures or repo).
RUNTIME_SECRETS: dict[str, bytes] = {
    entry["kid"]: secrets.token_bytes(32) for entry in CASES_DATA["keyring"]
}
RUNTIME_SECRETS["wrong-test-key-placeholder"] = secrets.token_bytes(32)
RUNTIME_SECRETS["kid-synthetic-unknown"] = secrets.token_bytes(32)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

CANONICAL_401_ERROR = {
    "code": "UAD_AUTH_UNAUTHENTICATED",
    "category": "authentication",
    "http_status": 401,
    "message": "Authentication credentials are missing or invalid.",
    "retryable": False,
    "details": {},
}

CANONICAL_403_FORBIDDEN_ERROR = {
    "code": "UAD_AUTH_FORBIDDEN",
    "category": "authorization",
    "http_status": 403,
    "message": "Principal lacks permission for this operation.",
    "retryable": False,
    "details": {},
}

CANONICAL_403_TENANT_ERROR = {
    "code": "UAD_AUTH_TENANT_MISMATCH",
    "category": "authorization",
    "http_status": 403,
    "message": "Access denied for the requested tenant boundary.",
    "retryable": False,
    "details": {},
}

# Explicit record of capabilities intentionally not exercised in this offline
# stdlib verification suite (mapped to E13-02 contract and three-collections).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "asymmetric-jwks-and-live-oidc-idp",
        "capability": "Asymmetric RS256/ES256 JWKS verification and live OIDC/SSO IdP discovery",
        "reason": "Offline stdlib contract verifier implements HS256 with constant-time hmac.compare_digest; live IdP HTTP/JWKS fetch is excluded.",
        "contract_anchor": "HMAC-SHA256 in the stdlib verifier",
    },
    {
        "id": "postgresql-user-data-revocation-store",
        "capability": "Durable PostgreSQL user_data session/credential storage, RLS policies, and live revocation feed",
        "reason": "Offline suite uses in-memory StubIdentityStore; PostgreSQL user_data tables and RLS are excluded.",
        "contract_anchor": "identity/revocation store",
    },
    {
        "id": "live-http-transport-and-503-degradation",
        "capability": "Live ASGI/HTTP Authorization header extraction, TLS transport, and optional 503 store-outage mode",
        "reason": "Contract package is transport-free and fails closed with 401 UAD_AUTH_UNAUTHENTICATED on store errors.",
        "contract_anchor": "`401` or `503` via safe envelope",
    },
    {
        "id": "durable-audit-log-sink",
        "capability": "Structured audit-log emission of internal audit_reason to a persistent audit pipeline",
        "reason": "Suite verifies IdentityResolutionError.audit_reason values in memory and non-exposure externally; log sink shipping is excluded.",
        "contract_anchor": "Internal `audit_reason` (Log Only)",
    },
    {
        "id": "e13-01-shared-errors-cutover",
        "capability": "Runtime cutover removing services/api/auth/identity/errors.py in favor of shared E13-01 contracts",
        "reason": "Parent T01 module is verified unmutated; lossless error-catalog parity and normalization into E13-01 are verified instead.",
        "contract_anchor": "services/api/auth/identity/errors.py",
    },
    {
        "id": "placeholder-subpath-mapped-flat",
        "capability": "Nested directory deliverable tests/contracts/uad/e13/auth/identity/",
        "reason": "Mapped per repository convention to flat tests/contracts/test_e13_wp02_st02_authentication_contract.py with zero __init__.py files under tests/contracts/.",
        "contract_anchor": "services/api/auth/identity/",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
        ),
    ):
        yield


def _at(offset_seconds: int) -> datetime:
    return BASE_TIME + timedelta(seconds=offset_seconds)


def _resolve_name(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("@"):
        return NAMES[value[1:]]
    if isinstance(value, list):
        return [_resolve_name(item) for item in value]
    return value


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_with_header_override(
    claims: dict[str, Any],
    *,
    kid: str,
    secret: bytes,
    header_override: dict[str, Any],
) -> str:
    header = {"alg": "HS256", "typ": "UAD+JWT", "kid": kid, **header_override}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def _build_harness(
    *,
    resolver_mod: Any = None,
    models_mod: Any = None,
) -> tuple[Any, StubIdentityStore]:
    resolver_cls = resolver_mod.PrincipalResolver if resolver_mod is not None else PrincipalResolver
    key_cls = models_mod.SigningKeyRecord if models_mod is not None else SigningKeyRecord

    keyring = {
        entry["kid"]: key_cls(
            kid=entry["kid"],
            secret=RUNTIME_SECRETS[entry["kid"]],
            not_before=_at(entry["not_before_offset"]),
            expires_at=_at(entry["expires_at_offset"]),
            rollover_grace_seconds=entry["rollover_grace_seconds"],
        )
        for entry in CASES_DATA["keyring"]
    }

    records: dict[str, IdentityRecord] = {}
    for rec in CASES_DATA["store_records"]:
        cred_id = _resolve_name(rec["credential_id"])
        records[cred_id] = IdentityRecord(
            credential_id=cred_id,
            principal_type=PrincipalType(rec["principal_type"]),
            tenant_id=_resolve_name(rec["tenant_id"]),
            revoked=bool(rec.get("revoked", False)),
            subject_id=_resolve_name(rec.get("subject_id")),
            device_id=_resolve_name(rec.get("device_id")),
        )
    store = StubIdentityStore(records)
    cfg = CASES_DATA["resolver_config"]
    resolver = resolver_cls(
        expected_issuer=CASES_DATA["issuer"],
        expected_audience=CASES_DATA["audience"],
        keyring=keyring,
        identity_store=store,
        max_clock_skew_seconds=cfg["max_clock_skew_seconds"],
        max_rollover_grace_seconds=cfg["max_rollover_grace_seconds"],
    )
    return resolver, store


def _build_token_for_case(case: dict[str, Any]) -> str | None:
    if "raw_token" in case:
        return case["raw_token"]

    baseline = CASES_DATA["baseline_claims"][case["baseline"]]
    merged = {**baseline["claims"], **case.get("claims", {})}
    claims: dict[str, Any] = {}
    for key, val in merged.items():
        if val is None:
            continue
        claims[key] = _resolve_name(val)

    claims.setdefault("iss", CASES_DATA["issuer"])
    claims.setdefault("aud", CASES_DATA["audience"])
    if isinstance(claims.get("iat"), int):
        claims["iat"] = int(_at(claims["iat"]).timestamp())
    if isinstance(claims.get("exp"), int):
        claims["exp"] = int(_at(claims["exp"]).timestamp())
    if isinstance(claims.get("nbf"), int):
        claims["nbf"] = int(_at(claims["nbf"]).timestamp())

    kid = case.get("kid", baseline["kid"])
    secret_key = case.get("sign_with", kid)
    secret = RUNTIME_SECRETS[secret_key]

    if "header_override" in case:
        return _sign_with_header_override(
            claims, kid=kid, secret=secret, header_override=case["header_override"]
        )
    return sign_identity_token(claims, kid=kid, secret=secret)


def _execute_resolution_case(
    case: dict[str, Any],
    *,
    resolver_mod: Any = None,
    models_mod: Any = None,
) -> tuple[dict[str, Any], str | None]:
    resolver, store = _build_harness(resolver_mod=resolver_mod, models_mod=models_mod)
    for step in case.get("setup", []):
        op = step["op"]
        if op == "fail_lookup":
            store.fail_lookup = True
        elif op == "revoke":
            store.revoke(_resolve_name(step["credential_id"]))
        else:
            raise AssertionError(f"Unknown setup op: {op}")

    token = _build_token_for_case(case)
    try:
        principal = resolver.resolve(token, now=BASE_TIME)
    except IdentityResolutionError as err:
        envelope = err.to_error_envelope(f"req-synthetic-st02-{case['name']}")
        validate_error_envelope(envelope)
        return (
            {
                "outcome": "denied",
                "http_status": err.http_status,
                "code": err.error_code,
                "audit_reason": err.audit_reason,
                "envelope": envelope,
            },
            token,
        )

    result: dict[str, Any] = {
        "outcome": "accepted",
        "principal_type": principal.principal_type.value,
        "principal_id": principal.principal_id,
        "tenant_id": principal.tenant_id,
        "principal": principal,
    }
    if isinstance(principal, InteractiveUserPrincipal):
        result["subject_id"] = principal.subject_id
        result["session_id"] = principal.session_id
    elif isinstance(principal, CollectorServicePrincipal):
        result["device_id"] = principal.device_id
        result["collector_type"] = principal.collector_type
    return result, token


def _execute_authz_case(
    case: dict[str, Any],
    *,
    resolver_mod: Any = None,
) -> dict[str, Any]:
    resolver, _ = _build_harness(resolver_mod=resolver_mod)
    token = _build_token_for_case(case)
    principal = resolver.resolve(token, now=BASE_TIME)

    authz_fn = resolver_mod.authorize_principal if resolver_mod is not None else authorize_principal
    policy = case["policy"]
    allowed_types = (
        {PrincipalType(t) for t in policy["allowed_principal_types"]}
        if "allowed_principal_types" in policy
        else None
    )
    try:
        authorized = authz_fn(
            principal,
            allowed_principal_types=allowed_types,
            required_tenant_id=_resolve_name(policy.get("required_tenant_id")),
            required_scopes=set(policy.get("required_scopes", [])),
            required_device_id=_resolve_name(policy.get("required_device_id")),
        )
    except IdentityResolutionError as err:
        envelope = err.to_error_envelope(f"req-synthetic-st02-{case['name']}")
        validate_error_envelope(envelope)
        return {
            "outcome": "denied",
            "http_status": err.http_status,
            "code": err.error_code,
            "audit_reason": err.audit_reason,
            "envelope": envelope,
        }

    return {
        "outcome": "accepted",
        "principal_type": authorized.principal_type.value,
    }


def _find_resolution_mismatches(
    case: dict[str, Any],
    *,
    resolver_mod: Any = None,
    models_mod: Any = None,
) -> dict[str, tuple[Any, Any]]:
    actual, _ = _execute_resolution_case(case, resolver_mod=resolver_mod, models_mod=models_mod)
    expected = {k: _resolve_name(v) for k, v in case["expect"].items()}
    return {k: (actual.get(k), v) for k, v in expected.items() if actual.get(k) != v}


def _find_authz_mismatches(
    case: dict[str, Any],
    *,
    resolver_mod: Any = None,
) -> dict[str, tuple[Any, Any]]:
    actual = _execute_authz_case(case, resolver_mod=resolver_mod)
    expected = {k: _resolve_name(v) for k, v in case["expect"].items()}
    return {k: (actual.get(k), v) for k, v in expected.items() if actual.get(k) != v}


def _baseline_claims(kind: str, **overrides: Any) -> dict[str, Any]:
    baseline = CASES_DATA["baseline_claims"][kind]
    merged = {**baseline["claims"], **overrides}
    claims: dict[str, Any] = {}
    for key, val in merged.items():
        if val is None:
            continue
        claims[key] = _resolve_name(val)
    if "iss" not in overrides:
        claims.setdefault("iss", CASES_DATA["issuer"])
    if "aud" not in overrides:
        claims.setdefault("aud", CASES_DATA["audience"])
    if type(claims.get("iat")) is int and -1_000_000 < claims["iat"] < 1_000_000:
        claims["iat"] = int(_at(claims["iat"]).timestamp())
    if type(claims.get("exp")) is int and -1_000_000 < claims["exp"] < 1_000_000:
        claims["exp"] = int(_at(claims["exp"]).timestamp())
    if type(claims.get("nbf")) is int and -1_000_000 < claims["nbf"] < 1_000_000:
        claims["nbf"] = int(_at(claims["nbf"]).timestamp())
    return claims


def _assert_non_leaking_denial(
    err: IdentityResolutionError,
    *,
    expected_code: str,
    expected_status: int,
    expected_audit_reason: str,
    forbidden_fragments: tuple[str, ...] = (),
) -> dict[str, Any]:
    assert err.error_code == expected_code
    assert err.http_status == expected_status
    assert err.audit_reason == expected_audit_reason

    envelope = err.to_error_envelope("req-synthetic-st02-verify")
    validate_error_envelope(envelope)

    # Confirm lossless compatibility with canonical E13-01 problem document normalization.
    e13_01_doc = e13_01_api_errors.normalize_error_envelope(envelope)
    assert e13_01_doc["code"] == expected_code
    assert e13_01_doc["status"] == expected_status
    assert e13_01_doc["details"] == {}

    serialized = json.dumps(envelope, sort_keys=True)
    assert expected_audit_reason not in serialized
    for fragment in forbidden_fragments:
        assert fragment not in serialized, f"Leaked forbidden fragment {fragment!r} in {serialized}"

    return envelope


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic verification report for UAD-E13-WP02-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP02-T01-ST02",
        "issue": 944,
        "parent_issue": 913,
        "sibling_fixture_issue": 943,
        "contract": "uad.e13.auth.identity",
        "contract_version": CASES_DATA["contract_version"],
        "invariant": INVARIANT_STATEMENT,
        "principal_types": [kind.value for kind in PrincipalType],
        "error_catalog_codes": sorted(IDENTITY_ERROR_CATALOG.keys()),
        "exercised": {
            "st01_resolution_cases": len(CASES_DATA["cases"]),
            "st01_authorization_cases": len(CASES_DATA["authorization_cases"]),
            "st01_mutation_controls": len(NEGATIVE_CONTROLS["mutation_controls"]),
            "st01_envelope_negative_controls": len(NEGATIVE_CONTROLS["envelope_negative_controls"]),
            "parent_fixture_principals": 2,
            "keyring_entries": len(CASES_DATA["keyring"]),
            "store_records": len(CASES_DATA["store_records"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, three-collections alignment & stdlib purity -


def test_contract_doc_three_collections_and_parent_package_structure() -> None:
    assert "UAD-E13-WP02-T01" in CONTRACT_DOC
    assert "#913" in CONTRACT_DOC
    for required_symbol in (
        "InteractiveUserPrincipal",
        "CollectorServicePrincipal",
        "SigningKeyRecord",
        "max_rollover_grace_seconds",
        "max_clock_skew_seconds",
        "UAD_AUTH_UNAUTHENTICATED",
        "UAD_AUTH_TENANT_MISMATCH",
        "UAD_AUTH_FORBIDDEN",
        "audit_reason",
    ):
        assert required_symbol in CONTRACT_DOC

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC

    assert "class TestAuthIdentityResolver" in PARENT_TESTS_SRC
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert FIXTURE_README_PATH.is_file()


def test_identity_package_is_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
        "jwt",
        "cryptography",
    }
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    for path in (INIT_PATH, MODELS_PATH, RESOLVER_PATH, ERRORS_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden_modules, f"{path.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in forbidden_modules, f"{path.name} imports from {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{path.name} calls {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"{path.name} calls .{node.func.attr}"


def test_identity_error_subset_matches_canonical_e13_01_contract() -> None:
    assert IDENTITY_ERROR_SCHEMA_VERSION == e13_01_api_errors.SCHEMA_VERSION
    assert set(IDENTITY_ERROR_CATALOG.keys()) == {
        "UAD_AUTH_UNAUTHENTICATED",
        "UAD_AUTH_FORBIDDEN",
        "UAD_AUTH_TENANT_MISMATCH",
    }
    for code, spec in IDENTITY_ERROR_CATALOG.items():
        canon = e13_01_api_errors.ERROR_CATALOG[code]
        assert spec.http_status == canon.http_status
        assert spec.http_status in CATEGORY_ALLOWED_STATUSES[spec.category]
        assert spec.category.value == canon.category.value
        assert spec.retryable is canon.retryable
        assert spec.default_message == canon.default_message

        env = build_error_envelope(request_id="req-synthetic-parity-01", code=code)
        validate_error_envelope(env)
        normalized = e13_01_api_errors.normalize_error_envelope(env)
        assert normalized["code"] == code
        assert normalized["status"] == canon.http_status
        assert normalized["detail"] == canon.default_message


# --- 2. Sibling ST01 & Parent T01 fixture execution ------------------------


def test_st01_and_parent_fixtures_are_synthetic_and_free_of_secrets() -> None:
    assert CASES_DATA["synthetic"] is True
    assert NEGATIVE_CONTROLS["synthetic"] is True
    assert PARENT_FIXTURE["synthetic"] is True
    assert CASES_DATA["issue"] == 943
    assert CASES_DATA["parent_issue"] == 913
    assert CASES_DATA["issuer"].endswith(".invalid")
    assert CASES_DATA["audience"].endswith(".invalid")
    assert PARENT_FIXTURE["issuer"].endswith(".invalid")
    assert PARENT_FIXTURE["audience"].endswith(".invalid")

    for path in (CASES_PATH, NEGATIVE_CONTROLS_PATH, FIXTURE_README_PATH, PARENT_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), (path.name, rx.pattern)
        for key_bytes in RUNTIME_SECRETS.values():
            assert key_bytes.hex() not in raw


@pytest.mark.parametrize("case", CASES_DATA["cases"], ids=lambda c: c["name"])
def test_st01_resolution_case_against_t01_resolver(case: dict[str, Any]) -> None:
    actual, _ = _execute_resolution_case(case)
    expected = {k: _resolve_name(v) for k, v in case["expect"].items()}
    for field, expected_value in expected.items():
        assert actual.get(field) == expected_value, (case["name"], field, actual.get(field), expected_value)

    if actual["outcome"] == "accepted":
        principal = actual["principal"]
        assert isinstance(principal.scopes, frozenset)
        assert principal.issued_at.tzinfo == timezone.utc
        assert principal.expires_at.tzinfo == timezone.utc
        if principal.principal_type == PrincipalType.INTERACTIVE_USER:
            assert isinstance(principal, InteractiveUserPrincipal)
        else:
            assert isinstance(principal, CollectorServicePrincipal)


@pytest.mark.parametrize("case", CASES_DATA["authorization_cases"], ids=lambda c: c["name"])
def test_st01_authorization_case_against_t01_authorize(case: dict[str, Any]) -> None:
    assert _find_authz_mismatches(case) == {}


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["mutation_controls"],
    ids=lambda c: c["name"],
)
def test_st01_mutation_negative_control_breaks_enforcement(control: dict[str, Any]) -> None:
    target_path = ROOT / control["target_file"]
    source = target_path.read_text(encoding="utf-8")
    snippet = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(snippet) == 1, control["name"]

    mutated_source = source.replace(snippet, replacement)
    mutant_name = f"services.api.auth.identity._st02_mutant_{control['name'].replace('-', '_')}"
    mutant_mod = _load_module(
        target_path,
        mutant_name,
        package="services.api.auth.identity",
        source=mutated_source,
    )
    try:
        if target_path == RESOLVER_PATH:
            resolver_mod, models_mod = mutant_mod, None
        elif target_path == MODELS_PATH:
            resolver_mod, models_mod = None, mutant_mod
        else:
            raise AssertionError(f"Unsupported mutation target: {control['target_file']}")

        cases_by_name = {c["name"]: c for c in CASES_DATA["cases"]}
        for case_name in control.get("affected_cases", []):
            assert _find_resolution_mismatches(
                cases_by_name[case_name],
                resolver_mod=resolver_mod,
                models_mod=models_mod,
            ) != {}, (control["name"], case_name)

        authz_by_name = {c["name"]: c for c in CASES_DATA["authorization_cases"]}
        for case_name in control.get("affected_authz_cases", []):
            assert _find_authz_mismatches(
                authz_by_name[case_name],
                resolver_mod=resolver_mod,
            ) != {}, (control["name"], case_name)
    finally:
        sys.modules.pop(mutant_name, None)


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["envelope_negative_controls"],
    ids=lambda c: c["name"],
)
def test_st01_envelope_negative_controls_rejected(control: dict[str, Any]) -> None:
    with pytest.raises(ContractValidationError) as ctx:
        validate_error_envelope(copy.deepcopy(control["envelope"]))
    assert ctx.value.code == control["expect_error_code"]


def test_parent_t01_fixture_resolution_and_authorization() -> None:
    ephemeral_key = secrets.token_bytes(32)
    tenant_a = PARENT_FIXTURE["tenants"]["tenant_a"]
    tenant_b = PARENT_FIXTURE["tenants"]["tenant_b"]
    device_a = PARENT_FIXTURE["devices"]["device_a"]
    device_b = PARENT_FIXTURE["devices"]["device_b"]
    interactive = PARENT_FIXTURE["interactive_session"]
    collector = PARENT_FIXTURE["collector_credential"]

    store = StubIdentityStore(
        {
            interactive["session_id"]: IdentityRecord(
                credential_id=interactive["session_id"],
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=tenant_a,
                subject_id=interactive["sub"],
            ),
            collector["credential_id"]: IdentityRecord(
                credential_id=collector["credential_id"],
                principal_type=PrincipalType.COLLECTOR_SERVICE,
                tenant_id=tenant_a,
                device_id=device_a,
            ),
        }
    )
    keyring = {
        "kid-parent-synthetic": SigningKeyRecord(
            kid="kid-parent-synthetic",
            secret=ephemeral_key,
            not_before=_at(-3600),
            expires_at=_at(3600),
            rollover_grace_seconds=600,
        )
    }
    resolver = PrincipalResolver(
        expected_issuer=PARENT_FIXTURE["issuer"],
        expected_audience=PARENT_FIXTURE["audience"],
        keyring=keyring,
        identity_store=store,
    )

    base_temporal = {
        "iss": PARENT_FIXTURE["issuer"],
        "aud": PARENT_FIXTURE["audience"],
        "iat": int(_at(-60).timestamp()),
        "exp": int(_at(600).timestamp()),
    }
    user_tok = sign_identity_token({**interactive, **base_temporal}, kid="kid-parent-synthetic", secret=ephemeral_key)
    coll_tok = sign_identity_token({**collector, **base_temporal}, kid="kid-parent-synthetic", secret=ephemeral_key)

    user_principal = resolver.resolve(user_tok, now=BASE_TIME)
    coll_principal = resolver.resolve(coll_tok, now=BASE_TIME)
    assert isinstance(user_principal, InteractiveUserPrincipal)
    assert isinstance(coll_principal, CollectorServicePrincipal)

    assert authorize_principal(
        user_principal,
        allowed_principal_types={PrincipalType.INTERACTIVE_USER},
        required_tenant_id=tenant_a,
        required_scopes={"tenant:read"},
    ) is user_principal
    assert authorize_principal(
        coll_principal,
        allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
        required_tenant_id=tenant_a,
        required_scopes={"ingest:write"},
        required_device_id=device_a,
    ) is coll_principal

    with pytest.raises(IdentityResolutionError) as exc_tenant:
        authorize_principal(user_principal, required_tenant_id=tenant_b)
    _assert_non_leaking_denial(
        exc_tenant.value,
        expected_code="UAD_AUTH_TENANT_MISMATCH",
        expected_status=403,
        expected_audit_reason="tenant_mismatch",
        forbidden_fragments=(tenant_a, tenant_b),
    )

    with pytest.raises(IdentityResolutionError) as exc_dev:
        authorize_principal(coll_principal, required_device_id=device_b)
    _assert_non_leaking_denial(
        exc_dev.value,
        expected_code="UAD_AUTH_FORBIDDEN",
        expected_status=403,
        expected_audit_reason="device_id_mismatch",
        forbidden_fragments=(device_a, device_b),
    )


# --- 3. Package-specific invariant: Expiry, audience, principal distinction, zero leak


def test_invariant_denies_expired_and_not_yet_valid_identities_for_both_kinds() -> None:
    resolver, _ = _build_harness()
    secret = RUNTIME_SECRETS["kid-synthetic-active"]

    for kind in ("interactive_user", "collector_service"):
        # Exact skew edge (-30s) accepted; 1s beyond skew (-31s) denied.
        edge_tok = sign_identity_token(_baseline_claims(kind, iat=-600, exp=-30), kid="kid-synthetic-active", secret=secret)
        principal = resolver.resolve(edge_tok, now=BASE_TIME)
        assert principal.principal_type == PrincipalType(kind)

        expired_tok = sign_identity_token(_baseline_claims(kind, iat=-600, exp=-31), kid="kid-synthetic-active", secret=secret)
        with pytest.raises(IdentityResolutionError) as exc_exp:
            resolver.resolve(expired_tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_exp.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="token_expired",
            forbidden_fragments=(NAMES["tenant_a"], NAMES["subject_a"], NAMES["session_a"], NAMES["collector_cred_a"]),
        )

        # nbf exact skew edge (+30s) accepted; +31s denied.
        nbf_edge_tok = sign_identity_token(_baseline_claims(kind, nbf=30), kid="kid-synthetic-active", secret=secret)
        assert resolver.resolve(nbf_edge_tok, now=BASE_TIME).principal_type == PrincipalType(kind)

        nbf_future_tok = sign_identity_token(_baseline_claims(kind, nbf=31), kid="kid-synthetic-active", secret=secret)
        with pytest.raises(IdentityResolutionError) as exc_nbf:
            resolver.resolve(nbf_future_tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_nbf.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="token_not_yet_valid",
        )

        # Missing or invalid temporal claims denied.
        for bad_temporal in ({"exp": None}, {"iat": None}, {"exp": "not-an-int"}, {"iat": "not-an-int"}):
            bad_tok = sign_identity_token(_baseline_claims(kind, **bad_temporal), kid="kid-synthetic-active", secret=secret)
            with pytest.raises(IdentityResolutionError) as exc_temp:
                resolver.resolve(bad_tok, now=BASE_TIME)
            _assert_non_leaking_denial(
                exc_temp.value,
                expected_code="UAD_AUTH_UNAUTHENTICATED",
                expected_status=401,
                expected_audit_reason="missing_temporal_claims",
            )


def test_invariant_denies_wrong_audience_and_wrong_issuer_identities() -> None:
    resolver, _ = _build_harness()
    secret = RUNTIME_SECRETS["kid-synthetic-active"]

    for kind in ("interactive_user", "collector_service"):
        # Positive list audience containing expected audience.
        list_aud_tok = sign_identity_token(
            _baseline_claims(
                kind,
                aud=["https://other.synthetic.uad.example.invalid", CASES_DATA["audience"]],
            ),
            kid="kid-synthetic-active",
            secret=secret,
        )
        assert resolver.resolve(list_aud_tok, now=BASE_TIME).audience == CASES_DATA["audience"]

        # Every wrong-audience representation is denied without leaking audience strings.
        wrong_audiences: tuple[Any, ...] = (
            "https://wrong-service.synthetic.uad.example.invalid",
            "",
            None,
            [],
            ["https://wrong-a.synthetic.uad.example.invalid", "https://wrong-b.synthetic.uad.example.invalid"],
            12345,
            {"aud": CASES_DATA["audience"]},
        )
        for bad_aud in wrong_audiences:
            claims = _baseline_claims(kind, aud=bad_aud)
            tok = sign_identity_token(claims, kid="kid-synthetic-active", secret=secret)
            with pytest.raises(IdentityResolutionError) as exc_aud:
                resolver.resolve(tok, now=BASE_TIME)
            _assert_non_leaking_denial(
                exc_aud.value,
                expected_code="UAD_AUTH_UNAUTHENTICATED",
                expected_status=401,
                expected_audit_reason="audience_mismatch",
                forbidden_fragments=("wrong-service", CASES_DATA["audience"], "aud"),
            )

        # Wrong or omitted issuer is also denied.
        for bad_iss in ("https://wrong-issuer.synthetic.uad.example.invalid", "", None):
            tok = sign_identity_token(
                _baseline_claims(kind, iss=bad_iss),
                kid="kid-synthetic-active",
                secret=secret,
            )
            with pytest.raises(IdentityResolutionError) as exc_iss:
                resolver.resolve(tok, now=BASE_TIME)
            _assert_non_leaking_denial(
                exc_iss.value,
                expected_code="UAD_AUTH_UNAUTHENTICATED",
                expected_status=401,
                expected_audit_reason="issuer_mismatch",
                forbidden_fragments=("wrong-issuer", CASES_DATA["issuer"]),
            )


def test_invariant_bounded_key_rollover_and_signature_boundaries() -> None:
    resolver, _ = _build_harness()

    # Exact key rollover boundary checks on SigningKeyRecord.
    key = SigningKeyRecord(
        kid="kid-synthetic-boundary-check",
        secret=secrets.token_bytes(32),
        not_before=BASE_TIME,
        expires_at=_at(60),
        rollover_grace_seconds=600,
    )
    assert key.is_valid_at(BASE_TIME - timedelta(seconds=1), 3600) is False
    assert key.is_valid_at(BASE_TIME, 3600) is True
    assert key.is_valid_at(_at(60 + 600), 3600) is True
    assert key.is_valid_at(_at(60 + 601), 3600) is False
    # Clamped by max_rollover_grace_seconds=120 -> valid at +180s, invalid at +181s.
    assert key.is_valid_at(_at(60 + 120), 120) is True
    assert key.is_valid_at(_at(60 + 121), 120) is False

    # Malformed token formats, decode failures, unsupported algs, and payload tampering.
    bad_tokens: tuple[tuple[str | None, str], ...] = (
        (None, "missing_token"),
        ("", "missing_token"),
        ("only-one-part", "malformed_token"),
        ("one.two", "malformed_token"),
        ("one.two.three.four", "malformed_token"),
        ("one..three", "malformed_token"),
        ("!!!.@@@.###", "token_decode_failed"),
        (
            f"{_b64url_encode(b'[]')}.{_b64url_encode(b'{}')}.{_b64url_encode(b'sig')}",
            "invalid_token_objects",
        ),
    )
    for raw_tok, expected_reason in bad_tokens:
        with pytest.raises(IdentityResolutionError) as exc_bad:
            resolver.resolve(raw_tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_bad.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason=expected_reason,
        )

    # Non-HS256 alg and tampered payload fail closed.
    for bad_alg in ("none", "RS256", "HS512"):
        tok = _sign_with_header_override(
            _baseline_claims("interactive_user"),
            kid="kid-synthetic-active",
            secret=RUNTIME_SECRETS["kid-synthetic-active"],
            header_override={"alg": bad_alg},
        )
        with pytest.raises(IdentityResolutionError) as exc_alg:
            resolver.resolve(tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_alg.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="unsupported_alg",
            forbidden_fragments=(bad_alg,),
        )

    valid_tok = sign_identity_token(
        _baseline_claims("interactive_user"),
        kid="kid-synthetic-active",
        secret=RUNTIME_SECRETS["kid-synthetic-active"],
    )
    h, p, s = valid_tok.split(".")
    tampered_claims = _baseline_claims("interactive_user", sub="synthetic-tampered-user")
    tampered_p = _b64url_encode(json.dumps(tampered_claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    tampered_s = s[:-1] + ("A" if s[-1] != "A" else "B")
    for tampered_tok in (f"{h}.{tampered_p}.{s}", f"{h}.{p}.{tampered_s}"):
        with pytest.raises(IdentityResolutionError) as exc_sig:
            resolver.resolve(tampered_tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_sig.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="invalid_signature",
        )


def test_invariant_distinguishes_interactive_users_from_collectors_and_blocks_mixing() -> None:
    resolver, _ = _build_harness()
    secret = RUNTIME_SECRETS["kid-synthetic-active"]

    # Supported interactive auth methods and collector adapter kinds resolve distinctly.
    for method in ("oidc", "sso", "mfa_session"):
        tok = sign_identity_token(
            _baseline_claims("interactive_user", auth_method=method),
            kid="kid-synthetic-active",
            secret=secret,
        )
        p = resolver.resolve(tok, now=BASE_TIME)
        assert isinstance(p, InteractiveUserPrincipal)
        assert not isinstance(p, CollectorServicePrincipal)
        assert p.principal_type is PrincipalType.INTERACTIVE_USER
        assert p.auth_method == method
        assert p.session_id == NAMES["session_a"]
        with pytest.raises(FrozenInstanceError):
            p.tenant_id = NAMES["tenant_b"]  # type: ignore[misc]

    for collector_type in ("boinc", "fah", "osquery", "fleet"):
        tok = sign_identity_token(
            _baseline_claims("collector_service", collector_type=collector_type),
            kid="kid-synthetic-active",
            secret=secret,
        )
        p = resolver.resolve(tok, now=BASE_TIME)
        assert isinstance(p, CollectorServicePrincipal)
        assert not isinstance(p, InteractiveUserPrincipal)
        assert p.principal_type is PrincipalType.COLLECTOR_SERVICE
        assert p.collector_type == collector_type
        assert p.device_id == NAMES["device_a"]
        with pytest.raises(FrozenInstanceError):
            p.device_id = NAMES["device_b"]  # type: ignore[misc]

    # Exhaustive cross-kind claim mixing matrix.
    collector_only_overrides = {
        "collector_id": NAMES["collector_a"],
        "device_id": NAMES["device_a"],
        "credential_id": NAMES["collector_cred_a"],
        "collector_type": "boinc",
    }
    for claim_name, claim_val in collector_only_overrides.items():
        tok = sign_identity_token(
            _baseline_claims("interactive_user", **{claim_name: claim_val}),
            kid="kid-synthetic-active",
            secret=secret,
        )
        with pytest.raises(IdentityResolutionError) as exc_mix_u:
            resolver.resolve(tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_mix_u.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="mixed_principal_claims",
            forbidden_fragments=(claim_name, str(claim_val)),
        )

    interactive_only_overrides = {
        "session_id": NAMES["session_a"],
        "auth_method": "oidc",
    }
    for claim_name, claim_val in interactive_only_overrides.items():
        tok = sign_identity_token(
            _baseline_claims("collector_service", **{claim_name: claim_val}),
            kid="kid-synthetic-active",
            secret=secret,
        )
        with pytest.raises(IdentityResolutionError) as exc_mix_c:
            resolver.resolve(tok, now=BASE_TIME)
        _assert_non_leaking_denial(
            exc_mix_c.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="mixed_principal_claims",
            forbidden_fragments=(claim_name, str(claim_val)),
        )

    # Collector token spoofing an interactive session_id in store fails closed.
    spoof_tok = sign_identity_token(
        _baseline_claims("collector_service", credential_id=NAMES["session_a"]),
        kid="kid-synthetic-active",
        secret=secret,
    )
    with pytest.raises(IdentityResolutionError) as exc_spoof:
        resolver.resolve(spoof_tok, now=BASE_TIME)
    _assert_non_leaking_denial(
        exc_spoof.value,
        expected_code="UAD_AUTH_UNAUTHENTICATED",
        expected_status=401,
        expected_audit_reason="stored_principal_type_mismatch",
        forbidden_fragments=(NAMES["session_a"],),
    )


def test_invariant_zero_leakage_equivalence_across_all_401_and_403_denials() -> None:
    resolver, store = _build_harness()
    secret = RUNTIME_SECRETS["kid-synthetic-active"]

    # Collect external 401 envelopes from every distinct failure mode (store, expiry, aud, iss, sig, kid, mix).
    observed_401_envelopes: list[dict[str, Any]] = []
    forbidden_secrets = (
        *NAMES.values(),
        *RUNTIME_SECRETS.keys(),
        CASES_DATA["issuer"],
        CASES_DATA["audience"],
        "Simulated identity store lookup failure",
        "backend-synthetic-timeout",
    )

    failure_tokens = [
        None,
        "malformed.token",
        sign_identity_token(_baseline_claims("interactive_user", exp=-120), kid="kid-synthetic-active", secret=secret),
        sign_identity_token(_baseline_claims("collector_service", aud="https://wrong.invalid"), kid="kid-synthetic-active", secret=secret),
        sign_identity_token(_baseline_claims("interactive_user", iss="https://wrong.invalid"), kid="kid-synthetic-active", secret=secret),
        sign_identity_token(_baseline_claims("interactive_user"), kid="kid-synthetic-unknown", secret=secret),
        sign_identity_token(_baseline_claims("interactive_user"), kid="kid-synthetic-active", secret=RUNTIME_SECRETS["wrong-test-key-placeholder"]),
        sign_identity_token(_baseline_claims("interactive_user"), kid="kid-synthetic-rollover-past-grace", secret=RUNTIME_SECRETS["kid-synthetic-rollover-past-grace"]),
        sign_identity_token(_baseline_claims("interactive_user", device_id=NAMES["device_a"]), kid="kid-synthetic-active", secret=secret),
        sign_identity_token(_baseline_claims("collector_service", credential_id="cred-synthetic-absent"), kid="kid-synthetic-active", secret=secret),
    ]
    for tok in failure_tokens:
        with pytest.raises(IdentityResolutionError) as exc_info:
            resolver.resolve(tok, now=BASE_TIME)
        env = _assert_non_leaking_denial(
            exc_info.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason=exc_info.value.audit_reason,
            forbidden_fragments=forbidden_secrets,
        )
        observed_401_envelopes.append(env["error"])

    # Arbitrary backend store exceptions fail closed with the exact same 401 envelope.
    store.fail_lookup = True
    valid_tok = sign_identity_token(_baseline_claims("interactive_user"), kid="kid-synthetic-active", secret=secret)
    with pytest.raises(IdentityResolutionError) as exc_store:
        resolver.resolve(valid_tok, now=BASE_TIME)
    observed_401_envelopes.append(
        _assert_non_leaking_denial(
            exc_store.value,
            expected_code="UAD_AUTH_UNAUTHENTICATED",
            expected_status=401,
            expected_audit_reason="identity_lookup_failed",
            forbidden_fragments=forbidden_secrets,
        )["error"]
    )
    store.fail_lookup = False

    for err_body in observed_401_envelopes:
        assert err_body == CANONICAL_401_ERROR

    # Verify 403 envelopes never leak scopes, tenant IDs, device IDs, or principal types.
    user_p = resolver.resolve(valid_tok, now=BASE_TIME)
    coll_tok = sign_identity_token(_baseline_claims("collector_service"), kid="kid-synthetic-active", secret=secret)
    coll_p = resolver.resolve(coll_tok, now=BASE_TIME)

    forbidden_checks = [
        lambda: authorize_principal(user_p, allowed_principal_types={PrincipalType.COLLECTOR_SERVICE}),
        lambda: authorize_principal(coll_p, allowed_principal_types={PrincipalType.INTERACTIVE_USER}),
        lambda: authorize_principal(user_p, required_device_id=NAMES["device_a"]),
        lambda: authorize_principal(coll_p, required_device_id=NAMES["device_b"]),
        lambda: authorize_principal(user_p, required_scopes={"privacy:delete"}),
    ]
    for fn in forbidden_checks:
        with pytest.raises(IdentityResolutionError) as exc_403:
            fn()
        env = _assert_non_leaking_denial(
            exc_403.value,
            expected_code="UAD_AUTH_FORBIDDEN",
            expected_status=403,
            expected_audit_reason=exc_403.value.audit_reason,
            forbidden_fragments=(*forbidden_secrets, "privacy:delete", "interactive_user", "collector_service"),
        )
        assert env["error"] == CANONICAL_403_FORBIDDEN_ERROR

    with pytest.raises(IdentityResolutionError) as exc_tenant:
        authorize_principal(user_p, required_tenant_id=NAMES["tenant_b"])
    tenant_env = _assert_non_leaking_denial(
        exc_tenant.value,
        expected_code="UAD_AUTH_TENANT_MISMATCH",
        expected_status=403,
        expected_audit_reason="tenant_mismatch",
        forbidden_fragments=forbidden_secrets,
    )
    assert tenant_env["error"] == CANONICAL_403_TENANT_ERROR

    # Every forbidden detail key is rejected at top-level and nested depths.
    for key in sorted(FORBIDDEN_ERROR_DETAIL_KEYS):
        for bad_details in (
            {key: "synthetic-placeholder-value"},
            {"nested": [{"inner": {key.upper(): "synthetic-placeholder-value"}}]},
        ):
            with pytest.raises(ContractValidationError) as exc_leak:
                build_error_envelope(
                    request_id="req-synthetic-leak-guard",
                    code="UAD_AUTH_UNAUTHENTICATED",
                    details=bad_details,
                )
            assert exc_leak.value.code == "UAD_REQ_INVALID_FORMAT"


# --- 4. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP02-T01-ST02"
    assert report["issue"] == 944
    assert report["parent_issue"] == 913
    assert report["sibling_fixture_issue"] == 943
    assert report["contract"] == "uad.e13.auth.identity"
    assert report["contract_version"] == "1.0.0"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["principal_types"] == ["interactive_user", "collector_service"]
    assert report["error_catalog_codes"] == [
        "UAD_AUTH_FORBIDDEN",
        "UAD_AUTH_TENANT_MISMATCH",
        "UAD_AUTH_UNAUTHENTICATED",
    ]
    assert report["exercised"] == {
        "st01_resolution_cases": 36,
        "st01_authorization_cases": 8,
        "st01_mutation_controls": 13,
        "st01_envelope_negative_controls": 5,
        "parent_fixture_principals": 2,
        "keyring_entries": 7,
        "store_records": 4,
    }
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 6
    assert len({item["id"] for item in unexercised}) == len(unexercised)
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_anchor"] in CONTRACT_DOC
