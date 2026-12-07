"""Offline stdlib-only contract tests for UAD-E13-WP02-T01-ST01 (#943).

Exercises every synthetic authentication, bounded key rollover, expiry, mismatch,
fail-closed lookup, principal-separation, and negative-control fixture in
``tests/fixtures/uad/e13/auth/identity/`` against the parent T01 package
(``services/api/auth/identity/``, #913). 100% offline, synthetic data only.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import secrets
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
    ContractValidationError,
    validate_error_envelope,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "auth" / "identity"
CASES_PATH = FIXTURE_DIR / "cases.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-02-auth-identity.md"
RESOLVER_PATH = ROOT / "services" / "api" / "auth" / "identity" / "resolver.py"
MODELS_PATH = ROOT / "services" / "api" / "auth" / "identity" / "models.py"

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
NEGATIVE_CONTROLS = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))

BASE_TIME = datetime.fromisoformat(CASES_DATA["base_time"])
NAMES: dict[str, str] = CASES_DATA["names"]

# Ephemeral runtime-only synthetic signing keys (never stored in fixture files).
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


def _load_mutated_module(path: Path, name: str, mutated_source: str) -> Any:
    """Load an in-memory mutated module via spec_from_file_location."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = "services.api.auth.identity"
    sys.modules[spec.name] = mod
    exec(compile(mutated_source, str(path), "exec"), mod.__dict__)
    return mod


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
        request_id = f"req-synthetic-{case['name']}"
        envelope = err.to_error_envelope(request_id)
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
        envelope = err.to_error_envelope(f"req-synthetic-{case['name']}")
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
    actual, _ = _execute_resolution_case(
        case, resolver_mod=resolver_mod, models_mod=models_mod
    )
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


# --- Fixture layout, synthetic labeling, and hygiene checks ---


def test_fixture_layout_synthetic_labeling_and_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert NEGATIVE_CONTROLS["synthetic"] is True
    assert CASES_DATA["issue"] == 943
    assert NEGATIVE_CONTROLS["issue"] == 943
    assert CASES_DATA["parent_issue"] == 913
    assert NEGATIVE_CONTROLS["parent_issue"] == 913
    assert "synthetic" in CASES_DATA["note"].lower()
    assert "synthetic" in NEGATIVE_CONTROLS["note"].lower()
    assert CASES_DATA["issuer"].endswith(".invalid")
    assert CASES_DATA["audience"].endswith(".invalid")

    for path in (CASES_PATH, NEGATIVE_CONTROLS_PATH, README_PATH):
        raw = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), (path.name, rx.pattern)
        for key_bytes in RUNTIME_SECRETS.values():
            assert key_bytes.hex() not in raw


def test_every_case_and_control_has_unique_name_and_explicit_expectation() -> None:
    case_names = [c["name"] for c in CASES_DATA["cases"]]
    assert len(case_names) == len(set(case_names))
    for case in CASES_DATA["cases"]:
        assert case.get("synthetic") is True, case["name"]
        assert case.get("change"), case["name"]
        expect = case.get("expect")
        assert expect and expect.get("outcome") in ("accepted", "denied"), case["name"]
        if expect["outcome"] == "accepted":
            assert {"principal_type", "tenant_id"} <= set(expect), case["name"]
        else:
            assert {"http_status", "code", "audit_reason"} <= set(expect), case["name"]

    authz_names = [c["name"] for c in CASES_DATA["authorization_cases"]]
    assert len(authz_names) == len(set(authz_names))
    for case in CASES_DATA["authorization_cases"]:
        assert case.get("synthetic") is True, case["name"]
        expect = case.get("expect")
        assert expect and expect.get("outcome") in ("accepted", "denied"), case["name"]

    mut_names = [c["name"] for c in NEGATIVE_CONTROLS["mutation_controls"]]
    assert len(mut_names) == len(set(mut_names))
    env_names = [c["name"] for c in NEGATIVE_CONTROLS["envelope_negative_controls"]]
    assert len(env_names) == len(set(env_names))


def test_required_e13_auth_identity_categories_present() -> None:
    categories = {c["category"] for c in CASES_DATA["cases"]}
    assert {
        "resolution_positive",
        "expiry",
        "mismatch",
        "bounded_key_rollover",
        "failed_lookup",
    } <= categories

    names = {c["name"] for c in CASES_DATA["cases"]}
    required_cases = {
        "interactive-user-accepted",
        "collector-service-accepted",
        "expired-token-beyond-skew",
        "expired-token-within-skew",
        "issuer-mismatch",
        "audience-mismatch",
        "mixed-claims-interactive-with-device",
        "mixed-claims-collector-with-session",
        "rollover-key-accepted-within-grace",
        "rollover-key-accepted-at-grace-boundary",
        "rollover-key-rejected-past-grace",
        "rollover-key-clamped-by-max-grace-cap",
        "store-lookup-failure-fails-closed",
        "store-credential-not-found",
        "store-collector-revoked",
        "store-session-revoked",
    }
    assert required_cases <= names, sorted(required_cases - names)


# --- Execute every resolution and authorization fixture against parent T01 ---


@pytest.mark.parametrize("case", CASES_DATA["cases"], ids=lambda c: c["name"])
def test_resolution_fixture_case_against_t01_resolver(case: dict[str, Any]) -> None:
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
def test_authorization_fixture_case_against_t01_authorize(case: dict[str, Any]) -> None:
    assert _find_authz_mismatches(case) == {}


def test_denied_responses_never_leak_internal_details_or_secrets() -> None:
    unauthenticated_envelopes: set[str] = set()
    forbidden_fragments = [
        *NAMES.values(),
        *RUNTIME_SECRETS.keys(),
        "Simulated identity store lookup failure",
        "secret",
        "token_expired",
        "audience_mismatch",
        "key_rollover_expired",
        "identity_lookup_failed",
    ]

    for case in CASES_DATA["cases"]:
        actual, token = _execute_resolution_case(case)
        if actual["outcome"] != "denied":
            continue
        envelope = actual["envelope"]
        serialized = json.dumps(envelope, sort_keys=True)
        assert actual["audit_reason"] not in serialized, (case["name"], actual["audit_reason"])
        if token:
            assert token not in serialized, case["name"]
            if "." in token:
                assert token.split(".")[-1] not in serialized, case["name"]
        for fragment in forbidden_fragments:
            assert fragment not in serialized, (case["name"], fragment)
        if actual["http_status"] == 401:
            normalized = json.dumps(dict(envelope, request_id="-"), sort_keys=True)
            unauthenticated_envelopes.add(normalized)

    assert len(unauthenticated_envelopes) == 1
    expected_401 = {
        "code": "UAD_AUTH_UNAUTHENTICATED",
        "category": "authentication",
        "http_status": 401,
        "message": "Authentication credentials are missing or invalid.",
        "retryable": False,
        "details": {},
    }
    assert json.loads(next(iter(unauthenticated_envelopes)))["error"] == expected_401


def test_store_lookup_arbitrary_exception_fails_closed_offline() -> None:
    class BrokenStore:
        def lookup(self, credential_id: str) -> IdentityRecord | None:
            raise TimeoutError(f"backend timeout looking up {credential_id}")

    keyring = {
        entry["kid"]: SigningKeyRecord(
            kid=entry["kid"],
            secret=RUNTIME_SECRETS[entry["kid"]],
            not_before=_at(entry["not_before_offset"]),
            expires_at=_at(entry["expires_at_offset"]),
            rollover_grace_seconds=entry["rollover_grace_seconds"],
        )
        for entry in CASES_DATA["keyring"]
    }
    resolver = PrincipalResolver(
        expected_issuer=CASES_DATA["issuer"],
        expected_audience=CASES_DATA["audience"],
        keyring=keyring,
        identity_store=BrokenStore(),
    )
    baseline_case = next(c for c in CASES_DATA["cases"] if c["name"] == "interactive-user-accepted")
    token = _build_token_for_case(baseline_case)
    with pytest.raises(IdentityResolutionError) as ctx:
        resolver.resolve(token, now=BASE_TIME)
    assert ctx.value.error_code == "UAD_AUTH_UNAUTHENTICATED"
    assert ctx.value.audit_reason == "identity_lookup_failed"
    envelope = ctx.value.to_error_envelope("req-synthetic-broken-store")
    validate_error_envelope(envelope)
    serialized = json.dumps(envelope)
    assert "backend timeout" not in serialized
    assert NAMES["session_a"] not in serialized


# --- Negative controls: check-removal mutations and envelope contract failures ---


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["mutation_controls"],
    ids=lambda c: c["name"],
)
def test_negative_control_mutation_breaks_expected_enforcement(control: dict[str, Any]) -> None:
    target_path = ROOT / control["target_file"]
    source = target_path.read_text(encoding="utf-8")
    snippet = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(snippet) == 1, control["name"]

    mutated_source = source.replace(snippet, replacement)
    mutant_name = f"services.api.auth.identity._mutant_{control['name'].replace('-', '_')}"
    mutant_mod = _load_mutated_module(target_path, mutant_name, mutated_source)

    if target_path == RESOLVER_PATH:
        resolver_mod, models_mod = mutant_mod, None
    elif target_path == MODELS_PATH:
        resolver_mod, models_mod = None, mutant_mod
    else:
        raise AssertionError(f"Unsupported mutation target: {control['target_file']}")

    cases_by_name = {c["name"]: c for c in CASES_DATA["cases"]}
    for case_name in control.get("affected_cases", []):
        mismatches = _find_resolution_mismatches(
            cases_by_name[case_name],
            resolver_mod=resolver_mod,
            models_mod=models_mod,
        )
        assert mismatches != {}, (control["name"], case_name)

    authz_by_name = {c["name"]: c for c in CASES_DATA["authorization_cases"]}
    for case_name in control.get("affected_authz_cases", []):
        mismatches = _find_authz_mismatches(
            authz_by_name[case_name],
            resolver_mod=resolver_mod,
        )
        assert mismatches != {}, (control["name"], case_name)


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["envelope_negative_controls"],
    ids=lambda c: c["name"],
)
def test_negative_control_envelope_contract_rejections(control: dict[str, Any]) -> None:
    with pytest.raises(ContractValidationError) as ctx:
        validate_error_envelope(control["envelope"])
    assert ctx.value.code == control["expect_error_code"]
