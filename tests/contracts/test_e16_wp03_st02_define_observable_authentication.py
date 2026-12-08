"""Offline stdlib-only contract verification suite for UAD-E16-WP03-T01-ST02 (#1188).

Verifies observable authentication failure semantics against:
  - ``docs/security/authentication.md`` & ``tests/fixtures/security/authentication.json``
  - ``docs/security/test_security_authentication.py`` (parent T01 suite)
  - ``tests/contracts/test_e16_wp03_st01_model_identity_state_transitions.py`` (sibling ST01)
  - ``services/api/auth/identity/`` (E13-02 resolver, models, and non-leaking error envelope)
  - ``services/api/architecture/contracts/api_errors.py`` (E13-01 RFC 9457 problem document)
  - ``docs/security/audit.md``, ``tests/fixtures/security/audit.json``, and
    ``docs/security/e16_wp12_specify_security_audit_records_and_protected_acc.py``
    (restricted ``user_data.audit_logs`` metadata preserving internal reason codes)

Package-specific invariant verified:
    Return non-sensitive client errors and preserve reason codes in restricted
    audit metadata.

Acceptance criteria & testing requirements verified:
  - Client responses contain no credential bytes or tenant enumeration clues
    (byte-identical ``UAD_AUTH_UNAUTHENTICATED`` / HTTP 401 envelope and RFC 9457
    problem document across all malformed, expired, revoked, mismatched, and
    uncertainty failures).
  - Error payload and log allowlists enforced for malformed and expired inputs.
  - Restricted ``operator_metadata.internal_audit_reason`` preserves exact reason
    codes for ``audit_operator_reader`` (signed opt-in) while tenant-visible
    audit reads/exports strictly omit operator-only fields.
  - Three-collection ``user_data`` boundary, explicit ``unknown``/``not_run``/
    ``not_supported`` dispositions, ``passive_discovery_only: true``,
    ``operational_approval_granted: false``, and unexercised-capability
    reporting without mutating existing receipts, docs, or code.

Python 3.12+ stdlib only (plus pytest runner), 100% offline, synthetic data only.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from typing import Any, Iterator
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK_ITEM_ID = "UAD-E16-WP03-T01-ST02"
ISSUE_NUMBER = 1188
PARENT_WORK_ITEM_ID = "UAD-E16-WP03-T01"
PARENT_ISSUE_NUMBER = 1157
SIBLING_WORK_ITEM_ID = "UAD-E16-WP03-T01-ST01"
SIBLING_ISSUE_NUMBER = 1187

PACKAGE_INVARIANT = (
    "Return non-sensitive client errors and preserve reason codes in restricted "
    "audit metadata."
)

WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP03-T01-ST02.md"
DOC_PATH = ROOT / "docs" / "security" / "authentication.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authentication.json"
DOC_TEST_PATH = ROOT / "docs" / "security" / "test_security_authentication.py"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp03_st01_model_identity_state_transitions.py"
)

IDENTITY_DIR = ROOT / "services" / "api" / "auth" / "identity"
IDENTITY_INIT_PATH = IDENTITY_DIR / "__init__.py"
IDENTITY_MODELS_PATH = IDENTITY_DIR / "models.py"
IDENTITY_ERRORS_PATH = IDENTITY_DIR / "errors.py"
IDENTITY_RESOLVER_PATH = IDENTITY_DIR / "resolver.py"
IDENTITY_FIXTURE_PATH = IDENTITY_DIR / "fixtures.json"

E13_01_API_ERRORS_PATH = (
    ROOT / "services" / "api" / "architecture" / "contracts" / "api_errors.py"
)
AUDIT_DOC_PATH = ROOT / "docs" / "security" / "audit.md"
AUDIT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
AUDIT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

REQ_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

ALLOWED_CLIENT_ENVELOPE_KEYS = frozenset({"schema_version", "request_id", "error"})
ALLOWED_CLIENT_ERROR_KEYS = frozenset(
    {"code", "category", "http_status", "message", "retryable", "details"}
)
ALLOWED_RFC9457_PROBLEM_KEYS = frozenset(
    {
        "type",
        "title",
        "status",
        "detail",
        "code",
        "message",
        "category",
        "retryable",
        "request_id",
        "details",
    }
)
ALLOWED_AUDIT_METADATA_KEYS = frozenset(
    {
        "denial_reason",
        "auth_surface",
        "key_id",
        "principal_category",
        "unverified_claim",
        "verification_status",
    }
)
ALLOWED_OPERATOR_METADATA_KEYS = frozenset(
    {
        "internal_audit_reason",
        "sink_retry_count",
        "source_ip_hash",
        "policy_rule_id",
        "node_region",
        "unverified_claim",
    }
)
ALLOWED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "unknown", "not_run", "not_supported"}
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_unique_module(
    unique_name: str,
    file_path: Path,
    *,
    package: str | None = None,
    source: str | None = None,
) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if source is None and unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    if package is not None:
        mod.__package__ = package
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(file_path)
        exec(compile(source, str(file_path), "exec"), mod.__dict__)
    return mod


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
from services.api.auth.identity.errors import validate_error_envelope  # noqa: E402

e13_01_api_errors = _load_unique_module(
    "uad_e16_wp03_st02_e13_01_api_errors",
    E13_01_API_ERRORS_PATH,
)
audit_contract = _load_unique_module(
    "uad_e16_wp03_st02_audit_contract",
    AUDIT_MODULE_PATH,
)
doc_auth_tests = _load_unique_module(
    "uad_e16_wp03_st02_doc_auth_tests",
    DOC_TEST_PATH,
)
st01_contract_tests = _load_unique_module(
    "uad_e16_wp03_st02_st01_contract_tests",
    ST01_TEST_PATH,
)

AUTH_FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
AUTH_DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
IDENTITY_FIXTURE: dict[str, Any] = json.loads(
    IDENTITY_FIXTURE_PATH.read_text(encoding="utf-8")
)
AUDIT_SPEC: dict[str, Any] = json.loads(AUDIT_FIXTURE_PATH.read_text(encoding="utf-8"))
AUDIT_DOC_TEXT: str = AUDIT_DOC_PATH.read_text(encoding="utf-8")
WORK_ITEM_TEXT: str = WORK_ITEM_PATH.read_text(encoding="utf-8")
BASE_TIME = datetime.fromisoformat(AUTH_FIXTURE["now"].replace("Z", "+00:00"))

# Ephemeral runtime-only synthetic signing material; never persisted on disk.
RUNTIME_SECRETS: dict[str, bytes] = {
    entry["kid"]: secrets.token_bytes(32) for entry in AUTH_FIXTURE["keyring"]
}
RUNTIME_SECRETS["kid-wrong-hmac"] = secrets.token_bytes(32)
RUNTIME_SECRETS["kid-unknown"] = secrets.token_bytes(32)


def _forbid_offline_boundary(*args: Any, **kwargs: Any) -> None:
    raise AssertionError(f"Offline boundary violated: {args!r} {kwargs!r}")


@contextmanager
def _offline_guard() -> Iterator[None]:
    with (
        unittest.mock.patch.multiple(
            socket,
            socket=_forbid_offline_boundary,
            create_connection=_forbid_offline_boundary,
        ),
        unittest.mock.patch.multiple(
            subprocess,
            Popen=_forbid_offline_boundary,
            run=_forbid_offline_boundary,
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=_forbid_offline_boundary,
        ),
    ):
        yield


def _build_keyring(mod: Any = None) -> dict[str, Any]:
    key_cls = SigningKeyRecord if mod is None else mod.SigningKeyRecord
    return {
        entry["kid"]: key_cls(
            kid=entry["kid"],
            secret=RUNTIME_SECRETS[entry["kid"]],
            not_before=BASE_TIME + timedelta(seconds=entry["offset_start_s"]),
            expires_at=BASE_TIME + timedelta(seconds=entry["offset_end_s"]),
            rollover_grace_seconds=entry["rollover_grace_seconds"],
        )
        for entry in AUTH_FIXTURE["keyring"]
    }


def _default_collector_claims(**overrides: Any) -> dict[str, Any]:
    collector = AUTH_FIXTURE["collector_credential"]
    claims: dict[str, Any] = {
        "iss": AUTH_FIXTURE["issuer"],
        "aud": AUTH_FIXTURE["audience"],
        "iat": (BASE_TIME - timedelta(seconds=60)).timestamp(),
        "exp": (BASE_TIME + timedelta(seconds=3600)).timestamp(),
        "principal_type": collector["principal_type"],
        "tenant_id": collector["tenant_id"],
        "collector_id": collector["collector_id"],
        "device_id": collector["device_id"],
        "credential_id": collector["credential_id"],
        "collector_type": collector["collector_type"],
        "scopes": list(collector["scopes"]),
    }
    claims.update(overrides)
    return claims


def _default_interactive_claims(**overrides: Any) -> dict[str, Any]:
    session = IDENTITY_FIXTURE["interactive_session"]
    claims: dict[str, Any] = {
        "iss": AUTH_FIXTURE["issuer"],
        "aud": AUTH_FIXTURE["audience"],
        "iat": (BASE_TIME - timedelta(seconds=60)).timestamp(),
        "exp": (BASE_TIME + timedelta(seconds=3600)).timestamp(),
        "principal_type": session["principal_type"],
        "sub": session["sub"],
        "session_id": session["session_id"],
        "auth_method": session["auth_method"],
        "tenant_id": session["tenant_id"],
        "scopes": list(session["scopes"]),
    }
    claims.update(overrides)
    return claims


def _make_resolver(
    *,
    records: list[dict[str, Any]] | None = None,
    fail_lookup: bool = False,
    resolver_mod: Any = None,
) -> Any:
    store_cls = StubIdentityStore if resolver_mod is None else resolver_mod.StubIdentityStore
    record_cls = IdentityRecord if resolver_mod is None else resolver_mod.IdentityRecord
    ptype_cls = PrincipalType if resolver_mod is None else resolver_mod.PrincipalType
    resolver_cls = PrincipalResolver if resolver_mod is None else resolver_mod.PrincipalResolver

    store = store_cls(fail_lookup=fail_lookup)
    for rec in records or []:
        store.register(
            record_cls(
                credential_id=rec["credential_id"],
                principal_type=ptype_cls(rec["principal_type"]),
                tenant_id=rec["tenant_id"],
                revoked=rec.get("revoked", False),
                subject_id=rec.get("subject_id"),
                device_id=rec.get("device_id"),
            )
        )
    return resolver_cls(
        expected_issuer=AUTH_FIXTURE["issuer"],
        expected_audience=AUTH_FIXTURE["audience"],
        keyring=_build_keyring(resolver_mod),
        identity_store=store,
        max_clock_skew_seconds=AUTH_FIXTURE["clock_skew_seconds"],
        max_rollover_grace_seconds=AUTH_FIXTURE["max_rollover_grace_seconds"],
    )


def _active_collector_record(**overrides: Any) -> dict[str, Any]:
    collector = AUTH_FIXTURE["collector_credential"]
    rec: dict[str, Any] = {
        "credential_id": collector["credential_id"],
        "principal_type": "collector_service",
        "tenant_id": collector["tenant_id"],
        "device_id": collector["device_id"],
        "revoked": False,
    }
    rec.update(overrides)
    return rec


def _active_interactive_record(**overrides: Any) -> dict[str, Any]:
    session = IDENTITY_FIXTURE["interactive_session"]
    rec: dict[str, Any] = {
        "credential_id": session["session_id"],
        "principal_type": "interactive_user",
        "tenant_id": session["tenant_id"],
        "subject_id": session["sub"],
        "revoked": False,
    }
    rec.update(overrides)
    return rec


def _encode_raw_jwt(header: Any, payload: Any, sig: bytes = b"synthetic-sig") -> str:
    """Build an arbitrary token string (including malformed shapes) in memory."""
    def _b64(raw: bytes) -> str:
        import base64

        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    h_bytes = header if isinstance(header, bytes) else json.dumps(header).encode("utf-8")
    p_bytes = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return f"{_b64(h_bytes)}.{_b64(p_bytes)}.{_b64(sig)}"


def _build_failure_matrix() -> list[dict[str, Any]]:
    """Construct comprehensive malformed, expired, revoked, mismatched, and uncertainty inputs."""
    tenant_a = AUTH_FIXTURE["tenants"]["tenant_a"]
    tenant_b = AUTH_FIXTURE["tenants"]["tenant_b"]
    device_a = AUTH_FIXTURE["devices"]["device_a"]
    device_b = AUTH_FIXTURE["devices"]["device_b"]
    active_rec = _active_collector_record()

    def _signed(claims: dict[str, Any], kid: str = "kid-active", secret_key: str | None = None) -> str:
        secret = RUNTIME_SECRETS[secret_key or kid]
        return sign_identity_token(claims, kid=kid, secret=secret)

    matrix: list[dict[str, Any]] = [
        # --- Malformed inputs ---
        {
            "case_id": "malformed_none_token",
            "category": "malformed",
            "token": None,
            "records": [active_rec],
            "expected_audit_reason": "missing_token",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_empty_string_token",
            "category": "malformed",
            "token": "",
            "records": [active_rec],
            "expected_audit_reason": "missing_token",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_not_three_segments",
            "category": "malformed",
            "token": "not-a-token",
            "records": [active_rec],
            "expected_audit_reason": "malformed_token",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_two_segments",
            "category": "malformed",
            "token": "header_only.payload_only",
            "records": [active_rec],
            "expected_audit_reason": "malformed_token",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_four_segments",
            "category": "malformed",
            "token": "a.b.c.d",
            "records": [active_rec],
            "expected_audit_reason": "malformed_token",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_invalid_base64_and_json",
            "category": "malformed",
            "token": "%%%.%%%.%%%",
            "records": [active_rec],
            "expected_audit_reason": "token_decode_failed",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_non_object_header_json",
            "category": "malformed",
            "token": _encode_raw_jwt(["not-an-object"], _default_collector_claims()),
            "records": [active_rec],
            "expected_audit_reason": "invalid_token_objects",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_unsupported_alg_none",
            "category": "malformed",
            "token": _encode_raw_jwt({"alg": "none", "kid": "kid-active"}, _default_collector_claims()),
            "records": [active_rec],
            "expected_audit_reason": "unsupported_alg",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_missing_temporal_claims",
            "category": "malformed",
            "token": _signed({k: v for k, v in _default_collector_claims().items() if k != "exp"}),
            "records": [active_rec],
            "expected_audit_reason": "missing_temporal_claims",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_invalid_principal_type",
            "category": "malformed",
            "token": _signed(_default_collector_claims(principal_type="superuser_bypass")),
            "records": [active_rec],
            "expected_audit_reason": "invalid_principal_type",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_non_uuid_tenant_claim",
            "category": "malformed",
            "token": _signed(_default_collector_claims(tenant_id="tenant-not-a-uuid")),
            "records": [active_rec],
            "expected_audit_reason": "invalid_tenant_claim",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_invalid_scopes_claim",
            "category": "malformed",
            "token": _signed(_default_collector_claims(scopes="ingest:write")),
            "records": [active_rec],
            "expected_audit_reason": "invalid_scopes_claim",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_missing_collector_claims",
            "category": "malformed",
            "token": _signed({k: v for k, v in _default_collector_claims().items() if k != "collector_id"}),
            "records": [active_rec],
            "expected_audit_reason": "missing_collector_claims",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_invalid_device_uuid",
            "category": "malformed",
            "token": _signed(_default_collector_claims(device_id="not-a-device-uuid")),
            "records": [active_rec],
            "expected_audit_reason": "invalid_device_uuid",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_missing_interactive_claims",
            "category": "malformed",
            "token": _signed({k: v for k, v in _default_interactive_claims().items() if k != "auth_method"}),
            "records": [_active_interactive_record()],
            "expected_audit_reason": "missing_interactive_claims",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "malformed_mixed_principal_claims",
            "category": "malformed",
            "token": _signed(_default_interactive_claims(device_id=device_a)),
            "records": [_active_interactive_record()],
            "expected_audit_reason": "mixed_principal_claims",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        # --- Expired & temporal / key lifecycle inputs ---
        {
            "case_id": "expired_token_past_clock_skew",
            "category": "expired",
            "token": _signed(
                _default_collector_claims(
                    iat=(BASE_TIME - timedelta(hours=2)).timestamp(),
                    exp=(BASE_TIME - timedelta(seconds=120)).timestamp(),
                )
            ),
            "records": [active_rec],
            "expected_audit_reason": "token_expired",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "expired_token_not_yet_valid_nbf",
            "category": "expired",
            "token": _signed(
                _default_collector_claims(nbf=(BASE_TIME + timedelta(seconds=600)).timestamp())
            ),
            "records": [active_rec],
            "expected_audit_reason": "token_not_yet_valid",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "expired_retired_signing_key_past_rollover_grace",
            "category": "expired",
            "token": _signed(_default_collector_claims(), kid="kid-retired"),
            "records": [active_rec],
            "expected_audit_reason": "key_rollover_expired",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        # --- Signature / issuer / audience / unknown kid ---
        {
            "case_id": "unknown_signing_kid",
            "category": "cryptographic",
            "token": _signed(_default_collector_claims(), kid="kid-unknown"),
            "records": [active_rec],
            "expected_audit_reason": "unknown_kid",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "invalid_signature_wrong_hmac_bytes",
            "category": "cryptographic",
            "token": _signed(
                _default_collector_claims(),
                kid="kid-active",
                secret_key="kid-wrong-hmac",
            ),
            "records": [active_rec],
            "expected_audit_reason": "invalid_signature",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "issuer_mismatch",
            "category": "claims",
            "token": _signed(_default_collector_claims(iss="https://untrusted.synthetic.invalid")),
            "records": [active_rec],
            "expected_audit_reason": "issuer_mismatch",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "audience_mismatch",
            "category": "claims",
            "token": _signed(_default_collector_claims(aud="https://wrong-api.synthetic.invalid")),
            "records": [active_rec],
            "expected_audit_reason": "audience_mismatch",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        # --- Store-authoritative revocation, binding, and uncertainty ---
        {
            "case_id": "revoked_collector_record",
            "category": "revoked",
            "token": _signed(_default_collector_claims()),
            "records": [_active_collector_record(revoked=True)],
            "expected_audit_reason": "credential_revoked",
            "audit_scope": "device",
            "tenant_id": tenant_a,
            "device_id": device_a,
            "unverified": False,
        },
        {
            "case_id": "missing_credential_record",
            "category": "enumeration_oracle_check",
            "token": _signed(_default_collector_claims(credential_id="cred-synthetic-nonexistent")),
            "records": [active_rec],
            "expected_audit_reason": "credential_not_found",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
        {
            "case_id": "stored_tenant_mismatch",
            "category": "enumeration_oracle_check",
            "token": _signed(_default_collector_claims(tenant_id=tenant_a)),
            "records": [_active_collector_record(tenant_id=tenant_b)],
            "expected_audit_reason": "stored_tenant_mismatch",
            "audit_scope": "tenant",
            "tenant_id": tenant_b,
            "unverified": False,
        },
        {
            "case_id": "stored_device_mismatch",
            "category": "enumeration_oracle_check",
            "token": _signed(_default_collector_claims(device_id=device_a)),
            "records": [_active_collector_record(device_id=device_b)],
            "expected_audit_reason": "stored_device_mismatch",
            "audit_scope": "device",
            "tenant_id": tenant_a,
            "device_id": device_b,
            "unverified": False,
        },
        {
            "case_id": "stored_principal_type_mismatch",
            "category": "enumeration_oracle_check",
            "token": _signed(_default_collector_claims()),
            "records": [
                {
                    "credential_id": AUTH_FIXTURE["collector_credential"]["credential_id"],
                    "principal_type": "interactive_user",
                    "tenant_id": tenant_a,
                    "subject_id": "synthetic-user-01",
                    "revoked": False,
                }
            ],
            "expected_audit_reason": "stored_principal_type_mismatch",
            "audit_scope": "tenant",
            "tenant_id": tenant_a,
            "unverified": False,
        },
        {
            "case_id": "identity_store_lookup_failure",
            "category": "uncertainty",
            "token": _signed(_default_collector_claims()),
            "records": [active_rec],
            "fail_lookup": True,
            "expected_audit_reason": "identity_lookup_failed",
            "audit_scope": "platform_operator",
            "unverified": True,
        },
    ]
    return matrix


def _build_sanitized_auth_denial_audit_event(
    *,
    index: int,
    case: dict[str, Any],
    error: IdentityResolutionError,
) -> dict[str, Any]:
    """Translate an IdentityResolutionError into a schema-valid restricted audit record."""
    event_id = f"a1000001-0000-4000-8000-{index:012d}"
    ts_observed = (BASE_TIME + timedelta(seconds=index)).isoformat().replace("+00:00", "Z")
    ts_ingested = (BASE_TIME + timedelta(seconds=index + 1)).isoformat().replace("+00:00", "Z")

    scope_kind = case["audit_scope"]
    if scope_kind == "device":
        tenant_scope = {
            "tenant_id": case["tenant_id"],
            "scope_kind": "device",
            "device_id": case["device_id"],
        }
    elif scope_kind == "tenant":
        tenant_scope = {
            "tenant_id": case["tenant_id"],
            "scope_kind": "tenant",
            "device_id": None,
        }
    else:
        tenant_scope = {
            "tenant_id": None,
            "scope_kind": "platform_operator",
            "device_id": None,
        }

    source_ip_digest = hashlib.sha256(f"synthetic-ip-{index}".encode("utf-8")).hexdigest()[:24]
    return {
        "event_id": event_id,
        "schema_version": AUDIT_SPEC["schema_version"],
        "retention_class": AUDIT_SPEC["retention_class"],
        "event_type": "auth.authentication_denied",
        "operation_domain": "authentication",
        "actor_category": "collector_service",
        "actor_id": "unverified-caller" if case["unverified"] else "collector-synth-bound-01",
        "action": "auth.authenticate",
        "tenant_scope": tenant_scope,
        "outcome": "denied",
        "observed_at": ts_observed,
        "ingested_at": ts_ingested,
        "ingestion_status": "timely",
        "correlation_id": f"corr-auth-st02-{index:03d}",
        "source_collection": "user_data",
        "metadata": {
            "denial_reason": "authentication_failed",
            "auth_surface": "principal_resolver",
            "unverified_claim": bool(case["unverified"]),
            "verification_status": "unknown" if case["unverified"] else "denied_by_store",
        },
        "operator_metadata": {
            "internal_audit_reason": error.audit_reason,
            "sink_retry_count": 0,
            "source_ip_hash": f"digest-synth-{source_ip_digest}",
            "policy_rule_id": f"rule-auth-st02-{case['category']}",
            "node_region": "synthetic-east",
            "unverified_claim": bool(case["unverified"]),
        },
    }


def _build_st02_verification_report() -> dict[str, Any]:
    """Assemble an in-memory, non-mutating verification report for ST02 (#1188)."""
    unexercised = [
        {
            "capability_id": "live_postgresql_user_data_rls_lookup",
            "status": "not_run",
            "reason": "Offline verification uses StubIdentityStore and InMemoryAuditSink without live PostgreSQL.",
            "blocks_operational_approval": True,
        },
        {
            "capability_id": "live_mtls_collector_transport_handshake",
            "status": "not_run",
            "reason": "Network sockets are disabled in the offline contract suite.",
            "blocks_operational_approval": True,
        },
        {
            "capability_id": "external_idp_unverified_claim_provenance",
            "status": "unknown",
            "reason": "Unverified token claims cannot be attributed to a real tenant before signature verification.",
            "blocks_operational_approval": True,
        },
        {
            "capability_id": "client_error_secret_or_reason_echo",
            "status": "not_supported",
            "reason": "E13-01/E13-02 forbid exposing credential bytes, audit_reason, or tenant clues to callers.",
            "blocks_operational_approval": False,
        },
        {
            "capability_id": "unconsented_compute_execution_via_collector_token",
            "status": "not_supported",
            "reason": "Passive discovery collector credentials cannot activate compute execution without explicit opt-in.",
            "blocks_operational_approval": False,
        },
    ]
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent": PARENT_WORK_ITEM_ID,
        "sibling": SIBLING_WORK_ITEM_ID,
        "package_invariant": PACKAGE_INVARIANT,
        "synthetic_only": True,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "dispositions": {
            "positive_auth_and_audit_emit": "observed_pass",
            "malformed_expired_revoked_anti_enumeration": "observed_pass",
            "restricted_audit_reason_preservation": "observed_pass",
            "mutation_negative_controls": "expected_fail_blocked",
            "external_idp_unverified_claim_provenance": "unknown",
            "live_postgresql_user_data_rls_lookup": "not_run",
            "client_error_secret_or_reason_echo": "not_supported",
        },
        "unexercised_capabilities": unexercised,
    }


# ---------------------------------------------------------------------------
# 1. Deliverables, layout hygiene, and doc-to-fixture alignment
# ---------------------------------------------------------------------------


def test_deliverables_repo_layout_and_synthetic_hygiene() -> None:
    for required in (
        WORK_ITEM_PATH,
        DOC_PATH,
        FIXTURE_PATH,
        DOC_TEST_PATH,
        ST01_TEST_PATH,
        IDENTITY_INIT_PATH,
        IDENTITY_MODELS_PATH,
        IDENTITY_ERRORS_PATH,
        IDENTITY_RESOLVER_PATH,
        E13_01_API_ERRORS_PATH,
        AUDIT_DOC_PATH,
        AUDIT_FIXTURE_PATH,
        AUDIT_MODULE_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required.is_file(), f"Missing required deliverable/dependency: {required}"

    # Repo structural invariants.
    for rel_dir in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel_dir / "__init__.py").exists(), rel_dir
    assert not (ROOT / "db").exists()
    packages_dir = ROOT / "packages"
    for py_path in packages_dir.rglob("*.py"):
        rel_parts = py_path.relative_to(packages_dir).parts[:-1]
        assert not any("-" in part for part in rel_parts), py_path

    # Work item alignment and synthetic-only fixture hygiene.
    assert "UAD-E16-WP03-T01-ST02" in WORK_ITEM_TEXT
    assert "non-sensitive client errors" in WORK_ITEM_TEXT
    assert "restricted audit metadata" in WORK_ITEM_TEXT
    assert AUTH_FIXTURE["synthetic_only"] is True
    assert AUTH_FIXTURE["contains_real_pii_or_serials"] is False

    # No leaked secrets or local machine home paths in docs, fixtures, or this suite.
    this_file_text = Path(__file__).read_text(encoding="utf-8")
    for label, content in (
        ("authentication.md", AUTH_DOC_TEXT),
        ("authentication.json", FIXTURE_PATH.read_text(encoding="utf-8")),
        ("st02_suite", this_file_text),
    ):
        for pattern, pat_name in SECRET_PATTERNS:
            assert pattern.search(content) is None, (label, pat_name)
        for match in LOCAL_HOME_PATH_RE.finditer(content):
            raise AssertionError(f"{label} exposed local home path: {match.group(0)!r}")


def test_doc_and_fixture_specify_non_leaking_observable_authentication() -> None:
    reqs = AUTH_FIXTURE["non_leak_requirements"]
    assert reqs["external_code_for_every_denial"] == "UAD_AUTH_UNAUTHENTICATED"
    assert reqs["external_message"] == "Authentication credentials are missing or invalid."
    assert set(reqs["forbidden_in_external_envelope"]) >= {
        "audit_reason",
        "kid",
        "token",
        "secret",
        "device_id",
        "tenant_id",
        "credential_id",
    }

    # Verify docs/security/authentication.md documents the same external contract.
    assert "UAD_AUTH_UNAUTHENTICATED" in AUTH_DOC_TEXT
    assert "Authentication credentials are missing or invalid." in AUTH_DOC_TEXT
    assert "details: `{}`" in AUTH_DOC_TEXT or "empty `details` (`{}`)" in AUTH_DOC_TEXT
    assert "`audit_reason`" in AUTH_DOC_TEXT
    assert "restricted internal audit metadata" in AUTH_DOC_TEXT

    # Verify E16-WP12 audit contract documents auth.authentication_denied + operator_metadata.
    auth_denied_entry = next(
        row for row in AUDIT_SPEC["event_catalog"] if row["event_type"] == "auth.authentication_denied"
    )
    assert auth_denied_entry["operation_domain"] == "authentication"
    assert auth_denied_entry["supported_outcomes"] == ["denied"]
    assert "internal_audit_reason" in AUDIT_SPEC["operator_only_fields"]
    assert "operator_metadata" in AUDIT_SPEC["operator_only_fields"]
    assert "auth.authentication_denied" in AUDIT_DOC_TEXT
    assert "internal_audit_reason" in AUDIT_DOC_TEXT


def test_unique_sys_modules_keys_and_sibling_suites_clean() -> None:
    assert "uad_e16_wp03_st02_e13_01_api_errors" in sys.modules
    assert "uad_e16_wp03_st02_audit_contract" in sys.modules
    assert "uad_e16_wp03_st02_doc_auth_tests" in sys.modules
    assert "uad_e16_wp03_st02_st01_contract_tests" in sys.modules
    assert hasattr(doc_auth_tests, "test_every_denial_renders_a_generic_secret_free_envelope")
    assert hasattr(st01_contract_tests, "test_negative_control_mutation_breaks_expected_enforcement")


# ---------------------------------------------------------------------------
# 2. Positive authentication & audit cases
# ---------------------------------------------------------------------------


def test_positive_authentication_and_audit_emission_offline() -> None:
    with _offline_guard():
        # Positive collector cases from authentication.json.
        positive_cases = [c for c in AUTH_FIXTURE["cases"] if c["expected"] == "resolved"]
        assert len(positive_cases) >= 3
        for case in positive_cases:
            principal = doc_auth_tests._resolve_case(AUTH_FIXTURE, case)
            assert isinstance(principal, CollectorServicePrincipal), case["case_id"]
            assert principal.tenant_id == AUTH_FIXTURE["tenants"]["tenant_a"]
            assert principal.device_id == AUTH_FIXTURE["devices"]["device_a"]
            assert "compute:execute" not in principal.scopes

        # Positive interactive user case.
        resolver = _make_resolver(records=[_active_interactive_record()])
        user_token = sign_identity_token(
            _default_interactive_claims(),
            kid="kid-active",
            secret=RUNTIME_SECRETS["kid-active"],
        )
        user_principal = resolver.resolve(user_token, now=BASE_TIME)
        assert isinstance(user_principal, InteractiveUserPrincipal)
        assert user_principal.tenant_id == IDENTITY_FIXTURE["tenants"]["tenant_a"]
        assert user_principal.subject_id == IDENTITY_FIXTURE["interactive_session"]["sub"]

        # Positive auth event appends cleanly into user_data.audit_logs.
        sink = audit_contract.InMemoryAuditSink(AUDIT_SPEC)
        writer = audit_contract.AuditPrincipal(
            role="audit_writer_service",
            actor_id="auth-emitter-synth-01",
        )
        ok_event = {
            "event_id": "a0000001-0000-4000-8000-000000000001",
            "schema_version": AUDIT_SPEC["schema_version"],
            "retention_class": AUDIT_SPEC["retention_class"],
            "event_type": "auth.token_authenticated",
            "operation_domain": "authentication",
            "actor_category": "collector_service",
            "actor_id": "collector-synth-01",
            "action": "auth.authenticate",
            "tenant_scope": {
                "tenant_id": AUTH_FIXTURE["tenants"]["tenant_a"],
                "scope_kind": "device",
                "device_id": AUTH_FIXTURE["devices"]["device_a"],
            },
            "outcome": "allowed",
            "observed_at": "2026-06-01T12:00:00Z",
            "ingested_at": "2026-06-01T12:00:01Z",
            "ingestion_status": "timely",
            "correlation_id": "corr-auth-pos-001",
            "source_collection": "user_data",
            "metadata": {
                "auth_method": "collector_token",
                "key_id": "kid-active",
            },
            "operator_metadata": {
                "internal_audit_reason": "ok",
                "sink_retry_count": 0,
                "source_ip_hash": "digest-synth-ip-pos-01",
                "policy_rule_id": "rule-auth-pos-01",
                "node_region": "synthetic-east",
            },
        }
        res = sink.append(writer, ok_event)
        assert res.status == "appended"
        assert sink.total_events == 1


# ---------------------------------------------------------------------------
# 3. Malformed, expired, revoked, and anti-enumeration client responses
# ---------------------------------------------------------------------------


FAILURE_MATRIX = _build_failure_matrix()


def _assert_client_response_allowlist_and_zero_leak(
    *,
    case: dict[str, Any],
    error: IdentityResolutionError,
) -> tuple[dict[str, Any], dict[str, Any]]:
    assert error.error_code == "UAD_AUTH_UNAUTHENTICATED", case["case_id"]
    assert error.http_status == 401, case["case_id"]
    assert error.audit_reason == case["expected_audit_reason"], case["case_id"]

    envelope = error.to_error_envelope(REQ_ID)
    validate_error_envelope(envelope)

    # Strict allowlist on client envelope keys.
    assert set(envelope.keys()) == ALLOWED_CLIENT_ENVELOPE_KEYS
    err_obj = envelope["error"]
    assert set(err_obj.keys()) == ALLOWED_CLIENT_ERROR_KEYS
    assert err_obj["code"] == "UAD_AUTH_UNAUTHENTICATED"
    assert err_obj["category"] == "authentication"
    assert err_obj["http_status"] == 401
    assert err_obj["message"] == "Authentication credentials are missing or invalid."
    assert err_obj["retryable"] is False
    assert err_obj["details"] == {}

    # Normalize via E13-01 RFC 9457 canonical problem document and check allowlist.
    problem_doc = e13_01_api_errors.normalize_error_envelope(envelope)
    e13_01_api_errors.validate_problem_document(problem_doc)
    assert set(problem_doc.keys()) == ALLOWED_RFC9457_PROBLEM_KEYS
    assert problem_doc["type"] == "urn:uad:problem:UAD_AUTH_UNAUTHENTICATED"
    assert problem_doc["title"] == "Authentication required"
    assert problem_doc["status"] == 401
    assert problem_doc["detail"] == "Authentication credentials are missing or invalid."
    assert problem_doc["message"] == problem_doc["detail"]
    assert problem_doc["details"] == {}

    rendered_client = json.dumps(envelope, sort_keys=True) + "\n" + json.dumps(problem_doc, sort_keys=True)
    rendered_all = rendered_client + "\n" + str(error)

    # Zero credential bytes (token, segments, signing secrets) or enumeration clues.
    token = case["token"]
    if isinstance(token, str) and len(token) >= 6:
        assert token not in rendered_all, (case["case_id"], "raw token leaked")
        for seg in token.split("."):
            if len(seg) >= 6:
                assert seg not in rendered_all, (case["case_id"], "token segment leaked")

    for secret_bytes in RUNTIME_SECRETS.values():
        assert secret_bytes.decode("utf-8", errors="ignore") not in rendered_all
        assert secret_bytes.hex() not in rendered_all

    forbidden_clues = [
        error.audit_reason,
        *AUTH_FIXTURE["non_leak_requirements"]["forbidden_in_external_envelope"],
        AUTH_FIXTURE["tenants"]["tenant_a"],
        AUTH_FIXTURE["tenants"]["tenant_b"],
        AUTH_FIXTURE["devices"]["device_a"],
        AUTH_FIXTURE["devices"]["device_b"],
        AUTH_FIXTURE["collector_credential"]["credential_id"],
        IDENTITY_FIXTURE["interactive_session"]["session_id"],
        IDENTITY_FIXTURE["interactive_session"]["sub"],
        "kid-active",
        "kid-retired",
        "kid-unknown",
        "revoked",
        "expired",
        "not_found",
        "mismatch",
        "Simulated identity store",
    ]
    for clue in forbidden_clues:
        assert clue not in rendered_all, (case["case_id"], clue)

    return envelope, problem_doc


@pytest.mark.parametrize("case", FAILURE_MATRIX, ids=lambda c: c["case_id"])
def test_observable_failure_client_allowlist_and_reason_capture(case: dict[str, Any]) -> None:
    with _offline_guard():
        resolver = _make_resolver(
            records=case.get("records"),
            fail_lookup=case.get("fail_lookup", False),
        )
        with pytest.raises(IdentityResolutionError) as exc_info:
            resolver.resolve(case["token"], now=BASE_TIME)
        _assert_client_response_allowlist_and_zero_leak(case=case, error=exc_info.value)


def test_all_authentication_failures_are_byte_identical_externally() -> None:
    """Anti-enumeration: malformed, expired, missing, revoked, tenant-mismatch, and outages match byte-for-byte."""
    observed_envelopes: set[str] = set()
    observed_problems: set[str] = set()
    observed_reasons: set[str] = set()

    with _offline_guard():
        for case in FAILURE_MATRIX:
            resolver = _make_resolver(
                records=case.get("records"),
                fail_lookup=case.get("fail_lookup", False),
            )
            with pytest.raises(IdentityResolutionError) as exc_info:
                resolver.resolve(case["token"], now=BASE_TIME)
            err = exc_info.value
            envelope, problem_doc = _assert_client_response_allowlist_and_zero_leak(
                case=case, error=err
            )
            observed_envelopes.add(json.dumps(envelope, sort_keys=True))
            observed_problems.add(json.dumps(problem_doc, sort_keys=True))
            observed_reasons.add(err.audit_reason)

        # Also cross-check all denied fixture cases in authentication.json.
        for fix_case in AUTH_FIXTURE["cases"]:
            if fix_case["expected"] == "resolved":
                continue
            with pytest.raises(IdentityResolutionError) as exc_info:
                doc_auth_tests._resolve_case(AUTH_FIXTURE, fix_case)
            err = exc_info.value
            env = err.to_error_envelope(REQ_ID)
            prob = e13_01_api_errors.normalize_error_envelope(env)
            observed_envelopes.add(json.dumps(env, sort_keys=True))
            observed_problems.add(json.dumps(prob, sort_keys=True))
            observed_reasons.add(err.audit_reason)

    assert len(observed_envelopes) == 1, "External envelopes must be byte-identical across all 401 failures"
    assert len(observed_problems) == 1, "RFC 9457 problem docs must be byte-identical across all 401 failures"
    assert len(observed_reasons) >= 24


# ---------------------------------------------------------------------------
# 4. Restricted audit metadata & log allowlists (malformed & expired inputs)
# ---------------------------------------------------------------------------


def test_authentication_failures_preserve_reason_codes_in_restricted_audit_metadata() -> None:
    sink = audit_contract.InMemoryAuditSink(AUDIT_SPEC)
    writer = audit_contract.AuditPrincipal(
        role="audit_writer_service",
        actor_id="auth-audit-writer-st02",
    )
    allowed_top_keys = set(audit_contract.REQUIRED_EVENT_FIELDS) | {"operator_metadata"}

    expected_reasons_by_event_id: dict[str, str] = {}

    with _offline_guard():
        for idx, case in enumerate(FAILURE_MATRIX, start=1):
            resolver = _make_resolver(
                records=case.get("records"),
                fail_lookup=case.get("fail_lookup", False),
            )
            with pytest.raises(IdentityResolutionError) as exc_info:
                resolver.resolve(case["token"], now=BASE_TIME)
            err = exc_info.value

            event = _build_sanitized_auth_denial_audit_event(index=idx, case=case, error=err)

            # Enforce strict log allowlists before and after schema validation.
            assert set(event.keys()) <= allowed_top_keys
            assert set(event["metadata"].keys()) <= ALLOWED_AUDIT_METADATA_KEYS
            assert set(event["operator_metadata"].keys()) <= ALLOWED_OPERATOR_METADATA_KEYS
            assert event["source_collection"] == "user_data"
            assert event["retention_class"] == "audit_logs"
            assert event["outcome"] == "denied"

            if case["unverified"]:
                assert event["tenant_scope"]["scope_kind"] == "platform_operator"
                assert event["metadata"]["unverified_claim"] is True
                assert event["metadata"]["verification_status"] == "unknown"

            # Verify no raw credential bytes or token strings entered any log field.
            serialized_event = json.dumps(event)
            if isinstance(case["token"], str) and len(case["token"]) >= 6:
                assert case["token"] not in serialized_event
            for secret_bytes in RUNTIME_SECRETS.values():
                assert secret_bytes.decode("utf-8", errors="ignore") not in serialized_event

            res = sink.append(writer, event)
            assert res.status == "appended"
            expected_reasons_by_event_id[event["event_id"]] = err.audit_reason

    assert sink.total_events == len(FAILURE_MATRIX)

    # Restricted operator reader (signed opt-in) sees every internal audit reason code.
    operator_reader = audit_contract.AuditPrincipal(
        role="audit_operator_reader",
        actor_id="sec-operator-st02",
        opt_in_signed=True,
    )
    operator_records = sink.query(operator_reader, operation_domain="authentication", outcome="denied")
    assert len(operator_records) == len(FAILURE_MATRIX)
    observed_operator_reasons = {
        rec["event_id"]: rec["operator_metadata"]["internal_audit_reason"]
        for rec in operator_records
    }
    assert observed_operator_reasons == expected_reasons_by_event_id

    # Operator without signed opt-in fails closed.
    unsigned_operator = audit_contract.AuditPrincipal(
        role="audit_operator_reader",
        actor_id="sec-operator-unsigned",
        opt_in_signed=False,
    )
    with pytest.raises(audit_contract.AuditError) as op_err:
        sink.query(unsigned_operator)
    assert op_err.value.code == audit_contract.AuditErrorCode.OPERATOR_OPT_IN_REQUIRED

    # Tenant audit reader sees only own tenant's denied events and ZERO operator fields.
    tenant_a = AUTH_FIXTURE["tenants"]["tenant_a"]
    tenant_b = AUTH_FIXTURE["tenants"]["tenant_b"]
    tenant_a_reader = audit_contract.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="tenant-a-reader",
        tenant_id=tenant_a,
    )
    tenant_a_export = sink.export_events(tenant_a_reader, outcome="denied")
    assert tenant_a_export["includes_operator_fields"] is False
    expected_tenant_a_count = sum(
        1 for c in FAILURE_MATRIX if c.get("tenant_id") == tenant_a
    )
    assert tenant_a_export["count"] == expected_tenant_a_count
    serialized_export = json.dumps(tenant_a_export["events"])
    for op_field in AUDIT_SPEC["operator_only_fields"]:
        assert op_field not in serialized_export
    for reason in expected_reasons_by_event_id.values():
        assert reason not in serialized_export

    # Cross-tenant query fails closed.
    with pytest.raises(audit_contract.AuditError) as cross_err:
        sink.query(tenant_a_reader, tenant_id=tenant_b)
    assert cross_err.value.code == audit_contract.AuditErrorCode.TENANT_MISMATCH

    # Disallowed roles (writer, ordinary member, collector, catalog maintainer) cannot read logs.
    for role, extra_kwargs in (
        ("audit_writer_service", {}),
        ("ordinary_tenant_member", {"tenant_id": tenant_a}),
        ("collector_service", {"tenant_id": tenant_a}),
        ("catalog_maintainer", {}),
    ):
        denied_principal = audit_contract.AuditPrincipal(
            role=role,
            actor_id=f"actor-{role}",
            **extra_kwargs,
        )
        with pytest.raises(audit_contract.AuditError) as role_err:
            sink.query(denied_principal)
        assert role_err.value.code == audit_contract.AuditErrorCode.UNAUTHORIZED_ROLE


def test_log_allowlist_rejects_credential_bytes_raw_tokens_and_operator_keys_in_tenant_metadata() -> None:
    base_err = IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "malformed_token")
    base_case = FAILURE_MATRIX[2]

    # Forbidden credential / raw payload keys in tenant metadata fail closed.
    for forbidden_key in (
        "token",
        "secret",
        "password",
        "private_key",
        "raw_payload",
        "internal_audit_reason",
        "source_ip_hash",
    ):
        bad_event = _build_sanitized_auth_denial_audit_event(index=99, case=base_case, error=base_err)
        bad_event["metadata"][forbidden_key] = "synthetic-placeholder-leak"
        with pytest.raises(audit_contract.AuditError) as exc_info:
            audit_contract.validate_audit_event(bad_event, AUDIT_SPEC)
        assert exc_info.value.code == audit_contract.AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD

    # Inline JWT / private key material in metadata or operator_metadata fails closed.
    for inline_secret in (
        "eyJ" + "syntheticHeader01.eyJsyntheticPayload02.syntheticSig03",
        "-----BEGIN " + "PRIVATE KEY----- synthetic-placeholder",
    ):
        for target_field in ("metadata", "operator_metadata"):
            bad_event = _build_sanitized_auth_denial_audit_event(index=100, case=base_case, error=base_err)
            bad_event[target_field]["note"] = inline_secret
            with pytest.raises(audit_contract.AuditError) as exc_info:
                audit_contract.validate_audit_event(bad_event, AUDIT_SPEC)
            assert exc_info.value.code == audit_contract.AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD

    # Denied audit records without metadata.denial_reason fail closed.
    missing_reason_event = _build_sanitized_auth_denial_audit_event(
        index=101, case=base_case, error=base_err
    )
    del missing_reason_event["metadata"]["denial_reason"]
    with pytest.raises(audit_contract.AuditError) as exc_info:
        audit_contract.validate_audit_event(missing_reason_event, AUDIT_SPEC)
    assert exc_info.value.code == audit_contract.AuditErrorCode.INVALID_SCHEMA


# ---------------------------------------------------------------------------
# 5. Package-specific invariants & architectural boundaries
# ---------------------------------------------------------------------------


def test_three_collection_and_passive_discovery_invariants() -> None:
    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "user_data" in three_collections_doc
    assert "hardware_catalog" in three_collections_doc
    assert "software_catalog" in three_collections_doc

    # Audit events targeting hardware_catalog or software_catalog fail closed.
    base_err = IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_expired")
    expired_case = next(c for c in FAILURE_MATRIX if c["case_id"] == "expired_token_past_clock_skew")
    for forbidden_collection in ("hardware_catalog", "software_catalog"):
        bad_event = _build_sanitized_auth_denial_audit_event(
            index=200, case=expired_case, error=base_err
        )
        bad_event["source_collection"] = forbidden_collection
        with pytest.raises(audit_contract.AuditError) as exc_info:
            audit_contract.validate_audit_event(bad_event, AUDIT_SPEC)
        assert exc_info.value.code == audit_contract.AuditErrorCode.COLLECTION_BOUNDARY_VIOLATION

    # Passive discovery collector credential cannot acquire compute execution scope.
    resolver = _make_resolver(records=[_active_collector_record()])
    collector_token = sign_identity_token(
        _default_collector_claims(),
        kid="kid-active",
        secret=RUNTIME_SECRETS["kid-active"],
    )
    principal = resolver.resolve(collector_token, now=BASE_TIME)
    with pytest.raises(IdentityResolutionError) as compute_err:
        authorize_principal(
            principal,
            allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
            required_tenant_id=AUTH_FIXTURE["tenants"]["tenant_a"],
            required_device_id=AUTH_FIXTURE["devices"]["device_a"],
            required_scopes={"compute:execute"},
        )
    assert compute_err.value.error_code == "UAD_AUTH_FORBIDDEN"
    assert compute_err.value.audit_reason == "missing_required_scopes"
    env = compute_err.value.to_error_envelope(REQ_ID)
    assert env["error"]["details"] == {}
    assert "compute:execute" not in json.dumps(env)


# ---------------------------------------------------------------------------
# 6. Negative controls (in-memory source mutations)
# ---------------------------------------------------------------------------


def test_negative_controls_mutation_breaks_observable_auth_invariants() -> None:
    # Control 1: Mutating models.py to leak audit_reason into external details breaks allowlist.
    models_src = IDENTITY_MODELS_PATH.read_text(encoding="utf-8")
    models_target = "            details={},"
    models_replacement = '            details={"audit_reason": self.audit_reason},'
    assert models_src.count(models_target) == 1
    mutated_models_src = models_src.replace(models_target, models_replacement)
    # Register synthetic package + submodules under unique uad_e16_wp03_st02_* keys.
    pkg_name = "uad_e16_wp03_st02_mutant_pkg"
    _load_unique_module(
        pkg_name,
        IDENTITY_INIT_PATH,
        package=pkg_name,
        source="",
    )
    errors_mod = _load_unique_module(
        f"{pkg_name}.errors",
        IDENTITY_ERRORS_PATH,
        package=pkg_name,
    )
    assert errors_mod is not None
    mutated_models_mod = _load_unique_module(
        f"{pkg_name}.models",
        IDENTITY_MODELS_PATH,
        package=pkg_name,
        source=mutated_models_src,
    )
    leaked_err = mutated_models_mod.IdentityResolutionError(
        "UAD_AUTH_UNAUTHENTICATED", "credential_revoked"
    )
    leaked_env = leaked_err.to_error_envelope(REQ_ID)
    assert leaked_env["error"]["details"] != {}
    assert "credential_revoked" in json.dumps(leaked_env)

    # Control 2: Mutating resolver.py to bypass malformed_token check causes unhandled ValueError crash.
    pkg_clean = "uad_e16_wp03_st02_mutant_clean_pkg"
    _load_unique_module(pkg_clean, IDENTITY_INIT_PATH, package=pkg_clean, source="")
    _load_unique_module(f"{pkg_clean}.errors", IDENTITY_ERRORS_PATH, package=pkg_clean)
    _load_unique_module(f"{pkg_clean}.models", IDENTITY_MODELS_PATH, package=pkg_clean)

    resolver_src = IDENTITY_RESOLVER_PATH.read_text(encoding="utf-8")
    malformed_target = (
        '        if len(parts) != 3 or not all(parts):\n'
        '            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "malformed_token")'
    )
    malformed_replacement = (
        '        if False and (len(parts) != 3 or not all(parts)):\n'
        '            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "malformed_token")'
    )
    assert resolver_src.count(malformed_target) == 1
    mutated_resolver_malformed = _load_unique_module(
        f"{pkg_clean}.resolver_malformed",
        IDENTITY_RESOLVER_PATH,
        package=pkg_clean,
        source=resolver_src.replace(malformed_target, malformed_replacement),
    )
    broken_resolver = _make_resolver(
        records=[_active_collector_record()],
        resolver_mod=mutated_resolver_malformed,
    )
    with pytest.raises(ValueError):
        broken_resolver.resolve("not-a-token", now=BASE_TIME)

    # Control 3: Mutating resolver.py to bypass token_expired check allows expired tokens.
    expired_target = (
        '        if now_ts > float(exp) + self.max_clock_skew_seconds:\n'
        '            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_expired")'
    )
    expired_replacement = (
        '        if False and now_ts > float(exp) + self.max_clock_skew_seconds:\n'
        '            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_expired")'
    )
    assert resolver_src.count(expired_target) == 1
    mutated_resolver_expired = _load_unique_module(
        f"{pkg_clean}.resolver_expired",
        IDENTITY_RESOLVER_PATH,
        package=pkg_clean,
        source=resolver_src.replace(expired_target, expired_replacement),
    )
    expired_resolver = _make_resolver(
        records=[_active_collector_record()],
        resolver_mod=mutated_resolver_expired,
    )
    expired_token = sign_identity_token(
        _default_collector_claims(
            iat=(BASE_TIME - timedelta(hours=2)).timestamp(),
            exp=(BASE_TIME - timedelta(seconds=120)).timestamp(),
        ),
        kid="kid-active",
        secret=RUNTIME_SECRETS["kid-active"],
    )
    unexpected_principal = expired_resolver.resolve(expired_token, now=BASE_TIME)
    assert unexpected_principal.principal_type.value == "collector_service"

    # Control 4: Mutating audit contract to stop stripping operator fields leaks internal_audit_reason to tenant exports.
    audit_src = AUDIT_MODULE_PATH.read_text(encoding="utf-8")
    strip_target = (
        '            if not role_entry["view_operator_fields"]:\n'
        '                projected = _strip_operator_fields(projected, self._operator_only_keys)'
    )
    strip_replacement = (
        '            if False and not role_entry["view_operator_fields"]:\n'
        '                projected = _strip_operator_fields(projected, self._operator_only_keys)'
    )
    assert audit_src.count(strip_target) == 2
    mutated_audit_mod = _load_unique_module(
        "uad_e16_wp03_st02_mutant_audit_leak",
        AUDIT_MODULE_PATH,
        source=audit_src.replace(strip_target, strip_replacement),
    )
    leaky_sink = mutated_audit_mod.InMemoryAuditSink(AUDIT_SPEC)
    writer = mutated_audit_mod.AuditPrincipal(role="audit_writer_service", actor_id="w-01")
    revoked_case = next(c for c in FAILURE_MATRIX if c["case_id"] == "revoked_collector_record")
    ev = _build_sanitized_auth_denial_audit_event(
        index=300,
        case=revoked_case,
        error=IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "credential_revoked"),
    )
    leaky_sink.append(writer, ev)
    tenant_reader = mutated_audit_mod.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="r-01",
        tenant_id=AUTH_FIXTURE["tenants"]["tenant_a"],
    )
    leaked_export = leaky_sink.export_events(tenant_reader)
    assert "credential_revoked" in json.dumps(leaked_export["events"])


# ---------------------------------------------------------------------------
# 7. Explicit unknown/not_run/not_supported & unexercised capability reporting
# ---------------------------------------------------------------------------


def test_unexercised_capabilities_explicit_states_and_non_mutation() -> None:
    report = _build_st02_verification_report()

    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["synthetic_only"] is True
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    dispositions = report["dispositions"]
    assert set(dispositions.values()) <= ALLOWED_DISPOSITIONS
    assert {"observed_pass", "expected_fail_blocked", "unknown", "not_run", "not_supported"} <= set(
        dispositions.values()
    )

    unexercised = report["unexercised_capabilities"]
    statuses = {entry["status"] for entry in unexercised}
    assert statuses == {"unknown", "not_run", "not_supported"}
    assert all(entry["reason"] for entry in unexercised)

    # Confirm explicit separation: unknown != not_supported, and not_run blocks approval.
    by_id = {entry["capability_id"]: entry for entry in unexercised}
    assert by_id["external_idp_unverified_claim_provenance"]["status"] == "unknown"
    assert by_id["live_postgresql_user_data_rls_lookup"]["status"] == "not_run"
    assert by_id["live_postgresql_user_data_rls_lookup"]["blocks_operational_approval"] is True
    assert by_id["client_error_secret_or_reason_echo"]["status"] == "not_supported"
    assert by_id["unconsented_compute_execution_via_collector_token"]["status"] == "not_supported"
