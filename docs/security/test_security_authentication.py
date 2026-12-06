"""Defensive acceptance tests for enrollment and identity lifecycle (#1157).

Verifies, offline and deterministically, that enrollment proofs bind
(tenant_id, device_id, collector credential), key rotation honors the
bounded overlap window, revocation persists across retries, expiry fails
closed, and every denial carries a lifecycle-distinguishing internal
reason while the external envelope stays generic and secret-free.

All signing material is synthetic in-memory bytes; the fixture commits no
private keys, PEMs, or .gitleaksignore entries. Standard library only
(Python 3.12+).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]  # docs/security -> repo root
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    IdentityRecord,
    IdentityResolutionError,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)
from services.api.auth.identity.errors import validate_error_envelope  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authentication.json"
REQ_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _now(fixture: dict) -> datetime:
    return datetime.fromisoformat(fixture["now"].replace("Z", "+00:00"))


def _secret_bytes(name: str) -> bytes:
    # Synthetic in-memory signing secrets; never written to disk.
    return name.encode("utf-8")


def _build_keyring(fixture: dict, now: datetime) -> dict[str, SigningKeyRecord]:
    keyring: dict[str, SigningKeyRecord] = {}
    for entry in fixture["keyring"]:
        kid = entry["kid"]
        secret_name = fixture["secret_names"][kid]
        keyring[kid] = SigningKeyRecord(
            kid=kid,
            secret=_secret_bytes(secret_name),
            not_before=now + timedelta(seconds=entry["offset_start_s"]),
            expires_at=now + timedelta(seconds=entry["offset_end_s"]),
            rollover_grace_seconds=entry["rollover_grace_seconds"],
        )
    return keyring


def _claims(fixture: dict, case: dict) -> dict:
    now = _now(fixture)
    offsets = case["token_offsets_s"]
    collector = fixture["collector_credential"]
    claims = {
        "iss": fixture["issuer"],
        "aud": fixture["audience"],
        "iat": (now + timedelta(seconds=offsets["iat"])).timestamp(),
        "exp": (now + timedelta(seconds=offsets["exp"])).timestamp(),
        "principal_type": collector["principal_type"],
        "tenant_id": collector["tenant_id"],
        "collector_id": collector["collector_id"],
        "device_id": collector["device_id"],
        "credential_id": collector["credential_id"],
        "collector_type": collector["collector_type"],
        "scopes": collector["scopes"],
    }
    if "nbf" in offsets:
        claims["nbf"] = (now + timedelta(seconds=offsets["nbf"])).timestamp()
    return claims


def _resolver_for(fixture: dict, case: dict) -> PrincipalResolver:
    now = _now(fixture)
    keyring = _build_keyring(fixture, now)
    store = StubIdentityStore()
    if case.get("store_failure"):
        store.fail_lookup = True
    record = case.get("record")
    if record:
        store.register(
            IdentityRecord(
                credential_id=record["credential_id"],
                principal_type=PrincipalType(record["principal_type"]),
                tenant_id=record["tenant_id"],
                revoked=record.get("revoked", False),
                device_id=record.get("device_id"),
            )
        )
    return PrincipalResolver(
        expected_issuer=fixture["issuer"],
        expected_audience=fixture["audience"],
        keyring=keyring,
        identity_store=store,
        max_clock_skew_seconds=fixture["clock_skew_seconds"],
        max_rollover_grace_seconds=fixture["max_rollover_grace_seconds"],
    )


def _resolve_case(fixture: dict, case: dict):
    resolver = _resolver_for(fixture, case)
    kid = case["kid"]
    if case.get("raw_token"):
        token = case["raw_token"]
    elif kid not in fixture["secret_names"]:
        # Unknown kid: sign with an in-memory secret that is not in the keyring.
        token = sign_identity_token(
            _claims(fixture, case), kid=kid, secret=b"synthetic-unknown-kid-secret-32b"
        )
    else:
        token = sign_identity_token(
            _claims(fixture, case),
            kid=kid,
            secret=_secret_bytes(fixture["secret_names"][kid]),
        )
    return resolver.resolve(token, now=_now(fixture))


# ------------------------------------------------------------------ fixture

def test_fixture_metadata_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    # No key material: only secret NAMES appear, values live in test memory.
    rendered = json.dumps(fixture)
    assert "BEGIN PRIVATE KEY" not in rendered
    assert "BEGIN RSA PRIVATE KEY" not in rendered


def test_lifecycle_metadata_distinguishes_states() -> None:
    states = _fixture()["lifecycle_states"]
    assert {"enrolled", "rotating", "revoked", "expired"} <= set(states)
    cases = _fixture()["cases"]
    lifecycle_kinds = {case["lifecycle"] for case in cases}
    assert {"enrolled", "rotating", "revoked", "expired"} <= lifecycle_kinds


def test_all_cases_are_named_and_kind_covered() -> None:
    cases = _fixture()["cases"]
    kinds = {case["kind"] for case in cases}
    assert {"positive", "negative", "uncertainty"} <= kinds
    assert all(case["case_id"] for case in cases)


# -------------------------------------------------------------- enrollment

def test_enrollment_cases() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["lifecycle"] != "enrolled":
            continue
        expected = case["expected"]
        if expected == "resolved":
            principal = _resolve_case(fixture, case)
            assert principal.tenant_id == fixture["tenants"]["tenant_a"], case["case_id"]
            assert principal.principal_type.value == "collector_service"
        else:
            try:
                _resolve_case(fixture, case)
            except IdentityResolutionError as error:
                assert error.error_code == expected["code"], case["case_id"]
                assert error.audit_reason == expected["audit_reason"], case["case_id"]
            else:
                raise AssertionError(f"{case['case_id']} must be denied")


# ---------------------------------------------------------------- rotation

def test_rotation_cases() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["lifecycle"] != "rotating":
            continue
        expected = case["expected"]
        if expected == "resolved":
            principal = _resolve_case(fixture, case)
            assert principal.principal_type.value == "collector_service", case["case_id"]
        else:
            try:
                _resolve_case(fixture, case)
            except IdentityResolutionError as error:
                assert error.error_code == expected["code"], case["case_id"]
                assert error.audit_reason == expected["audit_reason"], case["case_id"]
            else:
                raise AssertionError(f"{case['case_id']} must be denied")


# -------------------------------------------------------------- revocation

def test_revocation_cases_deny_including_post_revocation_retry() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["lifecycle"] != "revoked":
            continue
        try:
            _resolve_case(fixture, case)
        except IdentityResolutionError as error:
            assert error.error_code == "UAD_AUTH_UNAUTHENTICATED", case["case_id"]
            assert error.audit_reason == "credential_revoked", case["case_id"]
        else:
            raise AssertionError(f"{case['case_id']} must be denied")


# ----------------------------------------------------------------- expiry

def test_expiry_cases_deny() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["lifecycle"] != "expired":
            continue
        try:
            _resolve_case(fixture, case)
        except IdentityResolutionError as error:
            assert error.error_code == "UAD_AUTH_UNAUTHENTICATED", case["case_id"]
            assert error.audit_reason == case["expected"]["audit_reason"], case["case_id"]
        else:
            raise AssertionError(f"{case['case_id']} must be denied")


# -------------------------------------------------------------- fail closed

def test_fail_closed_uncertainty_cases() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if case["kind"] != "uncertainty":
            continue
        try:
            _resolve_case(fixture, case)
        except IdentityResolutionError as error:
            assert error.error_code == case["expected"]["code"], case["case_id"]
            assert error.audit_reason == case["expected"]["audit_reason"], case["case_id"]
        else:
            raise AssertionError(f"{case['case_id']} must fail closed")


# --------------------------------------------------------------- non-leak

def test_every_denial_renders_a_generic_secret_free_envelope() -> None:
    fixture = _fixture()
    requirements = fixture["non_leak_requirements"]
    seen_reasons: set = set()
    for case in fixture["cases"]:
        if case["expected"] == "resolved":
            continue
        try:
            _resolve_case(fixture, case)
        except IdentityResolutionError as error:
            seen_reasons.add(error.audit_reason)
            envelope = error.to_error_envelope(REQ_ID)
            validate_error_envelope(envelope)
            assert envelope["error"]["code"] == requirements["external_code_for_every_denial"]
            assert envelope["error"]["message"] == requirements["external_message"]
            assert envelope["error"]["details"] == {}
            rendered = json.dumps(envelope)
            for forbidden in requirements["forbidden_in_external_envelope"]:
                assert forbidden not in rendered, (case["case_id"], forbidden)
        else:
            raise AssertionError(f"{case['case_id']} must be denied")

    # Lifecycle metadata distinguishes reasons internally while the external
    # envelope stays generic: several distinct reasons were observed.
    assert len(seen_reasons) >= 5
