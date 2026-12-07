"""Offline contract verification suite for UAD-E12-WP03-T01-ST02 (#876).

Verifies the ingestion authentication contract (``docs/architecture/contracts/e12-03-auth-collector.md``)
against the parent T01 implementation (``services/ingest/auth/collector/collector_ingest_auth.py``) and
the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/auth/collector/``).

Package-specific invariant:
  Derive tenant/device authority from enrollment; cross-tenant device, expired assertion,
  and revoked enrollment fail closed.

Python 3.12+ stdlib-only (plus pytest runner), 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta
import importlib.util
import json
from pathlib import Path
import secrets
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    IdentityRecord,
    IdentityResolutionError,
    PrincipalType,
    SigningKeyRecord,
    sign_identity_token,
)


def _load_module(path: Path, name: str, *, source: str | None = None) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(path)
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


AUTH_PATH = ROOT / "services/ingest/auth/collector/collector_ingest_auth.py"
T01_TEST_PATH = ROOT / "services/ingest/auth/collector/test_ingest_auth_collector.py"
ST01_TEST_PATH = ROOT / "tests/contracts/test_e12_wp03_st01_ingestion_authentication.py"
CONTRACT_DOC_PATH = ROOT / "docs/architecture/contracts/e12-03-auth-collector.md"
ENROLLMENT_PATH = ROOT / "schemas/user-data/device-enrollment/device_enrollment.py"
ENDPOINT_PATH = ROOT / "services/ingest/http/observations/observations_endpoint.py"
ENVELOPE_PATH = ROOT / "schemas/observations/observation-envelope/observation_envelope.py"

FIXTURE_DIR = ROOT / "tests/fixtures/uad/e12/auth/collector"
CASES_PATH = FIXTURE_DIR / "collector-auth-cases.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"

auth_mod = _load_module(AUTH_PATH, "collector_ingest_auth_st02")
enrollment_mod = _load_module(ENROLLMENT_PATH, "device_enrollment_st02")
endpoint_mod = _load_module(ENDPOINT_PATH, "observations_endpoint_st02")
envelope_mod = _load_module(ENVELOPE_PATH, "observation_envelope_st02")

CASES_FIXTURE: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
NEGATIVE_CONTROLS: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

BASE_TIME = datetime.fromisoformat(CASES_FIXTURE["base_time"])
NAMES: dict[str, str] = CASES_FIXTURE["names"]
RUNTIME_KEYS: dict[str, bytes] = {
    "kid-active": secrets.token_bytes(32),
    "kid-other-bytes": secrets.token_bytes(32),
    "kid-rollover-prev": secrets.token_bytes(32),
}

# Explicit record of capabilities not exercised by the ST01 fixture set or offline environment.
UNEXERCISED_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "unexercised_by_st01_fixtures": (
        "step5_enrollment_lookup_failed_race",
        "step4_credential_not_found_mid_request_removal",
        "step2_principal_type_not_allowed_defense_in_depth",
        "step1_key_rollover_grace_and_expiry",
        "step1_issuer_and_audience_mismatch",
        "http_202_non_empty_observation_batch_persistence",
    ),
    "unexercised_offline_environment": (
        "durable_postgresql_user_data_credential_store_with_rls",
        "live_collector_credential_delivery_and_http_mtls_transport",
        "production_measured_ttl_and_rotation_overlap_bounds",
        "placeholder_dir_tests_contracts_uad_e12_auth_collector_mapped",
    ),
}


def _at(offset_seconds: int) -> datetime:
    return BASE_TIME + timedelta(seconds=offset_seconds)


def _resolve_name(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("@"):
        return NAMES[value[1:]]
    return value


class VerificationWorld:
    """Isolated #498 enrollment service, T01 credential store, and authenticator."""

    def __init__(self, module: Any = auth_mod, *, include_rollover_key: bool = False) -> None:
        self.module = module
        roles = {
            (NAMES[e["tenant"]], NAMES[e["admin"]]): "admin"
            for e in CASES_FIXTURE["enrollments"]
        }
        self._next_devices: list[str] = []
        self._marker_seq = 0
        self.enrollments = enrollment_mod.EnrollmentService(
            roles,
            self._next_marker,
            lambda: self._next_devices.pop(0),
        )
        self.store = module.CollectorCredentialStore(self.enrollments)
        for e in CASES_FIXTURE["enrollments"]:
            self.enroll(
                e["enrollment"],
                e["tenant"],
                e["admin"],
                e["device"],
                e["collector"],
                e["at"],
            )
        for c in CASES_FIXTURE["credentials"]:
            self.store.issue(
                c["credential"],
                NAMES[c["tenant"]],
                c["enrollment"],
                c["scopes"],
                _at(c["at"]),
                c["ttl"],
            )
        keyring: dict[str, SigningKeyRecord] = {
            "kid-active": SigningKeyRecord(
                "kid-active",
                RUNTIME_KEYS["kid-active"],
                _at(-86400),
                _at(86400),
            )
        }
        if include_rollover_key:
            keyring["kid-rollover-prev"] = SigningKeyRecord(
                "kid-rollover-prev",
                RUNTIME_KEYS["kid-rollover-prev"],
                _at(-86400),
                _at(-1800),
                rollover_grace_seconds=3600,
            )
        self.authenticator = module.CollectorIngestAuthenticator(
            store=self.store,
            keyring=keyring,
            expected_issuer=CASES_FIXTURE["issuer"],
            expected_audience=CASES_FIXTURE["audience"],
        )

    def _next_marker(self) -> str:
        self._marker_seq += 1
        return f"synthetic-st02-marker-{self._marker_seq:04d}"

    def enroll(
        self,
        enrollment_id: str,
        tenant_key: str,
        admin_key: str,
        device_key: str,
        collector: dict[str, str],
        offset: int,
        previous: str | None = None,
    ) -> dict[str, Any]:
        tenant = NAMES[tenant_key]
        admin = NAMES[admin_key]
        approval = f"ap-st02-{enrollment_id}"
        categories = ["hardware_inventory", "software_inventory"]
        self.enrollments.create_approval(
            tenant,
            approval,
            admin,
            [{"type": collector["type"], "versions": [collector["version"]]}],
            categories,
            _at(offset + 600).isoformat(),
            _at(offset).isoformat(),
        )
        if previous:
            self.enrollments.set_re_enrollment(tenant, approval, previous)
        marker = self.enrollments.issue_marker(tenant, approval)
        self._next_devices.append(NAMES[device_key])
        return self.enrollments.redeem(
            tenant,
            marker,
            collector,
            categories,
            enrollment_id,
            _at(offset + 60).isoformat(),
        )

    def apply(self, step: dict[str, Any]) -> None:
        op = step["op"]
        if op == "store_failure":
            self.store.fail_lookup = True
        elif op == "revoke":
            self.store.revoke(step["credential"], _at(step["at"]))
        elif op == "enrollment_status":
            self.enrollments.set_status(
                NAMES[step["tenant"]],
                step["enrollment"],
                step["status"],
                "synthetic-st02",
                _at(step["at"]).isoformat(),
            )
        elif op == "issue":
            self.store.issue(
                step["credential"],
                NAMES[step["tenant"]],
                step["enrollment"],
                step["scopes"],
                _at(step["at"]),
                step["ttl"],
            )
        elif op == "rotate":
            self.store.rotate(
                step["old"],
                step["new"],
                _at(step["at"]),
                step["overlap"],
                step["ttl"],
            )
        elif op == "re_enroll":
            self.enrollments.set_status(
                NAMES[step["tenant"]],
                step["old"],
                "revoked",
                "synthetic-st02",
                _at(step["at"]).isoformat(),
            )
            old_record = self.enrollments._enrollment(NAMES[step["tenant"]], step["old"])
            self.enroll(
                step["new"],
                step["tenant"],
                step["admin"],
                step["device"],
                old_record["collector"],
                step["at"] + 10,
                previous=step["old"],
            )
        else:
            raise AssertionError(f"Unknown setup op: {op}")

    def sign_case_token(self, case: dict[str, Any]) -> str:
        base = CASES_FIXTURE["baseline_assertion"]
        merged = {**base["claims"], **case.get("claims", {})}
        claims = {k: _resolve_name(v) for k, v in merged.items() if v is not None}
        claims["iss"] = case.get("iss", CASES_FIXTURE["issuer"])
        claims["aud"] = case.get("aud", CASES_FIXTURE["audience"])
        claims["iat"] = int(_at(claims["iat"]).timestamp())
        claims["exp"] = int(_at(claims["exp"]).timestamp())
        kid = case.get("kid", base["kid"])
        secret = RUNTIME_KEYS[case.get("sign_with", "kid-active")]
        return sign_identity_token(claims, kid=kid, secret=secret)


def _run_case(case: dict[str, Any], module: Any = auth_mod) -> tuple[dict[str, Any], VerificationWorld, str | None]:
    world = VerificationWorld(module)
    for step in case.get("setup", []):
        world.apply(step)
    token = None if case.get("no_token") else world.sign_case_token(case)
    header = f"Bearer {token}" if token else ""
    principal, denial = world.authenticator.authenticate(
        header,
        now=BASE_TIME,
        request_id=f"req-synthetic-st02-{case['name']}",
    )
    if principal is not None:
        return (
            {
                "outcome": "accepted",
                "tenant_id": principal.tenant_id,
                "device_id": principal.device_id,
            },
            world,
            token,
        )
    status, envelope = denial
    return (
        {
            "outcome": "denied",
            "http_status": status,
            "code": envelope["error"]["code"],
            "audit_reason": world.authenticator.audit[-1]["reason"],
            "envelope": envelope,
        },
        world,
        token,
    )


def _case_mismatches(case: dict[str, Any], module: Any = auth_mod) -> dict[str, tuple[Any, Any]]:
    actual, _, _ = _run_case(case, module)
    expected = {k: _resolve_name(v) for k, v in case["expect"].items()}
    return {k: (actual.get(k), v) for k, v in expected.items() if actual.get(k) != v}


# --- 1. Contract provenance, path mapping, and hygiene checks ---


def test_contract_artifacts_path_mapping_and_layout_hygiene() -> None:
    for required_path in (
        AUTH_PATH,
        T01_TEST_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        ENROLLMENT_PATH,
        ENDPOINT_PATH,
        ENVELOPE_PATH,
        CASES_PATH,
        NEGATIVE_CONTROLS_PATH,
    ):
        assert required_path.is_file(), f"Missing contract artifact: {required_path}"

    # No __init__.py in tests/contracts/ or tests/fixtures/uad/e12/auth/collector/.
    assert not (ROOT / "tests/contracts/__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    # Path mapping documented in e12-03-auth-collector.md.
    assert "Contract version: `1.0.0`" in CONTRACT_DOC
    assert "`tests/contracts/uad/e12/auth/collector/`" in CONTRACT_DOC
    assert "`services/ingest/auth/collector/test_ingest_auth_collector.py`" in CONTRACT_DOC
    assert not (ROOT / "tests/contracts/uad/e12/auth/collector").exists()

    for case in CASES_FIXTURE["cases"]:
        assert f"`{case['name']}`" in CONTRACT_DOC, case["name"]

    assert CASES_FIXTURE["synthetic"] is True
    assert NEGATIVE_CONTROLS["synthetic"] is True
    assert CASES_FIXTURE["issuer"].endswith(".invalid")
    assert len({c["name"] for c in CASES_FIXTURE["cases"]}) == len(CASES_FIXTURE["cases"])


# --- 2. Execute all ST01 fixture cases against T01 module ---


@pytest.mark.parametrize("case", CASES_FIXTURE["cases"], ids=lambda c: c["name"])
def test_st01_fixture_case_passes_against_t01(case: dict[str, Any]) -> None:
    assert _case_mismatches(case) == {}


# --- 3. Package-specific invariant verification ---


def test_invariant_tenant_and_device_authority_derived_solely_from_enrollment() -> None:
    world = VerificationWorld()
    cred_a = world.store.credentials["cred-a"]
    assert not hasattr(cred_a, "device_id")
    assert cred_a.enrollment_id == "enr-a"
    assert cred_a.tenant_id == NAMES["tenant_a"]

    # Enrollment lookup supplies tenant_id and device_id at every request.
    record = world.store.lookup("cred-a")
    enr_a = world.enrollments._enrollment(NAMES["tenant_a"], "enr-a")
    assert record == IdentityRecord(
        credential_id="cred-a",
        principal_type=PrincipalType.COLLECTOR_SERVICE,
        tenant_id=enr_a["tenant_id"],
        device_id=enr_a["device_id"],
    )

    # Re-enrollment creates a fresh device_id; old credential denies, new credential binds to new device.
    for name in (
        "re-enrollment-old-credential",
        "re-enrollment-new-credential-old-device",
        "re-enrollment-new-credential-new-device",
    ):
        case = next(c for c in CASES_FIXTURE["cases"] if c["name"] == name)
        assert _case_mismatches(case) == {}, name


def test_invariant_cross_tenant_device_fails_closed() -> None:
    cross_tenant_cases = (
        "wrong-tenant-claim",
        "wrong-device-claim",
        "cross-tenant-device-own-tenant",
        "cross-tenant-device-foreign-tenant",
    )
    for name in cross_tenant_cases:
        case = next(c for c in CASES_FIXTURE["cases"] if c["name"] == name)
        result, _, _ = _run_case(case)
        assert result["outcome"] == "denied"
        assert result["http_status"] == 401
        assert result["code"] == "UAD_AUTH_UNAUTHENTICATED"
        assert _case_mismatches(case) == {}, name

    # Administrative issuance against another tenant's enrollment fails closed.
    world = VerificationWorld()
    with pytest.raises(auth_mod.CredentialError, match="unknown enrollment"):
        world.store.issue(
            "cred-synthetic-cross-tenant",
            NAMES["tenant_a"],
            "enr-b",
            ["ingest:write"],
            BASE_TIME,
            600,
        )


def test_invariant_expired_assertion_and_skew_boundaries_fail_closed() -> None:
    for name in (
        "expired-assertion",
        "expired-assertion-within-skew",
        "assertion-lifetime-too-long",
        "assertion-at-lifetime-cap",
        "assertion-issued-in-future",
    ):
        case = next(c for c in CASES_FIXTURE["cases"] if c["name"] == name)
        assert _case_mismatches(case) == {}, name

    # Exact 30s skew boundary: 30s expired -> accepted; 31s expired -> denied; 31s future iat -> denied.
    world = VerificationWorld()
    at_skew = world.sign_case_token({"claims": {"iat": -150, "exp": -30}})
    principal, denial = world.authenticator.authenticate(
        f"Bearer {at_skew}", now=BASE_TIME, request_id="req-synthetic-skew-30"
    )
    assert denial is None and principal is not None

    past_skew = world.sign_case_token({"claims": {"iat": -150, "exp": -31}})
    principal, denial = world.authenticator.authenticate(
        f"Bearer {past_skew}", now=BASE_TIME, request_id="req-synthetic-skew-31"
    )
    assert principal is None and denial is not None and denial[0] == 401
    assert world.authenticator.audit[-1]["reason"] == "token_expired"

    future_past_skew = world.sign_case_token({"claims": {"iat": 31, "exp": 120}})
    principal, denial = world.authenticator.authenticate(
        f"Bearer {future_past_skew}", now=BASE_TIME, request_id="req-synthetic-future-31"
    )
    assert principal is None and denial is not None and denial[0] == 401
    assert world.authenticator.audit[-1]["reason"] == "assertion_issued_in_future"


def test_invariant_revoked_and_suspended_enrollment_fail_closed() -> None:
    for name in ("revoked-enrollment", "suspended-enrollment", "re-enrollment-old-credential"):
        case = next(c for c in CASES_FIXTURE["cases"] if c["name"] == name)
        result, _, _ = _run_case(case)
        assert result["outcome"] == "denied"
        assert result["http_status"] == 401
        assert _case_mismatches(case) == {}, name

    # Suspended enrollment denies, then recovers when re-activated; revoked enrollment is terminal.
    world = VerificationWorld()
    token = world.sign_case_token({})
    world.enrollments.set_status(NAMES["tenant_a"], "enr-a", "suspended", "synthetic-admin", _at(-10).isoformat())
    p1, d1 = world.authenticator.authenticate(f"Bearer {token}", now=BASE_TIME, request_id="req-synthetic-susp")
    assert p1 is None and d1 is not None and d1[0] == 401
    assert world.authenticator.audit[-1]["reason"] == "enrollment_suspended"

    world.enrollments.set_status(NAMES["tenant_a"], "enr-a", "enrolled", "synthetic-admin", _at(-5).isoformat())
    p2, d2 = world.authenticator.authenticate(f"Bearer {token}", now=BASE_TIME, request_id="req-synthetic-unsusp")
    assert d2 is None and p2 is not None and p2.device_id == NAMES["device_a"]

    world.enrollments.set_status(NAMES["tenant_a"], "enr-a", "revoked", "synthetic-admin", _at(-1).isoformat())
    p3, d3 = world.authenticator.authenticate(f"Bearer {token}", now=BASE_TIME, request_id="req-synthetic-rev")
    assert p3 is None and d3 is not None and d3[0] == 401
    assert world.authenticator.audit[-1]["reason"] == "enrollment_revoked"
    with pytest.raises(enrollment_mod.EnrollmentError):
        world.enrollments.set_status(NAMES["tenant_a"], "enr-a", "enrolled", "synthetic-admin", BASE_TIME.isoformat())


# --- 4. Credential bounds, rotation overlap clamping, and check ordering ---


def test_credential_ttl_and_rotation_overlap_exact_bounds() -> None:
    world = VerificationWorld()
    tenant = NAMES["tenant_a"]

    # Exact upper bound for credential TTL is accepted; 0, negative, and cap+1 are refused.
    max_cred = world.store.issue(
        "cred-synthetic-max-ttl",
        tenant,
        "enr-a",
        ["ingest:write"],
        BASE_TIME,
        auth_mod.MAX_CREDENTIAL_TTL_SECONDS,
    )
    assert max_cred.expires_at == BASE_TIME + timedelta(seconds=auth_mod.MAX_CREDENTIAL_TTL_SECONDS)
    for bad_ttl in (0, -1, auth_mod.MAX_CREDENTIAL_TTL_SECONDS + 1):
        with pytest.raises(auth_mod.CredentialError):
            world.store.issue(
                f"cred-synthetic-bad-ttl-{bad_ttl}",
                tenant,
                "enr-a",
                ["ingest:write"],
                BASE_TIME,
                bad_ttl,
            )

    # Empty scopes and negative overlap are refused; exact max overlap is accepted.
    with pytest.raises(auth_mod.CredentialError):
        world.store.issue("cred-synthetic-empty-scopes", tenant, "enr-a", [], BASE_TIME, 600)
    with pytest.raises(auth_mod.CredentialError):
        world.store.rotate("cred-a", "cred-synthetic-neg-overlap", BASE_TIME, -1, 600)
    with pytest.raises(auth_mod.CredentialError):
        world.store.rotate(
            "cred-a",
            "cred-synthetic-over-overlap",
            BASE_TIME,
            auth_mod.MAX_ROTATION_OVERLAP_SECONDS + 1,
            600,
        )

    world.store.rotate(
        "cred-a",
        "cred-synthetic-max-overlap",
        BASE_TIME,
        auth_mod.MAX_ROTATION_OVERLAP_SECONDS,
        600,
    )
    assert world.store.credentials["cred-a"].retire_at == _at(auth_mod.MAX_ROTATION_OVERLAP_SECONDS)

    # Rotation retire_at is clamped to min(now + overlap, old.expires_at).
    short_old = world.store.issue("cred-synthetic-short-old", tenant, "enr-a", ["ingest:write"], _at(-100), 200)
    world.store.rotate("cred-synthetic-short-old", "cred-synthetic-short-new", BASE_TIME, 600, 1200)
    assert world.store.credentials["cred-synthetic-short-old"].retire_at == short_old.expires_at

    # Revoking a credential twice preserves the original revoked_at timestamp.
    world.store.revoke("cred-synthetic-short-new", _at(10))
    world.store.revoke("cred-synthetic-short-new", _at(50))
    assert world.store.credentials["cred-synthetic-short-new"].revoked_at == _at(10)


def test_check_precedence_and_step_ordering() -> None:
    # Step 1 (expired token) takes precedence over step 5 (revoked enrollment).
    world = VerificationWorld()
    world.enrollments.set_status(NAMES["tenant_a"], "enr-a", "revoked", "synthetic-admin", _at(-100).isoformat())
    expired_tok = world.sign_case_token({"claims": {"iat": -200, "exp": -60}})
    p1, d1 = world.authenticator.authenticate(f"Bearer {expired_tok}", now=BASE_TIME, request_id="req-synthetic-ord-1")
    assert p1 is None and d1 is not None and d1[0] == 401
    assert world.authenticator.audit[-1]["reason"] == "token_expired"

    # Step 4 (revoked credential) takes precedence over step 5 (revoked enrollment).
    world2 = VerificationWorld()
    world2.store.revoke("cred-a", _at(-50))
    world2.enrollments.set_status(NAMES["tenant_a"], "enr-a", "revoked", "synthetic-admin", _at(-40).isoformat())
    tok2 = world2.sign_case_token({})
    p2, d2 = world2.authenticator.authenticate(f"Bearer {tok2}", now=BASE_TIME, request_id="req-synthetic-ord-2")
    assert p2 is None and d2 is not None and d2[0] == 401
    assert world2.authenticator.audit[-1]["reason"] == "credential_revoked"

    # Step 6 (401 scope_exceeds_grant) precedes step 7 (403 missing_required_scopes).
    world3 = VerificationWorld()
    world3.store.issue("cred-dev-only", NAMES["tenant_a"], "enr-a", ["devices:write"], _at(-100), 3600)
    tok3 = world3.sign_case_token({"claims": {"credential_id": "cred-dev-only", "scopes": ["ingest:write"]}})
    p3, d3 = world3.authenticator.authenticate(f"Bearer {tok3}", now=BASE_TIME, request_id="req-synthetic-ord-3")
    assert p3 is None and d3 is not None and d3[0] == 401
    assert world3.authenticator.audit[-1]["reason"] == "scope_exceeds_grant"


# --- 5. Error envelope non-leakage & audit log hygiene ---


def test_generic_401_envelope_and_audit_log_hygiene() -> None:
    envelopes_401: set[str] = set()
    for case in CASES_FIXTURE["cases"]:
        result, world, token = _run_case(case)
        audit_text = json.dumps(world.authenticator.audit + world.store.log)
        if token:
            assert token not in audit_text
            assert token.split(".")[2] not in audit_text
        for key_bytes in RUNTIME_KEYS.values():
            assert key_bytes.hex() not in audit_text

        if result["outcome"] != "denied":
            continue
        assert result["audit_reason"] in audit_text
        envelope_no_req = dict(result["envelope"], request_id="req-synthetic-redacted")
        serialized = json.dumps(envelope_no_req, sort_keys=True)
        if result["http_status"] == 401:
            envelopes_401.add(serialized)
        for leak in [result["audit_reason"], *NAMES.values(), "cred-", "kid-"]:
            assert leak not in serialized, (case["name"], leak)
        if token:
            assert token not in serialized

    assert len(envelopes_401) == 1
    assert json.loads(next(iter(envelopes_401)))["error"] == {
        "code": "UAD_AUTH_UNAUTHENTICATED",
        "category": "authentication",
        "http_status": 401,
        "message": "Authentication credentials are missing or invalid.",
        "retryable": False,
        "details": {},
    }


# --- 6. Negative controls (mutations, administrative refusals, boundaries) ---


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["mutation_controls"],
    ids=lambda c: c["name"],
)
def test_mutation_negative_control_breaks_affected_cases(control: dict[str, Any]) -> None:
    source = AUTH_PATH.read_text(encoding="utf-8")
    target = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(target) == 1, control["name"]
    mutant = _load_module(
        AUTH_PATH,
        f"collector_ingest_auth_st02_mutant_{control['name'].replace('-', '_')}",
        source=source.replace(target, replacement),
    )
    by_name = {c["name"]: c for c in CASES_FIXTURE["cases"]}
    for case_name in control["affected_cases"]:
        assert _case_mismatches(by_name[case_name], mutant) != {}, (control["name"], case_name)


def test_administrative_refusals_and_boundary_negative_controls() -> None:
    world = VerificationWorld()
    tenant = NAMES["tenant_a"]
    refusals: dict[str, str] = {}

    def _expect_refusal(label: str, fn) -> None:
        with pytest.raises(auth_mod.CredentialError):
            fn()
        refusals[label] = "CredentialError"

    _expect_refusal(
        "credential-lifetime-over-cap",
        lambda: world.store.issue(
            "cred-synth-admin-1", tenant, "enr-a", ["ingest:write"], BASE_TIME, auth_mod.MAX_CREDENTIAL_TTL_SECONDS + 1
        ),
    )
    _expect_refusal(
        "scope-not-grantable",
        lambda: world.store.issue("cred-synth-admin-2", tenant, "enr-a", ["catalog:write"], BASE_TIME, 600),
    )
    _expect_refusal(
        "rotation-overlap-over-cap",
        lambda: world.store.rotate(
            "cred-a", "cred-synth-admin-3", BASE_TIME, auth_mod.MAX_ROTATION_OVERLAP_SECONDS + 1, 600
        ),
    )
    world.store.rotate("cred-a", "cred-synth-admin-4", BASE_TIME, 60, 600)
    _expect_refusal(
        "rotate-a-retired-credential",
        lambda: world.store.rotate("cred-a", "cred-synth-admin-5", BASE_TIME, 60, 600),
    )
    world.enrollments.set_status(tenant, "enr-a", "suspended", "synthetic-st02", BASE_TIME.isoformat())
    _expect_refusal(
        "credential-for-suspended-enrollment",
        lambda: world.store.issue("cred-synth-admin-6", tenant, "enr-a", ["ingest:write"], BASE_TIME, 600),
    )
    assert refusals == {r["name"]: r["expect"] for r in CASES_FIXTURE["administrative_refusals"]}

    for control in NEGATIVE_CONTROLS["boundary_negative_controls"]:
        w = VerificationWorld()
        op = control["op"]
        if op == "issue_foreign_enrollment":
            with pytest.raises(auth_mod.CredentialError):
                w.store.issue("cred-synth-b1", tenant, "enr-b", ["ingest:write"], BASE_TIME, 600)
        elif op == "rotate_revoked_credential":
            w.store.revoke("cred-a", _at(-10))
            with pytest.raises(auth_mod.CredentialError):
                w.store.rotate("cred-a", "cred-synth-b2", BASE_TIME, 60, 600)
        elif op == "rotate_expired_credential":
            w.store.issue("cred-synth-b3-old", tenant, "enr-a", ["ingest:write"], _at(-600), 300)
            with pytest.raises(auth_mod.CredentialError):
                w.store.rotate("cred-synth-b3-old", "cred-synth-b3-new", BASE_TIME, 60, 600)
        elif op == "rotate_zero_overlap":
            w.store.rotate("cred-a", "cred-a-zero", BASE_TIME, 0, 600)
            old_tok = w.sign_case_token({"claims": {"credential_id": "cred-a"}})
            new_tok = w.sign_case_token({"claims": {"credential_id": "cred-a-zero"}})
            old_p, old_d = w.authenticator.authenticate(
                f"Bearer {old_tok}", now=BASE_TIME, request_id="req-synthetic-zero-old"
            )
            assert old_p is None and old_d is not None
            assert w.authenticator.audit[-1]["reason"] == control["expect"]["old_audit_reason"]
            new_p, new_d = w.authenticator.authenticate(
                f"Bearer {new_tok}", now=BASE_TIME, request_id="req-synthetic-zero-new"
            )
            assert new_d is None and new_p is not None
            assert (new_p.tenant_id, new_p.device_id) == (tenant, NAMES["device_a"])
        else:
            raise AssertionError(f"Unknown boundary negative control: {op}")


# --- 7. End-to-end #854 ObservationsEndpoint integration (denial + 202 acceptance) ---


def _build_valid_synthetic_observation(tenant_id: str, device_id: str) -> dict[str, Any]:
    source_id = "b418a908-a91a-4e19-aea9-6313375a8a53"
    source_record_id = "synthetic-st02-obs-01"
    record = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "observation_id": "00000000-0000-4000-9000-000000000876",
        "idempotency_key": envelope_mod.idempotency_key(tenant_id, source_id, source_record_id),
        "source_id": source_id,
        "source_record_id": source_record_id,
        "observed_at": "2026-06-01T11:58:00Z",
        "ingested_at": "2026-06-01T11:59:00Z",
        "clock": {"origin": "device", "quality": "synchronized", "skew_ms": 50},
        "collector_version": "fixture-1.0",
        "schema_version": "2.0.0",
        "consent": {
            "purpose": "passive_discovery",
            "consent_event_id": "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52",
        },
        "payload_schema": {"id": "uad.payload.cpu", "version": "1.0.0"},
        "raw_value": {"label": "Synthetic Example CPU", "logical_cpus": 4},
        "normalized_value": {"kind": "cpu", "product_display": "Synthetic Example CPU", "logical_processors": 4},
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": "partial", "reasons": ["synthetic_fixture_record"]},
    }
    assert envelope_mod.validate(record) == []
    return record


def test_observations_endpoint_accepts_valid_batch_and_rejects_denials_and_mismatches() -> None:
    valid_record = _build_valid_synthetic_observation(NAMES["tenant_a"], NAMES["device_a"])
    valid_batch = json.dumps(
        {
            "batch_version": "1.0.0",
            "batch_id": "00000000-0000-4000-8000-0000000b0876",
            "observations": [valid_record],
        }
    ).encode("utf-8")

    # Accepted baseline writes exactly 1 row keyed to the enrollment's tenant and device.
    world_ok = VerificationWorld()
    with tempfile.TemporaryDirectory() as tmp:
        sink = endpoint_mod.SqliteObservationSink(str(Path(tmp) / "obs-st02.sqlite"))
        try:
            endpoint = endpoint_mod.ObservationsEndpoint(world_ok.authenticator, sink, lambda: BASE_TIME)
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {world_ok.sign_case_token({})}",
            }
            response = endpoint.handle("POST", headers, valid_batch)
            assert response.status == 202, response.body
            assert response.body["receipt"]["tenant_id"] == NAMES["tenant_a"]
            assert response.body["receipt"]["device_id"] == NAMES["device_a"]
            assert response.body["receipt"]["counts"]["accepted"] == 1
            assert sink.count() == 1
            stored = sink.db.execute("SELECT tenant_id, device_id FROM accepted_observations").fetchone()
            assert stored == (NAMES["tenant_a"], NAMES["device_a"])
        finally:
            sink.db.close()

    # Cross-tenant or cross-device record inside batch body fails closed with 403 and writes 0 rows.
    for field_name, bad_value, expected_code in (
        ("tenant_id", NAMES["tenant_b"], "mixed_tenant"),
        ("device_id", NAMES["device_b"], "device_mismatch"),
    ):
        bad_record = copy.deepcopy(valid_record)
        bad_record[field_name] = bad_value
        bad_body = json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": "00000000-0000-4000-8000-0000000b0876",
                "observations": [bad_record],
            }
        ).encode("utf-8")
        world_bad = VerificationWorld()
        with tempfile.TemporaryDirectory() as tmp:
            sink = endpoint_mod.SqliteObservationSink(str(Path(tmp) / "obs-st02-bad.sqlite"))
            try:
                endpoint = endpoint_mod.ObservationsEndpoint(world_bad.authenticator, sink, lambda: BASE_TIME)
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {world_bad.sign_case_token({})}",
                }
                response = endpoint.handle("POST", headers, bad_body)
                assert response.status == 403
                assert response.body["error"]["code"] == expected_code
                assert sink.count() == 0
            finally:
                sink.db.close()

    # Authentication denials write nothing to sink.
    by_name = {c["name"]: c for c in CASES_FIXTURE["cases"]}
    for case_name, expected_status in (
        ("revoked-enrollment", 401),
        ("cross-tenant-device-own-tenant", 401),
        ("expired-assertion", 401),
        ("wrong-device-claim", 401),
        ("missing-ingest-scope", 403),
    ):
        world = VerificationWorld()
        case = by_name[case_name]
        for step in case.get("setup", []):
            world.apply(step)
        with tempfile.TemporaryDirectory() as tmp:
            sink = endpoint_mod.SqliteObservationSink(str(Path(tmp) / "obs-st02-deny.sqlite"))
            try:
                endpoint = endpoint_mod.ObservationsEndpoint(world.authenticator, sink, lambda: BASE_TIME)
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {world.sign_case_token(case)}",
                }
                response = endpoint.handle("POST", headers, valid_batch)
                assert response.status == expected_status, (case_name, response.body)
                assert sink.count() == 0
            finally:
                sink.db.close()


# --- 8. Defensive branches & explicit unexercised capabilities report ---


def test_unexercised_capabilities_documented_and_defensive_branches_verified() -> None:
    # 1. Key rollover grace window, issuer mismatch, and audience mismatch (unexercised by ST01 fixtures).
    world_rollover = VerificationWorld(include_rollover_key=True)
    rollover_token = world_rollover.sign_case_token({"kid": "kid-rollover-prev", "sign_with": "kid-rollover-prev"})
    p_roll, d_roll = world_rollover.authenticator.authenticate(
        f"Bearer {rollover_token}", now=BASE_TIME, request_id="req-synthetic-rollover"
    )
    assert d_roll is None and p_roll is not None

    bad_iss_token = world_rollover.sign_case_token({"iss": "https://wrong.uad.example.invalid"})
    p_iss, d_iss = world_rollover.authenticator.authenticate(
        f"Bearer {bad_iss_token}", now=BASE_TIME, request_id="req-synthetic-iss"
    )
    assert p_iss is None and d_iss is not None and d_iss[0] == 401
    assert world_rollover.authenticator.audit[-1]["reason"] == "issuer_mismatch"

    bad_aud_token = world_rollover.sign_case_token({"aud": "uad-other-service"})
    p_aud, d_aud = world_rollover.authenticator.authenticate(
        f"Bearer {bad_aud_token}", now=BASE_TIME, request_id="req-synthetic-aud"
    )
    assert p_aud is None and d_aud is not None and d_aud[0] == 401
    assert world_rollover.authenticator.audit[-1]["reason"] == "audience_mismatch"

    # 2. Step 5 enrollment_lookup_failed defensive race (enrollment disappears between step 1 and step 5).
    class _DisappearingEnrollmentStore(auth_mod.CollectorCredentialStore):
        def __init__(self, enrollments):
            super().__init__(enrollments)
            self._calls = 0

        def enrollment(self, credential):
            self._calls += 1
            if self._calls == 1:
                return super().enrollment(credential)
            raise enrollment_mod.UnknownRecord(credential.enrollment_id)

    world_race = VerificationWorld()
    race_store = _DisappearingEnrollmentStore(world_race.enrollments)
    race_store.credentials = dict(world_race.store.credentials)
    race_auth = auth_mod.CollectorIngestAuthenticator(
        store=race_store,
        keyring=world_race.authenticator.resolver.keyring,
        expected_issuer=CASES_FIXTURE["issuer"],
        expected_audience=CASES_FIXTURE["audience"],
    )
    tok = world_race.sign_case_token({})
    p_race, d_race = race_auth.authenticate(f"Bearer {tok}", now=BASE_TIME, request_id="req-synthetic-race")
    assert p_race is None and d_race is not None and d_race[0] == 401
    assert race_auth.audit[-1]["reason"] == "enrollment_lookup_failed"

    # 3. Step 2 principal_type_not_allowed defense-in-depth (synthetic store returning interactive principal).
    class _MisboundInteractiveStore(auth_mod.CollectorCredentialStore):
        def lookup(self, credential_id: str) -> IdentityRecord | None:
            return IdentityRecord(
                credential_id=credential_id,
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=NAMES["tenant_a"],
                subject_id="synthetic-user-01",
            )

    world_step2 = VerificationWorld()
    step2_store = _MisboundInteractiveStore(world_step2.enrollments)
    step2_auth = auth_mod.CollectorIngestAuthenticator(
        store=step2_store,
        keyring=world_step2.authenticator.resolver.keyring,
        expected_issuer=CASES_FIXTURE["issuer"],
        expected_audience=CASES_FIXTURE["audience"],
    )
    interactive_tok = sign_identity_token(
        {
            "principal_type": "interactive_user",
            "sub": "synthetic-user-01",
            "session_id": "sess-synthetic-step2",
            "auth_method": "oidc",
            "tenant_id": NAMES["tenant_a"],
            "scopes": ["ingest:write"],
            "iss": CASES_FIXTURE["issuer"],
            "aud": CASES_FIXTURE["audience"],
            "iat": int(_at(-30).timestamp()),
            "exp": int(_at(120).timestamp()),
        },
        kid="kid-active",
        secret=RUNTIME_KEYS["kid-active"],
    )
    p_s2, d_s2 = step2_auth.authenticate(
        f"Bearer {interactive_tok}", now=BASE_TIME, request_id="req-synthetic-step2"
    )
    assert p_s2 is None and d_s2 is not None and d_s2[0] == 403
    assert d_s2[1]["error"]["code"] == "UAD_AUTH_FORBIDDEN"
    assert step2_auth.audit[-1]["reason"] == "principal_type_not_allowed"

    # 4. Assert explicit unexercised capability inventory aligns with contract doc open items.
    assert "no case exercises it" in CONTRACT_DOC
    assert "Durable store." in CONTRACT_DOC
    assert "Credential delivery." in CONTRACT_DOC
    assert "Measured bounds." in CONTRACT_DOC
    assert set(UNEXERCISED_CAPABILITIES) == {
        "unexercised_by_st01_fixtures",
        "unexercised_offline_environment",
    }
    assert all(UNEXERCISED_CAPABILITIES[k] for k in UNEXERCISED_CAPABILITIES)
