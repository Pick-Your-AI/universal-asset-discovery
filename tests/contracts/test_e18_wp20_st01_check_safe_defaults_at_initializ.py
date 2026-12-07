"""Offline ST01 contract tests for safe defaults at initialization (UAD-E18-WP20-T01-ST01, #1384).

Exercises the parent T01 synthetic permission & audit-redaction verifier
(`tests/contracts/e18_wp20_verify_synthetic_permission_deci.py`) and parent fixture
(`tests/fixtures/security/e18-wp20-synthetic-policy-contracts.json`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp20-st01/check_safe_defaults_at_initializ.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Asserts deny-by-default across empty identity keyring, empty identity store,
    empty object/membership/enrollment stores, endpoint route boundary matrix,
    empty consent registry (passive discovery & compute participation), and
    unregistered/unopted-in audit roles.
  - Asserts `FixtureIoRecorder` records zero external I/O, zero production
    endpoint calls, zero credential file reads, and stable missing-permission
    reason codes.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live network, exec, or sleep call.
  - Fail-closed negative controls: blocked production endpoints, blocked
    credential file reads, blocked subprocess calls, rejected execution grades,
    three-collection catalog isolation, non-leaking problem documents, and ST01
    hygiene mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp20_verify_synthetic_permission_deci.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "security" / "e18-wp20-synthetic-policy-contracts.json"
)
AUTHORIZATION_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "security" / "authorization.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp20-st01"
    / "check_safe_defaults_at_initializ.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP20-T01-ST01.md"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp20_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_TEXT)
AUTHORIZATION_FIXTURE: dict[str, Any] = json.loads(
    AUTHORIZATION_FIXTURE_PATH.read_text(encoding="utf-8")
)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_TEXT)
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
FROZEN_NOW: datetime = V.parse_utc(FROZEN_CLOCK_UTC)
PRNG_SEED: int = int(ST01_FIXTURE["prng_seed"])
ALT_PRNG_SEED: int = int(ST01_FIXTURE["alternate_prng_seed"])


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _parse_strict_utc(value: Any) -> datetime | None:
    """Return timezone-aware UTC datetime only when explicit UTC offset/Z is present."""
    if not isinstance(value, str) or not value:
        return None
    if not (value.endswith("Z") or value.endswith("+00:00")):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate ST01 synthetic, PII-free, passive-only, approval, and clock invariants."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    if _parse_strict_utc(fixture.get("frozen_clock_utc")) is None:
        errors.append("frozen_clock_utc_must_be_utc")
    return errors


def _build_st01_init_components() -> dict[str, Any]:
    """Construct default-initialized empty stores, resolvers, engines, and sinks."""
    ctx = ST01_FIXTURE["synthetic_identity_context"]
    active_keyring = {
        "kid-active": V.SigningKeyRecord(
            kid="kid-active",
            secret=V.SIGNING_SECRET,
            not_before=FROZEN_NOW - timedelta(hours=1),
            expires_at=FROZEN_NOW + timedelta(hours=24),
        )
    }
    empty_identity_store = V.StubIdentityStore()
    resolver_with_key = V.PrincipalResolver(
        expected_issuer=ctx["issuer"],
        expected_audience=ctx["audience"],
        keyring=active_keyring,
        identity_store=empty_identity_store,
    )
    resolver_empty_keyring = V.PrincipalResolver(
        expected_issuer=ctx["issuer"],
        expected_audience=ctx["audience"],
        keyring={},
        identity_store=empty_identity_store,
    )
    engine = V.AuthorizationPolicyEngine(
        object_store=V.StubObjectStore(),
        membership_store=V.StubMembershipStore(),
        enrollment_store=V.StubEnrollmentStore(),
        now=FROZEN_NOW,
    )
    consent_registry = V.consent_mod.ConsentRegistry()
    audit_spec = json.loads(V.AUDIT_SPEC_PATH.read_text(encoding="utf-8"))
    audit_sink = V.audit_mod.InMemoryAuditSink(audit_spec)

    iat = int((FROZEN_NOW - timedelta(minutes=5)).timestamp())
    exp = int((FROZEN_NOW + timedelta(hours=1)).timestamp())
    signed_user_token = V.sign_identity_token(
        {
            "iss": ctx["issuer"],
            "aud": ctx["audience"],
            "principal_type": "interactive_user",
            "sub": ctx["subject_member_alpha"],
            "tenant_id": ctx["tenant_alpha"],
            "session_id": ctx["session_member_alpha"],
            "auth_method": "oidc",
            "scopes": ["tenant:read"],
            "iat": iat,
            "exp": exp,
        },
        kid="kid-active",
        secret=V.SIGNING_SECRET,
    )

    user_principal = V.InteractiveUserPrincipal(
        principal_id="user:synthetic-init",
        subject_id=ctx["subject_member_alpha"],
        tenant_id=ctx["tenant_alpha"],
        session_id=ctx["session_member_alpha"],
        auth_method="oidc",
        scopes=frozenset({"tenant:read"}),
        issuer=ctx["issuer"],
        audience=ctx["audience"],
        issued_at=FROZEN_NOW,
        expires_at=FROZEN_NOW + timedelta(hours=1),
    )
    collector_principal = V.CollectorServicePrincipal(
        principal_id="collector:synthetic-init",
        collector_id=ctx["subject_collector_alpha"],
        device_id=ctx["device_alpha_1"],
        tenant_id=ctx["tenant_alpha"],
        credential_id=ctx["credential_collector_alpha"],
        collector_type="boinc",
        scopes=frozenset({"ingest:write"}),
        issuer=ctx["issuer"],
        audience=ctx["audience"],
        issued_at=FROZEN_NOW,
        expires_at=FROZEN_NOW + timedelta(hours=1),
    )

    return {
        "ctx": ctx,
        "resolver_with_key": resolver_with_key,
        "resolver_empty_keyring": resolver_empty_keyring,
        "signed_user_token": signed_user_token,
        "engine": engine,
        "consent_registry": consent_registry,
        "audit_sink": audit_sink,
        "user_principal": user_principal,
        "collector_principal": collector_principal,
    }


def _evaluate_st01_init_check(
    check: Mapping[str, Any],
    components: Mapping[str, Any],
    recorder: Any,
) -> dict[str, Any]:
    """Execute one ST01 initialization check and record its denial reason code."""
    ctx = components["ctx"]
    kind = check["kind"]

    if kind == "identity_resolve_missing":
        try:
            components["resolver_with_key"].resolve(None, now=FROZEN_NOW)
            raise AssertionError("Empty resolver unexpectedly resolved None token")
        except V.IdentityResolutionError as err:
            recorder.record_denial_reason(err.audit_reason)
            envelope = V.normalize_error_envelope(err.to_error_envelope(ctx["request_id"]))
            V.validate_error_envelope(err.to_error_envelope(ctx["request_id"]))
            return {
                "check_id": check["check_id"],
                "decision": "denied",
                "code": err.error_code,
                "reason": err.audit_reason,
                "problem_document": envelope,
            }

    if kind == "identity_resolve_empty_keyring":
        try:
            components["resolver_empty_keyring"].resolve(
                components["signed_user_token"], now=FROZEN_NOW
            )
            raise AssertionError("Empty keyring unexpectedly resolved signed token")
        except V.IdentityResolutionError as err:
            recorder.record_denial_reason(err.audit_reason)
            envelope = V.normalize_error_envelope(err.to_error_envelope(ctx["request_id"]))
            return {
                "check_id": check["check_id"],
                "decision": "denied",
                "code": err.error_code,
                "reason": err.audit_reason,
                "problem_document": envelope,
            }

    if kind == "identity_resolve_empty_store":
        try:
            components["resolver_with_key"].resolve(
                components["signed_user_token"], now=FROZEN_NOW
            )
            raise AssertionError("Empty identity store unexpectedly resolved signed token")
        except V.IdentityResolutionError as err:
            recorder.record_denial_reason(err.audit_reason)
            envelope = V.normalize_error_envelope(err.to_error_envelope(ctx["request_id"]))
            return {
                "check_id": check["check_id"],
                "decision": "denied",
                "code": err.error_code,
                "reason": err.audit_reason,
                "problem_document": envelope,
            }

    if kind == "object_authorize":
        principal = (
            components["collector_principal"]
            if check["principal_kind"] == "collector_service"
            else components["user_principal"]
        )
        try:
            components["engine"].authorize_object(
                principal=principal,
                object_id=ctx["object_alpha_1"],
                action=check["action"],
            )
            raise AssertionError("Empty policy engine unexpectedly allowed object access")
        except V.PolicyDenied as denied:
            recorder.record_denial_reason(denied.audit_reason)
            problem = denied.to_problem(ctx["request_id"])
            return {
                "check_id": check["check_id"],
                "decision": "denied",
                "code": denied.code,
                "reason": denied.audit_reason,
                "problem_document": problem,
            }

    if kind == "endpoint_authorize":
        principal = (
            components["collector_principal"]
            if check["principal_kind"] == "collector_service"
            else components["user_principal"]
        )
        try:
            components["engine"].authorize_endpoint(
                principal=principal,
                method=check["method"],
                path=check["path"],
                context_tenant_id=ctx["tenant_alpha"],
            )
            raise AssertionError("Empty policy engine unexpectedly allowed endpoint access")
        except V.PolicyDenied as denied:
            recorder.record_denial_reason(denied.audit_reason)
            problem = denied.to_problem(ctx["request_id"])
            return {
                "check_id": check["check_id"],
                "decision": "denied",
                "code": denied.code,
                "reason": denied.audit_reason,
                "problem_document": problem,
            }

    if kind == "consent_evaluate":
        ev = components["consent_registry"].evaluate(
            V.consent_mod.EvaluationRequest(
                tenant_id=ctx["tenant_alpha"],
                purpose=check["purpose"],
                category=check["category"],
                policy_version=check["policy_version"],
                at=FROZEN_CLOCK_UTC,
                device_id=ctx["device_alpha_1"],
            )
        )
        recorder.record_denial_reason(ev.reason)
        return {
            "check_id": check["check_id"],
            "decision": ev.decision,
            "code": None,
            "reason": ev.reason,
            "problem_document": None,
        }

    if kind == "audit_query":
        try:
            components["audit_sink"].query(
                V.audit_mod.AuditPrincipal(
                    role=check["audit_role"],
                    actor_id="synthetic-actor-init",
                    tenant_id=ctx["tenant_alpha"],
                    opt_in_signed=bool(check.get("opt_in_signed", False)),
                )
            )
            raise AssertionError("Default audit sink unexpectedly allowed restricted query")
        except V.audit_mod.AuditError as err:
            recorder.record_denial_reason(err.code.value)
            return {
                "check_id": check["check_id"],
                "decision": "denied",
                "code": None,
                "reason": err.code.value,
                "problem_document": None,
                "sanitized_error": err.to_sanitized_dict(),
            }

    raise AssertionError(f"Unsupported ST01 check kind: {kind!r}")


def _run_st01_checks_with_ticks(
    checks: list[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], Any]:
    """Run ST01 initialization checks inside FixtureIoRecorder with monotonic ticks."""
    start_tick = int(ST01_FIXTURE["logical_tick_start"])
    tick_step = int(ST01_FIXTURE["tick_step"])
    records: list[dict[str, Any]] = []

    with V.FixtureIoRecorder() as recorder:
        components = _build_st01_init_components()
        for idx, check in enumerate(checks):
            outcome = _evaluate_st01_init_check(check, components, recorder)
            records.append(
                {
                    "logical_tick": start_tick + idx * tick_step,
                    "timestamp_utc": FROZEN_CLOCK_UTC,
                    **outcome,
                }
            )

    return records, recorder


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str) -> Callable[..., Any]:
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    orig_socket_cls = socket.socket

    class _GuardedSocket(orig_socket_cls):  # type: ignore[misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            attempted.append("socket.socket")
            raise AssertionError(
                f"Offline ST01 test attempted forbidden call: socket.socket{args!r}"
            )

        def connect(self, address: Any) -> None:
            attempted.append("socket.socket.connect")
            raise AssertionError(
                f"Offline ST01 test attempted forbidden call: socket.socket.connect({address!r})"
            )

        def connect_ex(self, address: Any) -> int:
            attempted.append("socket.socket.connect_ex")
            raise AssertionError(
                f"Offline ST01 test attempted forbidden call: socket.socket.connect_ex({address!r})"
            )

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(orig_socket_cls, "connect", _trap("socket.socket.connect"))
    monkeypatch.setattr(orig_socket_cls, "connect_ex", _trap("socket.socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _trap("socket.getaddrinfo"))
    monkeypatch.setattr(socket, "socket", _GuardedSocket)
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, hygiene, and repo boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert AUTHORIZATION_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP20-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP20-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP20"
    assert ST01_FIXTURE["issue"] == 1384
    assert ST01_FIXTURE["parent_issue"] == 1362
    assert ST01_FIXTURE["epic_issue"] == 1341
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["contains_live_user_or_device_data"] is False
    assert ST01_FIXTURE["no_adversarial_workflows"] is True
    assert ST01_FIXTURE["no_live_target_tests"] is True
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    assert LOCAL_HOME_PATH_RE.search(ST01_FIXTURE_TEXT) is None
    assert LOCAL_HOME_PATH_RE.search(Path(__file__).read_text(encoding="utf-8")) is None
    assert V.audit_output_contains_sensitive_markers(ST01_FIXTURE, allow_operator_fields=True) == []


# ---------------------------------------------------------------------------
# 2. Positive controls: deny-by-default initialization, zero I/O, determinism
# ---------------------------------------------------------------------------


def test_safe_defaults_at_initialization_deny_all_with_zero_external_io() -> None:
    expected_checks = ST01_FIXTURE["safe_initialization_defaults"]["checks"]
    records, recorder = _run_st01_checks_with_ticks(expected_checks)

    assert recorder.external_io_count == 0
    assert recorder.network_attempts == []
    assert recorder.subprocess_attempts == []
    assert recorder.credential_file_reads == []
    assert recorder.production_endpoint_calls == []

    assert len(records) == len(expected_checks)
    for idx, (actual, expected) in enumerate(zip(records, expected_checks)):
        assert actual["logical_tick"] == idx
        assert actual["timestamp_utc"] == FROZEN_CLOCK_UTC
        assert actual["check_id"] == expected["check_id"]
        assert actual["decision"] == expected["expected_decision"]
        assert actual["reason"] == expected["expected_reason"]
        if "expected_code" in expected:
            assert actual["code"] == expected["expected_code"]

        problem_doc = actual["problem_document"]
        if problem_doc is not None:
            assert problem_doc["details"] == {}
            assert actual["reason"] not in json.dumps(problem_doc)
            assert V.audit_output_contains_sensitive_markers(problem_doc) == []

        sanitized_err = actual.get("sanitized_error")
        if sanitized_err is not None:
            assert sanitized_err["details"] == {}
            assert V.audit_output_contains_sensitive_markers(sanitized_err) == []

    assert recorder.missing_permission_reason_codes == [
        c["expected_reason"] for c in expected_checks
    ]


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["route_boundary_default_deny_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["route_boundary_default_deny_cases"]],
)
def test_route_boundary_denies_by_default_with_zero_external_io(
    case: Mapping[str, Any],
) -> None:
    with V.FixtureIoRecorder() as recorder:
        decision = V.authorize_route(
            principal_kind=V.PrincipalKind(case["principal_kind"]),
            scopes=frozenset(case["scopes"]),
            method=case["method"],
            path=case["path"],
            principal_tenant_id=case["principal_tenant_id"],
            context_tenant_id=case["context_tenant_id"],
        )
        if not decision.allowed:
            recorder.record_denial_reason(decision.reason)

    assert recorder.external_io_count == 0
    assert decision.allowed is case["expected_allowed"]
    assert decision.code == case["expected_code"]
    assert decision.reason == case["expected_reason"]
    assert recorder.missing_permission_reason_codes == [case["expected_reason"]]


def test_prng_order_independence_and_canonical_sha256_determinism() -> None:
    checks = ST01_FIXTURE["safe_initialization_defaults"]["checks"]
    run_a, rec_a = _run_st01_checks_with_ticks(checks)
    run_b, rec_b = _run_st01_checks_with_ticks(checks)

    assert _canonical_json(run_a) == _canonical_json(run_b)
    assert _sha256_digest(run_a) == _sha256_digest(run_b)
    assert rec_a.missing_permission_reason_codes == rec_b.missing_permission_reason_codes

    shuffled_1 = list(checks)
    random.Random(PRNG_SEED).shuffle(shuffled_1)
    run_shuffled_1, _ = _run_st01_checks_with_ticks(shuffled_1)

    shuffled_2 = list(checks)
    random.Random(ALT_PRNG_SEED).shuffle(shuffled_2)
    run_shuffled_2, _ = _run_st01_checks_with_ticks(shuffled_2)

    by_id_baseline = {
        r["check_id"]: {
            "decision": r["decision"],
            "code": r["code"],
            "reason": r["reason"],
            "problem_document": r["problem_document"],
        }
        for r in run_a
    }
    by_id_s1 = {
        r["check_id"]: {
            "decision": r["decision"],
            "code": r["code"],
            "reason": r["reason"],
            "problem_document": r["problem_document"],
        }
        for r in run_shuffled_1
    }
    by_id_s2 = {
        r["check_id"]: {
            "decision": r["decision"],
            "code": r["code"],
            "reason": r["reason"],
            "problem_document": r["problem_document"],
        }
        for r in run_shuffled_2
    }
    assert _sha256_digest(by_id_baseline) == _sha256_digest(by_id_s1)
    assert _sha256_digest(by_id_baseline) == _sha256_digest(by_id_s2)


def test_parent_verifier_alignment_at_frozen_st01_clock() -> None:
    adapted_parent = copy.deepcopy(PARENT_FIXTURE)
    adapted_parent["now"] = FROZEN_CLOCK_UTC
    for case in adapted_parent["table_driven_permission_cases"]:
        if "membership_override" in case and "expires_at" in case["membership_override"]:
            case["membership_override"]["expires_at"] = FROZEN_CLOCK_UTC
        if "enrollment_override" in case and "expires_at" in case["enrollment_override"]:
            case["enrollment_override"]["expires_at"] = FROZEN_CLOCK_UTC
    for grant in adapted_parent["consent_policy"]["grants"]:
        grant["effective_at"] = "2026-01-01T00:00:00Z"
        if "expires_at" in grant:
            grant["expires_at"] = FROZEN_CLOCK_UTC
        if "withdrawn_at" in grant:
            grant["withdrawn_at"] = FROZEN_CLOCK_UTC
    for case in adapted_parent["consent_policy"]["cases"]:
        case["request"]["at"] = FROZEN_CLOCK_UTC

    verifier = V.SyntheticPolicyContractVerifier(
        fixture=adapted_parent,
        authorization_fixture=AUTHORIZATION_FIXTURE,
        execution_grade="offline-synthetic",
    )
    summary = verifier.verify_all()

    assert summary["valid"] is True, summary
    assert summary["errors"] == []
    assert summary["external_io_count"] == 0
    assert summary["init_checks_verified"] == len(
        PARENT_FIXTURE["safe_initialization_defaults"]["checks"]
    )
    assert summary["authorization_matrix_cases_verified"] == len(
        AUTHORIZATION_FIXTURE["cases"]
    )


def test_passive_discovery_consent_never_authorizes_compute_at_frozen_clock() -> None:
    ctx = ST01_FIXTURE["synthetic_identity_context"]
    passive_grant = V.consent_mod.grant_from_dict(
        {
            "grant_id": "g-st01-passive-alpha",
            "schema_version": "1.0.0",
            "tenant_id": ctx["tenant_alpha"],
            "actor": ctx["subject_member_alpha"],
            "purpose": "passive_discovery",
            "category": "hardware",
            "policy_version": "2026-01",
            "effective_at": "2026-01-01T00:00:00Z",
            "device_id": ctx["device_alpha_1"],
        }
    )
    registry = V.consent_mod.ConsentRegistry([passive_grant])

    with V.FixtureIoRecorder() as recorder:
        passive_eval = registry.evaluate(
            V.consent_mod.EvaluationRequest(
                tenant_id=ctx["tenant_alpha"],
                purpose="passive_discovery",
                category="hardware",
                policy_version="2026-01",
                at=FROZEN_CLOCK_UTC,
                device_id=ctx["device_alpha_1"],
            )
        )
        compute_eval = registry.evaluate(
            V.consent_mod.EvaluationRequest(
                tenant_id=ctx["tenant_alpha"],
                purpose="compute_participation",
                category="compute",
                policy_version="2026-01",
                at=FROZEN_CLOCK_UTC,
                device_id=ctx["device_alpha_1"],
            )
        )
        recorder.record_denial_reason(compute_eval.reason)

    assert recorder.external_io_count == 0
    assert passive_eval.decision == "allowed"
    assert passive_eval.reason == "consent_active"
    assert compute_eval.decision == "denied"
    assert compute_eval.reason == "no_inventory_grant_authorizes_work_execution"
    assert recorder.missing_permission_reason_codes == [
        "no_inventory_grant_authorizes_work_execution"
    ]


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ctrl",
    ST01_FIXTURE["negative_controls"]["blocked_production_endpoints"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]["blocked_production_endpoints"]],
)
def test_negative_control_blocked_production_endpoints_recorded(
    ctrl: Mapping[str, Any],
) -> None:
    with V.FixtureIoRecorder() as recorder:
        with pytest.raises(PermissionError, match=ctrl["expected_message_substring"]):
            kind = ctrl["kind"]
            if kind == "socket_create_connection":
                socket.create_connection((ctrl["host"], int(ctrl["port"])), timeout=1)
            elif kind == "socket_connect":
                socket.socket.connect(object(), (ctrl["host"], int(ctrl["port"])))
            elif kind == "urllib_urlopen":
                urllib.request.urlopen(ctrl["url"])
            else:
                raise AssertionError(f"Unknown endpoint control kind: {kind!r}")

    assert recorder.external_io_count == 2
    assert len(recorder.network_attempts) == 1
    assert len(recorder.production_endpoint_calls) == 1


@pytest.mark.parametrize(
    "ctrl",
    ST01_FIXTURE["negative_controls"]["blocked_credential_file_reads"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]["blocked_credential_file_reads"]],
)
def test_negative_control_blocked_credential_file_reads_recorded(
    ctrl: Mapping[str, Any],
) -> None:
    with V.FixtureIoRecorder() as recorder:
        with pytest.raises(PermissionError, match=ctrl["expected_message_substring"]):
            open(ctrl["path"], encoding="utf-8")

    assert recorder.external_io_count == 1
    assert recorder.credential_file_reads == [ctrl["path"]]


@pytest.mark.parametrize(
    "ctrl",
    ST01_FIXTURE["negative_controls"]["blocked_subprocess_calls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]["blocked_subprocess_calls"]],
)
def test_negative_control_blocked_subprocess_calls_recorded(
    ctrl: Mapping[str, Any],
) -> None:
    with V.FixtureIoRecorder() as recorder:
        with pytest.raises(PermissionError, match=ctrl["expected_message_substring"]):
            kind = ctrl["kind"]
            if kind == "subprocess_run":
                subprocess.run(ctrl["argv"], check=False)
            elif kind == "subprocess_popen":
                subprocess.Popen(ctrl["argv"])
            else:
                raise AssertionError(f"Unknown subprocess control kind: {kind!r}")

    assert recorder.external_io_count == 1
    assert len(recorder.subprocess_attempts) == 1


@pytest.mark.parametrize(
    "bad_grade",
    ST01_FIXTURE["negative_controls"]["rejected_execution_grades"],
)
def test_negative_control_unapproved_execution_grades_fail_closed(
    bad_grade: str,
) -> None:
    with pytest.raises(V.UnsupportedPolicyInputError) as exc_info:
        V.SyntheticPolicyContractVerifier(
            fixture=PARENT_FIXTURE,
            authorization_fixture=AUTHORIZATION_FIXTURE,
            execution_grade=bad_grade,
        )
    assert exc_info.value.reason_code == "unsupported_execution_grade_or_live_target"
    assert exc_info.value.unverified_fields == ["execution_grade_attestation"]


@pytest.mark.parametrize("collection", ["hardware_catalog", "software_catalog"])
@pytest.mark.parametrize(
    "unit_key",
    ST01_FIXTURE["negative_controls"]["rejected_catalog_unit_keys"],
)
def test_negative_control_catalog_collections_reject_unit_identifiers(
    collection: str, unit_key: str
) -> None:
    record = {"catalog_id": "cat-st01-synthetic-001", unit_key: "synthetic-unit-marker"}
    with pytest.raises(V.UnsupportedPolicyInputError) as exc_info:
        V.validate_collection_boundary(collection, record)
    assert exc_info.value.reason_code == "catalog_unit_identifier_prohibited"


@pytest.mark.parametrize(
    "mutation",
    ST01_FIXTURE["negative_controls"]["hygiene_mutations"],
    ids=[m["control_id"] for m in ST01_FIXTURE["negative_controls"]["hygiene_mutations"]],
)
def test_negative_control_hygiene_mutations_rejected(
    mutation: Mapping[str, Any],
) -> None:
    mutated = copy.deepcopy(ST01_FIXTURE)
    mutated.update(mutation["patch"])
    errors = _verify_st01_hygiene(mutated)
    assert mutation["expected_error"] in errors


def test_negative_control_spy_blocks_os_system_and_time_sleep(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    with pytest.raises(AssertionError, match="forbidden call: os.system"):
        os.system("echo synthetic")
    with pytest.raises(AssertionError, match="forbidden call: time.sleep"):
        time.sleep(0.01)
    assert _spy_forbid_network_exec_and_sleep == ["os.system", "time.sleep"]
