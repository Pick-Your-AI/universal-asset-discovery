"""Offline contract tests for UAD-E07-WP13-T01-ST01 (#550).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/consent-management.json`` against
``services/api/user-data/consent-management/consent_management.py`` and
validates every planned positive, negative/refusal, and boundary/edge case:

- All 13 documented ST01 cases (``case_active_grant_allows_scoped_collection``
  through ``case_withdrawal_retains_historical_grant_record``) replay cleanly
  with exact expected decision, disposition reason, output contract shape,
  tenant-scoped evidence, and historical retention
- Withdrawal boundary race fails closed at exact ``withdrawn_at`` (and in
  equivalent non-UTC offsets), while timestamps strictly before withdrawal
  remain valid
- Effective and expiration boundaries follow half-open ``[effective_at,
  expires_at)`` and ``[effective_at, withdrawn_at)`` semantics
- Scope mismatches (device-scoped vs tenant-wide, unknown device, undeclared
  purpose/category) fail closed
- Passive discovery / inventory grants never authorize compute work execution
  (``no_inventory_grant_authorizes_work_execution``); compute requires explicit
  ``compute_participation`` opt-in
- Revised policy notices fail closed (``revised_notice_requires_reconsent``)
  until re-consent, respecting documented denial disposition priority
- Cross-tenant isolation prevents foreign grants from ever matching or
  appearing in ``evidence.matching_grant_ids``
- Withdrawal retains historical grant records without deletion

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "services" / "api" / "user-data").is_dir(), "services/api/user-data marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "consent-management.json"
MODULE_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
)
PARENT_TEST_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "test_consent_management.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "consent-management.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP13-T01-ST01.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CM_MOD = _load_module("uad_e07_wp13_t01_consent_management", MODULE_PATH)

CONTRACT_VERSION: str = _CM_MOD.CONTRACT_VERSION
PURPOSE_RULES: dict[str, dict[str, Any]] = _CM_MOD.PURPOSE_RULES
ConsentRegistry = _CM_MOD.ConsentRegistry
Evaluation = _CM_MOD.Evaluation
EvaluationRequest = _CM_MOD.EvaluationRequest
Grant = _CM_MOD.Grant
grant_from_dict = _CM_MOD.grant_from_dict
load_fixture = _CM_MOD.load_fixture
run_fixture_cases = _CM_MOD.run_fixture_cases

REASON_CONSENT_ACTIVE: str = _CM_MOD.REASON_CONSENT_ACTIVE
REASON_EXPLICIT_OPT_IN_ACTIVE: str = _CM_MOD.REASON_EXPLICIT_OPT_IN_ACTIVE
REASON_MISSING_CONSENT: str = _CM_MOD.REASON_MISSING_CONSENT
REASON_EXPIRED_CONSENT: str = _CM_MOD.REASON_EXPIRED_CONSENT
REASON_WITHDRAWN_CONSENT: str = _CM_MOD.REASON_WITHDRAWN_CONSENT
REASON_SCOPE_MISMATCH: str = _CM_MOD.REASON_SCOPE_MISMATCH
REASON_CATEGORY_NOT_AUTHORIZED: str = _CM_MOD.REASON_CATEGORY_NOT_AUTHORIZED
REASON_NO_INVENTORY_WORK_AUTH: str = _CM_MOD.REASON_NO_INVENTORY_WORK_AUTH
REASON_REVISED_NOTICE: str = _CM_MOD.REASON_REVISED_NOTICE
REASON_UNKNOWN_PURPOSE: str = _CM_MOD.REASON_UNKNOWN_PURPOSE
REASON_NOT_YET_EFFECTIVE: str = _CM_MOD.REASON_NOT_YET_EFFECTIVE

VALID_DISPOSITION_CODES = frozenset(
    {
        REASON_CONSENT_ACTIVE,
        REASON_EXPLICIT_OPT_IN_ACTIVE,
        REASON_MISSING_CONSENT,
        REASON_EXPIRED_CONSENT,
        REASON_WITHDRAWN_CONSENT,
        REASON_SCOPE_MISMATCH,
        REASON_CATEGORY_NOT_AUTHORIZED,
        REASON_NO_INVENTORY_WORK_AUTH,
        REASON_REVISED_NOTICE,
        REASON_UNKNOWN_PURPOSE,
        REASON_NOT_YET_EFFECTIVE,
    }
)

EXPECTED_CASE_IDS = (
    "case_active_grant_allows_scoped_collection",
    "case_missing_consent_denied",
    "case_expired_consent_denied",
    "case_withdrawn_consent_denied",
    "case_withdrawal_boundary_race_fails_closed",
    "case_device_scope_mismatch_denied",
    "case_compute_category_denied_for_passive_purpose",
    "case_inventory_grant_does_not_authorize_work_execution",
    "case_compute_opt_in_allows_work_execution",
    "case_revised_notice_denied_until_reconsent",
    "case_unknown_purpose_denied",
    "case_cross_tenant_scope_never_matches",
    "case_withdrawal_retains_historical_grant_record",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]+"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"\brk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"[^0-9a-fA-F][0-9a-fA-F]{32}[^0-9a-fA-F]"),
)

FIXTURE_DATA: dict[str, Any] = load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
GRANTS_BY_ID: dict[str, dict[str, Any]] = {g["grant_id"]: g for g in FIXTURE_DATA["grants"]}

TENANT_A = "a1111111-1111-4111-8111-111111111111"
TENANT_B = "b2222222-2222-4222-8222-222222222222"
TENANT_SYNTHETIC_C = "c3333333-3333-4333-8333-333333333333"
DEVICE_D1 = "d1d1d1d1-1111-4111-8111-111111111111"
DEVICE_D2 = "d2d2d2d2-2222-4222-8222-222222222222"
DEVICE_D3 = "d3d3d3d3-3333-4333-8333-333333333333"
DEVICE_D5 = "d5d5d5d5-5555-4555-8555-555555555555"
NOTICE_2026_01 = "notice-2026-01"
NOTICE_2025_12 = "notice-2025-12"


def _build_registry(fixture: dict[str, Any] | None = None) -> ConsentRegistry:
    src = fixture or FIXTURE_DATA
    return ConsentRegistry([grant_from_dict(g) for g in src["grants"]])


def _make_synthetic_grant(**overrides: Any) -> Grant:
    data: dict[str, Any] = {
        "grant_id": "g-synthetic-example-1",
        "schema_version": "1.0.0",
        "tenant_id": TENANT_SYNTHETIC_C,
        "actor": "subject-synthetic-test-1",
        "purpose": "passive_discovery",
        "category": "hardware",
        "policy_version": NOTICE_2026_01,
        "effective_at": "2026-01-01T00:00:00Z",
        "device_id": DEVICE_D1,
        "expires_at": None,
        "withdrawn_at": None,
    }
    data.update(overrides)
    return grant_from_dict(data)


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    bad = imported & FORBIDDEN_OFFLINE_IMPORTS
    assert not bad, f"forbidden offline/network import in {path}: {sorted(bad)}"


def test_module_and_tests_are_stdlib_only_offline() -> None:
    for py_path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__).resolve()):
        _assert_no_forbidden_imports(py_path)


def test_fixture_and_artifacts_synthetic_only_no_secrets() -> None:
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

    for artifact in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH, Path(__file__).resolve()):
        text = artifact.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like match {pattern.pattern!r} in {artifact}"

    for grant in FIXTURE_DATA["grants"]:
        assert UUID_RE.fullmatch(grant["tenant_id"]), grant["grant_id"]
        if grant["device_id"] is not None:
            assert UUID_RE.fullmatch(grant["device_id"]), grant["grant_id"]
        assert "synthetic" in grant["actor"].lower(), grant["grant_id"]


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["issue_refs"] == ["UAD-E07-WP13-T01", "UAD-E07-WP13-T01-ST01"]
    assert set(FIXTURE_DATA["input_contract"].keys()) == {"grant", "evaluation_request"}
    assert set(FIXTURE_DATA["output_contract"].keys()) == {"decision", "reason", "evidence"}
    assert FIXTURE_DATA["purpose_rules"] == PURPOSE_RULES

    for grant_dict in FIXTURE_DATA["grants"]:
        grant = grant_from_dict(grant_dict)
        assert grant.schema_version == CONTRACT_VERSION
        assert grant.purpose in PURPOSE_RULES
        assert grant.category in PURPOSE_RULES[grant.purpose]["categories"]

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in consent-management.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "consent-management.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "consent-management.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"


def test_fixture_digest_and_replay_determinism() -> None:
    digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)

    first_run = run_fixture_cases(FIXTURE_PATH)
    second_run = run_fixture_cases(FIXTURE_PATH)
    assert first_run == second_run
    assert len(first_run) == len(EXPECTED_CASE_IDS)
    failures = [entry for entry in first_run if not entry["pass"]]
    assert not failures, f"fixture replay failures: {failures}"


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    registry = _build_registry()
    runner_results = {entry["case_id"]: entry for entry in run_fixture_cases(FIXTURE_PATH)}
    runner_entry = runner_results[case_id]
    assert runner_entry["pass"] is True

    if case.get("kind") == "history_retention":
        grant = registry.history(case["grant_id"])
        assert grant is not None, case_id
        assert grant.withdrawn_at == case["expected"]["withdrawn_at"], case_id
        assert runner_entry["retained"] is case["expected"]["retained"]
        assert runner_entry["withdrawn_at"] == case["expected"]["withdrawn_at"]
        return

    request = EvaluationRequest(**case["request"])
    evaluation = registry.evaluate(request)
    expected = case["expected"]

    assert isinstance(evaluation, Evaluation)
    assert evaluation.decision in {"allowed", "denied"}
    assert evaluation.decision == expected["decision"], case_id
    assert evaluation.reason in VALID_DISPOSITION_CODES, case_id
    assert evaluation.reason == expected["reason"], case_id

    evidence = evaluation.evidence
    assert set(evidence.keys()) == {
        "tenant_id",
        "purpose",
        "category",
        "policy_version",
        "matching_grant_ids",
        "history_retained",
    }
    assert evidence["tenant_id"] == request.tenant_id
    assert evidence["purpose"] == request.purpose
    assert evidence["category"] == request.category
    assert evidence["policy_version"] == request.policy_version
    assert isinstance(evidence["matching_grant_ids"], list)
    assert evidence["history_retained"] is bool(evidence["matching_grant_ids"])

    for gid in evidence["matching_grant_ids"]:
        assert GRANTS_BY_ID[gid]["tenant_id"] == request.tenant_id, (
            f"{case_id}: cross-tenant grant {gid} leaked into evidence"
        )

    constraint = case.get("evidence_constraint", {})
    for forbidden_id in constraint.get("forbidden_grant_ids", []):
        assert forbidden_id not in evidence["matching_grant_ids"], case_id

    assert runner_entry["decision"] == evaluation.decision
    assert runner_entry["reason"] == evaluation.reason
    assert runner_entry["evidence"] == evaluation.evidence


def test_withdrawal_boundary_race_and_retain_mutation() -> None:
    registry = _build_registry()

    # Before withdrawal instant (including sub-second boundary): active.
    for instant in ("2026-01-31T23:59:59Z", "2026-01-31T23:59:59.999999Z"):
        res = registry.evaluate(
            EvaluationRequest(
                tenant_id=TENANT_A,
                purpose="passive_discovery",
                category="software",
                policy_version=NOTICE_2026_01,
                at=instant,
                device_id=DEVICE_D1,
            )
        )
        assert res.decision == "allowed"
        assert res.reason == REASON_CONSENT_ACTIVE
        assert res.evidence["matching_grant_ids"] == ["g-withdrawn-software-t1"]

    # At exact withdrawal instant and after: fails closed; history retained.
    for instant in (
        "2026-02-01T00:00:00Z",
        "2026-02-01T00:00:00+00:00",
        "2026-02-01T01:00:00+01:00",
        "2026-02-01T00:00:01Z",
    ):
        res = registry.evaluate(
            EvaluationRequest(
                tenant_id=TENANT_A,
                purpose="passive_discovery",
                category="software",
                policy_version=NOTICE_2026_01,
                at=instant,
                device_id=DEVICE_D1,
            )
        )
        assert res.decision == "denied"
        assert res.reason == REASON_WITHDRAWN_CONSENT
        assert res.evidence["matching_grant_ids"] == ["g-withdrawn-software-t1"]
        assert res.evidence["history_retained"] is True

    # Mutating via withdraw() preserves record and cuts off at withdrawn_at.
    registry.withdraw("g-active-hardware-d1", "2026-03-01T00:00:00Z")
    retained = registry.history("g-active-hardware-d1")
    assert retained is not None
    assert retained.withdrawn_at == "2026-03-01T00:00:00Z"

    before_withdraw = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2026-02-28T23:59:59Z",
            device_id=DEVICE_D1,
        )
    )
    assert before_withdraw.decision == "allowed"
    assert before_withdraw.reason == REASON_CONSENT_ACTIVE

    at_withdraw = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2026-03-01T00:00:00Z",
            device_id=DEVICE_D1,
        )
    )
    assert at_withdraw.decision == "denied"
    assert at_withdraw.reason == REASON_WITHDRAWN_CONSENT


def test_effective_and_expiration_boundaries() -> None:
    registry = _build_registry()

    # Before effective_at -> consent_not_yet_effective.
    too_early = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2025-12-31T23:59:59Z",
            device_id=DEVICE_D1,
        )
    )
    assert too_early.decision == "denied"
    assert too_early.reason == REASON_NOT_YET_EFFECTIVE
    assert too_early.evidence["matching_grant_ids"] == ["g-active-hardware-d1"]

    # At exact effective_at (including non-UTC equivalent offset) -> allowed.
    for instant in ("2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00"):
        exact_start = registry.evaluate(
            EvaluationRequest(
                tenant_id=TENANT_A,
                purpose="passive_discovery",
                category="hardware",
                policy_version=NOTICE_2026_01,
                at=instant,
                device_id=DEVICE_D1,
            )
        )
        assert exact_start.decision == "allowed"
        assert exact_start.reason == REASON_CONSENT_ACTIVE

    # Expiration boundary on g-expired-hardware-d3 (expires_at = 2026-01-15T00:00:00Z).
    before_expiry = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2026-01-14T23:59:59Z",
            device_id=DEVICE_D3,
        )
    )
    assert before_expiry.decision == "allowed"
    assert before_expiry.reason == REASON_CONSENT_ACTIVE

    for expired_instant in ("2026-01-15T00:00:00Z", "2026-01-15T00:00:01Z"):
        expired = registry.evaluate(
            EvaluationRequest(
                tenant_id=TENANT_A,
                purpose="passive_discovery",
                category="hardware",
                policy_version=NOTICE_2026_01,
                at=expired_instant,
                device_id=DEVICE_D3,
            )
        )
        assert expired.decision == "denied"
        assert expired.reason == REASON_EXPIRED_CONSENT
        assert expired.evidence["matching_grant_ids"] == ["g-expired-hardware-d3"]


def test_denial_disposition_priority_ordering() -> None:
    """Priority: revised notice > withdrawn > expired > not yet effective."""
    req = EvaluationRequest(
        tenant_id=TENANT_SYNTHETIC_C,
        purpose="passive_discovery",
        category="hardware",
        policy_version=NOTICE_2026_01,
        at="2026-02-10T00:00:00Z",
        device_id=DEVICE_D1,
    )

    # 1. Revised notice beats withdrawn, expired, and not-yet-effective.
    r1 = ConsentRegistry(
        [
            _make_synthetic_grant(
                grant_id="g-syn-revised-1",
                policy_version=NOTICE_2025_12,
                effective_at="2026-03-01T00:00:00Z",
                expires_at="2026-01-10T00:00:00Z",
                withdrawn_at="2026-01-05T00:00:00Z",
            )
        ]
    ).evaluate(req)
    assert (r1.decision, r1.reason) == ("denied", REASON_REVISED_NOTICE)

    # 2. Withdrawn beats expired and not-yet-effective when notice matches.
    r2 = ConsentRegistry(
        [
            _make_synthetic_grant(
                grant_id="g-syn-withdrawn-2",
                policy_version=NOTICE_2026_01,
                effective_at="2026-03-01T00:00:00Z",
                expires_at="2026-01-10T00:00:00Z",
                withdrawn_at="2026-01-05T00:00:00Z",
            )
        ]
    ).evaluate(req)
    assert (r2.decision, r2.reason) == ("denied", REASON_WITHDRAWN_CONSENT)

    # 3. Expired beats not-yet-effective when notice matches and not withdrawn.
    r3 = ConsentRegistry(
        [
            _make_synthetic_grant(
                grant_id="g-syn-expired-3",
                policy_version=NOTICE_2026_01,
                effective_at="2026-03-01T00:00:00Z",
                expires_at="2026-01-10T00:00:00Z",
                withdrawn_at=None,
            )
        ]
    ).evaluate(req)
    assert (r3.decision, r3.reason) == ("denied", REASON_EXPIRED_CONSENT)

    # 4. Not yet effective when notice matches and neither withdrawn nor expired.
    r4 = ConsentRegistry(
        [
            _make_synthetic_grant(
                grant_id="g-syn-future-4",
                policy_version=NOTICE_2026_01,
                effective_at="2026-03-01T00:00:00Z",
                expires_at=None,
                withdrawn_at=None,
            )
        ]
    ).evaluate(req)
    assert (r4.decision, r4.reason) == ("denied", REASON_NOT_YET_EFFECTIVE)


def test_work_execution_and_purpose_category_guards() -> None:
    registry = _build_registry()

    # Compute participation denied for undeclared category hardware/software.
    for bad_category in ("hardware", "software", "synthetic_unknown"):
        res = registry.evaluate(
            EvaluationRequest(
                tenant_id=TENANT_A,
                purpose="compute_participation",
                category=bad_category,
                policy_version=NOTICE_2026_01,
                at="2026-02-10T12:00:00Z",
                device_id=DEVICE_D1,
            )
        )
        assert (res.decision, res.reason) == ("denied", REASON_CATEGORY_NOT_AUTHORIZED)
        assert res.evidence["matching_grant_ids"] == []

    # Passive discovery with unknown category fails closed.
    res_unknown_cat = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="telemetry_placeholder",
            policy_version=NOTICE_2026_01,
            at="2026-02-10T12:00:00Z",
            device_id=DEVICE_D1,
        )
    )
    assert (res_unknown_cat.decision, res_unknown_cat.reason) == (
        "denied",
        REASON_CATEGORY_NOT_AUTHORIZED,
    )

    # Active inventory grant on D2 triggers no_inventory_grant_authorizes_work_execution.
    inv_only = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="compute_participation",
            category="compute",
            policy_version=NOTICE_2026_01,
            at="2026-02-10T12:00:00Z",
            device_id=DEVICE_D2,
        )
    )
    assert (inv_only.decision, inv_only.reason) == ("denied", REASON_NO_INVENTORY_WORK_AUTH)
    assert inv_only.evidence["matching_grant_ids"] == ["g-old-notice-hardware-d2"]

    # Expired inventory grant on D3 cannot trigger no_inventory_grant_authorizes_work_execution;
    # fails closed with missing_consent.
    expired_inv = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="compute_participation",
            category="compute",
            policy_version=NOTICE_2026_01,
            at="2026-02-10T12:00:00Z",
            device_id=DEVICE_D3,
        )
    )
    assert (expired_inv.decision, expired_inv.reason) == ("denied", REASON_MISSING_CONSENT)
    assert expired_inv.evidence["matching_grant_ids"] == []

    # Withdrawing compute opt-in on D1 stops work execution while passive hardware grant remains active.
    registry.withdraw("g-compute-optin-d1", "2026-02-15T00:00:00Z")
    compute_after = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="compute_participation",
            category="compute",
            policy_version=NOTICE_2026_01,
            at="2026-02-15T00:00:00Z",
            device_id=DEVICE_D1,
        )
    )
    assert compute_after.decision == "denied"
    assert compute_after.reason == REASON_NO_INVENTORY_WORK_AUTH
    assert compute_after.evidence["matching_grant_ids"] == ["g-active-hardware-d1"]

    passive_after = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2026-02-15T00:00:00Z",
            device_id=DEVICE_D1,
        )
    )
    assert (passive_after.decision, passive_after.reason) == ("allowed", REASON_CONSENT_ACTIVE)


def test_tenant_wide_vs_device_scoped_and_cross_tenant_isolation() -> None:
    registry = _build_registry()

    # Tenant B has a tenant-wide software grant (device_id=None), which covers any device in Tenant B.
    for dev in (None, DEVICE_D1, DEVICE_D5):
        res_b = registry.evaluate(
            EvaluationRequest(
                tenant_id=TENANT_B,
                purpose="passive_discovery",
                category="software",
                policy_version=NOTICE_2026_01,
                at="2026-02-10T12:00:00Z",
                device_id=dev,
            )
        )
        assert (res_b.decision, res_b.reason) == ("allowed", REASON_CONSENT_ACTIVE)
        assert res_b.evidence["matching_grant_ids"] == ["g-tenant2-software"]

    # Tenant A requesting device_id=None for hardware has only device-scoped grants -> scope_mismatch.
    res_a_none = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2026-02-10T12:00:00Z",
            device_id=None,
        )
    )
    assert (res_a_none.decision, res_a_none.reason) == ("denied", REASON_SCOPE_MISMATCH)
    assert "g-tenant2-software" not in res_a_none.evidence["matching_grant_ids"]

    # Tenant B requesting compute on DEVICE_D1 cannot match Tenant A's g-compute-optin-d1.
    res_b_compute = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_B,
            purpose="compute_participation",
            category="compute",
            policy_version=NOTICE_2026_01,
            at="2026-02-10T12:00:00Z",
            device_id=DEVICE_D1,
        )
    )
    assert (res_b_compute.decision, res_b_compute.reason) == ("denied", REASON_NO_INVENTORY_WORK_AUTH)
    assert res_b_compute.evidence["matching_grant_ids"] == ["g-tenant2-software"]
    assert "g-compute-optin-d1" not in res_b_compute.evidence["matching_grant_ids"]


def test_registry_lifecycle_guards_and_validation() -> None:
    registry = _build_registry()

    with pytest.raises(ValueError, match="duplicate grant_id"):
        registry.add_grant(_make_synthetic_grant(grant_id="g-active-hardware-d1"))

    with pytest.raises(KeyError):
        registry.withdraw("g-nonexistent-synthetic-id", "2026-02-10T00:00:00Z")

    assert registry.history("g-nonexistent-synthetic-id") is None

    with pytest.raises(ValueError, match="grant missing required fields"):
        grant_from_dict({"grant_id": "g-incomplete-synthetic", "tenant_id": TENANT_SYNTHETIC_C})

    # Adding a new re-consent grant for revised notice allows Tenant A on D2.
    registry.add_grant(
        _make_synthetic_grant(
            grant_id="g-reconsent-hardware-d2-synthetic",
            tenant_id=TENANT_A,
            device_id=DEVICE_D2,
            policy_version=NOTICE_2026_01,
            effective_at="2026-02-09T00:00:00Z",
        )
    )
    reconsented = registry.evaluate(
        EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="passive_discovery",
            category="hardware",
            policy_version=NOTICE_2026_01,
            at="2026-02-10T12:00:00Z",
            device_id=DEVICE_D2,
        )
    )
    assert (reconsented.decision, reconsented.reason) == ("allowed", REASON_CONSENT_ACTIVE)
    assert reconsented.evidence["matching_grant_ids"] == ["g-reconsent-hardware-d2-synthetic"]
