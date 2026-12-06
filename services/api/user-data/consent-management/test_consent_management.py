"""Pytest checks for the consent-management contract (#518 / UAD-E07-WP13-T01).

Targets Python 3.12 with the standard library only; the sole test dependency
is pytest. Runs every named case in
tests/fixtures/uad/tenant-device/consent-management.json against the
versioned contract implementation in consent_management.py, and adds direct
unit checks for the withdrawal-boundary race, effective-boundary semantics,
tenant isolation (no cross-tenant leak), historical grant retention, and
fixture hygiene.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consent_management as cm  # noqa: E402

ROOT = HERE.parents[3]  # services/api/user-data/consent-management -> repo root
FIXTURE = ROOT / "tests/fixtures/uad/tenant-device/consent-management.json"

TENANT_A = "a1111111-1111-4111-8111-111111111111"
TENANT_B = "b2222222-2222-4222-8222-222222222222"
DEVICE_D1 = "d1d1d1d1-1111-4111-8111-111111111111"
DEVICE_D2 = "d2d2d2d2-2222-4222-8222-222222222222"
NOTICE_2026_01 = "notice-2026-01"

SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "Stripe live key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email address"),
    (re.compile(r"[^0-9a-fA-F][0-9a-fA-F]{32}[^0-9a-fA-F]"), "undashed hex serial"),
)


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _registry() -> cm.ConsentRegistry:
    fixture = _fixture()
    return cm.ConsentRegistry([cm.grant_from_dict(g) for g in fixture["grants"]])


def test_contract_version_matches_fixture():
    assert cm.CONTRACT_VERSION == _fixture()["schema_version"]


def test_declared_purposes_match_fixture_rules():
    fixture_rules = _fixture()["purpose_rules"]
    assert set(cm.PURPOSE_RULES) == set(fixture_rules)
    for purpose, rules in fixture_rules.items():
        assert cm.PURPOSE_RULES[purpose] == rules


def test_all_named_fixture_cases_pass():
    results = cm.run_fixture_cases(FIXTURE)
    failures = [r for r in results if not r["pass"]]
    assert len(results) >= 13
    assert not failures, failures


def test_cross_tenant_grant_never_reaches_evidence():
    registry = _registry()
    # TENANT_B holds an active software grant; a request from TENANT_A must
    # never consult it, and its id must never appear in evidence.
    result = registry.evaluate(cm.EvaluationRequest(
        tenant_id=TENANT_A, purpose="passive_discovery", category="software",
        policy_version=NOTICE_2026_01, at="2026-02-10T12:00:00Z",
        device_id=DEVICE_D1))
    assert result.decision == "denied"
    assert result.reason == cm.REASON_WITHDRAWN_CONSENT
    assert "g-tenant2-software" not in result.evidence["matching_grant_ids"]


def test_missing_consent_denies_other_tenant():
    registry = _registry()
    result = registry.evaluate(cm.EvaluationRequest(
        tenant_id="d4444444-4444-4444-8444-444444444444",
        purpose="passive_discovery", category="hardware",
        policy_version=NOTICE_2026_01, at="2026-02-10T12:00:00Z",
        device_id=DEVICE_D1))
    assert result.decision == "denied"
    assert result.reason == cm.REASON_MISSING_CONSENT
    assert result.evidence["matching_grant_ids"] == []


def test_withdrawal_boundary_race_fails_closed():
    registry = _registry()
    # The software grant withdraws at exactly 2026-02-01T00:00:00Z; an
    # evaluation at that instant must fail closed.
    result = registry.evaluate(cm.EvaluationRequest(
        tenant_id=TENANT_A, purpose="passive_discovery", category="software",
        policy_version=NOTICE_2026_01, at="2026-02-01T00:00:00Z",
        device_id=DEVICE_D1))
    assert result.decision == "denied"
    assert result.reason == cm.REASON_WITHDRAWN_CONSENT


def test_effective_boundary_allows():
    registry = _registry()
    # At exactly the effective instant the grant is active.
    result = registry.evaluate(cm.EvaluationRequest(
        tenant_id=TENANT_A, purpose="passive_discovery", category="hardware",
        policy_version=NOTICE_2026_01, at="2026-01-01T00:00:00Z",
        device_id=DEVICE_D1))
    assert result.decision == "allowed"
    assert result.reason == cm.REASON_CONSENT_ACTIVE


def test_inventory_grant_never_authorizes_work_execution():
    registry = _registry()
    result = registry.evaluate(cm.EvaluationRequest(
        tenant_id=TENANT_A, purpose="compute_participation", category="compute",
        policy_version=NOTICE_2026_01, at="2026-02-10T12:00:00Z",
        device_id=DEVICE_D2))
    assert result.decision == "denied"
    assert result.reason == cm.REASON_NO_INVENTORY_WORK_AUTH


def test_withdrawal_retains_historical_grant_record():
    registry = _registry()
    grant = registry.history("g-withdrawn-software-t1")
    assert grant is not None
    assert grant.withdrawn_at == "2026-02-01T00:00:00Z"
    # Withdrawal updates the retained record; nothing is deleted.
    registry.withdraw("g-active-hardware-d1", "2026-03-01T00:00:00Z")
    withdrawn = registry.history("g-active-hardware-d1")
    assert withdrawn is not None and withdrawn.withdrawn_at == "2026-03-01T00:00:00Z"
    after = registry.evaluate(cm.EvaluationRequest(
        tenant_id=TENANT_A, purpose="passive_discovery", category="hardware",
        policy_version=NOTICE_2026_01, at="2026-03-02T12:00:00Z",
        device_id=DEVICE_D1))
    assert after.decision == "denied"
    assert after.reason == cm.REASON_WITHDRAWN_CONSENT


def test_fixture_is_synthetic_without_pii_serials_or_secrets():
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    text = FIXTURE.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(text), f"fixture contains {label}"


def test_grants_reference_declared_purposes_and_categories():
    fixture = _fixture()
    rules = fixture["purpose_rules"]
    for grant in fixture["grants"]:
        assert grant["purpose"] in rules, grant["grant_id"]
        assert grant["category"] in rules[grant["purpose"]]["categories"], \
            grant["grant_id"]
        assert grant["schema_version"] == "1.0.0"
