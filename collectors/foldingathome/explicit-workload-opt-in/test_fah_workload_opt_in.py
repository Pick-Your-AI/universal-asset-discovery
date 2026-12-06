"""Offline tests for the Folding@home explicit workload opt-in contract (#428)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from workload_consent import (  # noqa: E402
    ConsentError,
    ConsentState,
    WorkloadConsent,
    WorkloadPolicy,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "workload-consent.json"

WORKLOAD = "fah-fold-bastet"
OWNER = "synthetic-owner"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["consent_scope"] == "workload (compute/fold)"
    assert fixture["distinct_from_discovery_consent"] is True
    assert fixture["default_state"] == "off"
    assert set(fixture["states"]) == {s.value for s in ConsentState}


def test_missing_opt_in_is_denied() -> None:
    consent = WorkloadConsent()
    assert consent.state_of(WORKLOAD) is ConsentState.OFF
    assert consent.policy(WORKLOAD) is WorkloadPolicy.DENY_COMPUTE


def test_pending_opt_in_is_denied() -> None:
    consent = WorkloadConsent()
    consent.request(WORKLOAD, OWNER)
    assert consent.state_of(WORKLOAD) is ConsentState.PENDING
    assert consent.policy(WORKLOAD) is WorkloadPolicy.DENY_COMPUTE


def test_active_opt_in_is_allowed() -> None:
    consent = WorkloadConsent()
    consent.request(WORKLOAD, OWNER)
    consent.confirm(WORKLOAD, OWNER)
    assert consent.state_of(WORKLOAD) is ConsentState.ACTIVE
    assert consent.compute_authorized(WORKLOAD) is True
    assert consent.policy(WORKLOAD) is WorkloadPolicy.ALLOW_COMPUTE


def test_stale_expired_opt_in_is_denied() -> None:
    consent = WorkloadConsent()
    consent.request(WORKLOAD, OWNER, expires_at="2026-12-06T00:00:00Z")
    consent.confirm(WORKLOAD, OWNER)
    consent.mark_expired(WORKLOAD)
    assert consent.state_of(WORKLOAD) is ConsentState.EXPIRED
    assert consent.policy(WORKLOAD) is WorkloadPolicy.DENY_COMPUTE


def test_withdrawn_revoked_opt_in_is_denied() -> None:
    consent = WorkloadConsent()
    consent.request(WORKLOAD, OWNER)
    consent.confirm(WORKLOAD, OWNER)
    consent.revoke(WORKLOAD, reason="owner withdrew consent")
    assert consent.state_of(WORKLOAD) is ConsentState.REVOKED
    assert consent.compute_authorized(WORKLOAD) is False
    assert consent.policy(WORKLOAD) is WorkloadPolicy.DENY_COMPUTE


def test_revocation_preserves_discovery_audit_trail() -> None:
    consent = WorkloadConsent()
    consent.request(WORKLOAD, OWNER)
    consent.confirm(WORKLOAD, OWNER)
    consent.revoke(WORKLOAD)

    trail = consent.audit_trail()
    assert [event.state for event in trail] == [
        ConsentState.PENDING,
        ConsentState.ACTIVE,
        ConsentState.REVOKED,
    ]
    assert len(trail) == 3  # nothing is erased on revocation


def test_passive_discovery_does_not_imply_opt_in() -> None:
    # Passive discovery consent (ordinary read) is separate; it never authorizes compute.
    consent = WorkloadConsent()
    assert consent.state_of(WORKLOAD) is ConsentState.OFF
    assert consent.policy(WORKLOAD) is WorkloadPolicy.DENY_COMPUTE


def test_no_control_plane_call_in_this_phase() -> None:
    consent = WorkloadConsent()
    consent.request(WORKLOAD, OWNER)
    consent.confirm(WORKLOAD, OWNER)
    consent.revoke(WORKLOAD)
    assert consent.control_plane_calls == 0


def test_confirm_requires_pending_and_owner_match() -> None:
    consent = WorkloadConsent()
    try:
        consent.confirm(WORKLOAD, OWNER)
    except ConsentError:
        pass
    else:
        raise AssertionError("confirm without pending request must raise")

    consent.request(WORKLOAD, OWNER)
    try:
        consent.confirm(WORKLOAD, "different-owner")
    except ConsentError:
        pass
    else:
        raise AssertionError("owner mismatch must raise")
