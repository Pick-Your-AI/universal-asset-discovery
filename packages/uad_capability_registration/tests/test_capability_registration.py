"""Tests for packages/uad_capability_registration/.

Covers UAD-E03-WP17-T01: explicit manifest+consent registration of platform,
plugin version, permissions and observable source features with fail-closed
validation; read denial, unsigned descriptors and opt-outs create no false
supported capability; workload capabilities are never registered by
implication; update rules keep registrations per plugin version.
Table-driven over tests/fixtures/planning/e03/capability-registration.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from uad_capability_registration import (
    CapabilityManifest,
    CapabilityRegistry,
    CapabilityRegistrationError,
    load_document,
    validate_document,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "capability-registration.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]
CONSENT_STATES = FIXTURE["consent_states"]


def _registry() -> CapabilityRegistry:
    return CapabilityRegistry(consent_states=copy.deepcopy(CONSENT_STATES))


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_capability_registration_fixture_cases(case: dict) -> None:
    registry = _registry()
    manifest = CapabilityManifest(**case["manifest"])
    outcome = registry.register(manifest)
    expected = case["expected"]

    assert outcome.registered is expected["registered"]
    if "reason" in expected:
        assert outcome.reason == expected["reason"]
    if "granted" in expected:
        assert outcome.granted == tuple(expected["granted"])
    if "states" in expected:
        assert registry.capability_states(manifest.collector_name) == expected["states"]


def test_read_denial_creates_no_false_supported_capability() -> None:
    case = next(c for c in CASES if c["case_id"] == "cr-02-read-denial")
    registry = _registry()
    outcome = registry.register(CapabilityManifest(**case["manifest"]))
    assert outcome.registered is False
    assert registry.granted_capabilities("bastet-collector") == ()
    assert all(state == "unknown" for state in registry.capability_states("bastet-collector").values())


def test_update_rules_replace_same_version_and_keep_other_versions() -> None:
    registry = _registry()
    base = {
        "collector_name": "bastet-collector",
        "platform": "darwin",
        "consent_event_id": "consent-1",
        "source_contract_version": "1.0.0",
        "permissions": ["read:passive"],
        "signed": True,
        "signature_ref": "sig-1",
        "unverified": True,
    }
    first = registry.register(CapabilityManifest(**{**base, "collector_version": "2.0.0", "capabilities": ["passive.cpu"]}))
    assert first.granted == ("passive.cpu",)

    second = registry.register(CapabilityManifest(**{**base, "collector_version": "2.0.0", "capabilities": ["passive.gpu"]}))
    assert second.granted == ("passive.gpu",)
    assert len(registry.registrations("bastet-collector")) == 1  # same version replaced

    third = registry.register(CapabilityManifest(**{**base, "collector_version": "1.5.0", "capabilities": ["passive.cpu"]}))
    assert third.granted == ("passive.cpu",)
    assert len(registry.registrations("bastet-collector")) == 2  # other version kept
    assert registry.granted_capabilities("bastet-collector") == ("passive.cpu", "passive.gpu")


def test_consent_revocation_drops_grants() -> None:
    registry = _registry()
    registry.register(
        CapabilityManifest(
            collector_name="bastet-collector",
            collector_version="2.0.0",
            platform="darwin",
            capabilities=["passive.cpu"],
            consent_event_id="consent-1",
            source_contract_version="1.0.0",
            permissions=["read:passive"],
            signed=True,
            signature_ref="sig-1",
            unverified=True,
        )
    )
    assert registry.granted_capabilities("bastet-collector") == ("passive.cpu",)
    registry.revoke_consent("consent-1")
    assert registry.granted_capabilities("bastet-collector") == ()
    assert registry.registrations("bastet-collector") == ()
    outcome = registry.register(
        CapabilityManifest(
            collector_name="bastet-collector",
            collector_version="2.0.0",
            platform="darwin",
            capabilities=["passive.cpu"],
            consent_event_id="consent-1",
            source_contract_version="1.0.0",
            permissions=["read:passive"],
            signed=True,
            signature_ref="sig-2",
            unverified=True,
        )
    )
    assert outcome.registered is False
    assert outcome.reason == "consent_not_active:revoked"


def test_document_round_trip_is_lossless_and_clean() -> None:
    registry = _registry()
    registry.register(
        CapabilityManifest(
            collector_name="bastet-collector",
            collector_version="2.0.0",
            platform="darwin",
            capabilities=["passive.cpu", "passive.gpu"],
            consent_event_id="consent-1",
            source_contract_version="1.0.0",
            permissions=["read:passive"],
            signed=True,
            signature_ref="sig-1",
            unverified=True,
        )
    )
    document = registry.to_document()
    assert validate_document(document) == []
    rebuilt = load_document(copy.deepcopy(document))
    assert rebuilt.to_document() == document


def test_workload_capabilities_never_registered_by_implication() -> None:
    case = next(c for c in CASES if c["case_id"] == "cr-08-workload-by-implication")
    registry = _registry()
    outcome = registry.register(CapabilityManifest(**case["manifest"]))
    assert outcome.registered is False
    assert outcome.reason == "capability_not_approved:compute.folding"
    assert registry.granted_capabilities("bastet-collector") == ()


def test_malformed_manifests_fail_closed() -> None:
    registry = _registry()
    base = {
        "collector_name": "bastet-collector",
        "collector_version": "2.0.0",
        "platform": "darwin",
        "capabilities": ["passive.cpu"],
        "consent_event_id": "consent-1",
        "source_contract_version": "1.0.0",
        "permissions": ["read:passive"],
        "signed": True,
        "signature_ref": "sig-1",
        "unverified": True,
    }
    assert registry.register(CapabilityManifest(**{**base, "platform": ""})).reason == "incomplete_manifest"
    assert registry.register(CapabilityManifest(**{**base, "capabilities": []})).reason == "no_capabilities_declared"
    assert registry.register(CapabilityManifest(**{**base, "consent_event_id": ""})).reason == "consent_missing"
    with pytest.raises(CapabilityRegistrationError, match="must be a CapabilityManifest"):
        registry.register("not-a-manifest")
    with pytest.raises(CapabilityRegistrationError, match="document must be an object"):
        load_document("not-a-document")
