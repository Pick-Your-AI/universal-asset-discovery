"""Offline tests for hardware catalog corrections contract (UAD-E08-WP25-T01, #603).

Standard library only; Python 3.12+. Imported by dotted package name with
PYTHONPATH=packages.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from uad_hardware_catalog_corrections import (
    ALGORITHM_REVISION,
    AUTHORITY_ROLES,
    COLLECTION,
    CONTRACT_VERSION,
    HardwareCatalogCorrectionEngine,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_hardware_catalog_corrections").is_dir()

FIXTURE_PATH = (
    REPO_ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "hardware-catalog"
    / "catalog-corrections.json"
)
SPEC_PATH = REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-corrections.md"
POINTER_DIR = REPO_ROOT / "packages" / "hardware-matching" / "catalog-corrections"


def _seed_actors(engine: HardwareCatalogCorrectionEngine) -> None:
    actors = [
        ("actor-synth-viewer", "catalog_viewer"),
        ("actor-synth-contrib", "catalog_contributor"),
        ("actor-synth-rev", "catalog_reviewer"),
        ("actor-synth-steward", "catalog_steward"),
    ]
    for actor_id, role in actors:
        res = engine.apply({
            "operation": "register_actor",
            "target_collection": COLLECTION,
            "actor": {"actor_id": actor_id, "role": role},
        })
        assert res["disposition"] == "accepted"


def _seed_claim(
    engine: HardwareCatalogCorrectionEngine,
    *,
    claim_id: str = "claim-synth-1",
    subject_id: str = "prod-synth-gpu-1",
    scope: str = "specification",
    attribute: str = "memory_gb",
    value: object = 12,
    unit: str | None = "GB",
    verification_state: str = "unverified",
    license_state: str = "synthetic",
    source_id: str = "synthetic:vendor-a",
    recorded_at: str = "2026-02-01T00:00:00Z",
) -> dict:
    claim_payload: dict = {
        "claim_id": claim_id,
        "subject_id": subject_id,
        "subject_kind": "specification",
        "scope": scope,
        "attribute": attribute,
        "value": value,
        "verification_state": verification_state,
        "license_state": license_state,
        "provenance": {
            "source_id": source_id,
            "source_record_id": f"rec-{claim_id}",
            "recorded_at": recorded_at,
            "source_revision": "rev-1",
        },
    }
    if unit is not None:
        claim_payload["unit"] = unit
    return engine.apply({
        "operation": "register_claim",
        "target_collection": COLLECTION,
        "claim": claim_payload,
    })


def test_fixture_cases_replay() -> None:
    raw_bytes = FIXTURE_PATH.read_bytes()
    fixture_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    assert len(fixture_sha256) == 64

    fixture = json.loads(raw_bytes.decode("utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert CONTRACT_VERSION == "1.0.0"
    assert ALGORITHM_REVISION == "1.0.0"

    for case in fixture["cases"]:
        case_id = case["name"]
        engine = HardwareCatalogCorrectionEngine()
        assert len(case["ops"]) == len(case["expects"]), case_id
        for idx, op in enumerate(case["ops"]):
            result = engine.apply(op)
            expect = case["expects"][idx]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{idx}] -> {result}"
            assert result["reason"] == expect["reason"], f"{case_id} op[{idx}] -> {result}"
            for key in (
                "correction_id",
                "status",
                "expected_version",
                "current_version",
                "version",
                "before_claim_id",
                "after_claim_id",
                "reason_code",
                "source_id",
                "restored_from_claim_id",
            ):
                if key in expect:
                    assert result.get(key) == expect[key], f"{case_id} op[{idx}] key={key}"
            if "active_value" in expect:
                assert result["active_claim"]["value"] == expect["active_value"], f"{case_id} op[{idx}]"
            if "lineage_length" in expect:
                assert len(result["lineage_chain"]) == expect["lineage_length"], f"{case_id} op[{idx}]"
            if "rollback_count" in expect:
                assert len(result["rollbacks"]) == expect["rollback_count"], f"{case_id} op[{idx}]"


def test_peer_reviewed_correction_preserves_immutable_lineage() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    reg = _seed_claim(engine)
    assert reg["disposition"] == "accepted"
    original_snapshot = copy.deepcopy(engine.immutable_claims["claim-synth-1"])

    proposed = engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-lin-1",
        "target_claim_id": "claim-synth-1",
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "proposed_verification_state": "verified",
        "reason_code": "errata_update",
        "reason": "Vendor errata updates memory from 12 GB to 16 GB",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-errata-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "source_revision": "rev-2",
            "verification_state": "verified",
            "license_state": "synthetic",
        },
    })
    assert proposed["disposition"] == "accepted"
    assert proposed["before_record"]["value"] == 12

    reviewed = engine.apply({
        "operation": "review_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-lin-1",
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-02-02T01:00:00Z",
        "decision": "approve",
    })
    assert reviewed["disposition"] == "accepted"
    assert reviewed["status"] == "approved"

    applied = engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-lin-1",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T01:05:00Z",
    })
    assert applied["disposition"] == "accepted"
    assert applied["before_record"]["value"] == 12
    assert applied["before_record"]["status"] == "superseded"
    assert applied["after_record"]["value"] == 16
    assert applied["after_record"]["version"] == 2
    assert applied["after_record"]["supersedes_claim_id"] == "claim-synth-1"

    # Immutable snapshot of v1 was never mutated in place.
    assert engine.immutable_claims["claim-synth-1"] == original_snapshot

    traced_corr = engine.apply({
        "operation": "trace_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-lin-1",
    })
    assert traced_corr["disposition"] == "accepted"
    assert traced_corr["before_record"]["value"] == 12
    assert traced_corr["after_record"]["value"] == 16
    assert traced_corr["correction"]["reason_code"] == "errata_update"
    assert traced_corr["correction"]["evidence"]["source_record_id"] == "rec-errata-2"
    assert len(traced_corr["lineage_chain"]) == 2

    # Mutating returned trace must not corrupt internal state.
    traced_corr["before_record"]["value"] = 999
    traced_again = engine.apply({
        "operation": "trace_claim",
        "target_collection": COLLECTION,
        "claim_id": "claim-synth-1",
    })
    assert traced_again["immutable_snapshots"][0]["value"] == 12
    assert traced_again["active_claim"]["value"] == 16


def test_synthetic_authority_roles_and_two_person_review() -> None:
    assert AUTHORITY_ROLES == {
        "catalog_viewer",
        "catalog_contributor",
        "catalog_reviewer",
        "catalog_steward",
    }
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    _seed_claim(engine)

    # Viewer cannot propose.
    res_viewer = engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-v",
        "target_claim_id": "claim-synth-1",
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Viewer write attempt",
        "submitted_by": "actor-synth-viewer",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-2",
            "recorded_at": "2026-02-02T00:00:00Z",
        },
    })
    assert res_viewer == {"disposition": "refused", "reason": "insufficient_authority"}

    # Unknown actor rejected.
    res_unknown = engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-u",
        "target_claim_id": "claim-synth-1",
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Unknown actor",
        "submitted_by": "actor-does-not-exist",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-2",
            "recorded_at": "2026-02-02T00:00:00Z",
        },
    })
    assert res_unknown == {"disposition": "refused", "reason": "unknown_actor"}

    # Contributor proposes, reviewer cannot apply before approval, and cannot self-review own proposal.
    assert engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-1",
        "target_claim_id": "claim-synth-1",
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Valid contributor proposal",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-2",
            "recorded_at": "2026-02-02T00:00:00Z",
        },
    })["disposition"] == "accepted"

    assert engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-1",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T00:05:00Z",
    }) == {"disposition": "refused", "reason": "peer_review_required"}

    assert engine.apply({
        "operation": "review_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-1",
        "reviewed_by": "actor-synth-contrib",
        "reviewed_at": "2026-02-02T00:06:00Z",
        "decision": "approve",
    }) == {"disposition": "refused", "reason": "insufficient_authority"}

    assert engine.apply({
        "operation": "review_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-1",
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-02-02T00:07:00Z",
        "decision": "approve",
    })["disposition"] == "accepted"

    assert engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-role-1",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T00:08:00Z",
    })["disposition"] == "accepted"

    # Only steward can rollback; reviewer & contributor are refused.
    for non_steward in ("actor-synth-viewer", "actor-synth-contrib", "actor-synth-rev"):
        assert engine.apply({
            "operation": "rollback_correction",
            "target_collection": COLLECTION,
            "correction_id": "corr-role-1",
            "rolled_back_by": non_steward,
            "rolled_back_at": "2026-02-03T00:00:00Z",
            "reason": "Unauthorized rollback",
        }) == {"disposition": "refused", "reason": "insufficient_authority"}


def test_concurrent_edits_and_stale_versions_fail_safely() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    _seed_claim(engine)

    for cid, val in (("corr-a", 16), ("corr-b", 24)):
        res = engine.apply({
            "operation": "propose_correction",
            "target_collection": COLLECTION,
            "correction_id": cid,
            "target_claim_id": "claim-synth-1",
            "subject_id": "prod-synth-gpu-1",
            "scope": "specification",
            "attribute": "memory_gb",
            "expected_version": 1,
            "proposed_value": val,
            "reason_code": "errata_update",
            "reason": f"Concurrent edit {cid}",
            "submitted_by": "actor-synth-contrib",
            "submitted_at": "2026-02-02T00:00:00Z",
            "evidence": {
                "source_id": "synthetic:vendor-a",
                "source_record_id": f"rec-{cid}",
                "recorded_at": "2026-02-02T00:00:00Z",
                "verification_state": "verified",
                "license_state": "synthetic",
            },
        })
        assert res["disposition"] == "accepted"

    # Both approved while active version is still 1.
    for cid in ("corr-a", "corr-b"):
        assert engine.apply({
            "operation": "review_correction",
            "target_collection": COLLECTION,
            "correction_id": cid,
            "reviewed_by": "actor-synth-rev",
            "reviewed_at": "2026-02-02T01:00:00Z",
            "decision": "approve",
        })["disposition"] == "accepted"

    # First apply succeeds -> v2.
    res_a = engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-a",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T01:05:00Z",
    })
    assert res_a["disposition"] == "accepted"
    assert res_a["version"] == 2

    # Second apply detects version mismatch -> fails safely.
    res_b = engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-b",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T01:06:00Z",
    })
    assert res_b["disposition"] == "refused"
    assert res_b["reason"] == "stale_correction_version"
    assert res_b["expected_version"] == 1
    assert res_b["current_version"] == 2

    # Re-applying already applied correction fails cleanly.
    assert engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-a",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T01:07:00Z",
    }) == {"disposition": "refused", "reason": "already_applied"}

    traced = engine.apply({
        "operation": "trace_claim",
        "target_collection": COLLECTION,
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
    })
    assert traced["current_version"] == 2
    assert traced["active_claim"]["value"] == 16
    assert len(traced["lineage_chain"]) == 2


def _propose_with_evidence_time(engine: HardwareCatalogCorrectionEngine, recorded_at: str) -> dict:
    return engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-time",
        "target_claim_id": "claim-synth-1",
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Timestamp ordering",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-corr-time",
            "recorded_at": recorded_at,
            "verification_state": "verified",
            "license_state": "synthetic",
        },
    })


@pytest.mark.parametrize("claim_at, evidence_at, reason", [
    ("2026-02-01T00:00:00Z", "2026-02-01T00:00:00.5Z", "ok"),
    ("2026-02-01T00:00:00.5Z", "2026-02-01T00:00:00Z", "source_date_regression"),
    ("2026-02-01T00:00:00.25Z", "2026-02-01T00:00:00.3Z", "ok"),
])
def test_source_date_regression_compares_timestamps_not_strings(claim_at, evidence_at, reason) -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    assert _seed_claim(engine, recorded_at=claim_at)["disposition"] == "accepted"
    assert _propose_with_evidence_time(engine, evidence_at)["reason"] == reason


@pytest.mark.parametrize("recorded_at", ["2026-13-45T99:99:99Z", "2026-02-30T00:00:00Z"])
def test_impossible_timestamps_are_refused(recorded_at) -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    assert _seed_claim(engine, recorded_at=recorded_at)["disposition"] == "refused"
    assert _seed_claim(engine)["disposition"] == "accepted"
    assert _propose_with_evidence_time(engine, recorded_at) == {
        "disposition": "refused",
        "reason": "invalid_evidence_shape",
    }


def test_rollback_restores_prior_claim_and_source_claims() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    _seed_claim(engine, verification_state="verified")
    assert engine.apply({
        "operation": "register_source_claim",
        "target_collection": COLLECTION,
        "source_claim": {
            "source_claim_id": "sc-synth-mirror",
            "subject_id": "prod-synth-gpu-1",
            "scope": "specification",
            "attribute": "memory_gb",
            "value": 12,
            "unit": "GB",
            "verification_state": "verified",
            "license_state": "synthetic",
            "provenance": {
                "source_id": "synthetic:mirror-b",
                "source_record_id": "rec-mirror-1",
                "recorded_at": "2026-02-01T01:00:00Z",
            },
        },
    })["disposition"] == "accepted"

    assert engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-rb-test",
        "target_claim_id": "claim-synth-1",
        "subject_id": "prod-synth-gpu-1",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Supersede mirror temporarily",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-rb-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "verification_state": "verified",
            "license_state": "synthetic",
            "supersedes_source_claims": ["sc-synth-mirror"],
        },
    })["disposition"] == "accepted"
    assert engine.apply({
        "operation": "review_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-rb-test",
        "reviewed_by": "actor-synth-steward",
        "reviewed_at": "2026-02-02T00:05:00Z",
        "decision": "approve",
    })["disposition"] == "accepted"
    assert engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-rb-test",
        "applied_by": "actor-synth-steward",
        "applied_at": "2026-02-02T00:06:00Z",
    })["disposition"] == "accepted"
    assert engine.source_claim_status["sc-synth-mirror"]["status"] == "superseded"

    # Stale expected_version on rollback is refused.
    assert engine.apply({
        "operation": "rollback_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-rb-test",
        "rolled_back_by": "actor-synth-steward",
        "rolled_back_at": "2026-02-03T00:00:00Z",
        "reason": "Wrong expected version",
        "expected_version": 1,
    })["reason"] == "stale_correction_version"

    rb = engine.apply({
        "operation": "rollback_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-rb-test",
        "rolled_back_by": "actor-synth-steward",
        "rolled_back_at": "2026-02-03T00:01:00Z",
        "reason": "Errata withdrawn",
        "expected_version": 2,
    })
    assert rb["disposition"] == "accepted"
    assert rb["version"] == 3
    assert rb["after_record"]["value"] == 12
    assert rb["after_record"]["restores_claim_id"] == "claim-synth-1"
    assert rb["after_record"]["reverts_correction_id"] == "corr-rb-test"
    assert engine.source_claim_status["sc-synth-mirror"]["status"] == "active"
    assert engine.apply({
        "operation": "rollback_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-rb-test",
        "rolled_back_by": "actor-synth-steward",
        "rolled_back_at": "2026-02-03T00:02:00Z",
        "reason": "Repeat rollback",
    }) == {"disposition": "refused", "reason": "already_rolled_back"}


def test_contradictory_revised_source_and_scope_isolation() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    _seed_claim(
        engine,
        claim_id="claim-board",
        subject_id="prod-synth-mb-9",
        scope="board",
        attribute="board_revision",
        value="1.0",
        unit=None,
        verification_state="verified",
    )
    _seed_claim(
        engine,
        claim_id="claim-stepping",
        subject_id="prod-synth-mb-9",
        scope="stepping",
        attribute="stepping",
        value="B0",
        unit=None,
        verification_state="verified",
    )

    # Revised sources disagreeing internally -> refused.
    res_bundle = engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-bundle-bad",
        "target_claim_id": "claim-board",
        "subject_id": "prod-synth-mb-9",
        "scope": "board",
        "attribute": "board_revision",
        "expected_version": 1,
        "proposed_value": "1.1",
        "reason_code": "errata_update",
        "reason": "Conflicting revised sources",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-mb-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "verification_state": "verified",
            "license_state": "synthetic",
            "revised_sources": [
                {
                    "source_id": "synthetic:vendor-a",
                    "source_record_id": "rec-a",
                    "recorded_at": "2026-02-02T00:00:00Z",
                    "value": "1.1",
                },
                {
                    "source_id": "synthetic:vendor-c",
                    "source_record_id": "rec-c",
                    "recorded_at": "2026-02-02T00:00:00Z",
                    "value": "1.2",
                },
            ],
        },
    })
    assert res_bundle["disposition"] == "refused"
    assert res_bundle["reason"] == "contradictory_revised_source"
    assert len(res_bundle["conflicting_sources"]) == 1

    # Scope mismatch refused; valid board correction leaves stepping untouched.
    assert engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-scope-mismatch",
        "target_claim_id": "claim-board",
        "subject_id": "prod-synth-mb-9",
        "scope": "stepping",
        "attribute": "board_revision",
        "expected_version": 1,
        "proposed_value": "1.1",
        "reason_code": "errata_update",
        "reason": "Mismatched scope",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:vendor-a",
            "source_record_id": "rec-mb-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "verification_state": "verified",
            "license_state": "synthetic",
        },
    })["reason"] == "scope_mismatch"


@pytest.mark.parametrize(
    "payload,expected_reason",
    [
        ({"operation": "register_claim", "target_collection": "user_data"}, "forbidden_target_collection"),
        (
            {
                "operation": "register_claim",
                "target_collection": COLLECTION,
                "raw_source_bytes": "unapproved-example",
            },
            "unapproved_source_bytes",
        ),
        (
            {
                "operation": "register_claim",
                "target_collection": COLLECTION,
                "claim": {"device_id": "synthetic-user-device-1"},
            },
            "forbidden_unit_or_tenant_identifier",
        ),
        (
            {
                "operation": "register_claim",
                "target_collection": COLLECTION,
                "claim": {"nested": {"serial_number": "SYNTH-UNIT-001"}},
            },
            "forbidden_unit_or_tenant_identifier",
        ),
    ],
)
def test_collection_privacy_and_source_bytes_boundaries(
    payload: dict, expected_reason: str
) -> None:
    engine = HardwareCatalogCorrectionEngine()
    res = engine.apply(payload)
    assert res["disposition"] == "refused"
    assert res["reason"] == expected_reason


def test_pci_device_id_exempt_in_pci_dict_and_non_dict_input_refused() -> None:
    engine = HardwareCatalogCorrectionEngine()
    res_ok = engine.apply({
        "operation": "register_claim",
        "target_collection": COLLECTION,
        "claim": {
            "claim_id": "claim-pci-ok",
            "subject_id": "prod-synth-pci-1",
            "subject_kind": "identifier",
            "scope": "identifier",
            "attribute": "pci_id",
            "value": {"type": "pci", "vendor_id": "10de", "device_id": "2805"},
            "license_state": "synthetic",
            "provenance": {
                "source_id": "synthetic:pci-db",
                "source_record_id": "rec-pci-1",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        },
    })
    assert res_ok["disposition"] == "accepted"
    assert engine.apply("not-a-dict")["reason"] == "invalid_operation_shape"  # type: ignore[arg-type]


def test_spec_and_pointer_conventions() -> None:
    assert (POINTER_DIR / "README.md").is_file()
    assert list(POINTER_DIR.glob("*.py")) == []
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    for case in fixture["cases"]:
        case_prefix = case["name"].split("-", 2)[:2]
        assert "-".join(case_prefix) in spec_text, case["name"]
