"""Contract tests for catalog update and correction playbook (UAD-E20-WP17-T01, #1520).

Covers UAD-E20-WP17 (#1515), UAD-E20-WP17-T01 (#1520), ST01 (#1527), and ST02 (#1528):
- Independently compares docs/release/catalog-maintenance.md against
  tests/fixtures/release/e20-wp17/receipt.json, including unknown/rejected controls.
- Verifies three-collection separation (zero unit serials, device/tenant keys, or raw
  observations in hardware_catalog or software_catalog) and resolvable observed refs.
- Replays reviewed product-version revisions + steward rollback, versioned alias
  conflicts + expiry, deprecated entries without inferred EOL, and unknown licensing
  holds while confirming original product/version evidence is retained.
- Verifies fail-closed receipt blocking on failed negative controls, unknown
  dispositions, digest mismatches, and operational approval claims.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "catalog-maintenance.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp17" / "receipt.json"
MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp17_and_verify_catalog_update_and_correction_playboo.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp17_and_verify_catalog_update_and_correction_playboo",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_evaluator()
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
PLAYBOOK = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Receipt integrity & playbook comparison (ST01 / ST02) ---------------


def test_receipt_verifies_cleanly_against_repo_inputs() -> None:
    result = ev.validate_catalog_maintenance_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["checked_controls"] == 11
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_playbook_and_receipt_agree_on_decisions_digests_and_controls() -> None:
    assert RECEIPT["decision_id"] in PLAYBOOK
    assert RECEIPT["overall_decision"] in PLAYBOOK
    assert RECEIPT["owner"] in PLAYBOOK
    assert RECEIPT["version"] in PLAYBOOK
    assert RECEIPT["source"]["commit_sha"] in PLAYBOOK

    for disposition in ev.VALID_DISPOSITIONS:
        assert disposition in PLAYBOOK

    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in PLAYBOOK
        assert digest in PLAYBOOK

    assert ev.EVALUATOR_REL_PATH in PLAYBOOK
    assert RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH] in PLAYBOOK

    for check in RECEIPT["checks"]:
        assert check["id"] in PLAYBOOK
        assert check["actual_disposition"] in PLAYBOOK
        assert check["observed_decision"] in PLAYBOOK

    for non_covered_id in RECEIPT["non_covered_cases"]:
        assert non_covered_id in PLAYBOOK


def test_independently_compare_playbook_unknown_and_rejected_cases() -> None:
    rejected_controls = [
        c for c in RECEIPT["checks"] if c["expected_disposition"] == "expected_fail_blocked"
    ]
    assert len(rejected_controls) == 5
    for ctrl in rejected_controls:
        outcome = ev.evaluate_catalog_control(copy.deepcopy(ctrl["input_scenario"]))
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["operational_approval_granted"] is False
        assert ctrl["id"] in PLAYBOOK
        assert ctrl["observed_decision"] in PLAYBOOK

    unknown_ctrl = next(
        c for c in rejected_controls if c["id"] == "neg-unknown-disposition-or-approval-claim-rejected"
    )
    assert unknown_ctrl["observed_decision"] == "block_unknown_disposition"


# --- 2. Three-collection isolation & resolvable observed references ---------


def test_observed_references_in_receipt_stay_resolvable_after_replays() -> None:
    reg = ev._build_default_synthetic_registry()
    for check in RECEIPT["checks"]:
        if check["expected_disposition"] == "observed_pass":
            outcome = ev.evaluate_catalog_control(copy.deepcopy(check["input_scenario"]))
            assert outcome["disposition_class"] == "observed_pass"
            assert outcome["original_evidence_retained"] is True
            assert outcome["observed_references_resolvable"] is True
            assert outcome["zero_unit_data_in_catalogs"] is True

    for ref in RECEIPT["observed_references"]:
        res = reg.resolve_user_observation(ref)
        assert res["resolvable"] is True
        assert res["original_evidence_retained"] is True


@pytest.mark.parametrize(
    "bad_key,bad_value",
    [
        ("serial_number", "SYNTHETIC-TEST-SERIAL-0001"),
        ("unit_serial", "SYNTHETIC-UNIT-0002"),
        ("tenant_id", "00000000-0000-4000-8000-00000000000a"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("installation_id", "inst-synthetic-001"),
        ("raw_payload", {"synthetic": True}),
    ],
)
def test_catalog_rejects_unit_serial_tenant_and_observation_keys_at_any_depth(
    bad_key: str, bad_value: object
) -> None:
    reg = ev._build_default_synthetic_registry()
    before_hw = copy.deepcopy(reg.entries[("hardware_catalog", "hw-prod-synth-cpu-a")])
    res = reg.apply_product_version_revision(
        {
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-cpu-a",
            "revision_id": "rev-hw-bad",
            "expected_version": 1,
            "proposer": "synth-contributor-1",
            "reviewer": "synth-reviewer-2",
            "reason_code": "errata_update",
            "verification_state": "verified",
            "rights_basis": "synthetic",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synth-bad-unit-01",
            "evidence_checksum": "sha256:" + "1" * 64,
            "recorded_at": "2026-06-15T00:00:00Z",
            "reviewed_at": "2026-06-15T00:01:00Z",
            "changes": {"attributes": {"nested": {bad_key: bad_value}}},
        }
    )
    assert res["disposition"] == "refused"
    assert res["decision"] == "block_forbidden_unit_or_tenant_data"
    assert reg.entries[("hardware_catalog", "hw-prod-synth-cpu-a")] == before_hw


def test_pci_four_hex_device_id_exception_and_supersession_resolvability() -> None:
    reg = ev._build_default_synthetic_registry()
    res = reg.apply_product_version_revision(
        {
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-cpu-a",
            "revision_id": "rev-hw-pci-ok",
            "expected_version": 1,
            "proposer": "synth-contributor-1",
            "reviewer": "synth-reviewer-2",
            "reason_code": "spec_clarification",
            "verification_state": "verified",
            "rights_basis": "synthetic",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synth-pci-ok-01",
            "evidence_checksum": "sha256:" + "1" * 64,
            "recorded_at": "2026-06-15T00:00:00Z",
            "reviewed_at": "2026-06-15T00:01:00Z",
            "supersedes_subject_id": "hw-prod-synth-legacy-alias-id",
            "changes": {
                "product_version": "rev-a1",
                "attributes": {"pci": {"type": "pci", "vendor_id": "10de", "device_id": "1eb8"}},
            },
        }
    )
    assert res["disposition"] == "accepted"
    obs_res = reg.resolve_user_observation(
        {
            "collection": "user_data",
            "observation_id": "00000000-0000-4000-8000-000000001599",
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-legacy-alias-id",
            "product_version": "rev-a0",
        }
    )
    assert obs_res["resolvable"] is True
    assert obs_res["original_subject_id"] == "hw-prod-synth-legacy-alias-id"
    assert obs_res["resolved_subject_id"] == "hw-prod-synth-cpu-a"
    assert obs_res["original_product_version"] == "rev-a0"
    assert obs_res["original_evidence_retained"] is True


# --- 3. Reviewed revisions, concurrency & steward rollback ------------------


@pytest.mark.parametrize(
    "mutator",
    [
        lambda op: op.__setitem__("reviewer", op["proposer"]),
        lambda op: op.__setitem__("verification_state", "unverified"),
        lambda op: op.__setitem__("expected_version", 99),
        lambda op: op.__setitem__("rights_basis", "unapproved"),
        lambda op: op.__setitem__("evidence_checksum", "not-a-sha"),
    ],
)
def test_revision_fails_closed_on_invalid_review_state_or_version(mutator) -> None:
    reg = ev._build_default_synthetic_registry()
    op = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"]["hardware_revision"])
    mutator(op)
    res = reg.apply_product_version_revision(op)
    assert res["disposition"] == "refused"
    assert res["decision"] == "block_unreviewed_or_stale_revision"
    assert reg.entries[("hardware_catalog", "hw-prod-synth-cpu-a")]["version_seq"] == 1


def test_steward_rollback_appends_restorative_revision_preserving_history() -> None:
    reg = ev._build_default_synthetic_registry()
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    hw_rev = reg.apply_product_version_revision(scenario["hardware_revision"])
    assert hw_rev["version_seq"] == 2

    non_steward = copy.deepcopy(scenario["rollback_operation"])
    non_steward["actor_role"] = "catalog_contributor"
    blocked = reg.rollback_revision(non_steward)
    assert blocked["disposition"] == "refused"
    assert blocked["decision"] == "block_unauthorized_rollback"

    rb = reg.rollback_revision(scenario["rollback_operation"])
    assert rb["disposition"] == "accepted"
    assert rb["version_seq"] == 3
    entry = reg.entries[("hardware_catalog", "hw-prod-synth-cpu-a")]
    assert entry["product_version"] == "rev-a0"
    assert len(entry["revision_history"]) == 2
    assert entry["revision_history"][1]["reason_code"] == "rollback_restoration"
    assert entry["original_evidence"]["product_version"] == "rev-a0"


# --- 4. Versioned alias conflict & expiry replay ----------------------------


def test_versioned_alias_conflict_retains_candidates_and_excludes_expired() -> None:
    reg = ev._build_default_synthetic_registry()
    scenario = copy.deepcopy(RECEIPT["checks"][1]["input_scenario"])
    for alias_op in scenario["aliases"]:
        res = reg.register_versioned_alias(alias_op)
        assert res["disposition"] == "accepted"

    conflict_lookup = reg.lookup_versioned_alias(scenario["lookup_query"])
    assert conflict_lookup["outcome"] == "candidates"
    assert conflict_lookup["conflict"] is True
    assert len(conflict_lookup["candidates"]) == 2
    for cand in conflict_lookup["candidates"]:
        assert cand["original_evidence"]["product_version"] == "1.0.0"

    # Auto-merge attempt on conflict blocks fail-closed.
    merge_query = copy.deepcopy(scenario["lookup_query"])
    merge_query["auto_merge_target"] = "sw-rel-synth-fork-alpha-1.0.0"
    blocked = reg.lookup_versioned_alias(merge_query)
    assert blocked["disposition"] == "refused"
    assert blocked["decision"] == "block_alias_conflict_auto_merge"

    # Expired alias stays recorded in history but is excluded from active matches.
    reg.register_versioned_alias(
        {
            "alias_id": "alias-synth-expired-01",
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-gpu-legacy",
            "product_version": "rev-1",
            "alias": "Legacy Accelerator Old Name",
            "scope": "model",
            "claim_origin": "submitted",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "effective_from": "2025-01-01T00:00:00Z",
            "effective_until": "2026-01-01T00:00:00Z",
        }
    )
    expired_res = reg.lookup_versioned_alias(
        {
            "catalog": "hardware_catalog",
            "alias": "Legacy Accelerator Old Name",
            "scope": "model",
            "product_version": "rev-1",
            "as_of": "2026-06-15T00:00:00Z",
        }
    )
    assert expired_res["outcome"] == "expired"
    assert expired_res["expired_aliases"] == ["alias-synth-expired-01"]
    assert expired_res["original_evidence_retained"] is True


# --- 5. Deprecated entries & non-inferred EOL -------------------------------


def test_deprecated_entry_retains_evidence_and_blocks_inferred_eol() -> None:
    reg = ev._build_default_synthetic_registry()
    res = reg.transition_lifecycle(
        {
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-gpu-legacy",
            "to_status": "deprecated",
            "claim_origin": "submitted",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "as_of": "2026-06-15T00:00:00Z",
            "synthesize_eol_date": True,
        }
    )
    assert res["disposition"] == "refused"
    assert res["decision"] == "block_inferred_eol_date"

    ok = reg.transition_lifecycle(
        {
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-gpu-legacy",
            "to_status": "deprecated",
            "claim_origin": "submitted",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "as_of": "2026-06-15T00:00:00Z",
        }
    )
    assert ok["disposition"] == "accepted"
    assert ok["eol_inferred"] is False
    obs = reg.resolve_user_observation(RECEIPT["observed_references"][1])
    assert obs["resolvable"] is True
    assert obs["lifecycle_status"] == "deprecated"
    assert obs["original_evidence"]["product_version"] == "rev-1"


# --- 6. Unknown licensing & public access hold ------------------------------


@pytest.mark.parametrize(
    "declared_license,expected_kind",
    [
        ({"spdx": None, "custom_text_ref": None, "marketing_label": None, "unknown": True}, "unknown"),
        ({"spdx": None, "custom_text_ref": None, "marketing_label": "Example Free"}, "marketing_label_only"),
        ({"spdx": None, "custom_text_ref": "synthetic://custom-terms", "marketing_label": None}, "custom"),
        ({"spdx": None, "custom_text_ref": None, "marketing_label": None}, "missing"),
    ],
)
def test_non_spdx_licensing_holds_redistribution_and_blocks_auto_approval(
    declared_license: dict, expected_kind: str
) -> None:
    reg = ev._build_default_synthetic_registry()
    claim = reg.record_licensing_claim(
        {
            "catalog": "software_catalog",
            "subject_id": "sw-rel-synth-agent-1.0.0",
            "license_claim_id": f"lic-synth-{expected_kind}",
            "claim_origin": "observed",
            "declared_license": declared_license,
            "public_access": True,
            "source_revision": "synth-tag-v1.0.0",
            "claim_text_ref": "synthetic://example/licenses/notice.txt",
        }
    )
    assert claim["disposition"] == "accepted"
    assert claim["license_kind"] == expected_kind
    assert claim["redistribution_decision"] == "held"
    assert claim["original_evidence_retained"] is True

    blocked = reg.evaluate_redistribution_decision(
        {
            "catalog": "software_catalog",
            "subject_id": "sw-rel-synth-agent-1.0.0",
            "decision": "approved",
            "reviewer": "synth-reviewer-2",
            "reviewed_at": "2026-06-15T00:00:00Z",
        }
    )
    assert blocked["disposition"] == "refused"
    assert blocked["decision"] == "block_unknown_license_approval"
    stored = reg.licensing_claims[("software_catalog", "sw-rel-synth-agent-1.0.0")]
    assert stored["redistribution_decision"]["decision"] == "held"
    assert stored["original_evidence"]["product_version"] == "1.0.0"


# --- 7. Fail-closed receipt validation mutations ----------------------------


@pytest.mark.parametrize(
    "mutator,expected_violation_prefix",
    [
        (
            lambda r: r["checks"][4].__setitem__("actual_disposition", "observed_pass"),
            "NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED",
        ),
        (
            lambda r: r["checks"][0].__setitem__("actual_disposition", "assumed_pass"),
            "UNKNOWN_DISPOSITION_REJECTED",
        ),
        (
            lambda r: r.__setitem__("operational_approval_granted", True),
            "operational_approval_granted_must_be_false",
        ),
        (
            lambda r: r.__setitem__("implicit_approval_allowed", True),
            "implicit_approval_allowed_must_be_false",
        ),
        (
            lambda r: r.__setitem__("passive_discovery_only", False),
            "passive_discovery_only_must_be_true",
        ),
        (
            lambda r: r.__setitem__("compute_opt_in_required", False),
            "compute_opt_in_required_must_be_true",
        ),
        (
            lambda r: r["non_covered_cases"].pop("live-postgres-catalog-staging-replay"),
            "non_covered_case_undocumented:live-postgres-catalog-staging-replay",
        ),
        (
            lambda r: r["input_digests"].__setitem__(
                "docs/architecture/three-collections.md", "sha256:" + "0" * 64
            ),
            "input_digest_mismatch:docs/architecture/three-collections.md",
        ),
        (
            lambda r: r["artifact_hashes"].__setitem__(
                "docs/release/catalog-maintenance.md", "sha256:" + "0" * 64
            ),
            "artifact_hash_mismatch:docs/release/catalog-maintenance.md",
        ),
        (
            lambda r: r["catalog_snapshots"]["hardware_catalog"]["products"][0].__setitem__(
                "serial_number", "SYNTHETIC-LEAK-01"
            ),
            "forbidden_keys_in_snapshot:hardware_catalog",
        ),
    ],
)
def test_receipt_validation_fails_closed_on_violations(
    mutator, expected_violation_prefix: str
) -> None:
    bad = copy.deepcopy(RECEIPT)
    mutator(bad)
    res = ev.validate_catalog_maintenance_receipt(bad, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith(expected_violation_prefix) for v in res["violations"]), res["violations"]
