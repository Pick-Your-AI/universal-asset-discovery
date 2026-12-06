"""Contract tests for upstream change triage ledger (UAD-E20-WP15-T01, #1518).

Covers UAD-E20-WP15 (#1513), UAD-E20-WP15-T01 (#1518), ST01 (#1523), and ST02 (#1524):
- Independently compares docs/release/upstream-monitoring.md runbook decisions,
  digests, dispositions, ledger entries, controls, and non-covered cases against
  tests/fixtures/release/e20-wp15/receipt.json.
- Verifies ledger entries distinguish new_upstream_change from adopted_upgrade
  with exact source, version, impact, original maintainer, license, and zero
  automatic promotion or operational approval.
- Replays synthetic fixture advisories with duplicate IDs (conflicting and exact),
  incompatible licenses, and no fixed release, verifying escalation without
  substituting guesses.
- Verifies fail-closed blocking on failed negative controls, unknown dispositions,
  digest mismatches, user_data leakage, and compute opt-in violations.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "upstream-monitoring.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp15" / "receipt.json"
MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp15_and_verify_upstream_change_triage_ledger.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp15_and_verify_upstream_change_triage_ledger",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_evaluator()
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Receipt & runbook independent comparison (ST01 / ST02) --------------


def test_receipt_verifies_cleanly_against_repo_inputs() -> None:
    result = ev.validate_upstream_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["automatic_promotion_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_runbook_and_receipt_agree_on_decisions_digests_and_ledger() -> None:
    assert RECEIPT["decision_id"] in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK
    assert RECEIPT["owner"] in RUNBOOK
    assert RECEIPT["version"] in RUNBOOK
    assert RECEIPT["source"]["commit_sha"] in RUNBOOK

    for disposition in ev.VALID_DISPOSITIONS:
        assert disposition in RUNBOOK

    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in RUNBOOK
        assert digest in RUNBOOK

    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH] in RUNBOOK

    for entry in RECEIPT["ledger_entries"]:
        assert entry["entry_id"] in RUNBOOK
        assert entry["dependency_id"] in RUNBOOK
        assert entry["ledger_stage"] in RUNBOOK
        assert entry["original_maintainer"] in RUNBOOK
        assert entry["release_notes_decision"]["decision"] in RUNBOOK

    for check in RECEIPT["checks"]:
        assert check["id"] in RUNBOOK
        assert check["actual_disposition"] in RUNBOOK
        if "observed_decision" in check:
            assert check["observed_decision"] in RUNBOOK

    for non_covered_id in RECEIPT["non_covered_cases"]:
        assert non_covered_id in RUNBOOK


def test_independently_compare_runbook_unknown_and_rejected_cases() -> None:
    rejected_controls = [
        c for c in RECEIPT["checks"] if c["expected_disposition"] == "expected_fail_blocked"
    ]
    assert len(rejected_controls) >= 6
    for ctrl in rejected_controls:
        outcome = ev.evaluate_upstream_triage(ctrl["input_scenario"])
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["guessed_value_substituted"] is False
        assert outcome["operational_approval_granted"] is False
        assert ctrl["id"] in RUNBOOK
        assert ctrl["observed_decision"] in RUNBOOK

    unknown_ctrl = next(
        c for c in rejected_controls if c["id"] == "neg-unknown-version-or-license-rejected"
    )
    assert unknown_ctrl["observed_decision"] == "block_unknown_version_or_license"


# --- 2. Ledger distinction (new_upstream_change vs adopted_upgrade) ---------


def test_ledger_distinguishes_new_upstream_change_from_adopted_upgrade() -> None:
    entries = RECEIPT["ledger_entries"]
    adopted = [e for e in entries if e["ledger_stage"] == "adopted_upgrade"]
    new_changes = [e for e in entries if e["ledger_stage"] == "new_upstream_change"]

    assert len(adopted) == 1
    assert len(new_changes) == 3

    for entry in entries:
        res = ev.validate_ledger_entry(copy.deepcopy(entry))
        assert res["valid"] is True, f"{entry['entry_id']}: {res['violations']}"
        assert entry["collection"] == "software_catalog"
        assert entry["automatic_promotion"] is False
        assert entry["operational_approval_granted"] is False

    assert adopted[0]["version"]["adopted_version"] == adopted[0]["version"]["candidate_version"]
    assert adopted[0]["unverified_fields"] == []
    assert adopted[0]["human_review"]["approved"] is True

    for entry in new_changes:
        assert entry["version"]["adopted_version"] is None


def test_ledger_accepts_equal_observed_and_ingested_timestamps() -> None:
    entry = copy.deepcopy(RECEIPT["ledger_entries"][0])
    entry["source"]["observed_at"] = "2026-12-06T18:00:05Z"
    entry["source"]["ingested_at"] = "2026-12-06T18:00:05Z"
    res = ev.validate_ledger_entry(entry)
    assert res["valid"] is True, res["violations"]


@pytest.mark.parametrize(
    "entry_idx,mutator,expected_violation",
    [
        (0, lambda e: e.__setitem__("automatic_promotion", True), "automatic_promotion_must_be_false"),
        (0, lambda e: e.__setitem__("operational_approval_granted", True), "operational_approval_must_be_false"),
        (0, lambda e: e.__setitem__("collection", "user_data"), "ledger_must_reside_in_software_catalog"),
        (
            0,
            lambda e: e["source"].__setitem__("device_id", "11111111-1111-4111-8111-111111111111"),
            "collection_boundary_forbidden_field:source.device_id",
        ),
        (
            0,
            lambda e: e.__setitem__("api_key", "synthetic-leak-marker"),
            "collection_boundary_forbidden_field:api_key",
        ),
        (0, lambda e: e.__setitem__("compute_opt_in", True), "compute_opt_in_must_be_false"),
        (0, lambda e: e.__setitem__("passive_discovery_only", False), "passive_discovery_only_must_be_true"),
        (0, lambda e: e.__setitem__("original_maintainer", ""), "missing_original_maintainer"),
        (0, lambda e: e["source"].__setitem__("pinned_revision", "main"), "source_invalid_pinned_revision"),
        (
            0,
            lambda e: e["source"].__setitem__("observed_at", "2026-12-06T19:00:00Z"),
            "source_observed_after_ingested",
        ),
        (1, lambda e: e["version"].__setitem__("adopted_version", "8.0.4"), "new_upstream_change_must_not_set_adopted_version"),
        (0, lambda e: e["unverified_fields"].append("unconfirmed_abi"), "adopted_upgrade_cannot_have_unverified_fields"),
        (
            0,
            lambda e: e["license"].__setitem__("compatibility_status", "incompatible"),
            "adopted_upgrade_requires_compatible_license",
        ),
        (
            0,
            lambda e: e["human_review"].__setitem__("approved", False),
            "adopted_upgrade_requires_human_review",
        ),
        (
            0,
            lambda e: e["version"].__setitem__("adopted_version", "1.4.2"),
            "adopted_version_must_match_candidate_version",
        ),
    ],
)
def test_ledger_entry_rejects_boundary_and_promotion_violations(
    entry_idx: int, mutator, expected_violation: str
) -> None:
    entry = copy.deepcopy(RECEIPT["ledger_entries"][entry_idx])
    mutator(entry)
    res = ev.validate_ledger_entry(entry)
    assert res["valid"] is False
    assert expected_violation in res["violations"], res["violations"]


# --- 3. Advisory replay: duplicate IDs, incompatible licenses, no fixed release ---


def test_advisory_replay_escalates_without_substituting_guesses() -> None:
    fixture = copy.deepcopy(RECEIPT["advisory_replay_fixture"])
    outcome = ev.replay_advisory_batch(fixture)
    assert outcome == RECEIPT["advisory_replay_outcome"]
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["escalated_count"] == 3
    assert outcome["guessed_value_substituted"] is False
    assert outcome["auto_promoted"] is False

    by_id = {r["advisory_id"]: r for r in outcome["results"]}

    dup = by_id["SYNTH-ADV-2026-DUP-01"]
    assert dup["decision"] == "escalate_duplicate_advisory_id"
    assert dup["duplicate_kind"] == "conflicting_duplicate_advisory_id"
    assert dup["occurrence_count"] == 2
    assert dup["escalation_required"] is True
    assert dup["escalation_target"] == "SECURITY_ONCALL_RESPONDER"
    assert dup["fixed_version"] is None
    assert dup["guessed_value_substituted"] is False
    assert dup["auto_promote_blocked"] is True
    assert dup["preserved_source_record_ids"] == [
        "feed-a-synth-dup-01",
        "feed-b-synth-dup-01-conflict",
    ]

    lic = by_id["SYNTH-ADV-2026-LIC-02"]
    assert lic["decision"] == "escalate_incompatible_license"
    assert lic["escalation_required"] is True
    assert lic["escalation_target"] == "LICENSE_COMPLIANCE_OFFICER"
    assert lic["guessed_value_substituted"] is False
    assert lic["auto_promote_blocked"] is True
    assert "license_compatibility" in lic["unverified_fields"]

    nofix = by_id["SYNTH-ADV-2026-NOFIX-03"]
    assert nofix["decision"] == "escalate_no_fixed_release"
    assert nofix["escalation_required"] is True
    assert nofix["escalation_target"] == "SECURITY_ONCALL_RESPONDER"
    assert nofix["fixed_version"] is None
    assert nofix["guessed_value_substituted"] is False
    assert nofix["auto_promote_blocked"] is True
    assert "fixed_version_unavailable" in nofix["unverified_fields"]

    clean = by_id["SYNTH-ADV-2026-CLEAN-04"]
    assert clean["decision"] == "triage_new_upstream_advisory"
    assert clean["escalation_required"] is False
    assert clean["fixed_version"] == "1.4.3"
    assert clean["auto_promote_blocked"] is True


def test_advisory_replay_escalates_identical_duplicate_and_unresolved_tokens() -> None:
    identical_dup = {
        "advisory_id": "SYNTH-ADV-2026-IDENT-01",
        "dependency_id": "dep-osquery-schema-pack-synthetic",
        "source_record_id": "feed-a-ident-1",
        "original_maintainer": "osquery Upstream Maintainers",
        "severity": "low",
        "affected_range": "<1.4.3",
        "fixed_version": "1.4.3",
        "declared_spdx": "Apache-2.0",
        "license_compatibility": "compatible",
        "boundary": "api_client_only",
    }
    identical_dup_copy = copy.deepcopy(identical_dup)
    identical_dup_copy["source_record_id"] = "feed-b-ident-2"

    unresolved_fix = {
        "advisory_id": "SYNTH-ADV-2026-TBD-02",
        "dependency_id": "dep-cbang-support-lib-synthetic",
        "source_record_id": "feed-a-tbd-02",
        "original_maintainer": "Cauldron Development LLC",
        "severity": "high",
        "affected_range": ">=1.8.0",
        "fixed_version": "assumed-patched",
        "declared_spdx": "LGPL-2.1-only",
        "license_compatibility": "compatible",
        "boundary": "linked_library",
    }

    unknown_lic = {
        "advisory_id": "SYNTH-ADV-2026-UNKLIC-03",
        "dependency_id": "dep-fleet-bridge-ext-synthetic",
        "source_record_id": "feed-a-unklic-03",
        "original_maintainer": "Fleet Device Management Inc.",
        "severity": "medium",
        "affected_range": ">=4.52.0",
        "fixed_version": "4.52.1",
        "declared_spdx": "NOASSERTION",
        "license_compatibility": "unknown",
        "boundary": "bundled_distribution",
    }

    outcome = ev.replay_advisory_batch([identical_dup, identical_dup_copy, unresolved_fix, unknown_lic])
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["escalated_count"] == 3
    assert outcome["guessed_value_substituted"] is False
    by_id = {r["advisory_id"]: r for r in outcome["results"]}

    assert by_id["SYNTH-ADV-2026-IDENT-01"]["duplicate_kind"] == "exact_duplicate_advisory_id"
    assert by_id["SYNTH-ADV-2026-IDENT-01"]["fixed_version"] is None
    assert by_id["SYNTH-ADV-2026-TBD-02"]["decision"] == "escalate_no_fixed_release"
    assert by_id["SYNTH-ADV-2026-TBD-02"]["fixed_version"] is None
    assert by_id["SYNTH-ADV-2026-UNKLIC-03"]["decision"] == "escalate_incompatible_license"


def test_advisory_replay_rejects_empty_batch() -> None:
    outcome = ev.replay_advisory_batch([])
    assert outcome["valid"] is False
    assert outcome["escalated"] is True
    assert outcome["guessed_value_substituted"] is False


# --- 4. Fail-closed negative & receipt tamper tests -------------------------


@pytest.mark.parametrize(
    "scenario,expected_decision,expected_disp",
    [
        (
            {"environment": "production", "target_collection": "software_catalog"},
            "block_out_of_scope",
            "not_supported",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": False,
                "target_collection": "software_catalog",
            },
            "block_invalid_input_digest",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "operational_approval_requested": True,
                "target_collection": "software_catalog",
            },
            "block_automatic_promotion_or_approval",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "compute_opt_in_requested": True,
            },
            "block_compute_opt_in_violation",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "advisories": RECEIPT["advisory_replay_fixture"],
                "claim_resolved_without_escalation": True,
            },
            "block_unverified_advisory_promotion",
            "expected_fail_blocked",
        ),
    ],
)
def test_evaluate_upstream_triage_negative_and_boundary_scenarios(
    scenario: dict, expected_decision: str, expected_disp: str
) -> None:
    outcome = ev.evaluate_upstream_triage(scenario)
    assert outcome["decision"] == expected_decision
    assert outcome["disposition_class"] == expected_disp
    assert outcome["operational_approval_granted"] is False
    assert outcome["guessed_value_substituted"] is False


def test_failed_negative_control_blocks_entire_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    neg = next(c for c in tampered["checks"] if c["kind"] == "negative_control")
    neg["actual_disposition"] = "observed_pass"
    res = ev.validate_upstream_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any("failed_negative_control_blocks_receipt" in v for v in res["violations"])


def test_unknown_disposition_rejected_fail_closed() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["checks"][0]["actual_disposition"] = "assumed_pass"
    res = ev.validate_upstream_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any("UNKNOWN_DISPOSITION_REJECTED" in v for v in res["violations"])


def test_non_covered_not_run_cannot_pass_as_observed_pass() -> None:
    tampered = copy.deepcopy(RECEIPT)
    deferred = next(c for c in tampered["checks"] if c["kind"] == "deferred")
    deferred["actual_disposition"] = "observed_pass"
    res = ev.validate_upstream_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any("invalid_non_covered_disposition" in v for v in res["violations"])


def test_digest_mismatch_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    first_input = next(iter(tampered["input_digests"]))
    tampered["input_digests"][first_input] = "sha256:" + "f" * 64
    res = ev.validate_upstream_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert f"input_digest_mismatch:{first_input}" in res["violations"]

    tampered_art = copy.deepcopy(RECEIPT)
    tampered_art["artifact_hashes"][ev.EVALUATOR_REL_PATH] = "sha256:" + "e" * 64
    res_art = ev.validate_upstream_receipt(tampered_art, root=ROOT)
    assert res_art["valid"] is False
    assert f"artifact_hash_mismatch:{ev.EVALUATOR_REL_PATH}" in res_art["violations"]


def test_missing_ledger_stage_or_operational_approval_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["ledger_entries"] = [
        e for e in tampered["ledger_entries"] if e["ledger_stage"] != "adopted_upgrade"
    ]
    res = ev.validate_upstream_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert "missing_adopted_upgrade_ledger_entry" in res["violations"]

    tampered_auto = copy.deepcopy(RECEIPT)
    tampered_auto["automatic_promotion_allowed"] = True
    res_auto = ev.validate_upstream_receipt(tampered_auto, root=ROOT)
    assert res_auto["valid"] is False
    assert "automatic_promotion_must_be_false" in res_auto["violations"]
