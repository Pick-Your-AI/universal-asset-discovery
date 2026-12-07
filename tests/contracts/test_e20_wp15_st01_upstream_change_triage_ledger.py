"""Offline stdlib-only contract tests for UAD-E20-WP15-T01-ST01 (#1523).

Independently compares the upstream monitoring runbook
(``docs/release/upstream-monitoring.md``) with the synthetic triage ledger
receipt (``tests/fixtures/release/e20-wp15/receipt.json``) and exercises every
ledger entry, advisory replay case, disposition state, negative control, and
unknown/rejected scenario against the parent T01 module
(``tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py``).

100% offline, Python 3.12+ stdlib + pytest only, disposable synthetic data only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "upstream-monitoring.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp15" / "receipt.json"
T01_MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp15_and_verify_upstream_change_triage_ledger.py"
)


def _load_t01_module(module_name: str, file_path: Path) -> Any:
    """Load the parent T01 module, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_t01_module("e20_wp15_and_verify_upstream_change_triage_ledger", T01_MODULE_PATH)
RUNBOOK = DOC_PATH.read_text(encoding="utf-8")
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

DISPOSITION_STATES = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)


def _extract_markdown_section(doc: str, heading_prefix: str) -> str:
    pattern = re.compile(
        rf"^({re.escape(heading_prefix)}[^\n]*\n.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc)
    assert match is not None, f"missing markdown section starting with {heading_prefix}"
    return match.group(1)


def _parse_markdown_table(section_text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in section_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2, "expected header and at least one data row in markdown table"
    return rows[1:]


def _run_offline(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke a parent T01 evaluator with live network and subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return fn(*args, **kwargs)


# --- 1. Runbook evidence format, dispositions & architectural boundaries ----


def test_runbook_documents_evidence_format_dispositions_and_scope() -> None:
    assert "UAD-E20-WP15-T01 (#1518)" in RUNBOOK
    assert "#1523" in RUNBOOK
    assert "#1524" in RUNBOOK
    assert "UAD-E20-WP15 (#1513)" in RUNBOOK
    assert "RELEASE_MANAGER" in RUNBOOK
    assert "tests/fixtures/release/e20-wp15/receipt.json" in RUNBOOK
    assert "tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py" in RUNBOOK
    assert "tests/contracts/test_e20_wp15_st01_upstream_change_triage_ledger.py" in RUNBOOK
    assert "automatic_promotion_allowed: false" in RUNBOOK
    assert "operational_approval_granted: false" in RUNBOOK
    assert "implicit_approval_allowed: false" in RUNBOOK
    assert "passive_discovery_only: true" in RUNBOOK
    assert "compute_opt_in_required: true" in RUNBOOK

    sec1 = _extract_markdown_section(RUNBOOK, "## 1.")
    for disposition in DISPOSITION_STATES:
        assert f"`{disposition}`" in sec1
    assert "An `observed_pass` is never inferred from `not_run`, `not_supported`, or missing entries" in sec1
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec1

    disp_rows = _parse_markdown_table(sec1)
    parsed_dispositions = [row[0].strip("`") for row in disp_rows]
    assert parsed_dispositions == list(DISPOSITION_STATES)

    sec3 = _extract_markdown_section(RUNBOOK, "## 3.")
    for schema_name in T01.THREE_SCHEMAS:
        assert f"`{schema_name}`" in sec3
    assert "observed_at <= ingested_at" in sec3
    assert "unverified_fields" in sec3
    assert "block_collection_boundary_violation" in sec3


# --- 2. Independent comparison: docs/release/upstream-monitoring.md vs receipt.json ---


def test_runbook_and_receipt_independently_match_digests_and_metadata() -> None:
    assert RECEIPT["work_item"] == "UAD-E20-WP15-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP15"
    assert RECEIPT["subtasks"] == ["UAD-E20-WP15-T01-ST01", "UAD-E20-WP15-T01-ST02"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] in T01.DISPOSABLE_ENVIRONMENTS
    assert RECEIPT["runbook_ref"] == "docs/release/upstream-monitoring.md"
    assert RECEIPT["decision_id"] in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK
    assert RECEIPT["version"] in RUNBOOK
    assert RECEIPT["source"]["commit_sha"] in RUNBOOK

    sec2 = _extract_markdown_section(RUNBOOK, "## 2.")
    digest_rows = _parse_markdown_table(sec2)
    runbook_digests = {row[0].strip("`"): row[1].strip("`") for row in digest_rows}
    assert set(runbook_digests) == set(T01.REQUIRED_INPUT_PATHS)
    assert runbook_digests == RECEIPT["input_digests"]

    for rel_path, expected_digest in RECEIPT["input_digests"].items():
        actual_digest = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual_digest == expected_digest, rel_path

    for rel_path in T01.REQUIRED_ARTIFACT_PATHS:
        recorded = RECEIPT["artifact_hashes"][rel_path]
        actual = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == recorded, rel_path
    assert RECEIPT["artifact_hashes"][T01.EVALUATOR_REL_PATH] in sec2


def test_runbook_ledger_table_independently_matches_receipt_entries() -> None:
    sec4 = _extract_markdown_section(RUNBOOK, "## 4.")
    rows = _parse_markdown_table(sec4)
    by_entry_id = {entry["entry_id"]: entry for entry in RECEIPT["ledger_entries"]}
    assert len(rows) == len(by_entry_id) == 4

    for row in rows:
        entry_id = row[0].strip("`")
        dep_id = row[1].strip("`")
        stage = row[2].strip("`")
        ver_col = row[3]
        maintainer = row[4].strip("`")
        license_col = row[5]
        impact_col = row[6]
        decision_col = row[7]

        entry = by_entry_id[entry_id]
        assert entry["dependency_id"] == dep_id
        assert entry["ledger_stage"] == stage
        assert entry["original_maintainer"] == maintainer
        assert entry["version"]["supported_baseline"] in ver_col
        assert entry["version"]["candidate_version"] in ver_col
        adopted_str = (
            "null" if entry["version"]["adopted_version"] is None else entry["version"]["adopted_version"]
        )
        assert f"(`{adopted_str}`)" in ver_col
        assert entry["license"]["declared_spdx"] in license_col
        assert entry["license"]["compatibility_status"] in license_col
        assert entry["impact"]["severity"] in impact_col
        assert entry["impact"]["boundary"] in impact_col
        assert str(entry["impact"]["breaking_change"]).lower() in impact_col
        assert entry["release_notes_decision"]["decision"] in decision_col
        assert entry["release_notes_decision"]["decided_by"] in decision_col


def test_runbook_control_table_and_non_covered_cases_match_receipt() -> None:
    sec6 = _extract_markdown_section(RUNBOOK, "## 6.")
    rows = _parse_markdown_table(sec6)
    checks_by_id = {c["id"]: c for c in RECEIPT["checks"]}
    assert [row[0].strip("`") for row in rows] == list(checks_by_id)

    for row in rows:
        cid = row[0].strip("`")
        kind = row[1].strip("`")
        expected_disp = row[2].strip("`")
        actual_disp = row[3].strip("`")
        decision_text = row[4]

        check = checks_by_id[cid]
        assert check["kind"] == kind
        assert check["expected_disposition"] == expected_disp
        assert check["actual_disposition"] == actual_disp
        assert check["operational_approval_granted"] is False
        if "observed_decision" in check:
            assert check["observed_decision"] in decision_text

    sec7 = _extract_markdown_section(RUNBOOK, "## 7.")
    assert set(RECEIPT["non_covered_cases"]) == {
        "live-upstream-feed-polling",
        "live-production-deployment-promotion",
    }
    assert RECEIPT["non_covered_cases"]["live-upstream-feed-polling"]["disposition"] == "not_run"
    assert (
        RECEIPT["non_covered_cases"]["live-production-deployment-promotion"]["disposition"]
        == "not_supported"
    )
    for nc_id, nc_meta in RECEIPT["non_covered_cases"].items():
        assert f"`{nc_id}`" in sec7
        assert nc_meta["disposition"] in sec7


def test_supported_dependencies_and_receipt_pass_t01_validator_offline() -> None:
    res = _run_offline(T01.validate_upstream_receipt, copy.deepcopy(RECEIPT), root=ROOT)
    assert res["valid"] is True, res["violations"]
    assert res["operational_approval_granted"] is False

    deps = RECEIPT["supported_dependencies"]
    assert len(deps) == 4
    for dep in deps:
        assert dep["collection"] == "software_catalog"
        assert T01._is_valid_semver(dep["supported_version"])
        assert T01._is_valid_semver(dep["previous_version"])
        assert dep["original_maintainer"].strip()
        assert dep["boundary"] in T01.ALLOWED_BOUNDARIES
        assert isinstance(dep["compute_opt_in_required"], bool)


# --- 3. Ledger entries: new_upstream_change vs adopted_upgrade --------------


def test_ledger_entries_validate_and_preserve_lineage_and_stage_semantics() -> None:
    adopted = [e for e in RECEIPT["ledger_entries"] if e["ledger_stage"] == "adopted_upgrade"]
    new_changes = [e for e in RECEIPT["ledger_entries"] if e["ledger_stage"] == "new_upstream_change"]
    assert len(adopted) == 1
    assert len(new_changes) == 3

    for entry in RECEIPT["ledger_entries"]:
        res = _run_offline(T01.validate_ledger_entry, copy.deepcopy(entry))
        assert res["valid"] is True, f"{entry['entry_id']}: {res['violations']}"
        assert entry["collection"] == "software_catalog"
        assert entry["automatic_promotion"] is False
        assert entry["operational_approval_granted"] is False
        assert entry["passive_discovery_only"] is True
        assert entry["compute_opt_in"] is False

    # Adopted upgrade requires empty unverified_fields, compatible license, and human review.
    adopted_entry = adopted[0]
    assert adopted_entry["version"]["adopted_version"] == adopted_entry["version"]["candidate_version"]
    assert adopted_entry["unverified_fields"] == []
    assert adopted_entry["license"]["compatibility_status"] == "compatible"
    assert adopted_entry["release_notes_decision"]["decision"] == "adopt_with_review"
    assert adopted_entry["human_review"]["approved"] is True

    # New upstream changes keep adopted_version unset and preserve explicit unverified_fields.
    for entry in new_changes:
        assert entry["version"]["adopted_version"] is None
        assert len(entry["unverified_fields"]) >= 1


@pytest.mark.parametrize(
    "entry_idx,mutator,expected_violation",
    [
        (0, lambda e: e.__setitem__("entry_id", ""), "missing_entry_id"),
        (0, lambda e: e.__setitem__("dependency_id", ""), "missing_dependency_id"),
        (0, lambda e: e.__setitem__("upstream_name", ""), "missing_upstream_name"),
        (0, lambda e: e.__setitem__("ledger_stage", "auto_promoted"), "invalid_ledger_stage"),
        (0, lambda e: e["source"].__setitem__("source_id", "not-a-uuid"), "source_invalid_source_id"),
        (
            0,
            lambda e: e["source"].__setitem__("raw_payload_digest", "md5:1234"),
            "source_invalid_raw_payload_digest",
        ),
        (0, lambda e: e["source"].__setitem__("source_url", ""), "source_missing_source_url"),
        (0, lambda e: e["source"].__setitem__("observed_at", "not-iso"), "source_invalid_timestamps"),
        (0, lambda e: e["version"].__setitem__("supported_baseline", "latest"), "invalid_supported_baseline_version"),
        (0, lambda e: e["version"].__setitem__("candidate_version", "unknown"), "invalid_candidate_version"),
        (0, lambda e: e["impact"].__setitem__("severity", "extreme"), "invalid_impact_severity"),
        (0, lambda e: e["impact"].__setitem__("boundary", "kernel_driver"), "invalid_impact_boundary"),
        (0, lambda e: e["impact"].__setitem__("breaking_change", "no"), "invalid_breaking_change_flag"),
        (0, lambda e: e["license"].__setitem__("declared_spdx", ""), "missing_declared_spdx"),
        (0, lambda e: e["license"].__setitem__("license_text_ref", ""), "missing_license_text_ref"),
        (
            0,
            lambda e: e["release_notes_decision"].__setitem__("decision", "force_ship"),
            "invalid_release_notes_decision",
        ),
        (
            0,
            lambda e: e["release_notes_decision"].__setitem__("decided_by", "ANONYMOUS"),
            "invalid_decision_owner",
        ),
        (
            0,
            lambda e: e["release_notes_decision"].__setitem__("automatic_promotion", True),
            "decision_automatic_promotion_must_be_false",
        ),
        (
            0,
            lambda e: e.__setitem__("unverified_fields", "none"),
            "unverified_fields_must_be_list",
        ),
        (
            0,
            lambda e: e["release_notes_decision"].__setitem__("decision", "hold_triage"),
            "adopted_upgrade_requires_adopt_with_review_decision",
        ),
        (
            0,
            lambda e: e["human_review"].__setitem__("reviewer_role", "INTERN"),
            "invalid_human_reviewer_role",
        ),
        (
            0,
            lambda e: e["human_review"].__setitem__("reviewed_at", "2026-12-06"),
            "invalid_human_reviewed_at",
        ),
        (
            1,
            lambda e: e["impact"].__setitem__("unit_serial", "SYNTH-SERIAL-0001"),
            "collection_boundary_forbidden_field:impact.unit_serial",
        ),
        (
            1,
            lambda e: e.__setitem__("private_key", "synthetic-placeholder-key-marker"),
            "collection_boundary_forbidden_field:private_key",
        ),
    ],
)
def test_ledger_entry_rejects_invalid_and_boundary_mutations(
    entry_idx: int, mutator: Any, expected_violation: str
) -> None:
    entry = copy.deepcopy(RECEIPT["ledger_entries"][entry_idx])
    mutator(entry)
    res = _run_offline(T01.validate_ledger_entry, entry)
    assert res["valid"] is False
    assert expected_violation in res["violations"], res["violations"]


def test_ledger_entry_rejects_non_object_input() -> None:
    res = _run_offline(T01.validate_ledger_entry, "not-an-entry")
    assert res == {"valid": False, "violations": ["entry_must_be_object"]}


# --- 4. Advisory replay without guessing ------------------------------------


def test_advisory_replay_fixture_matches_receipt_outcome_offline() -> None:
    outcome = _run_offline(T01.replay_advisory_batch, copy.deepcopy(RECEIPT["advisory_replay_fixture"]))
    assert outcome == RECEIPT["advisory_replay_outcome"]
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["guessed_value_substituted"] is False
    assert outcome["auto_promoted"] is False


def test_advisory_replay_handles_missing_id_forbidden_keys_and_embedded_copyleft() -> None:
    batch = [
        {
            "advisory_id": "",
            "dependency_id": "dep-osquery-schema-pack-synthetic",
            "source_record_id": "feed-missing-id-01",
        },
        {
            "advisory_id": "SYNTH-ADV-2026-LEAK-02",
            "dependency_id": "dep-osquery-schema-pack-synthetic",
            "source_record_id": "feed-leak-02",
            "device_uuid": "22222222-2222-4222-8222-222222222222",
        },
        {
            "advisory_id": "SYNTH-ADV-2026-SSPL-03",
            "dependency_id": "dep-fleet-bridge-ext-synthetic",
            "source_record_id": "feed-sspl-03",
            "original_maintainer": "Fleet Device Management Inc.",
            "severity": "high",
            "affected_range": ">=4.53.0",
            "fixed_version": "4.53.2",
            "declared_spdx": "SSPL-1.0",
            "license_compatibility": "compatible",
            "boundary": "linked_library",
        },
        {
            "advisory_id": "SYNTH-ADV-2026-LINEAGE-04",
            "dependency_id": "dep-cbang-support-lib-synthetic",
            "source_record_id": "",
            "original_maintainer": "",
            "severity": "medium",
            "affected_range": ">=1.8.0",
            "fixed_version": "1.8.2",
            "declared_spdx": "LGPL-2.1-only",
            "license_compatibility": "compatible",
            "boundary": "linked_library",
        },
    ]
    outcome = _run_offline(T01.replay_advisory_batch, batch)
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["escalated_count"] == 4
    assert outcome["guessed_value_substituted"] is False
    assert outcome["auto_promoted"] is False

    by_id = {r["advisory_id"]: r for r in outcome["results"]}
    assert by_id[""]["decision"] == "escalate_unknown_advisory"
    assert by_id["SYNTH-ADV-2026-LEAK-02"]["decision"] == "block_collection_boundary_violation"
    assert by_id["SYNTH-ADV-2026-SSPL-03"]["decision"] == "escalate_incompatible_license"
    assert by_id["SYNTH-ADV-2026-LINEAGE-04"]["decision"] == "escalate_incomplete_lineage"


# --- 5. Every receipt check, negative control & fail-closed rejection -------


@pytest.mark.parametrize(
    "check",
    [c for c in RECEIPT["checks"] if c["kind"] in ("positive", "negative_control")],
    ids=lambda c: c["id"],
)
def test_every_receipt_control_scenario_matches_t01_evaluator(check: dict[str, Any]) -> None:
    outcome = _run_offline(T01.evaluate_upstream_triage, copy.deepcopy(check["input_scenario"]))
    assert outcome["decision"] == check["expected_decision"]
    assert outcome["decision"] == check["observed_decision"]
    assert outcome["disposition_class"] == check["expected_disposition"]
    assert outcome["disposition_class"] == check["actual_disposition"]
    assert outcome["operational_approval_granted"] is False
    assert outcome["guessed_value_substituted"] is False


@pytest.mark.parametrize(
    "scenario,expected_decision,expected_disp",
    [
        ("non-dict-scenario", "block_invalid_input", "expected_fail_blocked"),
        (
            {
                "environment": "staging_disposable",
                "targets_live_environment": True,
                "target_collection": "software_catalog",
            },
            "block_out_of_scope",
            "not_supported",
        ),
        (
            {
                "environment": "staging_disposable",
                "claimed_disposition": "mostly_passing",
                "target_collection": "software_catalog",
            },
            "UNKNOWN_DISPOSITION_REJECTED",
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
                "target_collection": "user_data",
            },
            "block_collection_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": False,
            },
            "block_compute_opt_in_violation",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "",
                "source_url": "https://example.invalid/upstream/osquery-synthetic",
            },
            "block_incomplete_lineage_or_maintainer",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "osquery Upstream Maintainers",
                "source_url": "https://example.invalid/upstream/osquery-synthetic",
                "candidate_version": "1.4.3",
                "declared_spdx": "Apache-2.0",
                "license_compatibility": "compatible",
                "requested_ledger_stage": "canary_rollout",
            },
            "block_unknown_ledger_stage",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "osquery Upstream Maintainers",
                "source_url": "https://example.invalid/upstream/osquery-synthetic",
                "candidate_version": "1.4.3",
                "declared_spdx": "Apache-2.0",
                "license_compatibility": "compatible",
                "requested_ledger_stage": "adopted_upgrade",
                "unverified_fields": ["pending_abi_check"],
                "human_review_approved": True,
                "reviewer_role": "RELEASE_MANAGER",
            },
            "block_unverified_adoption",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "osquery Upstream Maintainers",
                "source_url": "https://example.invalid/upstream/osquery-synthetic",
                "candidate_version": "1.4.3",
                "declared_spdx": "Apache-2.0",
                "license_compatibility": "compatible",
                "requested_ledger_stage": "adopted_upgrade",
                "unverified_fields": [],
                "human_review_approved": False,
                "reviewer_role": "RELEASE_MANAGER",
            },
            "block_missing_human_review",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "Fleet Device Management Inc.",
                "source_url": "https://example.invalid/upstream/fleet-synthetic",
                "candidate_version": "4.53.0",
                "declared_spdx": "NOASSERTION",
                "license_compatibility": "unknown",
                "requested_ledger_stage": "new_upstream_change",
            },
            "block_unknown_version_or_license",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "Fleet Device Management Inc.",
                "source_url": "https://example.invalid/upstream/fleet-synthetic",
                "candidate_version": "4.53.0",
                "declared_spdx": "GPL-3.0-only",
                "license_compatibility": "incompatible",
                "boundary": "bundled_distribution",
                "requested_ledger_stage": "new_upstream_change",
            },
            "escalate_incompatible_license_hold",
            "observed_pass",
        ),
        (
            {
                "environment": "staging_disposable",
                "input_digests_verified": True,
                "target_collection": "software_catalog",
                "passive_discovery_only": True,
                "compute_opt_in_requested": False,
                "original_maintainer": "Cauldron Development LLC",
                "source_url": "https://example.invalid/upstream/cbang-synthetic",
                "candidate_version": "1.8.1",
                "declared_spdx": "LGPL-2.1-only",
                "license_compatibility": "compatible",
                "boundary": "linked_library",
                "requested_ledger_stage": "new_upstream_change",
                "has_advisory": True,
                "fixed_version": "tbd",
            },
            "escalate_no_fixed_release_hold",
            "observed_pass",
        ),
    ],
)
def test_evaluate_upstream_triage_fail_closed_matrix(
    scenario: Any, expected_decision: str, expected_disp: str
) -> None:
    outcome = _run_offline(T01.evaluate_upstream_triage, scenario)
    assert outcome["decision"] == expected_decision
    assert outcome["disposition_class"] == expected_disp
    assert outcome["operational_approval_granted"] is False
    assert outcome["guessed_value_substituted"] is False


def test_non_covered_dispositions_and_receipt_tamper_guards() -> None:
    # Non-dict receipt fails closed.
    bad_shape = _run_offline(T01.validate_upstream_receipt, "not-a-receipt", root=ROOT)
    assert bad_shape["valid"] is False
    assert bad_shape["violations"] == ["receipt_must_be_object"]

    # Coercing out_of_scope (not_supported) into observed_pass is blocked.
    tampered_oos = copy.deepcopy(RECEIPT)
    oos_check = next(c for c in tampered_oos["checks"] if c["kind"] == "out_of_scope")
    oos_check["actual_disposition"] = "observed_pass"
    res_oos = _run_offline(T01.validate_upstream_receipt, tampered_oos, root=ROOT)
    assert res_oos["valid"] is False
    assert any("invalid_non_covered_disposition" in v for v in res_oos["violations"])

    # Removing non_covered_cases documentation blocks receipt.
    tampered_nc = copy.deepcopy(RECEIPT)
    tampered_nc["non_covered_cases"].pop("live-upstream-feed-polling")
    res_nc = _run_offline(T01.validate_upstream_receipt, tampered_nc, root=ROOT)
    assert res_nc["valid"] is False
    assert "undocumented_non_covered_case:live-upstream-feed-polling" in res_nc["violations"]

    # Operational approval or compute opt-in tamper blocks receipt.
    tampered_flags = copy.deepcopy(RECEIPT)
    tampered_flags["operational_approval_granted"] = True
    tampered_flags["implicit_approval_allowed"] = True
    tampered_flags["compute_opt_in_required"] = False
    res_flags = _run_offline(T01.validate_upstream_receipt, tampered_flags, root=ROOT)
    assert res_flags["valid"] is False
    for expected in (
        "operational_approval_must_be_false",
        "implicit_approval_must_be_false",
        "compute_opt_in_required_must_be_true",
    ):
        assert expected in res_flags["violations"]

    # Removing all negative controls blocks receipt.
    no_neg = copy.deepcopy(RECEIPT)
    no_neg["checks"] = [c for c in no_neg["checks"] if c["kind"] != "negative_control"]
    res_no_neg = _run_offline(T01.validate_upstream_receipt, no_neg, root=ROOT)
    assert res_no_neg["valid"] is False
    assert "missing_negative_control" in res_no_neg["violations"]


def test_receipt_and_runbook_are_synthetic_only_without_credentials() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["decision_id"]
    assert "synthetic" in RECEIPT["version"]
