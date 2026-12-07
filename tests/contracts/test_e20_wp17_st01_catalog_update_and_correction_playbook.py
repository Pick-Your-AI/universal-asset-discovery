"""Offline ST01 contract tests for catalog update and correction playbook (UAD-E20-WP17-T01-ST01, #1527).

Independently compares the playbook evidence format and decision at
``docs/release/catalog-maintenance.md`` against ``tests/fixtures/release/e20-wp17/receipt.json``
and exercises every synthetic scenario, disposition boundary (``observed_pass``,
``expected_fail_blocked``, ``not_run``, ``not_supported``), three-collection isolation
invariant, and negative control against the parent T01 evaluator module:
  ``tests/contracts/e20_wp17_and_verify_catalog_update_and_correction_playboo.py``

Python 3.12+ standard library + pytest only. 100% offline, disposable/synthetic data only.
"""
from __future__ import annotations

import copy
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
DOC_PATH = ROOT / "docs" / "release" / "catalog-maintenance.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp17" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp17_and_verify_catalog_update_and_correction_playboo.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp17_and_verify_catalog_update_and_correction_playboo.py"
)


def _load_parent_module() -> Any:
    """Load the parent T01 evaluator module, registering sys.modules before exec_module."""
    module_name = "e20_wp17_and_verify_catalog_update_and_correction_playboo"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
PLAYBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _evaluate_offline(scenario: Any) -> dict[str, Any]:
    """Run T01.evaluate_catalog_control with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.evaluate_catalog_control(scenario)


def _validate_receipt_offline(receipt: dict[str, Any], *, root: Path = ROOT) -> dict[str, Any]:
    """Run T01.validate_catalog_maintenance_receipt with network and subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.validate_catalog_maintenance_receipt(receipt, root=root)


def _parse_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading}"
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, raw_line in enumerate(lines):
        if raw_line.strip().startswith(header_prefix):
            start_idx = idx
            break
    assert start_idx is not None, f"Missing table starting with {header_prefix!r}"

    rows: list[list[str]] = []
    for raw_line in lines[start_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"Table starting with {header_prefix!r} has no data rows"
    return rows


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`")


def compare_playbook_with_receipt(
    playbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently compare docs/release/catalog-maintenance.md against receipt.json."""
    mismatches: list[str] = []

    # 1. Header metadata & decision alignment.
    decision_id_match = re.search(
        r"\*\*Decision ID:\*\*\s*`([^`]+)`",
        playbook_text,
    )
    if decision_id_match is None or decision_id_match.group(1) != receipt.get("decision_id"):
        mismatches.append("decision_id_mismatch")

    overall_match = re.search(
        r"\*\*Overall decision:\*\*\s*`([^`]+)`",
        playbook_text,
    )
    if overall_match is None or overall_match.group(1) != receipt.get("overall_decision"):
        mismatches.append("overall_decision_mismatch")

    owner_match = re.search(r"\*\*Owner:\*\*\s*`([^`]+)`", playbook_text)
    if owner_match is None or owner_match.group(1) != receipt.get("owner"):
        mismatches.append("owner_mismatch")

    # 2. Operational approval / passive discovery flags.
    for flag_name, expected_val in (
        ("operational_approval_granted", False),
        ("implicit_approval_allowed", False),
        ("passive_discovery_only", True),
        ("compute_opt_in_required", True),
    ):
        expected_str = "true" if expected_val else "false"
        if receipt.get(flag_name) is not expected_val:
            mismatches.append(f"receipt_flag_mismatch:{flag_name}")
        if f"{flag_name}: {expected_str}" not in playbook_text:
            mismatches.append(f"playbook_flag_missing:{flag_name}")

    # 3. Section 1 disposition table (observed_pass, expected_fail_blocked, not_run, not_supported).
    sec1 = _parse_markdown_section(
        playbook_text, "## 1. Evidence Format & Disposition States"
    )
    disp_rows = _parse_markdown_table(
        sec1, "| Disposition | Meaning | Receipt & Gate Effect |"
    )
    doc_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    if doc_dispositions != set(ev.VALID_DISPOSITIONS):
        mismatches.append("disposition_vocabulary_mismatch")
    if "An `observed_pass` is never inferred from `not_run` or `not_supported`" not in sec1:
        mismatches.append("missing_not_run_not_supported_distinction")
    if "UNKNOWN_DISPOSITION_REJECTED" not in sec1:
        mismatches.append("missing_unknown_disposition_rule")
    if "NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED" not in sec1:
        mismatches.append("missing_negative_control_block_rule")

    # 4. Section 2 version, commit SHA, pinned input digests & evaluator hash.
    sec2 = _parse_markdown_section(playbook_text, "## 2. Version & Pinned Input Digests")
    ver_match = re.search(r"\*\*Product version \(`version`\):\*\*\s*`([^`]+)`", sec2)
    if ver_match is None or ver_match.group(1) != receipt.get("version"):
        mismatches.append("version_mismatch")

    sha_match = re.search(r"\*\*Pinned source commit SHA:\*\*\s*`([^`]+)`", sec2)
    expected_sha = (receipt.get("source") or {}).get("commit_sha")
    if sha_match is None or sha_match.group(1) != expected_sha:
        mismatches.append("source_commit_sha_mismatch")

    input_rows = _parse_markdown_table(sec2, "| Pinned input path | SHA-256 digest |")
    doc_inputs = {_strip_ticks(p): _strip_ticks(d) for p, d in input_rows}
    if doc_inputs != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    eval_hash_match = re.search(
        rf"`{re.escape(ev.EVALUATOR_REL_PATH)}`:\s*`([^`]+)`",
        sec2,
    )
    expected_eval_hash = (receipt.get("artifact_hashes") or {}).get(ev.EVALUATOR_REL_PATH)
    if eval_hash_match is None or eval_hash_match.group(1) != expected_eval_hash:
        mismatches.append("evaluator_hash_mismatch")

    # 5. Section 5 recorded synthetic control outcomes table vs receipt["checks"].
    sec5 = _parse_markdown_section(playbook_text, "## 5. Recorded Synthetic Control Outcomes")
    outcome_rows = _parse_markdown_table(
        sec5, "| Control ID | Kind | Expected | Actual | Observed Decision |"
    )
    doc_checks = {
        _strip_ticks(cid): (
            _strip_ticks(kind),
            _strip_ticks(expected),
            _strip_ticks(actual),
            _strip_ticks(decision),
        )
        for cid, kind, expected, actual, decision in outcome_rows
    }
    receipt_checks = {chk["id"]: chk for chk in (receipt.get("checks") or [])}
    if set(doc_checks) != set(receipt_checks):
        mismatches.append("checks_id_set_mismatch")
    else:
        for cid, chk in receipt_checks.items():
            expected_tuple = (
                chk.get("kind"),
                chk.get("expected_disposition"),
                chk.get("actual_disposition"),
                chk.get("observed_decision"),
            )
            if doc_checks[cid] != expected_tuple:
                mismatches.append(f"check_row_mismatch:{cid}")

    # 6. Section 6 explicit non-covered cases vs receipt["non_covered_cases"].
    sec6 = _parse_markdown_section(playbook_text, "## 6. Explicit Non-Covered Cases")
    receipt_non_covered = receipt.get("non_covered_cases") or {}
    for nc_id in receipt_non_covered:
        if f"`{nc_id}`" not in sec6:
            mismatches.append(f"non_covered_case_missing_in_doc:{nc_id}")
    for check in receipt.get("checks") or []:
        if check.get("actual_disposition") in ("not_run", "not_supported"):
            cid = check.get("id")
            if cid not in receipt_non_covered:
                mismatches.append(f"non_covered_case_missing_in_receipt:{cid}")

    # 7. Verify all relative markdown links resolve inside root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", playbook_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://")):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root)):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# --- 1. ST01 deliverables, evidence format & disposition distinction --------


def test_st01_deliverables_and_disposition_distinction_documented() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP17-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP17"
    assert "UAD-E20-WP17-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["playbook_ref"] == "docs/release/catalog-maintenance.md"
    assert "#1527" in PLAYBOOK
    assert "RELEASE_MANAGER" in PLAYBOOK

    # Disposition distinction: observed_pass vs expected_fail_blocked vs not_run vs not_supported.
    sec1 = _parse_markdown_section(
        PLAYBOOK, "## 1. Evidence Format & Disposition States"
    )
    for disposition in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disposition}`" in sec1
    assert "An `observed_pass` is never inferred from `not_run` or `not_supported`" in sec1
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec1
    assert "NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED" in sec1

    # Architectural constraints documented in Section 3.
    sec3 = _parse_markdown_section(
        PLAYBOOK, "## 3. Architectural Boundaries & Three-Collection Isolation"
    )
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in sec3
    assert "unverified_fields" in sec3
    assert "original_evidence" in sec3
    assert "passive_discovery_only: true" in sec3
    assert "compute_opt_in_required: true" in sec3


# --- 2. Independent playbook vs receipt comparison & drift controls ---------


def test_independent_playbook_and_receipt_match_with_verified_digests() -> None:
    mismatches = compare_playbook_with_receipt(PLAYBOOK, RECEIPT, root=ROOT)
    assert mismatches == [], mismatches

    # Recompute SHA-256 of every pinned input and artifact independently against disk.
    for rel_path in ev.REQUIRED_INPUT_PATHS:
        assert rel_path in RECEIPT["input_digests"]
        assert ev.sha256_of_path(ROOT / rel_path) == RECEIPT["input_digests"][rel_path]

    for rel_path in ev.REQUIRED_ARTIFACT_PATHS:
        assert rel_path in RECEIPT["artifact_hashes"]
        assert ev.sha256_of_path(ROOT / rel_path) == RECEIPT["artifact_hashes"][rel_path]

    # Parent T01 receipt validator succeeds offline.
    res = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert res["valid"] is True, res["violations"]
    assert res["checked_controls"] == 11
    assert res["operational_approval_granted"] is False


@pytest.mark.parametrize(
    ("mutation_label", "mutator", "expected_mismatch"),
    [
        (
            "decision_id_drift",
            lambda r: r.__setitem__("decision_id", "e20-wp17-synthetic-tampered-999"),
            "decision_id_mismatch",
        ),
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "operational_approval_granted"),
            "overall_decision_mismatch",
        ),
        (
            "owner_drift",
            lambda r: r.__setitem__("owner", "UNRELATED_ROLE"),
            "owner_mismatch",
        ),
        (
            "operational_approval_drift",
            lambda r: r.__setitem__("operational_approval_granted", True),
            "receipt_flag_mismatch:operational_approval_granted",
        ),
        (
            "version_drift",
            lambda r: r.__setitem__("version", "9.9.9-tampered"),
            "version_mismatch",
        ),
        (
            "commit_sha_drift",
            lambda r: r["source"].__setitem__("commit_sha", "0" * 40),
            "source_commit_sha_mismatch",
        ),
        (
            "input_digest_drift",
            lambda r: r["input_digests"].__setitem__(
                "docs/architecture/three-collections.md", "sha256:" + "a" * 64
            ),
            "input_digests_table_mismatch",
        ),
        (
            "evaluator_hash_drift",
            lambda r: r["artifact_hashes"].__setitem__(
                ev.EVALUATOR_REL_PATH, "sha256:" + "b" * 64
            ),
            "evaluator_hash_mismatch",
        ),
        (
            "check_disposition_drift",
            lambda r: r["checks"][9].__setitem__("actual_disposition", "observed_pass"),
            "check_row_mismatch:live-postgres-catalog-staging-replay",
        ),
        (
            "non_covered_case_dropped",
            lambda r: r["non_covered_cases"].pop("live-prod-catalog-promotion"),
            "non_covered_case_missing_in_receipt:live-prod-catalog-promotion",
        ),
    ],
)
def test_independent_comparison_detects_playbook_vs_receipt_drift(
    mutation_label: str, mutator: Any, expected_mismatch: str
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_playbook_with_receipt(PLAYBOOK, drifted, root=ROOT)
    assert expected_mismatch in mismatches, f"{mutation_label}: got {mismatches}"


# --- 3. Every receipt fixture case replayed against parent T01 evaluator ----


@pytest.mark.parametrize(
    "check",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_every_receipt_check_replays_deterministically_against_parent_evaluator(
    check: dict[str, Any],
) -> None:
    assert check["expected_disposition"] in ev.VALID_DISPOSITIONS
    assert check["actual_disposition"] in ev.VALID_DISPOSITIONS
    assert check["expected_disposition"] == check["actual_disposition"]
    assert check["operational_approval_granted"] is False

    outcome = _evaluate_offline(copy.deepcopy(check["input_scenario"]))
    assert outcome["disposition_class"] == check["actual_disposition"]
    assert outcome["decision"] == check["observed_decision"]
    assert outcome["operational_approval_granted"] is False

    kind = check["kind"]
    if kind == "positive":
        assert check["actual_disposition"] == "observed_pass"
        assert outcome["original_evidence_retained"] is True
        assert outcome["observed_references_resolvable"] is True
        assert outcome["zero_unit_data_in_catalogs"] is True
    elif kind == "negative_control":
        assert check["actual_disposition"] == "expected_fail_blocked"
        assert outcome["disposition"] == "refused"
    elif kind == "deferred_live":
        assert check["actual_disposition"] == "not_run"
        assert outcome["disposition"] == "deferred"
        assert check["id"] in RECEIPT["non_covered_cases"]
    elif kind == "out_of_scope":
        assert check["actual_disposition"] == "not_supported"
        assert outcome["disposition"] == "refused"
        assert check["id"] in RECEIPT["non_covered_cases"]
    else:
        pytest.fail(f"Unexpected check kind: {kind!r}")


# --- 4. Three-collection isolation, lineage & observed ref resolvability ----


def test_three_collection_isolation_and_observed_reference_resolvability() -> None:
    boundary = RECEIPT["collections_boundary"]
    assert tuple(boundary["separated_schemas"]) == (
        "user_data",
        "hardware_catalog",
        "software_catalog",
    )
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["zero_unit_data_in_catalogs"] is True
    assert boundary["observed_references_resolvable"] is True
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True

    # Catalog snapshots contain zero forbidden unit/device/tenant/serial keys.
    for collection in ("hardware_catalog", "software_catalog"):
        assert ev.find_forbidden_keys(RECEIPT["catalog_snapshots"][collection]) == []

    # Observed references live in user_data and stay resolvable across revisions/deprecations.
    reg = ev._build_default_synthetic_registry()
    rev_scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    assert reg.apply_product_version_revision(rev_scenario["hardware_revision"])["disposition"] == "accepted"
    assert reg.apply_product_version_revision(rev_scenario["software_revision"])["disposition"] == "accepted"
    assert reg.rollback_revision(rev_scenario["rollback_operation"])["disposition"] == "accepted"

    dep_scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    for transition in dep_scenario["transitions"]:
        assert reg.transition_lifecycle(transition)["disposition"] == "accepted"

    for obs_ref in RECEIPT["observed_references"]:
        assert obs_ref["collection"] == "user_data"
        resolved = reg.resolve_user_observation(obs_ref)
        assert resolved["resolvable"] is True
        assert resolved["original_evidence_retained"] is True
        assert resolved["original_product_version"] == obs_ref["product_version"]

    # Observations claiming to live in a catalog collection fail closed.
    bad_obs = reg.resolve_user_observation(
        {
            "collection": "hardware_catalog",
            "observation_id": "00000000-0000-4000-8000-000000009999",
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-cpu-a",
        }
    )
    assert bad_obs["disposition"] == "refused"
    assert bad_obs["decision"] == "block_invalid_observation_collection"


@pytest.mark.parametrize(
    ("catalog", "subject_id", "bad_field", "bad_value"),
    [
        ("hardware_catalog", "hw-prod-synth-cpu-a", "serial_number", "SYNTHETIC-UNIT-SN-001"),
        ("hardware_catalog", "hw-prod-synth-cpu-a", "physical_serial", "SYNTHETIC-PHYS-002"),
        ("hardware_catalog", "hw-prod-synth-cpu-a", "device_uuid", "00000000-0000-4000-8000-000000000099"),
        ("software_catalog", "sw-rel-synth-agent-1.0.0", "tenant_id", "00000000-0000-4000-8000-00000000000a"),
        ("software_catalog", "sw-rel-synth-agent-1.0.0", "installation_id", "synthetic-install-001"),
        ("software_catalog", "sw-rel-synth-agent-1.0.0", "raw_value", "synthetic-raw-line"),
    ],
)
def test_dual_catalogs_reject_unit_serials_and_tenant_observations(
    catalog: str, subject_id: str, bad_field: str, bad_value: Any
) -> None:
    reg = ev._build_default_synthetic_registry()
    before = copy.deepcopy(reg.entries[(catalog, subject_id)])
    res = reg.apply_product_version_revision(
        {
            "catalog": catalog,
            "subject_id": subject_id,
            "revision_id": f"rev-neg-{bad_field}",
            "expected_version": 1,
            "proposer": "synth-contributor-1",
            "reviewer": "synth-reviewer-2",
            "reason_code": "errata_update",
            "verification_state": "verified",
            "rights_basis": "synthetic",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": f"synth-neg-{bad_field}",
            "evidence_checksum": "sha256:" + "1" * 64,
            "recorded_at": "2026-06-15T00:00:00Z",
            "reviewed_at": "2026-06-15T00:01:00Z",
            "changes": {"attributes": {"nested": {bad_field: bad_value}}},
        }
    )
    assert res["disposition"] == "refused"
    assert res["decision"] == "block_forbidden_unit_or_tenant_data"
    assert bad_field in res["forbidden_fields"]
    assert reg.entries[(catalog, subject_id)] == before


def test_pci_device_id_allowed_while_non_pci_device_id_rejected() -> None:
    assert ev.find_forbidden_keys({"pci": {"type": "pci", "vendor_id": "10de", "device_id": "1eb8"}}) == []
    assert ev.find_forbidden_keys({"device_id": "15941709-aeca-49bd-bad5-7bda6f21a620"}) == ["device_id"]
    assert ev.find_forbidden_keys({"pci": {"type": "pci", "device_id": "not-hex4"}}) == ["device_id"]


# --- 5. Unknown, rejected, not_run, not_supported & receipt gate controls ---


def test_unknown_and_rejected_dispositions_and_coercion_attempts_fail_closed() -> None:
    # 1) Unknown disposition token in scenario fails closed.
    unknown_res = _evaluate_offline(
        {"environment": "staging_disposable", "disposition": "assumed_pass"}
    )
    assert unknown_res["disposition"] == "refused"
    assert unknown_res["disposition_class"] == "expected_fail_blocked"
    assert unknown_res["decision"] == "block_unknown_disposition"
    assert unknown_res["operational_approval_granted"] is False

    # 2) Unknown scenario kind fails closed.
    unknown_kind = _evaluate_offline(
        {"environment": "staging_disposable", "scenario_kind": "unrecognized_synthetic_case"}
    )
    assert unknown_kind["disposition"] == "refused"
    assert unknown_kind["decision"] == "block_unknown_scenario_kind"

    # 3) Operational approval claim in scenario fails closed.
    approval_claim = _evaluate_offline(
        {
            "environment": "staging_disposable",
            "scenario_kind": "deferred_live_postgres",
            "operational_approval_granted": True,
        }
    )
    assert approval_claim["disposition"] == "refused"
    assert approval_claim["decision"] == "block_operational_approval_claim"
    assert approval_claim["operational_approval_granted"] is False

    # 4) Coercing not_run or not_supported to observed_pass in receipt fails validation.
    for idx, check_id in (
        (9, "live-postgres-catalog-staging-replay"),
        (10, "live-prod-catalog-promotion"),
    ):
        coerced = copy.deepcopy(RECEIPT)
        coerced["checks"][idx]["expected_disposition"] = "observed_pass"
        coerced["checks"][idx]["actual_disposition"] = "observed_pass"
        res = _validate_receipt_offline(coerced, root=ROOT)
        assert res["valid"] is False
        assert any(
            v.startswith(f"scenario_disposition_mismatch:{check_id}:")
            for v in res["violations"]
        ), res["violations"]

    # 5) Unknown disposition in receipt fails with UNKNOWN_DISPOSITION_REJECTED.
    bad_disp = copy.deepcopy(RECEIPT)
    bad_disp["checks"][0]["actual_disposition"] = "unknown"
    res_disp = _validate_receipt_offline(bad_disp, root=ROOT)
    assert res_disp["valid"] is False
    assert "UNKNOWN_DISPOSITION_REJECTED:pos-hw-sw-reviewed-revision-lineage" in res_disp["violations"]

    # 6) Failed negative control blocks entire receipt.
    failed_neg = copy.deepcopy(RECEIPT)
    failed_neg["checks"][5]["actual_disposition"] = "observed_pass"
    res_neg = _validate_receipt_offline(failed_neg, root=ROOT)
    assert res_neg["valid"] is False
    assert (
        "NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED:neg-unreviewed-or-stale-revision-blocked"
        in res_neg["violations"]
    )


def test_alias_lifecycle_and_licensing_negative_controls_retain_original_evidence() -> None:
    reg = ev._build_default_synthetic_registry()

    # Alias normalization collapses Unicode/case/whitespace and refuses auto-merge on conflict.
    assert ev.normalize_alias_form("  Synth\u00a0  Runtime ") == "synth runtime"
    for alias_op in RECEIPT["checks"][1]["input_scenario"]["aliases"]:
        assert reg.register_versioned_alias(alias_op)["disposition"] == "accepted"
    auto_merge_blocked = reg.lookup_versioned_alias(
        RECEIPT["checks"][6]["input_scenario"]["lookup_query"]
    )
    assert auto_merge_blocked["disposition"] == "refused"
    assert auto_merge_blocked["decision"] == "block_alias_conflict_auto_merge"
    assert auto_merge_blocked["original_evidence_retained"] is True

    # Synthesizing an EOL date fails closed without mutating original evidence.
    eol_blocked = reg.transition_lifecycle(
        {
            "catalog": "software_catalog",
            "subject_id": "sw-rel-synth-agent-1.0.0",
            "to_status": "deprecated",
            "claim_origin": "submitted",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "as_of": "2026-06-15T00:00:00Z",
            "synthesize_eol_date": True,
        }
    )
    assert eol_blocked["disposition"] == "refused"
    assert eol_blocked["decision"] == "block_inferred_eol_date"

    # Unknown/marketing-only license stays held even when public_access=true, and approval blocks.
    lic_claim = reg.record_licensing_claim(
        RECEIPT["checks"][7]["input_scenario"]["license_claim"]
    )
    assert lic_claim["disposition"] == "accepted"
    assert lic_claim["redistribution_decision"] == "held"
    lic_blocked = reg.evaluate_redistribution_decision(
        RECEIPT["checks"][7]["input_scenario"]["decision_request"]
    )
    assert lic_blocked["disposition"] == "refused"
    assert lic_blocked["decision"] == "block_unknown_license_approval"
    assert lic_blocked["redistribution_decision"] == "held"
    assert lic_blocked["original_evidence_retained"] is True


def test_playbook_and_receipt_contain_synthetic_evidence_only_without_secrets() -> None:
    combined = PLAYBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["decision_id"]
    assert RECEIPT["environment"] == "staging_disposable"
