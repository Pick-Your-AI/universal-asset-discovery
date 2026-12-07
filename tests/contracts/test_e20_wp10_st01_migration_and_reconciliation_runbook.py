"""Offline ST01 contract tests for migration & reconciliation runbook (UAD-E20-WP10-T01-ST01, #1503).

Independently compares `docs/release/migration.md` against
`tests/fixtures/release/e20-wp10/receipt.json` (distinguishing `observed_pass`
from `expected_fail_blocked`, `not_run`, and `not_supported`, including unknown
and rejected cases) and exercises every fixture case, schema reconciliation,
lineage-preservation invariant, and negative control against the parent T01 module:
  `tests/contracts/e20_wp10_and_verify_migration_and_reconciliation_runbook.py`

Python 3.12+ stdlib + pytest only. 100% offline, synthetic data only.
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
DOC_PATH = ROOT / "docs" / "release" / "migration.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp10" / "receipt.json"
HARNESS_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp10_and_verify_migration_and_reconciliation_runbook.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp10_and_verify_migration_and_reconciliation_runbook.py"
)
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"


def _load_parent_module() -> Any:
    """Load parent T01 harness module, registering sys.modules before exec_module."""
    module_name = "e20_wp10_and_verify_migration_and_reconciliation_runbook"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE: list[dict[str, Any]] = json.loads(
    DUAL_SOURCE_PATH.read_text(encoding="utf-8")
)

TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
DEVICE_A = "15941709-aeca-49bd-bad5-7bda6f21a620"
DEVICE_B = "00000000-0000-4000-8000-000000000d03"
CREATED_AT = "2026-01-01T00:00:00Z"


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


def _evaluate_offline(receipt: Any, stage: str = "rehearsal") -> dict[str, Any]:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        return T01.evaluate_migration_receipt(receipt, stage=stage)


def compare_runbook_with_receipt_independently(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently parse docs/release/migration.md and compare with receipt.json."""
    mismatches: list[str] = []

    if receipt.get("work_item", "") not in runbook_text:
        mismatches.append("missing_work_item")
    if receipt.get("owner", "") not in runbook_text:
        mismatches.append("missing_owner")
    if receipt.get("version", "") not in runbook_text:
        mismatches.append("missing_version")
    if receipt.get("migration_version", "") not in runbook_text:
        mismatches.append("missing_migration_version")

    sec1 = _parse_markdown_section(
        runbook_text, "## 1. Evidence disposition states and decision"
    )
    disp_rows = _parse_markdown_table(
        sec1, "| Disposition | Meaning | Operational gate effect |"
    )
    doc_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    if doc_dispositions != set(T01.VALID_DISPOSITIONS):
        mismatches.append("disposition_vocabulary_mismatch")

    decision_match = re.search(
        r"\*\*Overall decision:\*\*\s*`([^`]+)`",
        sec1,
    )
    if decision_match is None or decision_match.group(1) != receipt.get("overall_decision"):
        mismatches.append("overall_decision_mismatch")

    for flag in (
        "operational_approval_granted",
        "implicit_deploy_allowed",
        "compute_participation_opt_in",
    ):
        flag_match = re.search(rf"`{re.escape(flag)}:\s*(true|false)`", sec1)
        if flag_match is None or (flag_match.group(1) == "true") is not bool(
            receipt.get(flag)
        ):
            mismatches.append(f"control_flag_mismatch:{flag}")

    sec2 = _parse_markdown_section(runbook_text, "## 2. Version and pinned input digests")
    src = receipt.get("source") or {}
    if src.get("name", "") not in sec2:
        mismatches.append("source_name_mismatch")
    if src.get("commit_sha", "") not in sec2:
        mismatches.append("source_commit_sha_mismatch")

    digest_rows = _parse_markdown_table(sec2, "| Pinned input path | SHA-256 digest |")
    doc_digests = {_strip_ticks(path): _strip_ticks(sha) for path, sha in digest_rows}
    if doc_digests != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    sec3 = _parse_markdown_section(
        runbook_text, "## 3. Three-schema isolation and lineage invariants"
    )
    for schema in receipt.get("schemas") or []:
        if f"`{schema}`" not in sec3:
            mismatches.append(f"missing_schema_in_doc:{schema}")
    user_rec = (receipt.get("reconciliation_by_schema") or {}).get("user_data") or {}
    for field in user_rec.get("preserved_identities_and_lineage") or []:
        if f"`{field}`" not in sec3:
            mismatches.append(f"missing_preserved_lineage_field:{field}")
    for key in (receipt.get("schema_isolation") or {}).get("forbidden_catalog_keys") or []:
        if f"`{key}`" not in sec3:
            mismatches.append(f"missing_forbidden_catalog_key:{key}")

    sec5 = _parse_markdown_section(runbook_text, "## 5. Observed outcomes")
    outcome_rows = _parse_markdown_table(
        sec5, "| Control ID | Kind | Expected | Actual | Outcome summary |"
    )
    doc_checks = {
        _strip_ticks(cid): (
            _strip_ticks(kind),
            _strip_ticks(exp),
            _strip_ticks(act),
            summary,
        )
        for cid, kind, exp, act, summary in outcome_rows
    }
    receipt_checks = {chk["id"]: chk for chk in (receipt.get("checks") or [])}
    if set(doc_checks) != set(receipt_checks):
        mismatches.append("observed_outcomes_ids_mismatch")
    else:
        for cid, chk in receipt_checks.items():
            d_kind, d_exp, d_act, d_summary = doc_checks[cid]
            if (
                d_kind != chk["kind"]
                or d_exp != chk["expected_disposition"]
                or d_act != chk["actual_disposition"]
            ):
                mismatches.append(f"observed_outcome_row_mismatch:{cid}")
            if chk.get("failure_reason") and chk["failure_reason"] not in d_summary:
                mismatches.append(f"observed_outcome_failure_reason_mismatch:{cid}")

    # Verify schema row totals mentioned in pos-forward-migration-and-backfill summary.
    fwd_summary = (doc_checks.get("pos-forward-migration-and-backfill") or ("", "", "", ""))[3]
    reconciliations = receipt.get("reconciliation_by_schema") or {}
    expected_user_rows = sum((reconciliations.get("user_data") or {}).get("after_counts", {}).values())
    expected_hw_rows = sum((reconciliations.get("hardware_catalog") or {}).get("after_counts", {}).values())
    expected_sw_rows = sum((reconciliations.get("software_catalog") or {}).get("after_counts", {}).values())
    if f"`user_data`: {expected_user_rows} rows" not in fwd_summary:
        mismatches.append("forward_summary_user_data_count_mismatch")
    if f"`hardware_catalog`: {expected_hw_rows}" not in fwd_summary:
        mismatches.append("forward_summary_hardware_count_mismatch")
    if f"`software_catalog`: {expected_sw_rows}" not in fwd_summary:
        mismatches.append("forward_summary_software_count_mismatch")

    sec6 = _parse_markdown_section(runbook_text, "## 6. Explicit non-covered cases")
    doc_non_covered = [
        line[2:].strip().replace("`", "")
        for line in sec6.splitlines()
        if line.strip().startswith("- ")
    ]
    if doc_non_covered != list(receipt.get("non_covered_cases") or []):
        mismatches.append("non_covered_cases_mismatch")

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root)):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 metadata, and evidence format documentation
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_disposition_rules() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert HARNESS_PATH.is_file(), HARNESS_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP10-T01"
    assert "UAD-E20-WP10-T01-ST01" in RECEIPT["subtasks"]
    assert "#1503" in RUNBOOK
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert (ROOT / "prompts" / "roles" / f"{RECEIPT['owner']}.md").is_file()
    assert "synthetic" in RECEIPT["rehearsal_id"]
    assert "synthetic" in RECEIPT["version"]
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["compute_participation_opt_in"] is False

    sec1 = _parse_markdown_section(
        RUNBOOK, "## 1. Evidence disposition states and decision"
    )
    assert "Pass is never inferred from silence or from skipped steps" in sec1
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec1
    assert "Blocks operational approval" in sec1
    assert "Must be declared in `non_covered_cases`" in sec1
    assert "Synthetic rehearsal evidence alone never grants operational approval" in sec1


# ---------------------------------------------------------------------------
# 2. Independent runbook vs receipt comparison & drift controls
# ---------------------------------------------------------------------------


def test_independent_runbook_and_receipt_agree_and_match_disk_digests() -> None:
    assert compare_runbook_with_receipt_independently(RUNBOOK, RECEIPT, root=ROOT) == []
    assert T01.compare_runbook_and_receipt(RUNBOOK, RECEIPT) == []

    for rel_path in T01.REQUIRED_INPUT_PATHS:
        assert rel_path in RECEIPT["input_digests"]
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert T01.sha256_of_file(target) == RECEIPT["input_digests"][rel_path]


@pytest.mark.parametrize(
    ("drift_name", "mutator"),
    [
        (
            "overall_decision",
            lambda r: r.__setitem__("overall_decision", "operational_approval_granted"),
        ),
        (
            "owner",
            lambda r: r.__setitem__("owner", "UNVERIFIED_OWNER"),
        ),
        (
            "operational_approval_flag",
            lambda r: r.__setitem__("operational_approval_granted", True),
        ),
        (
            "compute_participation_opt_in",
            lambda r: r.__setitem__("compute_participation_opt_in", True),
        ),
        (
            "input_digest",
            lambda r: r["input_digests"].__setitem__(
                "schemas/observations/v1.json", "sha256:" + ("0" * 64)
            ),
        ),
        (
            "not_run_coerced_to_observed_pass",
            lambda r: r["checks"][7].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "not_supported_coerced_to_observed_pass",
            lambda r: r["checks"][8].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "row_count_summary_drift",
            lambda r: r["reconciliation_by_schema"]["user_data"]["after_counts"].__setitem__(
                "observations", 99
            ),
        ),
        (
            "non_covered_cases_removed",
            lambda r: r.__setitem__("non_covered_cases", []),
        ),
    ],
)
def test_independent_comparator_detects_runbook_vs_receipt_drift(
    drift_name: str, mutator: Any
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_runbook_with_receipt_independently(RUNBOOK, drifted, root=ROOT)
    assert mismatches, f"Expected mismatch for {drift_name}"


# ---------------------------------------------------------------------------
# 3. Every fixture check case & schema reconciliation invariant
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check",
    RECEIPT["checks"],
    ids=[chk["id"] for chk in RECEIPT["checks"]],
)
def test_every_receipt_check_row_respects_disposition_and_safety_bounds(
    check: dict[str, Any],
) -> None:
    assert check["expected_disposition"] in T01.VALID_DISPOSITIONS
    assert check["actual_disposition"] in T01.VALID_DISPOSITIONS
    assert check["expected_disposition"] == check["actual_disposition"]

    kind = check["kind"]
    if kind == "positive":
        assert check["actual_disposition"] == "observed_pass"
        assert check["operational_approval_granted"] is False
    elif kind == "negative_control":
        assert check["actual_disposition"] == "expected_fail_blocked"
        assert check["mutation_committed"] is False
        assert check["failure_reason"]
    elif kind == "deferred_live":
        assert check["actual_disposition"] == "not_run"
        assert check["mutation_committed"] is False
    elif kind == "out_of_scope":
        assert check["actual_disposition"] == "not_supported"
        assert check["mutation_committed"] is False
        assert any(
            check["non_covered_ref"] in entry for entry in RECEIPT["non_covered_cases"]
        )
    else:
        pytest.fail(f"Unexpected check kind: {kind!r}")


def test_receipt_schema_reconciliation_and_three_collections_boundaries() -> None:
    assert tuple(RECEIPT["schemas"]) == T01.SCHEMAS
    iso = RECEIPT["schema_isolation"]
    assert iso["cross_schema_mixing_detected"] is False
    assert iso["unit_data_schema"] == "user_data"
    assert set(iso["forbidden_catalog_keys"]) == T01.FORBIDDEN_CATALOG_KEYS
    assert iso["unverified_fields_explicit"] is True

    reconciliations = RECEIPT["reconciliation_by_schema"]
    assert set(reconciliations) == set(T01.SCHEMAS)
    for schema, rec in reconciliations.items():
        assert rec["delta_reconciled"] is True, schema
        before_total = sum(rec["before_counts"].values())
        after_total = sum(rec["after_counts"].values())
        mut = rec["mutations"]
        assert before_total + mut["inserted"] - mut["deleted"] + mut["quarantined"] == after_total
        if schema in ("hardware_catalog", "software_catalog"):
            assert rec["unit_records_present"] == 0

    user_rec = reconciliations["user_data"]
    assert user_rec["unverified_catalog_links_explicit"] == {
        "catalog_id": None,
        "match_confidence": None,
        "quality_state": "partial",
    }
    assert set(user_rec["preserved_identities_and_lineage"]) == {
        "device_id",
        "observation_id",
        "envelope_id",
        "source_id",
        "source_record_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "payload_sha256",
    }


# ---------------------------------------------------------------------------
# 4. Parent T01 offline rehearsal & negative controls (including unknown/rejected)
# ---------------------------------------------------------------------------


def test_parent_disposable_rehearsal_reproduces_receipt_counts_and_lineage() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        target = T01.DisposableMigrationTarget("uad_st01_migration_rehearsal_synthetic")
        try:
            target.bootstrap_and_apply_0001()
            assert target.counts_by_schema() == {
                s: rec["before_counts"]
                for s, rec in RECEIPT["reconciliation_by_schema"].items()
            }

            target.seed_tenant_and_device(TENANT_A, DEVICE_A, CREATED_AT)
            target.seed_tenant_and_device(TENANT_B, DEVICE_B, CREATED_AT)
            target.insert_device_label(DEVICE_A, TENANT_A, "Example CPU A")
            target.insert_device_label(DEVICE_B, TENANT_B, "Example GPU C")
            target.insert_hardware_product(
                "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f400001",
                "ExampleVendor",
                "Example CPU A",
                {"architecture": "x86_64", "logical_processors": 8},
            )
            target.insert_software_release(
                "8c2d0b5e-4e3f-4a71-8c1d-2e3f4a500001",
                "ExamplePublisher",
                "ExampleAgent",
                "1.0.0",
                {"spdx_license": "MIT"},
            )

            with pytest.raises(
                T01.MigrationRehearsalError, match="INTERRUPTED_MIGRATION_STEP"
            ):
                target.rehearse_expand_backfill_display_name(inject_failure=True)
            assert target.rehearse_expand_backfill_display_name(inject_failure=False) == 2

            with pytest.raises(
                T01.MigrationRehearsalError, match="INTERRUPTED_BACKFILL_BATCH"
            ):
                target.backfill_observations(TENANT_A, DUAL_SOURCE, inject_failure_after=1)
            assert target.counts_by_schema()["user_data"]["observations"] == 0

            malformed = {
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-st01-malformed-001",
                "device_id": "not-a-valid-uuid",
                "observation_id": "00000000-0000-4000-8000-000000009999",
                "observed_at": "invalid-ts",
                "ingested_at": "",
                "schema_version": "1.0.0",
                "collector_version": "fixture-1",
                "raw_value": {"label": "Example Malformed CPU"},
                "normalized_value": {"kind": "cpu"},
            }
            summary = target.backfill_observations(
                TENANT_A, [*DUAL_SOURCE, malformed], quarantine_invalid=True
            )
            assert summary == T01.BackfillBatchSummary(
                inserted=4, deduplicated_skips=0, quarantined=1
            )
            replay = target.backfill_observations(TENANT_A, DUAL_SOURCE)
            assert replay == T01.BackfillBatchSummary(
                inserted=0, deduplicated_skips=2, quarantined=0
            )

            after_counts = target.counts_by_schema()
            mutations = target.mutations_by_schema()
            for schema, expected in RECEIPT["reconciliation_by_schema"].items():
                assert after_counts[schema] == expected["after_counts"]
                assert mutations[schema] == expected["mutations"]
        finally:
            target.close()


def test_parent_evaluator_records_rehearsal_and_blocks_operational_stage() -> None:
    rehearsal = _evaluate_offline(copy.deepcopy(RECEIPT), stage="rehearsal")
    assert rehearsal["stage"] == "rehearsal"
    assert rehearsal["decision"] == "recorded"
    assert rehearsal["violations"] == []
    assert rehearsal["operational_approval_granted"] is False

    operational = _evaluate_offline(copy.deepcopy(RECEIPT), stage="operational")
    assert operational["stage"] == "operational"
    assert operational["decision"] == "block"
    assert operational["operational_approval_granted"] is False
    assert (
        "not_run_blocks_operational:live-postgres-container-execution"
        in operational["violations"]
    )
    assert "operational_approval_not_granted" in operational["violations"]


@pytest.mark.parametrize(
    "unknown_token",
    ["unknown", "skipped", "pass", "deferred"],
)
def test_unknown_disposition_is_rejected_fail_closed(unknown_token: str) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutated["checks"].append(
        {
            "id": "st01-unknown-disposition-case",
            "kind": "positive",
            "expected_disposition": "observed_pass",
            "actual_disposition": unknown_token,
            "mutation_committed": False,
        }
    )
    res = _evaluate_offline(mutated, stage="rehearsal")
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert (
        f"unknown_disposition:st01-unknown-disposition-case:{unknown_token}"
        in res["violations"]
    )

    bad_expected = copy.deepcopy(RECEIPT)
    bad_expected["checks"][0]["expected_disposition"] = unknown_token
    res_exp = _evaluate_offline(bad_expected, stage="rehearsal")
    assert res_exp["decision"] == "block"
    assert (
        f"unknown_expected_disposition:pos-forward-migration-and-backfill:{unknown_token}"
        in res_exp["violations"]
    )


def test_rejected_receipt_controls_across_negative_controls_and_conflated_states() -> None:
    # Negative control claiming observed_pass or committed mutation must fail closed.
    for neg_id in (
        "neg-cross-schema-unit-leakage",
        "neg-lineage-or-timestamp-mutation",
        "neg-unknown-disposition-rejected",
    ):
        tampered = copy.deepcopy(RECEIPT)
        for chk in tampered["checks"]:
            if chk["id"] == neg_id:
                chk["actual_disposition"] = "observed_pass"
                chk["mutation_committed"] = True
        res = _evaluate_offline(tampered, stage="rehearsal")
        assert res["decision"] == "block"
        assert f"negative_control_not_blocked:{neg_id}" in res["violations"]

    # Out-of-scope check claiming observed_pass must fail closed.
    coerced_oos = copy.deepcopy(RECEIPT)
    coerced_oos["checks"][8]["actual_disposition"] = "observed_pass"
    res_oos = _evaluate_offline(coerced_oos, stage="rehearsal")
    assert res_oos["decision"] == "block"
    assert (
        "out_of_scope_unexpected_disposition:live-prod-cluster-migration:observed_pass"
        in res_oos["violations"]
    )

    # Positive check coerced to not_run must still block operational stage.
    pos_not_run = copy.deepcopy(RECEIPT)
    pos_not_run["checks"][0]["actual_disposition"] = "not_run"
    res_pos_nr = _evaluate_offline(pos_not_run, stage="operational")
    assert res_pos_nr["decision"] == "block"
    assert (
        "not_run_blocks_operational:pos-forward-migration-and-backfill"
        in res_pos_nr["violations"]
    )

    # Positive check coerced to not_supported must block rehearsal stage.
    pos_ns = copy.deepcopy(RECEIPT)
    pos_ns["checks"][0]["actual_disposition"] = "not_supported"
    res_pos_ns = _evaluate_offline(pos_ns, stage="rehearsal")
    assert res_pos_ns["decision"] == "block"
    assert (
        "positive_failed:pos-forward-migration-and-backfill:not_supported"
        in res_pos_ns["violations"]
    )


def test_rejected_schema_boundary_lineage_and_stage_controls() -> None:
    bad_stage = _evaluate_offline(copy.deepcopy(RECEIPT), stage="production")
    assert bad_stage["decision"] == "block"
    assert bad_stage["violations"] == ["unknown_stage:production"]

    bad_type = _evaluate_offline(["not", "a", "dict"], stage="rehearsal")
    assert bad_type["decision"] == "block"
    assert bad_type["violations"] == ["invalid_receipt"]

    bad_catalog = copy.deepcopy(RECEIPT)
    bad_catalog["schema_isolation"]["cross_schema_mixing_detected"] = True
    bad_catalog["reconciliation_by_schema"]["hardware_catalog"]["unit_records_present"] = 1
    bad_catalog["reconciliation_by_schema"]["software_catalog"]["delta_reconciled"] = False
    res_cat = _evaluate_offline(bad_catalog, stage="rehearsal")
    assert res_cat["decision"] == "block"
    assert "cross_schema_mixing_detected" in res_cat["violations"]
    assert "unit_records_in_catalog:hardware_catalog" in res_cat["violations"]
    assert "unreconciled_schema:software_catalog" in res_cat["violations"]

    # Missing device FK in user_data must fail closed before inserting observation.
    target = T01.DisposableMigrationTarget("uad_st01_test_missing_fk")
    try:
        target.bootstrap_and_apply_0001()
        with pytest.raises(T01.MigrationRehearsalError, match="MISSING_DEVICE_FK"):
            target.backfill_observations(TENANT_A, DUAL_SOURCE[:1])
    finally:
        target.close()


def test_runbook_and_receipt_are_synthetic_only_without_credentials() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in json.dumps(RECEIPT).lower()
