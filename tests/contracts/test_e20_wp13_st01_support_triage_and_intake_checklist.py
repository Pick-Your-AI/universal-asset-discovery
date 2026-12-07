"""Offline ST01 contract tests for support triage and intake checklist (UAD-E20-WP13-T01-ST01, #1509).

Independently compares the evidence format, pinned input digests, decision,
controls, disposition boundaries (`observed_pass`, `expected_fail_blocked`,
`not_run`, `not_supported`), escalation/retention matrix, and explicit
non-covered cases in `docs/release/support.md` against
`tests/fixtures/release/e20-wp13/receipt.json`, and exercises every fixture case
and negative control against the parent T01 module:
  `tests/contracts/e20_wp13_and_verify_support_triage_and_intake_checklist.py`

Python 3.12+ stdlib + pytest only. 100% offline, disposable/synthetic only.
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
DOC_PATH = ROOT / "docs" / "release" / "support.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp13" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp13_and_verify_support_triage_and_intake_checklist.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp13_and_verify_support_triage_and_intake_checklist.py"
)


def _load_parent_module() -> Any:
    module_name = "e20_wp13_and_verify_support_triage_and_intake_checklist"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _extract_markdown_section(doc_text: str, heading: str) -> str:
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


def _compare_runbook_with_receipt(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independent comparator checking docs/release/support.md against receipt.json."""
    mismatches: list[str] = []

    for field in ("decision_id", "overall_decision", "owner", "version"):
        expected_val = str(receipt.get(field, ""))
        if not expected_val or expected_val not in runbook_text:
            mismatches.append(f"missing_runbook_field:{field}:{expected_val}")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not commit_sha or commit_sha not in runbook_text:
        mismatches.append(f"missing_runbook_commit_sha:{commit_sha}")

    if receipt.get("operational_approval_granted") is not False:
        mismatches.append("receipt_must_not_grant_operational_approval")
    if "operational_approval_granted: false" not in runbook_text:
        mismatches.append("runbook_missing_operational_approval_false")

    # Disposition states documented and mutually exclusive
    disp_section = _extract_markdown_section(
        runbook_text, "## 1. Evidence Format & Disposition States"
    )
    disp_rows = _parse_markdown_table(disp_section, "| Disposition |")
    doc_dispositions = [_strip_ticks(row[0]) for row in disp_rows]
    if tuple(doc_dispositions) != ev.VALID_DISPOSITIONS:
        mismatches.append(f"disposition_table_mismatch:{doc_dispositions}")
    if "UNKNOWN_DISPOSITION_REJECTED" not in disp_section:
        mismatches.append("missing_unknown_disposition_rejected_rule")

    # Pinned input digests & evaluator hash match both runbook and disk files
    digest_section = _extract_markdown_section(
        runbook_text, "## 2. Version & Pinned Input Digests"
    )
    digest_rows = _parse_markdown_table(digest_section, "| Pinned input path |")
    doc_digests = {_strip_ticks(row[0]): _strip_ticks(row[1]) for row in digest_rows}
    if doc_digests != receipt.get("input_digests"):
        mismatches.append("runbook_input_digests_mismatch")
    for rel_path, recorded_sha in (receipt.get("input_digests") or {}).items():
        target = root / rel_path
        if not target.is_file():
            mismatches.append(f"missing_pinned_input:{rel_path}")
        elif ev.sha256_of_path(target) != recorded_sha:
            mismatches.append(f"disk_digest_mismatch:{rel_path}")

    eval_sha = (receipt.get("artifact_hashes") or {}).get(ev.EVALUATOR_REL_PATH, "")
    if not eval_sha or eval_sha not in digest_section:
        mismatches.append("runbook_missing_evaluator_sha")
    if ev.sha256_of_path(EVAL_PATH) != eval_sha:
        mismatches.append("disk_evaluator_hash_mismatch")

    # Recorded synthetic control outcomes table matches receipt checks
    outcomes_section = _extract_markdown_section(
        runbook_text, "## 7. Recorded Synthetic Control Outcomes"
    )
    outcome_rows = _parse_markdown_table(outcomes_section, "| Control ID |")
    doc_outcomes = {
        _strip_ticks(row[0]): {
            "kind": _strip_ticks(row[1]),
            "expected": _strip_ticks(row[2]),
            "actual": _strip_ticks(row[3]),
            "summary": row[4],
        }
        for row in outcome_rows
    }
    receipt_checks = {c["id"]: c for c in receipt.get("checks", [])}
    if set(doc_outcomes) != set(receipt_checks):
        mismatches.append(
            f"control_id_set_mismatch:{sorted(set(doc_outcomes) ^ set(receipt_checks))}"
        )
    for cid, chk in receipt_checks.items():
        doc_row = doc_outcomes.get(cid)
        if not doc_row:
            continue
        if doc_row["kind"] != chk.get("kind"):
            mismatches.append(f"kind_mismatch:{cid}")
        if doc_row["expected"] != chk.get("expected_disposition"):
            mismatches.append(f"expected_disp_mismatch:{cid}")
        if doc_row["actual"] != chk.get("actual_disposition"):
            mismatches.append(f"actual_disp_mismatch:{cid}")
        observed_decision = chk.get("observed_decision")
        if observed_decision and observed_decision not in doc_row["summary"]:
            mismatches.append(f"decision_mismatch:{cid}:{observed_decision}")

    # Non-covered cases section matches receipt non_covered_cases
    nc_section = _extract_markdown_section(
        runbook_text, "## 8. Explicit Non-Covered Cases"
    )
    for nc_id, nc_meta in (receipt.get("non_covered_cases") or {}).items():
        if nc_id not in nc_section:
            mismatches.append(f"missing_non_covered_case_in_runbook:{nc_id}")
        if nc_meta.get("disposition", "") not in nc_section:
            mismatches.append(f"missing_non_covered_disposition_in_runbook:{nc_id}")

    return mismatches


# ---------------------------------------------------------------------------
# 1. ST01 deliverables, metadata, and architectural boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_architectural_boundaries() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP13-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP13"
    assert "UAD-E20-WP13-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["runbook_ref"] == "docs/release/support.md"
    assert RECEIPT["environment"] in ev.DISPOSABLE_ENVIRONMENTS

    assert "#1509" in RUNBOOK
    assert "`ST01`" in RUNBOOK
    assert "tests/fixtures/release/e20-wp13/receipt.json" in RUNBOOK
    assert "tests/contracts/test_e20_wp13_st01_support_triage_and_intake_checklist.py" in RUNBOOK

    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True

    boundary = RECEIPT["collections_boundary"]
    assert tuple(boundary["separated_schemas"]) == ("user_data", "hardware_catalog", "software_catalog")
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True
    assert boundary["devices_or_credentials_requested"] is False
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_default"] is False


def test_runbook_relative_links_resolve_and_matrix_covers_owners() -> None:
    link_target_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    for raw_target in link_target_re.findall(RUNBOOK):
        if raw_target.startswith(("http://", "https://", "#")):
            continue
        target_path = (DOC_PATH.parent / raw_target.split("#", 1)[0]).resolve()
        assert target_path.exists(), f"Broken relative link in support.md: {raw_target}"

    matrix_section = _extract_markdown_section(
        RUNBOOK, "## 6. Escalation, Retention & Support Handover Matrix"
    )
    matrix_rows = _parse_markdown_table(matrix_section, "| Stage / Failure Scope |")
    assert len(matrix_rows) == 4
    joined_matrix = "\n".join(" | ".join(r) for r in matrix_rows)
    for role in (
        "SUPPORT_TRIAGE_ONCALL",
        "COLLECTOR_ENGINEERING_ONCALL",
        "INSTALLER_PLATFORM_ONCALL",
        "SECURITY_ONCALL_RESPONDER",
    ):
        assert role in joined_matrix


# ---------------------------------------------------------------------------
# 2. Independent comparison: runbook vs receipt + drift detection
# ---------------------------------------------------------------------------


def test_independent_runbook_vs_receipt_comparison_passes() -> None:
    mismatches = _compare_runbook_with_receipt(RUNBOOK, copy.deepcopy(RECEIPT), root=ROOT)
    assert mismatches == [], f"Unexpected runbook/receipt mismatches: {mismatches}"

    assert ev.sha256_of_path(DOC_PATH) == RECEIPT["artifact_hashes"]["docs/release/support.md"]
    assert (
        ev.sha256_of_path(EVAL_PATH)
        == RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH]
    )


def test_runbook_distinguishes_observed_pass_from_not_run_and_not_supported() -> None:
    disp_section = _extract_markdown_section(
        RUNBOOK, "## 1. Evidence Format & Disposition States"
    )
    assert "observed_pass" in disp_section
    assert "expected_fail_blocked" in disp_section
    assert "not_run" in disp_section
    assert "not_supported" in disp_section
    assert "never inferred from `not_run`, `not_supported`, or missing entries" in disp_section

    by_disp: dict[str, list[dict[str, Any]]] = {d: [] for d in ev.VALID_DISPOSITIONS}
    for check in RECEIPT["checks"]:
        act = check["actual_disposition"]
        assert act in ev.VALID_DISPOSITIONS
        assert check["expected_disposition"] == act
        by_disp[act].append(check)

    assert len(by_disp["observed_pass"]) == 4
    assert len(by_disp["expected_fail_blocked"]) == 6
    assert len(by_disp["not_run"]) == 1
    assert len(by_disp["not_supported"]) == 1

    unknown_cases = [
        c for c in RECEIPT["checks"] if c.get("observed_decision") == "block_unknown_cause"
    ]
    assert len(unknown_cases) == 1
    assert unknown_cases[0]["id"] == "neg-unknown-cause-rejected"
    assert unknown_cases[0]["actual_disposition"] == "expected_fail_blocked"


@pytest.mark.parametrize(
    "tamper_fn,expected_prefix",
    [
        (lambda r: r.__setitem__("overall_decision", "approved_for_prod"), "missing_runbook_field:overall_decision"),
        (lambda r: r["checks"][0].__setitem__("observed_decision", "wrong_decision"), "decision_mismatch:pos-collector-failure-handover"),
        (lambda r: r["checks"][-2].__setitem__("actual_disposition", "observed_pass"), "actual_disp_mismatch:live-helpdesk-ticketing-integration"),
        (lambda r: r["input_digests"].__setitem__("schemas/observations/v1.json", "sha256:" + "0" * 64), "runbook_input_digests_mismatch"),
        (lambda r: r["non_covered_cases"].__setitem__("synthetic-extra-unknown-case", {"disposition": "not_run"}), "missing_non_covered_case_in_runbook:synthetic-extra-unknown-case"),
    ],
)
def test_independent_comparison_catches_runbook_receipt_drift(
    tamper_fn, expected_prefix: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    tamper_fn(tampered)
    mismatches = _compare_runbook_with_receipt(RUNBOOK, tampered, root=ROOT)
    assert any(m.startswith(expected_prefix) for m in mismatches), mismatches


# ---------------------------------------------------------------------------
# 3. Every fixture check and ticket exercised against parent T01 evaluator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check",
    [c for c in RECEIPT["checks"] if c["kind"] in ("positive", "negative_control")],
    ids=lambda c: c["id"],
)
def test_every_active_fixture_check_matches_parent_evaluator(check: dict[str, Any]) -> None:
    scenario = copy.deepcopy(check["input_scenario"])
    outcome = ev.evaluate_support_triage(scenario)

    assert outcome["decision"] == check["expected_decision"]
    assert outcome["decision"] == check["observed_decision"]
    assert outcome["disposition_class"] == check["expected_disposition"]
    assert outcome["disposition_class"] == check["actual_disposition"]
    assert outcome["operational_approval_granted"] is False
    assert outcome["compute_opt_in"] is False

    ticket_id = check.get("ticket_id")
    if ticket_id:
        ticket = copy.deepcopy(
            next(t for t in RECEIPT["tickets"] if t["ticket_id"] == ticket_id)
        )
        rp = ev.role_play_support_case(ticket, scenario)
        assert rp["ticket_valid"] is True
        assert rp["ticket_violations"] == []
        assert rp["decision"] == check["observed_decision"]
        assert rp["disposition_class"] == "observed_pass"
        assert rp["operational_approval_granted"] is False
        assert rp["compute_opt_in"] is False
        if scenario["reported_cause"] in ("denied_permission", "old_client"):
            assert rp["classification"] == "unsupported_cause"
            assert rp["is_defect"] is False
            assert rp["escalate_as_defect"] is False
        else:
            assert rp["classification"] == "supported_defect_candidate"
            assert rp["is_defect"] is True
            assert rp["escalate_as_defect"] is True


@pytest.mark.parametrize("ticket", RECEIPT["tickets"], ids=lambda t: t["ticket_id"])
def test_every_receipt_ticket_enforces_checklist_privacy_and_lineage(
    ticket: dict[str, Any],
) -> None:
    res = ev.validate_ticket_contract(copy.deepcopy(ticket))
    assert res["valid"] is True, res["violations"]

    assert ticket["product_version"] == RECEIPT["version"]
    assert ticket["collection"] == "user_data"
    assert ticket["support_owner"] in ev.ALLOWED_SUPPORT_OWNERS
    assert ticket["requests_devices_or_credentials"] is False
    assert ticket["operational_approval_granted"] is False

    next_step = ticket["verified_next_step"]
    assert next_step["verified"] is True
    assert next_step["requests_devices_or_credentials"] is False

    consent = ticket["consent"]
    assert consent["support_diagnostics_consent"] == "active"
    assert consent["passive_discovery_only"] is True
    assert consent["compute_opt_in"] is False

    diag = ticket["bounded_redacted_diagnostics"]
    assert diag["redacted"] is True
    assert diag["redaction_marker"] == ev.REDACTION_MARKER
    assert 0 < diag["byte_size"] <= ev.MAX_DIAGNOSTICS_BYTES
    assert 0 < diag["line_count"] <= ev.MAX_DIAGNOSTICS_LINES
    assert ev.SHA256_RE.fullmatch(diag["digest"])
    assert ev._find_unredacted_secret_fields(diag["sanitized_excerpt"]) == []

    retention = ticket["retention"]
    assert retention["collection"] == "user_data"
    assert 1 <= retention["ttl_days"] <= ev.MAX_RETENTION_TTL_DAYS
    assert retention["consent_scoped"] is True
    assert retention["deletion_tombstone_on_expiry"] is True

    lineage = ticket["lineage"]
    assert ev.UUID_RE.fullmatch(lineage["source_id"])
    assert ev.UUID_RE.fullmatch(lineage["device_id"])
    assert ev._parse_utc_iso(lineage["observed_at"]) <= ev._parse_utc_iso(lineage["ingested_at"])
    assert lineage["catalog_id"] is None and lineage["match_confidence"] is None
    assert isinstance(ticket["unverified_fields"], list) and len(ticket["unverified_fields"]) >= 1


def test_parent_receipt_validator_runs_100_percent_offline() -> None:
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline test must not open sockets")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test must not spawn subprocesses")
        ),
    ):
        result = ev.validate_support_receipt(copy.deepcopy(RECEIPT), root=ROOT)

    assert result["valid"] is True, result["violations"]
    assert result["violations"] == []
    assert result["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 4. Negative controls & fail-closed boundaries against parent T01 module
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_disposition", ["assumed_pass", "waived", "skipped", "", None])
def test_unknown_disposition_fails_closed(bad_disposition: Any) -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["checks"][0]["actual_disposition"] = bad_disposition
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"])


@pytest.mark.parametrize(
    "non_covered_id",
    ["live-helpdesk-ticketing-integration", "live-user-device-support-intake"],
)
def test_non_covered_case_coerced_to_observed_pass_blocks_receipt(
    non_covered_id: str,
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    check = next(c for c in tampered["checks"] if c["id"] == non_covered_id)
    check["actual_disposition"] = "observed_pass"
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(
        v.startswith((f"disposition_mismatch:{non_covered_id}", f"invalid_non_covered_disposition:{non_covered_id}"))
        for v in res["violations"]
    )


@pytest.mark.parametrize(
    "neg_id",
    [c["id"] for c in RECEIPT["checks"] if c["kind"] == "negative_control"],
)
def test_every_negative_control_passing_blocks_entire_receipt(neg_id: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    neg = next(c for c in tampered["checks"] if c["id"] == neg_id)
    neg["actual_disposition"] = "observed_pass"
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res["violations"]


@pytest.mark.parametrize(
    "bad_cause,client_version,claim_as_defect,expected_decision",
    [
        ("denied_permission", "1.5.0", True, "block_unsupported_misclassified_as_defect"),
        ("old_client", "0.9.0", True, "block_unsupported_misclassified_as_defect"),
        ("collector_failure", "0.8.0", True, "block_unsupported_misclassified_as_defect"),
        ("unknown_unclassified", "1.5.0", False, "block_unknown_cause"),
        ("unrecognized_synthetic_error", "2.0.0", False, "block_unknown_cause"),
    ],
)
def test_unsupported_misclassification_and_unknown_causes_fail_closed(
    bad_cause: str, client_version: str, claim_as_defect: bool, expected_decision: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    scenario["reported_cause"] = bad_cause
    scenario["client_version"] = client_version
    scenario["claim_as_defect"] = claim_as_defect

    outcome = ev.evaluate_support_triage(scenario)
    assert outcome["decision"] == expected_decision
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["is_defect"] is False
    assert outcome["escalate_as_defect"] is False
    assert outcome["operational_approval_granted"] is False


@pytest.mark.parametrize("forbidden_artifact", sorted(ev.FORBIDDEN_REQUEST_TYPES))
def test_forbidden_requested_artifact_rejected_in_ticket(forbidden_artifact: str) -> None:
    ticket = copy.deepcopy(RECEIPT["tickets"][0])
    ticket["requested_artifacts"].append(forbidden_artifact)
    res = ev.validate_ticket_contract(ticket)
    assert res["valid"] is False
    assert f"forbidden_request:{forbidden_artifact}" in res["violations"]


@pytest.mark.parametrize("secret_key", sorted(ev.FORBIDDEN_DIAGNOSTIC_KEYS))
def test_unredacted_secret_field_rejected_in_ticket(secret_key: str) -> None:
    ticket = copy.deepcopy(RECEIPT["tickets"][0])
    ticket["bounded_redacted_diagnostics"]["sanitized_excerpt"][secret_key] = "raw-unmasked-value-0001"
    res = ev.validate_ticket_contract(ticket)
    assert res["valid"] is False
    assert f"unredacted_sensitive_field:{secret_key}" in res["violations"]


def test_role_play_with_invalid_ticket_fails_closed() -> None:
    bad_ticket = copy.deepcopy(RECEIPT["tickets"][2])
    bad_ticket["requests_devices_or_credentials"] = True
    scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])

    res = ev.role_play_support_case(bad_ticket, scenario)
    assert res["ticket_valid"] is False
    assert "devices_or_credentials_requested" in res["ticket_violations"]
    assert res["decision"] == "block_incomplete_ticket"
    assert res["disposition_class"] == "expected_fail_blocked"
    assert res["is_defect"] is False
    assert res["operational_approval_granted"] is False


@pytest.mark.parametrize(
    "tamper_fn,expected_violation",
    [
        (lambda r: r.__setitem__("implicit_approval_allowed", True), "implicit_approval_must_be_false"),
        (lambda r: r.__setitem__("passive_discovery_only", False), "passive_discovery_only_must_be_true"),
        (lambda r: r.__setitem__("compute_opt_in_required", False), "compute_opt_in_required_must_be_true"),
        (lambda r: r.__setitem__("environment", "production"), "non_disposable_environment"),
        (lambda r: r["collections_boundary"].__setitem__("unit_records_confined_to", "hardware_catalog"), "unit_records_must_stay_in_user_data"),
        (lambda r: r["collections_boundary"].__setitem__("devices_or_credentials_requested", True), "devices_or_credentials_must_never_be_requested"),
        (
            lambda r: r.__setitem__(
                "checks",
                [c for c in r["checks"] if c["id"] != "pos-roleplay-denied-permission-non-defect"],
            ),
            "missing_denied_permission_role_play",
        ),
        (
            lambda r: r.__setitem__(
                "checks",
                [c for c in r["checks"] if c["id"] != "pos-roleplay-old-client-non-defect"],
            ),
            "missing_old_client_role_play",
        ),
    ],
)
def test_receipt_boundary_and_roleplay_tampering_blocks_validation(
    tamper_fn, expected_violation: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    tamper_fn(tampered)
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert expected_violation in res["violations"]
