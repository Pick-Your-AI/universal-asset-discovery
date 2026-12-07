"""Offline stdlib-only contract tests for test-report reconciliation (UAD-E17-WP04-T01-ST01, #1304).

Verifies:
- Aggregating JUnit reports from separate selectors and variants keeps duplicate
  testcase IDs namespaced while preserving raw_id and source_report lineage.
- Exact test_revision is recorded (or explicitly marked 'unverified') and
  conflicting revisions across selectors fail closed.
- Pass/fail/error/skip totals reconcile exactly with merged and source JUnit
  XML files by suite and variant.
- Feeding two tiny valid reports plus a malformed XML file (and every other
  malformed/mismatched/duplicate negative control) fails closed with non-zero
  exit code and zero output written.
- Live `--suite` execution mode in isolated tmp_path directories keeps
  identical test IDs from separate selectors namespaced and reconciled.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI_PATH = ROOT / "scripts" / "test-all"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "release" / "e17-wp04-st01"
FIXTURE_PATH = FIXTURE_DIR / "reconciliation-cases.json"
DOC_PATH = ROOT / "docs" / "release" / "check-test-report-reconciliation.md"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_parent_module() -> Any:
    """Load scripts/test-all via spec_from_file_location, registering sys.modules first."""
    mod_name = "uad_e17_wp04_t01_test_all"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    loader = importlib.machinery.SourceFileLoader(mod_name, str(CLI_PATH))
    spec = importlib.util.spec_from_file_location(mod_name, CLI_PATH, loader=loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCENARIOS = FIXTURE["scenarios"]
SCENARIO_BY_ID = {case["case_id"]: case for case in SCENARIOS}


def _run_cli(work_dir: Path, *args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.pop("UAD_TEST_PG_CONTAINER", None)
    env.pop("UAD_TEST_PG_DSN", None)
    return subprocess.run(
        [sys.executable, str(CLI_PATH), "--work-dir", str(work_dir), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _machine_result(result: subprocess.CompletedProcess) -> dict[str, Any]:
    for line in result.stdout.splitlines():
        if line.startswith("TEST_ALL_RESULT "):
            return json.loads(line[len("TEST_ALL_RESULT "):])
    raise AssertionError(f"no TEST_ALL_RESULT line in stdout={result.stdout!r}, stderr={result.stderr!r}")


def _materialize_case_reports(case: dict[str, Any], tmp_path: Path) -> list[Any]:
    reports = []
    for entry in case.get("reports", []):
        rel_name = FIXTURE["fixture_reports"][entry["fixture_key"]]
        reports.append(
            T01.ReportInput(
                suite=entry["suite"],
                variant=entry["variant"],
                path=FIXTURE_DIR / rel_name,
            )
        )
    for entry in case.get("inline_reports", []):
        target = tmp_path / entry["filename"]
        target.write_text(entry["content"], encoding="utf-8")
        reports.append(
            T01.ReportInput(
                suite=entry["suite"],
                variant=entry["variant"],
                path=target,
            )
        )
    if "missing_report" in case:
        missing = case["missing_report"]
        reports.append(
            T01.ReportInput(
                suite=missing["suite"],
                variant=missing["variant"],
                path=tmp_path / missing["filename"],
            )
        )
    return reports


# --- fixture & release doc hygiene + doc-sync --------------------------------


def test_st01_fixture_metadata_secret_hygiene_and_doc_sync() -> None:
    assert FIXTURE["work_item"] == "UAD-E17-WP04-T01-ST01"
    assert FIXTURE["issue_number"] == 1304
    assert FIXTURE["parent_work_item"] == "UAD-E17-WP04-T01"
    assert FIXTURE["parent_issue_number"] == 1281
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["deliverables"] == ["scripts/test-all"]

    for rel in FIXTURE["fixture_reports"].values():
        assert (FIXTURE_DIR / rel).is_file(), f"missing fixture file: {rel}"

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E17-WP04-T01-ST01" in doc_text
    assert "#1304" in doc_text
    assert "#1281" in doc_text
    assert "scripts/test-all" in doc_text
    assert "reconciliation-cases.json" in doc_text
    assert "test_e17_wp04_st01_check_test_report_reconciliation.py" in doc_text

    # Verify secret hygiene across all fixture files and release doc.
    for path in [FIXTURE_PATH, DOC_PATH, *(FIXTURE_DIR / rel for rel in FIXTURE["fixture_reports"].values())]:
        text = path.read_text(encoding="utf-8")
        for rx, label in SECRET_PATTERNS:
            assert not rx.search(text), f"unexpected {label} in {path.name}"

    # Doc-sync check against matrix block in docs/release/check-test-report-reconciliation.md.
    begin_marker = "<!-- BEGIN e17-wp04-st01-reconciliation-matrix -->"
    end_marker = "<!-- END e17-wp04-st01-reconciliation-matrix -->"
    start = doc_text.index(begin_marker) + len(begin_marker)
    end = doc_text.index(end_marker)
    table_lines = [
        line.strip()
        for line in doc_text[start:end].splitlines()
        if line.strip().startswith("|")
    ]
    # Skip header + separator rows.
    rows = []
    for row in table_lines[2:]:
        cells = [cell.strip().strip("`") for cell in row.strip("|").split("|")]
        rows.append((cells[0], cells[1], cells[2], cells[3]))

    expected_rows = [
        (
            case["case_id"],
            case["kind"],
            "true" if case["expected_reconciled"] else "false",
            case["expected_reason"],
        )
        for case in SCENARIOS
    ]
    assert rows == expected_rows


# --- positive reconciliation scenarios ---------------------------------------


@pytest.mark.parametrize(
    "case_id",
    [case["case_id"] for case in SCENARIOS if case["kind"] == "positive"],
)
def test_st01_positive_reconciliation_scenarios(case_id: str, tmp_path: Path) -> None:
    case = SCENARIO_BY_ID[case_id]
    reports = _materialize_case_reports(case, tmp_path)
    merged_junit = tmp_path / "merged.xml"
    reconcile_json = tmp_path / "reconcile.json"

    result = T01.aggregate_and_reconcile_reports(
        reports,
        work_dir=tmp_path,
        merged_junit_path=merged_junit,
        platform="linux",
    )
    assert result["reconciled"] is True
    assert result["test_revision"] == case["expected_test_revision"]
    assert result["test_revision_verified"] is True
    assert result["totals"] == case["expected_totals"]
    assert result["duplicate_raw_ids"] == case["expected_duplicate_raw_ids"]

    # Every testcase is preserved with a unique namespaced_id and explicit lineage.
    namespaced_ids = [tc["namespaced_id"] for tc in result["testcases"]]
    assert len(namespaced_ids) == case["expected_totals"]["tests"]
    assert len(set(namespaced_ids)) == len(namespaced_ids)
    for tc in result["testcases"]:
        assert tc["namespaced_id"] == f"{tc['suite']}/{tc['variant']}::{tc['raw_id']}"
        assert tc["source_report"]

    # Round-trip JUnit verification matches per-suite-variant and totals.
    verified = T01.reconcile_junit_against_summary(
        merged_junit,
        result["by_suite_variant"],
        result["totals"],
        expected_test_revision=case["expected_test_revision"],
    )
    assert verified["reconciled"] is True
    assert verified["totals"] == case["expected_totals"]

    # Check merged JUnit XML attributes directly.
    root = ET.parse(merged_junit).getroot()
    assert root.tag == "testsuites"
    assert root.attrib["test_revision"] == case["expected_test_revision"]
    assert root.attrib["test_revision_verified"] == "true"
    for tc_el in root.iter("testcase"):
        assert tc_el.attrib["id"] == f"{tc_el.attrib['suite']}/{tc_el.attrib['variant']}::{tc_el.attrib['raw_id']}"

    # Exercise CLI --report mode end-to-end.
    cli_junit = tmp_path / "cli-merged.xml"
    cli_args: list[str] = []
    for rep in reports:
        cli_args.extend(["--report", f"{rep.suite}:{rep.variant}={rep.path}"])
    cli_args.extend(["--junit-xml", str(cli_junit), "--reconcile-json", str(reconcile_json)])
    proc = _run_cli(tmp_path, *cli_args)
    assert proc.returncode == case["expected_exit_code"], proc.stderr
    summary = _machine_result(proc)
    assert summary["mode"] == "reconcile"
    assert summary["reconciled"] is True
    assert summary["test_revision"] == case["expected_test_revision"]
    assert summary["totals"] == case["expected_totals"]
    assert summary["duplicate_raw_ids"] == case["expected_duplicate_raw_ids"]
    assert cli_junit.is_file()
    assert reconcile_json.is_file()


# --- negative controls (including two tiny reports + malformed XML) ----------


@pytest.mark.parametrize(
    "case_id",
    [case["case_id"] for case in SCENARIOS if case["kind"] == "negative_control"],
)
def test_st01_negative_controls_fail_closed(case_id: str, tmp_path: Path) -> None:
    case = SCENARIO_BY_ID[case_id]
    reports = _materialize_case_reports(case, tmp_path)

    if "tamper_summary" in case:
        parsed_ok = T01.aggregate_and_reconcile_reports(reports, work_dir=tmp_path)
        junit_path = tmp_path / "valid.xml"
        T01.aggregate_and_reconcile_reports(reports, work_dir=tmp_path, merged_junit_path=junit_path)
        with pytest.raises(T01.ReconciliationError) as exc_info:
            T01.reconcile_junit_against_summary(
                junit_path,
                case["tamper_summary"],
                parsed_ok["totals"],
            )
        assert exc_info.value.code == case["expected_reason"]
        return

    out_junit = tmp_path / "should-not-exist.xml"
    out_json = tmp_path / "should-not-exist.json"
    override_rev = case.get("override_test_revision")

    with pytest.raises(T01.ReconciliationError) as exc_info:
        T01.aggregate_and_reconcile_reports(
            reports,
            test_revision=override_rev,
            work_dir=tmp_path,
            merged_junit_path=out_junit,
        )
    assert exc_info.value.code == case["expected_reason"]
    assert not out_junit.exists()

    # Also verify CLI rejects fail-closed with zero output files created.
    cli_args: list[str] = []
    for rep in reports:
        cli_args.extend(["--report", f"{rep.suite}:{rep.variant}={rep.path}"])
    if override_rev is not None:
        cli_args.extend(["--test-revision", override_rev])
    cli_args.extend(["--junit-xml", str(out_junit), "--reconcile-json", str(out_json)])
    proc = _run_cli(tmp_path, *cli_args)
    assert proc.returncode == case["expected_exit_code"], proc.stdout
    assert proc.returncode != 0
    payload = _machine_result(proc)
    assert payload["reconciled"] is False
    assert payload["status"] == "rejected"
    assert payload["error_code"] == case["expected_reason"]
    assert not out_junit.exists()
    assert not out_json.exists()


# --- live --suite reconciliation & edge cases --------------------------------


def test_suite_mode_namespaces_duplicate_ids_and_records_revision(tmp_path: Path) -> None:
    for suite_name, fail_test in (("unit", False), ("contracts", True)):
        suite_dir = tmp_path / "tests" / suite_name
        suite_dir.mkdir(parents=True)
        body = (
            "import pytest\n"
            "def test_common():\n"
            f"    assert {not fail_test}\n"
            "def test_skipped_variant():\n"
            "    pytest.skip('synthetic variant skip')\n"
        )
        (suite_dir / "test_shared_synthetic.py").write_text(body, encoding="utf-8")

    junit_out = tmp_path / "suite-merged.xml"
    reconcile_out = tmp_path / "suite-reconcile.json"
    rev = "3333333333333333333333333333333333333333"
    proc = _run_cli(
        tmp_path,
        "--suite",
        "unit",
        "--suite",
        "contracts",
        "--platform",
        "linux",
        "--variant",
        "py312-synthetic",
        "--test-revision",
        rev,
        "--junit-xml",
        str(junit_out),
        "--reconcile-json",
        str(reconcile_out),
    )
    assert proc.returncode == 1, proc.stderr
    summary = _machine_result(proc)
    assert summary["test_revision"] == rev
    assert summary["test_revision_verified"] is True
    assert summary["variant"] == "py312-synthetic"
    assert summary["reconciliation"]["reconciled"] is True
    assert summary["totals"] == {
        "tests": 4,
        "passed": 1,
        "failures": 1,
        "errors": 0,
        "skipped": 2,
    }
    assert summary["by_suite_variant"]["unit::py312-synthetic"]["passed"] == 1
    assert summary["by_suite_variant"]["unit::py312-synthetic"]["skipped"] == 1
    assert summary["by_suite_variant"]["contracts::py312-synthetic"]["failures"] == 1
    assert summary["by_suite_variant"]["contracts::py312-synthetic"]["skipped"] == 1

    root = ET.parse(junit_out).getroot()
    assert root.attrib["test_revision"] == rev
    ids = [el.attrib["id"] for el in root.iter("testcase")]
    assert len(ids) == 4
    assert len(set(ids)) == 4
    assert any(i.startswith("unit/py312-synthetic::") and i.endswith("::test_common") for i in ids)
    assert any(i.startswith("contracts/py312-synthetic::") and i.endswith("::test_common") for i in ids)

    reconcile_doc = json.loads(reconcile_out.read_text(encoding="utf-8"))
    assert reconcile_doc["test_revision"] == rev
    assert reconcile_doc["reconciliation"]["reconciled"] is True


def test_unverified_revision_explicit_when_no_git_repo(tmp_path: Path) -> None:
    unit = tmp_path / "tests" / "unit"
    unit.mkdir(parents=True)
    (unit / "test_synthetic_rev.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    proc = _run_cli(tmp_path, "--suite", "unit")
    assert proc.returncode == 0
    summary = _machine_result(proc)
    assert summary["test_revision"] == "unverified"
    assert summary["test_revision_verified"] is False
    assert summary["reconciliation"]["reconciled"] is True


def test_reconcile_rejects_missing_and_extra_suite_variant_buckets(tmp_path: Path) -> None:
    junit_out = tmp_path / "merged.xml"
    reports = [
        T01.ReportInput(
            suite="unit",
            variant="linux",
            path=FIXTURE_DIR / FIXTURE["fixture_reports"]["unit_linux"],
        ),
        T01.ReportInput(
            suite="unit",
            variant="macos",
            path=FIXTURE_DIR / FIXTURE["fixture_reports"]["unit_macos"],
        ),
    ]
    res = T01.aggregate_and_reconcile_reports(reports, work_dir=tmp_path, merged_junit_path=junit_out)

    missing_bucket = {"unit::linux": res["by_suite_variant"]["unit::linux"]}
    with pytest.raises(T01.ReconciliationError) as exc_info:
        T01.reconcile_junit_against_summary(junit_out, missing_bucket)
    assert exc_info.value.code == "reconciliation_mismatch"
    assert exc_info.value.details["extra_buckets"] == ["unit::macos"]


def test_cli_usage_errors_for_report_and_suite_flags(tmp_path: Path) -> None:
    # Neither --suite nor --report
    assert _run_cli(tmp_path).returncode == 3
    # Combining --suite and --report
    rep = FIXTURE_DIR / FIXTURE["fixture_reports"]["unit_linux"]
    assert _run_cli(tmp_path, "--suite", "unit", "--report", f"unit:linux={rep}").returncode == 3
    # Malformed --report spec
    assert _run_cli(tmp_path, "--report", "missing-equals").returncode == 3
    # Invalid --test-revision in --suite mode
    assert _run_cli(tmp_path, "--suite", "unit", "--test-revision", "bad rev").returncode == 3
