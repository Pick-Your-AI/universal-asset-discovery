"""Offline stdlib-only contract verification suite for UAD-E16-WP15-T01-ST02 (#1244).

Verifies routing of vulnerability findings and policy-linted exceptions across:
  - ``docs/security/vulnerability-scanning.md`` (pinned documentation contract)
  - ``tests/fixtures/security/vulnerability-scanning.json`` (synthetic fixture spec)
  - ``docs/security/e16_wp15_artifact_vulnerability_scan_and_triage_gates.py``
    (parent T01 gate & exception-linting implementation)
  - ``docs/security/test_e16_wp15_artifact_vulnerability_scan_and_triage_gates.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp15_st01_capture_immutable_scan_evidence.py``
    (sibling ST01 contract suite)
  - ``tests/fixtures/release/e20-wp15/receipt.json`` (pinned release receipt)

Package-specific invariant verified:
    Accepted findings require an accountable owner, time-bounded mitigation
    (``mitigation_plan``, ``mitigation_deadline <= expires_at``), explicit UTC
    expiry within policy-defined severity TTL bounds, independent approval for
    ``CRITICAL``/``HIGH``, and exact artifact-digest and finding binding.
    Unapproved or expired exceptions are never equivalent to cleared findings,
    accepted exceptions (``allowed_with_exceptions``) remain distinct from clean
    releases (``allowed``), and unknown/unverified states fail closed without
    mutating receipts, fixtures, or docs (``passive_discovery_only: true``,
    ``operational_approval_granted: false``).

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP15-T01-ST02"
ISSUE_NUMBER = 1244
PARENT_WORK_ITEM_ID = "UAD-E16-WP15-T01"
PARENT_ISSUE_NUMBER = 1217
SIBLING_WORK_ITEM_ID = "UAD-E16-WP15-T01-ST01"
SIBLING_ISSUE_NUMBER = 1243
WP_ID = "UAD-E16-WP15"
WP_ISSUE_NUMBER = 1201

PACKAGE_INVARIANT = (
    "Require accountable owner and time-bounded mitigation for accepted findings "
    "under policy-defined severity gates; keep unapproved or expired exceptions "
    "strictly distinct from cleared findings and keep release-integrity evidence "
    "isolated from user_data and compute opt-in."
)

PARENT_MODULE_KEY = "uad_e16_wp15_st02_parent_module"
PARENT_TEST_KEY = "uad_e16_wp15_st02_parent_tests"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp15_artifact_vulnerability_scan_and_triage_gates.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp15_artifact_vulnerability_scan_and_triage_gates.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp15_st01_capture_immutable_scan_evidence.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "vulnerability-scanning.json"
DOC_PATH = ROOT / "docs" / "security" / "vulnerability-scanning.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP15-T01-ST02.md"
E20_WP15_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp15" / "receipt.json"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "datetime",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "sys",
        "typing",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-SCANNER-ADVISORY-FEED",
        "area": "live_scanner_and_advisory_feed_execution",
        "status": "not_run",
        "detail": (
            "No external vulnerability scanner CLI or live CVE/OSV advisory feed "
            "executes offline; all dispositions and exception-lint rules are "
            "verified against synthetic SYNTH-VULN-* fixtures."
        ),
        "evidence_ref": "docs/security/vulnerability-scanning.md",
        "contract_keyword": "SYNTH-VULN-*",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-THREE-COLLECTION-RLS",
        "area": "live_postgresql_rls_collection_isolation",
        "status": "not_run",
        "detail": (
            "No live PostgreSQL instance or RLS enforcement across user_data, "
            "hardware_catalog, and software_catalog executes in offline stdlib "
            "verification."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-RELEASE-PROMOTION-SIGNING",
        "area": "live_release_promotion_and_signing_kms",
        "status": "not_supported",
        "detail": (
            "Release promotion and operational signing remain disabled offline "
            "(operational_approval_granted=false, passive_discovery_only=true); "
            "no live KMS signing or registry push is supported in contract tests."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp15/receipt.json",
        "contract_keyword": "synthetic_upstream_triage_verified_no_operational_approval",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-CONTAINER-RUNTIME-OR-COMPUTE-OPT-IN",
        "area": "live_container_runtime_and_compute_execution",
        "status": "not_supported",
        "detail": (
            "Passing a release scan gate for passive or compute containers never "
            "executes container runtimes or grants compute opt-in permissions "
            "without explicit user consent."
        ),
        "evidence_ref": "docs/security/vulnerability-scanning.md",
        "contract_keyword": "release_integrity_compute_opt_in",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-EXCEPTION-AUDIT-VOLUME",
        "area": "production_exception_expiry_telemetry",
        "status": "unknown",
        "detail": (
            "Real production advisory volume, remediation lead times, and live "
            "exception renewal cadence cannot be derived from synthetic offline "
            "fixtures and remain explicitly unknown."
        ),
        "evidence_ref": "docs/security/vulnerability-scanning.md",
        "contract_keyword": "Unknown or missing coverage cannot count as pass",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a Python module by path with unique sys.modules registration first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_unique_module(PARENT_MODULE_KEY, PARENT_MODULE_PATH)
T01_TESTS = _load_unique_module(PARENT_TEST_KEY, PARENT_TEST_PATH)


def _load_spec() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _policy_map(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["severity"].upper(): row for row in spec["severity_policy"]}


def _clean_container_report(
    spec: dict[str, Any],
    *,
    report_id: str = "rpt-synth-st02-base-01",
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    report = copy.deepcopy(spec["scan_cases"][1]["report"])
    report["report_id"] = report_id
    if findings is not None:
        report["findings"] = findings
    return report


def _make_finding(
    finding_id: str,
    *,
    severity: str = "HIGH",
    status: str = "open",
    unverified: bool = False,
    advisory_id: str = "SYNTH-VULN-2026-4100",
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "advisory_id": advisory_id,
        "severity": severity,
        "package_name": "example-tls-parser",
        "installed_version": "3.0.0",
        "fixed_version": "3.0.4",
        "status": status,
        "unverified": unverified,
    }


def _make_valid_exception(
    finding_id: str,
    artifact_digest: str,
    *,
    exception_id: str = "exc-synth-st02-01",
    owner: str = "team-ingest-platform-synthetic",
    approval_status: str = "approved",
    approved_by: str = "role-security-lead-synthetic",
    approved_at: str = "2026-06-15T11:00:00Z",
    expires_at: str = "2026-06-25T11:00:00Z",
    mitigation_plan: str = "Pin patched base image in next scheduled maintenance window.",
    mitigation_deadline: str = "2026-06-23T12:00:00Z",
) -> dict[str, Any]:
    return {
        "exception_id": exception_id,
        "finding_id": finding_id,
        "artifact_digest": artifact_digest,
        "owner": owner,
        "approval_status": approval_status,
        "approved_by": approved_by,
        "approved_at": approved_at,
        "expires_at": expires_at,
        "mitigation_plan": mitigation_plan,
        "mitigation_deadline": mitigation_deadline,
    }


# --- 1. Layout, stdlib purity, hygiene, and pinned-digest non-mutation -------


def test_required_artifacts_exist_and_no_package_inits() -> None:
    for path in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST02_PROMPT_PATH,
        E20_WP15_RECEIPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_stdlib_only_offline_imports_and_no_network_db_subprocess() -> None:
    this_imports = _top_level_imports(Path(__file__))
    parent_mod_imports = _top_level_imports(PARENT_MODULE_PATH)
    parent_test_imports = _top_level_imports(PARENT_TEST_PATH)

    assert not (this_imports & FORBIDDEN_RUNTIME_IMPORTS), (
        this_imports & FORBIDDEN_RUNTIME_IMPORTS
    )
    assert not (parent_mod_imports & FORBIDDEN_RUNTIME_IMPORTS), (
        parent_mod_imports & FORBIDDEN_RUNTIME_IMPORTS
    )
    assert not (parent_test_imports & FORBIDDEN_RUNTIME_IMPORTS), (
        parent_test_imports & FORBIDDEN_RUNTIME_IMPORTS
    )
    assert this_imports <= ALLOWED_TEST_IMPORTS, this_imports - ALLOWED_TEST_IMPORTS


def test_pinned_docs_fixtures_and_e20_wp15_receipt_digest_intact() -> None:
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in SECRET_PATTERNS:
        assert not rx.search(raw_fixture), rx.pattern

    spec = _load_spec()
    doc = _load_doc()

    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["no_exploit_reproduction"] is True
    for ref in (WP_ID, PARENT_WORK_ITEM_ID, SIBLING_WORK_ITEM_ID, WORK_ITEM_ID):
        assert ref in spec["issue_refs"]

    assert WORK_ITEM_ID in doc
    assert f"#{ISSUE_NUMBER}" in doc
    assert f"#{PARENT_ISSUE_NUMBER}" in doc

    # Pinned E20-WP15 receipt digest and operational approval boundary remain intact.
    receipt = json.loads(E20_WP15_RECEIPT_PATH.read_text(encoding="utf-8"))
    pinned_digest = receipt["input_digests"]["docs/security/vulnerability-scanning.md"]
    assert pinned_digest == f"sha256:{_sha256_hex(DOC_PATH)}"
    assert receipt["operational_approval_granted"] is False
    assert receipt["implicit_approval_allowed"] is False
    assert receipt["automatic_promotion_allowed"] is False
    assert receipt["passive_discovery_only"] is True

    # Parent T01 doc-sync and hygiene invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_secrets_and_pii()
    T01_TESTS.test_doc_sync_pinned_scanners_severity_policy_and_dispositions()
    T01_TESTS.test_architectural_boundaries_and_passive_vs_compute_separation()


# --- 2. Policy-defined severity gate & disposition doc-sync parity -----------


def test_st02_severity_policy_and_disposition_rules_doc_sync() -> None:
    spec = _load_spec()
    doc = _load_doc()

    doc_policy = T01_MOD.parse_severity_policy_from_doc(doc)
    doc_dispositions = T01_MOD.parse_disposition_rules_from_doc(doc)
    assert doc_policy == spec["severity_policy"]
    assert doc_dispositions == spec["disposition_rules"]

    by_sev = {row["severity"]: row for row in doc_policy}
    assert set(by_sev.keys()) == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"}
    assert by_sev["CRITICAL"]["default_gate"] == "block"
    assert by_sev["CRITICAL"]["exception_allowed"] is True
    assert by_sev["CRITICAL"]["max_exception_days"] == 14
    assert by_sev["CRITICAL"]["requires_independent_approver"] is True

    assert by_sev["HIGH"]["default_gate"] == "block"
    assert by_sev["HIGH"]["exception_allowed"] is True
    assert by_sev["HIGH"]["max_exception_days"] == 30
    assert by_sev["HIGH"]["requires_independent_approver"] is True

    assert by_sev["MEDIUM"]["default_gate"] == "warn_tracked"
    assert by_sev["MEDIUM"]["exception_allowed"] is True
    assert by_sev["MEDIUM"]["max_exception_days"] == 90
    assert by_sev["MEDIUM"]["requires_independent_approver"] is False

    assert by_sev["LOW"]["default_gate"] == "allow_tracked"
    assert by_sev["LOW"]["max_exception_days"] == 180
    assert by_sev["NEGLIGIBLE"]["default_gate"] == "allow_tracked"
    assert by_sev["NEGLIGIBLE"]["max_exception_days"] == 180

    assert by_sev["UNKNOWN"]["default_gate"] == "block"
    assert by_sev["UNKNOWN"]["exception_allowed"] is False
    assert by_sev["UNKNOWN"]["max_exception_days"] == 0
    assert by_sev["UNKNOWN"]["requires_independent_approver"] is True

    by_disp = {row["disposition"]: row for row in doc_dispositions}
    assert by_disp["cleared"]["cleared"] is True
    assert by_disp["cleared"]["release_impact"] == "pass"
    assert by_disp["accepted_exception"]["cleared"] is False
    assert by_disp["accepted_exception"]["release_impact"] == "pass_with_exceptions"
    for blocking_disp in ("unapproved_exception", "expired_exception", "open_blocking_finding"):
        assert by_disp[blocking_disp]["cleared"] is False
        assert by_disp[blocking_disp]["release_impact"] == "block"
    assert by_disp["tracked_non_blocking"]["cleared"] is False
    assert by_disp["tracked_non_blocking"]["release_impact"] == "pass_tracked"


# --- 3. Positive cases & cleared vs. accepted_exception distinction ----------


_SNAPSHOT_SPEC = _load_spec()
_SCAN_CASES = _SNAPSHOT_SPEC["scan_cases"]
_LINT_CASES = _SNAPSHOT_SPEC["fabricated_exception_lint_cases"]


@pytest.mark.parametrize("case", _SCAN_CASES, ids=[c["case_id"] for c in _SCAN_CASES])
def test_fixture_scan_cases_and_disposition_separation(case: dict[str, Any]) -> None:
    spec = _load_spec()
    decision = T01_MOD.evaluate_scan_gate(
        copy.deepcopy(case["report"]),
        copy.deepcopy(case["exceptions"]),
        spec=spec,
        store=T01_MOD.InMemoryScanEvidenceStore(),
    )
    expected = case["expected"]
    assert decision.report_valid is expected["report_valid"], case["case_id"]
    assert decision.coverage_status == expected["coverage_status"], case["case_id"]
    assert decision.release_state == expected["release_state"], case["case_id"]
    for reason in expected["blocking_reasons"]:
        assert reason in decision.blocking_reasons, (case["case_id"], decision.blocking_reasons)
    actual_dispositions = {d.finding_id: d.disposition for d in decision.finding_dispositions}
    assert actual_dispositions == expected["dispositions"], case["case_id"]


def test_cleared_findings_distinct_from_accepted_exceptions() -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]

    # Verified cleared statuses ("cleared", "fixed", "not_affected") yield cleared=True and allowed.
    for cleared_status in ("cleared", "fixed", "not_affected"):
        report = _clean_container_report(
            spec,
            report_id=f"rpt-synth-cleared-{cleared_status}",
            findings=[_make_finding("fnd-cleared-1", severity="CRITICAL", status=cleared_status)],
        )
        decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
        assert decision.release_state == "allowed"
        assert decision.blocking_reasons == ()
        assert decision.finding_dispositions[0].disposition == "cleared"
        assert decision.finding_dispositions[0].cleared is True
        assert decision.finding_dispositions[0].blocking is False
        assert decision.summary_counts["cleared"] == 1
        assert decision.summary_counts["accepted_exception"] == 0

    # Approved exception for open CRITICAL finding yields cleared=False and allowed_with_exceptions.
    crit_finding = _make_finding("fnd-crit-accepted", severity="CRITICAL", status="open")
    crit_exc = _make_valid_exception(
        "fnd-crit-accepted",
        artifact_digest,
        exception_id="exc-crit-accepted",
        approved_at="2026-06-15T11:00:00Z",
        expires_at="2026-06-29T11:00:00Z",  # exact 14d max TTL
        mitigation_deadline="2026-06-29T11:00:00Z",  # exact boundary mitigation_deadline == expires_at
    )
    exc_report = _clean_container_report(
        spec,
        report_id="rpt-synth-crit-exc",
        findings=[
            _make_finding("fnd-cleared-companion", severity="HIGH", status="fixed"),
            crit_finding,
            _make_finding("fnd-med-tracked", severity="MEDIUM", status="open"),
        ],
    )
    mixed_decision = T01_MOD.evaluate_scan_gate(exc_report, [crit_exc], spec=spec)
    assert mixed_decision.release_state == "allowed_with_exceptions"
    assert mixed_decision.blocking_reasons == ()
    by_id = {d.finding_id: d for d in mixed_decision.finding_dispositions}
    assert by_id["fnd-cleared-companion"].disposition == "cleared"
    assert by_id["fnd-cleared-companion"].cleared is True
    assert by_id["fnd-crit-accepted"].disposition == "accepted_exception"
    assert by_id["fnd-crit-accepted"].cleared is False
    assert by_id["fnd-crit-accepted"].owner == "team-ingest-platform-synthetic"
    assert by_id["fnd-crit-accepted"].exception_id == "exc-crit-accepted"
    assert by_id["fnd-crit-accepted"].exception_expires_at == "2026-06-29T11:00:00Z"
    assert by_id["fnd-med-tracked"].disposition == "tracked_non_blocking"
    assert by_id["fnd-med-tracked"].cleared is False
    assert mixed_decision.summary_counts == {
        "cleared": 1,
        "accepted_exception": 1,
        "unapproved_exception": 0,
        "expired_exception": 0,
        "open_blocking_finding": 0,
        "tracked_non_blocking": 1,
    }


@pytest.mark.parametrize("severity", ["MEDIUM", "LOW", "NEGLIGIBLE"])
def test_non_blocking_verified_severities_pass_tracked_and_allow_same_owner_exception(
    severity: str,
) -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]

    # Without exception: tracked_non_blocking -> allowed (not cleared).
    report = _clean_container_report(
        spec,
        report_id=f"rpt-synth-nonblock-{severity.lower()}",
        findings=[_make_finding(f"fnd-{severity.lower()}", severity=severity, status="open")],
    )
    tracked_decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
    assert tracked_decision.release_state == "allowed"
    assert tracked_decision.finding_dispositions[0].disposition == "tracked_non_blocking"
    assert tracked_decision.finding_dispositions[0].cleared is False
    assert tracked_decision.finding_dispositions[0].blocking is False

    # Policy for MEDIUM/LOW/NEGLIGIBLE sets requires_independent_approver=False.
    same_owner_exc = _make_valid_exception(
        f"fnd-{severity.lower()}",
        artifact_digest,
        owner="team-ingest-platform-synthetic",
        approved_by="team-ingest-platform-synthetic",
        approved_at="2026-06-15T11:00:00Z",
        expires_at="2026-08-15T11:00:00Z",  # 61d <= 90d/180d
        mitigation_deadline="2026-08-01T11:00:00Z",
    )
    exc_decision = T01_MOD.evaluate_scan_gate(report, [same_owner_exc], spec=spec)
    assert exc_decision.release_state == "allowed_with_exceptions"
    assert exc_decision.finding_dispositions[0].disposition == "accepted_exception"
    assert exc_decision.finding_dispositions[0].cleared is False


# --- 4. Negative controls & policy-defined exception linting -----------------


@pytest.mark.parametrize("lint_case", _LINT_CASES, ids=[c["case_id"] for c in _LINT_CASES])
def test_fabricated_exception_lint_cases_direct_and_through_gate(
    lint_case: dict[str, Any],
) -> None:
    spec = _load_spec()
    policy_by_severity = _policy_map(spec)
    evaluated_at = T01_MOD.parse_utc_timestamp(spec["evaluated_at"], "evaluated_at")
    assert evaluated_at is not None

    lint_result = T01_MOD.lint_exception(
        copy.deepcopy(lint_case["exception"]),
        severity=lint_case["severity"],
        artifact_digest=lint_case["artifact_digest"],
        finding_id=lint_case["finding_id"],
        policy_by_severity=policy_by_severity,
        evaluated_at=evaluated_at,
    )
    assert lint_result.valid is lint_case["expected_valid"], lint_case["case_id"]
    assert lint_result.disposition == lint_case["expected_disposition"], lint_case["case_id"]
    for reason in lint_case["expected_reasons"]:
        assert reason in lint_result.reasons, (lint_case["case_id"], lint_result.reasons)

    # Also replay end-to-end through evaluate_scan_gate to confirm gate blocks and never clears.
    report = _clean_container_report(
        spec,
        report_id=f"rpt-synth-{lint_case['case_id']}",
        findings=[
            _make_finding(
                lint_case["finding_id"],
                severity=lint_case["severity"],
                status="open",
            )
        ],
    )
    gate_decision = T01_MOD.evaluate_scan_gate(
        report,
        [copy.deepcopy(lint_case["exception"])],
        spec=spec,
    )
    assert gate_decision.release_state == "blocked", lint_case["case_id"]
    assert gate_decision.finding_dispositions[0].disposition == lint_case["expected_disposition"]
    assert gate_decision.finding_dispositions[0].cleared is False
    assert gate_decision.finding_dispositions[0].blocking is True
    for reason in lint_case["expected_reasons"]:
        assert reason in gate_decision.blocking_reasons, (
            lint_case["case_id"],
            gate_decision.blocking_reasons,
        )


@pytest.mark.parametrize(
    "mutation,expected_reason,expected_disposition",
    [
        ({"exception_id": ""}, "exception_missing_id", "unapproved_exception"),
        ({"exception_id": "   "}, "exception_missing_id", "unapproved_exception"),
        ({"owner": None}, "exception_missing_owner", "unapproved_exception"),
        ({"owner": "   "}, "exception_missing_owner", "unapproved_exception"),
        ({"mitigation_plan": None}, "exception_missing_mitigation", "unapproved_exception"),
        ({"mitigation_plan": "   "}, "exception_missing_mitigation", "unapproved_exception"),
        ({"mitigation_deadline": ""}, "exception_missing_mitigation", "unapproved_exception"),
        (
            {"mitigation_deadline": "2026-06-22T12:00:00"},
            "exception_missing_mitigation",
            "unapproved_exception",
        ),
        (
            {"mitigation_deadline": "2026-06-22T12:00:00+02:00"},
            "exception_missing_mitigation",
            "unapproved_exception",
        ),
        (
            {"mitigation_deadline": "2026-06-25T11:00:01Z"},
            "exception_mitigation_after_expiry",
            "unapproved_exception",
        ),
        ({"expires_at": ""}, "exception_invalid_expiry", "unapproved_exception"),
        (
            {"expires_at": "2026-06-25T11:00:00"},
            "exception_invalid_expiry",
            "unapproved_exception",
        ),
        (
            {"expires_at": "2026-06-25T11:00:00+01:00"},
            "exception_invalid_expiry",
            "unapproved_exception",
        ),
        ({"expires_at": "2026-06-15T12:00:00Z"}, "exception_expired", "expired_exception"),
        ({"expires_at": "2026-06-15T11:59:59Z"}, "exception_expired", "expired_exception"),
        ({"approval_status": "rejected"}, "exception_unapproved", "unapproved_exception"),
        ({"approval_status": "revoked"}, "exception_unapproved", "unapproved_exception"),
        ({"approval_status": ""}, "exception_unapproved", "unapproved_exception"),
        ({"approved_by": ""}, "exception_unapproved", "unapproved_exception"),
        ({"approved_at": None}, "exception_unapproved", "unapproved_exception"),
        (
            {"approved_at": "2026-06-15T11:00:00"},
            "exception_unapproved",
            "unapproved_exception",
        ),
        (
            {"approved_by": "team-ingest-platform-synthetic"},
            "exception_self_approval_forbidden",
            "unapproved_exception",
        ),
        (
            {
                "approved_at": "2026-06-15T12:00:00Z",
                "expires_at": "2026-06-15T12:00:00Z",
                "mitigation_deadline": "2026-06-15T11:00:00Z",
            },
            "exception_ttl_exceeded",
            "expired_exception",
        ),
        (
            {
                "approved_at": "2026-06-15T12:00:00Z",
                "expires_at": "2026-06-15T12:00:00Z",
                "mitigation_deadline": "2026-06-15T11:00:00Z",
            },
            "exception_expired",
            "expired_exception",
        ),
        (
            {
                "approved_at": "2026-06-20T12:00:00Z",
                "expires_at": "2026-06-19T12:00:00Z",
                "mitigation_deadline": "2026-06-18T12:00:00Z",
            },
            "exception_ttl_exceeded",
            "unapproved_exception",
        ),
    ],
)
def test_exception_lint_negative_controls_fail_closed(
    mutation: dict[str, Any],
    expected_reason: str,
    expected_disposition: str,
) -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]
    finding_id = "fnd-synth-st02-neg"
    exc = _make_valid_exception(finding_id, artifact_digest)
    exc.update(mutation)

    report = _clean_container_report(
        spec,
        report_id="rpt-synth-st02-neg",
        findings=[_make_finding(finding_id, severity="HIGH", status="open")],
    )
    decision = T01_MOD.evaluate_scan_gate(report, [exc], spec=spec)
    assert decision.release_state == "blocked"
    assert decision.finding_dispositions[0].disposition == expected_disposition
    assert decision.finding_dispositions[0].cleared is False
    assert decision.finding_dispositions[0].blocking is True
    assert expected_reason in decision.blocking_reasons


@pytest.mark.parametrize(
    "severity,max_days",
    [
        ("CRITICAL", 14),
        ("HIGH", 30),
        ("MEDIUM", 90),
        ("LOW", 180),
        ("NEGLIGIBLE", 180),
    ],
)
def test_severity_ttl_exact_boundaries_for_every_allowed_severity(
    severity: str,
    max_days: int,
) -> None:
    spec = _load_spec()
    policy_by_severity = _policy_map(spec)
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]
    evaluated_at = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)

    approved_dt = datetime(2026, 6, 15, 11, 0, 0, tzinfo=timezone.utc)
    exact_exp_dt = approved_dt + timedelta(days=max_days)
    over_exp_dt = exact_exp_dt + timedelta(seconds=1)

    exact_exc = _make_valid_exception(
        "fnd-ttl-check",
        artifact_digest,
        approved_at=approved_dt.isoformat().replace("+00:00", "Z"),
        expires_at=exact_exp_dt.isoformat().replace("+00:00", "Z"),
        mitigation_deadline=exact_exp_dt.isoformat().replace("+00:00", "Z"),
    )
    exact_res = T01_MOD.lint_exception(
        exact_exc,
        severity=severity,
        artifact_digest=artifact_digest,
        finding_id="fnd-ttl-check",
        policy_by_severity=policy_by_severity,
        evaluated_at=evaluated_at,
    )
    assert exact_res.valid is True, severity
    assert exact_res.disposition == "accepted_exception", severity

    over_exc = dict(exact_exc, expires_at=over_exp_dt.isoformat().replace("+00:00", "Z"))
    over_res = T01_MOD.lint_exception(
        over_exc,
        severity=severity,
        artifact_digest=artifact_digest,
        finding_id="fnd-ttl-check",
        policy_by_severity=policy_by_severity,
        evaluated_at=evaluated_at,
    )
    assert over_res.valid is False, severity
    assert over_res.disposition == "unapproved_exception", severity
    assert "exception_ttl_exceeded" in over_res.reasons, severity


@pytest.mark.parametrize("severity", ["MEDIUM", "LOW", "NEGLIGIBLE"])
def test_invalid_attached_exception_still_blocks_non_blocking_severities(severity: str) -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]
    finding_id = f"fnd-invalid-nonblock-{severity.lower()}"
    report = _clean_container_report(
        spec,
        report_id=f"rpt-invalid-nonblock-{severity.lower()}",
        findings=[_make_finding(finding_id, severity=severity, status="open")],
    )

    # Unapproved exception on MEDIUM/LOW/NEGLIGIBLE must block per policy.
    unapproved_exc = _make_valid_exception(
        finding_id,
        artifact_digest,
        approval_status="pending",
        approved_by="",
        approved_at="",
    )
    res_unapproved = T01_MOD.evaluate_scan_gate(report, [unapproved_exc], spec=spec)
    assert res_unapproved.release_state == "blocked"
    assert res_unapproved.finding_dispositions[0].disposition == "unapproved_exception"
    assert res_unapproved.finding_dispositions[0].cleared is False
    assert "exception_unapproved" in res_unapproved.blocking_reasons

    # Expired exception on MEDIUM/LOW/NEGLIGIBLE must block per policy.
    expired_exc = _make_valid_exception(
        finding_id,
        artifact_digest,
        approved_at="2026-05-01T12:00:00Z",
        expires_at="2026-06-01T12:00:00Z",
        mitigation_deadline="2026-05-25T12:00:00Z",
    )
    res_expired = T01_MOD.evaluate_scan_gate(report, [expired_exc], spec=spec)
    assert res_expired.release_state == "blocked"
    assert res_expired.finding_dispositions[0].disposition == "expired_exception"
    assert res_expired.finding_dispositions[0].cleared is False
    assert "exception_expired" in res_expired.blocking_reasons


def test_orphan_and_cross_finding_exceptions_rejected_fail_closed() -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]
    policy_by_severity = _policy_map(spec)
    evaluated_at = T01_MOD.parse_utc_timestamp(spec["evaluated_at"], "evaluated_at")
    assert evaluated_at is not None

    # Direct cross-finding mismatch in lint_exception
    exc = _make_valid_exception("fnd-other-01", artifact_digest)
    direct = T01_MOD.lint_exception(
        exc,
        severity="HIGH",
        artifact_digest=artifact_digest,
        finding_id="fnd-actual-02",
        policy_by_severity=policy_by_severity,
        evaluated_at=evaluated_at,
    )
    assert direct.valid is False
    assert direct.disposition == "unapproved_exception"
    assert "exception_finding_mismatch" in direct.reasons

    # Orphan exception on clean report (no matching finding) blocks release
    clean_report = _clean_container_report(spec, report_id="rpt-synth-orphan-01", findings=[])
    orphan_decision = T01_MOD.evaluate_scan_gate(clean_report, [exc], spec=spec)
    assert orphan_decision.release_state == "blocked"
    assert "orphan_or_mismatched_exception" in orphan_decision.blocking_reasons
    assert len(orphan_decision.orphan_exception_results) == 1

    # Orphan exception missing finding_id also records exception_finding_mismatch
    missing_fid_exc = _make_valid_exception("", artifact_digest, exception_id="exc-missing-fid")
    missing_decision = T01_MOD.evaluate_scan_gate(
        clean_report, [missing_fid_exc], spec=spec
    )
    assert missing_decision.release_state == "blocked"
    assert "orphan_or_mismatched_exception" in missing_decision.blocking_reasons
    assert "exception_finding_mismatch" in missing_decision.blocking_reasons


def test_disposition_spoofing_and_unverified_finding_fail_closed() -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]

    # Claiming cleared/fixed/not_affected while an exception is attached is rejected.
    for spoof_status in ("cleared", "fixed", "not_affected"):
        report = _clean_container_report(
            spec,
            report_id=f"rpt-synth-spoof-{spoof_status}",
            findings=[_make_finding("fnd-spoof", severity="HIGH", status=spoof_status)],
        )
        exc = _make_valid_exception("fnd-spoof", artifact_digest)
        decision = T01_MOD.evaluate_scan_gate(report, [exc], spec=spec)
        assert decision.release_state == "blocked"
        assert decision.finding_dispositions[0].disposition == "unapproved_exception"
        assert decision.finding_dispositions[0].cleared is False
        assert "exception_cannot_masquerade_as_cleared" in decision.blocking_reasons

    # Unverified finding with LOW severity and status=cleared + valid exception still blocks.
    unverified_report = _clean_container_report(
        spec,
        report_id="rpt-synth-unverified-claim",
        findings=[
            _make_finding("fnd-unverified", severity="LOW", status="cleared", unverified=True)
        ],
    )
    valid_exc = _make_valid_exception("fnd-unverified", artifact_digest)
    unverified_decision = T01_MOD.evaluate_scan_gate(
        unverified_report, [valid_exc], spec=spec
    )
    assert unverified_decision.release_state == "blocked"
    assert unverified_decision.finding_dispositions[0].disposition == "open_blocking_finding"
    assert unverified_decision.finding_dispositions[0].cleared is False
    assert "unverified_finding_claim" in unverified_decision.blocking_reasons


def test_unknown_and_unrecognized_severity_and_invalid_evaluated_at_fail_closed() -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]

    for bad_sev in ("UNKNOWN", "URGENT", ""):
        report = _clean_container_report(
            spec,
            report_id=f"rpt-synth-sev-{bad_sev or 'empty'}",
            findings=[_make_finding("fnd-bad-sev", severity=bad_sev, status="open")],
        )
        no_exc = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
        assert no_exc.release_state == "blocked"
        assert no_exc.finding_dispositions[0].disposition == "open_blocking_finding"
        assert no_exc.finding_dispositions[0].cleared is False
        assert "unknown_severity_blocked" in no_exc.blocking_reasons

        with_exc = T01_MOD.evaluate_scan_gate(
            report, [_make_valid_exception("fnd-bad-sev", artifact_digest)], spec=spec
        )
        assert with_exc.release_state == "blocked"
        assert with_exc.finding_dispositions[0].disposition == "unapproved_exception"
        assert with_exc.finding_dispositions[0].cleared is False
        assert "exception_not_allowed_for_severity" in with_exc.blocking_reasons

    # Invalid/naive/non-UTC evaluated_at raises ValueError rather than silently passing.
    clean = _clean_container_report(spec, findings=[])
    for bad_eval_at in ("2026-06-15T12:00:00", "2026-06-15T12:00:00+02:00", "invalid"):
        with pytest.raises(ValueError, match="invalid evaluated_at timestamp"):
            T01_MOD.evaluate_scan_gate(clean, [], spec=spec, evaluated_at=bad_eval_at)


# --- 5. Three-collection isolation, secrets guard, and passive/compute sep ---


def test_forbidden_user_data_and_secret_fields_rejected_in_exceptions() -> None:
    spec = _load_spec()
    artifact_digest = spec["scan_cases"][1]["report"]["artifact_digest"]
    report = _clean_container_report(
        spec,
        report_id="rpt-synth-exc-forbidden",
        findings=[_make_finding("fnd-exc-forbidden", severity="HIGH", status="open")],
    )

    for forbidden_key in spec["forbidden_user_data_and_secret_keys"]:
        exc = _make_valid_exception("fnd-exc-forbidden", artifact_digest)
        exc["metadata"] = {forbidden_key: "synthetic-placeholder"}
        decision = T01_MOD.evaluate_scan_gate(report, [exc], spec=spec)
        assert decision.release_state == "blocked", forbidden_key
        assert "forbidden_field_in_exception" in decision.blocking_reasons, forbidden_key

    # Inline secret pattern inside mitigation_plan also fails closed.
    synthetic_secret_sample = "AKIA" + ("0" * 16)
    inline_secret_exc = _make_valid_exception(
        "fnd-exc-forbidden",
        artifact_digest,
        mitigation_plan=f"Rotate {synthetic_secret_sample} before release",
    )
    inline_decision = T01_MOD.evaluate_scan_gate(report, [inline_secret_exc], spec=spec)
    assert inline_decision.release_state == "blocked"
    assert "forbidden_field_in_exception" in inline_decision.blocking_reasons


def test_passive_discovery_vs_compute_opt_in_boundary_and_no_receipt_mutation() -> None:
    spec = _load_spec()
    receipt_before = E20_WP15_RECEIPT_PATH.read_bytes()

    artifacts = {a["artifact_id"]: a for a in spec["authorized_artifacts"]}
    assert (
        artifacts["uad-passive-collector-linux-amd64"]["collection_boundary"]
        == "release_integrity_passive_collector"
    )
    assert (
        artifacts["uad-compute-optin-worker-container"]["collection_boundary"]
        == "release_integrity_compute_opt_in"
    )

    # Gate pass on compute container stays strictly release-integrity; receipt stays unapproved.
    compute_report = _clean_container_report(
        spec,
        report_id="rpt-synth-compute-optin",
        findings=[_make_finding("fnd-compute-high", severity="HIGH", status="open")],
    )
    compute_report["artifact_id"] = "uad-compute-optin-worker-container"
    compute_report["artifact_digest"] = artifacts["uad-compute-optin-worker-container"][
        "artifact_digest"
    ]
    compute_exc = _make_valid_exception(
        "fnd-compute-high", compute_report["artifact_digest"]
    )
    decision = T01_MOD.evaluate_scan_gate(compute_report, [compute_exc], spec=spec)
    assert decision.release_state == "allowed_with_exceptions"
    assert decision.finding_dispositions[0].disposition == "accepted_exception"
    assert decision.finding_dispositions[0].cleared is False

    # Receipt bytes unchanged; operational_approval_granted remains False.
    assert E20_WP15_RECEIPT_PATH.read_bytes() == receipt_before
    receipt = json.loads(receipt_before.decode("utf-8"))
    assert receipt["operational_approval_granted"] is False
    assert receipt["passive_discovery_only"] is True


# --- 6. Scoped verification report & explicit unexercised capabilities -------


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay ST02 checks in-memory and emit a deterministic verification summary."""
    pinned_paths = {
        "vulnerability_scanning_doc": DOC_PATH,
        "vulnerability_scanning_fixture": FIXTURE_PATH,
        "parent_t01_module": PARENT_MODULE_PATH,
        "parent_t01_tests": PARENT_TEST_PATH,
        "sibling_st01_tests": SIBLING_ST01_PATH,
        "e20_wp15_receipt": E20_WP15_RECEIPT_PATH,
    }
    pre_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}

    spec = _load_spec()
    policy_by_severity = _policy_map(spec)
    evaluated_at = T01_MOD.parse_utc_timestamp(spec["evaluated_at"], "evaluated_at")
    assert evaluated_at is not None

    scan_case_results: list[dict[str, Any]] = []
    for case in spec["scan_cases"]:
        decision = T01_MOD.evaluate_scan_gate(
            copy.deepcopy(case["report"]),
            copy.deepcopy(case["exceptions"]),
            spec=spec,
            store=T01_MOD.InMemoryScanEvidenceStore(),
        )
        expected = case["expected"]
        dispositions = {d.finding_id: d.disposition for d in decision.finding_dispositions}
        passed = (
            decision.report_valid is expected["report_valid"]
            and decision.coverage_status == expected["coverage_status"]
            and decision.release_state == expected["release_state"]
            and all(r in decision.blocking_reasons for r in expected["blocking_reasons"])
            and dispositions == expected["dispositions"]
        )
        scan_case_results.append({"case_id": case["case_id"], "passed": passed})

    lint_case_results: list[dict[str, Any]] = []
    for lint_case in spec["fabricated_exception_lint_cases"]:
        res = T01_MOD.lint_exception(
            copy.deepcopy(lint_case["exception"]),
            severity=lint_case["severity"],
            artifact_digest=lint_case["artifact_digest"],
            finding_id=lint_case["finding_id"],
            policy_by_severity=policy_by_severity,
            evaluated_at=evaluated_at,
        )
        passed = (
            res.valid is lint_case["expected_valid"]
            and res.disposition == lint_case["expected_disposition"]
            and all(r in res.reasons for r in lint_case["expected_reasons"])
        )
        lint_case_results.append({"case_id": lint_case["case_id"], "passed": passed})

    post_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_passed": all(r["passed"] for r in scan_case_results)
        and all(r["passed"] for r in lint_case_results),
        "exercised": {
            "scan_cases": len(scan_case_results),
            "fabricated_exception_lint_cases": len(lint_case_results),
            "severity_policy_tiers": len(spec["severity_policy"]),
            "disposition_rules": len(spec["disposition_rules"]),
            "forbidden_user_data_and_secret_keys": len(
                spec["forbidden_user_data_and_secret_keys"]
            ),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "scan_cases": 8,
        "fabricated_exception_lint_cases": 7,
        "severity_policy_tiers": 6,
        "disposition_rules": 6,
        "forbidden_user_data_and_secret_keys": 14,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
