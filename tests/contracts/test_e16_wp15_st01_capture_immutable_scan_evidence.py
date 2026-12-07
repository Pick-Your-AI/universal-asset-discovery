"""Offline stdlib-only contract tests for UAD-E16-WP15-T01-ST01 (#1243).

Exercises every synthetic immutable scan-evidence scenario, static scanner
configuration profile, append-only replay/conflict case, and negative control
in ``tests/fixtures/security/vulnerability-scanning.json`` and
``docs/security/vulnerability-scanning.md`` against the parent T01 module
(``docs/security/e16_wp15_artifact_vulnerability_scan_and_triage_gates.py``).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp15_artifact_vulnerability_scan_and_triage_gates.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp15_artifact_vulnerability_scan_and_triage_gates.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "vulnerability-scanning.json"
DOC_PATH = ROOT / "docs" / "security" / "vulnerability-scanning.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_module("uad_e16_wp15_t01_scan_gates", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp15_t01_scan_gate_tests", PARENT_TEST_PATH)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_spec() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _base_report(spec: dict[str, Any], template_name: str) -> dict[str, Any]:
    if template_name == "build_artifact_clean":
        report = copy.deepcopy(spec["scan_cases"][0]["report"])
        report["findings"] = []
        return report
    if template_name == "container_image_clean":
        report = copy.deepcopy(spec["scan_cases"][1]["report"])
        report["findings"] = []
        return report
    raise AssertionError(f"Unknown base_template: {template_name!r}")


def _materialize_st01_report(spec: dict[str, Any], scenario: dict[str, Any]) -> dict[str, Any]:
    report = _base_report(spec, scenario["base_template"])
    for key, value in scenario.get("overrides", {}).items():
        report[key] = copy.deepcopy(value)
    return report


def _parse_st01_matrix_from_doc(markdown: str) -> list[dict[str, str]]:
    pattern = re.compile(
        r"<!--\s*BEGIN\s+st01-immutable-evidence-matrix\s*-->(.*?)<!--\s*END\s+st01-immutable-evidence-matrix\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, "missing st01-immutable-evidence-matrix marker block"
    rows: list[list[str]] = []
    for raw_line in match.group(1).strip().splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2
    parsed: list[dict[str, str]] = []
    for cells in rows[1:]:
        parsed.append(
            {
                "case_id": cells[0],
                "kind": cells[1],
                "report_valid": cells[2],
                "release_state": cells[3],
                "blocking_reason": cells[4],
            }
        )
    return parsed


# --------------------------------------------------- layout, hygiene & doc-sync


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    spec = _load_spec()
    assert "UAD-E16-WP15-T01-ST01" in spec["issue_refs"]
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["no_exploit_reproduction"] is True

    st01 = spec["st01_immutable_evidence_cases"]
    assert st01["issue"] == 1243
    assert st01["parent_issue"] == 1217
    assert st01["work_item"] == "UAD-E16-WP15-T01-ST01"
    assert st01["synthetic_only"] is True

    # Parent T01 invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_secrets_and_pii()
    T01_TESTS.test_doc_sync_pinned_scanners_severity_policy_and_dispositions()
    T01_TESTS.test_architectural_boundaries_and_passive_vs_compute_separation()


def test_doc_sync_st01_immutable_evidence_matrix_and_pinned_scanners() -> None:
    spec = _load_spec()
    doc = _load_doc()

    assert "UAD-E16-WP15-T01-ST01" in doc
    assert "#1243" in doc
    assert "test_e16_wp15_st01_capture_immutable_scan_evidence.py" in doc

    # Static config profiles in ST01 fixture align exactly with §3 pinned-scanners table.
    doc_scanners = {s["scanner_id"]: s for s in T01_MOD.parse_pinned_scanners_from_doc(doc)}
    profiles = spec["st01_immutable_evidence_cases"]["static_config_profiles"]
    assert len(profiles) == len(doc_scanners)
    for profile in profiles:
        sid = profile["scanner_id"]
        assert sid in doc_scanners
        pinned = doc_scanners[sid]
        assert pinned["pinned"] is True
        assert profile["scanner_version"] == pinned["scanner_version"]
        assert profile["rules_revision"] == pinned["rules_revision"]
        assert profile["rules_db_digest"] == pinned["rules_db_digest"]
        assert profile["static_config_digest"] == pinned["static_config_digest"]
        assert profile["offline_mode"] is True
        assert profile["fail_on_unknown_coverage"] is True
        assert profile["emit_canonical_provenance"] is True

    # ST01 scenario matrix in §6 matches fixture scenarios 1:1.
    doc_rows = _parse_st01_matrix_from_doc(doc)
    scenarios = spec["st01_immutable_evidence_cases"]["scenarios"]
    assert len(doc_rows) == len(scenarios)
    for doc_row, scenario in zip(doc_rows, scenarios, strict=True):
        expected = scenario["expected"]
        expected_reason = expected["blocking_reasons"][0] if expected["blocking_reasons"] else "none"
        assert doc_row == {
            "case_id": scenario["case_id"],
            "kind": scenario["kind"],
            "report_valid": str(expected["report_valid"]).lower(),
            "release_state": expected["release_state"],
            "blocking_reason": expected_reason,
        }


# --------------------------------------------------- ST01 fixture replay


_SPEC_SNAPSHOT = _load_spec()
_SCAN_CASES = _SPEC_SNAPSHOT["scan_cases"]
_ST01_SCENARIOS = _SPEC_SNAPSHOT["st01_immutable_evidence_cases"]["scenarios"]
_ST01_CONFLICTS = _SPEC_SNAPSHOT["st01_immutable_evidence_cases"]["replay_conflict_cases"]


@pytest.mark.parametrize("case", _SCAN_CASES, ids=[c["case_id"] for c in _SCAN_CASES])
def test_parent_t01_scan_cases_including_st01_requirements(case: dict[str, Any]) -> None:
    spec = _load_spec()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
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


@pytest.mark.parametrize("scenario", _ST01_SCENARIOS, ids=[s["case_id"] for s in _ST01_SCENARIOS])
def test_st01_immutable_scan_evidence_scenarios(scenario: dict[str, Any]) -> None:
    spec = _load_spec()
    report = _materialize_st01_report(spec, scenario)
    store = T01_MOD.InMemoryScanEvidenceStore()
    expected = scenario["expected"]

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec, store=store)

    assert decision.report_valid is expected["report_valid"], scenario["case_id"]
    assert decision.release_state == expected["release_state"], scenario["case_id"]

    if scenario["kind"] == "positive":
        assert decision.blocking_reasons == ()
        assert decision.coverage_status == "complete"
        assert store.count() == 1
        assert store.get(report["report_id"]) == report
        # Idempotent replay deduplicates without mutating stored evidence.
        replay_status = store.record(copy.deepcopy(report))
        assert replay_status == expected["store_replay"]
        replay_decision = T01_MOD.evaluate_scan_gate(
            copy.deepcopy(report), [], spec=spec, store=store
        )
        assert replay_decision.report_valid is True
        assert replay_decision.release_state == "allowed"
        assert store.count() == 1
    else:
        for reason in expected["blocking_reasons"]:
            assert reason in decision.blocking_reasons, (
                scenario["case_id"],
                decision.blocking_reasons,
            )
        # Invalid reports must never be recorded into the immutable evidence store.
        assert store.count() == 0


@pytest.mark.parametrize("conflict", _ST01_CONFLICTS, ids=[c["case_id"] for c in _ST01_CONFLICTS])
def test_st01_append_only_store_rejects_conflicting_evidence(conflict: dict[str, Any]) -> None:
    spec = _load_spec()
    store = T01_MOD.InMemoryScanEvidenceStore()
    initial_report = copy.deepcopy(
        spec["scan_cases"][0]["report"]
        if conflict["base_template"] == "build_artifact_clean"
        else spec["scan_cases"][1]["report"]
    )
    initial_report["report_id"] = conflict["initial_report_id"]
    if conflict["base_template"] != "build_artifact_clean":
        initial_report["findings"] = []

    first = T01_MOD.evaluate_scan_gate(initial_report, [], spec=spec, store=store)
    assert first.report_valid is True
    assert first.release_state == "allowed"
    assert store.count() == 1

    tampered = copy.deepcopy(initial_report)
    for key, value in conflict["tamper_overrides"].items():
        tampered[key] = copy.deepcopy(value)

    blocked = T01_MOD.evaluate_scan_gate(tampered, [], spec=spec, store=store)
    assert blocked.report_valid is False
    assert blocked.release_state == "blocked"
    assert conflict["expected_conflict_reason"] in blocked.blocking_reasons

    with pytest.raises(T01_MOD.ScanEvidenceConflictError) as exc_info:
        store.record(tampered)
    assert exc_info.value.code == conflict["expected_conflict_reason"]
    assert store.get(conflict["initial_report_id"]) == initial_report


# --------------------------------------------------- determinism & fail-closed guards


def test_canonical_report_digest_is_deterministic_and_sensitive_to_binding_fields() -> None:
    spec = _load_spec()
    base = _base_report(spec, "build_artifact_clean")
    base_digest = T01_MOD.canonical_report_digest(base)
    assert T01_MOD.is_valid_sha256_digest(base_digest)

    # Re-ordered keys and changed provenance.report_digest produce the same canonical digest.
    reordered = {k: base[k] for k in reversed(list(base.keys()))}
    reordered["provenance"] = dict(base["provenance"])
    reordered["provenance"]["report_digest"] = (
        "sha256:9999999999999999999999999999999999999999999999999999999999999999"
    )
    assert T01_MOD.canonical_report_digest(reordered) == base_digest

    # Changing any artifact or static-config binding field changes the canonical digest.
    for field, mutated in (
        ("artifact_digest", "sha256:000000000000000000000000000000000000000000000000000000000000f00d"),
        ("scanner_version", "1.8.5-pinned"),
        ("rules_revision", "rules-2026.06.02-art01"),
        ("rules_db_digest", "sha256:a222222222222222222222222222222222222222222222222222222222222222"),
        ("static_config_digest", "sha256:c222222222222222222222222222222222222222222222222222222222222222"),
    ):
        altered = copy.deepcopy(base)
        altered[field] = mutated
        assert T01_MOD.canonical_report_digest(altered) != base_digest, field


@pytest.mark.parametrize("missing_field", T01_MOD.REQUIRED_REPORT_FIELDS)
def test_missing_required_report_field_fails_closed(missing_field: str) -> None:
    spec = _load_spec()
    report = _base_report(spec, "build_artifact_clean")
    del report[missing_field]
    decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
    assert decision.report_valid is False
    assert decision.release_state == "blocked"
    assert "invalid_scan_report" in decision.blocking_reasons


def test_forbidden_user_data_and_secret_keys_rejected_in_scan_reports() -> None:
    spec = _load_spec()
    for forbidden_key in spec["forbidden_user_data_and_secret_keys"]:
        report = _base_report(spec, "build_artifact_clean")
        report["findings"] = [
            {
                "finding_id": "fnd-synth-forbidden-check",
                "advisory_id": "SYNTH-VULN-2026-9999",
                "severity": "LOW",
                "status": "cleared",
                "unverified": False,
                forbidden_key: "synthetic-placeholder-value",
            }
        ]
        decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
        assert decision.report_valid is False, forbidden_key
        assert decision.release_state == "blocked", forbidden_key
        assert "forbidden_field_in_scan_report" in decision.blocking_reasons, forbidden_key


def test_unverified_artifact_provenance_fails_closed() -> None:
    spec = copy.deepcopy(_load_spec())
    # Mutate local copy of spec so the authorized artifact lacks verified SBOM/signature provenance.
    spec["authorized_artifacts"][0]["provenance"]["signature_verified"] = False
    report = _base_report(spec, "build_artifact_clean")
    decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
    assert decision.report_valid is False
    assert decision.release_state == "blocked"
    assert "unverified_provenance" in decision.blocking_reasons


def test_unsupported_schema_version_fails_closed() -> None:
    spec = _load_spec()
    report = _base_report(spec, "build_artifact_clean")
    report["schema_version"] = "2.0.0-synthetic-unsupported"
    decision = T01_MOD.evaluate_scan_gate(report, [], spec=spec)
    assert decision.report_valid is False
    assert decision.release_state == "blocked"
    assert "unsupported_schema_version" in decision.blocking_reasons
