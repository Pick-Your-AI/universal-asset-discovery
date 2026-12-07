"""Offline ST01 contract tests for release observation dashboard (UAD-E20-WP12-T01-ST01, #1507).

Independently compares `docs/release/monitoring.md` against
`tests/fixtures/release/e20-wp12/receipt.json` and exercises every positive,
negative-control, unknown/rejected, `not_run`, and `not_supported` fixture case
against the parent T01 evaluator:
  `tests/contracts/e20_wp12_and_verify_release_observation_dashboard_contrac.py`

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
DOC_PATH = ROOT / "docs" / "release" / "monitoring.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp12" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp12_and_verify_release_observation_dashboard_contrac.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp12_and_verify_release_observation_dashboard_contrac.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"


def _load_parent_module() -> Any:
    """Load parent T01 evaluator with sys.modules registration before exec_module."""
    module_name = "e20_wp12_and_verify_release_observation_dashboard_contrac"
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


def _extract_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading}"
    return match.group(1)


def _parse_table(section_text: str, header_prefix: str) -> list[list[str]]:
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
    assert rows, f"Table starting with {header_prefix!r} has no rows"
    return rows


def _strip_ticks(cell: str) -> str:
    return cell.strip().strip("`")


def _format_expected_threshold(metric: dict[str, Any]) -> str:
    unit_suffix = "s" if metric.get("unit") == "seconds" else ""
    return f"{metric['comparator']} {metric['threshold']}{unit_suffix}"


def compare_runbook_with_receipt(
    runbook_text: str,
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
) -> list[str]:
    """Independently compare docs/release/monitoring.md against receipt.json."""
    mismatches: list[str] = []

    # 1. Decision & no-approval invariants in Section 2 and header callout.
    expected_decision = str(receipt.get("overall_decision", ""))
    if not expected_decision or f"`{expected_decision}`" not in runbook_text:
        mismatches.append("overall_decision_missing_in_doc")

    if receipt.get("operational_approval_granted") is not False:
        mismatches.append("operational_approval_must_be_false")
    if "operational_approval_granted: false" not in runbook_text:
        mismatches.append("missing_doc_operational_approval_false")

    if receipt.get("implicit_approval_allowed") is not False:
        mismatches.append("implicit_approval_must_be_false")
    if "implicit_approval_allowed: false" not in runbook_text:
        mismatches.append("missing_doc_implicit_approval_false")

    owner = str(receipt.get("owner", ""))
    if not owner or f"`{owner}`" not in runbook_text:
        mismatches.append("owner_mismatch_in_doc")

    # 2. Section 2: disposition states & non-inference rule.
    sec2 = _extract_section(runbook_text, "## 2. Evidence Format and Disposition States")
    disp_rows = _parse_table(sec2, "| Disposition | Meaning | Receipt & Gate Effect |")
    doc_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    if doc_dispositions != set(ev.VALID_DISPOSITIONS):
        mismatches.append("disposition_states_table_mismatch")
    if "An `observed_pass` is never inferred from silence, `not_run`, or `not_supported`" not in sec2:
        mismatches.append("missing_non_inference_rule")

    # 3. Section 3: metrics governance table & Section 5 runbook anchors.
    sec3 = _extract_section(
        runbook_text, "## 3. Release Observation Dashboard Metrics Contract"
    )
    metric_rows = _parse_table(
        sec3,
        "| Metric ID | Signal Category | Component | Window | Threshold | Owner | Linked Runbook | Allowed Labels |",
    )
    doc_metrics = {
        _strip_ticks(row[0]): {
            "signal_category": _strip_ticks(row[1]),
            "component": _strip_ticks(row[2]),
            "window": _strip_ticks(row[3]),
            "threshold": _strip_ticks(row[4]),
            "owner": _strip_ticks(row[5]),
            "linked_runbook": _strip_ticks(row[6]),
            "allowed_labels": [
                lbl.strip() for lbl in _strip_ticks(row[7]).split(",") if lbl.strip()
            ],
        }
        for row in metric_rows
    }

    receipt_metrics = {
        m["metric_id"]: m for m in (receipt.get("metrics_contract") or [])
    }
    if set(doc_metrics) != set(receipt_metrics):
        mismatches.append("metrics_contract_id_set_mismatch")
    else:
        for metric_id, spec in receipt_metrics.items():
            d_spec = doc_metrics[metric_id]
            if d_spec["signal_category"] != spec.get("signal_category"):
                mismatches.append(f"metric_category_mismatch:{metric_id}")
            if d_spec["component"] != spec.get("component"):
                mismatches.append(f"metric_component_mismatch:{metric_id}")
            if d_spec["window"] != spec.get("window"):
                mismatches.append(f"metric_window_mismatch:{metric_id}")
            if d_spec["threshold"] != _format_expected_threshold(spec):
                mismatches.append(f"metric_threshold_mismatch:{metric_id}")
            if d_spec["owner"] != spec.get("owner"):
                mismatches.append(f"metric_owner_mismatch:{metric_id}")
            if d_spec["linked_runbook"] != spec.get("linked_runbook"):
                mismatches.append(f"metric_runbook_mismatch:{metric_id}")
            if d_spec["allowed_labels"] != list(spec.get("allowed_labels") or []):
                mismatches.append(f"metric_labels_mismatch:{metric_id}")

            runbook_ref = str(spec.get("linked_runbook", ""))
            if "#" not in runbook_ref:
                mismatches.append(f"metric_runbook_missing_anchor:{metric_id}")
            else:
                rel_path, anchor = runbook_ref.split("#", 1)
                if not (root / rel_path).is_file():
                    mismatches.append(f"metric_runbook_missing_file:{metric_id}")
                if f"{{#{anchor}}}" not in runbook_text:
                    mismatches.append(f"metric_runbook_anchor_missing_in_doc:{metric_id}")

    # 4. Section 6: synthetic control outcomes table vs receipt["checks"].
    sec6 = _extract_section(
        runbook_text, "## 6. Synthetic Control Outcomes Recorded in Receipt"
    )
    check_rows = _parse_table(
        sec6,
        "| Control ID | Kind | Expected Disposition | Actual Disposition | Decision |",
    )
    doc_checks = {
        _strip_ticks(row[0]): (
            _strip_ticks(row[1]),
            _strip_ticks(row[2]),
            _strip_ticks(row[3]),
            _strip_ticks(row[4]),
        )
        for row in check_rows
    }
    receipt_checks = {c["id"]: c for c in (receipt.get("checks") or [])}
    if set(doc_checks) != set(receipt_checks):
        mismatches.append("checks_id_set_mismatch")
    else:
        for cid, chk in receipt_checks.items():
            exp_decision = (
                "null" if chk.get("expected_decision") is None else str(chk["expected_decision"])
            )
            expected_tuple = (
                str(chk.get("kind")),
                str(chk.get("expected_disposition")),
                str(chk.get("actual_disposition")),
                exp_decision,
            )
            if doc_checks[cid] != expected_tuple:
                mismatches.append(f"check_row_mismatch:{cid}")

    # 5. Section 7: explicit non-covered cases cover not_run, not_supported, and no sign-off.
    sec7 = _extract_section(runbook_text, "## 7. Explicit Non-Covered Cases")
    non_covered_items = receipt.get("non_covered_cases") or []
    if not non_covered_items:
        mismatches.append("missing_non_covered_cases")
    else:
        joined_nc = " ".join(str(item) for item in non_covered_items)
        for token in ("not_run", "not_supported", "operational_approval_granted"):
            if token not in joined_nc or token not in sec7:
                mismatches.append(f"non_covered_missing_token:{token}")

    # 6. Verify all relative markdown links resolve inside ROOT.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root.resolve())):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 metadata, and evidence format documentation
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_evidence_format() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP12-T01"
    assert "UAD-E20-WP12-T01-ST01" in RECEIPT["subtasks"]
    assert "#1507" in RUNBOOK
    assert "`ST01`" in RUNBOOK
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] in ev.DISPOSABLE_ENVIRONMENTS
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False

    # Verify finite label vocabulary & forbidden label list in doc match parent module.
    sec3 = _extract_section(
        RUNBOOK, "## 3. Release Observation Dashboard Metrics Contract"
    )
    vocab_rows = _parse_table(sec3, "| Label Key | Closed-Set Allowed Values |")
    doc_vocab = {
        _strip_ticks(key): tuple(_strip_ticks(v) for v in val.split(","))
        for key, val in vocab_rows
    }
    assert doc_vocab == ev.ALLOWED_LABEL_VOCABULARY

    for forbidden_key in ev.FORBIDDEN_LABEL_KEYS:
        assert f"`{forbidden_key}`" in sec3, f"Missing forbidden key in doc: {forbidden_key}"

    # Verify deterministic decision matrix rows in Section 4 match evaluator rules.
    sec4 = _extract_section(RUNBOOK, "## 4. Deterministic Evaluation Decision Matrix")
    matrix_rows = _parse_table(
        sec4, "| Priority | Rule | Condition | Decision | Disposition Class |"
    )
    assert len(matrix_rows) == 8
    decisions = {_strip_ticks(row[3]): _strip_ticks(row[4]) for row in matrix_rows}
    assert decisions == {
        "block_out_of_scope": "not_supported",
        "block_invalid_input": "expected_fail_blocked",
        "block_incomplete_metric_contract": "expected_fail_blocked",
        "block_unknown_contract": "expected_fail_blocked",
        "block_forbidden_label": "expected_fail_blocked",
        "block_sensitive_disclosure": "expected_fail_blocked",
        "alert_fired_redacted": "observed_pass",
        "healthy_no_alert": "observed_pass",
    }

    # Verify Section 5 linked component runbooks exist for every metric.
    sec5 = _extract_section(RUNBOOK, "## 5. Linked Component Runbooks")
    for metric in RECEIPT["metrics_contract"]:
        _, anchor = metric["linked_runbook"].split("#", 1)
        assert f"{{#{anchor}}}" in sec5
        assert metric["metric_id"] in sec5
        assert metric["owner"] in sec5


# ---------------------------------------------------------------------------
# 2. Independent runbook vs receipt comparison (including drift detection)
# ---------------------------------------------------------------------------


def test_independent_runbook_comparison_matches_receipt_and_pinned_hashes() -> None:
    mismatches = compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT)
    assert mismatches == [], mismatches

    for digest_group in ("input_digests", "artifact_hashes"):
        for rel_path, expected_sha in RECEIPT[digest_group].items():
            target = ROOT / rel_path
            assert target.is_file(), f"Missing pinned file: {rel_path}"
            assert ev.sha256_of_path(target) == expected_sha, f"Digest drift: {rel_path}"

    for metric in RECEIPT["metrics_contract"]:
        assert (ROOT / "prompts" / "roles" / f"{metric['owner']}.md").is_file()


@pytest.mark.parametrize(
    ("drift_name", "mutator"),
    [
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "approved_for_production"),
        ),
        (
            "operational_approval_drift",
            lambda r: r.__setitem__("operational_approval_granted", True),
        ),
        (
            "implicit_approval_drift",
            lambda r: r.__setitem__("implicit_approval_allowed", True),
        ),
        (
            "metric_window_drift",
            lambda r: r["metrics_contract"][0].__setitem__("window", "60s"),
        ),
        (
            "metric_threshold_drift",
            lambda r: r["metrics_contract"][1].__setitem__("threshold", 0.99),
        ),
        (
            "metric_owner_drift",
            lambda r: r["metrics_contract"][2].__setitem__("owner", "SECURITY_ENGINEER"),
        ),
        (
            "metric_runbook_drift",
            lambda r: r["metrics_contract"][3].__setitem__(
                "linked_runbook", "docs/release/monitoring.md#runbook-missing"
            ),
        ),
        (
            "check_disposition_drift",
            lambda r: r["checks"][9].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "non_covered_cases_removed",
            lambda r: r.__setitem__("non_covered_cases", []),
        ),
    ],
)
def test_independent_comparison_detects_runbook_vs_receipt_drift(
    drift_name: str, mutator: Any
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_runbook_with_receipt(RUNBOOK, drifted, root=ROOT)
    assert mismatches, f"Expected drift detection for {drift_name}"


# ---------------------------------------------------------------------------
# 3. Every fixture case & negative control against parent T01 evaluator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_every_fixture_case_evaluated_offline_against_parent_module(
    check: dict[str, Any],
) -> None:
    assert check["expected_disposition"] in ev.VALID_DISPOSITIONS
    assert check["actual_disposition"] in ev.VALID_DISPOSITIONS
    assert check["expected_disposition"] == check["actual_disposition"]
    assert check["operational_approval_granted"] is False

    kind = check["kind"]
    if kind == "positive":
        assert check["actual_disposition"] == "observed_pass"
    elif kind == "negative_control":
        assert check["actual_disposition"] == "expected_fail_blocked"
    elif kind == "deferred":
        assert check["actual_disposition"] == "not_run"
        assert check["input_scenario"] is None
        assert check["expected_decision"] is None
        assert check["observed_decision"] is None
        assert any(check["id"] in entry for entry in RECEIPT["non_covered_cases"])
    elif kind == "out_of_scope":
        assert check["actual_disposition"] == "not_supported"
        assert any(check["id"] in entry for entry in RECEIPT["non_covered_cases"])
    else:
        pytest.fail(f"Unexpected check kind {kind!r} for {check['id']}")

    scenario = check.get("input_scenario")
    if scenario is not None:
        with (
            unittest.mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("offline only")
            ),
            unittest.mock.patch.object(
                subprocess, "run", side_effect=AssertionError("no subprocesses")
            ),
        ):
            outcome = ev.evaluate_dashboard_telemetry(
                copy.deepcopy(scenario), root=ROOT
            )

        assert outcome["decision"] == check["expected_decision"] == check["observed_decision"]
        assert outcome["disposition_class"] == check["actual_disposition"]
        assert outcome["payloads_emitted"] == 0
        assert outcome["operational_approval_granted"] is False
        assert outcome["implicit_approval_allowed"] is False

        expected_components = check.get("expected_alert_components", [])
        assert [a["component"] for a in outcome["alerts"]] == expected_components
        assert outcome["alerts"] == check["observed_alerts"]

        sentinels = list(scenario.get("injected_sensitive_strings") or [])
        assert (
            ev.scan_for_sensitive_disclosure(
                outcome["alerts"], forbidden_strings=sentinels
            )
            == []
        )
        if kind == "positive":
            serialized_outcome = json.dumps(outcome, sort_keys=True)
            for sentinel in sentinels:
                assert sentinel not in serialized_outcome
        else:
            assert outcome["alerts"] == []


def test_parent_receipt_verifier_passes_offline_and_blocks_approval() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocesses")
        ),
    ):
        result = ev.evaluate_monitoring_receipt(copy.deepcopy(RECEIPT), root=ROOT)

    assert result["status"] == "verified", result["violations"]
    assert result["overall_decision"] == "synthetic_monitoring_evidence_recorded_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert result["violations"] == []


@pytest.mark.parametrize(
    ("expected_violation_prefix", "mutator"),
    [
        ("invalid_owner", lambda r: r.__setitem__("owner", "UNKNOWN_ROLE")),
        ("missing_version", lambda r: r.__setitem__("version", "")),
        ("missing_candidate_version", lambda r: r.__setitem__("candidate_version", "  ")),
        ("non_disposable_environment", lambda r: r.__setitem__("environment", "production")),
        ("operational_approval_not_permitted", lambda r: r.__setitem__("operational_approval_granted", True)),
        ("implicit_approval_not_permitted", lambda r: r.__setitem__("implicit_approval_allowed", True)),
        ("invalid_source_commit_sha", lambda r: r["source"].__setitem__("commit_sha", "not-a-40-hex-sha")),
        (
            "input_digests:digest_mismatch",
            lambda r: r["input_digests"].__setitem__("docs/release/versioning.md", "sha256:" + ("0" * 64)),
        ),
        (
            "artifact_hashes:digest_mismatch",
            lambda r: r["artifact_hashes"].__setitem__("docs/release/monitoring.md", "sha256:" + ("a" * 64)),
        ),
        ("missing_metrics_contract", lambda r: r.__setitem__("metrics_contract", [])),
        (
            "missing_signal_category:staleness",
            lambda r: r.__setitem__(
                "metrics_contract",
                [m for m in r["metrics_contract"] if m["signal_category"] != "staleness"],
            ),
        ),
        (
            "doc_sync_threshold:uad_release_ingestion_lag_p95_seconds",
            lambda r: r["metrics_contract"][0].__setitem__("threshold", 999.0),
        ),
        (
            "negative_control_failed",
            lambda r: r["checks"][4].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "unknown_expected_disposition",
            lambda r: r["checks"][0].__setitem__("expected_disposition", "unknown_state"),
        ),
        (
            "disposition_mismatch",
            lambda r: r["checks"][0].__setitem__("actual_disposition", "not_run"),
        ),
        (
            "non_covered_disposition_invalid:not-run-live-prometheus-grafana-scrape",
            lambda r: r["checks"][9].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "non_covered_disposition_invalid:not-supported-production-live-device-telemetry",
            lambda r: r["checks"][10].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "missing_non_covered_cases",
            lambda r: r.__setitem__("non_covered_cases", []),
        ),
        (
            "sensitive_disclosure_in_receipt",
            lambda r: r["checks"][0]["observed_alerts"].append(
                {"component": "ingest", "raw_value": "SYNTHETIC-LEAK-EXAMPLE"}
            ),
        ),
    ],
)
def test_parent_receipt_verifier_rejects_negative_and_unknown_cases(
    expected_violation_prefix: str, mutator: Any
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    result = ev.evaluate_monitoring_receipt(tampered, root=ROOT)
    assert result["status"] == "rejected"
    assert result["overall_decision"] == "receipt_rejected"
    assert result["operational_approval_granted"] is False
    assert any(expected_violation_prefix in v for v in result["violations"]), result["violations"]


@pytest.mark.parametrize(
    ("scenario", "expected_decision", "expected_disposition"),
    [
        (
            {"environment": "production", "input_digests_verified": True, "samples": []},
            "block_out_of_scope",
            "not_supported",
        ),
        (
            {"environment": "local_lab_synthetic", "input_digests_verified": False, "samples": []},
            "block_invalid_input",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "metric_governance_override": {
                    "uad_release_ingest_error_rate": {
                        "metric_id": "uad_release_ingest_error_rate",
                        "signal_category": "error_rate",
                        "component": "ingest",
                        "window_seconds": 0,
                        "comparator": "gt",
                        "threshold": -1,
                        "owner": "",
                        "linked_runbook": "docs/release/nonexistent.md#missing",
                        "allowed_labels": [],
                    }
                },
                "samples": [],
            },
            "block_incomplete_metric_contract",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "requested_disposition": "rejected_unknown_token",
                "samples": [],
            },
            "block_unknown_contract",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "samples": [{"signal_category": "unknown_signal", "observed_value": 1.0}],
            },
            "block_unknown_contract",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "samples": [
                    {
                        "signal_category": "ingestion_lag",
                        "observed_value": 40.0,
                        "labels": {"device_uuid": "15941709-aeca-49bd-bad5-7bda6f21a620"},
                    }
                ],
            },
            "block_forbidden_label",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "samples": [
                    {
                        "signal_category": "staleness",
                        "observed_value": 4000.0,
                        "labels": {"source_namespace": "unbounded_custom_ns"},
                    }
                ],
            },
            "block_forbidden_label",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "candidate_alert_payload": {
                    "component": "consent_gate",
                    "private_inventory": "synthetic-private-inventory-example",
                },
                "samples": [],
            },
            "block_sensitive_disclosure",
            "expected_fail_blocked",
        ),
    ],
)
def test_evaluator_decision_matrix_blocks_all_negative_controls(
    scenario: dict[str, Any],
    expected_decision: str,
    expected_disposition: str,
) -> None:
    outcome = ev.evaluate_dashboard_telemetry(scenario, root=ROOT)
    assert outcome["decision"] == expected_decision
    assert outcome["disposition_class"] == expected_disposition
    assert outcome["alerts"] == []
    assert outcome["payloads_emitted"] == 0
    assert outcome["operational_approval_granted"] is False
    assert outcome["implicit_approval_allowed"] is False


def test_cardinality_cap_and_three_collections_architectural_boundaries() -> None:
    assert ev.MAX_SERIES == 128
    registry = ev.BoundedSeriesRegistry(max_series=2)
    assert registry.record(
        "uad_release_source_staleness_seconds",
        {"component": "collector", "source_namespace": "boinc", "window_interval": "3600s"},
        10.0,
    )
    assert registry.record(
        "uad_release_source_staleness_seconds",
        {"component": "collector", "source_namespace": "fah", "window_interval": "3600s"},
        12.0,
    )
    # 3rd distinct series hits cap and increments series_overflow without crashing.
    assert not registry.record(
        "uad_release_source_staleness_seconds",
        {"component": "collector", "source_namespace": "osquery", "window_interval": "3600s"},
        14.0,
    )
    assert registry.series_overflow == 1

    with pytest.raises(ev.MonitoringContractError):
        registry.record(
            "uad_release_source_staleness_seconds",
            {"component": "collector", "device_id": "synthetic-example", "window_interval": "3600s"},
            1.0,
        )

    invariants = RECEIPT["architectural_invariants"]
    assert invariants["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert invariants["unit_records_isolated_in_user_data"] is True
    assert invariants["source_payload_lineage_preserved"] is True
    assert invariants["unverified_fields_explicit"] is True
    assert invariants["passive_discovery_separate_from_compute_opt_in"] is True
    assert invariants["per_device_labels_forbidden"] is True
    assert invariants["payloads_uuids_private_inventory_never_emitted"] is True

    schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    observations = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
    assert len(observations) == 2
    for obs in observations:
        assert set(schema["required"]) <= obs.keys()
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
