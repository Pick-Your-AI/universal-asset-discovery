"""Contract tests for release observation dashboard (UAD-E20-WP12-T01, #1479).

Covers UAD-E20-WP12-T01, ST01 (#1507), and ST02 (#1508):
- Validates `docs/release/monitoring.md` against
  `tests/fixtures/release/e20-wp12/receipt.json` (doc-sync, disposition states,
  input digests, artifact hashes, metric windows/thresholds/owners/runbooks);
- Independently compares runbook decision rules against every scenario in
  `receipt.json`, including unknown, rejected, `not_run`, and `not_supported`;
- Injects synthetic counter spikes and overdue sources carrying fixture sensitive
  strings and asserts alerts identify the component while never disclosing
  payloads, UUIDs, per-device labels, private inventory, or sensitive strings;
- Verifies fail-closed receipt blocking when a negative control fails, plus
  threshold boundaries, bounded series cardinality, and three-collections /
  passive-discovery architectural invariants.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


def _load_module(name: str, path: Path) -> Any:
    """Load a sibling module with sys.modules registration before exec_module."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


mod = _load_module(
    "e20_wp12_and_verify_release_observation_dashboard_contrac",
    HERE / "e20_wp12_and_verify_release_observation_dashboard_contrac.py",
)

DOC_PATH = ROOT / "docs" / "release" / "monitoring.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp12" / "receipt.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_receipt() -> dict[str, Any]:
    return json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Documentation, doc-sync, and metric governance checks (ST01)
# ---------------------------------------------------------------------------


def test_monitoring_doc_covers_dispositions_and_runbook_anchors() -> None:
    doc = _load_doc()
    for state in mod.VALID_DISPOSITIONS:
        assert f"`{state}`" in doc, f"Missing disposition state {state} in monitoring.md"
    assert "operational_approval_granted: false" in doc
    assert "implicit_approval_allowed: false" in doc

    rows = mod.parse_monitoring_metrics_table(doc)
    assert len(rows) == 5
    categories = {row["signal_category"] for row in rows}
    assert categories == set(mod.SIGNAL_CATEGORIES)

    for row in rows:
        assert row["window"]
        assert row["threshold"]
        assert row["owner"]
        rel_path, anchor = row["linked_runbook"].split("#", 1)
        assert (ROOT / rel_path).is_file()
        assert f"{{#{anchor}}}" in doc


def test_each_metric_has_window_threshold_owner_and_linked_runbook() -> None:
    receipt = _load_receipt()
    metrics = receipt["metrics_contract"]
    assert {m["signal_category"] for m in metrics} == set(mod.SIGNAL_CATEGORIES)
    for metric in metrics:
        problems = mod.validate_metric_definition(metric, root=ROOT)
        assert problems == [], f"{metric.get('metric_id')}: {problems}"
        for label in metric["allowed_labels"]:
            assert label not in mod.FORBIDDEN_LABEL_KEYS


# ---------------------------------------------------------------------------
# 2. Independent receipt comparison & fail-closed receipt gates (ST01 / ST02)
# ---------------------------------------------------------------------------


def test_receipt_passes_independent_verification_without_operational_approval() -> None:
    receipt = _load_receipt()
    result = mod.evaluate_monitoring_receipt(receipt, root=ROOT)
    assert result["status"] == "verified", result["violations"]
    assert result["overall_decision"] == "synthetic_monitoring_evidence_recorded_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert result["violations"] == []


def test_each_receipt_check_independently_matches_evaluator() -> None:
    receipt = _load_receipt()
    checks = receipt["checks"]
    dispositions_seen = {c["actual_disposition"] for c in checks}
    assert set(mod.VALID_DISPOSITIONS) <= dispositions_seen

    for check in checks:
        assert check["expected_disposition"] == check["actual_disposition"]
        assert check["operational_approval_granted"] is False
        scenario = check.get("input_scenario")
        if scenario is not None:
            outcome = mod.evaluate_dashboard_telemetry(scenario, root=ROOT)
            assert outcome["decision"] == check["expected_decision"] == check["observed_decision"]
            assert outcome["disposition_class"] == check["actual_disposition"]
            assert outcome["payloads_emitted"] == 0
            assert outcome["operational_approval_granted"] is False


def test_failed_negative_control_blocks_entire_receipt() -> None:
    receipt = _load_receipt()
    for check in receipt["checks"]:
        if check["kind"] == "negative_control":
            check["actual_disposition"] = "observed_pass"
            break
    result = mod.evaluate_monitoring_receipt(receipt, root=ROOT)
    assert result["status"] == "rejected"
    assert result["operational_approval_granted"] is False
    assert any("negative_control_failed" in v for v in result["violations"])


@pytest.mark.parametrize("bad_disp", ["unknown", "maybe_pass", "", "skipped"])
def test_unknown_or_rejected_disposition_fails_receipt(bad_disp: str) -> None:
    receipt = _load_receipt()
    bad_check = copy.deepcopy(receipt["checks"][0])
    bad_check["id"] = "neg-injected-unknown-disposition"
    bad_check["expected_disposition"] = bad_disp
    bad_check["actual_disposition"] = bad_disp
    receipt["checks"].append(bad_check)

    result = mod.evaluate_monitoring_receipt(receipt, root=ROOT)
    assert result["status"] == "rejected"
    assert any("unknown_expected_disposition" in v for v in result["violations"])


def test_receipt_rejects_operational_approval_or_digest_tampering() -> None:
    tampered_approval = _load_receipt()
    tampered_approval["operational_approval_granted"] = True
    res_app = mod.evaluate_monitoring_receipt(tampered_approval, root=ROOT)
    assert res_app["status"] == "rejected"
    assert "operational_approval_not_permitted" in res_app["violations"]

    tampered_digest = _load_receipt()
    tampered_digest["artifact_hashes"]["docs/release/monitoring.md"] = "sha256:" + "0" * 64
    res_dig = mod.evaluate_monitoring_receipt(tampered_digest, root=ROOT)
    assert res_dig["status"] == "rejected"
    assert any("digest_mismatch" in v for v in res_dig["violations"])

    tampered_input = _load_receipt()
    tampered_input["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "f" * 64
    res_inp = mod.evaluate_monitoring_receipt(tampered_input, root=ROOT)
    assert res_inp["status"] == "rejected"
    assert any("input_digests:digest_mismatch" in v for v in res_inp["violations"])


def test_receipt_rejects_missing_non_covered_cases_and_missing_metric_governance() -> None:
    missing_non_cov = _load_receipt()
    missing_non_cov["non_covered_cases"] = []
    res_nc = mod.evaluate_monitoring_receipt(missing_non_cov, root=ROOT)
    assert res_nc["status"] == "rejected"
    assert "missing_non_covered_cases" in res_nc["violations"]

    bad_metric = _load_receipt()
    bad_metric["metrics_contract"][0]["owner"] = ""
    bad_metric["metrics_contract"][0]["linked_runbook"] = ""
    res_met = mod.evaluate_monitoring_receipt(bad_metric, root=ROOT)
    assert res_met["status"] == "rejected"
    assert any("missing_owner" in v for v in res_met["violations"])
    assert any("missing_linked_runbook" in v for v in res_met["violations"])


# ---------------------------------------------------------------------------
# 3. Synthetic counter spikes & overdue sources with zero sensitive disclosure
# ---------------------------------------------------------------------------


def test_synthetic_counter_spikes_alert_component_without_disclosing_sensitive_strings() -> None:
    sensitive_strings = [
        "15941709-aeca-49bd-bad5-7bda6f21a620",
        "SYNTHETIC-UNIT-SERIAL-EXAMPLE-99",
        "synthetic-operator@example.invalid",
        "192.0.2.42",
        "synthetic-host-01.example.invalid",
        "synthetic-placeholder-secret-value",
        "Example Private Inventory Software Item",
    ]
    scenario = {
        "environment": "local_lab_synthetic",
        "input_digests_verified": True,
        "injected_sensitive_strings": sensitive_strings,
        "samples": [
            {
                "signal_category": "ingestion_lag",
                "observed_value": 42.7,
                "labels": {"stage": "normalize", "source_namespace": "boinc"},
            },
            {
                "signal_category": "error_rate",
                "observed_value": 0.18,
                "labels": {"stage": "validate_seal", "error_class": "schema_violation"},
            },
            {
                "signal_category": "consent_failures",
                "observed_value": 3,
                "labels": {"source_namespace": "fah", "error_class": "consent_revoked"},
            },
            {
                "signal_category": "schema_compatibility",
                "observed_value": 1,
                "labels": {"compatibility_state": "incompatible_contract"},
            },
        ],
    }

    outcome = mod.evaluate_dashboard_telemetry(scenario, root=ROOT)
    assert outcome["decision"] == "alert_fired_redacted"
    assert outcome["disposition_class"] == "observed_pass"
    assert outcome["operational_approval_granted"] is False
    assert outcome["payloads_emitted"] == 0

    alerts = outcome["alerts"]
    assert len(alerts) == 4
    assert [a["component"] for a in alerts] == [
        "ingest",
        "ingest",
        "consent_gate",
        "schema_registry",
    ]
    for alert in alerts:
        assert alert["window_seconds"] > 0
        assert alert["threshold"] >= 0
        assert alert["owner"]
        assert alert["linked_runbook"].startswith("docs/release/monitoring.md#")
        for key in alert["labels"]:
            assert key not in mod.FORBIDDEN_LABEL_KEYS

    serialized = json.dumps(outcome, sort_keys=True)
    for sentinel in sensitive_strings:
        assert sentinel not in serialized, f"Sensitive string leaked in output: {sentinel}"
    assert mod.scan_for_sensitive_disclosure(alerts, forbidden_strings=sensitive_strings) == []


@pytest.mark.parametrize("namespace", ["boinc", "fah", "osquery", "fleet"])
def test_overdue_source_fires_collector_alert_without_disclosing_sensitive_strings(
    namespace: str,
) -> None:
    sensitive_strings = [
        "b418a908-a91a-4e19-aea9-6313375a8a53",
        f"SYNTHETIC-{namespace.upper()}-HOST-EXAMPLE",
        "raw_value=synthetic-payload-example",
    ]
    scenario = {
        "environment": "staging_disposable",
        "input_digests_verified": True,
        "injected_sensitive_strings": sensitive_strings,
        "samples": [
            {
                "signal_category": "staleness",
                "observed_value": 7200.0,
                "labels": {"source_namespace": namespace},
            }
        ],
    }
    outcome = mod.evaluate_dashboard_telemetry(scenario, root=ROOT)
    assert outcome["decision"] == "alert_fired_redacted"
    assert len(outcome["alerts"]) == 1
    alert = outcome["alerts"][0]
    assert alert["component"] == "collector"
    assert alert["signal_category"] == "staleness"
    assert alert["owner"] == "COLLECTOR_RUNTIME_ENGINEER"
    assert alert["linked_runbook"] == "docs/release/monitoring.md#runbook-source-staleness"
    assert alert["labels"]["source_namespace"] == namespace

    serialized = json.dumps(alert, sort_keys=True)
    for sentinel in sensitive_strings:
        assert sentinel not in serialized
    assert mod.scan_for_sensitive_disclosure(alert, forbidden_strings=sensitive_strings) == []


# ---------------------------------------------------------------------------
# 4. Boundary, negative-control, cardinality, and architectural invariant tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("category", "labels", "at_boundary", "above_boundary", "expected_alert_at_boundary"),
    [
        ("ingestion_lag", {"stage": "project", "source_namespace": "boinc"}, 30.0, 30.001, False),
        ("error_rate", {"stage": "receive", "error_class": "other"}, 0.05, 0.051, False),
        ("staleness", {"source_namespace": "osquery"}, 3600.0, 3600.1, False),
        ("consent_failures", {"source_namespace": "boinc", "error_class": "consent_denied"}, 0, 1, False),
        ("schema_compatibility", {"compatibility_state": "retired_version"}, 0, 1, False),
    ],
)
def test_threshold_boundaries(
    category: str,
    labels: dict[str, str],
    at_boundary: float,
    above_boundary: float,
    expected_alert_at_boundary: bool,
) -> None:
    res_eq = mod.evaluate_dashboard_telemetry(
        {
            "environment": "local_lab_synthetic",
            "input_digests_verified": True,
            "samples": [{"signal_category": category, "observed_value": at_boundary, "labels": labels}],
        },
        root=ROOT,
    )
    assert bool(res_eq["alerts"]) is expected_alert_at_boundary

    res_over = mod.evaluate_dashboard_telemetry(
        {
            "environment": "local_lab_synthetic",
            "input_digests_verified": True,
            "samples": [{"signal_category": category, "observed_value": above_boundary, "labels": labels}],
        },
        root=ROOT,
    )
    assert res_over["decision"] == "alert_fired_redacted"
    assert len(res_over["alerts"]) == 1


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "unit_serial",
        "hostname",
        "source_record_id",
        "raw_value",
        "private_inventory",
    ],
)
def test_forbidden_per_device_and_inventory_labels_fail_closed(forbidden_key: str) -> None:
    outcome = mod.evaluate_dashboard_telemetry(
        {
            "environment": "local_lab_synthetic",
            "input_digests_verified": True,
            "samples": [
                {
                    "signal_category": "error_rate",
                    "observed_value": 0.25,
                    "labels": {forbidden_key: "synthetic-example-value"},
                }
            ],
        },
        root=ROOT,
    )
    assert outcome["decision"] == "block_forbidden_label"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["alerts"] == []
    assert outcome["payloads_emitted"] == 0


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"component": "ingest", "note": "device 15941709-aeca-49bd-bad5-7bda6f21a620 failed"},
        {"component": "ingest", "note": "user synthetic-user@example.invalid"},
        {"component": "ingest", "note": "host 192.0.2.15"},
        {"component": "ingest", "raw_value": {"cpu": "Example CPU"}},
        {"component": "consent_gate", "note": "token=synthetic-placeholder-value"},
    ],
)
def test_sensitive_disclosure_in_candidate_alert_is_blocked(bad_payload: dict[str, Any]) -> None:
    outcome = mod.evaluate_dashboard_telemetry(
        {
            "environment": "local_lab_synthetic",
            "input_digests_verified": True,
            "candidate_alert_payload": bad_payload,
            "samples": [],
        },
        root=ROOT,
    )
    assert outcome["decision"] == "block_sensitive_disclosure"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["alerts"] == []
    assert outcome["payloads_emitted"] == 0


def test_unknown_signal_and_production_scope_fail_closed() -> None:
    unknown_sig = mod.evaluate_dashboard_telemetry(
        {
            "environment": "local_lab_synthetic",
            "input_digests_verified": True,
            "samples": [{"signal_category": "unknown_metric", "observed_value": 1.0}],
        },
        root=ROOT,
    )
    assert unknown_sig["decision"] == "block_unknown_contract"
    assert unknown_sig["disposition_class"] == "expected_fail_blocked"

    prod_scope = mod.evaluate_dashboard_telemetry(
        {
            "environment": "production",
            "input_digests_verified": True,
            "samples": [],
        },
        root=ROOT,
    )
    assert prod_scope["decision"] == "block_out_of_scope"
    assert prod_scope["disposition_class"] == "not_supported"


def test_bounded_series_registry_enforces_max_series_cap() -> None:
    registry = mod.BoundedSeriesRegistry(max_series=3)
    stages = ("receive", "validate_seal", "persist_raw", "queue_publish")
    results = [
        registry.record(
            "uad_release_ingest_error_rate",
            {"component": "ingest", "stage": st, "error_class": "other", "window_interval": "300s"},
            0.01,
        )
        for st in stages
    ]
    assert results == [True, True, True, False]
    assert len(registry.series) == 3
    assert registry.series_overflow == 1


def test_three_collections_and_dual_source_lineage_invariants() -> None:
    receipt = _load_receipt()
    inv = receipt["architectural_invariants"]
    assert inv["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert inv["unit_records_isolated_in_user_data"] is True
    assert inv["source_payload_lineage_preserved"] is True
    assert inv["unverified_fields_explicit"] is True
    assert inv["passive_discovery_separate_from_compute_opt_in"] is True

    schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    observations = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
    assert len(observations) == 2
    for obs in observations:
        assert set(schema["required"]) <= obs.keys()
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"
