"""Offline contract and evaluator tests for ops/observability/alerts.yaml
(UAD-E17-WP17-T01 #1294, UAD-E17-WP17 #1273, UAD-E17-WP17-T01-ST01 #1317).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only:
- Validates ops/observability/alerts.yaml contract structure, required signals
  (sustained ingestion failures, queue saturation, unsafe export marker, stale
  backup), three-collection isolation, passive discovery policy, and runbook links.
- Exercises offline rules evaluator across synthetic short spikes (no page),
  sustained outages (single owner-routed page), duplicate firing (deduplicated
  single incident_id), and cleared metrics (hysteresis + recovery notice).
- Verifies idle sources never page and missing/stale metrics never report healthy.
- Enforces fail-closed privacy protection against tenant/device identifiers,
  UUIDs, emails, IPv4s, SQL DML, credentials, and raw payloads.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
OBS_DIR = ROOT / "ops" / "observability"
ALERTS_PATH = OBS_DIR / "alerts.yaml"
FIXTURE_PATH = OBS_DIR / "e17-wp17-alerts-fixtures.json"
MOD_PATH = OBS_DIR / "e17_wp17_create_owner_routed_service_priv.py"
DOC_PATH = ROOT / "docs" / "release" / "create-owner-routed-service-priv.md"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp17_create_owner_routed_service_priv_contract_mod",
    MOD_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)


# ---------------------------------------------------------------------------
# Contract, deliverables, and runbook link checks
# ---------------------------------------------------------------------------


def test_required_deliverables_contract_and_runbooks() -> None:
    assert ALERTS_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert MOD_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "db").exists()

    config = m.load_alerts_config(ALERTS_PATH)
    assert m.validate_alerts_contract(config) == []
    assert m.validate_runbook_links(config, ROOT) == []

    assert config["work_item"] == "UAD-E17-WP17-T01"
    assert config["issue_number"] == 1294
    assert config["parent_issue"] == 1273
    assert config["synthetic_only"] is True
    assert config["operational_approval_granted"] is False

    tcp = config["three_collections_policy"]
    assert tcp["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert tcp["unit_records_collection"] == "user_data"
    assert tcp["export_unit_identifiers_to_notifications"] is False
    assert tcp["preserve_source_payload_lineage"] is True
    assert tcp["keep_unverified_fields_explicit"] is True

    pdp = config["passive_discovery_policy"]
    assert pdp["passive_discovery_only"] is True
    assert pdp["compute_opt_in_required"] is True
    assert pdp["compute_execution_controls_present"] is False

    rules_by_signal = {r["signal_type"]: r for r in config["rules"]}
    assert set(rules_by_signal.keys()) == {
        "sustained_ingestion_failures",
        "queue_saturation",
        "unsafe_export_marker",
        "stale_backup",
    }
    assert rules_by_signal["unsafe_export_marker"]["category"] == "privacy"
    assert rules_by_signal["sustained_ingestion_failures"]["owner"] == "DATA_INGESTION_ENGINEER"
    assert rules_by_signal["queue_saturation"]["owner"] == "SRE_ENGINEER"
    assert rules_by_signal["unsafe_export_marker"]["owner"] == "PRIVACY_ENGINEER"
    assert rules_by_signal["stale_backup"]["owner"] == "DATABASE_ENGINEER"

    for rule in config["rules"]:
        for req_field in (
            "threshold",
            "window",
            "recovery",
            "severity",
            "owner",
            "owner_route",
            "runbook",
            "idle_source_policy",
            "no_data_policy",
        ):
            assert req_field in rule and rule[req_field], f"{rule['rule_id']} missing {req_field}"
        assert rule["idle_source_policy"]["page_on_idle"] is False
        assert rule["no_data_policy"]["never_coerce_missing_to_zero"] is True
        assert rule["no_data_policy"]["treat_missing_as_healthy"] is False

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "ops/observability/alerts.yaml" in doc_text
    assert "#1294" in doc_text
    assert "user_data" in doc_text
    assert "hardware_catalog" in doc_text
    assert "software_catalog" in doc_text


# ---------------------------------------------------------------------------
# Short spike, sustained outage, deduplication, and recovery behavior
# ---------------------------------------------------------------------------


def test_short_spike_enters_pending_and_clears_without_paging() -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    sink = m.MockNotificationSink()
    ev = m.AlertRulesEvaluator(config, sink=sink)
    labels = {
        "component": "ingest",
        "source_namespace": "boinc",
        "stage": "validate_seal",
        "environment": "local_lab_synthetic",
    }

    r1 = ev.evaluate_sample({"rule_id": "SustainedIngestionFailures", "timestamp": 0, "labels": labels, "value": 0.25, "active_events": 100})
    r2 = ev.evaluate_sample({"rule_id": "SustainedIngestionFailures", "timestamp": 300, "labels": labels, "value": 0.30, "active_events": 100})
    r3 = ev.evaluate_sample({"rule_id": "SustainedIngestionFailures", "timestamp": 600, "labels": labels, "value": 0.01, "active_events": 100})

    assert r1["state"] == "pending" and r1["paged"] is False
    assert r2["state"] == "pending" and r2["paged"] is False
    assert r3["state"] == "normal" and r3["healthy"] is True and r3["paged"] is False
    assert sink.emitted == []


def test_sustained_outage_deduplication_and_hysteresis_recovery() -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    sink = m.MockNotificationSink()
    ev = m.AlertRulesEvaluator(config, sink=sink)
    labels = {
        "component": "queue",
        "queue_name": "ingest_raw",
        "environment": "local_lab_synthetic",
    }

    # 3 consecutive breaches -> fires on 3rd sample
    for idx, val in enumerate((1000, 1200, 1400)):
        out = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": idx * 300, "labels": labels, "value": val, "active_events": 1})
    assert out["state"] == "firing"
    assert out["paged"] is True
    assert out["owner"] == "SRE_ENGINEER"
    incident_id = out["incident_id"]

    # Repeated breaching samples -> deduplicated, same incident_id, zero extra pages
    dup1 = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 900, "labels": labels, "value": 1500, "active_events": 1})
    dup2 = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 1200, "labels": labels, "value": 1600, "active_events": 1})
    assert dup1["deduplicated"] is True and dup1["paged"] is False and dup1["incident_id"] == incident_id
    assert dup2["deduplicated"] is True and dup2["paged"] is False and dup2["incident_id"] == incident_id
    assert len(sink.pages()) == 1
    assert len(sink.suppressed_duplicates) == 2

    # Value drops below threshold (1000) to 700, which is still above recovery_threshold (500) -> stays firing
    hyst = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 1500, "labels": labels, "value": 700, "active_events": 1})
    assert hyst["state"] == "firing" and hyst["active_incident"] is True
    assert len(sink.recoveries()) == 0

    # Needs consecutive_ok_windows=2 at <= 500 to resolve
    ok1 = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 1800, "labels": labels, "value": 300, "active_events": 1})
    assert ok1["state"] == "firing" and ok1["ok_streak"] == 1
    assert len(sink.recoveries()) == 0

    ok2 = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 2100, "labels": labels, "value": 250, "active_events": 1})
    assert ok2["state"] == "resolved"
    assert ok2["healthy"] is True
    assert ok2["recovery_emitted"] is True
    assert len(sink.recoveries()) == 1
    assert sink.recoveries()[0]["incident_id"] == incident_id
    assert "[RECOVERY]" in sink.recoveries()[0]["summary"]


@pytest.mark.parametrize(
    ("rule_id", "labels", "breach_values", "recover_values", "expected_owner"),
    [
        (
            "SustainedIngestionFailures",
            {"component": "ingest", "source_namespace": "fleet", "stage": "project", "environment": "local_lab_synthetic"},
            [0.08, 0.10, 0.12, 0.14],
            [0.01, 0.01],
            "DATA_INGESTION_ENGINEER",
        ),
        (
            "UnsafeExportMarkerDetected",
            {"component": "export_gate", "export_boundary": "logs", "environment": "local_lab_synthetic"},
            [1, 3],
            [0, 0],
            "PRIVACY_ENGINEER",
        ),
        (
            "StaleBackupSignal",
            {"component": "database_backup", "backup_tier": "postgres_three_collections", "environment": "local_lab_synthetic"},
            [94000, 95000, 96000],
            [1800],
            "DATABASE_ENGINEER",
        ),
    ],
)
def test_all_signal_rules_page_route_dedup_and_recover(
    rule_id: str,
    labels: dict[str, str],
    breach_values: list[float],
    recover_values: list[float],
    expected_owner: str,
) -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    sink = m.MockNotificationSink()
    ev = m.AlertRulesEvaluator(config, sink=sink)

    ts = 0
    for val in breach_values:
        ev.evaluate_sample({"rule_id": rule_id, "timestamp": ts, "labels": labels, "value": val, "active_events": 50})
        ts += 900
    for val in recover_values:
        res = ev.evaluate_sample({"rule_id": rule_id, "timestamp": ts, "labels": labels, "value": val, "active_events": 50})
        ts += 900

    assert len(sink.pages()) == 1
    assert sink.pages()[0]["owner"] == expected_owner
    assert len(sink.recoveries()) == 1
    assert sink.pages()[0]["incident_id"] == sink.recoveries()[0]["incident_id"]
    assert res["state"] == "resolved"
    assert res["healthy"] is True


# ---------------------------------------------------------------------------
# Idle source suppression & missing/no-data handling
# ---------------------------------------------------------------------------


def test_idle_and_below_min_activity_sources_never_page() -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    sink = m.MockNotificationSink()
    ev = m.AlertRulesEvaluator(config, sink=sink)
    labels = {
        "component": "ingest",
        "source_namespace": "snmp",
        "stage": "receive",
        "environment": "local_lab_synthetic",
    }

    # Explicit idle source with 0 active events
    for idx in range(5):
        out = ev.evaluate_sample(
            {
                "rule_id": "SustainedIngestionFailures",
                "timestamp": idx * 300,
                "labels": labels,
                "value": 0.0,
                "active_events": 0,
                "source_state": "idle",
            }
        )
        assert out["state"] == "idle_suppressed"
        assert out["paged"] is False

    # Low-volume source below min_active_events=10 (e.g., 2 events with 1 failure -> 0.5 ratio)
    for idx in range(5, 10):
        out = ev.evaluate_sample(
            {
                "rule_id": "SustainedIngestionFailures",
                "timestamp": idx * 300,
                "labels": labels,
                "value": 0.5,
                "active_events": 2,
            }
        )
        assert out["state"] == "idle_suppressed"
        assert out["paged"] is False

    assert sink.emitted == []


def test_missing_and_stale_metrics_never_report_healthy() -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    sink = m.MockNotificationSink()
    ev = m.AlertRulesEvaluator(config, sink=sink)
    labels = {
        "component": "queue",
        "queue_name": "dead_letter",
        "environment": "local_lab_synthetic",
    }

    # Never seen series
    never_seen = ev.check_staleness("QueueSaturation", labels, now_timestamp=100.0)
    assert never_seen["state"] == "no_data"
    assert never_seen["healthy"] is False
    assert never_seen["reason"] == "missing_never_seen"

    # Explicit missing sample (value=None) is never coerced to 0
    missing_out = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 100, "labels": labels, "value": None})
    assert missing_out["state"] == "no_data"
    assert missing_out["healthy"] is False
    assert missing_out["paged"] is False

    # Report active 0, then exceed staleness_ttl_seconds=300
    ok_zero = ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 200, "labels": labels, "value": 0, "active_events": 1})
    assert ok_zero["state"] == "normal" and ok_zero["healthy"] is True

    stale = ev.check_staleness("QueueSaturation", labels, now_timestamp=600.0)
    assert stale["state"] == "no_data"
    assert stale["healthy"] is False
    assert stale["reason"] == "stale_beyond_ttl"


# ---------------------------------------------------------------------------
# Fail-closed privacy & contract negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_key", "bad_val"),
    [
        ("tenant_id", "synthetic-tenant-001"),
        ("device_id", "synthetic-device-001"),
        ("device_uuid", "11111111-2222-3333-4444-555555555555"),
        ("serial_number", "SYNTHETIC-SN-001"),
        ("user_id", "synthetic-user-001"),
        ("email", "synthetic-user@example.invalid"),
        ("ip_address", "192.0.2.10"),
        ("raw_value", "synthetic_raw_payload"),
    ],
)
def test_forbidden_tenant_and_device_labels_rejected_fail_closed(bad_key: str, bad_val: str) -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    ev = m.AlertRulesEvaluator(config)
    with pytest.raises(m.AlertPrivacyError):
        ev.evaluate_sample(
            {
                "rule_id": "SustainedIngestionFailures",
                "timestamp": 0,
                "labels": {
                    "component": "ingest",
                    "source_namespace": "boinc",
                    "stage": "receive",
                    bad_key: bad_val,
                },
                "value": 0.2,
                "active_events": 50,
            }
        )


@pytest.mark.parametrize(
    "leaked_text",
    [
        "Alert for uuid 11111111-2222-3333-4444-555555555555",
        "Contact synthetic-user@example.invalid",
        "Source host 192.0.2.42 failed",
        "Digest deadbeefcafebabe00112233445566778899aabb",
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlX3Rlc3Q",
        "secret=synthetic_leaked_example_value",
        "INSERT INTO user_data.observations VALUES ('synthetic')",
    ],
)
def test_notification_privacy_validator_blocks_sensitive_patterns(leaked_text: str) -> None:
    config = m.load_alerts_config(ALERTS_PATH)
    candidate = {
        "event_type": "page",
        "incident_id": "inc-synthetic0001",
        "owner": "PRIVACY_ENGINEER",
        "runbook": "docs/release/create-owner-routed-service-priv.md#runbook-unsafe-export-marker",
        "labels": {"component": "export_gate", "export_boundary": "notifications"},
        "summary": leaked_text,
        "description": "Synthetic negative control",
    }
    findings = m.validate_notification_payload(candidate, config)
    assert findings, f"Expected privacy finding for {leaked_text!r}"


def test_negative_controls_on_alerts_contract_validation() -> None:
    base = m.load_alerts_config(ALERTS_PATH)

    # Missing required rule fields
    for field in ("threshold", "window", "recovery", "severity", "owner", "runbook"):
        mutated = copy.deepcopy(base)
        mutated["rules"][0].pop(field)
        assert m.validate_alerts_contract(mutated), f"Missing {field} must fail"

    # Idle paging enabled must fail
    mutated = copy.deepcopy(base)
    mutated["rules"][0]["idle_source_policy"]["page_on_idle"] = True
    assert m.validate_alerts_contract(mutated)

    # Missing treated as healthy must fail
    mutated = copy.deepcopy(base)
    mutated["rules"][0]["no_data_policy"]["treat_missing_as_healthy"] = True
    assert m.validate_alerts_contract(mutated)

    # Tenant data in shared notifications enabled must fail
    mutated = copy.deepcopy(base)
    mutated["notification_privacy_policy"]["allow_tenant_or_device_data"] = True
    assert m.validate_alerts_contract(mutated)

    # Dropping one of the 4 required signal types must fail
    mutated = copy.deepcopy(base)
    mutated["rules"] = [r for r in mutated["rules"] if r["signal_type"] != "stale_backup"]
    assert m.validate_alerts_contract(mutated)

    # Forbidden label inside notification template must fail
    mutated = copy.deepcopy(base)
    mutated["rules"][0]["notification_template"]["summary"] = "Failure for {tenant_id}"
    assert m.validate_alerts_contract(mutated)

    # Tabs in YAML must fail parse
    with pytest.raises(m.AlertsParseError):
        m.parse_yaml_text("schema_version: '1.0.0'\n\tbad_indent: true\n")


def test_fixture_suite_and_cli_execution_pass() -> None:
    summary = m.run_fixture_suite(FIXTURE_PATH, ALERTS_PATH)
    assert summary["passed"] is True, summary["failures"]
    assert summary["rule_count"] == 4
    assert summary["scenario_count"] == 7
    assert summary["negative_control_count"] == 6

    proc = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_summary = json.loads(proc.stdout)
    assert cli_summary["passed"] is True
    assert cli_summary["failures"] == []
