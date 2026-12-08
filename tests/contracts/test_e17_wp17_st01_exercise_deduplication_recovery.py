"""Offline ST01 contract tests for alert deduplication, recovery, and no-data handling
(UAD-E17-WP17-T01-ST01 #1317, parent UAD-E17-WP17-T01 #1294, epic #1273).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only:
- Exercises `ops/observability/e17_wp17_create_owner_routed_service_priv.py` and
  `ops/observability/alerts.yaml` against both the parent T01 fixtures and the
  ST01 synthetic fixture at
  `tests/fixtures/observability/e17-wp17-st01/exercise_deduplication_recovery.json`.
- Verifies duplicate alert replay emits exactly one owner-routed page with a
  single deterministic `incident_id`, suppresses all repeat firing windows,
  respects hysteresis and consecutive OK windows, and emits one recovery notice.
- Verifies missing, null, stale, and mid-recovery gap metrics never coerce to
  zero, never emit false recovery, and never report `healthy=True`.
- Verifies fail-closed privacy and contract negative controls.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import math
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
OBS_DIR = ROOT / "ops" / "observability"
ALERTS_PATH = OBS_DIR / "alerts.yaml"
MOD_PATH = OBS_DIR / "e17_wp17_create_owner_routed_service_priv.py"
PARENT_FIXTURE_PATH = OBS_DIR / "e17-wp17-alerts-fixtures.json"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "observability"
    / "e17-wp17-st01"
    / "exercise_deduplication_recovery.json"
)
DOC_PATH = ROOT / "docs" / "release" / "create-owner-routed-service-priv.md"


def _load_parent_module():
    name = "e17_wp17_create_owner_routed_service_priv_st01_mod"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_parent_module()
ALERTS_CONFIG = _MOD.load_alerts_config(ALERTS_PATH)
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


def _fresh_config() -> dict[str, Any]:
    return copy.deepcopy(ALERTS_CONFIG)


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata, and parent/ST01 fixture suite parity
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_parent_contract() -> None:
    assert ALERTS_PATH.is_file()
    assert MOD_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "db").exists()

    assert _MOD.validate_alerts_contract(ALERTS_CONFIG) == []
    assert _MOD.validate_runbook_links(ALERTS_CONFIG, ROOT) == []

    assert ST01_FIXTURE["work_item"] == "UAD-E17-WP17-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E17-WP17-T01"
    assert ST01_FIXTURE["issue_number"] == 1317
    assert ST01_FIXTURE["parent_issue"] == 1294
    assert ST01_FIXTURE["epic_issue"] == 1273
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["three_collections"] == list(_MOD.THREE_COLLECTIONS)

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "#1317" in doc_text
    assert "ops/observability/alerts.yaml" in doc_text


def test_parent_and_st01_fixture_suites_pass_via_runner() -> None:
    parent_summary = _MOD.run_fixture_suite(PARENT_FIXTURE_PATH, ALERTS_PATH)
    assert parent_summary["passed"] is True, parent_summary["failures"]
    assert parent_summary["rule_count"] == 4

    st01_summary = _MOD.run_fixture_suite(ST01_FIXTURE_PATH, ALERTS_PATH)
    assert st01_summary["passed"] is True, st01_summary["failures"]
    assert st01_summary["rule_count"] == 4
    assert st01_summary["scenario_count"] == len(ST01_FIXTURE["scenarios"])
    assert st01_summary["negative_control_count"] == len(ST01_FIXTURE["negative_controls"])


# ---------------------------------------------------------------------------
# 2. Duplicate replay, single incident_id, hysteresis, and recovery notice
# ---------------------------------------------------------------------------


def test_duplicate_alert_replay_single_incident_id_and_recovery_notice() -> None:
    scenario = next(
        s
        for s in ST01_FIXTURE["scenarios"]
        if s["scenario_id"] == "st01_sustained_ingestion_replay_dedup_and_recovery"
    )
    sink = _MOD.MockNotificationSink()
    ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=sink)
    outcomes = ev.evaluate_series(scenario["samples"])

    # First 2 breaching windows remain pending with zero pages emitted.
    assert outcomes[0]["state"] == "pending" and outcomes[0]["paged"] is False
    assert outcomes[1]["state"] == "pending" and outcomes[1]["paged"] is False

    # 3rd window triggers exactly one page routed to DATA_INGESTION_ENGINEER.
    assert outcomes[2]["state"] == "firing"
    assert outcomes[2]["paged"] is True
    assert outcomes[2]["deduplicated"] is False
    incident_id = outcomes[2]["incident_id"]
    assert incident_id.startswith("inc-")

    # Windows 4..7 replay repeated breaching values under the same incident_id.
    for idx, outcome in enumerate(outcomes[3:7], start=2):
        assert outcome["state"] == "firing"
        assert outcome["paged"] is False
        assert outcome["deduplicated"] is True
        assert outcome["incident_id"] == incident_id
        assert outcome["occurrence_count"] == idx

    # Window 8 is in hysteresis band (0.035 > 0.02 recovery, <= 0.05 threshold).
    assert outcomes[7]["state"] == "firing"
    assert outcomes[7]["recovery_pending"] is True
    assert outcomes[7]["ok_streak"] == 0
    assert outcomes[7]["healthy"] is False

    # Window 9 is first OK window; window 10 completes consecutive_ok_windows=2.
    assert outcomes[8]["state"] == "firing"
    assert outcomes[8]["ok_streak"] == 1
    assert outcomes[9]["state"] == "resolved"
    assert outcomes[9]["healthy"] is True
    assert outcomes[9]["recovery_emitted"] is True

    pages = sink.pages()
    recoveries = sink.recoveries()
    assert len(pages) == 1
    assert len(recoveries) == 1
    assert len(sink.suppressed_duplicates) == 4
    assert pages[0]["incident_id"] == incident_id
    assert recoveries[0]["incident_id"] == incident_id
    assert all(d["incident_id"] == incident_id for d in sink.suppressed_duplicates)
    assert pages[0]["owner"] == "DATA_INGESTION_ENGINEER"
    assert pages[0]["owner_route"] == "route://ops/ingest-service-alerts"
    assert recoveries[0]["owner"] == "DATA_INGESTION_ENGINEER"
    assert "[RECOVERY]" in recoveries[0]["summary"]
    assert sink.blocked_violations == []


def test_deterministic_incident_id_invariant_across_replays_and_non_key_labels() -> None:
    labels_lab = {
        "component": "queue",
        "queue_name": "ingest_raw",
        "environment": "local_lab_synthetic",
    }
    labels_staging = {
        "component": "queue",
        "queue_name": "ingest_raw",
        "environment": "staging_disposable",
    }
    labels_other_queue = {
        "component": "queue",
        "queue_name": "dead_letter",
        "environment": "local_lab_synthetic",
    }

    def _run_outage(labels: dict[str, str]) -> str:
        sink = _MOD.MockNotificationSink()
        ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=sink)
        for idx in range(3):
            ev.evaluate_sample(
                {
                    "rule_id": "QueueSaturation",
                    "timestamp": idx * 300,
                    "labels": labels,
                    "value": 1200 + idx * 50,
                    "active_events": 1,
                }
            )
        assert len(sink.pages()) == 1
        return sink.pages()[0]["incident_id"]

    id_run_1 = _run_outage(labels_lab)
    id_run_2 = _run_outage(labels_lab)
    id_staging = _run_outage(labels_staging)
    id_other_queue = _run_outage(labels_other_queue)

    assert id_run_1 == id_run_2
    assert id_run_1 == id_staging
    assert id_run_1 != id_other_queue


def test_interleaved_multi_series_replay_isolates_incidents_and_recoveries() -> None:
    case = ST01_FIXTURE["interleaved_multi_series_replay"]
    sink = _MOD.MockNotificationSink()
    ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=sink)

    outcomes = ev.evaluate_series(case["samples"])
    assert len(outcomes) == len(case["samples"])

    expected = case["expected"]
    assert len(sink.pages()) == expected["total_pages"]
    assert len(sink.recoveries()) == expected["total_recoveries"]
    assert len(sink.suppressed_duplicates) == expected["total_suppressed_duplicates"]

    page_ids = [p["incident_id"] for p in sink.pages()]
    recovery_ids = [r["incident_id"] for r in sink.recoveries()]
    assert len(set(page_ids)) == expected["unique_incident_count"]
    assert set(page_ids) == set(recovery_ids)

    # QueueSaturation on `projection` only had a single spike and cleared without paging.
    projection_pages = [
        p for p in sink.pages() if p["labels"].get("queue_name") == "projection"
    ]
    assert projection_pages == []


def test_retrigger_after_clean_recovery_emits_new_episode_page_and_recovery() -> None:
    case = ST01_FIXTURE["retrigger_after_recovery_case"]
    sink = _MOD.MockNotificationSink()
    ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=sink)
    labels = case["labels"]
    rule_id = case["rule_id"]

    ts = 0
    for val in case["episode_1_breaches"]:
        ev.evaluate_sample(
            {"rule_id": rule_id, "timestamp": ts, "labels": labels, "value": val, "active_events": 1}
        )
        ts += 300
    for val in case["episode_1_recoveries"]:
        res1 = ev.evaluate_sample(
            {"rule_id": rule_id, "timestamp": ts, "labels": labels, "value": val, "active_events": 1}
        )
        ts += 300
    assert res1["state"] == "resolved"
    assert len(sink.pages()) == 1
    assert len(sink.recoveries()) == 1

    for val in case["episode_2_breaches"]:
        ev.evaluate_sample(
            {"rule_id": rule_id, "timestamp": ts, "labels": labels, "value": val, "active_events": 1}
        )
        ts += 300
    for val in case["episode_2_recoveries"]:
        res2 = ev.evaluate_sample(
            {"rule_id": rule_id, "timestamp": ts, "labels": labels, "value": val, "active_events": 1}
        )
        ts += 300

    expected = case["expected"]
    assert res2["state"] == "resolved"
    assert res2["healthy"] is True
    assert len(sink.pages()) == expected["total_pages"]
    assert len(sink.recoveries()) == expected["total_recoveries"]
    assert len(sink.suppressed_duplicates) == expected["total_suppressed_duplicates"]
    assert len({e["incident_id"] for e in sink.emitted}) == expected["unique_incident_ids"]


# ---------------------------------------------------------------------------
# 3. Missing metrics, staleness TTL boundaries, and no false healthy status
# ---------------------------------------------------------------------------


def test_missing_mid_recovery_resets_ok_streak_and_never_reports_healthy() -> None:
    scenario = next(
        s
        for s in ST01_FIXTURE["scenarios"]
        if s["scenario_id"] == "st01_missing_metrics_during_active_incident_no_false_healthy"
    )
    sink = _MOD.MockNotificationSink()
    ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=sink)
    samples = scenario["samples"]

    # Samples 0..3: sustained breach -> 1 page + 1 suppressed duplicate
    for sample in samples[:4]:
        ev.evaluate_sample(sample)
    assert len(sink.pages()) == 1
    assert len(sink.recoveries()) == 0

    # Sample index 4: 1st OK window (ok_streak=1)
    out4 = ev.evaluate_sample(samples[4])
    assert out4["state"] == "firing"
    assert out4["ok_streak"] == 1
    assert out4["healthy"] is False
    assert len(sink.recoveries()) == 0

    # Sample index 5: missing metric mid-recovery -> no_data, healthy=False, no recovery
    out5 = ev.evaluate_sample(samples[5])
    assert out5["state"] == "no_data"
    assert out5["no_data_state"] == "missing_or_stale"
    assert out5["healthy"] is False
    assert out5["active_incident"] is True
    assert len(sink.recoveries()) == 0

    # Sample index 6: 1st post-gap OK window must NOT resolve immediately (ok_streak was reset)
    out6 = ev.evaluate_sample(samples[6])
    assert out6["state"] == "firing"
    assert out6["ok_streak"] == 1
    assert out6["healthy"] is False
    assert len(sink.recoveries()) == 0

    # Sample index 7: 2nd consecutive post-gap OK window resolves cleanly
    out7 = ev.evaluate_sample(samples[7])
    assert out7["state"] == "resolved"
    assert out7["healthy"] is True
    assert out7["recovery_emitted"] is True
    assert len(sink.pages()) == 1
    assert len(sink.recoveries()) == 1


def test_missing_precedence_over_idle_and_staleness_ttl_boundaries() -> None:
    # Missing telemetry must report no_data & healthy=False even if source_state='idle'
    ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=_MOD.MockNotificationSink())
    for sample in ST01_FIXTURE["missing_precedence_over_idle_case"]["samples"]:
        out = ev.evaluate_sample(sample)
        assert out["state"] == "no_data"
        assert out["healthy"] is False
        assert out["paged"] is False

    # Staleness TTL boundary check across every rule in alerts.yaml
    sample_labels_by_rule = {
        "SustainedIngestionFailures": {
            "component": "ingest",
            "source_namespace": "boinc",
            "stage": "receive",
            "environment": "local_lab_synthetic",
        },
        "QueueSaturation": {
            "component": "queue",
            "queue_name": "ingest_raw",
            "environment": "local_lab_synthetic",
        },
        "UnsafeExportMarkerDetected": {
            "component": "export_gate",
            "export_boundary": "logs",
            "environment": "local_lab_synthetic",
        },
        "StaleBackupSignal": {
            "component": "database_backup",
            "backup_tier": "postgres_three_collections",
            "environment": "local_lab_synthetic",
        },
    }
    for rule in ALERTS_CONFIG["rules"]:
        rule_id = rule["rule_id"]
        labels = sample_labels_by_rule[rule_id]
        ttl = int(rule["no_data_policy"]["staleness_ttl_seconds"])
        rule_ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=_MOD.MockNotificationSink())

        never_seen = rule_ev.check_staleness(rule_id, labels, now_timestamp=100.0)
        assert never_seen["state"] == "no_data"
        assert never_seen["healthy"] is False
        assert never_seen["reason"] == "missing_never_seen"

        ok_res = rule_ev.evaluate_sample(
            {"rule_id": rule_id, "timestamp": 100.0, "labels": labels, "value": 0, "active_events": 10}
        )
        assert ok_res["state"] == "normal" and ok_res["healthy"] is True

        at_ttl = rule_ev.check_staleness(rule_id, labels, now_timestamp=100.0 + ttl)
        assert at_ttl["healthy"] is True

        past_ttl = rule_ev.check_staleness(rule_id, labels, now_timestamp=100.0 + ttl + 1.0)
        assert past_ttl["state"] == "no_data"
        assert past_ttl["healthy"] is False
        assert past_ttl["reason"] == "stale_beyond_ttl"


# ---------------------------------------------------------------------------
# 4. Fail-closed privacy, allowlist, and contract negative controls
# ---------------------------------------------------------------------------


def test_extended_negative_controls_fail_closed() -> None:
    ext = ST01_FIXTURE["extended_negative_controls"]

    for case in ext["unapproved_labels"]:
        ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=_MOD.MockNotificationSink())
        with pytest.raises(_MOD.AlertPrivacyError):
            ev.evaluate_sample(
                {
                    "rule_id": case["rule_id"],
                    "timestamp": 0,
                    "labels": case["labels"],
                    "value": 1,
                    "active_events": 20,
                }
            )

    for case in ext["missing_dedup_labels"]:
        ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=_MOD.MockNotificationSink())
        with pytest.raises(_MOD.AlertsContractError):
            ev.evaluate_sample(
                {
                    "rule_id": case["rule_id"],
                    "timestamp": 0,
                    "labels": case["labels"],
                    "value": 1,
                    "active_events": 20,
                }
            )

    for case in ext["notification_metadata_injections"]:
        sink = _MOD.MockNotificationSink()
        ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=sink)
        with pytest.raises(_MOD.AlertPrivacyError):
            ev.evaluate_sample(
                {
                    "rule_id": case["rule_id"],
                    "timestamp": 0,
                    "labels": case["labels"],
                    "value": 1,
                    "active_events": 20,
                    "notification_metadata": case["notification_metadata"],
                }
            )
        assert len(sink.blocked_violations) == 1
        assert sink.emitted == []


def test_contract_boolean_flip_and_bad_sample_mutations_fail_closed() -> None:
    for mutation in ST01_FIXTURE["extended_negative_controls"]["contract_boolean_flip_mutations"]:
        mutated = _fresh_config()
        cursor: Any = mutated
        for key in mutation["path"][:-1]:
            cursor = cursor[key]
        cursor[mutation["path"][-1]] = mutation["bad_value"]
        errors = _MOD.validate_alerts_contract(mutated)
        assert errors, f"Expected contract validation error for {mutation['control_id']}"

    ev = _MOD.AlertRulesEvaluator(_fresh_config(), sink=_MOD.MockNotificationSink())
    labels = {
        "component": "queue",
        "queue_name": "ingest_raw",
        "environment": "local_lab_synthetic",
    }

    with pytest.raises(_MOD.AlertsContractError):
        ev.evaluate_sample({"rule_id": "UnknownRule", "timestamp": 0, "labels": labels, "value": 1})

    with pytest.raises(_MOD.AlertsContractError):
        ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": "bad", "labels": labels, "value": 1})

    with pytest.raises(_MOD.AlertsContractError):
        ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 0, "labels": labels, "value": math.nan})

    with pytest.raises(_MOD.AlertsContractError):
        ev.evaluate_sample({"rule_id": "QueueSaturation", "timestamp": 0, "labels": labels, "value": math.inf})


def test_notification_payload_length_and_required_fields_enforced() -> None:
    base_notif = {
        "event_type": "page",
        "incident_id": "inc-synthetic0999",
        "owner": "SRE_ENGINEER",
        "runbook": "docs/release/create-owner-routed-service-priv.md#runbook-queue-saturation",
        "labels": {"component": "queue", "queue_name": "ingest_raw"},
        "summary": "Queue saturation on queue/ingest_raw",
        "description": "Aggregate queue depth exceeded threshold.",
    }
    assert _MOD.validate_notification_payload(base_notif, ALERTS_CONFIG) == []

    too_long_summary = dict(base_notif, summary="x" * 161)
    assert _MOD.validate_notification_payload(too_long_summary, ALERTS_CONFIG)

    too_long_desc = dict(base_notif, description="x" * 321)
    assert _MOD.validate_notification_payload(too_long_desc, ALERTS_CONFIG)

    missing_owner = dict(base_notif, owner="")
    assert _MOD.validate_notification_payload(missing_owner, ALERTS_CONFIG)

    missing_runbook = dict(base_notif, runbook="")
    assert _MOD.validate_notification_payload(missing_runbook, ALERTS_CONFIG)
