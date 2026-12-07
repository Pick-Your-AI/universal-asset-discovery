"""Offline ST01 contract tests for expected Apple mobile management/report timing (UAD-E18-WP16-T01-ST01, #1380).

Exercises the parent T01 Apple mobile verifier
(`tests/contracts/e18_wp16_verify_managed_app_scoped_apple.py`) and parent fixture
(`tests/fixtures/platform-support/e18-wp16-apple-mobile-inventory.json`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp16-st01/test_expected_management_report.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Out-of-order delayed managed snapshot sequences keep older evidence attached
    to its own snapshot, mark the delayed result `stale`, preserve append-only
    lineage, and never overwrite the newer snapshot's latest view.
  - Exact boundary checks (max report delay 900s, max evidence age 30 days),
    retry idempotency, non-mutating re-evaluation at `+1s`, BYOD redaction, and
    cross-tenant isolation.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed negative controls: negative timestamp skew, non-Z/invalid UTC
    timestamps, append-only overwrite attempts, negative timing thresholds,
    forbidden execution grades, passive-mode device-control commands, unmanaged
    or absent managed data claiming fleet inventory, explicit unsupported inputs,
    and hygiene boundary mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp16_verify_managed_app_scoped_apple.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "platform-support" / "e18-wp16-apple-mobile-inventory.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp16-st01"
    / "test_expected_management_report.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP16-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp16_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE: dict[str, Any] = V.load_fixture(PARENT_FIXTURE_PATH)
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
TIMING_POLICY: dict[str, int] = ST01_FIXTURE["timing_policy"]


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate ST01 synthetic, privacy, operational-approval, and matrix boundaries."""
    errors: list[str] = []
    if not isinstance(fixture, Mapping):
        return ["fixture_must_be_mapping"]
    checks = (
        ("synthetic", True, "synthetic_must_be_true"),
        ("synthetic_only", True, "synthetic_only_must_be_true"),
        ("contains_real_pii_or_serials", False, "contains_real_pii_or_serials_must_be_false"),
        ("operational_approval_granted", False, "operational_approval_granted_must_be_false"),
        ("passive_discovery_only", True, "passive_discovery_only_must_be_true"),
        ("compute_opt_in_granted", False, "compute_opt_in_granted_must_be_false"),
        ("platform_matrix_status", "not-yet-verified", "platform_matrix_status_must_be_not_yet_verified"),
    )
    for field, expected_value, error_token in checks:
        if fixture.get(field) != expected_value:
            errors.append(error_token)
    return errors


def _new_ledger() -> Any:
    """Instantiate an offline synthetic snapshot ledger from ST01 policy thresholds."""
    return V.AppleMobileSnapshotLedger(
        max_report_delay_seconds=int(TIMING_POLICY["max_report_delay_seconds"]),
        max_evidence_age_seconds=int(TIMING_POLICY["max_evidence_age_seconds"]),
        execution_grade="offline-synthetic",
    )


def _ingest_sequence_with_ticks(
    ledger: Any,
    seq: Mapping[str, Any],
    *,
    start_tick: int,
    tick_step: int,
) -> tuple[list[Any], list[dict[str, Any]]]:
    """Feed a snapshot sequence into the ledger alongside monotonic logical ticks."""
    records: list[Any] = []
    tick_log: list[dict[str, Any]] = []
    for idx, snap in enumerate(seq["snapshots"]):
        rec = ledger.ingest_managed_snapshot(
            snapshot_id=snap["snapshot_id"],
            tenant_id=seq["tenant_id"],
            device_id=seq["device_id"],
            platform=seq["platform"],
            device_class=seq["device_class"],
            command=snap["command"],
            enrollment_mode=snap["enrollment_mode"],
            observed_at=snap["observed_at"],
            ingested_at=snap["ingested_at"],
            evaluated_at=seq["evaluated_at"],
            mdm_response=snap["mdm_response"],
        )
        records.append(rec)
        tick_log.append(
            {
                "evaluated_clock_utc": FROZEN_CLOCK_UTC,
                "logical_tick": start_tick + idx * tick_step,
                "raw_sha256": rec.raw_sha256,
                "sequence": rec.sequence,
                "snapshot_id": rec.snapshot_id,
                "timing_state": rec.timing_state,
            }
        )
    return records, tick_log


def _snapshot_canonical_projection(rec: Any) -> dict[str, Any]:
    """Build a deterministic canonical dictionary view of a ManagedSnapshotRecord."""
    return {
        "age_seconds": rec.age_seconds,
        "catalog_projection": rec.catalog_projection,
        "collection": rec.collection,
        "command": rec.command,
        "delay_seconds": rec.delay_seconds,
        "device_class": rec.device_class,
        "device_id": rec.device_id,
        "device_information": dict(rec.device_information),
        "enrollment_mode": rec.enrollment_mode,
        "evaluated_at": rec.evaluated_at,
        "ingested_at": rec.ingested_at,
        "installed_applications": [dict(app) for app in rec.installed_applications],
        "is_stale": rec.is_stale,
        "observed_at": rec.observed_at,
        "platform": rec.platform,
        "raw_sha256": rec.raw_sha256,
        "snapshot_id": rec.snapshot_id,
        "source_record_id": rec.source_record_id,
        "stale_reasons": list(rec.stale_reasons),
        "status": rec.status,
        "tenant_id": rec.tenant_id,
        "timing_state": rec.timing_state,
        "zero_device_control_commands": rec.zero_device_control_commands,
    }


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, and repo boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP16-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP16-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP16"
    assert ST01_FIXTURE["issue"] == 1380
    assert ST01_FIXTURE["parent_issue"] == 1358
    assert ST01_FIXTURE["epic_issue"] == 1337
    assert ST01_FIXTURE["synthetic"] is True
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["platform_matrix_status"] == "not-yet-verified"
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert _verify_st01_hygiene(ST01_FIXTURE) == []


# ---------------------------------------------------------------------------
# 2. Positive controls: distinct observed/ingest timing & older evidence
# ---------------------------------------------------------------------------


def test_st01_out_of_order_delayed_snapshot_keeps_older_evidence_and_marks_stale(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    """Acceptance criterion (#1380): feed two synthetic managed snapshots with distinct
    observed and ingest times; assert older evidence stays attached to its snapshot
    and the delayed result is marked stale.
    """
    seq = ST01_FIXTURE["positive_controls"]["out_of_order_delayed_installed_apps"]
    ledger = _new_ledger()
    records, tick_log = _ingest_sequence_with_ticks(
        ledger,
        seq,
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )

    assert len(records) == 2
    snap_current, snap_delayed = records
    exp_current = seq["snapshots"][0]["expected"]
    exp_delayed = seq["snapshots"][1]["expected"]

    # Logical tick counter increments deterministically under frozen UTC clock.
    assert [row["logical_tick"] for row in tick_log] == [0, 1]
    assert all(row["evaluated_clock_utc"] == FROZEN_CLOCK_UTC for row in tick_log)

    # First (newer observation) snapshot stays fresh.
    assert snap_current.sequence == exp_current["sequence"] == 1
    assert snap_current.timing_state == exp_current["timing_state"] == "fresh"
    assert snap_current.is_stale is exp_current["is_stale"] is False
    assert list(snap_current.stale_reasons) == exp_current["stale_reasons"] == []
    assert snap_current.delay_seconds == exp_current["delay_seconds"] == 120
    assert snap_current.age_seconds == exp_current["age_seconds"] == 900
    assert snap_current.status == exp_current["status"] == "complete"
    assert snap_current.collection == "user_data"
    assert snap_current.zero_device_control_commands is True

    # Second (older observation arriving late) snapshot is marked stale.
    assert snap_delayed.sequence == exp_delayed["sequence"] == 2
    assert snap_delayed.timing_state == exp_delayed["timing_state"] == "stale"
    assert snap_delayed.is_stale is exp_delayed["is_stale"] is True
    assert list(snap_delayed.stale_reasons) == exp_delayed["stale_reasons"]
    assert snap_delayed.delay_seconds == exp_delayed["delay_seconds"] == 5100
    assert snap_delayed.age_seconds == exp_delayed["age_seconds"] == 5400
    assert snap_delayed.status == exp_delayed["status"] == "complete"
    assert snap_delayed.collection == "user_data"
    assert snap_delayed.zero_device_control_commands is True

    # Older evidence stays attached to its own snapshot without overwriting newer snapshot.
    retained = ledger.snapshots_for_device(
        tenant_id=seq["tenant_id"], device_id=seq["device_id"]
    )
    assert len(retained) == 2
    assert retained[0].raw_sha256 != retained[1].raw_sha256
    assert retained[0].source_record_id != retained[1].source_record_id
    assert {
        app["Identifier"]: app["Version"] for app in retained[0].installed_applications
    } == exp_current["app_versions"]
    assert {
        app["Identifier"]: app["Version"] for app in retained[1].installed_applications
    } == exp_delayed["app_versions"]

    # Catalog projection remains unit-free and unlinked.
    for rec in retained:
        assert rec.catalog_projection["catalog_id"] is None
        assert rec.catalog_projection["match_confidence"] is None
        proj_text = json.dumps(rec.catalog_projection)
        assert seq["tenant_id"] not in proj_text
        assert seq["device_id"] not in proj_text
        assert "EXAMPLE-IOS-UDID-1380-01" not in proj_text

    # Latest view remains on newer observed_at snapshot, never overwritten by late arrival.
    latest = ledger.latest_snapshot(
        tenant_id=seq["tenant_id"],
        device_id=seq["device_id"],
        command="InstalledApplicationList",
    )
    assert latest is not None
    assert latest.snapshot_id == seq["expected_latest_snapshot_id"]
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_aged_vs_delayed_device_info_and_cross_tenant_isolation(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    seq = ST01_FIXTURE["positive_controls"]["aged_vs_delayed_device_info"]
    ledger = _new_ledger()
    records, _ = _ingest_sequence_with_ticks(
        ledger,
        seq,
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )

    aged, delayed = records
    for rec, snap_spec in zip(records, seq["snapshots"], strict=True):
        exp = snap_spec["expected"]
        assert rec.sequence == exp["sequence"]
        assert rec.timing_state == exp["timing_state"] == "stale"
        assert rec.is_stale is exp["is_stale"] is True
        assert list(rec.stale_reasons) == exp["stale_reasons"]
        assert rec.delay_seconds == exp["delay_seconds"]
        assert rec.age_seconds == exp["age_seconds"]
        assert rec.device_information["OSVersion"] == exp["os_version"]
        assert rec.device_information["BuildVersion"] == exp["build_version"]
        assert "PushToken" not in rec.device_information
        assert "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED" not in _canonical_json(
            dict(rec.device_information)
        )
        assert "SerialNumber" not in _canonical_json(rec.catalog_projection["hardware_catalog"])

    assert aged.device_information["OSVersion"] == "25.4"
    assert delayed.device_information["OSVersion"] == "26.1"

    latest = ledger.latest_snapshot(
        tenant_id=seq["tenant_id"],
        device_id=seq["device_id"],
        command="DeviceInformation",
    )
    assert latest is not None
    assert latest.snapshot_id == seq["expected_latest_snapshot_id"]

    # Tenant A cannot observe Tenant B snapshots for the same device UUID.
    assert (
        ledger.snapshots_for_device(
            tenant_id=ST01_FIXTURE["identities"]["tenant_a"], device_id=seq["device_id"]
        )
        == ()
    )
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_byod_timing_preserves_hardware_redaction_and_older_snapshot(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    seq = ST01_FIXTURE["positive_controls"]["byod_managed_apps_timing"]
    ledger = _new_ledger()
    records, _ = _ingest_sequence_with_ticks(
        ledger,
        seq,
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )

    current_byod, delayed_byod = records
    assert current_byod.timing_state == "fresh"
    assert current_byod.is_stale is False
    assert delayed_byod.timing_state == "stale"
    assert delayed_byod.is_stale is True
    assert list(delayed_byod.stale_reasons) == [
        "delayed_management_report",
        "superseded_by_newer_observation",
    ]

    for rec, snap_spec in zip(records, seq["snapshots"], strict=True):
        exp = snap_spec["expected"]
        assert rec.status == exp["status"] == "partial"
        assert rec.device_information["OSVersion"] == exp["os_version"]
        assert "SerialNumber" not in rec.device_information
        assert "UDID" not in rec.device_information
        assert "EXAMPLE-UNEXPECTED-SERIAL" not in _canonical_json(dict(rec.device_information))

    latest = ledger.latest_snapshot(
        tenant_id=seq["tenant_id"],
        device_id=seq["device_id"],
        command="DeviceInformation",
    )
    assert latest is not None
    assert latest.snapshot_id == seq["expected_latest_snapshot_id"]
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_exact_timing_boundaries_retry_idempotency_and_re_evaluation(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    boundaries = ST01_FIXTURE["positive_controls"]["boundary_thresholds"]
    ledger = _new_ledger()
    tenant_id = boundaries["tenant_id"]
    device_id = boundaries["device_id"]
    mdm_payload = copy.deepcopy(
        ST01_FIXTURE["positive_controls"]["out_of_order_delayed_installed_apps"]["snapshots"][0][
            "mdm_response"
        ]
    )

    exact = boundaries["exact_fresh"]
    rec_exact = ledger.ingest_managed_snapshot(
        snapshot_id=exact["snapshot_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        platform="ios",
        device_class="iPhone",
        command="InstalledApplicationList",
        enrollment_mode="supervised",
        observed_at=exact["observed_at"],
        ingested_at=exact["ingested_at"],
        evaluated_at=boundaries["evaluated_at"],
        mdm_response=mdm_payload,
    )
    assert rec_exact.delay_seconds == exact["expected_delay_seconds"] == 900
    assert rec_exact.age_seconds == exact["expected_age_seconds"] == 2592000
    assert rec_exact.is_stale is exact["expected_is_stale"] is False
    assert rec_exact.timing_state == exact["expected_timing_state"] == "fresh"
    assert list(rec_exact.stale_reasons) == exact["expected_stale_reasons"] == []

    # Idempotent retry with exact same snapshot_id, observed_at, and payload.
    rec_retry = ledger.ingest_managed_snapshot(
        snapshot_id=exact["snapshot_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        platform="ios",
        device_class="iPhone",
        command="InstalledApplicationList",
        enrollment_mode="supervised",
        observed_at=exact["observed_at"],
        ingested_at=exact["ingested_at"],
        evaluated_at=boundaries["evaluated_at"],
        mdm_response=mdm_payload,
    )
    assert rec_retry == rec_exact
    assert len(ledger.snapshots_for_device(tenant_id=tenant_id, device_id=device_id)) == 1

    # Non-mutating re-evaluation 1 second past frozen clock marks it stale.
    later = ledger.evaluate_snapshot_at(
        exact["snapshot_id"], evaluated_at=boundaries["re_evaluated_at_plus_1s"]
    )
    assert later.is_stale is True
    assert later.timing_state == "stale"
    assert "observed_age_exceeded" in later.stale_reasons
    assert ledger.snapshots_for_device(tenant_id=tenant_id, device_id=device_id)[0].is_stale is False

    # 1 second over max_evidence_age_seconds and 1 second over max_report_delay_seconds.
    for key in ("one_second_over_age", "one_second_over_delay"):
        spec = boundaries[key]
        rec = ledger.ingest_managed_snapshot(
            snapshot_id=spec["snapshot_id"],
            tenant_id=tenant_id,
            device_id=device_id,
            platform="ios",
            device_class="iPhone",
            command="InstalledApplicationList",
            enrollment_mode="supervised",
            observed_at=spec["observed_at"],
            ingested_at=spec["ingested_at"],
            evaluated_at=boundaries["evaluated_at"],
            mdm_response=mdm_payload,
        )
        assert rec.delay_seconds == spec["expected_delay_seconds"], key
        assert rec.age_seconds == spec["expected_age_seconds"], key
        assert rec.is_stale is spec["expected_is_stale"] is True, key
        assert rec.timing_state == spec["expected_timing_state"] == "stale", key
        assert spec["expected_reason"] in rec.stale_reasons, key

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_fixed_seed_prng_and_canonical_json_determinism(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    """Verify deterministic canonical JSON & SHA-256 outputs across repeated runs and PRNG shuffles."""
    seq_apps = ST01_FIXTURE["positive_controls"]["out_of_order_delayed_installed_apps"]
    seq_info = ST01_FIXTURE["positive_controls"]["aged_vs_delayed_device_info"]
    seq_byod = ST01_FIXTURE["positive_controls"]["byod_managed_apps_timing"]

    def _run_batch(sequences: list[Mapping[str, Any]]) -> dict[str, Any]:
        ledger = _new_ledger()
        all_records: list[dict[str, Any]] = []
        for seq in sequences:
            recs, _ = _ingest_sequence_with_ticks(
                ledger,
                seq,
                start_tick=int(ST01_FIXTURE["logical_tick_start"]),
                tick_step=int(ST01_FIXTURE["tick_step"]),
            )
            all_records.extend(_snapshot_canonical_projection(r) for r in recs)
        all_records.sort(key=lambda item: item["snapshot_id"])
        return {
            "records": all_records,
            "latest_apps": _snapshot_canonical_projection(
                ledger.latest_snapshot(
                    tenant_id=seq_apps["tenant_id"],
                    device_id=seq_apps["device_id"],
                    command="InstalledApplicationList",
                )
            ),
            "latest_info": _snapshot_canonical_projection(
                ledger.latest_snapshot(
                    tenant_id=seq_info["tenant_id"],
                    device_id=seq_info["device_id"],
                    command="DeviceInformation",
                )
            ),
            "latest_byod": _snapshot_canonical_projection(
                ledger.latest_snapshot(
                    tenant_id=seq_byod["tenant_id"],
                    device_id=seq_byod["device_id"],
                    command="DeviceInformation",
                )
            ),
        }

    baseline = _run_batch([seq_apps, seq_info, seq_byod])
    rerun = _run_batch([seq_apps, seq_info, seq_byod])
    assert _canonical_json(baseline) == _canonical_json(rerun)
    assert _sha256_digest(baseline) == _sha256_digest(rerun)

    # Shuffling distinct-device sequences under fixed PRNG seed preserves identical digests.
    rng = random.Random(int(ST01_FIXTURE["prng_seed"]))
    shuffled_sequences = [seq_apps, seq_info, seq_byod]
    rng.shuffle(shuffled_sequences)
    shuffled_result = _run_batch(shuffled_sequences)
    assert _canonical_json(baseline) == _canonical_json(shuffled_result)
    assert _sha256_digest(baseline) == _sha256_digest(shuffled_result)

    # Shuffling parent surface_cases preserves deterministic per-case canonical evaluation.
    parent_cases = copy.deepcopy(PARENT_FIXTURE["surface_cases"])
    orig_eval = {
        c["case_id"]: V.evaluate_surface_case(c).raw_sha256 for c in parent_cases
    }
    rng_cases = random.Random(int(ST01_FIXTURE["prng_seed"]))
    rng_cases.shuffle(parent_cases)
    shuf_eval = {
        c["case_id"]: V.evaluate_surface_case(c).raw_sha256 for c in parent_cases
    }
    assert _canonical_json(orig_eval) == _canonical_json(shuf_eval)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: fail-closed timing, append-only, grades & boundaries
# ---------------------------------------------------------------------------


def test_st01_negative_controls_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    neg_by_id = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}
    tenant_id = ST01_FIXTURE["identities"]["tenant_a"]
    device_id = ST01_FIXTURE["identities"]["iphone_supervised_id"]
    mdm_payload = copy.deepcopy(
        ST01_FIXTURE["positive_controls"]["out_of_order_delayed_installed_apps"]["snapshots"][0][
            "mdm_response"
        ]
    )

    # 1. Negative timestamp skew fails closed on ingest and re-evaluation.
    ledger = _new_ledger()
    for case in neg_by_id["st01-neg-negative-timestamp-skew"]["cases"]:
        with pytest.raises(V.AppleMobileContractError, match=case["expected_error_match"]):
            ledger.ingest_managed_snapshot(
                snapshot_id=case["snapshot_id"],
                tenant_id=tenant_id,
                device_id=device_id,
                platform="ios",
                device_class="iPhone",
                command="InstalledApplicationList",
                enrollment_mode="supervised",
                observed_at=case["observed_at"],
                ingested_at=case["ingested_at"],
                evaluated_at=case["evaluated_at"],
                mdm_response=mdm_payload,
            )

    # 2. Non-UTC offsets, naive timestamps, and invalid calendar dates fail closed.
    for case in neg_by_id["st01-neg-invalid-utc-timestamps"]["cases"]:
        with pytest.raises(V.AppleMobileContractError, match=case["expected_error_match"]):
            ledger.ingest_managed_snapshot(
                snapshot_id=case["snapshot_id"],
                tenant_id=tenant_id,
                device_id=device_id,
                platform="ios",
                device_class="iPhone",
                command="InstalledApplicationList",
                enrollment_mode="supervised",
                observed_at=case["observed_at"],
                ingested_at=case["ingested_at"],
                evaluated_at=case["evaluated_at"],
                mdm_response=mdm_payload,
            )

    # 3. Append-only overwrite attempts fail closed without mutating original snapshot.
    seed_snap = ST01_FIXTURE["positive_controls"]["out_of_order_delayed_installed_apps"][
        "snapshots"
    ][0]
    ledger.ingest_managed_snapshot(
        snapshot_id=seed_snap["snapshot_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        platform="ios",
        device_class="iPhone",
        command="InstalledApplicationList",
        enrollment_mode="supervised",
        observed_at=seed_snap["observed_at"],
        ingested_at=seed_snap["ingested_at"],
        evaluated_at=FROZEN_CLOCK_UTC,
        mdm_response=seed_snap["mdm_response"],
    )
    overwrite_err = neg_by_id["st01-neg-append-only-overwrite"]["expected_error_match"]
    altered_payload = copy.deepcopy(seed_snap["mdm_response"])
    altered_payload["InstalledApplicationList"] = []
    with pytest.raises(V.AppleMobileContractError, match=overwrite_err):
        ledger.ingest_managed_snapshot(
            snapshot_id=seed_snap["snapshot_id"],
            tenant_id=tenant_id,
            device_id=device_id,
            platform="ios",
            device_class="iPhone",
            command="InstalledApplicationList",
            enrollment_mode="supervised",
            observed_at=seed_snap["observed_at"],
            ingested_at=seed_snap["ingested_at"],
            evaluated_at=FROZEN_CLOCK_UTC,
            mdm_response=altered_payload,
        )
    with pytest.raises(V.AppleMobileContractError, match=overwrite_err):
        ledger.ingest_managed_snapshot(
            snapshot_id=seed_snap["snapshot_id"],
            tenant_id=tenant_id,
            device_id=device_id,
            platform="ios",
            device_class="iPhone",
            command="InstalledApplicationList",
            enrollment_mode="supervised",
            observed_at="2026-01-15T11:44:00Z",
            ingested_at=seed_snap["ingested_at"],
            evaluated_at=FROZEN_CLOCK_UTC,
            mdm_response=seed_snap["mdm_response"],
        )
    with pytest.raises(V.AppleMobileContractError, match="negative_timestamp_skew"):
        ledger.evaluate_snapshot_at(
            seed_snap["snapshot_id"], evaluated_at="2026-01-15T11:46:59Z"
        )
    assert len(ledger.snapshots_for_device(tenant_id=tenant_id, device_id=device_id)) == 1

    # 4. Negative timing thresholds rejected at ledger initialization.
    thresh_ctrl = neg_by_id["st01-neg-negative-timing-thresholds"]
    for cfg in thresh_ctrl["invalid_configs"]:
        with pytest.raises(
            V.AppleMobileContractError, match=thresh_ctrl["expected_error_match"]
        ):
            V.AppleMobileSnapshotLedger(**cfg)

    # 5. Forbidden execution grades fail closed.
    for grade in neg_by_id["st01-neg-forbidden-execution-grades"]["forbidden_grades"]:
        with pytest.raises(V.UnsupportedExecutionGradeError):
            V.validate_execution_grade(grade)

    # 6. Passive-mode device-control and compute commands fail closed.
    base_case = copy.deepcopy(PARENT_FIXTURE["surface_cases"][0])
    for cmd in neg_by_id["st01-neg-passive-mode-device-control"]["forbidden_commands"]:
        bad_case = {**base_case, "command": cmd}
        with pytest.raises(V.PassiveModeViolationError):
            V.evaluate_surface_case(bad_case)

    # 7. Unmanaged sandbox & simulator cases never claim fleet-wide inventory.
    for case in neg_by_id["st01-neg-unmanaged-and-absent-yield-unknown"]["cases"]:
        report = V.evaluate_surface_case(case)
        assert report.coverage_label == case["expected_coverage_label"]
        assert report.status == case["expected_status"]
        assert report.fleet_app_inventory_claimed is False
        assert report.fleet_app_inventory_state == "unknown"
        assert report.installed_applications is None
        assert report.platform_matrix_status == "not-yet-verified"
        assert report.zero_device_control_commands is True
        assert report.passive_discovery_only is True

    # 8. Unsupported inputs are explicitly recorded.
    unsup_ledger = _new_ledger()
    for item in neg_by_id["st01-neg-unsupported-inputs"]["items"]:
        rec = unsup_ledger.record_unsupported(
            item["id"], item["kind"], item["value"], platform=item.get("platform")
        )
        assert rec.status == "unsupported"
        assert rec.reason == item["expected_reason"]
        assert rec.zero_device_control_commands is True
        assert rec.passive_discovery_only is True

    # 9. Hygiene boundary mutations fail validation.
    for mutation in neg_by_id["st01-neg-hygiene-boundary-mutations"]["mutations"]:
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated[mutation["field"]] = mutation["value"]
        errors = _verify_st01_hygiene(mutated)
        assert mutation["expected_error_token"] in errors

    assert _spy_forbid_network_exec_and_sleep == []
