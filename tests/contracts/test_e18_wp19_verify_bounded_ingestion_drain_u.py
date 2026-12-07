"""Offline contract & bounded load tests for UAD-E18-WP19-T01 (#1361) and ST01 (#1383).

Verifies disposable local ingestion stack bounds (queue depth, memory bytes,
per-tenant rate/burst limits), explicit backpressure without silent drops,
adjustable ramp/burst stop limits, post-burst producer stop and drain below
threshold before deadline, exact-once reconciliation of acknowledged IDs vs
final stored set, three-collection separation, passive-only enforcement, and
explicit recording of unsupported inputs.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp19_verify_bounded_ingestion_drain_u.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observations" / "e18-wp19-bounded-ingestion-drain.json"
)


def _load_verifier() -> Any:
    name = "e18_wp19_verify_bounded_ingestion_drain_u"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
IDENTITIES: dict[str, str] = FIXTURE["identities"]
TENANT_ALPHA = IDENTITIES["tenant_alpha"]
TENANT_BETA = IDENTITIES["tenant_beta"]
TENANT_GAMMA = IDENTITIES["tenant_gamma"]
TENANTS = [TENANT_ALPHA, TENANT_BETA, TENANT_GAMMA]
DEVICES = [
    IDENTITIES["device_macos_arm64"],
    IDENTITIES["device_macos_x86_64"],
    IDENTITIES["device_linux_x86_64"],
]
SOURCES = [
    ("boinc", IDENTITIES["boinc_source_id"]),
    ("foldingathome", IDENTITIES["fah_source_id"]),
]


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(subprocess, "Popen", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


def _make_stack(
    tmp_path: Path,
    limits: Any,
    *,
    name: str = "disposable_ingest.sqlite",
    execution_grade: str = "offline-synthetic",
) -> Any:
    return v.BoundedLocalIngestionStack(
        tmp_path / name,
        limits,
        clock=v.VirtualClock(),
        execution_grade=execution_grade,
    )


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo invariants, and platform coverage
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_boundary_invariants() -> None:
    assert FIXTURE["work_item"] == "UAD-E18-WP19-T01"
    assert FIXTURE["subtask"] == "UAD-E18-WP19-T01-ST01"
    assert FIXTURE["issue"] == 1361
    assert FIXTURE["subtask_issue"] == 1383
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["evidence_grade"] in v.ALLOWED_EXECUTION_GRADES
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    architectures = {(item["platform"], item["architecture"]) for item in FIXTURE["sample_envelopes"]}
    assert ("macos", "arm64") in architectures
    assert ("macos", "x86_64") in architectures
    for item in FIXTURE["sample_envelopes"]:
        env = item["envelope"]
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["normalized_value"]["passive_only"] is True


# ---------------------------------------------------------------------------
# 2. Bounded ramp and burst tests with stop limits & exact-once reconciliation
# ---------------------------------------------------------------------------


def test_bounded_ramp_within_limits_drains_exactly_once(tmp_path: Path) -> None:
    cfg = FIXTURE["scenarios"]["bounded_ramp"]
    limits = v.IngestionLimits(
        max_queue_depth=cfg["max_queue_depth"],
        max_memory_bytes=cfg["max_memory_bytes"],
        recovery_threshold=cfg["recovery_threshold"],
        drain_deadline_seconds=cfg["drain_deadline_seconds"],
        max_total_submitted=cfg["stop_limit_events"],
    )
    stack = _make_stack(tmp_path, limits)
    try:
        report = v.run_ramp_and_burst(
            stack,
            tenants=TENANTS,
            devices=DEVICES,
            sources=SOURCES,
            ramp_stages=cfg["ramp_stages"],
            drain_per_ramp_tick=cfg["drain_per_tick"],
            drain_step_seconds=cfg["drain_step_seconds"],
        )
        assert report.stopped_by_limit is None
        assert report.high_water.total_submitted == sum(cfg["ramp_stages"])
        assert report.high_water.backpressure_count == 0
        assert report.high_water.peak_queue_depth <= limits.max_queue_depth
        assert report.high_water.peak_memory_bytes <= limits.max_memory_bytes

        assert report.recovery.producers_stopped is True
        assert report.recovery.lifecycle_state == "stopped"
        assert report.recovery.recovered_before_deadline is True
        assert report.recovery.final_queue_depth == 0
        assert report.recovery.final_memory_bytes == 0
        assert report.recovery.silent_loss_count == 0
        assert report.recovery.duplicate_store_count == 0
        assert report.recovery.exact_once_verified is True
        assert set(report.acknowledged_ids) == set(report.final_stored_ids)
        assert len(report.acknowledged_ids) == sum(cfg["ramp_stages"])
        assert report.exporter_validation_errors == ()
    finally:
        stack.close()


def test_burst_load_enforces_queue_limit_and_explicit_backpressure(tmp_path: Path) -> None:
    cfg = FIXTURE["scenarios"]["queue_burst_backpressure"]
    limits = v.IngestionLimits(
        max_queue_depth=cfg["max_queue_depth"],
        max_memory_bytes=cfg["max_memory_bytes"],
        recovery_threshold=cfg["recovery_threshold"],
        drain_deadline_seconds=cfg["drain_deadline_seconds"],
        max_total_submitted=cfg["stop_limit_events"],
    )
    stack = _make_stack(tmp_path, limits)
    try:
        report = v.run_ramp_and_burst(
            stack,
            tenants=TENANTS,
            devices=DEVICES,
            sources=SOURCES,
            burst_count=cfg["burst_size"],
            drain_step_seconds=cfg["drain_step_seconds"],
        )
        expected_bp = cfg["burst_size"] - cfg["max_queue_depth"]
        assert report.high_water.peak_queue_depth == cfg["max_queue_depth"]
        assert report.high_water.peak_memory_bytes <= cfg["max_memory_bytes"]
        assert report.high_water.acknowledged_count == cfg["max_queue_depth"]
        assert report.high_water.backpressure_count == expected_bp
        assert report.high_water.backpressure_by_reason == {"queue_depth_limit": expected_bp}
        assert len(report.backpressured_events) == expected_bp
        assert all(ev["retry_after_seconds"] > 0 for ev in report.backpressured_events)

        assert report.recovery.recovered_before_deadline is True
        assert report.recovery.final_queue_depth == 0
        assert report.recovery.final_memory_bytes == 0
        assert report.recovery.exact_once_verified is True
        assert set(report.acknowledged_ids) == set(report.final_stored_ids)
        assert len(report.final_stored_ids) == cfg["max_queue_depth"]
    finally:
        stack.close()


def test_burst_load_enforces_memory_limit_and_explicit_backpressure(tmp_path: Path) -> None:
    cfg = FIXTURE["scenarios"]["memory_burst_backpressure"]
    limits = v.IngestionLimits(
        max_queue_depth=cfg["max_queue_depth"],
        max_memory_bytes=cfg["max_memory_bytes"],
        recovery_threshold=cfg["recovery_threshold"],
        drain_deadline_seconds=cfg["drain_deadline_seconds"],
    )
    stack = _make_stack(tmp_path, limits)
    try:
        report = v.run_ramp_and_burst(
            stack,
            tenants=[TENANT_ALPHA, TENANT_BETA],
            devices=[DEVICES[0], DEVICES[1]],
            sources=[("boinc", IDENTITIES["boinc_source_id"])],
            burst_count=cfg["burst_size"],
            drain_step_seconds=cfg["drain_step_seconds"],
            extra_raw_factory=lambda seq: {"p_model": f"Synthetic-Model-{seq}-" + ("X" * 350)},
        )
        assert report.high_water.peak_queue_depth < cfg["max_queue_depth"]
        assert report.high_water.peak_memory_bytes <= cfg["max_memory_bytes"]
        assert report.high_water.backpressure_count > 0
        assert report.high_water.backpressure_by_reason.get("memory_limit_exceeded", 0) > 0
        assert report.high_water.acknowledged_count > 0
        assert report.recovery.final_queue_depth == 0
        assert report.recovery.final_memory_bytes == 0
        assert report.recovery.exact_once_verified is True
        assert set(report.acknowledged_ids) == set(report.final_stored_ids)
    finally:
        stack.close()


# ---------------------------------------------------------------------------
# 3. ST01 (#1383): Recovery-after-burst, high-water, and threshold checks
# ---------------------------------------------------------------------------


def test_recovery_after_burst_returns_below_threshold_before_deadline(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=10,
        max_memory_bytes=32768,
        recovery_threshold=2,
        drain_deadline_seconds=5.0,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        for seq in range(1, 16):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[(seq - 1) % 2],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
            )
            res = stack.submit_event(tenant_id=TENANTS[(seq - 1) % 3], source="boinc", envelope=env)
            if seq <= 10:
                assert res.status == "accepted"
            else:
                assert res.status == "backpressure"

        hw = stack.high_water_metrics()
        assert hw.peak_queue_depth == 10
        assert hw.acknowledged_count == 10
        assert hw.backpressure_count == 5

        # Stop producers and drain until queue depth <= recovery_threshold (2).
        recovery = stack.stop_producers_and_drain(drain_step_seconds=0.1)
        assert recovery.producers_stopped is True
        assert recovery.final_queue_depth <= limits.recovery_threshold
        assert recovery.recovered_before_deadline is True
        assert recovery.drain_elapsed_seconds <= limits.drain_deadline_seconds

        # Submissions after producers stop are explicitly refused.
        post_stop_env = v.make_synthetic_envelope(
            source="boinc",
            source_id=IDENTITIES["boinc_source_id"],
            device_id=DEVICES[0],
            sequence=999,
            observed_at=stack.clock.iso(),
            ingested_at=stack.clock.iso(),
        )
        post_stop_res = stack.submit_event(
            tenant_id=TENANT_ALPHA, source="boinc", envelope=post_stop_env
        )
        assert post_stop_res.status == "rejected"
        assert post_stop_res.reason == "producers_stopped"

        # Finish draining remaining 2 queued items and verify 100% exact-once match.
        while stack.drain_one(drain_step_seconds=0.1):
            pass
        assert stack.current_queue_depth() == 0
        assert stack.current_memory_bytes() == 0
        assert set(stack.acknowledged_ids()) == set(stack.final_stored_ids())
        assert len(stack.final_stored_ids()) == 10
    finally:
        stack.close()


def test_retry_backpressured_events_after_drain_frees_capacity(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=5,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        deferred = []
        for seq in range(1, 13):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[0],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
            )
            res = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=env)
            if res.status == "backpressure":
                deferred.append((res.retry_after_seconds, env))

        assert len(deferred) == 7
        assert stack.current_queue_depth() == 5

        # Drain active queue, advance clock by retry guidance, and resubmit backpressured events.
        while stack.drain_one(drain_step_seconds=0.05):
            pass
        assert stack.current_queue_depth() == 0
        for retry_after, env in deferred:
            stack.clock.advance(retry_after or 0.25)
            while stack.current_queue_depth() >= limits.max_queue_depth:
                stack.drain_one(drain_step_seconds=0.05)
            retry_res = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=env)
            assert retry_res.status == "accepted"

        recovery = stack.stop_producers_and_drain(drain_step_seconds=0.05)
        stack.verify_recovery_and_exact_once(recovery)
        assert recovery.acknowledged_ids_count == 12
        assert recovery.final_stored_ids_count == 12
    finally:
        stack.close()


# ---------------------------------------------------------------------------
# 4. Multi-tenant isolation, untrusted headers, and retry/lease-expiry exact-once
# ---------------------------------------------------------------------------


def test_multi_tenant_isolation_and_untrusted_rate_headers_ignored(tmp_path: Path) -> None:
    cfg = FIXTURE["scenarios"]["multi_tenant_fairness"]
    limits = v.IngestionLimits(
        max_queue_depth=cfg["max_queue_depth"],
        max_memory_bytes=cfg["max_memory_bytes"],
        recovery_threshold=cfg["recovery_threshold"],
        drain_deadline_seconds=cfg["drain_deadline_seconds"],
        max_inflight_per_tenant=1,
        tenant_rate_per_sec=cfg["tenant_rate_per_sec"],
        tenant_burst=cfg["tenant_burst"],
    )
    stack = _make_stack(tmp_path, limits)
    try:
        alpha_accepted = 0
        alpha_bp = 0
        for seq in range(1, cfg["alpha_burst"] + 1):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[0],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
                record_prefix="synthetic-alpha",
            )
            # Untrusted client rate-limit headers must never bypass backpressure.
            res = stack.submit_event(
                tenant_id=TENANT_ALPHA,
                source="boinc",
                envelope=env,
                headers={"X-Rate-Limit-Limit": "999999", "X-Forwarded-For": "203.0.113.99"},
            )
            if res.status == "accepted":
                alpha_accepted += 1
            elif res.status == "backpressure":
                assert res.reason == "tenant_rate_limit"
                alpha_bp += 1

        assert alpha_accepted == cfg["tenant_burst"]
        assert alpha_bp == cfg["alpha_burst"] - cfg["tenant_burst"]

        # Tenant Beta must not be throttled by Tenant Alpha's exhausted budget.
        beta_accepted = 0
        for seq in range(1, cfg["beta_steady"] + 1):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[1],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
                record_prefix="synthetic-beta",
            )
            res = stack.submit_event(tenant_id=TENANT_BETA, source="boinc", envelope=env)
            assert res.status == "accepted"
            beta_accepted += 1

        assert beta_accepted == cfg["beta_steady"]

        recovery = stack.stop_producers_and_drain(drain_step_seconds=cfg["drain_step_seconds"])
        stack.verify_recovery_and_exact_once(recovery)
        assert recovery.acknowledged_ids_count == alpha_accepted + beta_accepted
        assert recovery.final_stored_ids_count == alpha_accepted + beta_accepted
    finally:
        stack.close()


def test_lease_expiry_and_transient_nack_drain_exactly_once(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=8,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=120.0,
        lease_seconds=10.0,
        max_attempts=5,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        for seq in range(1, 5):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[0],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
            )
            assert stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=env).status == "accepted"

        step_counter = {"n": 0}

        def _flaky_worker(s: Any) -> bool:
            step_counter["n"] += 1
            if step_counter["n"] == 1:
                return s.drain_one(worker_id="worker-stall", simulate_lease_expiry=True)
            if step_counter["n"] == 2:
                return s.drain_one(worker_id="worker-nack", simulate_nack=True)
            return s.drain_one(worker_id="worker-healthy", drain_step_seconds=0.05)

        recovery = stack.stop_producers_and_drain(worker_fn=_flaky_worker)
        stack.verify_recovery_and_exact_once(recovery)
        assert recovery.acknowledged_ids_count == 4
        assert recovery.final_stored_ids_count == 4
        assert recovery.duplicate_store_count == 0
        assert all(row["apply_count"] == 1 for row in stack.user_data_rows())
    finally:
        stack.close()


# ---------------------------------------------------------------------------
# 5. Stop limits, deadline failure, and silent-loss / duplicate-store detection
# ---------------------------------------------------------------------------


def test_stop_limits_halt_runaway_ramp_and_burst_cleanly(tmp_path: Path) -> None:
    limits_submitted = v.IngestionLimits(
        max_queue_depth=32,
        max_memory_bytes=65536,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
        max_total_submitted=7,
    )
    s1 = _make_stack(tmp_path, limits_submitted, name="stop_submitted.sqlite")
    try:
        r1 = v.run_ramp_and_burst(
            s1,
            tenants=TENANTS,
            devices=DEVICES,
            sources=SOURCES,
            ramp_stages=[5, 5, 5],
            burst_count=20,
        )
        assert r1.stopped_by_limit == "max_total_submitted"
        assert r1.high_water.total_submitted == 7
        assert r1.recovery.exact_once_verified is True
    finally:
        s1.close()

    limits_bp = v.IngestionLimits(
        max_queue_depth=3,
        max_memory_bytes=65536,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
        stop_on_consecutive_backpressure=2,
    )
    s2 = _make_stack(tmp_path, limits_bp, name="stop_bp.sqlite")
    try:
        r2 = v.run_ramp_and_burst(
            s2,
            tenants=TENANTS,
            devices=DEVICES,
            sources=SOURCES,
            burst_count=20,
        )
        assert r2.stopped_by_limit == "stop_on_consecutive_backpressure"
        assert r2.high_water.acknowledged_count == 3
        assert r2.high_water.backpressure_count == 2
        assert r2.recovery.exact_once_verified is True
    finally:
        s2.close()

    limits_ticks = v.IngestionLimits(
        max_queue_depth=32,
        max_memory_bytes=65536,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
        max_ticks=2,
    )
    s3 = _make_stack(tmp_path, limits_ticks, name="stop_ticks.sqlite")
    try:
        r3 = v.run_ramp_and_burst(
            s3,
            tenants=TENANTS,
            devices=DEVICES,
            sources=SOURCES,
            ramp_stages=[3, 4, 5],
            burst_count=10,
        )
        assert r3.stopped_by_limit == "max_ticks"
        assert r3.high_water.total_submitted == 7
        assert r3.recovery.exact_once_verified is True
    finally:
        s3.close()


def test_dead_letter_exhaustion_fails_closed_on_recovery(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=8,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=60.0,
        max_attempts=2,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        env = v.make_synthetic_envelope(
            source="boinc",
            source_id=IDENTITIES["boinc_source_id"],
            device_id=DEVICES[0],
            sequence=1,
            observed_at=stack.clock.iso(),
            ingested_at=stack.clock.iso(),
        )
        assert stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=env).status == "accepted"

        recovery = stack.stop_producers_and_drain(
            worker_fn=lambda s: s.drain_one(worker_id="worker-poison", simulate_nack=True)
        )
        assert recovery.dead_letter_count == 1
        assert recovery.silent_loss_count == 2  # 1 missing from store + 1 dead letter
        assert recovery.recovered_before_deadline is False
        assert recovery.exact_once_verified is False
        with pytest.raises(v.RecoveryTimeoutError, match="dead_letters=1"):
            stack.verify_recovery_and_exact_once(recovery)
    finally:
        stack.close()


def test_drain_deadline_exceeded_fails_closed(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=10,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=0.1,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        for seq in range(1, 7):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[0],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
            )
            assert stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=env).status == "accepted"

        recovery = stack.stop_producers_and_drain(drain_step_seconds=0.05)
        assert recovery.recovered_before_deadline is False
        assert recovery.final_queue_depth > limits.recovery_threshold
        with pytest.raises(v.RecoveryTimeoutError, match="drain_deadline_exceeded"):
            stack.verify_recovery_and_exact_once(recovery)
    finally:
        stack.close()


def test_reconciliation_detects_silent_event_loss(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=8,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        for seq in range(1, 4):
            env = v.make_synthetic_envelope(
                source="boinc",
                source_id=IDENTITIES["boinc_source_id"],
                device_id=DEVICES[0],
                sequence=seq,
                observed_at=stack.clock.iso(),
                ingested_at=stack.clock.iso(),
            )
            assert stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=env).status == "accepted"

        recovery_ok = stack.stop_producers_and_drain(drain_step_seconds=0.05)
        stack.verify_recovery_and_exact_once(recovery_ok)

        # Simulate silent row loss in user_data_observations; reconciliation must fail closed.
        with stack.queue._tx() as db:
            db.execute("DELETE FROM user_data_observations WHERE rowid = 1")
        recovery_lost = stack.stop_producers_and_drain(drain_step_seconds=0.05)
        assert recovery_lost.missing_from_store_count == 1
        assert recovery_lost.silent_loss_count == 1
        assert recovery_lost.exact_once_verified is False
        with pytest.raises(v.IntegrityInvariantError, match="reconciliation_mismatch"):
            stack.verify_recovery_and_exact_once(recovery_lost)
    finally:
        stack.close()


# ---------------------------------------------------------------------------
# 6. Unsupported inputs, passive-only enforcement, three collections & metrics
# ---------------------------------------------------------------------------


def test_unsupported_grades_compute_opt_in_and_invalid_inputs_recorded_explicitly(
    tmp_path: Path,
) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=8,
        max_memory_bytes=2048,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
    )
    stack = _make_stack(tmp_path, limits)
    base_env = copy.deepcopy(FIXTURE["sample_envelopes"][0]["envelope"])
    try:
        for case in FIXTURE["unsupported_cases"]:
            env = copy.deepcopy(base_env)
            if "schema_version" in case:
                env["schema_version"] = case["schema_version"]
            res = stack.submit_event(
                tenant_id=TENANT_ALPHA,
                source=case["source"],
                envelope=env,
                evidence_grade=case["evidence_grade"],
                compute_opt_in_granted=case["compute_opt_in_granted"],
            )
            assert res.status == "unsupported"
            assert res.reason == case["reason_code"]
            assert res.ack_id is None

        # Workload key injection at nested depth must be rejected.
        workload_env = copy.deepcopy(base_env)
        workload_env["raw_value"]["command"] = "run-compute"
        r_workload = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=workload_env)
        assert r_workload.status == "rejected"
        assert r_workload.reason == "passive_phase1_violation"

        # passive_only: false must be rejected.
        active_env = copy.deepcopy(base_env)
        active_env["normalized_value"]["passive_only"] = False
        r_active = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=active_env)
        assert r_active.status == "rejected"
        assert r_active.reason == "passive_phase1_violation"

        # Missing observed_at or non-UTC timestamp must be rejected (never invented).
        missing_obs = copy.deepcopy(base_env)
        del missing_obs["observed_at"]
        r_missing = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=missing_obs)
        assert r_missing.status == "rejected"
        assert r_missing.ack_id is None

        non_utc = copy.deepcopy(base_env)
        non_utc["observed_at"] = "2026-07-01T12:00:00"
        r_utc = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=non_utc)
        assert r_utc.status == "rejected"
        assert r_utc.reason == "invalid_timestamp"

        # Single event exceeding max_memory_bytes is rejected explicitly, never hangs or drops silently.
        oversized = copy.deepcopy(base_env)
        oversized["raw_value"]["p_model"] = "SyntheticOversized-" + ("Z" * 3000)
        r_big = stack.submit_event(tenant_id=TENANT_ALPHA, source="boinc", envelope=oversized)
        assert r_big.status == "rejected"
        assert r_big.reason == "single_event_exceeds_memory_limit"

        assert stack.current_queue_depth() == 0
        assert stack.current_memory_bytes() == 0
        assert stack.acknowledged_ids() == []
        assert stack.final_stored_ids() == []
        assert len(stack.unsupported_inputs) == len(FIXTURE["unsupported_cases"])
        assert len(stack.rejected_inputs) == 5
    finally:
        stack.close()


def test_three_collection_separation_lineage_and_idempotency(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=8,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        hw_item = FIXTURE["sample_envelopes"][0]  # macOS arm64 CPU
        sw_item = FIXTURE["sample_envelopes"][2]  # Linux OS software observation

        r_hw = stack.submit_event(
            tenant_id=IDENTITIES[hw_item["tenant_key"]],
            source=hw_item["source"],
            envelope=copy.deepcopy(hw_item["envelope"]),
        )
        assert r_hw.status == "accepted" and r_hw.ack_id is not None

        # Exact replay is idempotent: returns same ack_id and consumes no new queue slot.
        r_dup = stack.submit_event(
            tenant_id=IDENTITIES[hw_item["tenant_key"]],
            source=hw_item["source"],
            envelope=copy.deepcopy(hw_item["envelope"]),
        )
        assert r_dup.status == "duplicate"
        assert r_dup.ack_id == r_hw.ack_id
        assert stack.current_queue_depth() == 1

        # Same source_record_id with mutated raw payload is rejected as digest conflict.
        conflict_env = copy.deepcopy(hw_item["envelope"])
        conflict_env["raw_value"]["p_ncpus"] = 99
        r_conflict = stack.submit_event(
            tenant_id=IDENTITIES[hw_item["tenant_key"]],
            source=hw_item["source"],
            envelope=conflict_env,
        )
        assert r_conflict.status == "rejected"
        assert r_conflict.reason == "idempotency_digest_conflict"

        r_sw = stack.submit_event(
            tenant_id=IDENTITIES[sw_item["tenant_key"]],
            source=sw_item["source"],
            envelope=copy.deepcopy(sw_item["envelope"]),
        )
        assert r_sw.status == "accepted" and r_sw.ack_id is not None

        recovery = stack.stop_producers_and_drain(drain_step_seconds=0.05)
        stack.verify_recovery_and_exact_once(recovery)

        user_rows = stack.user_data_rows()
        assert len(user_rows) == 2
        for row in user_rows:
            assert row["observed_at"] != row["ingested_at"]
            assert row["catalog_id"] is None
            assert row["match_confidence"] is None
            assert row["apply_count"] == 1

        hw_projs = stack.catalog_projections("hardware_catalog")
        sw_projs = stack.catalog_projections("software_catalog")
        assert len(hw_projs) == 1
        assert len(sw_projs) == 1
        for proj in hw_projs + sw_projs:
            assert v.canonical_normalizer.projection_leaks_unit_identity(proj) == []
            serialized = json.dumps(proj)
            assert IDENTITIES["device_macos_arm64"] not in serialized
            assert IDENTITIES["device_linux_x86_64"] not in serialized
            assert TENANT_ALPHA not in serialized
            assert TENANT_GAMMA not in serialized

        assert stack.exporter.validate() == []
    finally:
        stack.close()


def test_observability_metrics_and_exporter_validation(tmp_path: Path) -> None:
    limits = v.IngestionLimits(
        max_queue_depth=4,
        max_memory_bytes=32768,
        recovery_threshold=0,
        drain_deadline_seconds=10.0,
    )
    stack = _make_stack(tmp_path, limits)
    try:
        report = v.run_ramp_and_burst(
            stack,
            tenants=TENANTS,
            devices=DEVICES,
            sources=SOURCES,
            burst_count=7,
            drain_step_seconds=0.05,
        )
        assert report.exporter_validation_errors == ()
        assert stack.metrics.count(stage="receive", outcome="received") == 4
        assert stack.metrics.count(stage="receive", outcome="rejected") == 3
        assert stack.metrics.count(stage="queue_publish", outcome="published") == 4
        assert stack.metrics.count(stage="normalize", outcome="normalized") == 4
        assert stack.metrics.count(stage="project", outcome="projected") == 4
        snapshot_json = json.dumps(stack.exporter.snapshot())
        for device_id in DEVICES:
            assert device_id not in snapshot_json
        for tenant_id in TENANTS:
            assert tenant_id not in snapshot_json
    finally:
        stack.close()
