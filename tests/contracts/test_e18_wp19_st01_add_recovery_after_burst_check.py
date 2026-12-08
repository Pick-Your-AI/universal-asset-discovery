"""Offline ST01 contract tests for recovery-after-burst verification (UAD-E18-WP19-T01-ST01, #1383).

Exercises the parent T01 bounded ingestion and drain verifier
(`tests/contracts/e18_wp19_verify_bounded_ingestion_drain_u.py`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp19-st01/add_recovery_after_burst_check.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Stopping fixture producers after ramp/burst overload, observing queue drain
    below `recovery_threshold` before `drain_deadline_seconds`, and verifying
    high-water, recovery, and exact-once reconciliation metrics with zero silent
    event loss.
  - Fixed integer PRNG seed (`20260115`) and canonical sorted JSON + SHA-256
    determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed negative controls: deadline exceeded, stalled lease expiry,
    dead-letter exhaustion, silent store row deletion, unexpected store row
    injection, duplicate apply-count tampering, post-stop submissions,
    unsupported execution grades/sources/schemas, passive-boundary violations,
    idempotency conflicts, untrusted rate-limit header bypasses, oversized events,
    invalid limit configurations, and hygiene boundary mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import asdict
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp19_verify_bounded_ingestion_drain_u.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp19-st01"
    / "add_recovery_after_burst_check.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP19-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp19_st01_parent_verifier"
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
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
FROZEN_EPOCH_SECONDS: float = float(ST01_FIXTURE["frozen_epoch_seconds"])
PRNG_SEED: int = int(ST01_FIXTURE["prng_seed"])
ALT_PRNG_SEED: int = int(ST01_FIXTURE["alternate_prng_seed"])

IDENTITIES: dict[str, Any] = ST01_FIXTURE["identities"]
TENANTS: list[str] = list(IDENTITIES["tenants"])
DEVICES: list[dict[str, Any]] = list(IDENTITIES["devices"])
DEVICE_IDS: list[str] = [d["device_id"] for d in DEVICES]
SOURCES: list[tuple[str, str]] = [(s["source"], s["source_id"]) for s in IDENTITIES["sources"]]


class TickingVirtualClock(V.VirtualClock):
    """Frozen-origin virtual clock recording monotonic logical ticks on every advance."""

    def __init__(
        self,
        initial: float = FROZEN_EPOCH_SECONDS,
        *,
        start_tick: int = int(ST01_FIXTURE["logical_tick_start"]),
        tick_step: int = int(ST01_FIXTURE["tick_step"]),
    ) -> None:
        super().__init__(initial=initial)
        self.tick = start_tick
        self._tick_step = tick_step
        self.tick_history: list[int] = [start_tick]

    def advance(self, seconds: float) -> float:
        out = super().advance(seconds)
        self.tick += self._tick_step
        self.tick_history.append(self.tick)
        return out


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only, PII-free, passive-only, and approval boundaries."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    return errors


def _make_stack(
    tmp_path: Path,
    limits_cfg: Mapping[str, Any],
    *,
    name: str = "st01_disposable.sqlite",
) -> tuple[Any, TickingVirtualClock]:
    """Create a disposable local ingestion stack wired to the frozen ticking clock."""
    clock = TickingVirtualClock()
    limits = V.IngestionLimits(**limits_cfg)
    stack = V.BoundedLocalIngestionStack(
        tmp_path / name,
        limits,
        clock=clock,
        execution_grade="offline-synthetic",
    )
    return stack, clock


def _make_envelope(
    clock: TickingVirtualClock,
    *,
    seq: int,
    source_idx: int = 0,
    device_idx: int = 0,
    record_prefix: str = "synthetic-e18-wp19-st01",
    extra_raw: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build a deterministic synthetic v1 envelope at the current logical clock."""
    src_cfg = IDENTITIES["sources"][source_idx % len(IDENTITIES["sources"])]
    dev_id = DEVICE_IDS[device_idx % len(DEVICE_IDS)]
    observed_at = clock.iso()
    clock.advance(0.001)
    ingested_at = clock.iso()
    env = V.make_synthetic_envelope(
        source=src_cfg["source"],
        source_id=src_cfg["source_id"],
        device_id=dev_id,
        sequence=seq,
        observed_at=observed_at,
        ingested_at=ingested_at,
        field_name=src_cfg["field_name"],
        value=src_cfg["value"],
        extra_raw=extra_raw,
        record_prefix=record_prefix,
    )
    return src_cfg["source"], env


def _scenario_by_id(scenario_id: str) -> dict[str, Any]:
    for sc in ST01_FIXTURE["positive_scenarios"]:
        if sc["scenario_id"] == scenario_id:
            return copy.deepcopy(sc)
    raise AssertionError(f"Unknown scenario_id: {scenario_id}")


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any network, subprocess, shell exec, or time.sleep is attempted."""
    calls: list[str] = []

    def _deny(label: str) -> Any:
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            calls.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(subprocess, "run", _deny("subprocess.run"))
    monkeypatch.setattr(subprocess, "Popen", _deny("subprocess.Popen"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _deny("time.sleep"))
    return calls


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, frozen clock origin, and repository boundary invariants
# ---------------------------------------------------------------------------


def test_st01_fixture_hygiene_and_repository_invariants(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    assert SPEC_PATH.is_file()
    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP19-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP19-T01"
    assert ST01_FIXTURE["issue"] == 1383
    assert ST01_FIXTURE["parent_issue"] == 1361
    assert ST01_FIXTURE["evidence_grade"] in V.ALLOWED_EXECUTION_GRADES
    assert ST01_FIXTURE["actual_environment"] == "offline"
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    # Repo structure invariants enforced by preflight gates.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    # Frozen UTC clock starts exactly at 2026-01-15T12:00:00Z with logical tick 0.
    clock = TickingVirtualClock()
    assert clock.iso() == FROZEN_CLOCK_UTC
    assert clock.tick == 0
    assert clock.tick_history == [0]

    # Multi-platform synthetic coverage includes macOS arm64, macOS x86_64, Linux x86_64.
    platforms = {(d["platform"], d["architecture"]) for d in DEVICES}
    assert ("macos", "arm64") in platforms
    assert ("macos", "x86_64") in platforms
    assert ("linux", "x86_64") in platforms
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 2. Positive controls: producer stop, high-water, drain below threshold & exact-once
# ---------------------------------------------------------------------------


def test_st01_pos_queue_burst_stops_producers_and_recovers_below_threshold(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    sc = _scenario_by_id("st01-pos-queue-burst-recovery-threshold-nonzero")
    exp = sc["expected"]
    stack, clock = _make_stack(tmp_path, sc["limits"], name="pos_queue_burst.sqlite")
    try:
        for seq in range(1, sc["burst_count"] + 1):
            src, env = _make_envelope(
                clock,
                seq=seq,
                source_idx=seq - 1,
                device_idx=seq - 1,
                record_prefix="st01-qburst",
            )
            res = stack.submit_event(
                tenant_id=TENANTS[(seq - 1) % len(TENANTS)],
                source=src,
                envelope=env,
            )
            if seq <= sc["limits"]["max_queue_depth"]:
                assert res.status == "accepted"
                assert res.ack_id is not None
            else:
                assert res.status == "backpressure"
                assert res.reason == "queue_depth_limit"
                assert res.retry_after_seconds is not None and res.retry_after_seconds > 0

        hw = stack.high_water_metrics()
        assert hw.peak_queue_depth == exp["peak_queue_depth"]
        assert hw.acknowledged_count == exp["acknowledged_count"]
        assert hw.backpressure_count == exp["backpressure_count"]
        assert hw.backpressure_by_reason == exp["backpressure_by_reason"]

        # Stop fixture producers and drain until queue depth <= recovery_threshold (2).
        recovery = stack.stop_producers_and_drain(drain_step_seconds=sc["drain_step_seconds"])
        assert recovery.producers_stopped is True
        assert recovery.recovery_threshold == exp["recovery_threshold"]
        assert recovery.final_queue_depth <= exp["recovery_threshold"]
        assert recovery.recovered_before_deadline is True
        assert recovery.drain_elapsed_seconds <= sc["limits"]["drain_deadline_seconds"]
        assert recovery.dead_letter_count == exp["dead_letter_count"]
        assert recovery.lifecycle_state == "stopped"

        # Any late producer submission after stop must fail closed.
        _, late_env = _make_envelope(clock, seq=999, record_prefix="st01-late")
        late_res = stack.submit_event(tenant_id=TENANTS[0], source="boinc", envelope=late_env)
        assert late_res.status == "rejected"
        assert late_res.reason == "producers_stopped"

        # Drain remaining queued items below threshold and verify zero silent event loss.
        while stack.drain_one(drain_step_seconds=sc["drain_step_seconds"]):
            pass
        final_rec = stack.stop_producers_and_drain(drain_step_seconds=sc["drain_step_seconds"])
        stack.verify_recovery_and_exact_once(final_rec)
        assert final_rec.final_queue_depth == 0
        assert final_rec.final_memory_bytes == 0
        assert final_rec.silent_loss_count == exp["silent_loss_count"]
        assert final_rec.exact_once_verified is exp["exact_once_verified"]
        assert set(stack.acknowledged_ids()) == set(stack.final_stored_ids())
        assert len(stack.final_stored_ids()) == exp["acknowledged_count"]
        assert stack.exporter.validate() == []
        assert clock.tick_history == list(range(len(clock.tick_history)))
        assert _spy_forbid_network_exec_and_sleep == []
    finally:
        stack.close()


def test_st01_pos_memory_burst_recovery_and_three_collection_isolation(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    sc = _scenario_by_id("st01-pos-memory-burst-recovery-zero-threshold")
    exp = sc["expected"]
    stack, _clock = _make_stack(tmp_path, sc["limits"], name="pos_mem_burst.sqlite")
    try:
        pad = "X" * int(sc["payload_pad_len"])
        report = V.run_ramp_and_burst(
            stack,
            tenants=TENANTS,
            devices=DEVICE_IDS,
            sources=SOURCES,
            burst_count=sc["burst_count"],
            drain_step_seconds=sc["drain_step_seconds"],
            extra_raw_factory=lambda seq: {"p_model": f"Synthetic-MemBurst-{seq}-{pad}"},
        )
        assert report.high_water.peak_queue_depth < sc["limits"]["max_queue_depth"]
        assert report.high_water.peak_memory_bytes <= sc["limits"]["max_memory_bytes"]
        assert report.high_water.backpressure_count >= exp["min_backpressure_count"]
        assert report.high_water.backpressure_by_reason.get(exp["backpressure_reason"], 0) > 0

        assert report.recovery.producers_stopped is True
        assert report.recovery.recovered_before_deadline is True
        assert report.recovery.final_queue_depth == 0
        assert report.recovery.final_memory_bytes == 0
        assert report.recovery.silent_loss_count == exp["silent_loss_count"]
        assert report.recovery.dead_letter_count == exp["dead_letter_count"]
        assert report.recovery.exact_once_verified is True
        assert set(report.acknowledged_ids) == set(report.final_stored_ids)
        assert report.exporter_validation_errors == ()

        # Verify three-collection separation: unit-specific records in user_data only.
        for row in stack.user_data_rows():
            assert row["catalog_id"] is None
            assert row["match_confidence"] is None
            assert row["apply_count"] == 1
        hw_projs = stack.catalog_projections("hardware_catalog")
        sw_projs = stack.catalog_projections("software_catalog")
        assert len(hw_projs) + len(sw_projs) > 0
        for proj in hw_projs + sw_projs:
            assert V.canonical_normalizer.projection_leaks_unit_identity(proj) == []
            serialized = _canonical_json(proj)
            for tenant_id in TENANTS:
                assert tenant_id not in serialized
            for device_id in DEVICE_IDS:
                assert device_id not in serialized
        assert _spy_forbid_network_exec_and_sleep == []
    finally:
        stack.close()


def test_st01_pos_ramp_plus_burst_retry_drains_all_deferred_events(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    sc = _scenario_by_id("st01-pos-ramp-plus-burst-recovery-and-retry")
    exp = sc["expected"]
    stack, clock = _make_stack(tmp_path, sc["limits"], name="pos_ramp_retry.sqlite")
    try:
        seq = 0
        deferred: list[tuple[float, str, str, dict[str, Any]]] = []

        def _submit_one() -> None:
            nonlocal seq
            seq += 1
            tenant_id = TENANTS[(seq - 1) % len(TENANTS)]
            src, env = _make_envelope(
                clock,
                seq=seq,
                source_idx=seq - 1,
                device_idx=seq - 1,
                record_prefix="st01-ramp-retry",
            )
            res = stack.submit_event(tenant_id=tenant_id, source=src, envelope=env)
            if res.status == "backpressure":
                deferred.append((float(res.retry_after_seconds or 0.25), tenant_id, src, env))
            else:
                assert res.status == "accepted"

        for stage_count in sc["ramp_stages"]:
            for _ in range(stage_count):
                _submit_one()
            for _ in range(sc["drain_per_ramp_tick"]):
                stack.drain_one(drain_step_seconds=sc["drain_step_seconds"])

        for _ in range(sc["burst_count"]):
            _submit_one()

        assert stack.total_submitted == exp["total_submitted_initial"]
        assert len(deferred) >= exp["min_backpressure_count"]
        assert stack.peak_queue_depth <= sc["limits"]["max_queue_depth"]

        # Drain active queue below threshold before retrying deferred events.
        while stack.current_queue_depth() > sc["limits"]["recovery_threshold"]:
            assert stack.drain_one(drain_step_seconds=sc["drain_step_seconds"])

        for retry_after, tenant_id, src, env in deferred:
            clock.advance(retry_after)
            while stack.current_queue_depth() >= sc["limits"]["max_queue_depth"]:
                stack.drain_one(drain_step_seconds=sc["drain_step_seconds"])
            retry_res = stack.submit_event(tenant_id=tenant_id, source=src, envelope=env)
            assert retry_res.status == "accepted"

        recovery = stack.stop_producers_and_drain(drain_step_seconds=sc["drain_step_seconds"])
        assert recovery.producers_stopped is True
        assert recovery.final_queue_depth <= sc["limits"]["recovery_threshold"]
        assert recovery.recovered_before_deadline is True

        while stack.drain_one(drain_step_seconds=sc["drain_step_seconds"]):
            pass
        final_rec = stack.stop_producers_and_drain(drain_step_seconds=sc["drain_step_seconds"])
        stack.verify_recovery_and_exact_once(final_rec)
        assert final_rec.recovered_before_deadline is True
        assert final_rec.silent_loss_count == exp["silent_loss_count"]
        assert final_rec.acknowledged_ids_count == exp["total_stored_after_retry"]
        assert final_rec.final_stored_ids_count == exp["total_stored_after_retry"]
        assert _spy_forbid_network_exec_and_sleep == []
    finally:
        stack.close()


# ---------------------------------------------------------------------------
# 3. PRNG seed & canonical sorted JSON SHA-256 determinism
# ---------------------------------------------------------------------------


def _run_seeded_recovery(
    tmp_path: Path,
    *,
    seed: int,
    run_label: str,
) -> dict[str, Any]:
    sc = _scenario_by_id("st01-pos-seeded-prng-interleaved-recovery")
    stack, clock = _make_stack(tmp_path, sc["limits"], name=f"seeded_{run_label}.sqlite")
    try:
        rng = random.Random(seed)
        indices = list(range(1, sc["event_count"] + 1))
        rng.shuffle(indices)

        for seq in indices:
            tenant_id = TENANTS[rng.randrange(len(TENANTS))]
            source_idx = rng.randrange(len(SOURCES))
            device_idx = rng.randrange(len(DEVICE_IDS))
            src, env = _make_envelope(
                clock,
                seq=seq,
                source_idx=source_idx,
                device_idx=device_idx,
                record_prefix=f"st01-seed-{seed}",
            )
            res = stack.submit_event(tenant_id=tenant_id, source=src, envelope=env)
            assert res.status in {"accepted", "backpressure"}
            if res.status == "backpressure":
                # Drain one slot deterministically, advance retry window, and resubmit.
                stack.drain_one(drain_step_seconds=sc["drain_step_seconds"])
                clock.advance(float(res.retry_after_seconds or 0.25))
                retry_res = stack.submit_event(tenant_id=tenant_id, source=src, envelope=env)
                assert retry_res.status == "accepted"

        # Inject deterministic transient nack and lease expiry during drain.
        worker_step = {"n": 0}

        def _seeded_worker(s: Any) -> bool:
            worker_step["n"] += 1
            if worker_step["n"] == 1:
                return s.drain_one(worker_id="worker-st01-stall", simulate_lease_expiry=True)
            if worker_step["n"] == 2:
                return s.drain_one(worker_id="worker-st01-nack", simulate_nack=True)
            return s.drain_one(
                worker_id="worker-st01-healthy",
                drain_step_seconds=sc["drain_step_seconds"],
            )

        high_water = stack.high_water_metrics()
        recovery = stack.stop_producers_and_drain(worker_fn=_seeded_worker)
        stack.verify_recovery_and_exact_once(recovery)
        assert stack.exporter.validate() == []

        return {
            "seed": seed,
            "frozen_clock_utc": FROZEN_CLOCK_UTC,
            "tick_count": len(clock.tick_history),
            "high_water": asdict(high_water),
            "recovery": asdict(recovery),
            "acknowledged_ids": stack.acknowledged_ids(),
            "final_stored_ids": stack.final_stored_ids(),
            "metrics_snapshot": stack.exporter.snapshot(),
        }
    finally:
        stack.close()


def test_st01_seeded_prng_canonical_json_sha256_determinism(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    bundle_a = _run_seeded_recovery(tmp_path, seed=PRNG_SEED, run_label="a")
    bundle_b = _run_seeded_recovery(tmp_path, seed=PRNG_SEED, run_label="b")
    bundle_alt = _run_seeded_recovery(tmp_path, seed=ALT_PRNG_SEED, run_label="alt")

    assert _canonical_json(bundle_a) == _canonical_json(bundle_b)
    assert _sha256_digest(bundle_a) == _sha256_digest(bundle_b)
    assert bundle_a["recovery"]["silent_loss_count"] == 0
    assert bundle_a["recovery"]["exact_once_verified"] is True
    assert bundle_a["recovery"]["recovered_before_deadline"] is True

    # Alternate seed produces distinct deterministic event ordering and digest.
    assert _sha256_digest(bundle_a) != _sha256_digest(bundle_alt)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 4. Fail-closed negative controls (deadline, loss, tampering, boundaries)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(
    control: Mapping[str, Any],
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    kind = control["kind"]
    db_name = f"{control['control_id']}.sqlite"

    if kind == "recovery_timeout":
        stack, clock = _make_stack(tmp_path, control["limits"], name=db_name)
        try:
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                assert stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env).status == "accepted"
            recovery = stack.stop_producers_and_drain(
                drain_step_seconds=control["drain_step_seconds"]
            )
            assert recovery.recovered_before_deadline is False
            assert recovery.final_queue_depth > control["limits"]["recovery_threshold"]
            with pytest.raises(V.RecoveryTimeoutError) as exc_info:
                stack.verify_recovery_and_exact_once(recovery)
            assert exc_info.value.code == control["expected_error_code"]
        finally:
            stack.close()

    elif kind == "stalled_lease_timeout":
        stack, clock = _make_stack(tmp_path, control["limits"], name=db_name)
        try:
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                assert stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env).status == "accepted"
            recovery = stack.stop_producers_and_drain(
                worker_fn=lambda s: s.drain_one(
                    worker_id="worker-stalled", simulate_lease_expiry=True
                )
            )
            assert recovery.recovered_before_deadline is False
            assert recovery.final_queue_depth > control["limits"]["recovery_threshold"]
            with pytest.raises(V.RecoveryTimeoutError) as exc_info:
                stack.verify_recovery_and_exact_once(recovery)
            assert exc_info.value.code == control["expected_error_code"]
        finally:
            stack.close()

    elif kind == "dead_letter_exhaustion":
        stack, clock = _make_stack(tmp_path, control["limits"], name=db_name)
        try:
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                assert stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env).status == "accepted"
            recovery = stack.stop_producers_and_drain(
                worker_fn=lambda s: s.drain_one(worker_id="worker-poison", simulate_nack=True)
            )
            assert recovery.dead_letter_count >= control["expected_min_dead_letters"]
            assert recovery.silent_loss_count >= control["expected_min_silent_loss"]
            assert recovery.recovered_before_deadline is False
            assert recovery.exact_once_verified is False
            with pytest.raises(V.RecoveryTimeoutError) as exc_info:
                stack.verify_recovery_and_exact_once(recovery)
            assert exc_info.value.code == control["expected_error_code"]
        finally:
            stack.close()

    elif kind == "silent_store_delete":
        stack, clock = _make_stack(tmp_path, control["limits"], name=db_name)
        try:
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                assert stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env).status == "accepted"
            ok_rec = stack.stop_producers_and_drain(drain_step_seconds=control["drain_step_seconds"])
            stack.verify_recovery_and_exact_once(ok_rec)

            with stack.queue._tx() as db:
                db.execute("DELETE FROM user_data_observations WHERE rowid = 1")
            tampered_rec = stack.stop_producers_and_drain(
                drain_step_seconds=control["drain_step_seconds"]
            )
            assert tampered_rec.missing_from_store_count == control["expected_missing_from_store_count"]
            assert tampered_rec.silent_loss_count == control["expected_silent_loss_count"]
            assert tampered_rec.exact_once_verified is False
            with pytest.raises(V.IntegrityInvariantError) as exc_info:
                stack.verify_recovery_and_exact_once(tampered_rec)
            assert exc_info.value.code == control["expected_error_code"]
        finally:
            stack.close()

    elif kind == "unexpected_store_insert":
        stack, clock = _make_stack(tmp_path, control["limits"], name=db_name)
        try:
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                assert stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env).status == "accepted"
            ok_rec = stack.stop_producers_and_drain(drain_step_seconds=control["drain_step_seconds"])
            stack.verify_recovery_and_exact_once(ok_rec)

            with stack.queue._tx() as db:
                db.execute(
                    """
                    INSERT INTO user_data_observations (
                        envelope_id, tenant_id, device_id, source_id, source_record_id,
                        observation_id, source_namespace, observed_at, ingested_at,
                        raw_sha256, raw_value_json, normalized_value_json,
                        catalog_id, match_confidence, apply_count, stored_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, ?)
                    """,
                    (
                        "19000000-0000-4000-8000-999999999999",
                        TENANTS[0],
                        DEVICE_IDS[0],
                        IDENTITIES["sources"][0]["source_id"],
                        "synthetic-unexpected-row-001",
                        "19000000-0000-4000-8000-888888888888",
                        "boinc",
                        FROZEN_CLOCK_UTC,
                        FROZEN_CLOCK_UTC,
                        "sha256:synthetic-unexpected-digest",
                        "{}",
                        "{}",
                        FROZEN_EPOCH_SECONDS,
                    ),
                )
            tampered_rec = stack.stop_producers_and_drain(
                drain_step_seconds=control["drain_step_seconds"]
            )
            assert (
                tampered_rec.unexpected_in_store_count
                == control["expected_unexpected_in_store_count"]
            )
            assert tampered_rec.exact_once_verified is False
            with pytest.raises(V.IntegrityInvariantError) as exc_info:
                stack.verify_recovery_and_exact_once(tampered_rec)
            assert exc_info.value.code == control["expected_error_code"]
        finally:
            stack.close()

    elif kind == "duplicate_apply_count":
        stack, clock = _make_stack(tmp_path, control["limits"], name=db_name)
        try:
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                assert stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env).status == "accepted"
            ok_rec = stack.stop_producers_and_drain(drain_step_seconds=control["drain_step_seconds"])
            stack.verify_recovery_and_exact_once(ok_rec)

            with stack.queue._tx() as db:
                db.execute("UPDATE user_data_observations SET apply_count = 2 WHERE rowid = 1")
            tampered_rec = stack.stop_producers_and_drain(
                drain_step_seconds=control["drain_step_seconds"]
            )
            assert tampered_rec.duplicate_store_count >= control["expected_min_duplicate_store_count"]
            assert tampered_rec.exact_once_verified is False
            with pytest.raises(V.IntegrityInvariantError) as exc_info:
                stack.verify_recovery_and_exact_once(tampered_rec)
            assert exc_info.value.code == control["expected_error_code"]
        finally:
            stack.close()

    elif kind == "submission_after_stop":
        stack, clock = _make_stack(
            tmp_path,
            {"max_queue_depth": 4, "max_memory_bytes": 16384},
            name=db_name,
        )
        try:
            stack.stop_producers_and_drain()
            src, env = _make_envelope(clock, seq=1, record_prefix=control["control_id"])
            res = stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env)
            assert res.status == control["expected_status"]
            assert res.reason == control["expected_reason"]
            assert res.ack_id is None
        finally:
            stack.close()

    elif kind == "submit_rejection":
        stack, clock = _make_stack(
            tmp_path,
            {"max_queue_depth": 4, "max_memory_bytes": 16384},
            name=db_name,
        )
        try:
            _, env = _make_envelope(clock, seq=1, record_prefix=control["control_id"])
            if "schema_version" in control:
                env["schema_version"] = control["schema_version"]
            res = stack.submit_event(
                tenant_id=TENANTS[0],
                source=control["source"],
                envelope=env,
                evidence_grade=control["evidence_grade"],
                compute_opt_in_granted=control["compute_opt_in_granted"],
            )
            assert res.status == control["expected_status"]
            assert res.reason == control["expected_reason"]
            assert res.ack_id is None
            assert stack.current_queue_depth() == 0
        finally:
            stack.close()

    elif kind == "envelope_mutation_rejection":
        stack, clock = _make_stack(
            tmp_path,
            {"max_queue_depth": 4, "max_memory_bytes": 2048},
            name=db_name,
        )
        try:
            src, env = _make_envelope(clock, seq=1, record_prefix=control["control_id"])
            mutation = control["mutation"]
            if mutation == "inject_workload_key":
                env["raw_value"]["workload"] = "active-compute"
            elif mutation == "disable_passive_only":
                env["normalized_value"]["passive_only"] = False
            elif mutation == "non_utc_observed_at":
                env["observed_at"] = "2026-01-15T12:00:00"
            elif mutation == "oversized_payload":
                env["raw_value"]["p_model"] = "SyntheticOversized-" + ("Z" * 3000)
            else:
                raise AssertionError(f"Unknown envelope mutation: {mutation}")
            res = stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env)
            assert res.status == control["expected_status"]
            assert res.reason == control["expected_reason"]
            assert res.ack_id is None
            assert stack.current_queue_depth() == 0
        finally:
            stack.close()

    elif kind == "idempotency_conflict":
        stack, clock = _make_stack(
            tmp_path,
            {"max_queue_depth": 4, "max_memory_bytes": 16384},
            name=db_name,
        )
        try:
            src, env = _make_envelope(clock, seq=1, record_prefix=control["control_id"])
            r_ok = stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=env)
            assert r_ok.status == "accepted"

            mutated = copy.deepcopy(env)
            mutated["raw_value"]["p_ncpus"] = 128
            r_conflict = stack.submit_event(tenant_id=TENANTS[0], source=src, envelope=mutated)
            assert r_conflict.status == control["expected_status"]
            assert r_conflict.reason == control["expected_reason"]
            assert r_conflict.ack_id is None
            assert stack.current_queue_depth() == 1
        finally:
            stack.close()

    elif kind == "rate_limit_header_bypass":
        stack, clock = _make_stack(
            tmp_path,
            {
                "max_queue_depth": 16,
                "max_memory_bytes": 32768,
                "tenant_rate_per_sec": control["tenant_rate_per_sec"],
                "tenant_burst": control["tenant_burst"],
            },
            name=db_name,
        )
        try:
            accepted = 0
            backpressured = 0
            for seq in range(1, control["burst_count"] + 1):
                src, env = _make_envelope(clock, seq=seq, record_prefix=control["control_id"])
                res = stack.submit_event(
                    tenant_id=TENANTS[0],
                    source=src,
                    envelope=env,
                    headers={"X-Rate-Limit-Limit": "999999", "X-Forwarded-For": "203.0.113.42"},
                )
                if res.status == "accepted":
                    accepted += 1
                else:
                    assert res.status == "backpressure"
                    assert res.reason == control["expected_reason"]
                    backpressured += 1
            assert accepted == control["expected_accepted"]
            assert backpressured == control["expected_backpressure"]
        finally:
            stack.close()

    else:
        raise AssertionError(f"Unknown negative control kind: {kind}")

    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["invalid_limits_configs"],
    ids=[c["case_id"] for c in ST01_FIXTURE["invalid_limits_configs"]],
)
def test_st01_invalid_limits_configurations_fail_closed(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    with pytest.raises(ValueError):
        V.IngestionLimits(**case["kwargs"])
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "mutation",
    ST01_FIXTURE["hygiene_boundary_mutations"],
    ids=[m["field"] for m in ST01_FIXTURE["hygiene_boundary_mutations"]],
)
def test_st01_hygiene_boundary_mutations_fail_closed(
    mutation: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    mutated = copy.deepcopy(ST01_FIXTURE)
    mutated[mutation["field"]] = mutation["value"]
    errors = _verify_st01_hygiene(mutated)
    assert mutation["expected_error"] in errors
    assert _spy_forbid_network_exec_and_sleep == []
