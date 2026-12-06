"""Offline tests for the agent lifecycle state machine contract (#296)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGES_DIR = REPO_ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_lifecycle import (  # noqa: E402
    AgentLifecycle,
    DrainCrash,
    LifecycleError,
    LifecycleState,
)

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e03" / "lifecycle.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _ready_lifecycle() -> AgentLifecycle:
    lifecycle = AgentLifecycle()
    lifecycle.start()
    lifecycle.ready()
    return lifecycle


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["package"] == "uad_lifecycle"
    assert set(fixture["states"]) == {s.value for s in LifecycleState}
    assert fixture["operations"] == ["start", "ready", "drain", "suspend", "teardown"]


def test_double_start_is_rejected() -> None:
    lifecycle = AgentLifecycle()
    lifecycle.start()
    try:
        lifecycle.start()
    except LifecycleError:
        pass
    else:
        raise AssertionError("double start must raise LifecycleError")


def test_cancel_during_io_preserves_buffer_and_state() -> None:
    lifecycle = _ready_lifecycle()
    lifecycle.ingest({"record": "allowed"}, allowed=True)
    lifecycle.ingest({"record": "pending"}, allowed=False)

    result = lifecycle.cancel_during_io()

    assert result.state is LifecycleState.SUSPENDED
    assert result.in_flight_intact is True
    assert result.preserved == ({"record": "allowed"},)
    assert lifecycle.state is LifecycleState.SUSPENDED


def test_drain_crash_recovers_deterministically() -> None:
    lifecycle = _ready_lifecycle()
    lifecycle.ingest({"n": 1}, allowed=True)
    lifecycle.ingest({"n": 2}, allowed=True)
    lifecycle.ingest({"n": 3}, allowed=False)

    snapshot = lifecycle.snapshot()

    try:
        lifecycle.drain(crash_after=1)
    except DrainCrash:
        pass
    else:
        raise AssertionError("drain(crash_after=...) must raise DrainCrash")

    # Restart recovery from the snapshot is deterministic: same state + buffer.
    recovered = AgentLifecycle.restore(snapshot)
    assert recovered.state is LifecycleState.READY
    assert [r.payload for r in recovered.buffer] == [{"n": 1}, {"n": 2}, {"n": 3}]

    result = recovered.drain()
    assert result.state is LifecycleState.STOPPED
    assert result.flushed == ({"n": 1}, {"n": 2})
    assert result.remaining == ()


def test_clean_stop_preserves_allowed_and_discards_disallowed() -> None:
    lifecycle = _ready_lifecycle()
    lifecycle.ingest("allowed-1", allowed=True)
    lifecycle.ingest("disallowed", allowed=False)
    lifecycle.ingest("allowed-2", allowed=True)

    result = lifecycle.stop()

    assert result.state is LifecycleState.STOPPED
    assert result.preserved == ("allowed-1", "allowed-2")
    assert result.discarded == ("disallowed",)


def test_opt_out_mid_batch_keeps_only_allowed_data() -> None:
    lifecycle = _ready_lifecycle()
    lifecycle.ingest("allowed", allowed=True)
    lifecycle.ingest("pending", allowed=False)

    result = lifecycle.stop(opt_out=True)

    assert result.state is LifecycleState.STOPPED
    assert result.preserved == ("allowed",)
    assert result.discarded == ("pending",)


def test_invalid_transitions_are_rejected() -> None:
    lifecycle = AgentLifecycle()
    for action in (
        lambda: lifecycle.ready(),
        lambda: lifecycle.suspend(),
        lambda: lifecycle.drain(),
        lambda: lifecycle.stop(),
    ):
        try:
            action()
        except LifecycleError:
            pass
        else:
            raise AssertionError("invalid transition must raise LifecycleError")


def test_snapshot_restore_roundtrip() -> None:
    lifecycle = _ready_lifecycle()
    lifecycle.ingest({"x": 1}, allowed=True)
    lifecycle.ingest({"x": 2}, allowed=False)

    restored = AgentLifecycle.restore(lifecycle.snapshot())
    assert restored.state is lifecycle.state
    assert restored.buffer == lifecycle.buffer
