"""Offline stdlib-only negative & boundary contract replay tests for UAD-E03-WP03-T02-ST01 (#330).

Replays every negative and boundary case (plus clean-stop and nominal reference
cases) in ``tests/fixtures/planning/e03/lifecycle.json`` against the real
``AgentLifecycle`` state machine contract (``packages/uad_lifecycle/lifecycle.py``)
and parent T02 contract suite (``tests/contracts/test_e03_wp03_t02_e03_wp03_t02_lifecycle.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e03_wp03_t02_st01_*``) before
  ``exec_module``, with zero ``__init__.py`` in ``tests/contracts`` or fixtures.
- Separate recording and replay parity for fixture ``preconditions`` / ``input``,
  ``expected``, ``failure_state``, and ``observed_outcome`` blocks with
  ``synthetic_only=True`` and ``live_pass=False`` (never reported as a live pass).
- Explicit negative/boundary replay for double start, cancel during I/O,
  mid-drain crash with deterministic snapshot recovery, clean stop, mid-batch
  opt-out, exhaustive invalid state transitions, and unsupported platform /
  denied collector permission / unconsented compute participation boundaries.
- PostgreSQL three-collection separation (``user_data`` vs. ``hardware_catalog``
  and ``software_catalog``), preserved source payload lineage with explicit
  ``unverified_fields``, and zero credentials or real device/user telemetry.

Python 3.12+ stdlib + pytest only; 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "lifecycle.json"
LIFECYCLE_MODULE_PATH = ROOT / "packages" / "uad_lifecycle" / "lifecycle.py"
PARENT_T02_MODULE_PATH = (
    ROOT / "tests" / "contracts" / "test_e03_wp03_t02_e03_wp03_t02_lifecycle.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "lifecycle.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP03-T02-ST01.md"

LIFECYCLE_SYS_MODULE_KEY = "uad_e03_wp03_t02_st01_lifecycle"
PARENT_T02_SYS_MODULE_KEY = "uad_e03_wp03_t02_st01_parent_t02"

NEGATIVE_CASE_IDS = (
    "E03-WP03-LC-001-DOUBLE-START-REJECTED",
    "E03-WP03-LC-007-INVALID-STATE-TRANSITIONS-REJECTED",
    "E03-WP03-LC-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-BOUNDARY",
)

BOUNDARY_CASE_IDS = (
    "E03-WP03-LC-002-CANCEL-DURING-IO-PRESERVES-ALLOWED",
    "E03-WP03-LC-003-DRAIN-CRASH-DETERMINISTIC-RECOVERY",
    "E03-WP03-LC-005-OPT-OUT-MID-BATCH-STOP",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS

CLEAN_STOP_CASE_ID = "E03-WP03-LC-004-CLEAN-STOP-PRESERVES-ALLOWED-DISCARDS-DISALLOWED"
NOMINAL_CASE_ID = "E03-WP03-LC-006-NOMINAL-SUSPEND-RESUME-DRAIN-TEARDOWN"

T01_CASE_REFS = (
    "double_start",
    "cancel_during_io",
    "drain_crash",
    "clean_stop",
    "opt_out_mid_batch",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo Python file under a unique sys.modules key before exec_module."""
    assert module_key.startswith("uad_e03_wp03_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


LIFECYCLE_MOD = _load_module(LIFECYCLE_SYS_MODULE_KEY, LIFECYCLE_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ACCEPTANCE_CASES: list[dict[str, Any]] = FIXTURE["acceptance_cases"]
ACCEPTANCE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ACCEPTANCE_CASES
}
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["kind"] in ("negative", "boundary")
]


def _offline_guard() -> Any:
    """Block network socket connections and subprocess launches during replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _lifecycle_in_state(target: str) -> Any:
    """Construct a fresh AgentLifecycle in the requested state via valid transitions."""
    lc = LIFECYCLE_MOD.AgentLifecycle()
    if target == "new":
        return lc
    lc.start()
    if target == "starting":
        return lc
    lc.ready()
    if target == "ready":
        return lc
    if target == "suspended":
        lc.suspend()
        return lc
    if target == "draining":
        try:
            lc.drain(crash_after=0)
        except LIFECYCLE_MOD.DrainCrash:
            return lc
        raise AssertionError("drain(crash_after=0) must enter draining and raise DrainCrash")
    if target == "stopped":
        lc.stop()
        return lc
    if target == "terminated":
        lc.teardown()
        return lc
    raise ValueError(f"unsupported state setup: {target}")


def _invoke_step(lc: Any, step: dict[str, Any]) -> Any:
    """Execute one lifecycle operation step against an AgentLifecycle instance."""
    op = step["op"]
    if op == "start":
        return lc.start()
    if op == "ready":
        return lc.ready()
    if op == "ingest":
        return lc.ingest(step.get("payload", "synthetic-default"), allowed=step.get("allowed", True))
    if op == "suspend":
        return lc.suspend()
    if op == "resume":
        return lc.resume()
    if op == "cancel_during_io":
        return lc.cancel_during_io()
    if op == "drain":
        return lc.drain(crash_after=step.get("crash_after"))
    if op == "stop":
        return lc.stop(opt_out=step.get("opt_out", False))
    if op == "teardown":
        return lc.teardown()
    if op == "snapshot":
        return lc.snapshot()
    raise ValueError(f"unknown lifecycle op: {op}")


def _replay_acceptance_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay a single fixture acceptance case offline and return observed outcome."""
    case_id = case["case_id"]
    pre = case["preconditions"]
    inp = copy.deepcopy(case["input"])
    supported_platforms = set(FIXTURE["preconditions"]["supported_platforms"])

    with _offline_guard():
        if case_id == "E03-WP03-LC-001-DOUBLE-START-REJECTED":
            lc = _lifecycle_in_state(pre["initial_state"])
            _invoke_step(lc, inp["steps"][0])
            first_op_state = lc.state.value
            second_op_error: str | None = None
            try:
                _invoke_step(lc, inp["steps"][1])
            except LIFECYCLE_MOD.LifecycleError as exc:
                second_op_error = type(exc).__name__
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "first_op_state": first_op_state,
                "second_op_error": second_op_error,
                "final_state": lc.state.value,
                "buffer_length": len(lc.buffer),
            }

        if case_id == "E03-WP03-LC-002-CANCEL-DURING-IO-PRESERVES-ALLOWED":
            lc = _lifecycle_in_state(pre["initial_state"])
            cancel_res = None
            for step in inp["steps"]:
                cancel_res = _invoke_step(lc, step)
            assert cancel_res is not None
            preserved_ids = [item["record_id"] for item in cancel_res.preserved]
            buffer_len = len(lc.buffer)
            if inp.get("resume_after_cancel"):
                lc.resume()
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "cancel_state": cancel_res.state.value,
                "in_flight_intact": cancel_res.in_flight_intact,
                "preserved_record_ids": preserved_ids,
                "buffer_length_preserved": buffer_len,
                "resumed_state": lc.state.value,
            }

        if case_id == "E03-WP03-LC-003-DRAIN-CRASH-DETERMINISTIC-RECOVERY":
            lc = _lifecycle_in_state(pre["initial_state"])
            snapshot: dict[str, Any] | None = None
            crash_error: str | None = None
            for step in inp["steps"]:
                if step["op"] == "snapshot":
                    snapshot = _invoke_step(lc, step)
                elif step["op"] == "drain":
                    try:
                        _invoke_step(lc, step)
                    except LIFECYCLE_MOD.DrainCrash as exc:
                        crash_error = type(exc).__name__
                else:
                    _invoke_step(lc, step)
            assert snapshot is not None
            crashed_state = lc.state.value
            flushed_runs: list[list[str]] = []
            recovered_state = None
            remaining_count = None
            for _ in range(inp["recovery_runs"]):
                restored = LIFECYCLE_MOD.AgentLifecycle.restore(snapshot)
                drain_res = restored.drain()
                recovered_state = drain_res.state.value
                remaining_count = len(drain_res.remaining)
                flushed_runs.append([item["record_id"] for item in drain_res.flushed])
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "crash_error": crash_error,
                "crashed_state": crashed_state,
                "snapshot_state": snapshot["state"],
                "recovered_state": recovered_state,
                "flushed_record_ids": flushed_runs[0],
                "remaining_count": remaining_count,
                "deterministic_across_replays": len({tuple(r) for r in flushed_runs}) == 1,
            }

        if case_id == CLEAN_STOP_CASE_ID:
            lc = _lifecycle_in_state(pre["initial_state"])
            stop_res = None
            for step in inp["steps"]:
                stop_res = _invoke_step(lc, step)
            assert stop_res is not None
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "state": stop_res.state.value,
                "preserved": list(stop_res.preserved),
                "discarded": list(stop_res.discarded),
                "buffer_allowed_only": all(rec.allowed for rec in lc.buffer),
            }

        if case_id == "E03-WP03-LC-005-OPT-OUT-MID-BATCH-STOP":
            lc = _lifecycle_in_state(pre["initial_state"])
            stop_res = None
            for step in inp["steps"]:
                stop_res = _invoke_step(lc, step)
            assert stop_res is not None
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "state": stop_res.state.value,
                "preserved": list(stop_res.preserved),
                "discarded": list(stop_res.discarded),
                "disallowed_retained": any(not rec.allowed for rec in lc.buffer),
                "compute_participation_allowed": bool(pre["compute_opt_in_granted"]),
            }

        if case_id == NOMINAL_CASE_ID:
            lc = _lifecycle_in_state(pre["initial_state"])
            visited: list[str] = []
            flushed: list[Any] = []
            for step in inp["steps"]:
                res = _invoke_step(lc, step)
                visited.append(lc.state.value)
                if step["op"] == "drain":
                    flushed = list(res.flushed)
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "states_visited": visited,
                "flushed": flushed,
                "final_state": lc.state.value,
                "final_buffer_length": len(lc.buffer),
            }

        if case_id == "E03-WP03-LC-007-INVALID-STATE-TRANSITIONS-REJECTED":
            error_types: set[str] = set()
            rejected_count = 0
            for item in inp["invalid_transitions"]:
                lc = _lifecycle_in_state(item["from_state"])
                try:
                    _invoke_step(lc, {"op": item["op"]})
                except LIFECYCLE_MOD.LifecycleError as exc:
                    error_types.add(type(exc).__name__)
                    rejected_count += 1
                else:
                    raise AssertionError(
                        f"transition {item['op']} from {item['from_state']} must fail"
                    )
            assert error_types == {"LifecycleError"}
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "all_raise": "LifecycleError",
                "rejected_count": rejected_count,
            }

        if case_id == "E03-WP03-LC-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-BOUNDARY":
            lc = LIFECYCLE_MOD.AgentLifecycle()
            stop_res = None
            for step in inp["steps"]:
                res = _invoke_step(lc, step)
                if step["op"] == "stop":
                    stop_res = res
            assert stop_res is not None
            platform_supported = (
                inp["platform"] in supported_platforms
                and pre["collector_permission_granted"] is True
                and pre["live_operations_allowed"] is True
            )
            return {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "platform_supported": platform_supported,
                "compute_participation_allowed": bool(
                    pre["compute_opt_in_granted"] and platform_supported
                ),
                "preserved": list(stop_res.preserved),
                "discarded_count": len(stop_res.discarded),
                "final_state": lc.state.value,
                "final_buffer_length": len(lc.buffer),
            }

    raise AssertionError(f"unhandled acceptance case: {case_id}")


# ------------------------------------------------------------------ layout & module keys


def test_unique_sys_modules_registration_and_layout() -> None:
    """Modules register under unique uad_e03_wp03_t02_st01_* keys without __init__.py."""
    keys = (LIFECYCLE_SYS_MODULE_KEY, PARENT_T02_SYS_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith("uad_e03_wp03_t02_st01_")
        assert key in sys.modules

    assert sys.modules[LIFECYCLE_SYS_MODULE_KEY] is LIFECYCLE_MOD
    assert sys.modules[PARENT_T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(LIFECYCLE_MOD.__file__).resolve() == LIFECYCLE_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        LIFECYCLE_MODULE_PATH,
        PARENT_T02_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        WORK_ITEM_ST01_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory

    for attr in ("AgentLifecycle", "DrainCrash", "LifecycleError", "LifecycleState"):
        assert hasattr(LIFECYCLE_MOD, attr), attr


# ------------------------------------------------------------------ fixture & separation


def test_fixture_synthetic_only_non_live_and_separated_outcomes() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate expected/observed."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in PARENT_T02.FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw)

    keys, strings = PARENT_T02._walk_keys_and_strings(FIXTURE)
    assert not ({k.lower() for k in keys} & PARENT_T02.FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in PARENT_T02.FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text

    assert FIXTURE["fixture_id"] == "uad.agent-lifecycle.v1"
    assert FIXTURE["contract_version"] == LIFECYCLE_MOD.CONTRACT_VERSION_STR
    assert FIXTURE["package"] == "uad_lifecycle"
    assert FIXTURE["work_item"] == "UAD-E03-WP03-T02"
    assert FIXTURE["issue"] == 297
    assert FIXTURE["subtask"] == {"id": "UAD-E03-WP03-T02-ST01", "issue": 330}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["live_operations"] is False

    pre = FIXTURE["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False

    assert tuple(c["case_id"] for c in FIXTURE["cases"]) == T01_CASE_REFS
    assert {c["case_id"] for c in NEGATIVE_AND_BOUNDARY_CASES} == set(
        NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    for case in ACCEPTANCE_CASES:
        case_id = case["case_id"]
        case_pre = case["preconditions"]
        expected = case["expected"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert case_pre["offline_replay_only"] is True, case_id
        assert case_pre["live_operations_allowed"] is False, case_id
        assert expected is not observed, case_id
        assert "observed_via" not in expected, case_id
        assert observed["observed_via"] == "offline_contract_replay", case_id
        assert observed["live_pass"] is False, case_id

        synthetic_only = bool(FIXTURE["synthetic_only"] and case_pre["offline_replay_only"])
        live_pass = bool(
            case_pre["live_operations_allowed"] is True
            and observed.get("live_pass") is True
        )
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id
        assert set(("rejected", "error_type", "reason")) <= set(failure_state.keys()), case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_CASES],
)
def test_replay_negative_and_boundary_cases_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    """Every negative/boundary case replays offline and matches expected and observed separately."""
    case_id = case["case_id"]
    expected = case["expected"]
    observed = case["observed_outcome"]
    failure_state = case["failure_state"]

    replayed = _replay_acceptance_case(case)

    assert replayed["live_pass"] is False, case_id
    assert replayed["observed_via"] == "offline_contract_replay", case_id
    assert replayed == observed, case_id

    for key, exp_val in expected.items():
        assert replayed[key] == exp_val, f"{case_id}: expected[{key!r}] mismatch"
        assert observed[key] == exp_val, f"{case_id}: observed[{key!r}] mismatch"

    if case["kind"] == "negative":
        assert failure_state["rejected"] is True, case_id
    if failure_state["error_type"] is not None:
        observed_error = replayed.get("second_op_error") or replayed.get("crash_error") or replayed.get("all_raise")
        assert observed_error == failure_state["error_type"], case_id


# ------------------------------------------------------------------ core ST01 lifecycle boundary checks


def test_double_start_rejected_across_non_new_states() -> None:
    """Double start (LC-001) and start() from any non-NEW state raises LifecycleError."""
    lc001 = ACCEPTANCE_BY_ID["E03-WP03-LC-001-DOUBLE-START-REJECTED"]
    replayed = _replay_acceptance_case(lc001)
    assert replayed == lc001["observed_outcome"]
    assert lc001["failure_state"]["state_preserved"] == "starting"

    for state_name in ("starting", "ready", "suspended", "draining", "stopped", "terminated"):
        lc = _lifecycle_in_state(state_name)
        lc.buffer.append(LIFECYCLE_MOD.BufferedRecord(payload="keep", allowed=True))
        with pytest.raises(LIFECYCLE_MOD.LifecycleError):
            lc.start()
        assert lc.state.value == state_name
        assert [r.payload for r in lc.buffer] == ["keep"]


def test_cancel_during_io_boundary_and_invalid_states() -> None:
    """Cancel during I/O (LC-002) preserves buffer, supports resume, and rejects non-READY."""
    lc002 = ACCEPTANCE_BY_ID["E03-WP03-LC-002-CANCEL-DURING-IO-PRESERVES-ALLOWED"]
    replayed = _replay_acceptance_case(lc002)
    assert replayed == lc002["observed_outcome"]

    for state_name in ("new", "starting", "suspended", "draining", "stopped", "terminated"):
        lc = _lifecycle_in_state(state_name)
        with pytest.raises(LIFECYCLE_MOD.LifecycleError):
            lc.cancel_during_io()
        assert lc.state.value == state_name


def test_drain_crash_recovery_and_zero_crash_boundary() -> None:
    """Drain crash (LC-003) leaves buffer intact for deterministic recovery or post-crash stop."""
    lc003 = ACCEPTANCE_BY_ID["E03-WP03-LC-003-DRAIN-CRASH-DETERMINISTIC-RECOVERY"]
    replayed = _replay_acceptance_case(lc003)
    assert replayed == lc003["observed_outcome"]

    lc = _lifecycle_in_state("ready")
    lc.ingest("syn-allowed", allowed=True)
    lc.ingest("syn-disallowed", allowed=False)
    snap = lc.snapshot()

    with pytest.raises(LIFECYCLE_MOD.DrainCrash):
        lc.drain(crash_after=0)
    assert lc.state is LIFECYCLE_MOD.LifecycleState.DRAINING
    assert [(r.payload, r.allowed) for r in lc.buffer] == [
        ("syn-allowed", True),
        ("syn-disallowed", False),
    ]

    # Stop from DRAINING discards disallowed records and preserves allowed ones.
    stop_res = lc.stop(opt_out=True)
    assert stop_res.state is LIFECYCLE_MOD.LifecycleState.STOPPED
    assert stop_res.preserved == ("syn-allowed",)
    assert stop_res.discarded == ("syn-disallowed",)

    # Restoring the pre-crash snapshot still drains identically.
    restored = LIFECYCLE_MOD.AgentLifecycle.restore(snap)
    drain_res = restored.drain()
    assert drain_res.state is LIFECYCLE_MOD.LifecycleState.STOPPED
    assert drain_res.flushed == ("syn-allowed",)
    assert drain_res.remaining == ()


def test_clean_stop_opt_out_and_nominal_lifecycle_replay() -> None:
    """Clean stop (LC-004), opt-out mid-batch (LC-005), and nominal lifecycle (LC-006) match."""
    for case_id in (
        CLEAN_STOP_CASE_ID,
        "E03-WP03-LC-005-OPT-OUT-MID-BATCH-STOP",
        NOMINAL_CASE_ID,
    ):
        case = ACCEPTANCE_BY_ID[case_id]
        replayed = _replay_acceptance_case(case)
        assert replayed == case["observed_outcome"], case_id
        for key, exp_val in case["expected"].items():
            assert replayed[key] == exp_val, f"{case_id}: {key}"


def test_exhaustive_invalid_state_transitions_and_teardown_release() -> None:
    """Invalid transitions raise LifecycleError without mutation; teardown releases buffer."""
    lc007 = ACCEPTANCE_BY_ID["E03-WP03-LC-007-INVALID-STATE-TRANSITIONS-REJECTED"]
    replayed = _replay_acceptance_case(lc007)
    assert replayed == lc007["observed_outcome"]

    allowed_ops = {
        "new": {"start", "teardown"},
        "starting": {"ready", "teardown"},
        "ready": {"ingest", "suspend", "drain", "stop", "cancel_during_io", "teardown"},
        "draining": {"stop", "teardown"},
        "suspended": {"resume", "teardown"},
        "stopped": {"teardown"},
        "terminated": {"teardown"},
    }
    all_ops = (
        "start",
        "ready",
        "ingest",
        "suspend",
        "resume",
        "drain",
        "stop",
        "cancel_during_io",
    )
    for state_name, legal in allowed_ops.items():
        for op in all_ops:
            if op in legal:
                continue
            lc = _lifecycle_in_state(state_name)
            with pytest.raises(LIFECYCLE_MOD.LifecycleError):
                _invoke_step(lc, {"op": op})
            assert lc.state.value == state_name

    lc_term = _lifecycle_in_state("ready")
    lc_term.ingest("syn-before-teardown", allowed=True)
    lc_term.teardown()
    assert lc_term.state is LIFECYCLE_MOD.LifecycleState.TERMINATED
    assert lc_term.buffer == []


# ------------------------------------------------------------------ platform, perms & collections


def test_unsupported_platforms_permissions_and_collection_boundaries() -> None:
    """Unsupported platforms, denied permissions, and unconsented compute are never live_pass."""
    pre = FIXTURE["preconditions"]
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]
    for platform in pre["unsupported_platforms"]:
        assert platform not in pre["supported_platforms"]

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported) >= {
        "plan9_collector_runtime",
        "bare_metal_rtos_unprivileged",
        "unprivileged_collector_socket",
        "compute_without_separate_opt_in",
        "live_agent_daemon_execution",
    }
    for key, entry in unsupported.items():
        assert entry["supported"] is False, key
        assert entry["live_pass"] is False, key
        assert entry["reason"], key

    lc008 = ACCEPTANCE_BY_ID["E03-WP03-LC-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-BOUNDARY"]
    replayed = _replay_acceptance_case(lc008)
    assert replayed == lc008["observed_outcome"]
    assert lc008["preconditions"]["collector_permission_granted"] is False
    assert lc008["preconditions"]["compute_opt_in_granted"] is False
    assert lc008["expected"]["platform_supported"] is False
    assert lc008["expected"]["live_pass"] is False
    assert lc008["failure_state"] == {
        "rejected": True,
        "error_type": None,
        "reason": "unsupported_platform_or_permission_denied",
    }

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    for sample in FIXTURE["canonical_lineage_samples"]:
        assert sample["target_schema"] == "user_data"
        assert sample["compute_opt_in_granted"] is False
        assert sample["catalog_id"] is None
        assert sample["match_confidence"] is None
        assert sample["unverified_fields"]

    work_item_text = WORK_ITEM_ST01_PATH.read_text(encoding="utf-8")
    three_collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "double start",
        "cancel during I/O",
        "drain crash",
        "clean stop",
        "unsupported platforms or permissions",
        "not a live pass",
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        assert phrase in work_item_text, phrase
    assert "PostgreSQL" in three_collections_text
    assert "never destroy raw evidence" in three_collections_text
