"""Offline contract tests for UAD-E03-WP03-T02 (#297) and UAD-E03-WP03-T02-ST01 (#330).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e03/lifecycle.json`` against the agent lifecycle
state machine contract (``packages/uad_lifecycle/lifecycle.py``,
``docs/planning/e03/lifecycle.md``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys (``contract_version``, ``package``,
  ``states``, ``operations``, ``cases``) and all 5 T01 cases unchanged
- Replays every acceptance case (``E03-WP03-LC-001`` through ``E03-WP03-LC-008``)
  against ``AgentLifecycle``: double start rejection, cancel during I/O,
  mid-drain crash with deterministic snapshot recovery, clean stop, mid-batch
  opt-out, nominal suspend/resume/drain/teardown, exhaustive invalid state
  transitions, and unsupported platform/permission boundaries
- Enforces ST01 separated ``preconditions``, ``input``, ``expected``,
  ``failure_state``, and ``observed_outcome`` with ``live_pass=False``
- Enforces PostgreSQL three-collection separation, source payload lineage with
  explicit ``unverified_fields``, separate compute opt-in gating, and zero
  credentials or real device/user telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_lifecycle import (  # noqa: E402
    CONTRACT_VERSION_STR,
    AgentLifecycle,
    DrainCrash,
    LifecycleError,
    LifecycleState,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "lifecycle.json"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "lifecycle.md"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_lifecycle" / "lifecycle.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_lifecycle" / "tests" / "test_lifecycle.py"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_CASE_IDS = (
    "double_start",
    "cancel_during_io",
    "drain_crash",
    "clean_stop",
    "opt_out_mid_batch",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "E03-WP03-LC-001-DOUBLE-START-REJECTED",
    "E03-WP03-LC-002-CANCEL-DURING-IO-PRESERVES-ALLOWED",
    "E03-WP03-LC-003-DRAIN-CRASH-DETERMINISTIC-RECOVERY",
    "E03-WP03-LC-004-CLEAN-STOP-PRESERVES-ALLOWED-DISCARDS-DISALLOWED",
    "E03-WP03-LC-005-OPT-OUT-MID-BATCH-STOP",
    "E03-WP03-LC-006-NOMINAL-SUSPEND-RESUME-DRAIN-TEARDOWN",
    "E03-WP03-LC-007-INVALID-STATE-TRANSITIONS-REJECTED",
    "E03-WP03-LC-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-BOUNDARY",
)

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _acceptance_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _lifecycle_in_state(target: str) -> AgentLifecycle:
    """Construct a fresh AgentLifecycle in the requested state without shortcuts."""
    lc = AgentLifecycle()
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
    if target == "stopped":
        lc.stop()
        return lc
    if target == "terminated":
        lc.teardown()
        return lc
    raise ValueError(f"unsupported state setup: {target}")


def _invoke_op(lc: AgentLifecycle, step: dict[str, Any]) -> Any:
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


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    assert fixture["fixture_id"] == "uad.agent-lifecycle.v1"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["package"] == "uad_lifecycle"
    assert fixture["work_item"] == "UAD-E03-WP03-T02"
    assert fixture["issue"] == 297
    assert fixture["parent"] == {"id": "UAD-E03-WP03", "issue": 97}
    assert fixture["subtask"] == {"id": "UAD-E03-WP03-T02-ST01", "issue": 330}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    lower_keys = {k.lower() for k in keys}
    assert not (lower_keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]
    assert "plan9" in pre["unsupported_platforms"]


# ------------------------------------------------------------------ T01 preservation


def test_t01_keys_and_cases_preserved_unchanged() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["package"] == "uad_lifecycle"
    assert set(fixture["states"]) == {s.value for s in LifecycleState}
    assert fixture["operations"] == ["start", "ready", "drain", "suspend", "teardown"]

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS

    by_id = {c["case_id"]: c for c in t01_cases}
    assert by_id["double_start"]["expected"] == "LifecycleError"
    assert by_id["cancel_during_io"]["expected"] == {
        "state": "suspended",
        "in_flight_intact": True,
    }
    assert by_id["drain_crash"]["expected"] == "recoverable"
    assert by_id["clean_stop"]["expected"] == {
        "state": "stopped",
        "preserve_allowed": True,
        "discard_disallowed": True,
    }
    assert by_id["opt_out_mid_batch"]["expected"] == {
        "state": "stopped",
        "preserve_allowed": True,
        "discard_disallowed": True,
    }


# ------------------------------------------------------------------ architectural boundaries


def test_three_collections_lineage_and_compute_opt_in_boundaries() -> None:
    fixture = _load_fixture()
    boundaries = fixture["preconditions"]["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    samples = fixture["canonical_lineage_samples"]
    assert len(samples) == 2
    assert {s["allowed"] for s in samples} == {True, False}
    for sample in samples:
        assert sample["target_schema"] == "user_data"
        assert sample["passive_discovery"] is True
        assert sample["compute_opt_in_granted"] is False
        for req in (
            "source_id",
            "source_record_id",
            "device_id",
            "tenant_id",
            "observed_at",
            "ingested_at",
            "collector_version",
            "schema_version",
            "raw_value",
            "normalized_value",
            "unverified_fields",
            "catalog_id",
            "match_confidence",
        ):
            assert req in sample
        assert isinstance(sample["unverified_fields"], list) and sample["unverified_fields"]

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert len(unsupported) >= 4
    for entry in unsupported.values():
        assert entry["supported"] is False
        assert entry["live_pass"] is False
        assert entry["reason"]


# ------------------------------------------------------------------ acceptance case replay


def test_st01_acceptance_cases_structure() -> None:
    fixture = _load_fixture()
    t01_ids = {c["case_id"] for c in fixture["cases"]}
    acceptance = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in acceptance) == EXPECTED_ACCEPTANCE_CASE_IDS

    kinds_seen: set[str] = set()
    for entry in acceptance:
        assert set(
            (
                "case_id",
                "kind",
                "case_ref",
                "description",
                "preconditions",
                "input",
                "expected",
                "failure_state",
                "observed_outcome",
            )
        ).issubset(entry)
        assert entry["kind"] in ALLOWED_KINDS
        kinds_seen.add(entry["kind"])
        assert entry["preconditions"]["offline_replay_only"] is True
        assert entry["preconditions"]["live_operations_allowed"] is False
        assert entry["observed_outcome"]["live_pass"] is False
        assert entry["observed_outcome"]["observed_via"] == "offline_contract_replay"
        if entry["case_ref"] is not None:
            assert entry["case_ref"] in t01_ids

    assert kinds_seen == ALLOWED_KINDS


def test_replay_double_start_rejected() -> None:
    case = _acceptance_map(_load_fixture())["E03-WP03-LC-001-DOUBLE-START-REJECTED"]
    steps = case["input"]["steps"]
    lc = AgentLifecycle()

    _invoke_op(lc, steps[0])
    assert lc.state.value == case["expected"]["first_op_state"]

    try:
        _invoke_op(lc, steps[1])
    except LifecycleError:
        error_name = "LifecycleError"
    else:
        raise AssertionError("double start must raise LifecycleError")

    assert error_name == case["expected"]["second_op_error"]
    assert error_name == case["failure_state"]["error_type"]
    assert lc.state.value == case["expected"]["final_state"]
    assert len(lc.buffer) == case["expected"]["buffer_length"]
    assert lc.state.value == case["observed_outcome"]["final_state"]


def test_replay_cancel_during_io_preserves_allowed_and_allows_resume() -> None:
    case = _acceptance_map(_load_fixture())[
        "E03-WP03-LC-002-CANCEL-DURING-IO-PRESERVES-ALLOWED"
    ]
    lc = AgentLifecycle()
    result = None
    for step in case["input"]["steps"]:
        result = _invoke_op(lc, step)

    assert result is not None
    assert result.state is LifecycleState.SUSPENDED
    assert result.state.value == case["expected"]["cancel_state"]
    assert result.in_flight_intact is case["expected"]["in_flight_intact"]
    assert [r["record_id"] for r in result.preserved] == case["expected"][
        "preserved_record_ids"
    ]
    assert len(lc.buffer) == case["expected"]["buffer_length_preserved"]

    if case["input"]["resume_after_cancel"]:
        lc.resume()
        assert lc.state.value == case["expected"]["resumed_state"]


def test_replay_drain_crash_recovers_deterministically() -> None:
    case = _acceptance_map(_load_fixture())[
        "E03-WP03-LC-003-DRAIN-CRASH-DETERMINISTIC-RECOVERY"
    ]
    lc = AgentLifecycle()
    snapshot: dict[str, Any] | None = None

    for step in case["input"]["steps"]:
        if step["op"] == "snapshot":
            snapshot = _invoke_op(lc, step)
        elif step["op"] == "drain":
            try:
                _invoke_op(lc, step)
            except DrainCrash:
                crash_name = "DrainCrash"
            else:
                raise AssertionError("drain with crash_after must raise DrainCrash")
        else:
            _invoke_op(lc, step)

    assert snapshot is not None
    assert crash_name == case["expected"]["crash_error"]
    assert lc.state.value == case["expected"]["crashed_state"]
    assert snapshot["state"] == case["expected"]["snapshot_state"]

    flushed_runs: list[list[str]] = []
    for _ in range(case["input"]["recovery_runs"]):
        recovered = AgentLifecycle.restore(snapshot)
        assert recovered.state is LifecycleState.READY
        drain_result = recovered.drain()
        assert drain_result.state.value == case["expected"]["recovered_state"]
        assert len(drain_result.remaining) == case["expected"]["remaining_count"]
        assert recovered.buffer == []
        flushed_runs.append([item["record_id"] for item in drain_result.flushed])

    for run_ids in flushed_runs:
        assert run_ids == case["expected"]["flushed_record_ids"]
    assert len({tuple(r) for r in flushed_runs}) == 1


def test_replay_clean_stop_and_opt_out_mid_batch() -> None:
    acc = _acceptance_map(_load_fixture())

    for case_id in (
        "E03-WP03-LC-004-CLEAN-STOP-PRESERVES-ALLOWED-DISCARDS-DISALLOWED",
        "E03-WP03-LC-005-OPT-OUT-MID-BATCH-STOP",
    ):
        case = acc[case_id]
        lc = AgentLifecycle()
        stop_result = None
        for step in case["input"]["steps"]:
            stop_result = _invoke_op(lc, step)

        assert stop_result is not None
        assert stop_result.state.value == case["expected"]["state"]
        assert list(stop_result.preserved) == case["expected"]["preserved"]
        assert list(stop_result.discarded) == case["expected"]["discarded"]
        assert [r.payload for r in lc.buffer] == case["expected"]["preserved"]
        assert all(r.allowed for r in lc.buffer)


def test_replay_nominal_suspend_resume_drain_teardown() -> None:
    case = _acceptance_map(_load_fixture())[
        "E03-WP03-LC-006-NOMINAL-SUSPEND-RESUME-DRAIN-TEARDOWN"
    ]
    lc = AgentLifecycle()
    visited: list[str] = []
    drain_flushed: list[Any] = []

    for step in case["input"]["steps"]:
        res = _invoke_op(lc, step)
        visited.append(lc.state.value)
        if step["op"] == "drain":
            drain_flushed = list(res.flushed)

    assert visited == case["expected"]["states_visited"]
    assert drain_flushed == case["expected"]["flushed"]
    assert lc.state.value == case["expected"]["final_state"]
    assert len(lc.buffer) == case["expected"]["final_buffer_length"]


def test_replay_invalid_state_transitions_rejected() -> None:
    case = _acceptance_map(_load_fixture())[
        "E03-WP03-LC-007-INVALID-STATE-TRANSITIONS-REJECTED"
    ]
    transitions = case["input"]["invalid_transitions"]
    rejected = 0

    for item in transitions:
        lc = _lifecycle_in_state(item["from_state"])
        try:
            _invoke_op(lc, {"op": item["op"]})
        except LifecycleError:
            rejected += 1
        else:
            raise AssertionError(
                f"transition {item['op']} from {item['from_state']} must raise LifecycleError"
            )

    assert rejected == case["expected"]["rejected_count"]
    assert rejected == case["observed_outcome"]["rejected_count"]


def test_replay_unsupported_platform_and_permission_boundary() -> None:
    case = _acceptance_map(_load_fixture())[
        "E03-WP03-LC-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-BOUNDARY"
    ]
    pre = case["preconditions"]
    assert pre["collector_permission_granted"] is False
    assert pre["compute_opt_in_granted"] is False
    assert case["expected"]["platform_supported"] is False
    assert case["expected"]["live_pass"] is False
    assert case["observed_outcome"]["live_pass"] is False

    lc = AgentLifecycle()
    stop_result = None
    for step in case["input"]["steps"]:
        res = _invoke_op(lc, step)
        if step["op"] == "stop":
            stop_result = res

    assert stop_result is not None
    assert list(stop_result.preserved) == case["expected"]["preserved"]
    assert len(stop_result.discarded) == case["expected"]["discarded_count"]
    assert lc.state.value == case["expected"]["final_state"]
    assert len(lc.buffer) == case["expected"]["final_buffer_length"]
