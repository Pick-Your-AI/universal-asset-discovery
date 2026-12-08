"""Offline stdlib-only negative & boundary contract replay for UAD-E03-WP08-T02-ST01 (#335).

Replays every negative and boundary case in ``tests/fixtures/planning/e03/limits.json``
against the real resource-controls contract module
(``packages/uad_resource_controls/resource_controls.py``), its T01 unit suite
(``packages/uad_resource_controls/tests/test_resource_controls.py``), and the parent
T02 contract suite (``tests/contracts/test_e03_wp08_t02_limits.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e03_wp08_t02_st01_*``) before
  ``exec_module`` and absence of ``__init__.py`` in ``tests/contracts/`` and
  ``tests/fixtures/planning/e03/``.
- Separate recording and parity across ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, ``offline_verification=True``, and
  ``not_a_live_pass=True``.
- Explicit identification of unsupported platforms or permissions (never counted as a
  live pass).
- Slow-adapter timeout cancellation (``timeout_cancelled``), strict ``>`` exact
  boundary semantics, and worker-slot release on cancellation.
- Transient failure backoff (``retry_wait``) with capped exponential delay, per-adapter
  attempt isolation, counter reset after recovery, and caller-owned timers (never sleeps).
- Safe pre-slot skips in ``hot`` and ``battery_constrained`` modes (even at full worker
  capacity) with zero exhaustion events and clean recovery in ``normal`` mode.
- Hard fail-closed enforcement for concurrency, queue depth, workload/compute refusal,
  and malformed inputs versus non-blocking best-effort measurement for I/O, CPU, and RSS.
- Negative controls verifying that weakening any limit invariant breaks the matching
  fixture case replay.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import time
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "limits.json"
LEGACY_T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "resource-controls.json"
PARENT_MODULE_PATH = PACKAGES_DIR / "uad_resource_controls" / "resource_controls.py"
PARENT_T01_TEST_PATH = PACKAGES_DIR / "uad_resource_controls" / "tests" / "test_resource_controls.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp08_t02_limits.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "limits.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP08-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp08_t02_st01_"
RESOURCE_CONTROLS_KEY = f"{MODULE_KEY_PREFIX}resource_controls"
PARENT_T01_TESTS_KEY = f"{MODULE_KEY_PREFIX}parent_t01_tests"
PARENT_T02_LIMITS_KEY = f"{MODULE_KEY_PREFIX}parent_t02_limits"

POSITIVE_CASE_IDS = (
    "LIM-01-BASELINE-PASSIVE-COMPLETES",
    "LIM-05-BACKOFF-EXPONENTIAL-CAPPED-AND-RESET",
)

BOUNDARY_CASE_IDS = (
    "LIM-03-TIMEOUT-AND-METRIC-EXACT-BOUNDARY",
    "LIM-04-TIMEOUT-JUST-ABOVE-BOUNDARY",
    "LIM-10-BEST-EFFORT-IO-CPU-RSS-NON-BLOCKING",
)

NEGATIVE_CASE_IDS = (
    "LIM-02-SLOW-ADAPTER-TIMES-OUT",
    "LIM-06-HOT-MODE-SKIPS-SAFELY-AND-RECOVERS",
    "LIM-07-BATTERY-CONSTRAINED-MODE-SKIPS-SAFELY",
    "LIM-08-WORKER-CONCURRENCY-HARD-ENFORCED",
    "LIM-09-QUEUE-BOUND-HARD-ENFORCED",
    "LIM-11-WORKLOAD-AND-COMPUTE-ADAPTERS-REFUSED",
    "LIM-12-MALFORMED-INPUTS-FAIL-CLOSED",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "LIM-02-SLOW-ADAPTER-TIMES-OUT",
    "LIM-03-TIMEOUT-AND-METRIC-EXACT-BOUNDARY",
    "LIM-04-TIMEOUT-JUST-ABOVE-BOUNDARY",
    "LIM-06-HOT-MODE-SKIPS-SAFELY-AND-RECOVERS",
    "LIM-07-BATTERY-CONSTRAINED-MODE-SKIPS-SAFELY",
    "LIM-08-WORKER-CONCURRENCY-HARD-ENFORCED",
    "LIM-09-QUEUE-BOUND-HARD-ENFORCED",
    "LIM-10-BEST-EFFORT-IO-CPU-RSS-NON-BLOCKING",
    "LIM-11-WORKLOAD-AND-COMPUTE-ADAPTERS-REFUSED",
    "LIM-12-MALFORMED-INPUTS-FAIL-CLOSED",
)

ALL_CASE_IDS = (
    "LIM-01-BASELINE-PASSIVE-COMPLETES",
    "LIM-02-SLOW-ADAPTER-TIMES-OUT",
    "LIM-03-TIMEOUT-AND-METRIC-EXACT-BOUNDARY",
    "LIM-04-TIMEOUT-JUST-ABOVE-BOUNDARY",
    "LIM-05-BACKOFF-EXPONENTIAL-CAPPED-AND-RESET",
    "LIM-06-HOT-MODE-SKIPS-SAFELY-AND-RECOVERS",
    "LIM-07-BATTERY-CONSTRAINED-MODE-SKIPS-SAFELY",
    "LIM-08-WORKER-CONCURRENCY-HARD-ENFORCED",
    "LIM-09-QUEUE-BOUND-HARD-ENFORCED",
    "LIM-10-BEST-EFFORT-IO-CPU-RSS-NON-BLOCKING",
    "LIM-11-WORKLOAD-AND-COMPUTE-ADAPTERS-REFUSED",
    "LIM-12-MALFORMED-INPUTS-FAIL-CLOSED",
)

EXPECTED_UNSUPPORTED_KEYS = (
    "live_host_os_cgroup_or_job_object_enforcement",
    "live_proc_or_rss_cpu_telemetry_sampling",
    "live_thermal_or_battery_hardware_sensors",
    "denied_runtime_permission_or_sandbox_block",
    "compute_participation_without_separate_opt_in",
    "live_collector_network_or_device_telemetry",
)

LEGACY_T01_CASE_IDS = (
    "rc-01-worker-concurrency",
    "rc-02-slow-adapter-timeout",
    "rc-03-backoff-triggers",
    "rc-04-io-budget-best-effort",
    "rc-05-cpu-rss-thresholds",
    "rc-06-queue-bound",
    "rc-07-hot-mode-skips-safely",
    "rc-08-battery-constrained-skips-safely",
    "rc-09-workload-refused",
)

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


RC_MOD = _load_module(RESOURCE_CONTROLS_KEY, PARENT_MODULE_PATH)
PARENT_T01_TESTS = _load_module(PARENT_T01_TESTS_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(PARENT_T02_LIMITS_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections, subprocess calls, and sleep during offline replay."""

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
            self._sleep_patch = unittest.mock.patch.object(
                time,
                "sleep",
                side_effect=AssertionError("offline contract test: controller must never sleep"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()
            self._sleep_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._sleep_patch.__exit__(exc_type, exc, tb)
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _replay_case_separately(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case against RC_MOD and return separate input/expected/observed."""
    pre = copy.deepcopy(case["input_preconditions"])
    budget = RC_MOD.ResourceBudget(**pre["budget"])
    clock = [0.0]
    controller = RC_MOD.ResourceController(budget, clock=lambda: clock[0])
    if pre.get("mode") and pre["mode"] != "normal":
        controller.set_mode(pre["mode"])

    outcomes: list[str] = []
    delays: list[float] = []
    calls_made: list[str] = []
    skipped_call_count = 0

    with _offline_guard():
        for step in pre["steps"]:
            op = step["op"]
            if op == "set_mode":
                try:
                    controller.set_mode(step["mode"])
                except RC_MOD.ResourceControlError as exc:
                    outcomes.append(f"error:{exc}")
            elif op == "acquire_slot":
                try:
                    controller.acquire_slot()
                    outcomes.append("acquired")
                except RC_MOD.ResourceControlError as exc:
                    outcomes.append(f"error:{exc}")
            elif op == "release_slot":
                try:
                    controller.release_slot()
                    outcomes.append("released")
                except RC_MOD.ResourceControlError as exc:
                    outcomes.append(f"error:{exc}")
            elif op == "enqueue":
                try:
                    controller.enqueue(step["task_id"])
                    outcomes.append("enqueued")
                except RC_MOD.ResourceControlError as exc:
                    outcomes.append(f"error:{exc}")
            elif op == "run_adapter":
                mode_before = controller.mode

                def _make_work(current_step: dict[str, Any], prev_mode: str) -> Any:
                    def work() -> Any:
                        nonlocal skipped_call_count
                        if prev_mode != "normal":
                            skipped_call_count += 1
                        calls_made.append(current_step["adapter_id"])
                        if current_step.get("transient"):
                            raise RC_MOD.TransientAdapterError("synthetic transient failure")
                        clock[0] += current_step["advance"]
                        raw_metrics = current_step.get("metrics")
                        return RC_MOD.AdapterMetrics(**raw_metrics) if raw_metrics else None

                    return work

                try:
                    outcome = controller.run_adapter(
                        step["adapter_id"],
                        _make_work(step, mode_before),
                        kind=step.get("kind", RC_MOD.PASSIVE_KIND),
                    )
                    outcomes.append(outcome.kind)
                    delays.append(outcome.delay_seconds)
                except RC_MOD.ResourceControlError as exc:
                    outcomes.append(f"error:{exc}")
            else:
                raise AssertionError(f"unsupported step op: {op!r}")

    replayed: dict[str, Any] = {
        "offline_verification": True,
        "live_pass": False,
        "outcomes": outcomes,
        "delays_seconds": delays,
        "calls_made": calls_made,
        "skipped_call_count": skipped_call_count,
        "active_workers_after": controller.active_workers,
        "queued_after": list(controller.queued),
        "exhaustion_events": [
            {"kind": event.kind, "limit": event.limit, "observed": event.observed}
            for event in controller.exhaustion_log()
        ],
        "clock_elapsed": clock[0],
    }
    if "backoff_schedule_attempts" in pre:
        replayed["backoff_schedule_delays"] = [
            RC_MOD.backoff_seconds(attempt) for attempt in pre["backoff_schedule_attempts"]
        ]

    return {
        "case_id": case["case_id"],
        "classification": case["classification"],
        "category": case["category"],
        "synthetic_only": bool(FIXTURE["synthetic_only"] and pre["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": pre,
        "expected": copy.deepcopy(case["expected_outcome"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ layout & sys.modules


def test_unique_sys_modules_registration_and_no_forbidden_init_files() -> None:
    keys = (RESOURCE_CONTROLS_KEY, PARENT_T01_TESTS_KEY, PARENT_T02_LIMITS_KEY)
    assert len(set(keys)) == 3
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX), key
        assert key in sys.modules, key

    assert sys.modules[RESOURCE_CONTROLS_KEY] is RC_MOD
    assert sys.modules[PARENT_T01_TESTS_KEY] is PARENT_T01_TESTS
    assert sys.modules[PARENT_T02_LIMITS_KEY] is PARENT_T02
    assert PARENT_T02.rc_mod is not RC_MOD

    assert Path(RC_MOD.__file__).resolve() == PARENT_MODULE_PATH.resolve()
    assert Path(PARENT_T01_TESTS.__file__).resolve() == PARENT_T01_TEST_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_artifacts_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        LEGACY_T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP08-T02-ST01" in prompt_text
    assert "A slow adapter times out, backoff triggers, and hot/battery-constrained mode skips safely." in prompt_text
    assert "Record fixture input, expected and observed outcomes separately for limits." in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "timeout_cancelled",
        "retry_wait",
        "skipped_hot",
        "skipped_battery",
        "refused_workload",
        "concurrency_exhausted",
        "queue_exhausted",
        "best-effort",
    ):
        assert token in doc_text, token

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in collections_text, schema_name

    assert tuple(PARENT_T02.EXPECTED_CASE_IDS) == ALL_CASE_IDS


# ------------------------------------------------------------------ metadata & hygiene


def test_fixture_metadata_unsupported_boundaries_and_secret_hygiene() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.resource-controls.limits.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == RC_MOD.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP08-T02"
    assert fixture["issue"] == 307
    assert fixture["parent"] == {
        "id": "UAD-E03-WP08",
        "issue": 102,
        "implementation_id": "UAD-E03-WP08-T01",
        "implementation_issue": 306,
    }
    assert fixture["subtask"] == {"id": "UAD-E03-WP08-T02-ST01", "issue": 335}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["clock_source"] == "injectable_deterministic_clock"
    assert pre["passive_discovery_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert tuple(pre["enforcement_model"]["platform_enforced"]) == RC_MOD.ENFORCED_KINDS
    assert tuple(pre["enforcement_model"]["best_effort_measured"]) == RC_MOD.MEASURED_KINDS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["no_compute_workloads"] is True

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == set(EXPECTED_UNSUPPORTED_KEYS)
    for key, note in unsupported.items():
        assert isinstance(note, str) and note, key
        assert ("not_a_live_pass" in note) or ("requires_separate_opt_in" in note), key

    for path in (FIXTURE_PATH, LEGACY_T01_FIXTURE_PATH):
        raw_text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in raw_text, (path.name, pattern)
        parsed = json.loads(raw_text)
        keys, strings = _walk_keys_and_strings(parsed)
        overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
        assert not overlap, (path.name, sorted(overlap))
        for text in strings:
            assert not UNDASHED_HEX_RE.search(text), (path.name, text)


# ------------------------------------------------------------------ inventory & replay


def test_negative_and_boundary_case_inventory_is_complete() -> None:
    cases = FIXTURE["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 12
    assert tuple(case_ids) == ALL_CASE_IDS

    positive_ids = tuple(c["case_id"] for c in cases if c["classification"] == "positive")
    boundary_ids = tuple(c["case_id"] for c in cases if c["classification"] == "boundary")
    negative_ids = tuple(c["case_id"] for c in cases if c["classification"] == "negative")
    neg_boundary_ids = tuple(
        c["case_id"] for c in cases if c["classification"] in {"negative", "boundary"}
    )

    assert positive_ids == POSITIVE_CASE_IDS
    assert boundary_ids == BOUNDARY_CASE_IDS
    assert negative_ids == NEGATIVE_CASE_IDS
    assert neg_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(case: dict[str, Any]) -> None:
    cid = case["case_id"]
    assert case["classification"] in {"negative", "boundary"}, cid

    pre_snapshot = copy.deepcopy(case["input_preconditions"])
    bundle = _replay_case_separately(case)

    # Caller input must remain untouched during replay.
    assert case["input_preconditions"] == pre_snapshot, cid

    # Separate input, expected, failure_state, and observed structures with live_pass=False.
    assert bundle["synthetic_only"] is True, cid
    assert bundle["live_pass"] is False, cid
    assert bundle["expected"] is not bundle["observed"], cid
    assert set(bundle["expected"]) != set(bundle["observed"]["fixture_observed"]), cid

    lineage = bundle["input"]["source_lineage"]
    assert lineage["collection"] == "user_data", cid
    assert lineage["source_id"].startswith("synthetic:"), cid
    assert lineage["source_record_id"].startswith("synthetic-"), cid
    assert isinstance(lineage["unverified_fields"], list), cid

    failure = bundle["failure_state"]
    assert failure["not_a_live_pass"] is True, cid
    assert failure["failure_triggered"] is (case["classification"] == "negative" or cid != "LIM-03-TIMEOUT-AND-METRIC-EXACT-BOUNDARY"), cid
    assert isinstance(failure["disposition"], str) and failure["disposition"], cid
    assert isinstance(failure["reason"], str) and failure["reason"], cid

    expected = bundle["expected"]
    fixture_observed = bundle["observed"]["fixture_observed"]
    replayed = bundle["observed"]["replayed"]

    assert fixture_observed["offline_verification"] is True, cid
    assert fixture_observed["live_pass"] is False, cid
    assert replayed["offline_verification"] is True, cid
    assert replayed["live_pass"] is False, cid

    assert replayed["outcomes"] == expected["outcomes"] == fixture_observed["outcomes"], cid
    assert (
        replayed["active_workers_after"]
        == expected["active_workers_after"]
        == fixture_observed["active_workers_after"]
    ), cid
    assert (
        replayed["exhaustion_events"]
        == expected["exhaustion_events"]
        == fixture_observed["exhaustion_events"]
    ), cid

    if "calls_made" in expected:
        assert replayed["calls_made"] == expected["calls_made"] == fixture_observed["calls_made"], cid
    if "skipped_call_count" in expected:
        assert (
            replayed["skipped_call_count"]
            == expected["skipped_call_count"]
            == fixture_observed["skipped_call_count"]
        ), cid
    if "delays_seconds" in expected:
        assert (
            replayed["delays_seconds"]
            == expected["delays_seconds"]
            == fixture_observed["delays_seconds"]
        ), cid
    if "queued_after" in expected:
        assert (
            replayed["queued_after"]
            == expected["queued_after"]
            == fixture_observed["queued_after"]
        ), cid


def test_positive_cases_and_legacy_t01_fixture_parity() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        bundle = _replay_case_separately(by_id[cid])
        expected = bundle["expected"]
        fixture_obs = bundle["observed"]["fixture_observed"]
        replayed = bundle["observed"]["replayed"]

        assert bundle["synthetic_only"] is True, cid
        assert bundle["live_pass"] is False, cid
        assert bundle["failure_state"]["not_a_live_pass"] is True, cid
        assert replayed["outcomes"] == expected["outcomes"] == fixture_obs["outcomes"], cid
        assert replayed["calls_made"] == expected["calls_made"] == fixture_obs["calls_made"], cid
        assert (
            replayed["exhaustion_events"]
            == expected["exhaustion_events"]
            == fixture_obs["exhaustion_events"]
        ), cid
        if "delays_seconds" in expected:
            assert (
                replayed["delays_seconds"]
                == expected["delays_seconds"]
                == fixture_obs["delays_seconds"]
            ), cid
        if "backoff_schedule_delays" in expected:
            assert (
                replayed["backoff_schedule_delays"]
                == expected["backoff_schedule_delays"]
                == fixture_obs["backoff_schedule_delays"]
            ), cid

    assert by_id["LIM-05-BACKOFF-EXPONENTIAL-CAPPED-AND-RESET"]["observed_outcome"][
        "backoff_schedule_delays"
    ] == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0]

    legacy = json.loads(LEGACY_T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert tuple(c["case_id"] for c in legacy["cases"]) == LEGACY_T01_CASE_IDS


# ------------------------------------------------------------------ boundary & negative checks


def test_timeout_strict_greater_boundary_and_slot_release_semantics() -> None:
    budget = RC_MOD.ResourceBudget(
        max_workers=1,
        timeout_seconds=30.0,
        max_io_bytes=1000,
        max_queue_depth=1,
        max_cpu_percent=80,
        max_rss_mb=2048,
    )
    clock = [0.0]
    controller = RC_MOD.ResourceController(budget, clock=lambda: clock[0])

    with _offline_guard():
        # Exact boundary on time, I/O, CPU, and RSS: strict '>' means no exhaustion.
        exact = controller.run_adapter(
            "synthetic-exact",
            lambda: (
                clock.__setitem__(0, clock[0] + 30.0),
                RC_MOD.AdapterMetrics(io_bytes=1000, cpu_percent=80, rss_mb=2048),
            )[1],
        )
        assert exact.kind == "completed"
        assert controller.active_workers == 0
        assert controller.exhaustion_log() == ()

        # 0.001s above timeout triggers timeout_cancelled and releases the lone slot.
        over_time = controller.run_adapter(
            "synthetic-just-over",
            lambda: (
                clock.__setitem__(0, clock[0] + 30.001),
                RC_MOD.AdapterMetrics(io_bytes=1, cpu_percent=81, rss_mb=2049),
            )[1],
        )
        assert over_time.kind == "timeout_cancelled"
        assert controller.active_workers == 0
        # Because time cancelled early, best-effort metric checks did not run for the cancelled call.
        assert [(e.kind, e.limit, e.observed) for e in controller.exhaustion_log()] == [
            ("time", 30.0, pytest.approx(30.001)),
        ]

        # Single worker slot is genuinely reusable after timeout cancellation.
        recovered = controller.run_adapter(
            "synthetic-post-timeout",
            lambda: (
                clock.__setitem__(0, clock[0] + 1.0),
                RC_MOD.AdapterMetrics(io_bytes=1, cpu_percent=81, rss_mb=2049),
            )[1],
        )
        assert recovered.kind == "completed"
        assert controller.active_workers == 0
        assert [e.kind for e in controller.exhaustion_log()] == ["time", "io", "cpu", "rss"]


def test_best_effort_none_thresholds_do_not_emit_cpu_or_rss_exhaustions() -> None:
    budget = RC_MOD.ResourceBudget(
        max_workers=2,
        timeout_seconds=10.0,
        max_io_bytes=500,
        max_queue_depth=2,
        max_cpu_percent=None,
        max_rss_mb=None,
    )
    clock = [0.0]
    controller = RC_MOD.ResourceController(budget, clock=lambda: clock[0])
    with _offline_guard():
        outcome = controller.run_adapter(
            "synthetic-unbounded-cpu-rss",
            lambda: RC_MOD.AdapterMetrics(io_bytes=500, cpu_percent=100, rss_mb=65536),
        )
    assert outcome.kind == "completed"
    assert controller.exhaustion_log() == ()


def test_backoff_isolation_cap_and_reset_without_sleeping() -> None:
    assert [RC_MOD.backoff_seconds(n) for n in range(1, 9)] == [
        1.0,
        2.0,
        4.0,
        8.0,
        16.0,
        32.0,
        60.0,
        60.0,
    ]
    budget = RC_MOD.ResourceBudget(max_workers=1, timeout_seconds=30.0)
    clock = [0.0]
    controller = RC_MOD.ResourceController(budget, clock=lambda: clock[0])

    def _fail() -> None:
        raise RC_MOD.TransientAdapterError("synthetic transient error")

    with _offline_guard():
        # Seven consecutive failures reach the 60s cap and always release the worker slot.
        observed_delays = [
            controller.run_adapter("synthetic-adapter-a", _fail).delay_seconds for _ in range(7)
        ]
        assert observed_delays == [2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0]
        assert controller.active_workers == 0

        # A separate adapter starts with its own fresh attempt counter.
        other_delay = controller.run_adapter("synthetic-adapter-b", _fail).delay_seconds
        assert other_delay == 2.0

        # A successful run resets synthetic-adapter-a's counter back to 2.0 on next failure.
        ok = controller.run_adapter("synthetic-adapter-a", lambda: None)
        assert ok.kind == "completed"
        reset_delay = controller.run_adapter("synthetic-adapter-a", _fail).delay_seconds
        assert reset_delay == 2.0
        assert controller.exhaustion_log() == ()


@pytest.mark.parametrize(
    ("mode", "expected_outcome"),
    [
        ("hot", "skipped_hot"),
        ("battery_constrained", "skipped_battery"),
    ],
)
def test_hot_and_battery_modes_skip_before_slot_acquisition_even_when_pool_full(
    mode: str,
    expected_outcome: str,
) -> None:
    budget = RC_MOD.ResourceBudget(max_workers=1)
    controller = RC_MOD.ResourceController(budget, clock=lambda: 0.0)
    controller.acquire_slot()  # Pool is now completely full (active_workers == max_workers).
    called: list[str] = []

    with _offline_guard():
        controller.set_mode(mode)
        outcome = controller.run_adapter(
            "synthetic-safe-skip",
            lambda: (called.append("ran"), None)[1],
        )
        assert outcome.kind == expected_outcome
        assert called == []
        assert controller.active_workers == 1
        assert controller.exhaustion_log() == ()

        # Workload/compute adapters are also refused before slot acquisition.
        refused = controller.run_adapter(
            "synthetic-safe-skip-normal-only",
            lambda: (called.append("ran"), None)[1],
            kind="compute",
        )
        assert refused.kind == expected_outcome
        assert called == []

        controller.set_mode("normal")
        workload_refused = controller.run_adapter(
            "synthetic-workload-when-full",
            lambda: (called.append("ran"), None)[1],
            kind="workload",
        )
        assert workload_refused.kind == "refused_workload"
        assert called == []
        assert [(e.kind, e.limit, e.observed) for e in controller.exhaustion_log()] == [
            ("workload", "workload", "refused")
        ]

    controller.release_slot()
    assert controller.active_workers == 0


def test_hard_enforced_bounds_and_malformed_inputs_fail_closed() -> None:
    budget = RC_MOD.ResourceBudget(max_workers=1, max_queue_depth=1)
    clock = [10.0]
    controller = RC_MOD.ResourceController(budget, clock=lambda: clock[0])

    for bad_mode in ("", "turbo", "HOT", None):
        with pytest.raises(RC_MOD.ResourceControlError, match="mode must be one of"):
            controller.set_mode(bad_mode)  # type: ignore[arg-type]

    for bad_adapter_id in ("", None, 123):
        with pytest.raises(RC_MOD.ResourceControlError, match="adapter_id must be a non-empty string"):
            controller.run_adapter(bad_adapter_id, lambda: None)  # type: ignore[arg-type]

    for bad_task_id in ("", None, 42):
        with pytest.raises(RC_MOD.ResourceControlError, match="task_id must be a non-empty string"):
            controller.enqueue(bad_task_id)  # type: ignore[arg-type]

    with pytest.raises(RC_MOD.ResourceControlError, match="no worker slot to release"):
        controller.release_slot()

    controller.enqueue("synthetic-q1")
    with pytest.raises(RC_MOD.ResourceControlError, match="queue_exhausted"):
        controller.enqueue("synthetic-q2")
    assert controller.queued == ("synthetic-q1",)

    controller.acquire_slot()
    with pytest.raises(RC_MOD.ResourceControlError, match="concurrency_exhausted"):
        controller.acquire_slot()
    controller.release_slot()
    assert controller.active_workers == 0
    assert [(e.kind, e.limit, e.observed, e.at) for e in controller.exhaustion_log()] == [
        ("queue", 1, 2, 10.0),
        ("concurrency", 1, 2, 10.0),
    ]


# ------------------------------------------------------------------ negative controls


def test_negative_controls_detect_weakened_contract_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)
    orig_run_adapter = RC_MOD.ResourceController.run_adapter
    orig_acquire_slot = RC_MOD.ResourceController.acquire_slot
    orig_enqueue = RC_MOD.ResourceController.enqueue

    # 1. Weakening timeout '>' to '>=' must break LIM-03 exact boundary.
    def strict_ge_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = RC_MOD.PASSIVE_KIND,
    ) -> Any:
        orig_timeout = self._budget.timeout_seconds
        object.__setattr__(self._budget, "timeout_seconds", orig_timeout - 0.1)
        try:
            return orig_run_adapter(self, adapter_id, work_fn, kind=kind)
        finally:
            object.__setattr__(self._budget, "timeout_seconds", orig_timeout)

    RC_MOD.ResourceController.run_adapter = strict_ge_run_adapter
    try:
        assert _replay_case_separately(by_id["LIM-03-TIMEOUT-AND-METRIC-EXACT-BOUNDARY"])[
            "observed"
        ]["replayed"]["outcomes"] != ["completed"]
    finally:
        RC_MOD.ResourceController.run_adapter = orig_run_adapter

    # 2. Disabling timeout cancellation must break LIM-02 and LIM-04.
    def no_timeout_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = RC_MOD.PASSIVE_KIND,
    ) -> Any:
        orig_timeout = self._budget.timeout_seconds
        object.__setattr__(self._budget, "timeout_seconds", float("inf"))
        try:
            return orig_run_adapter(self, adapter_id, work_fn, kind=kind)
        finally:
            object.__setattr__(self._budget, "timeout_seconds", orig_timeout)

    RC_MOD.ResourceController.run_adapter = no_timeout_run_adapter
    try:
        for cid in ("LIM-02-SLOW-ADAPTER-TIMES-OUT", "LIM-04-TIMEOUT-JUST-ABOVE-BOUNDARY"):
            assert _replay_case_separately(by_id[cid])["observed"]["replayed"]["outcomes"] != [
                "timeout_cancelled"
            ], cid
    finally:
        RC_MOD.ResourceController.run_adapter = orig_run_adapter

    # 3. Ignoring hot/battery mode skips must break LIM-06 and LIM-07.
    def ignore_mode_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = RC_MOD.PASSIVE_KIND,
    ) -> Any:
        saved = self._mode
        self._mode = "normal"
        try:
            return orig_run_adapter(self, adapter_id, work_fn, kind=kind)
        finally:
            self._mode = saved

    RC_MOD.ResourceController.run_adapter = ignore_mode_run_adapter
    try:
        assert _replay_case_separately(by_id["LIM-06-HOT-MODE-SKIPS-SAFELY-AND-RECOVERS"])[
            "observed"
        ]["replayed"]["outcomes"] != ["skipped_hot", "completed"]
        assert _replay_case_separately(by_id["LIM-07-BATTERY-CONSTRAINED-MODE-SKIPS-SAFELY"])[
            "observed"
        ]["replayed"]["calls_made"] != []
    finally:
        RC_MOD.ResourceController.run_adapter = orig_run_adapter

    # 4. Allowing workload/compute adapters must break LIM-11.
    def allow_workload_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = RC_MOD.PASSIVE_KIND,
    ) -> Any:
        return orig_run_adapter(self, adapter_id, work_fn, kind=RC_MOD.PASSIVE_KIND)

    RC_MOD.ResourceController.run_adapter = allow_workload_run_adapter
    try:
        assert _replay_case_separately(by_id["LIM-11-WORKLOAD-AND-COMPUTE-ADAPTERS-REFUSED"])[
            "observed"
        ]["replayed"]["outcomes"] != ["refused_workload", "refused_workload"]
    finally:
        RC_MOD.ResourceController.run_adapter = orig_run_adapter

    # 5. Bypassing concurrency or queue bounds must break LIM-08 and LIM-09.
    def unbounded_acquire_slot(self: Any) -> None:
        self._workers += 1

    def unbounded_enqueue(self: Any, task_id: str) -> None:
        self._queue.append(task_id)

    RC_MOD.ResourceController.acquire_slot = unbounded_acquire_slot
    RC_MOD.ResourceController.enqueue = unbounded_enqueue
    try:
        assert _replay_case_separately(by_id["LIM-08-WORKER-CONCURRENCY-HARD-ENFORCED"])[
            "observed"
        ]["replayed"]["outcomes"] != by_id["LIM-08-WORKER-CONCURRENCY-HARD-ENFORCED"][
            "expected_outcome"
        ]["outcomes"]
        assert _replay_case_separately(by_id["LIM-09-QUEUE-BOUND-HARD-ENFORCED"])[
            "observed"
        ]["replayed"]["outcomes"] != by_id["LIM-09-QUEUE-BOUND-HARD-ENFORCED"][
            "expected_outcome"
        ]["outcomes"]
    finally:
        RC_MOD.ResourceController.acquire_slot = orig_acquire_slot
        RC_MOD.ResourceController.enqueue = orig_enqueue
