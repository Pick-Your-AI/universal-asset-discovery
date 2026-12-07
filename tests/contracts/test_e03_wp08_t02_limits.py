"""Offline contract tests for UAD-E03-WP08-T02 (#307) and UAD-E03-WP08-T02-ST01 (#335).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/limits.json` against the resource-controls contract
(`packages/uad_resource_controls/resource_controls.py` and `docs/planning/e03/limits.md`):
- Records inputs/preconditions, expected outcomes, failure states, and observed
  outcomes separately (`live_pass=False`, `not_a_live_pass=True`)
- Verifies slow-adapter timeout cancellation (`timeout_cancelled`), strict `>`
  boundary behavior at `timeout_seconds`, and worker-slot release on timeout
- Verifies transient failure backoff (`retry_wait`) with capped exponential delay,
  counter reset after recovery, and caller-owned timers (controller never sleeps)
- Verifies `hot` and `battery_constrained` modes skip safely before slot
  acquisition or adapter execution with zero exhaustion events, and recover in
  `normal` mode
- Verifies platform-enforced bounds (concurrency, time, queue, workload/compute
  refusal, malformed inputs) fail closed while best-effort measured bounds
  (`io`, `cpu`, `rss`) emit observable `BudgetExhaustion` events without crashing
- Verifies three-collection separation (`user_data`, `hardware_catalog`,
  `software_catalog`), source payload lineage, explicit unverified fields,
  and separate compute opt-in
- Catches weakened invariants through negative control checks

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "limits.json"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "resource-controls.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_resource_controls" / "resource_controls.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_resource_controls" / "tests" / "test_resource_controls.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "limits.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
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


def _load_resource_controls_module() -> Any:
    """Load the parent T01 resource controls module with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp08_t01_resource_controls"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rc_mod = _load_resource_controls_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_strings_and_keys(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_strings_and_keys(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_strings_and_keys(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically replay a fixture case against ResourceController."""
    pre = case["input_preconditions"]
    budget = rc_mod.ResourceBudget(**pre["budget"])
    clock = [0.0]
    controller = rc_mod.ResourceController(budget, clock=lambda: clock[0])
    if pre.get("mode") and pre["mode"] != "normal":
        controller.set_mode(pre["mode"])

    outcomes: list[str] = []
    delays: list[float] = []
    calls_made: list[str] = []

    for step in pre["steps"]:
        op = step["op"]
        if op == "set_mode":
            try:
                controller.set_mode(step["mode"])
            except rc_mod.ResourceControlError as exc:
                outcomes.append(f"error:{exc}")
        elif op == "acquire_slot":
            try:
                controller.acquire_slot()
                outcomes.append("acquired")
            except rc_mod.ResourceControlError as exc:
                outcomes.append(f"error:{exc}")
        elif op == "release_slot":
            try:
                controller.release_slot()
                outcomes.append("released")
            except rc_mod.ResourceControlError as exc:
                outcomes.append(f"error:{exc}")
        elif op == "enqueue":
            try:
                controller.enqueue(step["task_id"])
                outcomes.append("enqueued")
            except rc_mod.ResourceControlError as exc:
                outcomes.append(f"error:{exc}")
        elif op == "run_adapter":
            def _make_work(current_step: dict[str, Any]) -> Any:
                def work() -> Any:
                    calls_made.append(current_step["adapter_id"])
                    if current_step.get("transient"):
                        raise rc_mod.TransientAdapterError("synthetic transient failure")
                    clock[0] += current_step["advance"]
                    raw_metrics = current_step.get("metrics")
                    return rc_mod.AdapterMetrics(**raw_metrics) if raw_metrics else None

                return work

            try:
                outcome = controller.run_adapter(
                    step["adapter_id"],
                    _make_work(step),
                    kind=step.get("kind", rc_mod.PASSIVE_KIND),
                )
                outcomes.append(outcome.kind)
                delays.append(outcome.delay_seconds)
            except rc_mod.ResourceControlError as exc:
                outcomes.append(f"error:{exc}")
        else:
            raise AssertionError(f"unknown step op: {op}")

    exhaustions = [
        {"kind": event.kind, "limit": event.limit, "observed": event.observed}
        for event in controller.exhaustion_log()
    ]
    result: dict[str, Any] = {
        "outcomes": outcomes,
        "delays_seconds": delays,
        "calls_made": calls_made,
        "active_workers_after": controller.active_workers,
        "queued_after": list(controller.queued),
        "exhaustion_events": exhaustions,
        "clock_elapsed": clock[0],
    }
    if "backoff_schedule_attempts" in pre:
        result["backoff_schedule_delays"] = [
            rc_mod.backoff_seconds(attempt) for attempt in pre["backoff_schedule_attempts"]
        ]
    return result


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.resource-controls.limits.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == rc_mod.CONTRACT_VERSION_STR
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

    keys, strings = _walk_strings_and_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


# ------------------------------------------------------------------ architectural & contract alignment


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["clock_source"] == "injectable_deterministic_clock"
    assert pre["passive_discovery_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert tuple(pre["enforcement_model"]["platform_enforced"]) == rc_mod.ENFORCED_KINDS
    assert tuple(pre["enforcement_model"]["best_effort_measured"]) == rc_mod.MEASURED_KINDS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["no_compute_workloads"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    limits_doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for marker in (
        "timeout_cancelled",
        "retry_wait",
        "skipped_hot",
        "skipped_battery",
        "refused_workload",
        "concurrency_exhausted",
        "queue_exhausted",
        "best-effort",
    ):
        assert marker in limits_doc, marker

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_host_os_cgroup_or_job_object_enforcement",
        "live_proc_or_rss_cpu_telemetry_sampling",
        "live_thermal_or_battery_hardware_sensors",
        "denied_runtime_permission_or_sandbox_block",
        "compute_participation_without_separate_opt_in",
        "live_collector_network_or_device_telemetry",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


# ------------------------------------------------------------------ table-driven replay & ST01 parity


def test_all_cases_record_separate_input_expected_failure_observed_and_replay_cleanly() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id values"
    assert tuple(case_ids) == EXPECTED_CASE_IDS
    assert {case["classification"] for case in cases} == {
        "positive",
        "negative",
        "boundary",
    }

    required_case_keys = {
        "case_id",
        "classification",
        "category",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_case_keys <= set(case.keys()), cid

        pre = case["input_preconditions"]
        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        lineage = pre["source_lineage"]
        assert lineage["collection"] == "user_data", cid
        assert lineage["source_id"].startswith("synthetic:"), cid
        assert lineage["source_record_id"].startswith("synthetic-"), cid
        assert isinstance(lineage["unverified_fields"], list), cid

        failure = case["failure_state"]
        assert failure["not_a_live_pass"] is True, cid
        assert isinstance(failure["failure_triggered"], bool), cid
        assert isinstance(failure["disposition"], str) and failure["disposition"], cid
        assert isinstance(failure["reason"], str) and failure["reason"], cid

        observed = case["observed_outcome"]
        expected = case["expected_outcome"]
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid

        replayed = _replay_case(case)
        assert replayed["outcomes"] == expected["outcomes"], cid
        assert replayed["outcomes"] == observed["outcomes"], cid
        assert replayed["active_workers_after"] == expected["active_workers_after"], cid
        assert replayed["active_workers_after"] == observed["active_workers_after"], cid
        assert replayed["exhaustion_events"] == expected["exhaustion_events"], cid
        assert replayed["exhaustion_events"] == observed["exhaustion_events"], cid

        if "calls_made" in expected:
            assert replayed["calls_made"] == expected["calls_made"], cid
            assert replayed["calls_made"] == observed["calls_made"], cid
        if "delays_seconds" in expected:
            assert replayed["delays_seconds"] == expected["delays_seconds"], cid
            assert replayed["delays_seconds"] == observed["delays_seconds"], cid
        if "queued_after" in expected:
            assert replayed["queued_after"] == expected["queued_after"], cid
            assert replayed["queued_after"] == observed["queued_after"], cid
        if "backoff_schedule_delays" in expected:
            assert replayed["backoff_schedule_delays"] == expected["backoff_schedule_delays"], cid
            assert replayed["backoff_schedule_delays"] == observed["backoff_schedule_delays"], cid


# ------------------------------------------------------------------ explicit #307 acceptance behaviors


def test_slow_adapter_timeout_and_exact_boundary_semantics() -> None:
    fixture = _load_fixture()
    cases_by_id = {c["case_id"]: c for c in fixture["cases"]}

    slow = _replay_case(cases_by_id["LIM-02-SLOW-ADAPTER-TIMES-OUT"])
    assert slow["outcomes"] == ["timeout_cancelled"]
    assert slow["active_workers_after"] == 0
    assert slow["exhaustion_events"] == [{"kind": "time", "limit": 30.0, "observed": 40.0}]

    exact = _replay_case(cases_by_id["LIM-03-TIMEOUT-AND-METRIC-EXACT-BOUNDARY"])
    assert exact["outcomes"] == ["completed"]
    assert exact["exhaustion_events"] == []

    over = _replay_case(cases_by_id["LIM-04-TIMEOUT-JUST-ABOVE-BOUNDARY"])
    assert over["outcomes"] == ["timeout_cancelled"]
    assert over["exhaustion_events"] == [{"kind": "time", "limit": 30.0, "observed": 30.5}]


def test_backoff_triggers_caps_and_resets_without_sleeping() -> None:
    fixture = _load_fixture()
    case = next(
        c for c in fixture["cases"] if c["case_id"] == "LIM-05-BACKOFF-EXPONENTIAL-CAPPED-AND-RESET"
    )
    replayed = _replay_case(case)
    assert replayed["outcomes"] == ["retry_wait", "retry_wait", "completed", "retry_wait"]
    assert replayed["delays_seconds"] == [2.0, 4.0, 0.0, 2.0]
    assert replayed["backoff_schedule_delays"] == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0]
    # Only the single successful run advanced the injected clock by 1.0 s; controller never slept.
    assert replayed["clock_elapsed"] == 1.0


def test_hot_and_battery_constrained_modes_skip_safely_and_recover() -> None:
    fixture = _load_fixture()
    cases_by_id = {c["case_id"]: c for c in fixture["cases"]}

    hot = _replay_case(cases_by_id["LIM-06-HOT-MODE-SKIPS-SAFELY-AND-RECOVERS"])
    assert hot["outcomes"] == ["skipped_hot", "completed"]
    assert hot["calls_made"] == ["synthetic-hot-adapter"]
    assert hot["exhaustion_events"] == []
    assert hot["active_workers_after"] == 0

    battery = _replay_case(cases_by_id["LIM-07-BATTERY-CONSTRAINED-MODE-SKIPS-SAFELY"])
    assert battery["outcomes"] == ["skipped_battery"]
    assert battery["calls_made"] == []
    assert battery["exhaustion_events"] == []
    assert battery["active_workers_after"] == 0


# ------------------------------------------------------------------ negative controls


def test_negative_controls_catch_weakened_limit_invariants() -> None:
    fixture = _load_fixture()
    cases_by_id = {c["case_id"]: c for c in fixture["cases"]}

    # 1. Ignoring timeout cancellation must cause LIM-02 and LIM-04 to fail.
    orig_run_adapter = rc_mod.ResourceController.run_adapter

    def no_timeout_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = rc_mod.PASSIVE_KIND,
    ) -> Any:
        orig_timeout = self._budget.timeout_seconds
        object.__setattr__(self._budget, "timeout_seconds", float("inf"))
        try:
            return orig_run_adapter(self, adapter_id, work_fn, kind=kind)
        finally:
            object.__setattr__(self._budget, "timeout_seconds", orig_timeout)

    rc_mod.ResourceController.run_adapter = no_timeout_run_adapter
    try:
        assert _replay_case(cases_by_id["LIM-02-SLOW-ADAPTER-TIMES-OUT"])["outcomes"] != ["timeout_cancelled"]
        assert _replay_case(cases_by_id["LIM-04-TIMEOUT-JUST-ABOVE-BOUNDARY"])["outcomes"] != ["timeout_cancelled"]
    finally:
        rc_mod.ResourceController.run_adapter = orig_run_adapter

    # 2. Running adapters in hot/battery_constrained mode must fail LIM-06 and LIM-07.
    def ignore_mode_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = rc_mod.PASSIVE_KIND,
    ) -> Any:
        saved_mode = self._mode
        self._mode = "normal"
        try:
            return orig_run_adapter(self, adapter_id, work_fn, kind=kind)
        finally:
            self._mode = saved_mode

    rc_mod.ResourceController.run_adapter = ignore_mode_run_adapter
    try:
        assert _replay_case(cases_by_id["LIM-07-BATTERY-CONSTRAINED-MODE-SKIPS-SAFELY"])["calls_made"] != []
    finally:
        rc_mod.ResourceController.run_adapter = orig_run_adapter

    # 3. Allowing workload/compute adapters must fail LIM-11.
    def allow_workload_run_adapter(
        self: Any,
        adapter_id: str,
        work_fn: Any,
        *,
        kind: str = rc_mod.PASSIVE_KIND,
    ) -> Any:
        return orig_run_adapter(self, adapter_id, work_fn, kind=rc_mod.PASSIVE_KIND)

    rc_mod.ResourceController.run_adapter = allow_workload_run_adapter
    try:
        assert _replay_case(cases_by_id["LIM-11-WORKLOAD-AND-COMPUTE-ADAPTERS-REFUSED"])["outcomes"] != [
            "refused_workload",
            "refused_workload",
        ]
    finally:
        rc_mod.ResourceController.run_adapter = orig_run_adapter
