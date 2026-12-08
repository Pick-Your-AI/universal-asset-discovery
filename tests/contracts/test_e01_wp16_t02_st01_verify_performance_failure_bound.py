"""Failure and boundary contract replay tests for UAD-E01-WP16-T02-ST01 (#264).

Replays every negative and boundary performance case in
``tests/fixtures/planning/e01/performance.json`` against the parent T01
contract module (``docs/planning/e01/test_e01_performance.py``), parent
contract doc (``docs/planning/e01/performance.md``), and parent T02 contract
suite (``tests/contracts/test_e01_wp16_t02_performance.py``).

Verifies:
- Unique ``sys.modules`` keys (``uad_e01_wp16_t02_st01_*``) registered prior to
  ``exec_module`` with zero ``tests/contracts/__init__.py``.
- Separate recording of fixture ``input``/``preconditions``, ``expected``, and
  ``observed`` outcomes with ``live_pass=False`` and ``synthetic_only=True``.
- Explicit identification of unsupported platforms/permissions
  (``live_user_machine_measurement``, ``unprivileged_live_hardware_probing``,
  ``compute_work_scheduling``) and zero measuring of actual user machines.
- Deterministic offline replay of synthetic batches, delayed-collector
  thresholds, exact p95/RSS/sample boundaries, and all six distinct failure
  states (``delayed_collector``, ``user_machine_measurement_forbidden``,
  ``insufficient_samples``, ``over_budget``, ``unknown_workload``,
  ``invalid_shape``).
- Three-collections isolation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), preserved source lineage, explicit unverified fields,
  and separate compute opt-in gating.

Python 3.12+ stdlib + pytest only; 100% offline; zero telemetry or secrets.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "performance.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "performance.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_performance.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp16_t02_performance.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp16_t02_st01_parent_t01_performance"
T02_SYS_MODULE_KEY = "uad_e01_wp16_t02_st01_parent_t02_performance"

BOUNDARY_CASE_IDS = (
    "PERF-004-PASSIVE-RUN-EXACT-P95-AND-RSS-BOUNDARY",
    "PERF-005-PASSIVE-RUN-ONE-SAMPLE-SHORT-BOUNDARY",
    "PERF-006-PASSIVE-RUN-DELAYED-COLLECTOR-JUST-OVER-P95",
    "PERF-007-INGESTION-EXACT-P95-BOUNDARY",
)

NEGATIVE_CASE_IDS = (
    "PERF-008-DELAYED-COLLECTOR-PASSIVE-RUN",
    "PERF-009-DELAYED-COLLECTOR-RECONCILIATION",
    "PERF-010-USER-MACHINE-MEASUREMENT-REFUSED",
    "PERF-011-MISSING-SOURCE-PROVENANCE-REFUSED",
    "PERF-012-INSUFFICIENT-SAMPLES-REFUSED",
    "PERF-013-RSS-OVER-BUDGET-REFUSED",
    "PERF-014-NO-WORK-SCHEDULING-REFUSED",
    "PERF-015-INVALID-SHAPE-EMPTY-SAMPLES-REFUSED",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *BOUNDARY_CASE_IDS,
    *NEGATIVE_CASE_IDS,
)

EXPECTED_FAILURE_REASONS = frozenset(
    {
        "delayed_collector",
        "user_machine_measurement_forbidden",
        "insufficient_samples",
        "over_budget",
        "unknown_workload",
        "invalid_shape",
    }
)

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)

_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp16_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _case_records_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        record["case_id"]: record
        for record in fixture["acceptance_evidence"]["case_records"]
    }


def _collect_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _collect_keys_and_strings(value)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _collect_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _materialize_operation(operation: dict[str, Any]) -> dict[str, Any]:
    """Expand compact sample_segments into explicit synthetic sample dicts."""
    if "samples" in operation:
        return copy.deepcopy(operation)
    segments = operation.get("sample_segments")
    assert isinstance(segments, list) and segments, operation
    samples: list[dict[str, Any]] = []
    for seg in segments:
        count = int(seg["count"])
        template = {k: v for k, v in seg.items() if k != "count"}
        for _ in range(count):
            samples.append(dict(template))
    return {"workload": operation["workload"], "samples": samples}


def _evaluate_offline(harness: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Execute PerformanceHarness.evaluate offline with network/subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        return harness.evaluate(operation)


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one performance case against PARENT_T01 and return separate blocks."""
    case = _cases_by_id(fixture)[case_id]
    evidence_record = _case_records_by_id(fixture)[case_id]
    harness = PARENT_T01.PerformanceHarness(PARENT_T01.load_rows())

    raw_operations = (
        case["operations"] if "operations" in case else [case["operation"]]
    )
    replayed_outcomes = [
        _evaluate_offline(harness, _materialize_operation(raw_op))
        for raw_op in raw_operations
    ]

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": fixture["synthetic_only"],
        "live_pass": fixture["live_pass"],
        "input": {
            "collection": case["collection"],
            "preconditions": copy.deepcopy(case["preconditions"]),
            "input_preconditions": copy.deepcopy(
                evidence_record["input_preconditions"]
            ),
            "operation_count": len(raw_operations),
        },
        "expected": copy.deepcopy(case["expected"]),
        "observed": {
            "fixture_observed": copy.deepcopy(evidence_record["observed_outcome"]),
            "replayed_outcomes": replayed_outcomes,
            "live_pass": False,
            "synthetic_only": True,
        },
    }


# ------------------------------------------------------------------ layout & module registration


def test_unique_sys_modules_and_no_contracts_init() -> None:
    """Parent modules use unique uad_e01_wp16_t02_st01_* keys without __init__.py."""
    assert T01_SYS_MODULE_KEY in sys.modules
    assert T02_SYS_MODULE_KEY in sys.modules
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert PARENT_T01.__name__ == T01_SYS_MODULE_KEY
    assert PARENT_T02.__name__ == T02_SYS_MODULE_KEY
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "planning" / "e01" / "__init__.py").exists()
    assert not (ROOT / "docs" / "planning" / "e01" / "__init__.py").exists()
    for path in (
        FIXTURE_PATH,
        PARENT_T01_DOC_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T02_MODULE_PATH,
        THREE_COLLECTIONS_DOC_PATH,
    ):
        assert path.is_file(), path


# ------------------------------------------------------------------ safety, bounds & evidence


def test_fixture_safety_bounds_and_acceptance_evidence_structure() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate schemas."""
    fixture = _load_fixture()

    assert fixture["work_item"] == "UAD-E01-WP16-T02"
    assert fixture["issue"] == 228
    assert fixture["subtask"] == {"id": "UAD-E01-WP16-T02-ST01", "issue": 264}
    assert fixture["synthetic_only"] is True
    assert fixture["live_pass"] is False
    assert fixture["live_operations"] is False
    assert fixture["measuring_actual_user_machines"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False

    boundary = fixture["collection_boundary"]
    assert boundary["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["unverified_fields_explicit"] is True
    assert boundary["passive_discovery_opt_in_required_for_compute"] is True
    assert boundary["compute_opt_in_granted"] is False
    assert boundary["work_scheduling_allowed"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E01-WP16-T02-ST01"
    assert evidence["issue"] == 264
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

    unsupported = evidence["unsupported_platforms_or_permissions"]
    assert unsupported["live_user_machine_measurement"] == "forbidden_synthetic_batches_only"
    assert unsupported["unprivileged_live_hardware_probing"] == "unsupported_offline_only"
    assert (
        unsupported["compute_work_scheduling"]
        == "refused_no_work_scheduling_requires_separate_opt_in"
    )
    assert set(unsupported["disallowed_scheduling_workloads"]) == {
        "schedule_work",
        "launch",
        "run",
        "schedule",
    }
    assert set(unsupported["disallowed_sample_sources"]) == {
        "user_machine",
        "live_device",
        "missing_source",
    }
    assert set(evidence["distinct_failure_states"]) == EXPECTED_FAILURE_REASONS

    cases = _cases_by_id(fixture)
    records = _case_records_by_id(fixture)
    assert set(cases) == set(records)
    assert set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) <= set(cases)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw_text, marker

    keys, strings = _collect_keys_and_strings(fixture)
    assert not (keys & _FORBIDDEN_TELEMETRY_KEYS), keys & _FORBIDDEN_TELEMETRY_KEYS
    for text_val in strings:
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val

    for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[cid]
        record = records[cid]
        assert case["kind"] in {"negative", "boundary"}, cid
        assert record["classification"] == case["kind"], cid
        assert case["collection"] == "user_data", cid
        assert case["preconditions"]["measuring_user_machines"] is False, cid
        assert case["preconditions"]["network_access"] == "disabled", cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["compute_participation_opt_in"] is False, cid
        assert record["expected_outcome"] == case["expected"], cid
        assert record["expected_outcome"] is not record["observed_outcome"], cid
        assert record["observed_outcome"]["live_pass"] is False, cid
        assert record["observed_outcome"]["telemetry_present"] is False, cid
        assert record["observed_outcome"]["credentials_present"] is False, cid


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    """Replay each negative/boundary case offline and verify expected vs observed."""
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]
    assert record["observed"]["live_pass"] is False
    assert record["observed"]["synthetic_only"] is True

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed_outcomes = record["observed"]["replayed_outcomes"]

    assert fixture_observed["live_pass"] is False
    assert fixture_observed["telemetry_present"] is False
    assert fixture_observed["credentials_present"] is False
    assert replayed_outcomes, case_id

    for outcome in replayed_outcomes:
        assert outcome == expected, (case_id, outcome, expected)

    for key, expected_val in expected.items():
        assert fixture_observed[key] == expected_val, (case_id, key)

    # Mutating observed copies must never affect expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed_outcomes"][0]["mutated"] = True
    assert record["expected"] == _cases_by_id(fixture)[case_id]["expected"]


# ------------------------------------------------------------------ targeted boundary & failure checks


def test_exact_thresholds_and_one_unit_boundary_breaches() -> None:
    """Exact p95/RSS/sample boundaries accept; one-unit breaches refuse fail-closed."""
    fixture = _load_fixture()

    exact_passive = _replay_case(fixture, "PERF-004-PASSIVE-RUN-EXACT-P95-AND-RSS-BOUNDARY")
    assert exact_passive["observed"]["replayed_outcomes"] == [
        {
            "disposition": "accepted",
            "reason": "ok",
            "p50_ms": 200.0,
            "p95_ms": 500.0,
            "samples": 500,
        }
    ]

    exact_ingestion = _replay_case(fixture, "PERF-007-INGESTION-EXACT-P95-BOUNDARY")
    assert exact_ingestion["observed"]["replayed_outcomes"] == [
        {
            "disposition": "accepted",
            "reason": "ok",
            "p50_ms": 150.0,
            "p95_ms": 400.0,
            "samples": 300,
        }
    ]

    one_short = _replay_case(fixture, "PERF-005-PASSIVE-RUN-ONE-SAMPLE-SHORT-BOUNDARY")
    assert one_short["observed"]["replayed_outcomes"] == [
        {"disposition": "refused", "reason": "insufficient_samples"}
    ]

    just_over = _replay_case(
        fixture, "PERF-006-PASSIVE-RUN-DELAYED-COLLECTOR-JUST-OVER-P95"
    )
    assert just_over["observed"]["replayed_outcomes"] == [
        {
            "disposition": "refused",
            "reason": "delayed_collector",
            "p95_ms": 501.0,
            "threshold_ms": 500.0,
        }
    ]

    # Verify one-unit boundaries across every workload in the T01 manifest.
    harness = PARENT_T01.PerformanceHarness(PARENT_T01.load_rows())
    for budget in fixture["agreed_budgets"]:
        workload = budget["workload"]
        sample_size = int(budget["sample_size"])
        p95_limit = float(budget["p95_ms"])
        rss_limit = float(budget["rss_mib"])

        short_res = _evaluate_offline(
            harness,
            {
                "workload": workload,
                "samples": PARENT_T01.synthetic_batch(
                    sample_size - 1, latency_ms=p95_limit, rss_mib=rss_limit
                ),
            },
        )
        assert short_res == {"disposition": "refused", "reason": "insufficient_samples"}

        slow_res = _evaluate_offline(
            harness,
            {
                "workload": workload,
                "samples": PARENT_T01.synthetic_batch(
                    sample_size, latency_ms=p95_limit + 1.0, rss_mib=rss_limit
                ),
            },
        )
        assert slow_res == {
            "disposition": "refused",
            "reason": "delayed_collector",
            "p95_ms": p95_limit + 1.0,
            "threshold_ms": p95_limit,
        }

        rss_res = _evaluate_offline(
            harness,
            {
                "workload": workload,
                "samples": PARENT_T01.synthetic_batch(
                    sample_size, latency_ms=p95_limit, rss_mib=rss_limit + 1.0
                ),
            },
        )
        assert rss_res == {
            "disposition": "refused",
            "reason": "over_budget",
            "counter": "rss",
            "peak": rss_limit + 1.0,
            "threshold": rss_limit,
        }


def test_delayed_collector_and_over_budget_never_silent_pass() -> None:
    """Delayed collectors and RSS over-budget batches refuse with explicit metrics."""
    fixture = _load_fixture()

    for case_id in (
        "PERF-006-PASSIVE-RUN-DELAYED-COLLECTOR-JUST-OVER-P95",
        "PERF-008-DELAYED-COLLECTOR-PASSIVE-RUN",
        "PERF-009-DELAYED-COLLECTOR-RECONCILIATION",
    ):
        rec = _replay_case(fixture, case_id)
        outcome = rec["observed"]["replayed_outcomes"][0]
        assert outcome["disposition"] == "refused", case_id
        assert outcome["reason"] == "delayed_collector", case_id
        assert outcome["p95_ms"] > outcome["threshold_ms"], case_id
        assert rec["live_pass"] is False, case_id

    rss_rec = _replay_case(fixture, "PERF-013-RSS-OVER-BUDGET-REFUSED")
    rss_outcome = rss_rec["observed"]["replayed_outcomes"][0]
    assert rss_outcome == {
        "disposition": "refused",
        "reason": "over_budget",
        "counter": "rss",
        "peak": 200.0,
        "threshold": 80.0,
    }
    assert rss_outcome["peak"] > rss_outcome["threshold"]


def test_zero_user_machine_measurement_and_unsupported_sources_fail_closed() -> None:
    """User-machine, live-device, non-dict, and missing-source samples refuse fail-closed."""
    fixture = _load_fixture()

    for case_id in (
        "PERF-010-USER-MACHINE-MEASUREMENT-REFUSED",
        "PERF-011-MISSING-SOURCE-PROVENANCE-REFUSED",
    ):
        rec = _replay_case(fixture, case_id)
        assert rec["input"]["preconditions"]["synthetic_only"] is False, case_id
        assert rec["input"]["preconditions"]["measuring_user_machines"] is False, case_id
        assert rec["observed"]["replayed_outcomes"] == [
            {
                "disposition": "refused",
                "reason": "user_machine_measurement_forbidden",
            }
        ]

    # Probe every disallowed sample source declared in acceptance_evidence plus non-dict shape.
    harness = PARENT_T01.PerformanceHarness(PARENT_T01.load_rows())
    for disallowed_source in fixture["acceptance_evidence"][
        "unsupported_platforms_or_permissions"
    ]["disallowed_sample_sources"]:
        batch = PARENT_T01.synthetic_batch(500, latency_ms=50.0, rss_mib=20.0)
        if disallowed_source == "missing_source":
            del batch[499]["source"]
        else:
            batch[499]["source"] = disallowed_source
        res = _evaluate_offline(harness, {"workload": "passive-run", "samples": batch})
        assert res == {
            "disposition": "refused",
            "reason": "user_machine_measurement_forbidden",
        }

    non_dict_res = _evaluate_offline(
        harness,
        {"workload": "passive-run", "samples": ["not-a-sample-dict"]},
    )
    assert non_dict_res == {
        "disposition": "refused",
        "reason": "user_machine_measurement_forbidden",
    }


def test_no_work_scheduling_invalid_shapes_and_distinct_failure_reasons() -> None:
    """Work scheduling, invalid sample shapes, and all six failure states stay distinct."""
    fixture = _load_fixture()

    sched_rec = _replay_case(fixture, "PERF-014-NO-WORK-SCHEDULING-REFUSED")
    assert len(sched_rec["observed"]["replayed_outcomes"]) == 4
    assert all(
        out == {"disposition": "refused", "reason": "unknown_workload"}
        for out in sched_rec["observed"]["replayed_outcomes"]
    )
    assert sched_rec["input"]["preconditions"]["work_scheduling_allowed"] is False

    invalid_rec = _replay_case(fixture, "PERF-015-INVALID-SHAPE-EMPTY-SAMPLES-REFUSED")
    assert len(invalid_rec["observed"]["replayed_outcomes"]) == 2
    assert all(
        out == {"disposition": "refused", "reason": "invalid_shape"}
        for out in invalid_rec["observed"]["replayed_outcomes"]
    )

    # Extra non-string workload and missing-samples probes remain fail-closed.
    harness = PARENT_T01.PerformanceHarness(PARENT_T01.load_rows())
    assert _evaluate_offline(
        harness, {"workload": 123, "samples": PARENT_T01.synthetic_batch(1)}
    ) == {"disposition": "refused", "reason": "unknown_workload"}
    assert _evaluate_offline(harness, {"workload": "passive-run"}) == {
        "disposition": "refused",
        "reason": "invalid_shape",
    }

    observed_failure_reasons: set[str] = set()
    for case_id in NEGATIVE_CASE_IDS:
        rec = _replay_case(fixture, case_id)
        for out in rec["observed"]["replayed_outcomes"]:
            assert out["disposition"] == "refused", case_id
            observed_failure_reasons.add(out["reason"])

    assert observed_failure_reasons == EXPECTED_FAILURE_REASONS


def test_three_collections_doc_and_deterministic_replay_immutability() -> None:
    """Three-collections architecture stays intact and replays never mutate fixtures."""
    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_doc

    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first_run = [
        _replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second_run = [
        _replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first_run == second_run
    assert fixture == snapshot


def test_no_network_imports_or_local_home_paths_in_this_test_file() -> None:
    """This test module uses stdlib + pytest only, with zero network or local paths."""
    source = Path(__file__).read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("requests", "httpx", "urllib", "http.client"):
                assert banned not in stripped, stripped
    assert not re.search(r"/(?:Users|home)/[A-Za-z0-9._-]+/", source)
