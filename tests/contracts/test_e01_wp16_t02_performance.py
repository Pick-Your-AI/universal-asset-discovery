"""Offline contract tests for UAD-E01-WP16-T02 (#228) and UAD-E01-WP16-T02-ST01 (#264).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/performance.json` against the performance budget
contract (`docs/planning/e01/performance.md` and parent module
`docs/planning/e01/test_e01_performance.py`):
- Agreed p50/p95 timings, sample sizes, and CPU/RSS/I/O counters align with
  the performance manifest for passive-run, ingestion, and reconciliation
- Positive, negative, and boundary synthetic batch cases execute against
  `PerformanceHarness` with explicit expected outcomes
- Delayed collector detection (`delayed_collector`) across boundary and full
  exceedance cases without silent acceptance
- Zero measuring of actual user machines (`user_machine_measurement_forbidden`)
  for both explicit user-machine samples and missing source provenance
- Insufficient samples, RSS over-budget, invalid shape, and no-work-scheduling
  refusals remain distinct and fail closed
- Three-collections boundary (`user_data`, `hardware_catalog`,
  `software_catalog`), source lineage, and separate compute opt-in gate
- Separate recording of fixture input/preconditions, expected outcomes, and
  observed outcomes with live_pass=False and zero telemetry or credentials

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "performance.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "performance.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_performance.py"

TELEMETRY_KEY_MARKERS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
    }
)

SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp16_t01_performance"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _materialize_operation(operation: dict[str, Any]) -> dict[str, Any]:
    """Expand compact synthetic sample_segments into explicit sample dicts."""
    if "samples" in operation:
        return dict(operation)
    segments = operation.get("sample_segments")
    assert isinstance(segments, list) and segments, operation
    samples: list[dict[str, Any]] = []
    for seg in segments:
        count = int(seg["count"])
        template = {k: v for k, v in seg.items() if k != "count"}
        for _ in range(count):
            samples.append(dict(template))
    return {"workload": operation["workload"], "samples": samples}


# ------------------------------------------------------------------ safety & layout


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_and_synthetic_safety_invariants() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "performance.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP16-T02"
    assert fixture["issue"] == 228
    assert fixture["parent"] == {"id": "UAD-E01-WP16", "issue": 73}
    assert fixture["t01_contract"]["id"] == "UAD-E01-WP16-T01"
    assert fixture["t01_contract"]["issue"] == 227
    assert fixture["subtask"] == {"id": "UAD-E01-WP16-T02-ST01", "issue": 264}

    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False
    assert fixture["live_pass"] is False
    assert fixture["measuring_actual_user_machines"] is False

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

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids))
    expected_ids = {
        "PERF-001-PASSIVE-RUN-SYNTHETIC-WITHIN-BUDGET",
        "PERF-002-INGESTION-SYNTHETIC-WITHIN-BUDGET",
        "PERF-003-RECONCILIATION-SYNTHETIC-WITHIN-BUDGET",
        "PERF-004-PASSIVE-RUN-EXACT-P95-AND-RSS-BOUNDARY",
        "PERF-005-PASSIVE-RUN-ONE-SAMPLE-SHORT-BOUNDARY",
        "PERF-006-PASSIVE-RUN-DELAYED-COLLECTOR-JUST-OVER-P95",
        "PERF-007-INGESTION-EXACT-P95-BOUNDARY",
        "PERF-008-DELAYED-COLLECTOR-PASSIVE-RUN",
        "PERF-009-DELAYED-COLLECTOR-RECONCILIATION",
        "PERF-010-USER-MACHINE-MEASUREMENT-REFUSED",
        "PERF-011-MISSING-SOURCE-PROVENANCE-REFUSED",
        "PERF-012-INSUFFICIENT-SAMPLES-REFUSED",
        "PERF-013-RSS-OVER-BUDGET-REFUSED",
        "PERF-014-NO-WORK-SCHEDULING-REFUSED",
        "PERF-015-INVALID-SHAPE-EMPTY-SAMPLES-REFUSED",
    }
    assert expected_ids <= set(case_ids)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in SECRET_MARKERS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )

    keys, strings = _walk_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    for telemetry_key in TELEMETRY_KEY_MARKERS:
        assert telemetry_key not in lowered_keys, telemetry_key
    for text_val in strings:
        for net_needle in ("http://", "https://"):
            assert net_needle not in text_val.lower(), text_val


# ------------------------------------------------------------------ budget alignment


def test_agreed_budgets_align_with_t01_manifest() -> None:
    fixture = _load_fixture()
    doc_rows = {row.workload: row for row in t01.load_rows()}
    fixture_budgets = {row["workload"]: row for row in fixture["agreed_budgets"]}

    assert set(fixture_budgets) == set(doc_rows) == {
        "passive-run",
        "ingestion",
        "reconciliation",
    }

    for workload, doc_row in doc_rows.items():
        fix_row = fixture_budgets[workload]
        assert fix_row["scope"] == doc_row.scope
        assert fix_row["timings"] == doc_row.timings
        assert fix_row["sample_size"] == doc_row.sample_size
        assert fix_row["counters"] == doc_row.counters
        assert fix_row["scheduling"] == doc_row.scheduling == "no work scheduling"
        assert fix_row["timings"] == f"p50 {fix_row['p50_ms']}ms p95 {fix_row['p95_ms']}ms"
        assert (
            fix_row["counters"]
            == f"cpu {fix_row['cpu_pct']}% rss {fix_row['rss_mib']}MiB io {fix_row['io_mib']}MiB"
        )


# ------------------------------------------------------------------ harness execution


def test_all_fixture_cases_match_harness_expected_outcomes() -> None:
    fixture = _load_fixture()
    harness = t01.PerformanceHarness(t01.load_rows())
    budgets = {row["workload"]: row for row in fixture["agreed_budgets"]}

    for case in fixture["cases"]:
        assert case["collection"] == "user_data"
        assert case["preconditions"]["measuring_user_machines"] is False
        assert case["preconditions"]["network_access"] == "disabled"
        assert case["preconditions"]["live_operations"] is False

        if "operations" in case:
            for raw_op in case["operations"]:
                result = harness.evaluate(_materialize_operation(raw_op))
                assert result == case["expected"], f"{case['case_id']} ({raw_op['workload']})"
        else:
            op = _materialize_operation(case["operation"])
            result = harness.evaluate(op)
            assert result == case["expected"], case["case_id"]
            if case["kind"] == "positive":
                budget = budgets[op["workload"]]
                assert result["disposition"] == "accepted"
                assert result["p50_ms"] <= budget["p50_ms"]
                assert result["p95_ms"] <= budget["p95_ms"]
                assert result["samples"] >= budget["sample_size"]
                assert max(s["cpu_pct"] for s in op["samples"]) <= budget["cpu_pct"]
                assert max(s["rss_mib"] for s in op["samples"]) <= budget["rss_mib"]
                assert max(s["io_mib"] for s in op["samples"]) <= budget["io_mib"]


def test_boundary_and_delayed_collector_cases() -> None:
    fixture = _load_fixture()
    harness = t01.PerformanceHarness(t01.load_rows())

    exact_passive = _case_by_id(fixture, "PERF-004-PASSIVE-RUN-EXACT-P95-AND-RSS-BOUNDARY")
    exact_passive_res = harness.evaluate(_materialize_operation(exact_passive["operation"]))
    assert exact_passive_res["disposition"] == "accepted"
    assert exact_passive_res["p95_ms"] == 500.0

    one_short = _case_by_id(fixture, "PERF-005-PASSIVE-RUN-ONE-SAMPLE-SHORT-BOUNDARY")
    one_short_res = harness.evaluate(_materialize_operation(one_short["operation"]))
    assert one_short_res == {"disposition": "refused", "reason": "insufficient_samples"}

    just_over = _case_by_id(fixture, "PERF-006-PASSIVE-RUN-DELAYED-COLLECTOR-JUST-OVER-P95")
    just_over_res = harness.evaluate(_materialize_operation(just_over["operation"]))
    assert just_over_res["disposition"] == "refused"
    assert just_over_res["reason"] == "delayed_collector"
    assert just_over_res["p95_ms"] == 501.0
    assert just_over_res["threshold_ms"] == 500.0

    for delayed_id in (
        "PERF-008-DELAYED-COLLECTOR-PASSIVE-RUN",
        "PERF-009-DELAYED-COLLECTOR-RECONCILIATION",
    ):
        case = _case_by_id(fixture, delayed_id)
        res = harness.evaluate(_materialize_operation(case["operation"]))
        assert res["disposition"] == "refused"
        assert res["reason"] == "delayed_collector"
        assert res["p95_ms"] > res["threshold_ms"]


def test_zero_user_machine_measurement_and_distinct_failure_states() -> None:
    fixture = _load_fixture()
    harness = t01.PerformanceHarness(t01.load_rows())

    for cid in (
        "PERF-010-USER-MACHINE-MEASUREMENT-REFUSED",
        "PERF-011-MISSING-SOURCE-PROVENANCE-REFUSED",
    ):
        case = _case_by_id(fixture, cid)
        assert case["preconditions"]["synthetic_only"] is False
        assert case["preconditions"]["measuring_user_machines"] is False
        res = harness.evaluate(_materialize_operation(case["operation"]))
        assert res == {
            "disposition": "refused",
            "reason": "user_machine_measurement_forbidden",
        }

    failure_reasons = set()
    for cid in (
        "PERF-008-DELAYED-COLLECTOR-PASSIVE-RUN",
        "PERF-010-USER-MACHINE-MEASUREMENT-REFUSED",
        "PERF-012-INSUFFICIENT-SAMPLES-REFUSED",
        "PERF-013-RSS-OVER-BUDGET-REFUSED",
        "PERF-014-NO-WORK-SCHEDULING-REFUSED",
        "PERF-015-INVALID-SHAPE-EMPTY-SAMPLES-REFUSED",
    ):
        case = _case_by_id(fixture, cid)
        raw_op = case["operations"][0] if "operations" in case else case["operation"]
        res = harness.evaluate(_materialize_operation(raw_op))
        assert res["disposition"] == "refused"
        failure_reasons.add(res["reason"])

    assert failure_reasons == {
        "delayed_collector",
        "user_machine_measurement_forbidden",
        "insufficient_samples",
        "over_budget",
        "unknown_workload",
        "invalid_shape",
    }


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_observed_separately() -> None:
    fixture = _load_fixture()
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

    distinct = evidence["distinct_failure_states"]
    assert set(distinct) == {
        "delayed_collector",
        "user_machine_measurement_forbidden",
        "insufficient_samples",
        "over_budget",
        "unknown_workload",
        "invalid_shape",
    }

    case_map = {case["case_id"]: case for case in fixture["cases"]}
    records = {rec["case_id"]: rec for rec in evidence["case_records"]}
    assert set(records) == set(case_map)

    for case_id, record in records.items():
        case = case_map[case_id]
        assert record["classification"] == case["kind"]
        assert record["classification"] in {"positive", "negative", "boundary"}
        assert isinstance(record["input_preconditions"], dict) and record["input_preconditions"]
        assert record["expected_outcome"] == case["expected"], case_id
        observed = record["observed_outcome"]
        assert observed["live_pass"] is False
        assert observed["telemetry_present"] is False
        assert observed["credentials_present"] is False
        for key, val in record["expected_outcome"].items():
            assert observed[key] == val, f"{case_id}.{key}"


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
