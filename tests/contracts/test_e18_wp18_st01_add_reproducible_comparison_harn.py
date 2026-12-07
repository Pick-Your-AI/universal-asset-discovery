"""Offline ST01 contract tests for reproducible comparison harness (UAD-E18-WP18-T01-ST01, #1382).

Exercises the parent T01 normalization & DB benchmark harness
(`tests/contracts/e18_wp18_measure_normalization_database_t.py`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp18-st01/add_reproducible_comparison_harn.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Persists machine-readable pre/post evidence bundles and evaluates owner-approved
    configurable regression thresholds across p50, p95, elapsed_ms, and rows_per_sec.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs and persisted round-trips.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed negative controls: refuses mismatched seed, runner profile fields,
    workload fields, incomplete stage pairs, stage-row-level tampers, non-synthetic
    evidence, passive-boundary violations, unapproved thresholds, persisted bundle
    tampering, and hygiene boundary mutations BEFORE claiming any regression.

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
from typing import Any, Callable, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_HARNESS_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp18_measure_normalization_database_t.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp18-measure-normalization-database-t.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp18-st01"
    / "add_reproducible_comparison_harn.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP18-T01-ST01.md"


def _load_parent_harness() -> Any:
    """Load parent T01 harness, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp18_st01_parent_harness"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


H = _load_parent_harness()
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
PRNG_SEED: int = int(ST01_FIXTURE["prng_seed"])
ALT_PRNG_SEED: int = int(ST01_FIXTURE["alternate_prng_seed"])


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


def _make_ticked_replay_clock(
    durations_ms: list[float],
    *,
    start_tick: int,
    tick_step: int,
) -> tuple[Callable[[], int], list[int]]:
    """Wrap parent deterministic replay clock with a monotonic logical tick trace."""
    inner_clock = H.make_replay_clock(durations_ms)
    ticks: list[int] = []
    current_tick = start_tick

    def _clock() -> int:
        nonlocal current_tick
        ticks.append(current_tick)
        current_tick += tick_step
        return inner_clock()

    return _clock, ticks


_SUITE_REPLAY_CACHE: dict[tuple[Any, ...], tuple[dict[str, Any], list[int]]] = {}


def _run_replayed_suite(
    *,
    timing_key: str,
    runner_profile_dict: Mapping[str, Any] | None = None,
    workload_dict: Mapping[str, Any] | None = None,
    seed: int = PRNG_SEED,
) -> tuple[dict[str, Any], list[int]]:
    """Execute parent benchmark suite deterministically with logical-tick clock replay."""
    prof_raw = copy.deepcopy(
        dict(
            runner_profile_dict
            or ST01_FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"]
        )
    )
    work_raw = copy.deepcopy(
        dict(workload_dict or ST01_FIXTURE["workloads"]["st01-compact-100-1k-v1"])
    )
    prof = H.ResourceProfile.from_dict(prof_raw)
    work = H.WorkloadSpec.from_dict(work_raw)

    cache_key = (
        timing_key,
        seed,
        prof.profile_sha256(),
        work.workload_sha256(),
    )
    cached = _SUITE_REPLAY_CACHE.get(cache_key)
    if cached is not None:
        return copy.deepcopy(cached[0]), list(cached[1])

    warmups = ST01_FIXTURE["replay_timings"]["warmup_durations_ms"]
    measured = ST01_FIXTURE["replay_timings"][timing_key]

    timeline: list[float] = []
    for batch_size in work.batch_sizes:
        bkey = str(batch_size)
        timeline.extend(warmups["normalization"][: work.warmup_iterations])
        timeline.extend(measured["normalization"][bkey][: work.measured_iterations])
        timeline.extend(warmups["db_ingest"][: work.warmup_iterations])
        timeline.extend(measured["db_ingest"][bkey][: work.measured_iterations])

    clock_ns, ticks = _make_ticked_replay_clock(
        timeline,
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )
    evidence = H.run_benchmark_suite(
        seed=seed,
        runner_profile=prof,
        workload=work,
        clock_ns=clock_ns,
    )
    _SUITE_REPLAY_CACHE[cache_key] = (copy.deepcopy(evidence), list(ticks))
    return evidence, ticks


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str) -> Callable[..., Any]:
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
    assert PARENT_HARNESS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP18-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP18-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP18"
    assert ST01_FIXTURE["issue"] == 1382
    assert ST01_FIXTURE["parent_issue"] == 1360
    assert ST01_FIXTURE["epic_issue"] == 1339
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["contains_live_user_or_device_data"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert _verify_st01_hygiene(ST01_FIXTURE) == []


# ---------------------------------------------------------------------------
# 2. Positive controls: persistence, frozen clock, ticks, PRNG determinism
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_persist_evidence_and_evaluate_thresholds(
    control: Mapping[str, Any],
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    prof_dict = ST01_FIXTURE["pinned_runner_profiles"][control["runner_profile_key"]]
    work_dict = ST01_FIXTURE["workloads"][control["workload_key"]]
    thr_dict = ST01_FIXTURE["threshold_profiles"][control["threshold_key"]]

    pre_evidence, pre_ticks = _run_replayed_suite(
        timing_key=control["pre_timing_key"],
        runner_profile_dict=prof_dict,
        workload_dict=work_dict,
        seed=PRNG_SEED,
    )
    post_evidence, post_ticks = _run_replayed_suite(
        timing_key=control["post_timing_key"],
        runner_profile_dict=prof_dict,
        workload_dict=work_dict,
        seed=PRNG_SEED,
    )

    # Logical tick counter progresses monotonically without any wall-clock sleep.
    expected_clock_calls = (
        len(work_dict["batch_sizes"])
        * 2
        * (work_dict["warmup_iterations"] + work_dict["measured_iterations"])
        * 2
    )
    assert pre_ticks == list(range(expected_clock_calls))
    assert post_ticks == list(range(expected_clock_calls))

    thresholds = H.ComparisonThresholds.from_dict(thr_dict)
    bundle = H.build_pre_post_evidence_bundle(
        pre_baseline=pre_evidence,
        post_candidate=post_evidence,
        thresholds=thresholds,
    )
    comparison = bundle["comparison"]

    assert comparison["status"] == control["expected_status"]
    assert comparison["like_for_like_verified"] is control["expected_like_for_like"]
    assert comparison["regression_claimed"] is control["expected_regression_claimed"]
    assert comparison["regression_detected"] is control["expected_regression_detected"]
    assert comparison["threshold_version"] == thr_dict["threshold_version"]
    assert comparison["approved_by"] == thr_dict["approved_by"]

    observed_reg_keys = sorted(
        (r["stage"], r["batch_size"], r["metric"]) for r in comparison["regressions"]
    )
    expected_reg_keys = sorted(
        (r["stage"], r["batch_size"], r["metric"]) for r in control["expected_regressions"]
    )
    assert observed_reg_keys == expected_reg_keys

    # Persist machine-readable evidence bundle with frozen UTC clock metadata and reload.
    persisted_record = {
        "recorded_at_utc": FROZEN_CLOCK_UTC,
        "logical_tick_end": post_ticks[-1],
        **bundle,
    }
    assert persisted_record["recorded_at_utc"] == FROZEN_CLOCK_UTC

    out_path = tmp_path / "persisted" / f"{control['control_id']}.json"
    H.save_evidence_bundle(bundle, out_path)
    reloaded = H.load_evidence_bundle(out_path)
    assert _canonical_json(reloaded) == _canonical_json(bundle)
    assert _sha256_digest(reloaded) == _sha256_digest(bundle)

    # Re-evaluating the exact same persisted evidence under an alternate owner threshold
    # flips verdict cleanly without mutating the underlying pre/post measurements.
    alt_key = control.get("alternate_pass_threshold_key")
    if alt_key:
        alt_thr = H.ComparisonThresholds.from_dict(ST01_FIXTURE["threshold_profiles"][alt_key])
        alt_res = H.compare_pre_post_evidence(
            pre_baseline=reloaded["pre_baseline"],
            post_candidate=reloaded["post_candidate"],
            thresholds=alt_thr,
        )
        assert alt_res["status"] == "pass"
        assert alt_res["like_for_like_verified"] is True
        assert alt_res["regression_detected"] is False
        assert alt_res["regressions"] == []

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_fixed_seed_prng_order_independence_and_canonical_determinism(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    prof_dict = ST01_FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"]
    work_dict = ST01_FIXTURE["workloads"]["st01-compact-100-1k-v1"]
    thresholds = H.ComparisonThresholds.from_dict(
        ST01_FIXTURE["threshold_profiles"]["owner_default_v1"]
    )

    pre_a, _ = _run_replayed_suite(
        timing_key="pre_baseline_ms",
        runner_profile_dict=prof_dict,
        workload_dict=work_dict,
        seed=PRNG_SEED,
    )
    post_a, _ = _run_replayed_suite(
        timing_key="post_p95_tail_regression_ms",
        runner_profile_dict=prof_dict,
        workload_dict=work_dict,
        seed=PRNG_SEED,
    )
    bundle_a = H.build_pre_post_evidence_bundle(
        pre_baseline=pre_a,
        post_candidate=post_a,
        thresholds=thresholds,
    )

    # Shuffle stage_results under fixed PRNG seed; canonical comparison output must match.
    rng = random.Random(PRNG_SEED)
    pre_shuffled = copy.deepcopy(pre_a)
    post_shuffled = copy.deepcopy(post_a)
    rng.shuffle(pre_shuffled["stage_results"])
    rng.shuffle(post_shuffled["stage_results"])

    comp_shuffled = H.compare_pre_post_evidence(
        pre_baseline=pre_shuffled,
        post_candidate=post_shuffled,
        thresholds=thresholds,
    )
    assert _canonical_json(comp_shuffled) == _canonical_json(bundle_a["comparison"])
    assert _sha256_digest(comp_shuffled) == _sha256_digest(bundle_a["comparison"])

    # Repeated execution with the same fixed seed & replay produces identical bundle digest.
    bundle_b = H.build_pre_post_evidence_bundle(
        pre_baseline=copy.deepcopy(pre_a),
        post_candidate=copy.deepcopy(post_a),
        thresholds=thresholds,
    )
    path_a = H.save_evidence_bundle(bundle_a, tmp_path / "run_a.json")
    path_b = H.save_evidence_bundle(bundle_b, tmp_path / "run_b.json")
    assert path_a.read_bytes() == path_b.read_bytes()
    assert _sha256_digest(bundle_a) == _sha256_digest(bundle_b)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: refuse mismatched seed/runner/workload before regression
# ---------------------------------------------------------------------------


def _apply_mismatch_mutation(
    *,
    mutation: str,
    prof_dict: dict[str, Any],
    work_dict: dict[str, Any],
    thr_dict: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], H.ComparisonThresholds]:
    pre, _ = _run_replayed_suite(
        timing_key="pre_baseline_ms",
        runner_profile_dict=prof_dict,
        workload_dict=work_dict,
        seed=PRNG_SEED,
    )
    # Candidate always carries an authentic p95 tail regression so we prove the harness
    # refuses BEFORE claiming any regression whenever any baseline dimension mismatches.
    post, _ = _run_replayed_suite(
        timing_key="post_p95_tail_regression_ms",
        runner_profile_dict=prof_dict,
        workload_dict=work_dict,
        seed=PRNG_SEED,
    )
    thresholds = H.ComparisonThresholds.from_dict(thr_dict)

    if mutation == "change_seed":
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=work_dict,
            seed=ALT_PRNG_SEED,
        )
    elif mutation == "change_runner_id":
        alt_prof = copy.deepcopy(prof_dict)
        alt_prof["runner_id"] = "runner-synthetic-offline-99"
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_runner_grade":
        alt_prof = copy.deepcopy(
            ST01_FIXTURE["pinned_runner_profiles"]["approved-isolated-runner-v1"]
        )
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_cpu_cores":
        alt_prof = copy.deepcopy(prof_dict)
        alt_prof["cpu_cores"] = 16
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_memory_limit":
        alt_prof = copy.deepcopy(prof_dict)
        alt_prof["memory_limit_mib"] = 2048
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_disk_iops_cap":
        alt_prof = copy.deepcopy(prof_dict)
        alt_prof["disk_iops_cap"] = 12000
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_db_engine":
        alt_prof = copy.deepcopy(prof_dict)
        alt_prof["db_engine"] = "sqlite-disposable-alt"
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_db_journal_mode":
        alt_prof = copy.deepcopy(prof_dict)
        alt_prof["db_journal_mode"] = "WAL"
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=alt_prof,
            workload_dict=work_dict,
            seed=PRNG_SEED,
        )
    elif mutation == "change_workload_id":
        alt_work = copy.deepcopy(work_dict)
        alt_work["workload_id"] = "st01-different-workload-v2"
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=alt_work,
            seed=PRNG_SEED,
        )
    elif mutation == "change_collector_version":
        alt_work = copy.deepcopy(work_dict)
        alt_work["collector_version"] = "synthetic-bench-2.0.0"
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=alt_work,
            seed=PRNG_SEED,
        )
    elif mutation == "change_source_distribution":
        alt_work = copy.deepcopy(work_dict)
        alt_work["source_distribution"] = ["boinc"]
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=alt_work,
            seed=PRNG_SEED,
        )
    elif mutation == "change_batch_sizes":
        alt_work = copy.deepcopy(work_dict)
        alt_work["batch_sizes"] = [100]
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=alt_work,
            seed=PRNG_SEED,
        )
    elif mutation == "change_warmup_iterations":
        alt_work = copy.deepcopy(work_dict)
        alt_work["warmup_iterations"] = 0
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=alt_work,
            seed=PRNG_SEED,
        )
    elif mutation == "change_measured_iterations":
        alt_work = copy.deepcopy(work_dict)
        alt_work["measured_iterations"] = 3
        post, _ = _run_replayed_suite(
            timing_key="post_p95_tail_regression_ms",
            runner_profile_dict=prof_dict,
            workload_dict=alt_work,
            seed=PRNG_SEED,
        )
    elif mutation == "drop_db_ingest_stage":
        post["stage_results"] = [
            row for row in post["stage_results"] if row["stage"] != "db_ingest"
        ]
    elif mutation == "tamper_stage_row_seed":
        post["stage_results"][0]["seed"] = ALT_PRNG_SEED
    elif mutation == "tamper_stage_row_profile":
        post["stage_results"][0]["resource_profile_sha256"] = "sha256:tampered-profile"
    elif mutation == "tamper_stage_row_workload":
        post["stage_results"][0]["workload_sha256"] = "sha256:tampered-workload"
    elif mutation == "mark_pre_non_synthetic":
        pre["synthetic_only"] = False
    elif mutation == "mark_post_non_synthetic":
        post["synthetic_only"] = False
    elif mutation == "enable_post_compute_opt_in":
        post["compute_opt_in_granted"] = True
    elif mutation == "disable_post_passive_only":
        post["passive_discovery_only"] = False
    elif mutation == "clear_threshold_approver":
        bad_thr = copy.deepcopy(thr_dict)
        bad_thr["approved_by"] = ""
        thresholds = H.ComparisonThresholds(**bad_thr)
    elif mutation == "clear_threshold_version":
        bad_thr = copy.deepcopy(thr_dict)
        bad_thr["threshold_version"] = ""
        thresholds = H.ComparisonThresholds(**bad_thr)
    elif mutation == "invalid_threshold_rps_ratio":
        bad_thr = copy.deepcopy(thr_dict)
        bad_thr["min_rows_per_sec_ratio"] = 0.0
        thresholds = H.ComparisonThresholds(**bad_thr)
    else:
        raise AssertionError(f"Unknown mismatch mutation: {mutation}")

    return pre, post, thresholds


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_refuse_before_claiming_regression(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    prof_dict = copy.deepcopy(
        ST01_FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"]
    )
    work_dict = copy.deepcopy(ST01_FIXTURE["workloads"]["st01-compact-100-1k-v1"])
    thr_dict = copy.deepcopy(ST01_FIXTURE["threshold_profiles"]["owner_default_v1"])

    pre, post, thresholds = _apply_mismatch_mutation(
        mutation=control["mutation"],
        prof_dict=prof_dict,
        work_dict=work_dict,
        thr_dict=thr_dict,
    )

    result = H.compare_pre_post_evidence(
        pre_baseline=pre,
        post_candidate=post,
        thresholds=thresholds,
    )
    assert result["status"] == "refused"
    assert result["like_for_like_verified"] is False
    assert result["regression_claimed"] is False
    assert result["regression_detected"] is False
    assert result["regressions"] == []
    assert result["refusal_code"] == control["expected_refusal_code"]

    with pytest.raises(H.LikeForLikeMismatchError) as exc_info:
        H.compare_pre_post_evidence(
            pre_baseline=pre,
            post_candidate=post,
            thresholds=thresholds,
            strict=True,
        )
    assert exc_info.value.code == control["expected_refusal_code"]
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["tamper_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["tamper_controls"]],
)
def test_st01_persisted_evidence_tamper_fails_closed(
    control: Mapping[str, Any],
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    pre, _ = _run_replayed_suite(timing_key="pre_baseline_ms", seed=PRNG_SEED)
    post, _ = _run_replayed_suite(timing_key="post_healthy_ms", seed=PRNG_SEED)
    thresholds = H.ComparisonThresholds.from_dict(
        ST01_FIXTURE["threshold_profiles"]["owner_default_v1"]
    )
    bundle = H.build_pre_post_evidence_bundle(
        pre_baseline=pre,
        post_candidate=post,
        thresholds=thresholds,
    )
    tampered = copy.deepcopy(bundle)
    mutation = control["mutation"]
    if mutation == "modify_comparison_status":
        tampered["comparison"]["status"] = "regression_detected"
    elif mutation == "modify_threshold_pct":
        tampered["thresholds"]["max_p95_regression_pct"] = 99.0
    elif mutation == "remove_bundle_sha256":
        tampered.pop("bundle_sha256", None)
    else:
        raise AssertionError(f"Unknown tamper mutation: {mutation}")

    tampered_path = tmp_path / f"{control['control_id']}.json"
    tampered_path.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8")

    with pytest.raises(H.BenchmarkPolicyError) as exc_info:
        H.load_evidence_bundle(tampered_path)
    assert exc_info.value.code == control["expected_error_code"]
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
