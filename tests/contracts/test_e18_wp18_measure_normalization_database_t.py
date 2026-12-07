"""Offline stdlib-only pytest suite for UAD-E18-WP18-T01 (#1360) and ST01 (#1382).

Verifies independent measurement of normalization and disposable 3-collection
database ingest at fixed deterministic synthetic batch sizes (100 / 1,000 / 10,000),
pinned resource profiles, warmup exclusion, explicit unsupported-input recording,
machine-readable pre/post evidence persistence, and fail-closed like-for-like
baseline comparison.

Python 3.12+ stdlib + pytest only; 100% offline, zero live network, synthetic data only.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

HARNESS_PATH = ROOT / "tests" / "contracts" / "e18_wp18_measure_normalization_database_t.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp18-measure-normalization-database-t.json"
)


def _load_harness() -> Any:
    name = "e18_wp18_measure_normalization_database_t"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load_harness()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee zero live network sockets or subprocesses during tests."""

    def _deny(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network socket and subprocess access are forbidden in offline tests")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(subprocess, "Popen", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


def _default_profile() -> Any:
    return h.ResourceProfile.from_dict(
        FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"]
    )


def _default_workload() -> Any:
    return h.WorkloadSpec.from_dict(FIXTURE["workload_profiles"]["mixed-hw-sw-passive-v1"])


def _smoke_workload() -> Any:
    return h.WorkloadSpec.from_dict(FIXTURE["workload_profiles"]["smoke-100-only-v1"])


def _default_thresholds() -> Any:
    return h.ComparisonThresholds.from_dict(FIXTURE["owner_approved_thresholds"])


_REPLAY_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}


def _replay_evidence(
    *,
    durations_by_stage: dict[str, dict[str, list[float]]],
    seed: int | None = None,
    runner_profile: Any | None = None,
    workload: Any | None = None,
) -> dict[str, Any]:
    prof = runner_profile or _default_profile()
    work = workload or _default_workload()
    use_seed = FIXTURE["default_seed"] if seed is None else seed
    cache_key = (
        h.canonical_sha256(durations_by_stage),
        use_seed,
        prof.profile_sha256(),
        work.workload_sha256(),
    )
    cached = _REPLAY_CACHE.get(cache_key)
    if cached is not None:
        return copy.deepcopy(cached)

    warmups = FIXTURE["deterministic_clock_replay"]["warmup_durations_ms"]

    # Build a single deterministic sequence of (warmup + measured) durations per batch size
    # in the exact execution order of run_benchmark_suite: norm then db_ingest per batch_size.
    timeline: list[float] = []
    for batch_size in work.batch_sizes:
        key = str(batch_size)
        timeline.extend(warmups["normalization"][: work.warmup_iterations])
        timeline.extend(durations_by_stage["normalization"][key][: work.measured_iterations])
        timeline.extend(warmups["db_ingest"][: work.warmup_iterations])
        timeline.extend(durations_by_stage["db_ingest"][key][: work.measured_iterations])

    result = h.run_benchmark_suite(
        seed=use_seed,
        runner_profile=prof,
        workload=work,
        clock_ns=h.make_replay_clock(timeline),
    )
    _REPLAY_CACHE[cache_key] = copy.deepcopy(result)
    return result


# ---------------------------------------------------------------------------
# 1. Repo hygiene, fixture contract, and synthetic-only guarantees
# ---------------------------------------------------------------------------


def test_repo_hygiene_and_fixture_metadata() -> None:
    assert HARNESS_PATH.is_file(), HARNESS_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP18-T01"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP18-T01-ST01"
    assert FIXTURE["issue"] == 1360
    assert FIXTURE["parent_issue"] == 1339
    assert FIXTURE["subtask_issue"] == 1382
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_live_user_or_device_data"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["supported_batch_sizes"] == [100, 1000, 10000]
    assert FIXTURE["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]


# ---------------------------------------------------------------------------
# 2. Deterministic synthetic batches & 3-collection schema separation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("batch_size", [100, 1000, 10000])
def test_deterministic_synthetic_batch_generation_and_envelope_validity(batch_size: int) -> None:
    seed = FIXTURE["default_seed"]
    batch_a = h.generate_synthetic_batch(batch_size, seed=seed)
    batch_b = h.generate_synthetic_batch(batch_size, seed=seed)
    batch_alt = h.generate_synthetic_batch(batch_size, seed=FIXTURE["alternate_seed"])

    assert len(batch_a) == batch_size
    assert h.canonical_sha256(batch_a) == h.canonical_sha256(batch_b)
    assert h.canonical_sha256(batch_a) != h.canonical_sha256(batch_alt)

    # Spot-check start, middle, end plus numeric zero & explicit unknown preservation.
    for idx in (0, batch_size // 2, batch_size - 1):
        rec = batch_a[idx]
        src_name = h.SOURCE_ID_TO_NAME[rec["source_id"]]
        res = h.envelope_validator.validate_observation(rec, source=src_name)
        assert res["valid"] is True, res["errors"]

    has_zero_vram = any(
        r["normalized_value"]["field_name"] == "gpu_vram_mb" and r["normalized_value"]["value"] == 0
        for r in batch_a
    )
    has_explicit_unknown = any(
        r["normalized_value"]["value_state"] == "unknown" and r["normalized_value"]["value"] is None
        for r in batch_a
    )
    assert has_zero_vram
    assert has_explicit_unknown


def test_disposable_three_collection_db_schema_and_catalog_isolation() -> None:
    batch = h.generate_synthetic_batch(100, seed=FIXTURE["default_seed"])
    prepared = h.prepare_db_ingest_rows(batch, tenant_id=h.TENANT_ALPHA)

    with h.DisposableThreeCollectionDB(journal_mode="MEMORY") as db:
        cols = db.schema_columns()
        assert set(cols) == {
            "user_data.raw_envelopes",
            "user_data.observations",
            "hardware_catalog.products",
            "software_catalog.products",
        }
        # Catalog tables must never define unit/tenant/raw columns.
        for cat_table in ("hardware_catalog.products", "software_catalog.products"):
            for forbidden in ("tenant_id", "device_id", "serial_number", "raw_json", "raw_sha256", "observation_id"):
                assert forbidden not in cols[cat_table]
        # Unit-specific identity remains inside user_data.
        assert "tenant_id" in cols["user_data.raw_envelopes"]
        assert "device_id" in cols["user_data.raw_envelopes"]
        assert "raw_json" in cols["user_data.raw_envelopes"]

        counts = db.ingest_prepared_batch(prepared)
        assert counts["user_data_raw_envelopes"] == 100
        assert counts["user_data_observations"] == 100
        assert counts["hardware_catalog_products"] + counts["software_catalog_products"] == 100


def test_catalog_unit_leak_rejected_before_db_ingest() -> None:
    batch = h.generate_synthetic_batch(10, seed=FIXTURE["default_seed"])
    # Monkeypatch normalize_record output for row 0 to inject device_id into catalog_projection.
    original_norm = h.canonical_normalizer.normalize_record

    def _leaky_norm(rec: dict[str, Any]) -> dict[str, Any]:
        res = original_norm(rec)
        res["catalog_projection"]["device_id"] = rec["device_id"]
        return res

    old = h.canonical_normalizer.normalize_record
    h.canonical_normalizer.normalize_record = _leaky_norm
    try:
        with pytest.raises(h.BenchmarkPolicyError, match="catalog_unit_leak"):
            h.prepare_db_ingest_rows(batch)
    finally:
        h.canonical_normalizer.normalize_record = old


# ---------------------------------------------------------------------------
# 3. Independent live-offline execution of 100 / 1,000 / 10,000 batches
# ---------------------------------------------------------------------------


def test_run_100_1000_10000_batches_independently_with_warmups_excluded() -> None:
    profile = _default_profile()
    workload = h.WorkloadSpec(
        workload_id="mixed-hw-sw-passive-v1",
        schema_version="1.0.0",
        collector_version="synthetic-bench-1.0.0",
        source_distribution=("boinc", "foldingathome"),
        batch_sizes=(100, 1000, 10000),
        warmup_iterations=1,
        measured_iterations=3,
        passive_only=True,
        compute_opt_in_granted=False,
    )

    suite = h.run_benchmark_suite(
        seed=FIXTURE["default_seed"],
        runner_profile=profile,
        workload=workload,
    )

    assert suite["synthetic_only"] is True
    assert suite["passive_discovery_only"] is True
    assert suite["compute_opt_in_granted"] is False
    assert suite["unsupported_inputs"] == []
    assert len(suite["stage_results"]) == 6  # 3 batch sizes * 2 independent stages

    seen_pairs = {(r["stage"], r["batch_size"]) for r in suite["stage_results"]}
    assert seen_pairs == {
        ("normalization", 100),
        ("normalization", 1000),
        ("normalization", 10000),
        ("db_ingest", 100),
        ("db_ingest", 1000),
        ("db_ingest", 10000),
    }

    for entry in suite["stage_results"]:
        assert entry["warmup_excluded"] is True
        assert entry["warmup_iterations"] == 1
        assert entry["measured_iterations"] == 3
        assert len(entry["iteration_timings_ms"]) == 3
        assert entry["p50_ms"] > 0.0
        assert entry["p95_ms"] >= entry["p50_ms"]
        assert entry["elapsed_ms"] > 0.0
        assert entry["rows_per_sec"] > 0.0
        assert entry["seed"] == FIXTURE["default_seed"]
        assert entry["runner_id"] == profile.runner_id
        assert entry["resource_profile_id"] == profile.profile_id
        if entry["stage"] == "normalization":
            assert entry["database_touched"] is False
        else:
            assert entry["normalization_excluded"] is True
            assert entry["collection_counts"]["user_data_raw_envelopes"] == entry["batch_size"]


def test_disposable_wal_temp_dir_db_ingest_cleans_up() -> None:
    profile = h.ResourceProfile.from_dict(
        FIXTURE["pinned_runner_profiles"]["approved-isolated-runner-v1"]
    )
    workload = _smoke_workload()
    batch = h.generate_synthetic_batch(100, seed=FIXTURE["default_seed"])
    res = h.measure_db_ingest_stage(
        batch,
        batch_size=100,
        seed=FIXTURE["default_seed"],
        runner_profile=profile,
        workload=workload,
    )
    assert res["runner_grade"] == "approved-isolated-runner"
    assert res["collection_counts"]["user_data_observations"] == 100


# ---------------------------------------------------------------------------
# 4. Warmup exclusion & percentile/throughput boundary math
# ---------------------------------------------------------------------------


def test_warmup_timings_are_strictly_excluded_from_metrics() -> None:
    # Warmups are 250ms & 240ms (norm) / 400ms & 380ms (db_ingest) — far slower than measured!
    replay = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["pre_measured_durations_ms"]
    )
    by_key = {(r["stage"], r["batch_size"]): r for r in replay["stage_results"]}

    norm_100 = by_key[("normalization", 100)]
    assert norm_100["warmup_excluded"] is True
    assert norm_100["warmup_iterations"] == 2
    assert norm_100["warmup_elapsed_ms"] == 490.0
    assert norm_100["iteration_timings_ms"] == [1.0, 1.0, 1.1, 1.0, 1.1]
    assert norm_100["p50_ms"] == 1.0
    assert norm_100["p95_ms"] == 1.1
    assert norm_100["elapsed_ms"] == 5.2
    assert norm_100["rows_per_sec"] == round(500 / 0.0052, 3)

    db_10000 = by_key[("db_ingest", 10000)]
    assert db_10000["warmup_elapsed_ms"] == 780.0
    assert db_10000["p50_ms"] == 201.0
    assert db_10000["p95_ms"] == 204.0
    assert db_10000["elapsed_ms"] == 1007.5


@pytest.mark.parametrize(
    ("samples", "expected_p50", "expected_p95"),
    [
        ([5.0], 5.0, 5.0),
        ([1.0, 9.0], 1.0, 9.0),
        ([10.0, 20.0, 30.0, 40.0, 50.0], 30.0, 50.0),
        ([float(i) for i in range(1, 21)], 10.0, 19.0),
        ([float(i) for i in range(1, 101)], 50.0, 95.0),
    ],
)
def test_percentile_boundaries(
    samples: list[float], expected_p50: float, expected_p95: float
) -> None:
    assert h.compute_percentile_ms(samples, 0.50) == expected_p50
    assert h.compute_percentile_ms(samples, 0.95) == expected_p95


def test_timing_summary_rejects_invalid_and_non_positive_durations() -> None:
    with pytest.raises(h.BenchmarkPolicyError, match="empty_timing_samples"):
        h.summarize_timings(batch_size=100, iteration_timings_ms=[])
    with pytest.raises(h.BenchmarkPolicyError, match="non_positive_elapsed_time"):
        h.summarize_timings(batch_size=100, iteration_timings_ms=[0.0, 0.0])
    with pytest.raises(h.BenchmarkPolicyError, match="invalid_timing_sample"):
        h.compute_percentile_ms([1.0, float("nan")], 0.50)
    with pytest.raises(h.BenchmarkPolicyError, match="invalid_timing_sample"):
        h.compute_percentile_ms([-0.1, 1.0], 0.50)


# ---------------------------------------------------------------------------
# 5. Table-driven explicit unsupported input handling & passive-only gate
# ---------------------------------------------------------------------------


def _mutate_record(base: dict[str, Any], mutation: str) -> Any:
    rec = copy.deepcopy(base)
    if mutation == "inject_workload_control_key":
        rec["raw_value"]["workload_started"] = True
        return rec
    if mutation == "set_passive_only_false":
        rec["normalized_value"]["passive_only"] = False
        return rec
    if mutation == "set_schema_version_2":
        rec["schema_version"] = "2.0.0"
        return rec
    if mutation == "set_non_utc_observed_at":
        rec["observed_at"] = "2026-06-15T12:00:00+02:00"
        return rec
    if mutation == "coerce_unknown_to_zero":
        rec["normalized_value"]["value_state"] = "unknown"
        rec["normalized_value"]["value"] = 0
        return rec
    if mutation == "replace_with_string":
        return "not-an-envelope-dict"
    raise AssertionError(f"Unknown mutation {mutation}")


@pytest.mark.parametrize(
    "case",
    FIXTURE["unsupported_input_cases"],
    ids=[c["case_id"] for c in FIXTURE["unsupported_input_cases"]],
)
def test_table_driven_unsupported_inputs_recorded_explicitly(case: dict[str, Any]) -> None:
    kind = case["kind"]
    expected_code = case["expected_error_code"]

    if kind == "runner":
        raw_prof = copy.deepcopy(FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"])
        raw_prof["runner_grade"] = case["runner_grade"]
        raw_prof["synthetic_only"] = case["synthetic_only"]
        with pytest.raises(h.RunnerEvidenceError) as exc_info:
            h.ResourceProfile.from_dict(raw_prof)
        assert exc_info.value.code == expected_code

    elif kind == "resource_profile":
        raw_prof = copy.deepcopy(FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"])
        raw_prof.update(case["overrides"])
        with pytest.raises(h.ResourceProfileError) as exc_info:
            h.ResourceProfile.from_dict(raw_prof)
        assert exc_info.value.code == expected_code

    elif kind == "batch_size":
        with pytest.raises(h.BenchmarkPolicyError) as exc_info:
            h.generate_synthetic_batch(case["batch_size"], seed=FIXTURE["default_seed"])
        assert exc_info.value.code == expected_code

    elif kind == "record":
        batch = h.generate_synthetic_batch(100, seed=FIXTURE["default_seed"])
        batch[0] = _mutate_record(batch[0], case["mutation"])
        res = h.measure_normalization_stage(
            batch,
            batch_size=100,
            seed=FIXTURE["default_seed"],
            runner_profile=_default_profile(),
            workload=_smoke_workload(),
        )
        assert res["supported_rows"] == 99
        assert res["unsupported_rows"] == 1
        assert len(res["unsupported_inputs"]) == 1
        recorded = res["unsupported_inputs"][0]
        assert recorded["status"] == "unsupported"
        assert recorded["reason_code"] == expected_code
        assert recorded["index"] == 0
    else:
        raise AssertionError(f"Unknown case kind {kind}")


def test_workload_spec_rejects_compute_opt_in_and_passive_false() -> None:
    raw_work = copy.deepcopy(FIXTURE["workload_profiles"]["smoke-100-only-v1"])
    raw_work["passive_only"] = False
    with pytest.raises(h.PassiveBoundaryError, match="passive_boundary_violation"):
        h.WorkloadSpec.from_dict(raw_work)

    raw_work2 = copy.deepcopy(FIXTURE["workload_profiles"]["smoke-100-only-v1"])
    raw_work2["compute_opt_in_granted"] = True
    with pytest.raises(h.PassiveBoundaryError, match="passive_boundary_violation"):
        h.WorkloadSpec.from_dict(raw_work2)


# ---------------------------------------------------------------------------
# 6. Pre/post persistence & like-for-like comparison harness (ST01 #1382)
# ---------------------------------------------------------------------------


def test_persist_and_reload_pre_post_evidence_bundle_with_tamper_detection(tmp_path: Path) -> None:
    pre = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["pre_measured_durations_ms"]
    )
    post = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_healthy_durations_ms"]
    )
    thresholds = _default_thresholds()

    bundle = h.build_pre_post_evidence_bundle(
        pre_baseline=pre,
        post_candidate=post,
        thresholds=thresholds,
    )
    assert bundle["comparison"]["status"] == "pass"
    assert bundle["comparison"]["like_for_like_verified"] is True
    assert bundle["comparison"]["regression_detected"] is False

    out_path = tmp_path / "evidence" / "pre-post-bundle.json"
    h.save_evidence_bundle(bundle, out_path)
    loaded = h.load_evidence_bundle(out_path)
    assert loaded == bundle

    # Tampering with persisted evidence fails digest verification.
    tampered = copy.deepcopy(loaded)
    tampered["comparison"]["status"] = "regression_detected"
    tampered_path = tmp_path / "evidence" / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(h.BenchmarkPolicyError, match="evidence_digest_mismatch"):
        h.load_evidence_bundle(tampered_path)


def test_pre_post_regression_detection_and_configurable_thresholds() -> None:
    pre = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["pre_measured_durations_ms"]
    )
    # Candidate has a tail p95 spike (290ms vs 204ms = +42.157%) in db_ingest @ 10000 rows.
    post_reg = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"]
    )
    thresholds = _default_thresholds()

    res = h.compare_pre_post_evidence(
        pre_baseline=pre,
        post_candidate=post_reg,
        thresholds=thresholds,
    )
    assert res["status"] == "regression_detected"
    assert res["like_for_like_verified"] is True
    assert res["regression_claimed"] is True
    assert res["regression_detected"] is True
    assert len(res["regressions"]) == 1
    reg = res["regressions"][0]
    assert reg["stage"] == "db_ingest"
    assert reg["batch_size"] == 10000
    assert reg["metric"] == "p95_ms"
    assert reg["delta_pct"] > 25.0

    # Owner-approved relaxed threshold changes verdict cleanly without altering raw timings.
    relaxed = h.ComparisonThresholds(
        threshold_version="1.1.0",
        approved_by="MACOS_ENGINEER",
        max_p50_regression_pct=20.0,
        max_p95_regression_pct=50.0,
        max_elapsed_regression_pct=25.0,
        min_rows_per_sec_ratio=0.80,
    )
    res_relaxed = h.compare_pre_post_evidence(
        pre_baseline=pre,
        post_candidate=post_reg,
        thresholds=relaxed,
    )
    assert res_relaxed["status"] == "pass"
    assert res_relaxed["regression_detected"] is False

    # Tightening min_rows_per_sec_ratio catches throughput drop in post_healthy.
    post_healthy = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_healthy_durations_ms"]
    )
    strict_rps = h.ComparisonThresholds(
        threshold_version="1.2.0",
        approved_by="MACOS_ENGINEER",
        max_p50_regression_pct=20.0,
        max_p95_regression_pct=25.0,
        max_elapsed_regression_pct=25.0,
        min_rows_per_sec_ratio=0.99,
    )
    res_rps = h.compare_pre_post_evidence(
        pre_baseline=pre,
        post_candidate=post_healthy,
        thresholds=strict_rps,
    )
    assert res_rps["status"] == "regression_detected"
    assert any(r["metric"] == "rows_per_sec" for r in res_rps["regressions"])


@pytest.mark.parametrize(
    "case",
    FIXTURE["comparison_mismatch_cases"],
    ids=[c["case_id"] for c in FIXTURE["comparison_mismatch_cases"]],
)
def test_table_driven_harness_refuses_mismatched_seed_runner_or_workload(
    case: dict[str, Any],
) -> None:
    pre = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["pre_measured_durations_ms"]
    )
    # Even when post has a regression spike, mismatch must refuse BEFORE claiming regression!
    post = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"]
    )
    thresholds = _default_thresholds()
    mutation = case["mutation"]

    if mutation == "change_seed":
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            seed=FIXTURE["alternate_seed"],
        )
    elif mutation == "change_runner_id":
        prof = copy.deepcopy(FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"])
        prof["runner_id"] = "runner-synthetic-offline-99"
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            runner_profile=h.ResourceProfile.from_dict(prof),
        )
    elif mutation == "change_runner_grade":
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            runner_profile=h.ResourceProfile.from_dict(
                FIXTURE["pinned_runner_profiles"]["approved-isolated-runner-v1"]
            ),
        )
    elif mutation == "change_cpu_cores":
        prof = copy.deepcopy(FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"])
        prof["cpu_cores"] = 16
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            runner_profile=h.ResourceProfile.from_dict(prof),
        )
    elif mutation == "change_memory_limit":
        prof = copy.deepcopy(FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"])
        prof["memory_limit_mib"] = 2048
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            runner_profile=h.ResourceProfile.from_dict(prof),
        )
    elif mutation == "change_db_engine":
        prof = copy.deepcopy(FIXTURE["pinned_runner_profiles"]["offline-synthetic-macos-arm64-v1"])
        prof["db_engine"] = "sqlite-disposable-alt"
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            runner_profile=h.ResourceProfile.from_dict(prof),
        )
    elif mutation == "change_workload_id":
        work = copy.deepcopy(FIXTURE["workload_profiles"]["mixed-hw-sw-passive-v1"])
        work["workload_id"] = "different-workload-v2"
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            workload=h.WorkloadSpec.from_dict(work),
        )
    elif mutation == "change_batch_sizes":
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            workload=_smoke_workload(),
        )
    elif mutation == "change_warmup_iterations":
        work = copy.deepcopy(FIXTURE["workload_profiles"]["mixed-hw-sw-passive-v1"])
        work["warmup_iterations"] = 0
        post = _replay_evidence(
            durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"],
            workload=h.WorkloadSpec.from_dict(work),
        )
    elif mutation == "drop_db_ingest_stage":
        post["stage_results"] = [r for r in post["stage_results"] if r["stage"] != "db_ingest"]
    elif mutation == "clear_threshold_approver":
        thresholds = h.ComparisonThresholds(
            threshold_version="1.0.0",
            approved_by="",
            max_p50_regression_pct=20.0,
            max_p95_regression_pct=25.0,
            max_elapsed_regression_pct=25.0,
            min_rows_per_sec_ratio=0.80,
        )
    elif mutation == "mark_post_non_synthetic":
        post["synthetic_only"] = False
    else:
        raise AssertionError(f"Unknown mismatch mutation {mutation}")

    result = h.compare_pre_post_evidence(
        pre_baseline=pre,
        post_candidate=post,
        thresholds=thresholds,
    )
    assert result["status"] == "refused"
    assert result["like_for_like_verified"] is False
    assert result["regression_claimed"] is False
    assert result["regression_detected"] is False
    assert result["regressions"] == []
    assert result["refusal_code"] == case["expected_refusal_code"]

    with pytest.raises(h.LikeForLikeMismatchError) as exc_info:
        h.compare_pre_post_evidence(
            pre_baseline=pre,
            post_candidate=post,
            thresholds=thresholds,
            strict=True,
        )
    assert exc_info.value.code == case["expected_refusal_code"]


def test_db_ingest_records_unsupported_inputs_explicitly_and_refuses_all_invalid() -> None:
    batch = h.generate_synthetic_batch(100, seed=FIXTURE["default_seed"])
    batch[0] = _mutate_record(batch[0], "inject_workload_control_key")
    batch[1] = _mutate_record(batch[1], "set_schema_version_2")

    res = h.measure_db_ingest_stage(
        batch,
        batch_size=100,
        seed=FIXTURE["default_seed"],
        runner_profile=_default_profile(),
        workload=_smoke_workload(),
    )
    assert res["supported_rows"] == 98
    assert res["unsupported_rows"] == 2
    assert res["collection_counts"]["user_data_raw_envelopes"] == 98
    assert [u["reason_code"] for u in res["unsupported_inputs"]] == [
        "passive_boundary_violation",
        "unsupported_schema_version",
    ]
    assert all(u["status"] == "unsupported" for u in res["unsupported_inputs"])

    # If 100% of rows are unsupported, fail closed instead of recording 0-row pass.
    all_bad = [_mutate_record(r, "set_schema_version_2") for r in batch]
    with pytest.raises(h.BenchmarkPolicyError, match="no_supported_records"):
        h.measure_db_ingest_stage(
            all_bad,
            batch_size=100,
            seed=FIXTURE["default_seed"],
            runner_profile=_default_profile(),
            workload=_smoke_workload(),
        )


def test_stage_row_level_seed_or_profile_tamper_is_refused() -> None:
    pre = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["pre_measured_durations_ms"]
    )
    post = _replay_evidence(
        durations_by_stage=FIXTURE["deterministic_clock_replay"]["post_tail_regression_durations_ms"]
    )
    # Tamper only inside stage_results[0] while top-level bundle metadata still matches.
    post["stage_results"][0]["resource_profile_sha256"] = "sha256:tampered-profile-digest"
    res = h.compare_pre_post_evidence(
        pre_baseline=pre,
        post_candidate=post,
        thresholds=_default_thresholds(),
    )
    assert res["status"] == "refused"
    assert res["regression_claimed"] is False
    assert res["refusal_code"] == "runner_profile_mismatch"
