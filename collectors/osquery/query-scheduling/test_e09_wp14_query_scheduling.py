"""Offline tests for bounded osquery & Fleet query scheduling (UAD-E09-WP14-T01).

Stdlib-only; runs under the repository's pytest command with no live network,
no osquery runtime, and no host filesystem or process access during replay.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODULE_PATH = HERE / "e09_wp14_query_scheduling.py"

_SPEC = importlib.util.spec_from_file_location(
    "e09_wp14_query_scheduling", MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)

FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/query-scheduling.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/query-scheduling.md"
NOTICE_PATH = HERE / "NOTICE.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas/observations/v1.json"


def _fixture():
    return mod.load_fixture(FIXTURE_PATH)


def _raw_document():
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _expect_validation_error(doc) -> str:
    try:
        mod.validate_fixture(doc)
    except mod.QuerySchedulingError as exc:
        return str(exc)
    raise AssertionError("expected QuerySchedulingError")


def test_fixture_is_synthetic_pinned_and_license_separated():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    for src in ("osquery", "fleet"):
        assert fixture["licenses"][src]["selected_route"] is None
        assert fixture["licenses"][src]["vendored_upstream_source"] is False

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "Fleet", "vendors", "separate"):
        assert token in notice


def test_required_replay_categories_covered():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert mod.REQUIRED_TAGS <= tags


def test_all_fixture_cases_pass_exact_expectations():
    fixture = _fixture()
    results = mod.replay(fixture)
    assert len(results) == len(fixture["cases"])
    for case, result in zip(fixture["cases"], results):
        exp = case["expected"]
        actual = {
            "disposition": result.disposition,
            "permitted_dispatches": result.permitted_dispatches,
            "completed_dispatches": result.completed_dispatches,
            "failed_dispatches": result.failed_dispatches,
            "retry_count": result.retry_count,
            "timed_out_count": result.timed_out_count,
            "cancelled_count": result.cancelled_count,
            "overlap_prevented_count": result.overlap_prevented_count,
            "missed_ticks_coalesced": result.missed_ticks_coalesced,
            "peak_concurrency": result.peak_concurrency,
            "paused": result.paused,
            "live_query_fallback_attempted": result.live_query_fallback_attempted,
            "rows_emitted": result.rows_emitted,
        }
        assert actual == exp, (case["id"], result.detail)


def test_burst_concurrency_and_dispatch_budget():
    results = {r.case_id: r for r in mod.replay(_fixture())}
    burst = results["fake-clock-burst-concurrency-and-budget"]
    assert burst.disposition == mod.ACCEPTED
    assert burst.peak_concurrency == 2
    assert burst.permitted_dispatches == 4
    assert burst.completed_dispatches == 4
    assert burst.blocked_by_reason["concurrency_limit"] == 4
    assert burst.blocked_by_reason["dispatch_budget"] == 2


def test_no_overlap_per_host_and_query():
    results = {r.case_id: r for r in mod.replay(_fixture())}
    res = results["no-overlap-per-host-query"]
    assert res.disposition == mod.ACCEPTED
    assert res.permitted_dispatches == 1
    assert res.completed_dispatches == 1
    assert res.overlap_prevented_count == 1
    assert res.blocked_by_reason["overlap"] == 1


def test_missed_tick_coalescing_prevents_catchup_storm():
    results = {r.case_id: r for r in mod.replay(_fixture())}
    res = results["missed-tick-coalescing"]
    assert res.disposition == mod.ACCEPTED
    assert res.missed_ticks_coalesced == 3
    assert res.permitted_dispatches == 3
    assert res.completed_dispatches == 3
    assert [d.started_at for d in res.dispatches] == [0, 950, 1250]


def test_service_backoff_retry_and_exhaustion_bounds():
    fixture = _fixture()
    results = {r.case_id: r for r in mod.replay(fixture)}

    recovered = results["service-backoff-retry-recovered"]
    assert recovered.disposition == mod.ACCEPTED
    assert recovered.permitted_dispatches == 3
    assert recovered.completed_dispatches == 1
    assert recovered.failed_dispatches == 2
    assert recovered.retry_count == 2
    # 0 -> finishes 1 (429 retry_after=15 -> 16) -> finishes 17 (503 backoff=20 -> 37) -> finishes 40
    assert recovered.dispatches[0].started_at == 37

    exhausted = results["service-backoff-exhausted"]
    assert exhausted.disposition == mod.RETRYABLE_BACKOFF_EXHAUSTED
    assert exhausted.permitted_dispatches == 3
    assert exhausted.retry_count == 2
    assert exhausted.rows_emitted == 0

    # Excessive retry-after (> max_backoff_seconds) fails closed immediately without retry.
    base_case = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "service-backoff-retry-recovered")
    )
    base_case["responses"] = {
        "default": {"duration_seconds": 1, "http_status": 429, "retry_after": 9999}
    }
    res = mod.simulate(base_case)
    assert res.disposition == mod.RETRYABLE_BACKOFF_EXHAUSTED
    assert res.permitted_dispatches == 1
    assert res.retry_count == 0


def test_timeout_cancellation_and_single_run_cancel():
    fixture = _fixture()
    results = {r.case_id: r for r in mod.replay(fixture)}

    to = results["dispatch-timeout-exhausted"]
    assert to.disposition == mod.RETRYABLE_BACKOFF_EXHAUSTED
    assert to.timed_out_count == 2
    assert to.permitted_dispatches == 2
    assert to.retry_count == 1

    cancelled = results["explicit-pack-cancellation"]
    assert cancelled.disposition == mod.CANCELLED
    assert cancelled.cancelled_count == 1
    assert cancelled.permitted_dispatches == 1
    assert cancelled.rows_emitted == 0

    # Single-host cancel_run cancels only target host while sibling host finishes.
    two_host = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "healthy-multi-host-jitter")
    )
    two_host["pack"]["jitter_seconds"] = 0
    two_host["pack"]["timeout_seconds"] = 60
    two_host["window_seconds"] = 100
    two_host["responses"] = {
        "default": {
            "duration_seconds": 40,
            "http_status": 200,
            "osquery_status": 0,
            "output_bytes": 128,
            "rows": [{"hostname": "EXAMPLE-HOST"}],
        }
    }
    two_host["timeline"] = [
        {"at": 10, "action": "cancel_run", "host_id": "EXAMPLE-HOST-1", "query_id": "system-info"}
    ]
    res = mod.simulate(two_host)
    assert res.disposition == mod.ACCEPTED
    assert res.permitted_dispatches == 2
    assert res.cancelled_count == 1
    assert res.completed_dispatches == 1
    assert res.dispatches[0].host_id == "EXAMPLE-HOST-2"


def test_revoked_authorization_pauses_immediately_and_blocks_dispatches():
    results = {r.case_id: r for r in mod.replay(_fixture())}

    init_revoked = results["immediate-pause-revoked-auth-initial"]
    assert init_revoked.disposition == mod.PAUSED_REVOKED_AUTHORIZATION
    assert init_revoked.paused is True
    assert init_revoked.permitted_dispatches == 0

    mid_revoked = results["immediate-pause-revoked-auth-mid-run"]
    assert mid_revoked.disposition == mod.PAUSED_REVOKED_AUTHORIZATION
    assert mid_revoked.paused is True
    assert mid_revoked.permitted_dispatches == 1
    assert mid_revoked.cancelled_count == 1
    assert mid_revoked.completed_dispatches == 0
    assert mid_revoked.blocked_by_reason["revoked_authorization"] >= 1
    assert mid_revoked.live_query_fallback_attempted is False


def test_offline_host_and_on_battery_rules():
    fixture = _fixture()
    results = {r.case_id: r for r in mod.replay(fixture)}

    offline = results["offline-host-idle-no-fallback"]
    assert offline.disposition == mod.ACCEPTED_IDLE
    assert offline.permitted_dispatches == 0
    assert offline.blocked_by_reason["offline_host"] == 3
    assert offline.live_query_fallback_attempted is False

    recovered = results["offline-host-recovers-online"]
    assert recovered.disposition == mod.ACCEPTED
    assert recovered.permitted_dispatches == 1
    assert recovered.dispatches[0].started_at == 600

    bat_defer = results["on-battery-deferred-then-ac"]
    assert bat_defer.disposition == mod.ACCEPTED
    assert bat_defer.permitted_dispatches == 1
    assert bat_defer.blocked_by_reason["on_battery"] == 2
    assert bat_defer.dispatches[0].started_at == 600

    bat_throttle = results["on-battery-throttled-interval"]
    assert bat_throttle.disposition == mod.ACCEPTED
    assert bat_throttle.permitted_dispatches == 2
    assert [d.started_at for d in bat_throttle.dispatches] == [0, 600]

    # on_battery_policy == "allow" dispatches at normal 300s cadence.
    allow_case = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "on-battery-throttled-interval")
    )
    allow_case["pack"]["on_battery_policy"] = "allow"
    allow_case["pack"]["battery_interval_multiplier"] = 1
    res_allow = mod.simulate(allow_case)
    assert res_allow.permitted_dispatches == 3
    assert [d.started_at for d in res_allow.dispatches] == [0, 300, 600]


def test_oversize_output_is_explicit_failure_never_truncated_success():
    fixture = _fixture()
    results = {r.case_id: r for r in mod.replay(fixture)}

    for cid in (
        "oversize-output-bytes-explicit-failure",
        "oversize-row-count-explicit-failure",
    ):
        res = results[cid]
        assert res.disposition == mod.REJECTED_OVERSIZE_OUTPUT
        assert res.completed_dispatches == 0
        assert res.rows_emitted == 0
        assert res.dispatches == ()

    # Upstream truncated=True also fails explicitly as rejected_oversize_output.
    base_case = copy.deepcopy(
        next(c for c in fixture["cases"] if c["id"] == "oversize-output-bytes-explicit-failure")
    )
    base_case["responses"]["default"] = {
        "duration_seconds": 3,
        "http_status": 200,
        "osquery_status": 0,
        "output_bytes": 128,
        "truncated": True,
        "rows": [{"hostname": "EXAMPLE-HOST-1"}],
    }
    res_trunc = mod.simulate(base_case)
    assert res_trunc.disposition == mod.REJECTED_OVERSIZE_OUTPUT
    assert res_trunc.rows_emitted == 0


def test_deterministic_jitter_and_fake_clock():
    j1 = mod.deterministic_jitter("EXAMPLE-1", "uad-pack", "q1", 0, 60)
    j2 = mod.deterministic_jitter("EXAMPLE-1", "uad-pack", "q1", 0, 60)
    assert j1 == j2
    assert 0 <= j1 <= 60
    assert mod.deterministic_jitter("EXAMPLE-1", "uad-pack", "q1", 0, 0) == 0

    clock = mod.FakeClock.from_iso("2026-12-06T12:00:00Z")
    assert clock.iso_at() == "2026-12-06T12:00:00Z"
    clock.advance(65)
    assert clock.iso_at() == "2026-12-06T12:01:05Z"
    try:
        clock.set_time(10)
    except mod.QuerySchedulingError:
        pass
    else:
        raise AssertionError("expected QuerySchedulingError when moving clock backwards")


def test_no_io_sockets_or_subprocesses_during_replay():
    fixture = _fixture()
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("unexpected connect")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected subprocess")),
    ):
        results = mod.replay(fixture)
    assert len(results) == len(fixture["cases"])


def test_build_observations_matches_v1_schema_and_blocks_non_emitting():
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    results = {r.case_id: r for r in mod.replay(_fixture())}

    ok = results["healthy-multi-host-jitter"]
    observations = mod.build_observations(
        ok,
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        ingested_at="2026-12-06T13:00:00Z",
    )
    assert len(observations) == 2
    for obs in observations:
        assert set(schema["required"]) <= set(obs)
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["normalized_value"]["collection_target"] == "user_data"
        assert obs["quality"]["state"] == "observed"

    for refused_id in (
        "oversize-output-bytes-explicit-failure",
        "immediate-pause-revoked-auth-mid-run",
        "explicit-pack-cancellation",
        "offline-host-idle-no-fallback",
        "prohibited-live-query-fallback-mid-run",
        "phase1-gate-not-passed",
    ):
        try:
            mod.build_observations(
                results[refused_id],
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                ingested_at="2026-12-06T13:00:00Z",
            )
        except mod.QuerySchedulingError:
            pass
        else:
            raise AssertionError(f"expected QuerySchedulingError for {refused_id}")


def test_document_sync_with_code_and_fixture():
    fixture = _fixture()
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc, "CAPABILITY TABLE") == mod.render_capability_table()
    assert _block(doc, "CASE TABLE") == mod.render_case_table(fixture)
    assert _block(doc, "FIXTURE DIGEST") == f"sha256: {mod.fixture_digest(FIXTURE_PATH)}"


def test_validation_fails_closed():
    base = _raw_document()

    assert _expect_validation_error({**base, "synthetic": False})
    assert _expect_validation_error(
        {**base, "pins": {"fleet": "fleet-v4.61.0", "osquery": "5.14.1"}}
    )
    assert _expect_validation_error({**base, "extra_field": True})

    dup = copy.deepcopy(base)
    dup["cases"][1]["id"] = dup["cases"][0]["id"]
    assert _expect_validation_error(dup)

    selected_route = copy.deepcopy(base)
    selected_route["licenses"]["osquery"]["selected_route"] = "Apache-2.0"
    assert _expect_validation_error(selected_route)

    cap_drift = copy.deepcopy(base)
    cap_drift["capabilities"]["allow_live_query_fallback"] = True
    assert _expect_validation_error(cap_drift)

    bad_time = copy.deepcopy(base)
    bad_time["cases"][0]["start_time"] = "2026-12-06T12:00:00"
    assert _expect_validation_error(bad_time)

    bad_stall = copy.deepcopy(base)
    bad_stall["cases"][0]["stall_windows"] = [{"from": 100, "to": 50}]
    assert _expect_validation_error(bad_stall)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "missed-tick"]
        if not case["tags"]:
            case["tags"] = ["allowed"]
    assert _expect_validation_error(missing_tag)


def test_load_fixture_rejects_missing_or_invalid_json():
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        for candidate in (bad, Path(tmp) / "missing.json"):
            try:
                mod.load_fixture(candidate)
            except mod.QuerySchedulingError:
                pass
            else:
                raise AssertionError(f"expected QuerySchedulingError for {candidate}")
