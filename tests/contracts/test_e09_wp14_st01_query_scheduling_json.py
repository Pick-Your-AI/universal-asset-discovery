"""Offline contract tests for UAD-E09-WP14-T01-ST01 (#683).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/query-scheduling.json`` against the real
module at ``collectors/osquery/query-scheduling/e09_wp14_query_scheduling.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract doc.
- Replays all 31 planned fixture cases (positive multi-host jitter, Fleet mock
  REST premium team, fake-clock burst concurrency & budget, no-overlap per
  host/query, missed-tick coalescing, service backoff retry/exhaustion, timeout
  exhaustion, pack cancellation, immediate pause on revoked authorization,
  offline host idle & recovery, on-battery defer/throttle, oversize bytes/rows,
  prohibited live-query fallback flag/endpoint/mid-run, phase 1 gate, edition
  gate, OS/table gate, version gate, HTTP 403/401 no-retry, invalid schedule
  bounds, restricted SQL column, and malformed payload) under mocked offline
  I/O, socket, and subprocess guards.
- Verifies ST01 acceptance invariants and edge cases against the real module:
  * Bounded dispatch & retry, deterministic SHA-256 jitter, FakeClock monotonic
    invariants, FIFO concurrency queue, and distinct-query independence
  * Strict no-overlap per ``(host_id, query_id)`` and zero live-query fallback
  * Oversize output & upstream ``truncated=True`` fail closed as
    ``rejected_oversize_output`` with zero emitted rows or observations
  * ``schemas/observations/v1.json`` alignment targeting PostgreSQL
    ``user_data`` only (``catalog_id = null``, ``match_confidence = null``) and
    fail-closed refusal on all non-emitting dispositions
  * Fail-closed validation on malformed/tampered fixtures and schedule bounds

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "osquery").is_dir(), "collectors/osquery marker missing"

MODULE_DIR = ROOT / "collectors" / "osquery" / "query-scheduling"
MODULE_PATH = MODULE_DIR / "e09_wp14_query_scheduling.py"
PARENT_TEST_PATH = MODULE_DIR / "test_e09_wp14_query_scheduling.py"
NOTICE_PATH = MODULE_DIR / "NOTICE.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "query-scheduling.json"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "query-scheduling.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP14-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP14-T01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sched_mod = _load_module("uad_e09_wp14_st01_query_scheduling", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "healthy-multi-host-jitter",
    "healthy-fleet-mock-rest-premium-team",
    "fake-clock-burst-concurrency-and-budget",
    "no-overlap-per-host-query",
    "missed-tick-coalescing",
    "service-backoff-retry-recovered",
    "service-backoff-exhausted",
    "dispatch-timeout-exhausted",
    "explicit-pack-cancellation",
    "immediate-pause-revoked-auth-initial",
    "immediate-pause-revoked-auth-mid-run",
    "offline-host-idle-no-fallback",
    "offline-host-recovers-online",
    "on-battery-deferred-then-ac",
    "on-battery-throttled-interval",
    "oversize-output-bytes-explicit-failure",
    "oversize-row-count-explicit-failure",
    "prohibited-live-query-fallback-flag",
    "prohibited-live-query-fallback-endpoint",
    "prohibited-live-query-fallback-mid-run",
    "phase1-gate-not-passed",
    "edition-gated-team-schedule-free",
    "os-unsupported-mobile-ios",
    "os-table-mismatch-apps-linux",
    "version-gated-osquery-unverified",
    "permission-denied-403-no-retry",
    "auth-rejected-401-no-retry",
    "invalid-schedule-overlap-enabled",
    "invalid-schedule-snapshot-too-frequent",
    "disallowed-sql-restricted-serial",
    "malformed-recorded-payload",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http.client", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
    }
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

SYNTHETIC_SOURCE_ID = "11111111-1111-4111-8111-111111111111"
SYNTHETIC_DEVICE_ID = "22222222-2222-4222-8222-222222222222"
SYNTHETIC_INGESTED_AT = "2026-12-06T13:00:00Z"

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = sched_mod.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _simulate_offline(case: dict[str, Any]) -> Any:
    """Replay one case with filesystem open, sockets, and subprocesses blocked."""
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected network connection")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess execution")
        ),
    ):
        return sched_mod.simulate(case)


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    return imported


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _result_summary(result: Any) -> dict[str, Any]:
    return {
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


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        OBSERVATION_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "osquery",
        MODULE_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    module_imports = _imported_top_level_modules(MODULE_PATH)
    assert not (module_imports & FORBIDDEN_NETWORK_IMPORTS), module_imports

    allowed_for_mocking = {"socket", "subprocess"}
    for test_path in (PARENT_TEST_PATH, Path(__file__).resolve()):
        test_imports = _imported_top_level_modules(test_path)
        assert not (test_imports & (FORBIDDEN_NETWORK_IMPORTS - allowed_for_mocking)), test_imports

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"

    assert _walk_keys(FIXTURE).isdisjoint(FORBIDDEN_CREDENTIAL_KEYS)


def test_fixture_metadata_capabilities_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert FIXTURE["licenses"] == {
        "osquery": {
            "expression": "Apache-2.0 OR GPL-2.0-only",
            "selected_route": None,
            "vendored_upstream_source": False,
        },
        "fleet": {
            "expression": "MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE",
            "selected_route": None,
            "vendored_upstream_source": False,
        },
    }

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "Fleet", "vendors", "separate"):
        assert token in notice

    caps = FIXTURE["capabilities"]
    assert caps == sched_mod.capabilities()
    assert caps["phase"] == 2
    assert caps["requires_phase1_gate"] is True
    assert caps["requires_scheduled_opt_in"] is True
    assert caps["read_only"] is True
    assert caps["allow_live_query_fallback"] is False
    assert caps["allow_overlap_per_host_query"] is False
    assert caps["oversize_is_explicit_failure"] is True
    assert caps["collection_target"] == "user_data"

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids)) == 31

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert sched_mod.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = sched_mod.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "query-scheduling.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == sched_mod.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == sched_mod.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Deterministic replay across independent runs with file open, sockets, and subprocesses blocked.
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected connect")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess")
        ),
    ):
        run_1 = sched_mod.replay(FIXTURE)
        run_2 = sched_mod.replay(FIXTURE)
    assert run_1 == run_2
    assert len(run_1) == len(EXPECTED_CASE_IDS)


# ------------------------------------------------------------ parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _simulate_offline(case)
    assert result.case_id == case_id
    assert result.surface == case["surface"]
    assert result.pack_id == case["pack"]["pack_id"]
    assert result.detail
    assert _result_summary(result) == expected, (case_id, result.detail)

    # Core ST01 safety invariants across every replayed case.
    assert result.live_query_fallback_attempted is False
    if result.disposition == sched_mod.ACCEPTED:
        assert len(result.dispatches) == result.completed_dispatches
        assert result.rows_emitted == sum(len(d.rows) for d in result.dispatches)
        assert result.rows_emitted > 0 or result.completed_dispatches > 0
        assert result.permitted_dispatches <= case["pack"]["max_dispatches"]
        assert result.peak_concurrency <= case["pack"]["max_concurrent"]
    else:
        assert result.disposition in sched_mod.NON_EMITTING_DISPOSITIONS
        assert result.dispatches == ()
        assert result.rows_emitted == 0


# ------------------------------------------------------------ ST01 category checks


def test_st01_burst_no_overlap_missed_tick_backoff_and_timeout_cases() -> None:
    # Healthy multi-host deterministic jitter
    healthy = _simulate_offline(CASES_BY_ID["healthy-multi-host-jitter"])
    assert healthy.disposition == sched_mod.ACCEPTED
    assert healthy.permitted_dispatches == 2
    assert healthy.completed_dispatches == 2
    for rec in healthy.dispatches:
        expected_j = sched_mod.deterministic_jitter(
            rec.host_id, "uad-inventory-core", rec.query_id, 0, 60
        )
        assert rec.started_at == expected_j
        assert rec.completed_at == expected_j + 5

    # Healthy Fleet mock REST team pack
    fleet_ok = _simulate_offline(CASES_BY_ID["healthy-fleet-mock-rest-premium-team"])
    assert fleet_ok.disposition == sched_mod.ACCEPTED
    assert fleet_ok.permitted_dispatches == 1
    assert fleet_ok.dispatches[0].started_at == 0

    # Fake-clock burst concurrency limit + dispatch budget
    burst = _simulate_offline(CASES_BY_ID["fake-clock-burst-concurrency-and-budget"])
    assert burst.disposition == sched_mod.ACCEPTED
    assert burst.peak_concurrency == 2
    assert burst.permitted_dispatches == 4
    assert burst.completed_dispatches == 4
    assert burst.blocked_by_reason["concurrency_limit"] == 4
    assert burst.blocked_by_reason["dispatch_budget"] == 2

    # Strict no-overlap per (host_id, query_id)
    no_overlap = _simulate_offline(CASES_BY_ID["no-overlap-per-host-query"])
    assert no_overlap.disposition == sched_mod.ACCEPTED
    assert no_overlap.overlap_prevented_count == 1
    assert no_overlap.blocked_by_reason["overlap"] == 1
    assert no_overlap.permitted_dispatches == 1

    # Missed-tick coalescing collapses stall gap into one catch-up dispatch
    missed = _simulate_offline(CASES_BY_ID["missed-tick-coalescing"])
    assert missed.disposition == sched_mod.ACCEPTED
    assert missed.missed_ticks_coalesced == 3
    assert [d.started_at for d in missed.dispatches] == [0, 950, 1250]

    # Service backoff retry & recovery (429 retry_after=15, 503 exp_backoff=20, 200)
    recovered = _simulate_offline(CASES_BY_ID["service-backoff-retry-recovered"])
    assert recovered.disposition == sched_mod.ACCEPTED
    assert recovered.permitted_dispatches == 3
    assert recovered.failed_dispatches == 2
    assert recovered.retry_count == 2
    assert recovered.dispatches[0].started_at == 37

    # Service backoff exhaustion & timeout exhaustion
    exhausted = _simulate_offline(CASES_BY_ID["service-backoff-exhausted"])
    assert exhausted.disposition == sched_mod.RETRYABLE_BACKOFF_EXHAUSTED
    assert exhausted.permitted_dispatches == 3
    assert exhausted.retry_count == 2
    assert exhausted.rows_emitted == 0

    timed_out = _simulate_offline(CASES_BY_ID["dispatch-timeout-exhausted"])
    assert timed_out.disposition == sched_mod.RETRYABLE_BACKOFF_EXHAUSTED
    assert timed_out.timed_out_count == 2
    assert timed_out.permitted_dispatches == 2
    assert timed_out.retry_count == 1


def test_st01_cancellation_revoked_auth_offline_battery_and_refusals() -> None:
    cancelled = _simulate_offline(CASES_BY_ID["explicit-pack-cancellation"])
    assert cancelled.disposition == sched_mod.CANCELLED
    assert cancelled.cancelled_count == 1
    assert cancelled.permitted_dispatches == 1

    revoked_init = _simulate_offline(CASES_BY_ID["immediate-pause-revoked-auth-initial"])
    assert revoked_init.disposition == sched_mod.PAUSED_REVOKED_AUTHORIZATION
    assert revoked_init.paused is True
    assert revoked_init.permitted_dispatches == 0

    revoked_mid = _simulate_offline(CASES_BY_ID["immediate-pause-revoked-auth-mid-run"])
    assert revoked_mid.disposition == sched_mod.PAUSED_REVOKED_AUTHORIZATION
    assert revoked_mid.paused is True
    assert revoked_mid.permitted_dispatches == 1
    assert revoked_mid.cancelled_count == 1
    assert revoked_mid.blocked_by_reason["revoked_authorization"] >= 1

    offline_idle = _simulate_offline(CASES_BY_ID["offline-host-idle-no-fallback"])
    assert offline_idle.disposition == sched_mod.ACCEPTED_IDLE
    assert offline_idle.permitted_dispatches == 0
    assert offline_idle.blocked_by_reason["offline_host"] == 3

    offline_rec = _simulate_offline(CASES_BY_ID["offline-host-recovers-online"])
    assert offline_rec.disposition == sched_mod.ACCEPTED
    assert offline_rec.dispatches[0].started_at == 600

    bat_defer = _simulate_offline(CASES_BY_ID["on-battery-deferred-then-ac"])
    assert bat_defer.disposition == sched_mod.ACCEPTED
    assert bat_defer.blocked_by_reason["on_battery"] == 2
    assert bat_defer.dispatches[0].started_at == 600

    bat_throttle = _simulate_offline(CASES_BY_ID["on-battery-throttled-interval"])
    assert bat_throttle.disposition == sched_mod.ACCEPTED
    assert [d.started_at for d in bat_throttle.dispatches] == [0, 600]

    for cid in (
        "oversize-output-bytes-explicit-failure",
        "oversize-row-count-explicit-failure",
    ):
        oversize = _simulate_offline(CASES_BY_ID[cid])
        assert oversize.disposition == sched_mod.REJECTED_OVERSIZE_OUTPUT
        assert oversize.rows_emitted == 0
        assert oversize.dispatches == ()

    for cid in (
        "prohibited-live-query-fallback-flag",
        "prohibited-live-query-fallback-endpoint",
        "prohibited-live-query-fallback-mid-run",
    ):
        fb = _simulate_offline(CASES_BY_ID[cid])
        assert fb.disposition == sched_mod.PROHIBITED_LIVE_QUERY_FALLBACK
        assert fb.live_query_fallback_attempted is False
        assert fb.live_query_fallback_blocked_count >= 1
        assert fb.rows_emitted == 0

    for cid, expected_disp in (
        ("phase1-gate-not-passed", sched_mod.REJECTED_PHASE1_GATE),
        ("edition-gated-team-schedule-free", sched_mod.REJECTED_EDITION_GATED),
        ("os-unsupported-mobile-ios", sched_mod.UNSUPPORTED_FOR_OS),
        ("os-table-mismatch-apps-linux", sched_mod.UNSUPPORTED_FOR_OS),
        ("version-gated-osquery-unverified", sched_mod.NOT_YET_VERIFIED),
        ("permission-denied-403-no-retry", sched_mod.REJECTED_PERMISSION),
        ("auth-rejected-401-no-retry", sched_mod.REJECTED_AUTH),
        ("invalid-schedule-overlap-enabled", sched_mod.REJECTED_INVALID_SCHEDULE),
        ("invalid-schedule-snapshot-too-frequent", sched_mod.REJECTED_INVALID_SCHEDULE),
        ("disallowed-sql-restricted-serial", sched_mod.REJECTED_RESTRICTED_COLUMN),
        ("malformed-recorded-payload", sched_mod.REJECTED_UNEXPECTED_RESULT),
    ):
        res = _simulate_offline(CASES_BY_ID[cid])
        assert res.disposition == expected_disp, (cid, res.detail)
        assert res.rows_emitted == 0
        assert res.dispatches == ()


# ------------------------------------------------------------ user_data observation envelope


def test_st01_observations_match_v1_schema_and_block_non_emitting() -> None:
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    by_id = {r.case_id: r for r in sched_mod.replay(FIXTURE)}

    emitting_ids = [
        case["id"]
        for case in CASES
        if case["expected"]["disposition"] == sched_mod.ACCEPTED
    ]
    assert len(emitting_ids) == 9

    for cid in emitting_ids:
        res = by_id[cid]
        observations = sched_mod.build_observations(
            res,
            source_id=SYNTHETIC_SOURCE_ID,
            device_id=SYNTHETIC_DEVICE_ID,
            ingested_at=SYNTHETIC_INGESTED_AT,
        )
        assert len(observations) == res.completed_dispatches
        for obs in observations:
            assert set(schema["required"]) <= set(obs)
            assert set(obs) <= set(schema["properties"])
            assert obs["schema_version"] == "1.0.0"
            assert obs["catalog_id"] is None
            assert obs["match_confidence"] is None
            assert obs["source_record_id"].startswith(f"{res.surface}:schedule:{res.pack_id}:")
            assert obs["normalized_value"]["collection_target"] == "user_data"
            assert obs["normalized_value"]["disposition"] == sched_mod.ACCEPTED
            assert obs["quality"]["state"] == "observed"
            for uuid_key in ("source_id", "device_id", "observation_id"):
                assert UUID_RE.fullmatch(obs[uuid_key])

    non_emitting_ids = [
        case["id"]
        for case in CASES
        if case["expected"]["disposition"] != sched_mod.ACCEPTED
    ]
    assert len(non_emitting_ids) == 22
    for cid in non_emitting_ids:
        with pytest.raises(sched_mod.QuerySchedulingError):
            sched_mod.build_observations(
                by_id[cid],
                source_id=SYNTHETIC_SOURCE_ID,
                device_id=SYNTHETIC_DEVICE_ID,
                ingested_at=SYNTHETIC_INGESTED_AT,
            )

    # Invalid metadata inputs to build_observations fail closed.
    ok_res = by_id["healthy-multi-host-jitter"]
    with pytest.raises(sched_mod.QuerySchedulingError):
        sched_mod.build_observations(
            ok_res,
            source_id="NOT-A-UUID",
            device_id=SYNTHETIC_DEVICE_ID,
            ingested_at=SYNTHETIC_INGESTED_AT,
        )
    with pytest.raises(sched_mod.QuerySchedulingError):
        sched_mod.build_observations(
            ok_res,
            source_id=SYNTHETIC_SOURCE_ID,
            device_id=SYNTHETIC_DEVICE_ID,
            ingested_at="2026-12-06T13:00:00",
        )
    with pytest.raises(sched_mod.QuerySchedulingError):
        sched_mod.build_observations(
            ok_res,
            source_id=SYNTHETIC_SOURCE_ID,
            device_id=SYNTHETIC_DEVICE_ID,
            ingested_at=SYNTHETIC_INGESTED_AT,
            collector_version="   ",
        )


# ------------------------------------------------------------ edge cases against real module


def test_edge_cases_scheduling_policies_retries_and_clock() -> None:
    # Two distinct queries on the same host do NOT trigger overlap prevention against each other.
    two_queries = copy.deepcopy(CASES_BY_ID["no-overlap-per-host-query"])
    two_queries["pack"]["queries"] = [
        {
            "query_id": "system-info",
            "query": "SELECT hostname, cpu_brand, physical_memory FROM system_info LIMIT 100;",
        },
        {
            "query_id": "cpu-info",
            "query": "SELECT model, number_of_cores FROM cpu_info LIMIT 100;",
        },
    ]
    two_queries["window_seconds"] = 250
    two_queries["pack"]["timeout_seconds"] = 60
    two_queries["responses"] = {
        "default": {
            "duration_seconds": 10,
            "http_status": 200,
            "osquery_status": 0,
            "output_bytes": 128,
            "rows": [{"hostname": "EXAMPLE-HOST-1"}],
        }
    }
    res_two_q = _simulate_offline(two_queries)
    assert res_two_q.disposition == sched_mod.ACCEPTED
    assert res_two_q.permitted_dispatches == 2
    assert res_two_q.overlap_prevented_count == 0
    assert res_two_q.peak_concurrency == 2

    # Single-run cancel_run cancels only target host while sibling completes.
    cancel_one = copy.deepcopy(CASES_BY_ID["healthy-multi-host-jitter"])
    cancel_one["pack"]["jitter_seconds"] = 0
    cancel_one["pack"]["timeout_seconds"] = 60
    cancel_one["window_seconds"] = 100
    cancel_one["responses"] = {
        "default": {
            "duration_seconds": 40,
            "http_status": 200,
            "osquery_status": 0,
            "output_bytes": 128,
            "rows": [{"hostname": "EXAMPLE-HOST"}],
        }
    }
    cancel_one["timeline"] = [
        {"at": 10, "action": "cancel_run", "host_id": "EXAMPLE-HOST-1", "query_id": "system-info"}
    ]
    res_cancel_one = _simulate_offline(cancel_one)
    assert res_cancel_one.disposition == sched_mod.ACCEPTED
    assert res_cancel_one.cancelled_count == 1
    assert res_cancel_one.completed_dispatches == 1
    assert res_cancel_one.dispatches[0].host_id == "EXAMPLE-HOST-2"

    # on_battery_policy == "allow" dispatches at normal interval without defer/throttle.
    battery_allow = copy.deepcopy(CASES_BY_ID["on-battery-throttled-interval"])
    battery_allow["pack"]["on_battery_policy"] = "allow"
    battery_allow["pack"]["battery_interval_multiplier"] = 1
    res_allow = _simulate_offline(battery_allow)
    assert res_allow.disposition == sched_mod.ACCEPTED
    assert res_allow.permitted_dispatches == 3
    assert [d.started_at for d in res_allow.dispatches] == [0, 300, 600]

    # never_finishes=True triggers timeout_seconds boundary rather than hanging.
    never_finishes = copy.deepcopy(CASES_BY_ID["dispatch-timeout-exhausted"])
    never_finishes["responses"] = {"default": {"never_finishes": True}}
    res_never = _simulate_offline(never_finishes)
    assert res_never.disposition == sched_mod.RETRYABLE_BACKOFF_EXHAUSTED
    assert res_never.timed_out_count == 2

    # Upstream truncated=True and excessive retry_after fail closed.
    trunc_case = copy.deepcopy(CASES_BY_ID["oversize-output-bytes-explicit-failure"])
    trunc_case["responses"] = {
        "default": {
            "duration_seconds": 3,
            "http_status": 200,
            "osquery_status": 0,
            "output_bytes": 128,
            "truncated": True,
            "rows": [{"hostname": "EXAMPLE-HOST-1"}],
        }
    }
    res_trunc = _simulate_offline(trunc_case)
    assert res_trunc.disposition == sched_mod.REJECTED_OVERSIZE_OUTPUT
    assert res_trunc.rows_emitted == 0

    for bad_retry_after in (-1, 9999, "10"):
        bo_case = copy.deepcopy(CASES_BY_ID["service-backoff-retry-recovered"])
        bo_case["responses"] = {
            "default": {"duration_seconds": 1, "http_status": 429, "retry_after": bad_retry_after}
        }
        res_bo = _simulate_offline(bo_case)
        assert res_bo.disposition == sched_mod.RETRYABLE_BACKOFF_EXHAUSTED
        assert res_bo.permitted_dispatches == 1
        assert res_bo.retry_count == 0

    # Restricted column leaked in recorded output fails closed as rejected_restricted_column.
    leaked_col = copy.deepcopy(CASES_BY_ID["healthy-multi-host-jitter"])
    leaked_col["responses"] = {
        "default": {
            "duration_seconds": 2,
            "http_status": 200,
            "osquery_status": 0,
            "output_bytes": 128,
            "rows": [{"hostname": "EXAMPLE-HOST-1", "hardware_serial": "synthetic-serial-001"}],
        }
    }
    assert _simulate_offline(leaked_col).disposition == sched_mod.REJECTED_RESTRICTED_COLUMN

    # FakeClock & deterministic_jitter invariants.
    clock = sched_mod.FakeClock.from_iso("2026-12-06T12:00:00Z")
    assert clock.advance(30) == 30
    assert clock.iso_at() == "2026-12-06T12:00:30Z"
    with pytest.raises(sched_mod.QuerySchedulingError):
        clock.advance(-1)
    with pytest.raises(sched_mod.QuerySchedulingError):
        clock.set_time(5)


def test_edge_cases_preflight_gates_endpoints_and_schedule_bounds() -> None:
    base_osq = copy.deepcopy(CASES_BY_ID["healthy-multi-host-jitter"])
    base_fleet = copy.deepcopy(CASES_BY_ID["healthy-fleet-mock-rest-premium-team"])

    # Phase 1 opt_in_scheduled_queries False fails closed.
    no_opt_in = copy.deepcopy(base_osq)
    no_opt_in["phase1_gate"]["opt_in_scheduled_queries"] = False
    assert _simulate_offline(no_opt_in).disposition == sched_mod.REJECTED_PHASE1_GATE

    # Mobile OSes and unverified FreeBSD OS.
    for mobile_os in ("android", "ios", "ipados"):
        mob = copy.deepcopy(base_osq)
        mob["runtime"]["os"] = mobile_os
        assert _simulate_offline(mob).disposition == sched_mod.UNSUPPORTED_FOR_OS

    freebsd = copy.deepcopy(base_osq)
    freebsd["runtime"]["os"] = "freebsd"
    assert _simulate_offline(freebsd).disposition == sched_mod.NOT_YET_VERIFIED

    # Fleet version mismatch & non-observer permissions & HTTP 402/osquery_status 1.
    old_fleet = copy.deepcopy(base_fleet)
    old_fleet["runtime"]["fleet_version"] = "fleet-v4.61.0"
    assert _simulate_offline(old_fleet).disposition == sched_mod.NOT_YET_VERIFIED

    admin_fleet = copy.deepcopy(base_fleet)
    admin_fleet["runtime"]["declared_permission"] = "admin"
    assert _simulate_offline(admin_fleet).disposition == sched_mod.REJECTED_PERMISSION

    bad_osq_perm = copy.deepcopy(base_osq)
    bad_osq_perm["runtime"]["declared_permission"] = "observer"
    assert _simulate_offline(bad_osq_perm).disposition == sched_mod.REJECTED_PERMISSION

    http_402 = copy.deepcopy(base_fleet)
    http_402["responses"] = {"default": {"duration_seconds": 1, "http_status": 402}}
    assert _simulate_offline(http_402).disposition == sched_mod.REJECTED_EDITION_GATED

    osq_perm_denied = copy.deepcopy(base_osq)
    osq_perm_denied["responses"] = {
        "default": {"duration_seconds": 1, "http_status": 200, "osquery_status": 1, "rows": []}
    }
    assert _simulate_offline(osq_perm_denied).disposition == sched_mod.REJECTED_PERMISSION

    # Unlisted Fleet endpoint or non-GET method fails closed as prohibited_live_query_fallback.
    for ep in (
        {"method": "POST", "path": "/api/v1/fleet/packs"},
        {"method": "GET", "path": "/api/v1/fleet/queries/run"},
        {"method": "GET", "path": "/api/v1/fleet/targets"},
    ):
        ep_case = copy.deepcopy(base_fleet)
        ep_case["fleet_endpoint"] = ep
        assert _simulate_offline(ep_case).disposition == sched_mod.PROHIBITED_LIVE_QUERY_FALLBACK

    # Pack scheduling bounds fail closed as rejected_invalid_schedule or rejected_query_shape.
    invalid_pack_mutations: list[tuple[dict[str, Any], str]] = [
        ({"pack_id": "Bad_Pack"}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"interval_seconds": 299, "snapshot": False}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"interval_seconds": 86401, "snapshot": False}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"jitter_seconds": 301}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"timeout_seconds": 0}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"timeout_seconds": 601}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_concurrent": 0}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_concurrent": 11}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_dispatches": 0}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_dispatches": 101}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_retries": 4}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"base_backoff_seconds": 0}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_backoff_seconds": 301}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"on_battery_policy": "throttle", "battery_interval_multiplier": 1}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_output_bytes": 65537}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"max_rows": 1001}, sched_mod.REJECTED_INVALID_SCHEDULE),
        ({"queries": []}, sched_mod.REJECTED_INVALID_SCHEDULE),
        (
            {"queries": [{"query_id": "bad-sql", "query": "SELECT * FROM system_info;"}]},
            sched_mod.REJECTED_QUERY_SHAPE,
        ),
    ]
    for patch, expected_disp in invalid_pack_mutations:
        mut = copy.deepcopy(base_osq)
        mut["pack"].update(patch)
        assert _simulate_offline(mut).disposition == expected_disp, patch


def test_edge_cases_fixture_validator_and_loader_fail_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutators = (
        lambda doc: doc.pop("capabilities"),
        lambda doc: doc.__setitem__("extra_key", True),
        lambda doc: doc.__setitem__("schema_version", "2.0.0"),
        lambda doc: doc.__setitem__("synthetic", False),
        lambda doc: doc["pins"].__setitem__("fleet", "fleet-v4.61.0"),
        lambda doc: doc["licenses"]["fleet"].__setitem__("vendored_upstream_source", True),
        lambda doc: doc["capabilities"].__setitem__("oversize_is_explicit_failure", False),
        lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"),
        lambda doc: doc["cases"][1].__setitem__("id", doc["cases"][0]["id"]),
        lambda doc: doc["cases"][0].__setitem__("surface", "live-socket"),
        lambda doc: doc["cases"][0].__setitem__("start_time", "2026-12-06T12:00:00"),
        lambda doc: doc["cases"][0].__setitem__("stall_windows", [{"from": 100, "to": 50}]),
        lambda doc: doc["cases"][0]["timeline"].append({"at": 10, "action": "unknown_action"}),
        lambda doc: doc["cases"][0]["expected"].__setitem__("disposition", "unknown_disp"),
        lambda doc: doc["cases"][0]["tags"].append("unknown-tag"),
    )
    for mutate in mutators:
        candidate = copy.deepcopy(raw)
        mutate(candidate)
        with pytest.raises(sched_mod.QuerySchedulingError):
            sched_mod.validate_fixture(candidate)

    with tempfile.TemporaryDirectory() as tmpdir:
        bad = Path(tmpdir) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        for candidate in (bad, Path(tmpdir) / "missing.json"):
            with pytest.raises(sched_mod.QuerySchedulingError):
                sched_mod.load_fixture(candidate)
