"""Offline tests for the collector scheduling contract (#304).

Covers the fake-clock scheduler: normal runs, cadence waits, quiet hours,
DST shifts, forward/backward time jumps, disabled collectors, opt-out
precedence, revoked-consent refusal (no job starts after revocation),
no-overlap locks, and bounded retry backoff. Standard library only
(Python 3.12+); zero secrets. Run with PYTHONPATH=packages.
"""

from __future__ import annotations

import json
import random
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # packages/uad_collector_scheduling/tests -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

from uad_collector_scheduling import (  # noqa: E402
    CollectorConfig,
    CollectorScheduler,
    check_fixture_metadata,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "collector-scheduling.json"
SCHEDULE_DOC = ROOT / "docs" / "planning" / "e03" / "schedule.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _scheduler(fixture: dict, offset_seconds: int = 0) -> CollectorScheduler:
    configs = {
        entry["source_id"]: CollectorConfig(
            source_id=entry["source_id"],
            cadence_seconds=entry["cadence_seconds"],
            enabled=entry["enabled"],
            opt_out=entry["opt_out"],
            consent_state=entry["consent_state"],
            quiet_hours=tuple(entry["quiet_hours"]),
            jitter_fraction=entry["jitter_fraction"],
        )
        for entry in fixture["collectors"]
    }
    return CollectorScheduler(
        configs=configs,
        offset_fn=lambda now: offset_seconds,
        jitter_fn=lambda low, high: 0.0,  # deterministic: zero jitter
    )


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_bounds() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["bounds"]["min_cadence_seconds"] == 60
    assert fixture["bounds"]["max_cadence_seconds"] == 86400
    assert fixture["bounds"]["default_quiet_hours"] == ["22:00", "06:00"]


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        scheduler = _scheduler(fixture, offset_seconds=case.get("offset_seconds", 0))
        if case["case_id"] == "SCHED-010-RETRY-BACKOFF-BOUNDED":
            continue  # dedicated retry test below
        now = _parse(case["now"])
        if "last_run" in case:
            scheduler._last_run[case["source_id"]] = _parse(case["last_run"])
        decision = scheduler.next_run_decision(case["source_id"], now)
        expected = case["expected"]
        assert decision.action == expected["action"], (case["case_id"], decision.reason)
        assert decision.reason == expected["reason"], case["case_id"]
        if expected.get("delay_seconds") is not None:
            assert decision.delay_seconds == expected["delay_seconds"], case["case_id"]
        if expected.get("delay_non_negative"):
            assert decision.delay_seconds >= 0, case["case_id"]


def test_retry_backoff_is_bounded() -> None:
    fixture = _fixture()
    scheduler = _scheduler(fixture)
    delays = []
    for attempt in range(3):
        decision = scheduler.retry_decision("boinc", attempt)
        assert decision.action == "wait", attempt
        assert decision.reason == "retry_backoff", attempt
        delays.append(decision.delay_seconds)
    assert delays == [5.0, 10.0, 20.0]
    exhausted = scheduler.retry_decision("boinc", 3)
    assert (exhausted.action, exhausted.reason) == ("skip", "retry_budget_exhausted")


def test_no_job_starts_after_consent_revocation() -> None:
    fixture = _fixture()
    scheduler = _scheduler(fixture)
    now = _parse("2026-06-15T12:00:00Z")
    started: list[str] = []

    def run_fn() -> str:
        started.append("boinc")
        return "collected"

    # Schedule and execute normally.
    result, detail = scheduler.run("boinc", now, run_fn)
    assert (result, detail) == ("completed", "collected")
    # Revoke consent between scheduling and execution.
    scheduler.configs["boinc"] = CollectorConfig(
        **{**scheduler.configs["boinc"].__dict__, "consent_state": "revoked"}
    )
    decision = scheduler.next_run_decision("boinc", _parse("2026-06-15T13:00:01Z"))
    assert (decision.action, decision.reason) == ("skip", "consent_revoked")
    result, detail = scheduler.run("boinc", _parse("2026-06-15T13:00:01Z"), run_fn)
    assert (result, detail) == ("refused", "consent_revoked")
    assert started == ["boinc"]  # exactly one job ever started


def test_no_overlap_lock_blocks_concurrent_runs() -> None:
    fixture = _fixture()
    scheduler = _scheduler(fixture)
    now = _parse("2026-06-15T12:00:00Z")
    scheduler._locks["boinc"] = True
    decision = scheduler.next_run_decision("boinc", now)
    assert (decision.action, decision.reason) == ("skip", "no_overlap_lock")
    result, reason = scheduler.run("boinc", now, lambda: "collected")
    assert (result, reason) == ("refused", "no_overlap_lock")
    scheduler.cancel("boinc")
    assert scheduler.next_run_decision("boinc", now).action == "run"


def test_dst_shift_reevaluates_quiet_hours() -> None:
    fixture = _fixture()
    # 21:00 UTC at +02:00 offset is 23:00 local -> inside quiet hours.
    winter = _scheduler(fixture, offset_seconds=7200)
    decision = winter.next_run_decision("boinc", _parse("2026-06-15T21:00:00Z"))
    assert (decision.action, decision.reason) == ("wait", "quiet_hours")
    # After the DST transition (+01:00), 21:00 UTC is 22:00 local -> exactly
    # the quiet start boundary, still quiet; 19:30 UTC is 20:30 local -> runs.
    summer = _scheduler(fixture, offset_seconds=3600)
    boundary = summer.next_run_decision("boinc", _parse("2026-06-15T21:00:00Z"))
    assert (boundary.action, boundary.reason) == ("wait", "quiet_hours")
    outside = summer.next_run_decision("boinc", _parse("2026-06-15T19:30:00Z"))
    assert outside.action == "run", outside.reason


def test_cadence_is_bounded() -> None:
    fixture = _fixture()
    scheduler = _scheduler(fixture)
    tiny = CollectorConfig(source_id="tiny", cadence_seconds=5)
    huge = CollectorConfig(source_id="huge", cadence_seconds=999999)
    assert tiny.effective_cadence() == 60
    assert huge.effective_cadence() == 86400
    assert scheduler.configs["boinc"].effective_cadence() == 3600


def test_cancellation_releases_lock() -> None:
    fixture = _fixture()
    scheduler = _scheduler(fixture)
    scheduler._locks["boinc"] = True
    scheduler.cancel("boinc")
    assert scheduler._locks["boinc"] is False
    assert scheduler.next_run_decision("boinc", _parse("2026-06-15T12:00:00Z")).action == "run"


def test_jitter_stays_within_bounded_fraction() -> None:
    fixture = _fixture()
    scheduler = _scheduler(fixture)
    rng = random.Random(42)
    scheduler.jitter_fn = rng.uniform
    now = _parse("2026-06-15T12:00:00Z")
    cadence = scheduler.configs["boinc"].effective_cadence()
    fraction = scheduler.configs["boinc"].jitter_fraction
    seen = set()
    for _ in range(50):
        decision = scheduler.next_run_decision("boinc", now)
        assert decision.action == "run"
        seen.add(decision.delay_seconds)
        assert 0.0 <= decision.delay_seconds <= cadence * fraction
    assert len(seen) > 1  # jitter actually varies


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return SCHEDULE_DOC.read_text(encoding="utf-8")


def test_doc_config_table_covers_fields() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN config -->", 1)[1].split("<!-- END config -->", 1)[0]
    for phrase in ("source_id", "cadence_seconds", "enabled", "opt_out", "consent_state",
                   "quiet_hours", "jitter_fraction", "retry"):
        assert phrase in block, phrase


def test_doc_records_precedence_rules() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("opt_out_precedence", "collector_disabled", "consent_revoked",
                   "no_overlap_lock", "quiet_hours", "cadence_not_due", "DST",
                   "NO job starts", "exponential backoff"):
        assert phrase in block, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (SCHEDULE_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
