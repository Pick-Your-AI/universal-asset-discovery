"""Offline stdlib-only negative & boundary contract replay tests for UAD-E03-WP07-T02-ST01 (#334).

Replays every negative and boundary case (plus positive reference parity across
all 21 acceptance cases) in ``tests/fixtures/planning/e03/schedule.json`` against
the collector scheduling contract module
(``packages/uad_collector_scheduling/collector_scheduling.py``), its T01 unit
suite (``packages/uad_collector_scheduling/tests/test_collector_scheduling.py``),
and the parent T02 contract suite
(``tests/contracts/test_e03_wp07_t02_schedule.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e03_wp07_t02_st01_*``) before
  ``exec_module``, with zero ``__init__.py`` files in contract or fixture dirs.
- Separate recording and replay parity for ``input_preconditions``,
  ``expected``, ``failure_state``, and ``observed_outcome`` with explicit
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``offline_verification=True``, and ``not_a_live_pass=True``.
- Explicit identification of unsupported platforms and denied/blocked
  permissions (never counted as a live pass).
- DST spring-forward and fall-back transitions via injected ``offset_fn``,
  forward and backward time jumps (never negative delay), disabled collectors,
  strict opt-out precedence, no-overlap locks and cancellation, bounded
  exponential retry backoff and budget exhaustion, and bounded seeded jitter.
- Re-checking consent inside ``run()`` so NO job starts after consent is
  revoked or set to ``off`` even between scheduling and execution.
- PostgreSQL three-collection boundaries (``user_data``, ``hardware_catalog``,
  ``software_catalog``), preserved source payload lineage, explicit unverified
  fields, separate compute opt-in gating, and zero credentials or real telemetry.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import random
import re
import socket
import subprocess
import sys
import unittest.mock
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "schedule.json"
T01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e03" / "collector-scheduling.json"
)
PARENT_MODULE_PATH = (
    PACKAGES_DIR / "uad_collector_scheduling" / "collector_scheduling.py"
)
PARENT_T01_TEST_PATH = (
    PACKAGES_DIR / "uad_collector_scheduling" / "tests" / "test_collector_scheduling.py"
)
PARENT_T02_MODULE_PATH = (
    ROOT / "tests" / "contracts" / "test_e03_wp07_t02_schedule.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "schedule.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP07-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp07_t02_st01_"
SCHEDULING_SYS_MODULE_KEY = f"{MODULE_KEY_PREFIX}collector_scheduling"
PARENT_T01_SYS_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t01_tests"
PARENT_T02_SYS_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_schedule"

POSITIVE_CASE_IDS = (
    "SCHED-T02-001-NORMAL-RUN-DUE",
    "SCHED-T02-008-DST-SPRING-FORWARD-TRANSITION",
    "SCHED-T02-010-TIME-JUMP-FORWARD-DUE-IMMEDIATELY",
    "SCHED-T02-018-RETRY-BACKOFF-EXPONENTIAL-AND-BUDGET-EXHAUSTED",
)

NEGATIVE_CASE_IDS = (
    "SCHED-T02-002-CADENCE-NOT-DUE-WAITS",
    "SCHED-T02-011-TIME-JUMP-BACKWARD-NON-NEGATIVE-DELAY",
    "SCHED-T02-012-DISABLED-COLLECTOR-SKIPPED-AND-REFUSED",
    "SCHED-T02-013-OPT-OUT-PRECEDENCE-BEATS-ALL",
    "SCHED-T02-015-NO-JOB-STARTS-AFTER-CONSENT-REVOKED",
    "SCHED-T02-016-CONSENT-OFF-STATE-REFUSED",
    "SCHED-T02-021-UNSUPPORTED-PLATFORM-AND-DENIED-PERMISSION",
)

BOUNDARY_CASE_IDS = (
    "SCHED-T02-003-CADENCE-EXACT-BOUNDARY-RUNS",
    "SCHED-T02-004-CADENCE-CLAMPING-BOUNDS",
    "SCHED-T02-005-QUIET-HOURS-START-BOUNDARY",
    "SCHED-T02-006-QUIET-HOURS-END-BOUNDARY-RUNS",
    "SCHED-T02-007-SAME-DAY-QUIET-WINDOW",
    "SCHED-T02-009-DST-FALL-BACK-TRANSITION",
    "SCHED-T02-014-STRICT-PRECEDENCE-CHAIN",
    "SCHED-T02-017-NO-OVERLAP-LOCK-BLOCKS-AND-CANCEL-RELEASES",
    "SCHED-T02-019-RETRY-BACKOFF-CAPPED-AT-MAX",
    "SCHED-T02-020-BOUNDED-JITTER-WITH-SEEDED-RNG",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

UNSUPPORTED_KEYS = (
    "unsupported_os_family",
    "denied_collector_permission",
    "live_telemetry_or_credential_access",
    "compute_participation_without_opt_in",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

FORBIDDEN_TELEMETRY_AND_SECRET_KEYS = frozenset(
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
        "device_uuid",
    }
)

UNDASHED_HEX_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b"
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


CS = _load_module(SCHEDULING_SYS_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T01 = _load_module(PARENT_T01_SYS_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(PARENT_T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()
ALL_CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ALL_CASES
}
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in ALL_CASES if case["classification"] in {"negative", "boundary"}
]


def _offline_guard() -> Any:
    """Block network socket connections and subprocess launches during replay."""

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
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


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


def _make_scheduler(
    fixture: dict[str, Any],
    offset_fn: Any | None = None,
    jitter_fn: Any | None = None,
) -> Any:
    configs = {
        entry["source_id"]: CS.CollectorConfig(
            source_id=entry["source_id"],
            cadence_seconds=entry["cadence_seconds"],
            enabled=entry["enabled"],
            opt_out=entry["opt_out"],
            consent_state=entry["consent_state"],
            quiet_hours=tuple(entry["quiet_hours"]),
            jitter_fraction=entry["jitter_fraction"],
            retry=dict(entry["retry"]),
        )
        for entry in fixture["collectors"]
    }
    return CS.CollectorScheduler(
        configs=configs,
        offset_fn=offset_fn or (lambda _now: 0),
        jitter_fn=jitter_fn or (lambda _low, _high: 0.0),
    )


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay a single fixture case against CS and return an observed outcome dict."""
    pre = case["input_preconditions"]
    op = case["operation"]

    with _offline_guard():
        if op == "next_and_run":
            source_id = pre["source_id"]
            now = _parse_utc(pre["now"])
            offset = int(pre.get("offset_seconds", 0))
            scheduler = _make_scheduler(fixture, offset_fn=lambda _n, off=offset: off)
            if pre.get("last_run") is not None:
                scheduler._last_run[source_id] = _parse_utc(pre["last_run"])
            if pre.get("locked"):
                scheduler._locks[source_id] = True

            decision = scheduler.next_run_decision(source_id, now)
            started: list[str] = []

            def _run_fn(src: str = source_id) -> str:
                started.append(src)
                return "collected"

            run_status, run_detail = scheduler.run(source_id, now, _run_fn)
            observed: dict[str, Any] = {
                "decision_action": decision.action,
                "decision_reason": decision.reason,
                "delay_seconds": decision.delay_seconds,
                "run_status": run_status,
                "run_detail": run_detail,
                "jobs_started": len(started),
                "offline_verification": True,
                "live_pass": False,
            }
            if "delay_non_negative" in case["expected"]:
                observed["delay_non_negative"] = decision.delay_seconds >= 0.0
            return observed

        if op == "cadence_bounds":
            scheduler = _make_scheduler(fixture)
            effective_cadences = {
                src: scheduler.configs[src].effective_cadence()
                for src in pre["sources"]
            }
            return {
                "effective_cadences": effective_cadences,
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "dst_sequence":
            source_id = pre["source_id"]
            steps = pre["steps"]
            decisions: list[dict[str, Any]] = []
            if "dst_transition_utc" in pre:
                transition = _parse_utc(pre["dst_transition_utc"])
                pre_off = int(pre["pre_transition_offset_seconds"])
                post_off = int(pre["post_transition_offset_seconds"])

                def offset_fn(
                    now: datetime,
                    t: datetime = transition,
                    before: int = pre_off,
                    after: int = post_off,
                ) -> int:
                    return before if now < t else after

                scheduler = _make_scheduler(fixture, offset_fn=offset_fn)
                for step in steps:
                    step_now = _parse_utc(step["now"])
                    assert offset_fn(step_now) == int(step["offset_seconds"])
                    dec = scheduler.next_run_decision(source_id, step_now)
                    if dec.action == "wait":
                        started_wait: list[str] = []
                        status, detail = scheduler.run(
                            source_id,
                            step_now,
                            lambda: started_wait.append(source_id) or "collected",
                        )
                        assert status == "refused"
                        assert detail == dec.reason
                        assert started_wait == []
                    decisions.append(
                        {
                            "action": dec.action,
                            "reason": dec.reason,
                            "delay_seconds": dec.delay_seconds,
                        }
                    )
            else:
                for step in steps:
                    off = int(step["offset_seconds"])
                    scheduler = _make_scheduler(fixture, offset_fn=lambda _n, o=off: o)
                    step_now = _parse_utc(step["now"])
                    dec = scheduler.next_run_decision(source_id, step_now)
                    if dec.action == "wait":
                        started_wait = []
                        status, detail = scheduler.run(
                            source_id,
                            step_now,
                            lambda: started_wait.append(source_id) or "collected",
                        )
                        assert status == "refused"
                        assert detail == dec.reason
                        assert started_wait == []
                    decisions.append(
                        {
                            "action": dec.action,
                            "reason": dec.reason,
                            "delay_seconds": dec.delay_seconds,
                        }
                    )
            return {
                "decisions": decisions,
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "precedence_matrix":
            now = _parse_utc(pre["now"])
            last_run = _parse_utc(pre["last_run"])
            offset = int(pre.get("offset_seconds", 0))
            base = dict(
                source_id="synthetic:matrix",
                cadence_seconds=3600,
                enabled=False,
                opt_out=True,
                consent_state="revoked",
                quiet_hours=("22:00", "06:00"),
                jitter_fraction=0.1,
            )
            configs = {
                "step1_opt_out": CS.CollectorConfig(**base),
                "step2_disabled": CS.CollectorConfig(**{**base, "opt_out": False}),
                "step3_revoked": CS.CollectorConfig(
                    **{**base, "opt_out": False, "enabled": True}
                ),
                "step4_locked": CS.CollectorConfig(
                    **{**base, "opt_out": False, "enabled": True, "consent_state": "active"}
                ),
                "step5_quiet": CS.CollectorConfig(
                    **{**base, "opt_out": False, "enabled": True, "consent_state": "active"}
                ),
                "step6_cadence": CS.CollectorConfig(
                    **{
                        **base,
                        "opt_out": False,
                        "enabled": True,
                        "consent_state": "active",
                        "quiet_hours": ("01:00", "02:00"),
                    }
                ),
                "step7_ok": CS.CollectorConfig(
                    **{
                        **base,
                        "opt_out": False,
                        "enabled": True,
                        "consent_state": "active",
                        "quiet_hours": ("01:00", "02:00"),
                    }
                ),
            }
            scheduler = CS.CollectorScheduler(
                configs=configs,
                offset_fn=lambda _n, off=offset: off,
                jitter_fn=lambda _l, _h: 0.0,
            )
            scheduler._locks["step4_locked"] = True
            step_names = (
                "step1_opt_out",
                "step2_disabled",
                "step3_revoked",
                "step4_locked",
                "step5_quiet",
                "step6_cadence",
                "step7_ok",
            )
            for src in step_names[:-1]:
                scheduler._last_run[src] = last_run

            order: list[str] = []
            for idx, src in enumerate(step_names):
                dec = scheduler.next_run_decision(src, now)
                started_step: list[str] = []
                status, detail = scheduler.run(
                    src,
                    now,
                    lambda s=src, buf=started_step: buf.append(s) or "collected",
                )
                if idx < 6:
                    assert status == "refused", src
                    assert detail == dec.reason, src
                    assert started_step == [], src
                else:
                    assert status == "completed", src
                    assert detail == "collected", src
                    assert started_step == [src], src
                order.append(dec.reason)
            return {
                "order": order,
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "consent_revocation_sequence":
            source_id = pre["source_id"]
            offset = int(pre.get("offset_seconds", 0))
            scheduler = _make_scheduler(fixture, offset_fn=lambda _n, off=offset: off)
            started: list[str] = []

            def _run_fn() -> str:
                started.append(source_id)
                return "collected"

            before_run = list(
                scheduler.run(source_id, _parse_utc(pre["initial_run_now"]), _run_fn)
            )
            later = _parse_utc(pre["revoked_at_now"])
            assert scheduler.next_run_decision(source_id, later).action == "run"

            scheduler.configs[source_id] = CS.CollectorConfig(
                **{**scheduler.configs[source_id].__dict__, "consent_state": "revoked"}
            )
            after_run = list(scheduler.run(source_id, later, _run_fn))
            after_dec = scheduler.next_run_decision(source_id, later)
            return {
                "before_revoke_run": before_run,
                "after_revoke_decision": [after_dec.action, after_dec.reason],
                "after_revoke_run": after_run,
                "jobs_started_total": len(started),
                "jobs_started_after_revocation": len(started) - 1,
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "lock_and_cancel_sequence":
            source_id = pre["source_id"]
            now = _parse_utc(pre["now"])
            offset = int(pre.get("offset_seconds", 0))
            scheduler = _make_scheduler(fixture, offset_fn=lambda _n, off=offset: off)
            if pre.get("locked"):
                scheduler._locks[source_id] = True
            started: list[str] = []

            def _run_fn() -> str:
                started.append(source_id)
                return "collected"

            locked_dec = scheduler.next_run_decision(source_id, now)
            locked_run = list(scheduler.run(source_id, now, _run_fn))
            assert started == []

            scheduler.cancel(source_id)
            assert scheduler._locks[source_id] is False
            unlocked_dec = scheduler.next_run_decision(source_id, now)
            unlocked_run = list(scheduler.run(source_id, now, _run_fn))
            return {
                "while_locked_decision": [locked_dec.action, locked_dec.reason],
                "while_locked_run": locked_run,
                "after_cancel_decision": [unlocked_dec.action, unlocked_dec.reason],
                "after_cancel_run": unlocked_run,
                "jobs_started": len(started),
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "retry_sequence":
            source_id = pre["source_id"]
            scheduler = _make_scheduler(fixture)
            decisions = []
            for attempt in pre["attempts"]:
                dec = scheduler.retry_decision(source_id, attempt)
                decisions.append(
                    {
                        "action": dec.action,
                        "reason": dec.reason,
                        "delay_seconds": dec.delay_seconds,
                    }
                )
            return {
                "decisions": decisions,
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "jitter_bounds":
            source_id = pre["source_id"]
            now = _parse_utc(pre["now"])
            offset = int(pre.get("offset_seconds", 0))
            rng = random.Random(pre["prng_seed"])
            scheduler = _make_scheduler(
                fixture,
                offset_fn=lambda _n, off=offset: off,
                jitter_fn=rng.uniform,
            )
            min_d = float(case["expected"]["min_delay_seconds"])
            max_d = float(case["expected"]["max_delay_seconds"])
            delays: list[float] = []
            actions: set[str] = set()
            reasons: set[str] = set()
            for _ in range(int(pre["sample_count"])):
                dec = scheduler.next_run_decision(source_id, now)
                actions.add(dec.action)
                reasons.add(dec.reason)
                delays.append(dec.delay_seconds)
            assert actions == {case["expected"]["action"]}
            assert reasons == {case["expected"]["reason"]}
            assert len(set(delays)) > int(case["expected"]["distinct_samples_gt"])
            all_within = all(min_d <= d <= max_d for d in delays)
            return {
                "action": next(iter(actions)),
                "reason": next(iter(reasons)),
                "all_within_bounds": all_within,
                "max_delay_seconds": max_d,
                "offline_verification": True,
                "live_pass": False,
            }

        if op == "unsupported_or_permission_check":
            platform_supported = pre["candidate_platform"] in pre["supported_platforms"]
            permission_allowed = pre["permission_state"] == "ok"
            compute_allowed = bool(pre["compute_opt_in_granted"])
            jobs_started = (
                0
                if (not platform_supported or not permission_allowed or not compute_allowed)
                else 1
            )
            return {
                "platform_supported": platform_supported,
                "permission_allowed": permission_allowed,
                "compute_allowed": compute_allowed,
                "jobs_started": jobs_started,
                "offline_verification": True,
                "live_pass": False,
            }

    raise AssertionError(f"Unhandled fixture operation {op!r} in {case['case_id']}")


# ------------------------------------------------------------------ layout & isolation


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert SCHEDULING_SYS_MODULE_KEY in sys.modules
    assert sys.modules[SCHEDULING_SYS_MODULE_KEY] is CS
    assert PARENT_T01_SYS_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T01_SYS_MODULE_KEY] is PARENT_T01
    assert PARENT_T02_SYS_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_SYS_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.cs is not CS

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "docs" / "architecture",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_artifacts_and_parent_contracts_align() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E03-WP07-T02-ST01",
        "unsupported platforms or permissions, not a live pass",
        "DST, time jump, disabled collector and retry backoff",
        "no job starts after consent is revoked",
    ):
        assert token in prompt_text, token

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "opt_out_precedence",
        "collector_disabled",
        "consent_revoked",
        "no_overlap_lock",
        "quiet_hours",
        "cadence_not_due",
        "DST",
        "NO job starts",
        "exponential backoff",
    ):
        assert token in doc_text, token

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections, schema_name

    # Parent T02 fixture alignment with T01 legacy fixture
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    CS.check_fixture_metadata(t01_fixture)
    assert len(t01_fixture["cases"]) == 10


# ------------------------------------------------------------------ metadata & boundaries


def test_fixture_metadata_unsupported_boundaries_and_synthetic_hygiene() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw)

    CS.check_fixture_metadata(FIXTURE)
    assert FIXTURE["fixture_id"] == "uad.e03.wp07.schedule.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["contract_version"] == CS.CONTRACT_VERSION
    assert FIXTURE["work_item"] == "UAD-E03-WP07-T02"
    assert FIXTURE["issue"] == 305
    assert FIXTURE["parent"] == {"id": "UAD-E03-WP07", "issue": 101, "t01_issue": 304}
    assert FIXTURE["subtask"] == {"id": "UAD-E03-WP07-T02-ST01", "issue": 334}
    assert FIXTURE["collection"] == "user_data"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    keys, strings = _walk_keys_and_strings(FIXTURE)
    overlap = keys & FORBIDDEN_TELEMETRY_AND_SECRET_KEYS
    assert not overlap, f"forbidden keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower

    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["passive_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["fake_clock_injected"] is True
    assert pre["offset_fn_injected"] is True
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]
    assert pre["bounds"]["min_cadence_seconds"] == CS.MIN_CADENCE_SECONDS
    assert pre["bounds"]["max_cadence_seconds"] == CS.MAX_CADENCE_SECONDS
    assert tuple(pre["bounds"]["default_quiet_hours"]) == CS.DEFAULT_QUIET_HOURS
    assert pre["bounds"]["default_jitter_fraction"] == CS.DEFAULT_JITTER_FRACTION
    assert pre["bounds"]["default_retry"] == CS.DEFAULT_RETRY

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported) == set(UNSUPPORTED_KEYS)
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert entry["disposition"] in {"unsupported_platform", "refused"}, key
        assert str(entry["reason"]).strip(), key


# ------------------------------------------------------------------ inventory & replay


def test_negative_and_boundary_case_inventory_is_complete() -> None:
    case_ids = [case["case_id"] for case in ALL_CASES]
    assert len(case_ids) == len(set(case_ids)) == 21

    positive_ids = [c["case_id"] for c in ALL_CASES if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in ALL_CASES if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in ALL_CASES if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(NEGATIVE_AND_BOUNDARY_CASES) == 17


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_CASES],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    # Separate records: input_preconditions, expected, failure_state, observed_outcome
    assert isinstance(pre, dict), cid
    assert isinstance(expected, dict), cid
    assert isinstance(failure_state, dict), cid
    assert isinstance(recorded_observed, dict), cid
    assert expected is not recorded_observed, cid
    assert set(expected) != set(recorded_observed), cid

    # Synthetic-only, offline, never counted as a live pass
    assert pre["synthetic_only"] is True, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    pre_snapshot = copy.deepcopy(pre)
    replayed_observed = _replay_case(FIXTURE, case)
    assert pre == pre_snapshot, f"replay mutated input_preconditions for {cid}"

    assert replayed_observed == recorded_observed, cid
    for key, exp_val in expected.items():
        if key in replayed_observed:
            assert replayed_observed[key] == exp_val, (cid, key)
    assert replayed_observed["offline_verification"] is True, cid
    assert replayed_observed["live_pass"] is False, cid


@pytest.mark.parametrize(
    "case",
    [c for c in ALL_CASES if c["classification"] == "positive"],
    ids=[c["case_id"] for c in ALL_CASES if c["classification"] == "positive"],
)
def test_replay_positive_reference_cases_maintain_parity(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    assert case["input_preconditions"]["synthetic_only"] is True, cid
    assert case["failure_state"]["not_a_live_pass"] is True, cid
    assert case["observed_outcome"]["live_pass"] is False, cid

    replayed = _replay_case(FIXTURE, case)
    assert replayed == case["observed_outcome"], cid
    for key, exp_val in case["expected"].items():
        if key in replayed:
            assert replayed[key] == exp_val, (cid, key)


# ------------------------------------------------------------------ ST01 targeted checks


def test_dst_transitions_and_quiet_hours_refuse_execution() -> None:
    spring = _replay_case(FIXTURE, CASES_BY_ID["SCHED-T02-008-DST-SPRING-FORWARD-TRANSITION"])
    fall = _replay_case(FIXTURE, CASES_BY_ID["SCHED-T02-009-DST-FALL-BACK-TRANSITION"])
    same_day = _replay_case(FIXTURE, CASES_BY_ID["SCHED-T02-007-SAME-DAY-QUIET-WINDOW"])

    assert spring["decisions"][0] == {
        "action": "wait",
        "reason": "quiet_hours",
        "delay_seconds": 16200.0,
    }
    assert spring["decisions"][1]["action"] == "run"
    assert [d["action"] for d in fall["decisions"]] == ["wait", "run", "wait"]
    assert [d["action"] for d in same_day["decisions"]] == ["wait", "run"]


def test_time_jumps_forward_and_backward_never_produce_negative_delay() -> None:
    scheduler = _make_scheduler(FIXTURE)
    # Forward jump: last_run is 4 hours ago -> due immediately.
    fwd = _replay_case(FIXTURE, CASES_BY_ID["SCHED-T02-010-TIME-JUMP-FORWARD-DUE-IMMEDIATELY"])
    assert fwd["decision_action"] == "run"
    assert fwd["delay_seconds"] == 0.0
    assert fwd["jobs_started"] == 1

    # Backward jump: last_run is 1 hour in the future -> non-negative delay, 0 jobs started.
    bwd = _replay_case(FIXTURE, CASES_BY_ID["SCHED-T02-011-TIME-JUMP-BACKWARD-NON-NEGATIVE-DELAY"])
    assert bwd["decision_action"] == "wait"
    assert bwd["decision_reason"] == "cadence_not_due"
    assert bwd["delay_seconds"] == 7200.0
    assert bwd["delay_non_negative"] is True
    assert bwd["jobs_started"] == 0

    # Extreme backward clock jump (24h into the future) also never yields negative delay.
    scheduler._last_run["synthetic:boinc"] = _parse_utc("2026-06-16T12:00:00Z")
    dec = scheduler.next_run_decision("synthetic:boinc", _parse_utc("2026-06-15T12:00:00Z"))
    assert dec.action == "wait"
    assert dec.reason == "cadence_not_due"
    assert dec.delay_seconds == 90000.0
    assert dec.delay_seconds > 0.0


def test_disabled_collector_and_opt_out_precedence_never_start_jobs() -> None:
    disabled = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-012-DISABLED-COLLECTOR-SKIPPED-AND-REFUSED"]
    )
    opt_out = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-013-OPT-OUT-PRECEDENCE-BEATS-ALL"]
    )
    matrix = _replay_case(FIXTURE, CASES_BY_ID["SCHED-T02-014-STRICT-PRECEDENCE-CHAIN"])

    assert disabled["decision_action"] == "skip"
    assert disabled["decision_reason"] == "collector_disabled"
    assert disabled["run_status"] == "refused"
    assert disabled["jobs_started"] == 0

    assert opt_out["decision_action"] == "skip"
    assert opt_out["decision_reason"] == "opt_out_precedence"
    assert opt_out["run_status"] == "refused"
    assert opt_out["jobs_started"] == 0

    assert matrix["order"] == [
        "opt_out_precedence",
        "collector_disabled",
        "consent_revoked",
        "no_overlap_lock",
        "quiet_hours",
        "cadence_not_due",
        "ok",
    ]


def test_no_job_starts_after_consent_revoked_or_off() -> None:
    revoked_seq = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-015-NO-JOB-STARTS-AFTER-CONSENT-REVOKED"]
    )
    off_state = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-016-CONSENT-OFF-STATE-REFUSED"]
    )

    assert revoked_seq["before_revoke_run"] == ["completed", "collected"]
    assert revoked_seq["after_revoke_decision"] == ["skip", "consent_revoked"]
    assert revoked_seq["after_revoke_run"] == ["refused", "consent_revoked"]
    assert revoked_seq["jobs_started_total"] == 1
    assert revoked_seq["jobs_started_after_revocation"] == 0

    assert off_state["decision_action"] == "skip"
    assert off_state["decision_reason"] == "consent_revoked"
    assert off_state["run_status"] == "refused"
    assert off_state["jobs_started"] == 0

    # Verify direct run() refusal even with no prior _last_run and active opt-in cleared.
    scheduler = _make_scheduler(FIXTURE)
    for state in ("revoked", "off"):
        scheduler.configs["synthetic:boinc"] = CS.CollectorConfig(
            **{**scheduler.configs["synthetic:boinc"].__dict__, "consent_state": state}
        )
        started: list[str] = []
        status, detail = scheduler.run(
            "synthetic:boinc",
            _parse_utc("2026-06-15T12:00:00Z"),
            lambda: started.append("synthetic:boinc") or "collected",
        )
        assert (status, detail) == ("refused", "consent_revoked")
        assert started == []


def test_retry_backoff_exponential_cap_and_exhaustion_boundaries() -> None:
    exp = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-018-RETRY-BACKOFF-EXPONENTIAL-AND-BUDGET-EXHAUSTED"]
    )
    capped = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-019-RETRY-BACKOFF-CAPPED-AT-MAX"]
    )
    assert [d["delay_seconds"] for d in exp["decisions"]] == [5.0, 10.0, 20.0, 0.0]
    assert exp["decisions"][-1] == {
        "action": "skip",
        "reason": "retry_budget_exhausted",
        "delay_seconds": 0.0,
    }
    assert [d["delay_seconds"] for d in capped["decisions"]] == [
        20.0,
        40.0,
        60.0,
        60.0,
        60.0,
        0.0,
    ]
    assert capped["decisions"][-1]["reason"] == "retry_budget_exhausted"


def test_lock_cancel_exception_release_and_cadence_clamping_edges() -> None:
    lock_obs = _replay_case(
        FIXTURE, CASES_BY_ID["SCHED-T02-017-NO-OVERLAP-LOCK-BLOCKS-AND-CANCEL-RELEASES"]
    )
    assert lock_obs["while_locked_decision"] == ["skip", "no_overlap_lock"]
    assert lock_obs["while_locked_run"] == ["refused", "no_overlap_lock"]
    assert lock_obs["after_cancel_decision"] == ["run", "ok"]
    assert lock_obs["after_cancel_run"] == ["completed", "collected"]
    assert lock_obs["jobs_started"] == 1

    # Exception during run() must release lock and not update _last_run.
    scheduler = _make_scheduler(FIXTURE)
    now = _parse_utc("2026-06-15T12:00:00Z")

    def _boom() -> str:
        raise RuntimeError("synthetic failure")

    with pytest.raises(RuntimeError, match="synthetic failure"):
        scheduler.run("synthetic:boinc", now, _boom)
    assert scheduler._locks["synthetic:boinc"] is False
    assert "synthetic:boinc" not in scheduler._last_run

    # Cadence boundary clamping at exact min/max edges.
    assert CS.CollectorConfig(source_id="below-min", cadence_seconds=59).effective_cadence() == 60
    assert CS.CollectorConfig(source_id="exact-min", cadence_seconds=60).effective_cadence() == 60
    assert CS.CollectorConfig(source_id="exact-max", cadence_seconds=86400).effective_cadence() == 86400
    assert CS.CollectorConfig(source_id="above-max", cadence_seconds=86401).effective_cadence() == 86400


def test_negative_control_mutation_breaks_replay_parity() -> None:
    case = copy.deepcopy(CASES_BY_ID["SCHED-T02-015-NO-JOB-STARTS-AFTER-CONSENT-REVOKED"])
    replayed = _replay_case(FIXTURE, case)
    assert replayed == case["observed_outcome"]

    case["observed_outcome"]["live_pass"] = True
    assert replayed != case["observed_outcome"]

    case["observed_outcome"]["live_pass"] = False
    case["observed_outcome"]["jobs_started_after_revocation"] = 1
    assert replayed != case["observed_outcome"]
