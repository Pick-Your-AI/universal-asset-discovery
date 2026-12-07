"""Offline contract tests for UAD-E03-WP07-T02 (#305) and UAD-E03-WP07-T02-ST01 (#334).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/schedule.json` against the collector scheduling
contract (`packages/uad_collector_scheduling/collector_scheduling.py`,
`docs/planning/e03/schedule.md`, and `docs/architecture/three-collections.md`):
- Exercises positive, negative, and boundary acceptance cases for DST
  transitions (spring-forward and fall-back via injected `offset_fn`),
  forward and backward time jumps (never negative delay), disabled collectors,
  opt-out precedence, full strict precedence chain, no-overlap locks and
  cancellation, bounded jitter, and bounded exponential retry backoff
- Verifies that NO job starts after consent is revoked (checked both at
  scheduling time and re-checked inside `run()`)
- Verifies PostgreSQL three-collection separation (`user_data`,
  `hardware_catalog`, `software_catalog`), source payload lineage, explicit
  unverified fields, and separate compute opt-in gating
- Enforces ST01 separated `input_preconditions`, `expected`, `failure_state`,
  and `observed_outcome` with `live_pass=False`, `not_a_live_pass=True`,
  unsupported platform/permission documentation, and zero credentials or real
  device telemetry.

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
import random
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "schedule.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "collector-scheduling.json"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "schedule.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_collector_scheduling" / "collector_scheduling.py"
)
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_collector_scheduling" / "tests" / "test_collector_scheduling.py"
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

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

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the parent T01 collector_scheduling module with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp07_t01_collector_scheduling"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cs = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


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
        entry["source_id"]: cs.CollectorConfig(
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
    return cs.CollectorScheduler(
        configs=configs,
        offset_fn=offset_fn or (lambda _now: 0),
        jitter_fn=jitter_fn or (lambda _low, _high: 0.0),
    )


def _case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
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


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = json.loads(raw)
    cs.check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "uad.e03.wp07.schedule.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == cs.CONTRACT_VERSION
    assert fixture["work_item"] == "UAD-E03-WP07-T02"
    assert fixture["issue"] == 305
    assert fixture["parent"] == {"id": "UAD-E03-WP07", "issue": 101, "t01_issue": 304}
    assert fixture["subtask"] == {"id": "UAD-E03-WP07-T02-ST01", "issue": 334}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_TELEMETRY_AND_SECRET_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower

    pre = fixture["preconditions"]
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
    assert pre["bounds"]["min_cadence_seconds"] == cs.MIN_CADENCE_SECONDS
    assert pre["bounds"]["max_cadence_seconds"] == cs.MAX_CADENCE_SECONDS
    assert tuple(pre["bounds"]["default_quiet_hours"]) == cs.DEFAULT_QUIET_HOURS
    assert pre["bounds"]["default_jitter_fraction"] == cs.DEFAULT_JITTER_FRACTION
    assert pre["bounds"]["default_retry"] == cs.DEFAULT_RETRY


def test_architectural_boundaries_and_unsupported_states() -> None:
    fixture = _load_fixture()
    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert len(unsupported) == 4
    for entry in unsupported.values():
        assert entry["not_a_live_pass"] is True
        assert entry["disposition"] in {"unsupported_platform", "refused"}
        assert str(entry["reason"]).strip()


# ------------------------------------------------------------------ ST01 structure & full replay


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 21
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"

    classifications = {case["classification"] for case in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for required_key in (
            "case_id",
            "classification",
            "operation",
            "input_preconditions",
            "expected",
            "failure_state",
            "observed_outcome",
        ):
            assert required_key in case, (case["case_id"], required_key)
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False


def test_replay_all_next_and_run_cases_against_scheduler() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        if case["operation"] != "next_and_run":
            continue
        pre = case["input_preconditions"]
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
        for target in (case["expected"], case["observed_outcome"]):
            assert decision.action == target["decision_action"], case["case_id"]
            assert decision.reason == target["decision_reason"], case["case_id"]
            assert decision.delay_seconds == target["delay_seconds"], case["case_id"]
            if target.get("delay_non_negative"):
                assert decision.delay_seconds >= 0.0, case["case_id"]
            assert run_status == target["run_status"], case["case_id"]
            assert run_detail == target["run_detail"], case["case_id"]
            assert len(started) == target["jobs_started"], case["case_id"]


# ------------------------------------------------------------------ DST & quiet hours


def test_dst_spring_forward_and_fall_back_transitions() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)

    for case_id in (
        "SCHED-T02-007-SAME-DAY-QUIET-WINDOW",
        "SCHED-T02-008-DST-SPRING-FORWARD-TRANSITION",
        "SCHED-T02-009-DST-FALL-BACK-TRANSITION",
    ):
        case = cases[case_id]
        pre = case["input_preconditions"]
        source_id = pre["source_id"]
        steps = pre["steps"]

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
            observed = []
            for step in steps:
                step_now = _parse_utc(step["now"])
                assert offset_fn(step_now) == int(step["offset_seconds"]), (case_id, step)
                dec = scheduler.next_run_decision(source_id, step_now)
                observed.append(
                    {"action": dec.action, "reason": dec.reason, "delay_seconds": dec.delay_seconds}
                )
        else:
            observed = []
            for step in steps:
                off = int(step["offset_seconds"])
                scheduler = _make_scheduler(fixture, offset_fn=lambda _n, o=off: o)
                dec = scheduler.next_run_decision(source_id, _parse_utc(step["now"]))
                observed.append(
                    {"action": dec.action, "reason": dec.reason, "delay_seconds": dec.delay_seconds}
                )

        assert observed == case["expected"]["decisions"], case_id
        assert observed == case["observed_outcome"]["decisions"], case_id


def test_quiet_hours_and_cadence_boundaries() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)

    bounds_case = cases["SCHED-T02-004-CADENCE-CLAMPING-BOUNDS"]
    scheduler = _make_scheduler(fixture)
    observed_cadences = {
        src: scheduler.configs[src].effective_cadence()
        for src in bounds_case["input_preconditions"]["sources"]
    }
    assert observed_cadences == bounds_case["expected"]["effective_cadences"]
    assert observed_cadences == bounds_case["observed_outcome"]["effective_cadences"]
    assert cs.CollectorConfig(source_id="min-edge", cadence_seconds=60).effective_cadence() == 60
    assert (
        cs.CollectorConfig(source_id="max-edge", cadence_seconds=86400).effective_cadence()
        == 86400
    )


# ------------------------------------------------------------------ time jumps, precedence, consent


def test_time_jump_forward_and_backward_invariants() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)

    fwd = cases["SCHED-T02-010-TIME-JUMP-FORWARD-DUE-IMMEDIATELY"]
    bwd = cases["SCHED-T02-011-TIME-JUMP-BACKWARD-NON-NEGATIVE-DELAY"]

    scheduler = _make_scheduler(fixture)
    scheduler._last_run["synthetic:boinc"] = _parse_utc(fwd["input_preconditions"]["last_run"])
    fwd_dec = scheduler.next_run_decision("synthetic:boinc", _parse_utc(fwd["input_preconditions"]["now"]))
    assert (fwd_dec.action, fwd_dec.reason, fwd_dec.delay_seconds) == ("run", "ok", 0.0)

    scheduler._last_run["synthetic:boinc"] = _parse_utc(bwd["input_preconditions"]["last_run"])
    bwd_dec = scheduler.next_run_decision("synthetic:boinc", _parse_utc(bwd["input_preconditions"]["now"]))
    assert (bwd_dec.action, bwd_dec.reason) == ("wait", "cadence_not_due")
    assert bwd_dec.delay_seconds == 7200.0
    assert bwd_dec.delay_seconds >= 0.0


def test_strict_precedence_chain_beats_lower_gates() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)
    case = cases["SCHED-T02-014-STRICT-PRECEDENCE-CHAIN"]
    pre = case["input_preconditions"]
    now = _parse_utc(pre["now"])  # 23:30 UTC (inside quiet hours 22:00-06:00)
    last_run = _parse_utc(pre["last_run"])  # 10 min ago (cadence not due for 3600s)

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
        "step1_opt_out": cs.CollectorConfig(**base),
        "step2_disabled": cs.CollectorConfig(**{**base, "opt_out": False}),
        "step3_revoked": cs.CollectorConfig(**{**base, "opt_out": False, "enabled": True}),
        "step4_locked": cs.CollectorConfig(
            **{**base, "opt_out": False, "enabled": True, "consent_state": "active"}
        ),
        "step5_quiet": cs.CollectorConfig(
            **{**base, "opt_out": False, "enabled": True, "consent_state": "active"}
        ),
        "step6_cadence": cs.CollectorConfig(
            **{
                **base,
                "opt_out": False,
                "enabled": True,
                "consent_state": "active",
                "quiet_hours": ("01:00", "02:00"),
            }
        ),
        "step7_ok": cs.CollectorConfig(
            **{
                **base,
                "opt_out": False,
                "enabled": True,
                "consent_state": "active",
                "quiet_hours": ("01:00", "02:00"),
            }
        ),
    }
    scheduler = cs.CollectorScheduler(
        configs=configs,
        offset_fn=lambda _n: 0,
        jitter_fn=lambda _l, _h: 0.0,
    )
    scheduler._locks["step4_locked"] = True
    for src in ("step1_opt_out", "step2_disabled", "step3_revoked", "step4_locked", "step5_quiet", "step6_cadence"):
        scheduler._last_run[src] = last_run

    observed_order = [
        scheduler.next_run_decision(src, now).reason
        for src in (
            "step1_opt_out",
            "step2_disabled",
            "step3_revoked",
            "step4_locked",
            "step5_quiet",
            "step6_cadence",
            "step7_ok",
        )
    ]
    assert observed_order == case["expected"]["order"]
    assert observed_order == case["observed_outcome"]["order"]


def test_no_job_starts_after_consent_is_revoked_even_between_schedule_and_run() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)
    case = cases["SCHED-T02-015-NO-JOB-STARTS-AFTER-CONSENT-REVOKED"]
    pre = case["input_preconditions"]
    source_id = pre["source_id"]

    scheduler = _make_scheduler(fixture)
    started: list[str] = []

    def _run_fn() -> str:
        started.append(source_id)
        return "collected"

    # Initial run succeeds while consent is active.
    before_res = scheduler.run(source_id, _parse_utc(pre["initial_run_now"]), _run_fn)
    assert list(before_res) == case["expected"]["before_revoke_run"]
    assert len(started) == 1

    # Simulate scheduling decision at due time while active, followed by consent
    # revocation before run() executes: run() MUST re-check and refuse.
    later = _parse_utc(pre["revoked_at_now"])
    pre_revoke_decision = scheduler.next_run_decision(source_id, later)
    assert pre_revoke_decision.action == "run"

    scheduler.configs[source_id] = cs.CollectorConfig(
        **{**scheduler.configs[source_id].__dict__, "consent_state": "revoked"}
    )
    after_run = scheduler.run(source_id, later, _run_fn)
    after_decision = scheduler.next_run_decision(source_id, later)

    assert [after_decision.action, after_decision.reason] == case["expected"]["after_revoke_decision"]
    assert list(after_run) == case["expected"]["after_revoke_run"]
    assert len(started) == case["expected"]["jobs_started_total"] == 1
    assert len(started) - 1 == case["expected"]["jobs_started_after_revocation"] == 0


# ------------------------------------------------------------------ locks, retry, jitter


def test_no_overlap_lock_cancel_and_exception_releases_lock() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)
    case = cases["SCHED-T02-017-NO-OVERLAP-LOCK-BLOCKS-AND-CANCEL-RELEASES"]
    pre = case["input_preconditions"]
    source_id = pre["source_id"]
    now = _parse_utc(pre["now"])

    scheduler = _make_scheduler(fixture)
    scheduler._locks[source_id] = True
    started: list[str] = []

    def _run_fn() -> str:
        started.append(source_id)
        return "collected"

    locked_dec = scheduler.next_run_decision(source_id, now)
    locked_run = scheduler.run(source_id, now, _run_fn)
    assert [locked_dec.action, locked_dec.reason] == case["expected"]["while_locked_decision"]
    assert list(locked_run) == case["expected"]["while_locked_run"]
    assert started == []

    scheduler.cancel(source_id)
    assert scheduler._locks[source_id] is False
    unlocked_dec = scheduler.next_run_decision(source_id, now)
    unlocked_run = scheduler.run(source_id, now, _run_fn)
    assert [unlocked_dec.action, unlocked_dec.reason] == case["expected"]["after_cancel_decision"]
    assert list(unlocked_run) == case["expected"]["after_cancel_run"]
    assert len(started) == case["expected"]["jobs_started"] == 1

    # Failure inside run_fn releases lock in finally and does not advance _last_run.
    scheduler2 = _make_scheduler(fixture)

    def _boom() -> str:
        raise RuntimeError("synthetic failure")

    try:
        scheduler2.run(source_id, now, _boom)
        raise AssertionError("expected RuntimeError")
    except RuntimeError:
        pass
    assert scheduler2._locks[source_id] is False
    assert source_id not in scheduler2._last_run


def test_retry_backoff_exponential_cap_and_budget_exhaustion() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)

    for case_id in (
        "SCHED-T02-018-RETRY-BACKOFF-EXPONENTIAL-AND-BUDGET-EXHAUSTED",
        "SCHED-T02-019-RETRY-BACKOFF-CAPPED-AT-MAX",
    ):
        case = cases[case_id]
        pre = case["input_preconditions"]
        source_id = pre["source_id"]
        scheduler = _make_scheduler(fixture)
        observed = []
        for attempt in pre["attempts"]:
            dec = scheduler.retry_decision(source_id, attempt)
            observed.append(
                {"action": dec.action, "reason": dec.reason, "delay_seconds": dec.delay_seconds}
            )
        assert observed == case["expected"]["decisions"], case_id
        assert observed == case["observed_outcome"]["decisions"], case_id


def test_seeded_jitter_stays_within_bounded_fraction() -> None:
    fixture = _load_fixture()
    case = _case_map(fixture)["SCHED-T02-020-BOUNDED-JITTER-WITH-SEEDED-RNG"]
    pre = case["input_preconditions"]
    rng = random.Random(pre["prng_seed"])
    scheduler = _make_scheduler(fixture, jitter_fn=rng.uniform)
    now = _parse_utc(pre["now"])

    delays = []
    for _ in range(pre["sample_count"]):
        dec = scheduler.next_run_decision(pre["source_id"], now)
        assert dec.action == case["expected"]["action"]
        assert dec.reason == case["expected"]["reason"]
        assert case["expected"]["min_delay_seconds"] <= dec.delay_seconds <= case["expected"]["max_delay_seconds"]
        delays.append(dec.delay_seconds)
    assert len(set(delays)) > case["expected"]["distinct_samples_gt"]


def test_unsupported_platform_and_denied_permission_case() -> None:
    fixture = _load_fixture()
    case = _case_map(fixture)["SCHED-T02-021-UNSUPPORTED-PLATFORM-AND-DENIED-PERMISSION"]
    pre = case["input_preconditions"]

    platform_supported = pre["candidate_platform"] in pre["supported_platforms"]
    permission_allowed = pre["permission_state"] == "ok"
    compute_allowed = bool(pre["compute_opt_in_granted"])

    assert platform_supported is case["expected"]["platform_supported"] is False
    assert permission_allowed is case["expected"]["permission_allowed"] is False
    assert compute_allowed is case["expected"]["compute_allowed"] is False
    assert case["failure_state"]["refused"] is True
    assert case["failure_state"]["jobs_started"] == 0
    assert case["failure_state"]["not_a_live_pass"] is True


def test_doc_and_t01_fixture_alignment() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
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
        assert phrase in doc, phrase

    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    cs.check_fixture_metadata(t01_fixture)
    assert len(t01_fixture["cases"]) == 10
