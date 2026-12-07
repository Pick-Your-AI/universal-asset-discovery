"""Offline stdlib-only contract tests for UAD-E17-WP11-T01-ST01 (#1311).

Exercises every synthetic readiness probe scenario, two-instance graceful drain
and drain-deadline handoff scenario, retry/commit counter assertion, and
negative control in ``tests/fixtures/release/e17-wp11-st01/readiness-and-drain-cases.json``
against the parent T01 rollout harness
(``deploy/api/e17_wp11_stage_a_compatible_api_rollout.py``) and deliverable
manifest (``deploy/api/rollout.yaml``).
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

ROLLOUT_YAML_PATH = ROOT / "deploy" / "api" / "rollout.yaml"
T01_MODULE_PATH = ROOT / "deploy" / "api" / "e17_wp11_stage_a_compatible_api_rollout.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e17-wp11-st01" / "readiness-and-drain-cases.json"
)
DOC_PATH = ROOT / "docs" / "release" / "stage-a-compatible-api-rollout.md"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_t01_module() -> Any:
    """Load parent T01 module via spec_from_file_location, registering sys.modules first."""
    mod_name = "uad_e17_wp11_t01_rollout_st01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, T01_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rollout = _load_t01_module()

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
READINESS_CASES: list[dict[str, Any]] = FIXTURE["readiness_probe_cases"]
HANDOFF_SCENARIOS: list[dict[str, Any]] = FIXTURE["handoff_and_drain_scenarios"]
SCENARIO_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in HANDOFF_SCENARIOS
}


def _ready_schema_state() -> Any:
    return rollout.SchemaState(
        current_revision="0002",
        pending_migrations=(),
        applied_phase="expand",
        active_readers=(1, 2),
        ledger_checksum_valid=True,
        database_reachable=True,
    )


def _schema_state_from_dict(raw: dict[str, Any]) -> Any:
    return rollout.SchemaState(
        current_revision=raw.get("current_revision"),
        pending_migrations=tuple(raw.get("pending_migrations", ())),
        applied_phase=str(raw.get("applied_phase", "expand")),
        active_readers=tuple(raw.get("active_readers", (1, 2))),
        ledger_checksum_valid=bool(raw.get("ledger_checksum_valid", True)),
        database_reachable=bool(raw.get("database_reachable", True)),
    )


def _validated_manifest() -> dict[str, Any]:
    return rollout.validate_rollout_manifest(rollout.load_rollout_manifest(ROLLOUT_YAML_PATH))


def _extract_doc_matrix_case_ids(doc_text: str) -> list[str]:
    start_marker = "<!-- BEGIN e17-wp11-st01-readiness-drain-matrix -->"
    end_marker = "<!-- END e17-wp11-st01-readiness-drain-matrix -->"
    assert start_marker in doc_text and end_marker in doc_text
    section = doc_text.split(start_marker, 1)[1].split(end_marker, 1)[0]
    found: list[str] = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("| `st01_"):
            continue
        case_id = line.split("|")[1].strip().strip("`")
        found.append(case_id)
    return found


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo boundaries, and release-doc synchronization
# ---------------------------------------------------------------------------


def test_st01_fixture_metadata_repo_layout_and_doc_sync() -> None:
    assert ROLLOUT_YAML_PATH.is_file()
    assert T01_MODULE_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    for forbidden_init in (
        ROOT / "tests" / "contracts" / "__init__.py",
        ROOT / "docs" / "__init__.py",
        ROOT / "docs" / "release" / "__init__.py",
        ROOT / "deploy" / "api" / "__init__.py",
    ):
        assert not forbidden_init.exists(), f"unexpected __init__.py at {forbidden_init}"
    assert not (ROOT / "db").exists()

    assert FIXTURE["work_item"] == "UAD-E17-WP11-T01-ST01"
    assert FIXTURE["issue_number"] == 1311
    assert FIXTURE["parent_work_item"] == "UAD-E17-WP11-T01"
    assert FIXTURE["parent_issue_number"] == 1288
    assert FIXTURE["deliverables"] == ["deploy/api/rollout.yaml"]
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert pattern.search(raw_fixture) is None, f"unexpected {label} in fixture"
        assert pattern.search(doc_text) is None, f"unexpected {label} in doc"

    manifest = _validated_manifest()
    assert manifest["metadata"]["subtask_work_item"] == "UAD-E17-WP11-T01-ST01"
    assert manifest["probes"]["readiness"]["require_no_pending_migrations"] is True
    assert manifest["rolling_strategy"]["block_unready_candidate_traffic"] is True
    assert manifest["rolling_strategy"]["drain"]["on_deadline_exceeded"] == "return_retryable_status"
    assert manifest["rolling_strategy"]["drain"]["retryable_status"] == 503
    assert manifest["idempotency"]["yield_single_receipt_and_record"] is True

    fixture_ids = [c["case_id"] for c in READINESS_CASES] + [
        c["case_id"] for c in HANDOFF_SCENARIOS
    ]
    assert len(fixture_ids) == len(set(fixture_ids)), "duplicate case_id in fixture"
    doc_ids = _extract_doc_matrix_case_ids(doc_text)
    assert doc_ids == fixture_ids


# ---------------------------------------------------------------------------
# 2. Readiness probe matrix (pending migrations, window, draining)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    READINESS_CASES,
    ids=[case["case_id"] for case in READINESS_CASES],
)
def test_st01_readiness_probe_matrix(case: dict[str, Any]) -> None:
    manifest = _validated_manifest()
    state = _schema_state_from_dict(case["schema_state"])
    draining = bool(case["draining"])

    decision = rollout.evaluate_schema_readiness(state, manifest, draining=draining)
    assert decision.ready is case["expected_ready"]
    assert decision.status_code == case["expected_status_code"]
    assert decision.reason == case["expected_reason"]

    # Also probe /readyz over HTTP/1.1 via LocalAPIInstance when not draining.
    if not draining:
        store = rollout.ThreeCollectionRolloutStore()
        inst = rollout.LocalAPIInstance(
            instance_id=f"cand-{case['case_id']}",
            api_version="1.1.0",
            manifest=manifest,
            store=store,
            schema_state=state,
        )
        try:
            http_status, _, http_body = rollout.http_call_instance(inst, "GET", "/readyz")
            assert http_status == case["expected_status_code"]
            assert http_body["ready"] is case["expected_ready"]
            assert http_body["reason"] == case["expected_reason"]
        finally:
            inst.stop()
            store.close()


# ---------------------------------------------------------------------------
# 3. Two-instance readiness gate, graceful drain, deadline, and retries
# ---------------------------------------------------------------------------


def test_st01_unready_candidate_zero_traffic_and_graceful_drain() -> None:
    case = SCENARIO_BY_ID["st01_pos_unready_candidate_zero_traffic_and_graceful_drain"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    candidate_state = _schema_state_from_dict(case["candidate_initial_state"])

    inst_a = rollout.LocalAPIInstance(
        instance_id="api-old-a",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    inst_b = rollout.LocalAPIInstance(
        instance_id="api-candidate-b",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=candidate_state,
    )
    try:
        # Candidate listed first so router always probes unready Candidate B before Instance A.
        router = rollout.RollingHandoffRouter([inst_b, inst_a])

        probe_status, _, probe_body = rollout.http_call_instance(inst_b, "GET", "/readyz")
        assert probe_status == case["expected_unready_status"]
        assert probe_body["ready"] is False

        assert router.select_ready_instance() is inst_a
        assert inst_b.ingest_requests_received == case["expected_ingest_before_ready"]
        assert router.routed_by_instance["api-candidate-b"] == 0
        assert router.blocked_unready_probes["api-candidate-b"] == 1

        idem_key = case["idempotency_key"]
        batch = rollout.build_synthetic_batch(
            batch_id="00000000-0000-4000-8000-00000000b101",
            observation_id="00000000-0000-4000-8000-000000000411",
            source_record_id="synthetic-boinc-host-st01-011",
        )
        release_evt, entered_evt = inst_a.arm_hold(idem_key)
        held_result: dict[str, Any] = {}

        def _send_held() -> None:
            st, hdrs, body = router.submit_ingest(idempotency_key=idem_key, batch=batch)
            held_result.update({"status": st, "headers": hdrs, "body": body})

        t_held = threading.Thread(target=_send_held, daemon=True)
        t_held.start()
        assert entered_evt.wait(timeout=3.0)

        # Promote Candidate B onto expand window 0002.
        inst_b.set_schema_state(_ready_schema_state())
        ready_st, _, ready_body = rollout.http_call_instance(inst_b, "GET", "/readyz")
        assert ready_st == 200 and ready_body["ready"] is True

        # Release in-flight request before drain deadline.
        def _release_soon() -> None:
            time.sleep(0.03)
            release_evt.set()

        threading.Thread(target=_release_soon, daemon=True).start()
        drain_res = inst_a.begin_drain(deadline_ms=500)
        t_held.join(timeout=3.0)
        assert not t_held.is_alive()

        assert drain_res.completed is case["expected_drain_completed"]
        assert drain_res.reason == case["expected_drain_reason"]
        assert drain_res.remaining_in_flight == 0
        assert held_result["status"] == case["expected_held_status"]
        assert held_result["body"]["outcome"] == case["expected_held_outcome"]
        assert held_result["body"]["served_by"] == "api-old-a"

        # New request hitting draining Instance A fails closed with retryable 503.
        rej_st, rej_hdrs, rej_body = rollout.http_call_instance(
            inst_a,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-st01-during-drain-01"},
            json_body=rollout.build_synthetic_batch(
                batch_id="00000000-0000-4000-8000-00000000b102",
                observation_id="00000000-0000-4000-8000-000000000412",
                source_record_id="synthetic-boinc-host-st01-012",
            ),
        )
        assert rej_st == case["expected_draining_rejection_status"]
        assert rej_hdrs["retry-after"] == "2"
        assert rej_body["error"] == case["expected_draining_rejection_error"]
        assert rej_body["retryable"] is True

        # Retry held key through router (now hitting Candidate B) -> exact duplicate replay.
        retry_st, _, retry_body = router.submit_ingest(idempotency_key=idem_key, batch=batch)
        assert retry_st == case["expected_retry_status"]
        assert retry_body["outcome"] == case["expected_retry_outcome"]
        assert retry_body["served_by"] == "api-candidate-b"
        assert retry_body["committed_now"] is False
        assert retry_body["receipt_id"] == held_result["body"]["receipt_id"]
        assert retry_body["logical_record_id"] == held_result["body"]["logical_record_id"]

        counters = store.counters()
        assert counters["commit_count"] == case["expected_commit_count"]
        assert counters["receipt_count"] == case["expected_receipt_count"]
        assert counters["duplicate_replay_count"] == case["expected_duplicate_replay_count"]
        assert counters["aborted_in_flight_count"] == case["expected_aborted_in_flight_count"]
        assert inst_a.counters()["rejected_draining_count"] == 1
        assert inst_a.counters()["committed_requests_count"] == 1
        assert inst_b.counters()["duplicate_replays_count"] == 1
    finally:
        inst_a.stop()
        inst_b.stop()
        store.close()


def test_st01_pending_migration_on_0002_blocks_candidate_until_cleared() -> None:
    case = SCENARIO_BY_ID["st01_pos_pending_migration_on_0002_blocks_candidate_until_cleared"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    candidate = rollout.LocalAPIInstance(
        instance_id="api-candidate-pending-0002",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_schema_state_from_dict(case["candidate_initial_state"]),
    )
    active = rollout.LocalAPIInstance(
        instance_id="api-active-0002",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    try:
        router = rollout.RollingHandoffRouter([candidate, active])
        st_unready, _, body_unready = rollout.http_call_instance(candidate, "GET", "/readyz")
        assert st_unready == case["expected_unready_status"]
        assert body_unready["reason"] == case["expected_unready_reason"]

        st1, _, res1 = router.submit_ingest(
            idempotency_key=case["idempotency_key"],
            batch=rollout.build_synthetic_batch(
                batch_id="00000000-0000-4000-8000-00000000b103",
                observation_id="00000000-0000-4000-8000-000000000413",
                source_record_id="synthetic-boinc-host-st01-013",
            ),
        )
        assert st1 == 202
        assert res1["served_by"] == "api-active-0002"
        assert candidate.ingest_requests_received == case["expected_ingest_before_ready"]
        assert router.routed_by_instance["api-candidate-pending-0002"] == 0
        assert router.blocked_unready_probes["api-candidate-pending-0002"] == 1

        # Clear pending migrations on candidate -> /readyz becomes 200 and candidate serves traffic.
        candidate.set_schema_state(_ready_schema_state())
        st_ready, _, body_ready = rollout.http_call_instance(candidate, "GET", "/readyz")
        assert st_ready == case["expected_ready_status_after_clear"]
        assert body_ready["ready"] is True

        st2, _, res2 = router.submit_ingest(
            idempotency_key=f"{case['idempotency_key']}-promoted",
            batch=rollout.build_synthetic_batch(
                batch_id="00000000-0000-4000-8000-00000000b104",
                observation_id="00000000-0000-4000-8000-000000000414",
                source_record_id="synthetic-boinc-host-st01-014",
            ),
        )
        assert st2 == 202
        assert res2["served_by"] == "api-candidate-pending-0002"
        assert store.counters()["commit_count"] == case["expected_commit_count"]
        assert store.counters()["receipt_count"] == case["expected_receipt_count"]
    finally:
        candidate.stop()
        active.stop()
        store.close()


def test_st01_drain_deadline_exceeded_retryable_then_single_commit() -> None:
    case = SCENARIO_BY_ID["st01_pos_drain_deadline_exceeded_retryable_then_single_commit"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    inst_a = rollout.LocalAPIInstance(
        instance_id="api-old-a",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    inst_b = rollout.LocalAPIInstance(
        instance_id="api-candidate-b",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_schema_state_from_dict(case["candidate_initial_state"]),
    )
    try:
        router = rollout.RollingHandoffRouter([inst_b, inst_a])
        probe_st, _, probe_body = rollout.http_call_instance(inst_b, "GET", "/readyz")
        assert probe_st == case["expected_unready_status"]
        assert probe_body["reason"] == "pending_migrations"

        idem_key = case["idempotency_key"]
        batch = rollout.build_synthetic_batch(
            batch_id="00000000-0000-4000-8000-00000000b105",
            observation_id="00000000-0000-4000-8000-000000000415",
            source_record_id="synthetic-boinc-host-st01-015",
        )
        _, entered_evt = inst_a.arm_hold(idem_key)
        held_result: dict[str, Any] = {}

        def _send_held() -> None:
            st, hdrs, body = router.submit_ingest(idempotency_key=idem_key, batch=batch)
            held_result.update({"status": st, "headers": hdrs, "body": body})

        t_held = threading.Thread(target=_send_held, daemon=True)
        t_held.start()
        assert entered_evt.wait(timeout=3.0)
        assert inst_b.ingest_requests_received == case["expected_ingest_before_ready"]

        # Promote Candidate B, then expire drain deadline on Instance A without releasing hold.
        inst_b.set_schema_state(_ready_schema_state())
        drain_res = inst_a.begin_drain(deadline_ms=int(case["drain_deadline_ms"]))
        t_held.join(timeout=3.0)
        assert not t_held.is_alive()

        assert drain_res.completed is case["expected_drain_completed"]
        assert drain_res.reason == case["expected_drain_reason"]
        assert drain_res.remaining_in_flight == 0

        assert held_result["status"] == case["expected_held_status"]
        assert held_result["headers"]["retry-after"] == "1"
        assert held_result["body"]["error"] == case["expected_held_error"]
        assert held_result["body"]["retryable"] is case["expected_held_retryable"]
        assert held_result["body"]["committed"] is case["expected_held_committed"]
        assert store.counters()["commit_count"] == 0

        # First retry after abort commits once on Candidate B.
        retry_1_st, _, retry_1_body = router.submit_ingest(idempotency_key=idem_key, batch=batch)
        assert retry_1_st == case["expected_retry_status"]
        assert retry_1_body["outcome"] == case["expected_retry_outcome"]
        assert retry_1_body["served_by"] == "api-candidate-b"
        assert retry_1_body["committed_now"] is True

        # Second retry replays exact receipt without duplicate commit.
        retry_2_st, _, retry_2_body = router.submit_ingest(idempotency_key=idem_key, batch=batch)
        assert retry_2_st == case["expected_retry_status"]
        assert retry_2_body["outcome"] == case["expected_second_retry_outcome"]
        assert retry_2_body["committed_now"] is False
        assert retry_2_body["receipt_id"] == retry_1_body["receipt_id"]
        assert retry_2_body["logical_record_id"] == retry_1_body["logical_record_id"]

        counters = store.counters()
        assert counters["commit_count"] == case["expected_commit_count"]
        assert counters["receipt_count"] == case["expected_receipt_count"]
        assert counters["duplicate_replay_count"] == case["expected_duplicate_replay_count"]
        assert counters["aborted_in_flight_count"] == case["expected_aborted_in_flight_count"]
    finally:
        inst_a.stop()
        inst_b.stop()
        store.close()


def test_st01_mixed_outstanding_requests_partial_commit_and_deadline_abort() -> None:
    case = SCENARIO_BY_ID["st01_pos_mixed_outstanding_requests_partial_commit_and_deadline_abort"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    inst_a = rollout.LocalAPIInstance(
        instance_id="api-old-a",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    inst_b = rollout.LocalAPIInstance(
        instance_id="api-candidate-b",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    try:
        fast_key = case["fast_idempotency_key"]
        slow_key = case["slow_idempotency_key"]
        fast_batch = rollout.build_synthetic_batch(
            batch_id="00000000-0000-4000-8000-00000000b106",
            observation_id="00000000-0000-4000-8000-000000000416",
            source_record_id="synthetic-boinc-host-st01-016",
        )
        slow_batch = rollout.build_synthetic_batch(
            batch_id="00000000-0000-4000-8000-00000000b107",
            observation_id="00000000-0000-4000-8000-000000000417",
            source_record_id="synthetic-boinc-host-st01-017",
        )

        fast_rel, fast_ent = inst_a.arm_hold(fast_key)
        _, slow_ent = inst_a.arm_hold(slow_key)
        fast_out: dict[str, Any] = {}
        slow_out: dict[str, Any] = {}

        def _send(key: str, payload: dict[str, Any], out: dict[str, Any]) -> None:
            st, hdrs, body = rollout.http_call_instance(
                inst_a,
                "POST",
                "/v1/observations:batch",
                headers={"Idempotency-Key": key},
                json_body=payload,
            )
            out.update({"status": st, "headers": hdrs, "body": body})

        t_fast = threading.Thread(
            target=_send, args=(fast_key, fast_batch, fast_out), daemon=True
        )
        t_slow = threading.Thread(
            target=_send, args=(slow_key, slow_batch, slow_out), daemon=True
        )
        t_fast.start()
        t_slow.start()
        assert fast_ent.wait(timeout=3.0)
        assert slow_ent.wait(timeout=3.0)

        def _release_fast() -> None:
            time.sleep(0.02)
            fast_rel.set()

        threading.Thread(target=_release_fast, daemon=True).start()
        drain_res = inst_a.begin_drain(deadline_ms=int(case["drain_deadline_ms"]))
        t_fast.join(timeout=3.0)
        t_slow.join(timeout=3.0)
        assert not t_fast.is_alive() and not t_slow.is_alive()

        assert drain_res.completed is case["expected_drain_completed"]
        assert drain_res.reason == case["expected_drain_reason"]
        assert fast_out["status"] == case["expected_fast_held_status"]
        assert fast_out["body"]["outcome"] == "accepted"
        assert slow_out["status"] == case["expected_slow_held_status"]
        assert slow_out["body"]["error"] == case["expected_slow_held_error"]
        assert slow_out["body"]["retryable"] is True

        # Retry both against ready Candidate B: fast replays duplicate, slow commits once.
        _, _, fast_retry = rollout.http_call_instance(
            inst_b,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": fast_key},
            json_body=fast_batch,
        )
        _, _, slow_retry = rollout.http_call_instance(
            inst_b,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": slow_key},
            json_body=slow_batch,
        )
        assert fast_retry["outcome"] == case["expected_fast_retry_outcome"]
        assert fast_retry["receipt_id"] == fast_out["body"]["receipt_id"]
        assert slow_retry["outcome"] == case["expected_slow_retry_outcome"]
        assert slow_retry["committed_now"] is True

        counters = store.counters()
        assert counters["commit_count"] == case["expected_commit_count"]
        assert counters["receipt_count"] == case["expected_receipt_count"]
        assert counters["duplicate_replay_count"] == case["expected_duplicate_replay_count"]
        assert counters["aborted_in_flight_count"] == case["expected_aborted_in_flight_count"]
    finally:
        inst_a.stop()
        inst_b.stop()
        store.close()


# ---------------------------------------------------------------------------
# 4. Negative controls (unready direct, conflicts, guards, manifest policy)
# ---------------------------------------------------------------------------


def test_st01_neg_direct_ingest_to_unready_pending_candidate_fails_closed() -> None:
    case = SCENARIO_BY_ID["st01_neg_direct_ingest_to_unready_pending_candidate_fails_closed"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    candidate = rollout.LocalAPIInstance(
        instance_id="api-candidate-direct-unready",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_schema_state_from_dict(case["candidate_initial_state"]),
    )
    try:
        st, hdrs, body = rollout.http_call_instance(
            candidate,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": case["idempotency_key"]},
            json_body=rollout.build_synthetic_batch(
                batch_id="00000000-0000-4000-8000-00000000b108",
                observation_id="00000000-0000-4000-8000-000000000418",
                source_record_id="synthetic-boinc-host-st01-018",
            ),
        )
        assert st == case["expected_status"]
        assert hdrs["retry-after"] == case["expected_retry_after"]
        assert body["error"] == case["expected_error"]
        assert body["retryable"] is case["expected_retryable"]
        assert candidate.rejected_unready_count == 1
        assert store.counters()["commit_count"] == case["expected_commit_count"]
    finally:
        candidate.stop()
        store.close()


def test_st01_neg_idempotency_key_conflict_on_retry_after_drain() -> None:
    case = SCENARIO_BY_ID["st01_neg_idempotency_key_conflict_on_retry_after_drain"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    inst_a = rollout.LocalAPIInstance(
        instance_id="api-old-a",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    inst_b = rollout.LocalAPIInstance(
        instance_id="api-candidate-b",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    try:
        batch = rollout.build_synthetic_batch(
            batch_id="00000000-0000-4000-8000-00000000b109",
            observation_id="00000000-0000-4000-8000-000000000419",
            source_record_id="synthetic-boinc-host-st01-019",
        )
        st1, _, body1 = rollout.http_call_instance(
            inst_a,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": case["idempotency_key"]},
            json_body=batch,
        )
        assert st1 == case["expected_initial_status"]
        assert inst_a.begin_drain(deadline_ms=200).completed is True

        mutated = copy.deepcopy(batch)
        mutated["observations"][0]["raw_value"]["host_alias"] = "example-host-tampered"
        st2, _, body2 = rollout.http_call_instance(
            inst_b,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": case["idempotency_key"]},
            json_body=mutated,
        )
        assert st2 == case["expected_conflict_status"]
        assert body2["error"] == case["expected_conflict_error"]
        assert body2["retryable"] is False

        counters = store.counters()
        assert counters["commit_count"] == case["expected_commit_count"]
        assert counters["conflict_count"] == case["expected_conflict_count"]
        receipts = store.fetch_receipts()
        assert len(receipts) == 1
        assert receipts[0]["receipt_id"] == body1["receipt_id"]
    finally:
        inst_a.stop()
        inst_b.stop()
        store.close()


def test_st01_neg_missing_idempotency_key_and_passive_catalog_guards() -> None:
    missing_case = SCENARIO_BY_ID["st01_neg_missing_idempotency_key_rejected"]
    guard_case = SCENARIO_BY_ID["st01_neg_passive_discovery_and_catalog_isolation_guards"]
    manifest = _validated_manifest()
    store = rollout.ThreeCollectionRolloutStore()
    inst = rollout.LocalAPIInstance(
        instance_id="api-guards-st01",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_schema_state(),
    )
    try:
        st_m, _, body_m = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={},
            json_body=rollout.build_synthetic_batch(),
        )
        assert st_m == missing_case["expected_status"]
        assert body_m["error"] == missing_case["expected_error"]

        bad_wk = rollout.build_synthetic_batch()
        bad_wk["observations"][0]["raw_value"][guard_case["forbidden_workload_key"]] = True
        st_w, _, body_w = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-st01-wk-01"},
            json_body=bad_wk,
        )
        assert st_w == guard_case["expected_workload_status"]
        assert body_w["error"] == guard_case["expected_workload_error"]

        bad_cat = rollout.build_synthetic_batch()
        bad_cat["observations"][0]["catalog_id"] = "00000000-0000-4000-8000-000000000555"
        st_c, _, body_c = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-st01-cat-01"},
            json_body=bad_cat,
        )
        assert st_c == guard_case["expected_catalog_link_status"]
        assert body_c["error"] == guard_case["expected_catalog_link_error"]

        with pytest.raises(rollout.CatalogIsolationError):
            store.insert_catalog_record(
                "hardware_catalog",
                {
                    "product_id": "00000000-0000-4000-8000-000000000599",
                    "manufacturer": "Synthetic Hardware Co",
                    "model_name": "Example Node ST01",
                    "specs": {guard_case["forbidden_catalog_field"]: "SYNTHETIC-TEST-001"},
                },
            )
        assert store.counters()["commit_count"] == guard_case["expected_commit_count"]
    finally:
        inst.stop()
        store.close()


@pytest.mark.parametrize(
    "mutation",
    SCENARIO_BY_ID["st01_neg_manifest_policy_violations"]["mutations"],
    ids=[
        m["mutation_id"]
        for m in SCENARIO_BY_ID["st01_neg_manifest_policy_violations"]["mutations"]
    ],
)
def test_st01_neg_manifest_policy_violations(mutation: dict[str, Any]) -> None:
    manifest = copy.deepcopy(rollout.load_rollout_manifest(ROLLOUT_YAML_PATH))
    mut_id = mutation["mutation_id"]

    if mut_id == "disable_block_pending_migrations":
        manifest["schema_compatibility"]["supported_expand_window"]["block_pending_migrations"] = False
    elif mut_id == "disable_block_unready_candidate_traffic":
        manifest["rolling_strategy"]["block_unready_candidate_traffic"] = False
    elif mut_id == "disable_require_no_pending_migrations_probe":
        manifest["probes"]["readiness"]["require_no_pending_migrations"] = False
    elif mut_id == "zero_drain_deadline_ms":
        manifest["rolling_strategy"]["drain"]["drain_deadline_ms"] = 0
    elif mut_id == "non_retryable_deadline_action":
        manifest["rolling_strategy"]["drain"]["on_deadline_exceeded"] = "drop_requests"
    elif mut_id == "disable_abort_uncommitted_on_deadline":
        manifest["rolling_strategy"]["drain"]["abort_uncommitted_on_deadline"] = False
    elif mut_id == "disable_preserve_on_retry":
        manifest["idempotency"]["preserve_on_retry"] = False
    else:
        raise AssertionError(f"unexpected mutation_id: {mut_id}")

    with pytest.raises(rollout.RolloutConfigError) as excinfo:
        rollout.validate_rollout_manifest(manifest)
    assert excinfo.value.code == mutation["expected_error_code"]
