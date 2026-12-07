"""Offline contract tests for UAD-E12-WP12-T01-ST01 (#925).

Exercises every synthetic scenario (simulated DB crash, slow tenant, lost lease,
repeated delivery) and negative control at tests/fixtures/uad/e12/queue/durable/
against the parent T01 durable queue adapter at
services/ingest/queue/durable/durable_queue.py using Python 3.12+ stdlib only.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import textwrap
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "queue" / "durable"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
MODULE_PATH = ROOT / "services" / "ingest" / "queue" / "durable" / "durable_queue.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-12-queue-durable.md"


def _load_durable_queue() -> Any:
    module_name = "e12_wp12_st01_durable_queue"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dq = _load_durable_queue()

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTEXT: dict[str, Any] = CASES_DATA["context"]


class _Clock:
    def __init__(self, initial: float) -> None:
        self.t = float(initial)

    def __call__(self) -> float:
        return self.t


def _open_queue(tmp_path: Path, clock: _Clock, config: dict[str, Any]) -> Any:
    return dq.DurableQueue(
        str(tmp_path / "queue.sqlite"),
        clock,
        lease_seconds=config.get("lease_seconds", 30.0),
        max_attempts=config.get("max_attempts", 5),
        max_inflight_per_tenant=config.get("max_inflight_per_tenant", 1),
        backoff_base=config.get("backoff_base", 1.0),
        backoff_cap=config.get("backoff_cap", 300.0),
    )


def _run_crash_child(tmp_path: Path, base_clock: float, body: str) -> subprocess.CompletedProcess[str]:
    script = textwrap.dedent(f"""
        import importlib.util, os, sys
        spec = importlib.util.spec_from_file_location("child_durable_queue", {str(MODULE_PATH)!r})
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        q = mod.DurableQueue({str(tmp_path / "queue.sqlite")!r}, lambda: {base_clock!r})
    """) + textwrap.dedent(body)
    return subprocess.run(
        [sys.executable, "-B", "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
    )


def _synthetic_envelope(idx: int) -> str:
    return f"00000000-0000-4000-9000-{idx:012d}"


def _synthetic_sha(idx: int) -> str:
    return f"{idx:064x}"


# --- 1. Fixture inventory, synthetic labeling, and contract alignment -------


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload.get("synthetic") is True
        assert payload.get("work_item") == "UAD-E12-WP12-T01-ST01"
        assert payload.get("issue") == 925
        assert payload.get("parent_issue") == 904
        assert payload.get("contract_version") == "1.0.0"

    assert "synthetic" in CASES_DATA.get("note", "").lower()
    assert "synthetic" in CONTROLS_DATA.get("description", "").lower()

    categories = {c["category"] for c in CASES}
    assert {"simulated_db_crash", "slow_tenant", "lost_lease", "repeated_delivery"} <= categories
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)


def test_contract_and_architectural_constraints() -> None:
    contract = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for op in ("enqueue", "lease", "renew", "ack", "nack", "requeue_dead", "apply_once"):
        assert f"`{op}`" in contract, op
    assert "#853" in contract
    assert "user_data" in contract
    for table in CONTEXT["postgresql_user_data_tables"]:
        assert table in contract, table

    # Queue schema carries identifiers/digests only, never raw observation payloads.
    assert "raw_value" not in dq.SCHEMA
    assert "normalized_value" not in dq.SCHEMA
    assert "CHECK (kind = 'observation')" in dq.SCHEMA


# --- 2. Simulated DB crash cases --------------------------------------------


CRASH_CASES = [c for c in CASES if c["category"] == "simulated_db_crash"]


@pytest.mark.parametrize("case", CRASH_CASES, ids=[c["case_id"] for c in CRASH_CASES])
def test_simulated_db_crash_fixtures(case: dict[str, Any], tmp_path: Path) -> None:
    cfg = case["config"]
    inp = case["input"]
    exp = case["expected"]
    clock = _Clock(cfg["base_clock"])
    crash_point = inp["crash_point"]

    if crash_point == "before_outbox_insert":
        result = _run_crash_child(
            tmp_path,
            cfg["base_clock"],
            f"""
            real = q.db
            class DyingDB:
                def execute(self, sql, *args):
                    if sql.startswith("INSERT INTO outbox"):
                        os._exit({inp["exit_code"]})
                    return real.execute(sql, *args)
            q.db = DyingDB()
            q.enqueue(
                {inp["envelope_id"]!r},
                {inp["tenant_id"]!r},
                {inp["device_id"]!r},
                {inp["source_namespace"]!r},
                {inp["raw_sha256"]!r},
                kind={inp["kind"]!r},
            )
            """,
        )
        assert result.returncode == exp["child_exit_code"], result.stderr
        q = _open_queue(tmp_path, clock, cfg)
        try:
            assert q.counts() == exp["at_crash_counts"]
            msg_id = q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
                kind=inp["kind"],
            )
            assert msg_id == exp["retry_message_id"]
            assert q.counts() == exp["after_retry_counts"]
        finally:
            q.close()

    elif crash_point == "after_enqueue_commit":
        result = _run_crash_child(
            tmp_path,
            cfg["base_clock"],
            f"""
            q.enqueue(
                {inp["envelope_id"]!r},
                {inp["tenant_id"]!r},
                {inp["device_id"]!r},
                {inp["source_namespace"]!r},
                {inp["raw_sha256"]!r},
                kind={inp["kind"]!r},
            )
            os._exit({inp["exit_code"]})
            """,
        )
        assert result.returncode == exp["child_exit_code"], result.stderr
        q = _open_queue(tmp_path, clock, cfg)
        try:
            assert q.counts() == exp["at_crash_counts"]
            lease = q.lease(inp["recovery_worker_id"])
            assert lease is not None
            assert lease.attempts == exp["delivered_attempts"]
            assert q.ack(lease) is True
            assert q.counts() == exp["after_ack_counts"]
        finally:
            q.close()

    elif crash_point == "worker_after_lease":
        q_seed = _open_queue(tmp_path, clock, cfg)
        q_seed.enqueue(
            inp["envelope_id"],
            inp["tenant_id"],
            inp["device_id"],
            inp["source_namespace"],
            inp["raw_sha256"],
        )
        q_seed.close()

        result = _run_crash_child(
            tmp_path,
            cfg["base_clock"],
            f"""
            lease = q.lease({inp["crashing_worker_id"]!r})
            assert lease is not None
            os._exit({inp["exit_code"]})
            """,
        )
        assert result.returncode == exp["child_exit_code"], result.stderr

        q = _open_queue(tmp_path, clock, cfg)
        try:
            assert q.counts() == exp["at_crash_counts"]
            clock.t = cfg["base_clock"] + inp["before_expiry_offset"]
            assert (q.lease(inp["recovery_worker_id"]) is not None) is exp["before_expiry_lease_acquired"]
            clock.t = cfg["base_clock"] + inp["at_expiry_offset"]
            lease = q.lease(inp["recovery_worker_id"])
            assert (lease is not None) is exp["at_expiry_lease_acquired"]
            assert lease is not None and lease.attempts == exp["redelivery_attempts"]
            assert q.ack(lease) is True
            assert q.counts() == exp["after_ack_counts"]
        finally:
            q.close()
    else:
        raise AssertionError(f"Unsupported crash_point: {crash_point}")


# --- 3. Slow tenant and fairness cases --------------------------------------


SLOW_TENANT_CASES = [c for c in CASES if c["category"] == "slow_tenant"]


@pytest.mark.parametrize("case", SLOW_TENANT_CASES, ids=[c["case_id"] for c in SLOW_TENANT_CASES])
def test_slow_tenant_and_fairness_fixtures(case: dict[str, Any], tmp_path: Path) -> None:
    cfg = case["config"]
    inp = case["input"]
    exp = case["expected"]
    clock = _Clock(cfg["base_clock"])
    q = _open_queue(tmp_path, clock, cfg)
    try:
        cid = case["case_id"]
        if cid == "ST01-SLOW-TENANT-INFLIGHT-CAP":
            for item in inp["enqueues"]:
                q.enqueue(
                    item["envelope_id"],
                    item["tenant_id"],
                    CONTEXT["device_id"],
                    CONTEXT["source_namespace"],
                    item["raw_sha256"],
                )
            for expected_lease in exp["worker_leases"]:
                lease = q.lease(expected_lease["worker"])
                if expected_lease["tenant_id"] is None:
                    assert lease is None
                else:
                    assert lease is not None
                    assert lease.tenant_id == expected_lease["tenant_id"]
                    assert lease.envelope_id == expected_lease["envelope_id"]
            assert q.counts() == exp["counts"]

        elif cid == "ST01-FAILING-TENANT-NON-STARVATION":
            seq = 1
            for _ in range(inp["tenant_a_count"]):
                q.enqueue(
                    _synthetic_envelope(seq),
                    inp["failing_tenant"],
                    CONTEXT["device_id"],
                    CONTEXT["source_namespace"],
                    _synthetic_sha(seq),
                )
                seq += 1
            for _ in range(inp["tenant_b_count"]):
                q.enqueue(
                    _synthetic_envelope(seq),
                    inp["healthy_tenant"],
                    CONTEXT["device_id"],
                    CONTEXT["source_namespace"],
                    _synthetic_sha(seq),
                )
                seq += 1

            served: list[str] = []
            while (lease := q.lease("synthetic-worker-fairness")) is not None:
                served.append(lease.tenant_id)
                if lease.tenant_id == inp["failing_tenant"]:
                    assert q.nack(lease, inp["error_message"]) is True
                else:
                    assert q.ack(lease) is True

            healthy_positions = [i for i, t in enumerate(served) if t == inp["healthy_tenant"]]
            assert healthy_positions == exp["healthy_tenant_positions"]
            assert q.counts() == exp["final_counts"]

        elif cid == "ST01-LEAST-RECENTLY-SERVED-FAIRNESS":
            labels = {
                inp["tenant_order"][0]: "A",
                inp["tenant_order"][1]: "B",
                inp["tenant_order"][2]: "C",
            }
            seq = 100
            for tenant_id in inp["tenant_order"]:
                for _ in range(inp["messages_per_tenant"]):
                    q.enqueue(
                        _synthetic_envelope(seq),
                        tenant_id,
                        CONTEXT["device_id"],
                        CONTEXT["source_namespace"],
                        _synthetic_sha(seq),
                    )
                    seq += 1
            order: list[str] = []
            while (lease := q.lease("synthetic-worker-lrs")) is not None:
                order.append(labels[lease.tenant_id])
                assert q.ack(lease) is True
            assert order == exp["served_sequence"]
            assert q.counts() == exp["final_counts"]
        else:
            raise AssertionError(f"Unsupported slow_tenant case: {cid}")
    finally:
        q.close()


# --- 4. Lost lease cases ----------------------------------------------------


LOST_LEASE_CASES = [c for c in CASES if c["category"] == "lost_lease"]


@pytest.mark.parametrize("case", LOST_LEASE_CASES, ids=[c["case_id"] for c in LOST_LEASE_CASES])
def test_lost_lease_fixtures(case: dict[str, Any], tmp_path: Path) -> None:
    cfg = case["config"]
    inp = case["input"]
    exp = case["expected"]
    clock = _Clock(cfg["base_clock"])
    q = _open_queue(tmp_path, clock, cfg)
    try:
        cid = case["case_id"]
        if cid == "ST01-LOST-LEASE-AND-REPEATED-DELIVERY-APPLY-ONCE":
            q.db.execute("CREATE TABLE projection (envelope_id TEXT, device_id TEXT)")
            q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )

            def make_effect(lease: Any):
                return lambda db: db.execute(
                    "INSERT INTO projection VALUES (?, ?)",
                    (lease.envelope_id, lease.device_id),
                )

            slow = q.lease(inp["slow_worker"])
            assert slow is not None and slow.attempts == exp["slow_attempts"]
            clock.t += inp["stall_seconds"]
            fast = q.lease(inp["fast_worker"])
            assert fast is not None and fast.attempts == exp["fast_attempts"]
            assert (fast.token != slow.token) is exp["token_changed"]

            assert q.apply_once(inp["consumer"], fast, make_effect(fast)) is exp["fast_apply_once"]
            assert q.ack(fast) is exp["fast_ack"]

            with pytest.raises(dq.LeaseLost):
                q.renew(slow)
            assert q.ack(slow) is exp["stale_ack"]
            assert q.nack(slow, "late synthetic nack") is exp["stale_nack"]
            assert q.apply_once(inp["consumer"], slow, make_effect(slow)) is exp["stale_apply_once"]
            assert q.db.execute("SELECT count(*) FROM projection").fetchone()[0] == exp["projection_count"]
            assert q.counts() == exp["final_counts"]

        elif cid == "ST01-LEASE-RENEWAL-EXTENDS-OWNERSHIP":
            q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
            lease = q.lease("synthetic-worker-1")
            assert lease is not None
            clock.t += inp["renew_after_seconds"]
            renewed = q.renew(lease)
            assert renewed.expires_at == exp["renewed_expires_at"]
            clock.t += inp["check_other_worker_after_seconds"]
            assert (q.lease("synthetic-worker-2") is not None) is exp["other_worker_lease_acquired"]
            assert q.ack(renewed) is exp["ack_result"]
            assert q.counts() == exp["final_counts"]

        elif cid == "ST01-POISON-REPEATED-LEASE-EXPIRY-DEAD-LETTER":
            q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
            for _ in range(exp["deliveries_before_dead"]):
                lease = q.lease(inp["worker_id"])
                assert lease is not None
                clock.t += cfg["lease_seconds"]
            assert q.lease(inp["worker_id"]) is None
            last_err = q.db.execute("SELECT last_error FROM dead_letters").fetchone()[0]
            assert last_err == exp["dead_letter_error"]
            assert q.counts() == exp["final_counts"]
        else:
            raise AssertionError(f"Unsupported lost_lease case: {cid}")
    finally:
        q.close()


# --- 5. Repeated delivery, idempotency, backoff, and dead-letter cases ------


REPEATED_CASES = [c for c in CASES if c["category"] == "repeated_delivery"]


@pytest.mark.parametrize("case", REPEATED_CASES, ids=[c["case_id"] for c in REPEATED_CASES])
def test_repeated_delivery_fixtures(case: dict[str, Any], tmp_path: Path) -> None:
    cfg = case["config"]
    inp = case["input"]
    exp = case["expected"]
    clock = _Clock(cfg["base_clock"])
    q = _open_queue(tmp_path, clock, cfg)
    try:
        cid = case["case_id"]
        if cid == "ST01-REPEATED-ENQUEUE-IDEMPOTENT":
            ids = [
                q.enqueue(
                    inp["envelope_id"],
                    inp["tenant_id"],
                    inp["device_id"],
                    inp["source_namespace"],
                    inp["raw_sha256"],
                )
                for _ in range(inp["repeat_count"])
            ]
            assert (len(set(ids)) == 1) is exp["all_message_ids_equal"]
            assert q.counts() == exp["counts"]

        elif cid == "ST01-FAILED-APPLY-ONCE-ROLLS-BACK-MARKER":
            q.db.execute("CREATE TABLE projection (envelope_id TEXT)")
            q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
            lease = q.lease("synthetic-worker-1")
            assert lease is not None

            def failing_effect(db: sqlite3.Connection) -> None:
                db.execute("INSERT INTO projection VALUES (?)", (lease.envelope_id,))
                raise RuntimeError(inp["effect_error"])

            with pytest.raises(RuntimeError, match=inp["effect_error"]):
                q.apply_once(inp["consumer"], lease, failing_effect)
            assert q.db.execute("SELECT count(*) FROM projection").fetchone()[0] == 0

            def good_effect(db: sqlite3.Connection) -> None:
                db.execute("INSERT INTO projection VALUES (?)", (lease.envelope_id,))

            assert q.apply_once(inp["consumer"], lease, good_effect) is exp["second_apply_returns"]
            assert q.apply_once(inp["consumer"], lease, good_effect) is exp["third_apply_returns"]
            assert q.db.execute("SELECT count(*) FROM projection").fetchone()[0] == exp["projection_count"]

        elif cid == "ST01-BACKOFF-DEAD-LETTER-AND-REQUEUE-LINEAGE":
            msg_id = q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
            for attempt, delay in enumerate(inp["expected_backoff_delays"], 1):
                lease = q.lease("synthetic-worker-1")
                assert lease is not None and lease.attempts == attempt
                assert q.nack(lease, f"synthetic failure {attempt}") is True
                failed_at = clock.t
                clock.t = failed_at + delay - 0.01
                assert q.lease("synthetic-worker-1") is None
                clock.t = failed_at + delay

            final_lease = q.lease("synthetic-worker-1")
            assert final_lease is not None and final_lease.attempts == cfg["max_attempts"]
            assert q.nack(final_lease, exp["dead_letter"]["last_error"]) is True

            row = q.db.execute(
                "SELECT envelope_id, tenant_id, device_id, source_namespace, attempts, last_error "
                "FROM dead_letters"
            ).fetchone()
            assert row == (
                exp["dead_letter"]["envelope_id"],
                exp["dead_letter"]["tenant_id"],
                exp["dead_letter"]["device_id"],
                exp["dead_letter"]["source_namespace"],
                exp["dead_letter"]["attempts"],
                exp["dead_letter"]["last_error"],
            )
            assert q.counts() == exp["dead_counts"]

            q.requeue_dead(msg_id)
            requeued = q.lease("synthetic-worker-1")
            assert requeued is not None
            assert requeued.message_id == msg_id
            assert requeued.attempts == exp["requeued_attempts"]
        else:
            raise AssertionError(f"Unsupported repeated_delivery case: {cid}")
    finally:
        q.close()


# --- 6. Negative controls (fail closed) -------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls_fail_closed(control: dict[str, Any], tmp_path: Path) -> None:
    clock = _Clock(5000.0)
    inp = control["input"]
    exp = control["expected"]
    op = control["operation"]
    q = _open_queue(
        tmp_path,
        clock,
        {"lease_seconds": inp.get("lease_seconds", 30.0)},
    )
    try:
        if op == "enqueue":
            with pytest.raises(dq.Rejected, match=exp["message_match"]):
                q.enqueue(
                    inp["envelope_id"],
                    inp["tenant_id"],
                    inp["device_id"],
                    inp["source_namespace"],
                    inp["raw_sha256"],
                    kind=inp["kind"],
                )
            assert q.counts() == exp["counts"]

        elif op == "enqueue_conflict":
            first = inp["first"]
            second = inp["second"]
            q.enqueue(
                first["envelope_id"],
                first["tenant_id"],
                first["device_id"],
                first["source_namespace"],
                first["raw_sha256"],
            )
            with pytest.raises(dq.Rejected, match=exp["message_match"]):
                q.enqueue(
                    second["envelope_id"],
                    second["tenant_id"],
                    second["device_id"],
                    second["source_namespace"],
                    second["raw_sha256"],
                )
            assert q.counts() == exp["counts"]

        elif op == "schema_check_update":
            q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
            with pytest.raises(sqlite3.IntegrityError, match=exp["message_match"]):
                q.db.execute("UPDATE outbox SET kind = ?", (inp["tampered_kind"],))

        elif op == "tamper_and_lease":
            t = inp["tampered"]
            v = inp["valid_follower"]
            tampered_id = q.enqueue(
                t["envelope_id"],
                t["tenant_id"],
                t["device_id"],
                t["source_namespace"],
                t["raw_sha256"],
            )
            q.enqueue(
                v["envelope_id"],
                v["tenant_id"],
                v["device_id"],
                v["source_namespace"],
                v["raw_sha256"],
            )
            q.db.execute("PRAGMA ignore_check_constraints = ON")
            q.db.execute(
                "UPDATE outbox SET kind = ? WHERE message_id = ?",
                (t["tampered_kind"], tampered_id),
            )
            q.db.execute("PRAGMA ignore_check_constraints = OFF")

            lease = q.lease("synthetic-worker-tamper")
            assert lease is not None
            assert lease.envelope_id == exp["delivered_envelope_id"]
            reason = q.db.execute(
                "SELECT last_error FROM dead_letters WHERE message_id = ?",
                (tampered_id,),
            ).fetchone()[0]
            assert reason.startswith(exp["dead_letter_prefix"])
            with pytest.raises(dq.Rejected):
                q.requeue_dead(tampered_id)

        elif op == "expired_lease_ops":
            q.enqueue(
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
            lease = q.lease("synthetic-worker-expired")
            assert lease is not None
            clock.t += inp["advance_seconds"]
            with pytest.raises(dq.LeaseLost):
                q.renew(lease)
            assert q.ack(lease) is exp["ack_result"]
            assert q.nack(lease, "synthetic stale nack") is exp["nack_result"]
            assert q.counts() == exp["counts"]

        elif op == "requeue_unknown":
            with pytest.raises(KeyError):
                q.requeue_dead(inp["message_id"])

        else:
            raise AssertionError(f"Unsupported negative control operation: {op}")
    finally:
        q.close()
