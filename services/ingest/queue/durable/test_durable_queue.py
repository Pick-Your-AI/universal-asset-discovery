"""Tests for the durable queue adapter. Synthetic identifiers only.

Required by #904: simulated DB crash, slow tenant, lost lease and repeated
delivery. Crash tests run a child Python process that dies with os._exit at a
chosen point, then reopen the SQLite file in this process.
"""
import hashlib
import importlib.util
from pathlib import Path
import sqlite3
import subprocess
import sys
import textwrap

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "durable_queue.py"
_spec = importlib.util.spec_from_file_location("durable_queue", MODULE)
dq = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dq)

ROOT = HERE.parents[3]
TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
DEVICE = "15941709-aeca-49bd-bad5-7bda6f21a620"  # synthetic device in tests/fixtures


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def envelope(n):
    return f"00000000-0000-4000-9000-{n:012d}"


def sha(n):
    return hashlib.sha256(f"synthetic-{n}".encode()).hexdigest()


def queue(tmp_path, clock=None, **kwargs):
    return dq.DurableQueue(str(tmp_path / "queue.sqlite"), clock or Clock(), **kwargs)


def put(q, n, tenant=TENANT_A):
    return q.enqueue(envelope(n), tenant, DEVICE, "boinc", sha(n))


def run_child(tmp_path, body):
    """Run a child that dies with os._exit(9) inside body. Returns the exit code."""
    script = textwrap.dedent(f"""
        import importlib.util, os, sys
        spec = importlib.util.spec_from_file_location("durable_queue", {str(MODULE)!r})
        dq = importlib.util.module_from_spec(spec); spec.loader.exec_module(dq)
        q = dq.DurableQueue({str(tmp_path / "queue.sqlite")!r}, lambda: 1000.0)
    """) + textwrap.dedent(body)
    return subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=60)


# --- transactional enqueue and simulated DB crash ------------------------------------
def test_enqueue_writes_receipt_and_outbox_together_and_is_idempotent(tmp_path):
    q = queue(tmp_path)
    first = put(q, 1)
    assert put(q, 1) == first  # same receipt again: same message, nothing new
    assert q.counts() == {"ready": 1, "leased": 0, "done": 0, "dead": 0, "receipts": 1}
    with pytest.raises(dq.Rejected, match="different content"):
        q.enqueue(envelope(1), TENANT_A, DEVICE, "boinc", sha(2))


def test_crash_between_receipt_and_outbox_insert_leaves_neither(tmp_path):
    result = run_child(tmp_path, f"""
        real = q.db
        class Dying:
            def execute(self, sql, *args):
                if sql.startswith("INSERT INTO outbox"):
                    os._exit(9)  # the receipt INSERT already ran in this transaction
                return real.execute(sql, *args)
        q.db = Dying()
        q.enqueue({envelope(1)!r}, {TENANT_A!r}, {DEVICE!r}, "boinc", {sha(1)!r})
    """)
    assert result.returncode == 9, result.stderr
    q = queue(tmp_path)
    assert q.counts()["receipts"] == 0 and q.counts()["ready"] == 0
    put(q, 1)  # the collector retries; the retry succeeds once
    assert q.counts()["receipts"] == 1 and q.counts()["ready"] == 1


def test_crash_right_after_commit_keeps_receipt_and_outbox(tmp_path):
    result = run_child(tmp_path, f"""
        q.enqueue({envelope(1)!r}, {TENANT_A!r}, {DEVICE!r}, "boinc", {sha(1)!r})
        os._exit(9)
    """)
    assert result.returncode == 9, result.stderr
    assert queue(tmp_path).counts() == {"ready": 1, "leased": 0, "done": 0, "dead": 0, "receipts": 1}


def test_worker_crash_holding_a_lease_redelivers_after_expiry(tmp_path):
    clock = Clock(1000.0)
    q = queue(tmp_path, clock, lease_seconds=30)
    put(q, 1)
    result = run_child(tmp_path, """
        assert q.lease("worker-crashing") is not None
        os._exit(9)
    """)
    assert result.returncode == 9, result.stderr
    clock.t = 1029.0
    assert q.lease("worker-2") is None  # lease still live
    clock.t = 1030.0
    lease = q.lease("worker-2")
    assert lease is not None and lease.attempts == 2


# --- lost lease and repeated delivery ------------------------------------------------
def test_lost_lease_and_repeated_delivery_apply_the_effect_once(tmp_path):
    clock = Clock()
    q = queue(tmp_path, clock, lease_seconds=30)
    q.db.execute("CREATE TABLE projection (envelope_id TEXT, device_id TEXT)")
    put(q, 1)

    def effect(lease):
        return lambda db: db.execute("INSERT INTO projection VALUES (?, ?)", (lease.envelope_id, lease.device_id))

    slow = q.lease("worker-slow")
    clock.t += 31  # worker-slow stalls past its lease
    fast = q.lease("worker-fast")
    assert fast.message_id == slow.message_id and fast.token != slow.token and fast.attempts == 2
    assert q.apply_once("projector", fast, effect(fast)) is True
    assert q.ack(fast) is True
    with pytest.raises(dq.LeaseLost):
        q.renew(slow)
    assert q.ack(slow) is False and q.nack(slow, "late") is False
    assert q.apply_once("projector", slow, effect(slow)) is False  # repeated delivery: no second effect
    assert q.db.execute("SELECT count(*) FROM projection").fetchone()[0] == 1
    assert q.counts()["done"] == 1


def test_renewal_keeps_the_lease(tmp_path):
    clock = Clock()
    q = queue(tmp_path, clock, lease_seconds=30)
    put(q, 1)
    lease = q.lease("worker-1")
    clock.t += 20
    lease = q.renew(lease)
    clock.t += 20  # past the first expiry, inside the renewed one
    assert q.lease("worker-2") is None
    assert q.ack(lease) is True


def test_failed_apply_rolls_back_the_marker(tmp_path):
    q = queue(tmp_path)
    put(q, 1)
    lease = q.lease("worker-1")

    def broken(db):
        raise RuntimeError("synthetic projector failure")

    with pytest.raises(RuntimeError):
        q.apply_once("projector", lease, broken)
    assert q.apply_once("projector", lease, lambda db: None) is True  # marker was not kept


# --- dead letters -------------------------------------------------------------------
def test_failures_back_off_then_dead_letter_with_lineage_and_can_be_requeued(tmp_path):
    clock = Clock()
    q = queue(tmp_path, clock, max_attempts=3, backoff_base=1.0)
    message_id = put(q, 1)
    for attempt, delay in ((1, 1.0), (2, 2.0)):  # exponential: 1 s, then 2 s
        lease = q.lease("worker-1")
        assert lease.attempts == attempt
        assert q.nack(lease, f"synthetic failure {attempt}") is True
        failed_at = clock.t
        clock.t = failed_at + delay - 0.01
        assert q.lease("worker-1") is None  # still backing off
        clock.t = failed_at + delay
    lease = q.lease("worker-1")
    assert lease.attempts == 3
    assert q.nack(lease, "synthetic failure 3") is True  # max_attempts reached: dead letter
    row = q.db.execute("SELECT envelope_id, tenant_id, device_id, source_namespace, attempts, last_error "
                       "FROM dead_letters").fetchone()
    assert row == (envelope(1), TENANT_A, DEVICE, "boinc", 3, "synthetic failure 3")
    assert q.counts()["dead"] == 1 and q.counts()["receipts"] == 1  # the raw receipt stays
    q.requeue_dead(message_id)
    lease = q.lease("worker-1")
    assert lease.message_id == message_id and lease.attempts == 1


def test_repeated_lease_expiry_dead_letters_a_poison_message(tmp_path):
    clock = Clock()
    q = queue(tmp_path, clock, lease_seconds=10, max_attempts=2)
    put(q, 1)
    for _ in range(2):
        assert q.lease("worker-crashy") is not None
        clock.t += 10  # the worker dies each time
    assert q.lease("worker-crashy") is None
    assert q.db.execute("SELECT last_error FROM dead_letters").fetchone()[0] == "lease expired after 2 deliveries"


# --- tenant fairness: failing tenant, slow tenant ----------------------------------------
def test_failing_tenant_does_not_starve_others(tmp_path):
    clock = Clock()
    q = queue(tmp_path, clock, max_attempts=3, backoff_base=0.0)
    for n in range(5):
        put(q, n, TENANT_A)  # tenant A enqueued first, and every message fails
    for n in range(5, 10):
        put(q, n, TENANT_B)
    served = []
    while (lease := q.lease("worker-1")) is not None:
        served.append(lease.tenant_id)
        if lease.tenant_id == TENANT_A:
            q.nack(lease, "synthetic tenant A failure")
        else:
            q.ack(lease)
    first_b_done = [i for i, t in enumerate(served) if t == TENANT_B]
    assert len(first_b_done) == 5 and first_b_done == [1, 3, 5, 7, 9]  # alternating with A
    assert q.counts()["done"] == 5 and q.counts()["dead"] == 5


def test_slow_tenant_cannot_hold_every_worker(tmp_path):
    q = queue(tmp_path, max_inflight_per_tenant=1)
    for n in range(4):
        put(q, n, TENANT_A)
    put(q, 9, TENANT_B)
    slow = q.lease("worker-1")
    assert slow.tenant_id == TENANT_A  # slow: never acked during this test
    other = q.lease("worker-2")
    assert other.tenant_id == TENANT_B  # A has older ready messages but is at its cap
    assert q.lease("worker-3") is None  # only A is left, and A is at its cap


def test_least_recently_served_tenant_goes_first(tmp_path):
    q = queue(tmp_path, max_inflight_per_tenant=10)
    for n in range(3):
        put(q, n, TENANT_A)
    for n in range(3, 6):
        put(q, n, TENANT_B)
    order = []
    while (lease := q.lease("worker-1")) is not None:
        order.append("A" if lease.tenant_id == TENANT_A else "B")
        q.ack(lease)
    assert "".join(order) == "ABABAB"


# --- passive-only observation kind, fail closed -------------------------------------------
def test_non_observation_kind_is_refused_at_enqueue(tmp_path):
    q = queue(tmp_path)
    for kind in ("start_workload", "command", "OBSERVATION", ""):
        with pytest.raises(dq.Rejected, match="observations only"):
            q.enqueue(envelope(1), TENANT_A, DEVICE, "boinc", sha(1), kind=kind)
    assert q.counts()["receipts"] == 0
    with pytest.raises(dq.Rejected):
        q.enqueue("not-a-uuid", TENANT_A, DEVICE, "boinc", sha(1))


def test_schema_check_refuses_other_kinds(tmp_path):
    q = queue(tmp_path)
    put(q, 1)
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        q.db.execute("UPDATE outbox SET kind = 'start_workload'")


def test_tampered_row_is_dead_lettered_never_delivered(tmp_path):
    q = queue(tmp_path)
    message_id = put(q, 1)
    put(q, 2)
    q.db.execute("PRAGMA ignore_check_constraints = ON")  # simulate a row written around the adapter
    q.db.execute("UPDATE outbox SET kind = 'start_workload' WHERE message_id = ?", (message_id,))
    q.db.execute("PRAGMA ignore_check_constraints = OFF")
    lease = q.lease("worker-1")
    assert lease.envelope_id == envelope(2)  # the tampered row was skipped, not delivered
    reason = q.db.execute("SELECT last_error FROM dead_letters WHERE message_id = ?", (message_id,)).fetchone()[0]
    assert reason.startswith("fail closed")
    with pytest.raises(dq.Rejected):
        q.requeue_dead(message_id)


def test_contract_names_every_guarantee():
    contract = (ROOT / "docs/architecture/contracts/e12-12-queue-durable.md").read_text()
    for name in ("enqueue", "lease", "renew", "ack", "nack", "requeue_dead", "apply_once"):
        assert f"`{name}`" in contract, name
    assert "#853" in contract
