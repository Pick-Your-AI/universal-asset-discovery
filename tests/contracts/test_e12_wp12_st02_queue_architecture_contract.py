"""Offline stdlib-only contract verification suite for UAD-E12-WP12-T01-ST02 (#926).

Executes all contract checks for ``docs/architecture/contracts/e12-12-queue-durable.md``
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/queue/durable/``,
#925) and the parent T01 durable queue adapter
(``services/ingest/queue/durable/durable_queue.py``, #904), using Python 3.12+
standard library only (plus pytest), 100% offline.

Verifies the package-specific invariant:
    "Outbox persists with raw receipt; duplicate deliveries are safe;
    first failing tenant does not starve others."

Also records explicit unexercised capabilities without mutating existing parent
code or fixtures.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import textwrap
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP12-T01-ST02.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP12-T01.md"
SIBLING_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP12-T01-ST01.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-12-queue-durable.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

MODULE_DIR = ROOT / "services" / "ingest" / "queue" / "durable"
MODULE_PATH = MODULE_DIR / "durable_queue.py"
PARENT_TEST_PATH = MODULE_DIR / "test_durable_queue.py"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp12_st01_queue_architecture.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "queue" / "durable"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"

PACKAGE_INVARIANT = (
    "Outbox persists with raw receipt; duplicate deliveries are safe; "
    "first failing tenant does not starve others."
)

REQUIRED_OPERATIONS: tuple[str, ...] = (
    "enqueue",
    "lease",
    "renew",
    "ack",
    "nack",
    "requeue_dead",
    "apply_once",
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability": "postgresql_user_data_ddl_and_skip_locked",
        "reference": "docs/architecture/contracts/e12-12-queue-durable.md#7-mapping-to-postgresql",
        "verified_offline": False,
        "reason": (
            "The reference adapter uses local SQLite with BEGIN IMMEDIATE; PostgreSQL "
            "user_data.ingest_outbox / user_data.ingest_dead_letters DDL, forced tenant RLS, "
            "and concurrent SELECT ... FOR UPDATE SKIP LOCKED execution (#1018) are unexercised."
        ),
    },
    {
        "capability": "measured_queue_tuning_parameters",
        "reference": "docs/architecture/contracts/e12-12-queue-durable.md#9-open-items",
        "verified_offline": False,
        "reason": (
            "Default parameters (lease_seconds=30, max_attempts=5, max_inflight_per_tenant=1, "
            "backoff_base=1s, backoff_cap=300s) are provisional values uncalibrated against live fleet telemetry."
        ),
    },
    {
        "capability": "dead_letter_operator_authz_and_alerting",
        "reference": "docs/architecture/contracts/e12-12-queue-durable.md#9-open-items",
        "verified_offline": False,
        "reason": (
            "Operator authorization gates for requeue_dead and dead-letter alerting hooks "
            "are outside the reference adapter scope and unexercised here."
        ),
    },
    {
        "capability": "done_and_dead_letter_retention_policy",
        "reference": "docs/architecture/contracts/e12-12-queue-durable.md#9-open-items",
        "verified_offline": False,
        "reason": (
            "Retention/pruning of done outbox rows and dead_letters is unexercised; additionally, "
            "idempotent re-enqueue lookup while a message resides solely in dead_letters is outside "
            "the outbox-resident idempotency path."
        ),
    },
    {
        "capability": "live_collector_http_and_compute_opt_in",
        "reference": "docs/architecture/contracts/e12-12-queue-durable.md#6-passive-only-observation-kind-fail-closed",
        "verified_offline": False,
        "reason": (
            "Contract suite runs 100% offline with synthetic data only; HTTP ingestion transport (E12-02), "
            "collector auth (E12-03), background relay scheduling, and separate compute opt-in services are unexercised."
        ),
    },
    {
        "capability": "multi_process_concurrent_writer_contention",
        "reference": "docs/architecture/contracts/e12-12-queue-durable.md#7-mapping-to-postgresql",
        "verified_offline": False,
        "reason": (
            "Crash recovery is verified via sequential os._exit(9) child processes with a deterministic clock; "
            "high-concurrency parallel multi-worker contention is deferred to PostgreSQL SKIP LOCKED testing."
        ),
    },
)


def _load_durable_queue() -> Any:
    """Load durable_queue.py via spec_from_file_location, registering sys.modules first."""
    module_name = "e12_wp12_st02_durable_queue"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {MODULE_PATH}")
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

CRASH_CASES = [c for c in CASES if c["category"] == "simulated_db_crash"]
SLOW_TENANT_CASES = [c for c in CASES if c["category"] == "slow_tenant"]
LOST_LEASE_CASES = [c for c in CASES if c["category"] == "lost_lease"]
REPEATED_CASES = [c for c in CASES if c["category"] == "repeated_delivery"]


class _Clock:
    """Deterministic monotonic clock for offline queue verification."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.t = float(initial)

    def __call__(self) -> float:
        return self.t


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee all tests remain 100% offline with zero network calls."""
    with (
        unittest.mock.patch.object(
            socket,
            "socket",
            side_effect=AssertionError("offline contract suite: sockets forbidden"),
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: HTTP forbidden"),
        ),
    ):
        yield


def _open_queue(tmp_path: Path, clock: _Clock, config: dict[str, Any] | None = None) -> Any:
    cfg = config or {}
    tmp_path.mkdir(parents=True, exist_ok=True)
    return dq.DurableQueue(
        str(tmp_path / "queue.sqlite"),
        clock,
        lease_seconds=cfg.get("lease_seconds", 30.0),
        max_attempts=cfg.get("max_attempts", 5),
        max_inflight_per_tenant=cfg.get("max_inflight_per_tenant", 1),
        backoff_base=cfg.get("backoff_base", 1.0),
        backoff_cap=cfg.get("backoff_cap", 300.0),
    )


def _run_crash_child(tmp_path: Path, base_clock: float, body: str) -> subprocess.CompletedProcess[str]:
    """Execute a real child Python process (-B) that simulates a hard os._exit crash."""
    script = textwrap.dedent(f"""
        import importlib.util, os, sys
        spec = importlib.util.spec_from_file_location("child_durable_queue_st02", {str(MODULE_PATH)!r})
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


# --- 1. Contract artifacts, synthetic labeling & architectural boundaries ---


def test_st02_artifacts_layout_and_synthetic_cleanliness() -> None:
    for required in (
        WORK_ITEM_PROMPT_PATH,
        PARENT_PROMPT_PATH,
        SIBLING_PROMPT_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        MODULE_DIR,
        MODULE_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
    ):
        assert required.exists(), f"Missing required artifact: {required}"

    # No __init__.py under tests/contracts or fixture/service leaf dirs.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (MODULE_DIR / "__init__.py").exists()

    work_item_text = WORK_ITEM_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in work_item_text
    assert "UAD-E12-WP12-T01-ST02" in work_item_text
    assert "issues/904" in work_item_text

    # Synthetic labeling and secret cleanliness across ST01 fixtures.
    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload.get("synthetic") is True
        assert payload.get("work_item") == "UAD-E12-WP12-T01-ST01"
        assert payload.get("issue") == 925
        assert payload.get("parent_issue") == 904
        assert payload.get("contract_version") == "1.0.0"

    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert {"simulated_db_crash", "slow_tenant", "lost_lease", "repeated_delivery"} <= {
        c["category"] for c in CASES
    }

    for text_path in (CASES_PATH, CONTROLS_PATH, README_PATH, MODULE_PATH, CONTRACT_DOC_PATH):
        content = text_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(content), f"Secret-like pattern {rx.pattern} found in {text_path}"


def test_contract_doc_and_three_collections_alignment() -> None:
    contract = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    for op in REQUIRED_OPERATIONS:
        assert f"`{op}`" in contract, op
    assert "#853" in contract
    assert "#904" in contract
    assert "user_data" in contract
    for table in CONTEXT["postgresql_user_data_tables"]:
        assert table in contract, table
    for token in ("`lease_seconds = 30`", "`max_attempts = 5`", "`max_inflight_per_tenant = 1`"):
        assert token in contract, token

    # Three-collections separation: queue lives in user_data and carries identifiers/digests only.
    for schema_name in ("`user_data`", "`hardware_catalog`", "`software_catalog`"):
        assert schema_name in three_collections, schema_name
    assert dq.KIND == "observation"
    assert "raw_value" not in dq.SCHEMA
    assert "normalized_value" not in dq.SCHEMA
    assert "catalog_id" not in dq.SCHEMA
    assert "REFERENCES raw_receipts (envelope_id)" in dq.SCHEMA
    assert "CHECK (kind = 'observation')" in dq.SCHEMA
    assert "PRIMARY KEY (consumer, envelope_id)" in dq.SCHEMA


def test_provisional_defaults_match_contract(tmp_path: Path) -> None:
    q = dq.DurableQueue(str(tmp_path / "defaults.sqlite"), _Clock())
    try:
        assert q.lease_seconds == 30.0
        assert q.max_attempts == 5
        assert q.max_inflight == 1
        assert q.backoff_base == 1.0
        assert q.backoff_cap == 300.0
    finally:
        q.close()


# --- 2. Execute every ST01 positive fixture case against parent T01 module ---


@pytest.mark.parametrize("case", CRASH_CASES, ids=[c["case_id"] for c in CRASH_CASES])
def test_st01_simulated_db_crash_cases(case: dict[str, Any], tmp_path: Path) -> None:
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
            receipt = q.db.execute(
                "SELECT envelope_id, tenant_id, device_id, source_namespace, raw_sha256 "
                "FROM raw_receipts WHERE envelope_id = ?",
                (inp["envelope_id"],),
            ).fetchone()
            assert receipt == (
                inp["envelope_id"],
                inp["tenant_id"],
                inp["device_id"],
                inp["source_namespace"],
                inp["raw_sha256"],
            )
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
            assert lease.tenant_id == inp["tenant_id"]
            assert lease.device_id == inp["device_id"]
            assert lease.source_namespace == inp["source_namespace"]
            assert q.ack(lease) is True
            assert q.counts() == exp["after_ack_counts"]
        finally:
            q.close()

    elif crash_point == "worker_after_lease":
        seed = _open_queue(tmp_path, clock, cfg)
        seed.enqueue(
            inp["envelope_id"],
            inp["tenant_id"],
            inp["device_id"],
            inp["source_namespace"],
            inp["raw_sha256"],
        )
        seed.close()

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


@pytest.mark.parametrize("case", SLOW_TENANT_CASES, ids=[c["case_id"] for c in SLOW_TENANT_CASES])
def test_st01_slow_tenant_and_fairness_cases(case: dict[str, Any], tmp_path: Path) -> None:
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


@pytest.mark.parametrize("case", LOST_LEASE_CASES, ids=[c["case_id"] for c in LOST_LEASE_CASES])
def test_st01_lost_lease_cases(case: dict[str, Any], tmp_path: Path) -> None:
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


@pytest.mark.parametrize("case", REPEATED_CASES, ids=[c["case_id"] for c in REPEATED_CASES])
def test_st01_repeated_delivery_cases(case: dict[str, Any], tmp_path: Path) -> None:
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


# --- 3. Execute every ST01 negative control (fail closed) -------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any], tmp_path: Path) -> None:
    clock = _Clock(5000.0)
    inp = control["input"]
    exp = control["expected"]
    op = control["operation"]
    q = _open_queue(tmp_path, clock, {"lease_seconds": inp.get("lease_seconds", 30.0)})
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


# --- 4. Package-specific invariant proofs & additional contract boundaries ---


def _verify_invariant_part_1_outbox_persists_with_raw_receipt(tmp_path: Path) -> dict[str, Any]:
    """Prove atomic raw_receipts + outbox persistence, FK coupling, and lineage retention."""
    clock = _Clock(6000.0)
    q = _open_queue(tmp_path, clock)
    try:
        # 4.1 Foreign key forbids orphan outbox rows without a matching raw receipt.
        with pytest.raises(sqlite3.IntegrityError):
            q.db.execute(
                "INSERT INTO outbox (envelope_id, kind, tenant_id, device_id, "
                "source_namespace, state, visible_at, enqueued_at) "
                "VALUES (?, 'observation', ?, ?, 'boinc', 'ready', 6000.0, 6000.0)",
                (_synthetic_envelope(9001), CONTEXT["tenants"]["tenant_a"], CONTEXT["device_id"]),
            )

        # 4.2 In-process failure between receipt insert and outbox insert rolls back both.
        real_db = q.db

        class _FailingDB:
            def execute(self, sql: str, *args: Any) -> Any:
                if sql.startswith("INSERT INTO outbox"):
                    raise sqlite3.OperationalError("synthetic mid-transaction failure")
                return real_db.execute(sql, *args)

        q.db = _FailingDB()
        with pytest.raises(sqlite3.OperationalError, match="synthetic mid-transaction"):
            q.enqueue(
                _synthetic_envelope(9002),
                CONTEXT["tenants"]["tenant_a"],
                CONTEXT["device_id"],
                "boinc",
                _synthetic_sha(9002),
            )
        q.db = real_db
        assert q.counts() == {"ready": 0, "leased": 0, "done": 0, "dead": 0, "receipts": 0}

        # 4.3 Successful enqueue persists identical lineage across raw_receipts, outbox, and lease.
        msg_id = q.enqueue(
            _synthetic_envelope(9002),
            CONTEXT["tenants"]["tenant_a"],
            CONTEXT["device_id"],
            "fah",
            _synthetic_sha(9002),
        )
        receipt = q.db.execute(
            "SELECT envelope_id, tenant_id, device_id, source_namespace, raw_sha256 FROM raw_receipts"
        ).fetchone()
        outbox_row = q.db.execute(
            "SELECT message_id, envelope_id, tenant_id, device_id, source_namespace, state FROM outbox"
        ).fetchone()
        assert receipt == (
            _synthetic_envelope(9002),
            CONTEXT["tenants"]["tenant_a"],
            CONTEXT["device_id"],
            "fah",
            _synthetic_sha(9002),
        )
        assert outbox_row == (
            msg_id,
            _synthetic_envelope(9002),
            CONTEXT["tenants"]["tenant_a"],
            CONTEXT["device_id"],
            "fah",
            "ready",
        )

        # 4.4 Raw receipt persists after ack (done) as well as after dead-lettering.
        lease = q.lease("synthetic-worker-inv1")
        assert lease is not None
        assert (lease.tenant_id, lease.device_id, lease.source_namespace) == (
            CONTEXT["tenants"]["tenant_a"],
            CONTEXT["device_id"],
            "fah",
        )
        assert q.ack(lease) is True
        assert q.counts() == {"ready": 0, "leased": 0, "done": 1, "dead": 0, "receipts": 1}

        return {"fk_enforced": True, "atomic_rollback": True, "receipt_retained_after_ack": True}
    finally:
        q.close()


def _verify_invariant_part_2_duplicate_deliveries_safe(tmp_path: Path) -> dict[str, Any]:
    """Prove idempotent enqueue, multi-consumer isolation, and stale-token safety."""
    clock = _Clock(7000.0)
    q = _open_queue(tmp_path, clock, {"lease_seconds": 20.0, "max_attempts": 5})
    try:
        q.db.execute("CREATE TABLE effects (consumer TEXT, envelope_id TEXT)")
        env_id = _synthetic_envelope(9101)
        msg_id = q.enqueue(
            env_id,
            CONTEXT["tenants"]["tenant_a"],
            CONTEXT["device_id"],
            "boinc",
            _synthetic_sha(9101),
        )
        # Re-enqueue while leased returns same message_id without creating extra rows.
        lease_1 = q.lease("synthetic-worker-1")
        assert lease_1 is not None
        assert (
            q.enqueue(
                env_id,
                CONTEXT["tenants"]["tenant_a"],
                CONTEXT["device_id"],
                "boinc",
                _synthetic_sha(9101),
            )
            == msg_id
        )

        # Lease expires; worker-2 acquires lease_2 while lease_1 becomes stale.
        clock.t += 20.0
        lease_2 = q.lease("synthetic-worker-2")
        assert lease_2 is not None and lease_2.attempts == 2 and lease_2.token != lease_1.token

        # Stale token cannot renew/ack/nack while lease_2 is active.
        with pytest.raises(dq.LeaseLost):
            q.renew(lease_1)
        assert q.ack(lease_1) is False
        assert q.nack(lease_1, "stale worker error") is False

        # Independent consumers each apply_once exactly once; repeated delivery to same consumer is safe.
        def record_for(consumer: str):
            return lambda db: db.execute("INSERT INTO effects VALUES (?, ?)", (consumer, env_id))

        assert q.apply_once("consumer_alpha", lease_2, record_for("consumer_alpha")) is True
        assert q.apply_once("consumer_alpha", lease_1, record_for("consumer_alpha")) is False
        assert q.apply_once("consumer_beta", lease_2, record_for("consumer_beta")) is True
        assert q.apply_once("consumer_beta", lease_2, record_for("consumer_beta")) is False
        assert q.ack(lease_2) is True

        # Done message cannot be re-leased, renewed, acked, or nacked again.
        assert q.lease("synthetic-worker-3") is None
        with pytest.raises(dq.LeaseLost):
            q.renew(lease_2)
        assert q.ack(lease_2) is False
        assert q.nack(lease_2, "post-done nack") is False
        assert (
            q.enqueue(
                env_id,
                CONTEXT["tenants"]["tenant_a"],
                CONTEXT["device_id"],
                "boinc",
                _synthetic_sha(9101),
            )
            == msg_id
        )

        applied = q.db.execute("SELECT consumer, envelope_id FROM effects ORDER BY consumer").fetchall()
        assert applied == [("consumer_alpha", env_id), ("consumer_beta", env_id)]
        assert q.counts() == {"ready": 0, "leased": 0, "done": 1, "dead": 0, "receipts": 1}
        return {"consumers_applied_once": len(applied), "stale_and_done_ops_safe": True}
    finally:
        q.close()


def _verify_invariant_part_3_failing_tenant_does_not_starve_others(tmp_path: Path) -> dict[str, Any]:
    """Prove failing tenant in backoff or poison loop never starves other tenants or younger ready rows."""
    clock = _Clock(8000.0)
    q = _open_queue(
        tmp_path,
        clock,
        {"lease_seconds": 10.0, "max_attempts": 3, "max_inflight_per_tenant": 1, "backoff_base": 10.0},
    )
    try:
        tenant_a = CONTEXT["tenants"]["tenant_a"]
        tenant_b = CONTEXT["tenants"]["tenant_b"]

        # Tenant A enqueues two messages first; Tenant B enqueues one after.
        a1_id = q.enqueue(_synthetic_envelope(9201), tenant_a, CONTEXT["device_id"], "boinc", _synthetic_sha(9201))
        a2_id = q.enqueue(_synthetic_envelope(9202), tenant_a, CONTEXT["device_id"], "boinc", _synthetic_sha(9202))
        b1_id = q.enqueue(_synthetic_envelope(9203), tenant_b, CONTEXT["device_id"], "boinc", _synthetic_sha(9203))

        # 1. Tenant A's first message fails with 10s backoff.
        la1 = q.lease("synthetic-worker-1")
        assert la1 is not None and la1.message_id == a1_id
        assert q.nack(la1, "synthetic tenant A outage") is True

        # 2. Tenant B is served immediately next (least-recently-served), unblocked by A's backoff.
        lb1 = q.lease("synthetic-worker-1")
        assert lb1 is not None and lb1.message_id == b1_id and lb1.tenant_id == tenant_b
        assert q.ack(lb1) is True

        # 3. Within Tenant A, a1 in backoff does not block younger ready message a2 (per-message, not strict FIFO).
        la2 = q.lease("synthetic-worker-1")
        assert la2 is not None and la2.message_id == a2_id
        assert q.ack(la2) is True

        # 4. Advance past backoff for a1, let it expire repeatedly until dead-lettered, preserving last_error.
        clock.t += 10.0
        la1_retry = q.lease("synthetic-worker-1")
        assert la1_retry is not None and la1_retry.attempts == 2
        clock.t += 10.0  # attempt 2 expires
        la1_final = q.lease("synthetic-worker-1")
        assert la1_final is not None and la1_final.attempts == 3
        clock.t += 10.0  # attempt 3 expires -> next lease dead-letters keeping last_error
        assert q.lease("synthetic-worker-1") is None

        dead_err = q.db.execute(
            "SELECT last_error FROM dead_letters WHERE message_id = ?", (a1_id,)
        ).fetchone()[0]
        assert dead_err == "lease expired after 3 deliveries; last error: synthetic tenant A outage"
        assert q.counts() == {"ready": 0, "leased": 0, "done": 2, "dead": 1, "receipts": 3}
        return {"non_fifo_backoff_bypass": True, "dead_letter_preserved_error": dead_err}
    finally:
        q.close()


def test_package_specific_invariant_holds(tmp_path: Path) -> None:
    part1 = _verify_invariant_part_1_outbox_persists_with_raw_receipt(tmp_path / "p1")
    part2 = _verify_invariant_part_2_duplicate_deliveries_safe(tmp_path / "p2")
    part3 = _verify_invariant_part_3_failing_tenant_does_not_starve_others(tmp_path / "p3")
    assert part1["fk_enforced"] and part1["atomic_rollback"] and part1["receipt_retained_after_ack"]
    assert part2["consumers_applied_once"] == 2 and part2["stale_and_done_ops_safe"]
    assert part3["non_fifo_backoff_bypass"]


def test_additional_input_validation_and_backoff_cap_boundaries(tmp_path: Path) -> None:
    clock = _Clock(9000.0)
    q = _open_queue(
        tmp_path,
        clock,
        {"lease_seconds": 30.0, "max_attempts": 5, "backoff_base": 100.0, "backoff_cap": 150.0},
    )
    try:
        # Malformed tenant_id, device_id, uppercase UUID, uppercase SHA-256, and empty kind are all rejected.
        bad_calls = [
            (_synthetic_envelope(9301), "NOT-A-UUID", CONTEXT["device_id"], "boinc", _synthetic_sha(1), "observation"),
            (_synthetic_envelope(9301), CONTEXT["tenants"]["tenant_a"], "bad-device", "boinc", _synthetic_sha(1), "observation"),
            ("00000000-0000-4000-9000-00000000930A", CONTEXT["tenants"]["tenant_a"], CONTEXT["device_id"], "boinc", _synthetic_sha(1), "observation"),
            (_synthetic_envelope(9301), CONTEXT["tenants"]["tenant_a"], CONTEXT["device_id"], "boinc", "A" * 64, "observation"),
            (_synthetic_envelope(9301), CONTEXT["tenants"]["tenant_a"], CONTEXT["device_id"], "boinc", _synthetic_sha(1), ""),
        ]
        for args in bad_calls:
            with pytest.raises(dq.Rejected):
                q.enqueue(*args)
        assert q.counts() == {"ready": 0, "leased": 0, "done": 0, "dead": 0, "receipts": 0}

        # Verify backoff_cap caps 100 * 2**(2-1) = 200s down to 150s.
        q.enqueue(
            _synthetic_envelope(9302),
            CONTEXT["tenants"]["tenant_a"],
            CONTEXT["device_id"],
            "boinc",
            _synthetic_sha(9302),
        )
        l1 = q.lease("synthetic-worker-cap")
        assert l1 is not None
        assert q.nack(l1, "synthetic err 1") is True  # delay = min(150, 100) = 100
        clock.t += 100.0
        l2 = q.lease("synthetic-worker-cap")
        assert l2 is not None and l2.attempts == 2
        assert q.nack(l2, "synthetic err 2") is True  # delay = min(150, 200) = 150
        clock.t += 149.9
        assert q.lease("synthetic-worker-cap") is None
        clock.t += 0.1
        l3 = q.lease("synthetic-worker-cap")
        assert l3 is not None and l3.attempts == 3
        assert q.ack(l3) is True
    finally:
        q.close()


# --- 5. Scoped verification report & explicit unexercised capabilities --------


def build_contract_verification_report() -> dict[str, Any]:
    """Build a structured ST02 verification report without network or subprocesses."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp_dir = Path(tmp_str)
        inv1 = _verify_invariant_part_1_outbox_persists_with_raw_receipt(tmp_dir / "inv1")
        inv2 = _verify_invariant_part_2_duplicate_deliveries_safe(tmp_dir / "inv2")
        inv3 = _verify_invariant_part_3_failing_tenant_does_not_starve_others(tmp_dir / "inv3")

    return {
        "work_item": "UAD-E12-WP12-T01-ST02",
        "issue": 926,
        "parent_issue": 904,
        "sibling_issue": 925,
        "contract": CASES_DATA["contract"],
        "contract_version": CASES_DATA["contract_version"],
        "package_invariant": PACKAGE_INVARIANT,
        "invariant_verified": True,
        "offline_only": True,
        "synthetic": True,
        "assertions_summary": {
            "st01_crash_cases": len(CRASH_CASES),
            "st01_slow_tenant_cases": len(SLOW_TENANT_CASES),
            "st01_lost_lease_cases": len(LOST_LEASE_CASES),
            "st01_repeated_delivery_cases": len(REPEATED_CASES),
            "st01_total_cases": len(CASES),
            "st01_negative_controls": len(CONTROLS),
            "invariant_evidence": {
                "outbox_persists_with_raw_receipt": inv1,
                "duplicate_deliveries_safe": inv2,
                "first_failing_tenant_does_not_starve_others": inv3,
            },
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    with unittest.mock.patch.object(
        subprocess,
        "run",
        side_effect=AssertionError("report builder must run strictly in-process without subprocesses"),
    ):
        report = build_contract_verification_report()

    assert report["work_item"] == "UAD-E12-WP12-T01-ST02"
    assert report["issue"] == 926
    assert report["parent_issue"] == 904
    assert report["sibling_issue"] == 925
    assert report["contract"] == "uad.e12.queue.durable"
    assert report["contract_version"] == "1.0.0"
    assert report["package_invariant"] == PACKAGE_INVARIANT
    assert report["invariant_verified"] is True
    assert report["offline_only"] is True
    assert report["synthetic"] is True

    summary = report["assertions_summary"]
    assert summary["st01_crash_cases"] == 3
    assert summary["st01_slow_tenant_cases"] == 3
    assert summary["st01_lost_lease_cases"] == 3
    assert summary["st01_repeated_delivery_cases"] == 3
    assert summary["st01_total_cases"] == 12
    assert summary["st01_negative_controls"] == 12

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert {entry["capability"] for entry in unexercised} == {
        "postgresql_user_data_ddl_and_skip_locked",
        "measured_queue_tuning_parameters",
        "dead_letter_operator_authz_and_alerting",
        "done_and_dead_letter_retention_policy",
        "live_collector_http_and_compute_opt_in",
        "multi_process_concurrent_writer_contention",
    }
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["reference"]
        assert entry["reason"]
