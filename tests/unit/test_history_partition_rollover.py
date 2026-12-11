"""Unit tests for the observation history partition rollover in services/runtime/pg_backend.py.

Migration 0008 creates observation_history_monthly partitions only for the
migration month plus two and has no DEFAULT partition, so the ingest worker
must keep calling the bounded rollover function or history inserts fail once
the window runs out.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.runtime import pg_backend  # noqa: E402


class _Cursor:
    def __init__(self, conn: "_Conn") -> None:
        self.conn = conn
        self._rows: list[tuple[Any, ...]] = []

    def __enter__(self) -> "_Cursor":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        norm = " ".join(sql.split())
        self.conn.statements.append(norm)
        if self.conn.fail:
            raise RuntimeError("synthetic outage")
        self._rows = (
            [(name,) for name in self.conn.created]
            if "ensure_observation_history_partitions" in norm
            else []
        )

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _Conn:
    def __init__(self, created: list[str], *, fail: bool = False) -> None:
        self.created = created
        self.fail = fail
        self.statements: list[str] = []
        self.in_transaction = False

    def __enter__(self) -> "_Conn":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    @contextmanager
    def transaction(self):
        self.in_transaction = True
        yield
        self.in_transaction = False

    def cursor(self) -> _Cursor:
        assert self.in_transaction
        return _Cursor(self)


def test_rollover_runs_the_bounded_function_as_migrator_with_the_0008_window() -> None:
    conn = _Conn(["observation_history_m2027_03"])
    assert pg_backend.roll_history_partitions(conn) == ["observation_history_m2027_03"]
    assert conn.statements[0] == "SET LOCAL ROLE uad_migrator"
    call = conn.statements[1]
    assert "user_data.ensure_observation_history_partitions(" in call
    assert "date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'" in call
    assert "date_trunc('month', (now() + interval '2 months') AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'" in call
    # The window matches the seed in migration 0008, which the function itself bounds.
    migration = (ROOT / "database/migrations/consolidated/0008_expand_partitioned_history.sql").read_text()
    assert "date_trunc('month', (now() + interval '2 months') AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'" in migration


def test_rollover_runs_at_most_once_per_interval_and_retries_after_failure() -> None:
    now = [1000.0]
    conns: list[_Conn] = []
    fail = [True]
    logs: list[str] = []

    def connect() -> _Conn:
        conns.append(_Conn(["observation_history_m2027_03"], fail=fail[0]))
        return conns[-1]

    rollover = pg_backend.HistoryPartitionRollover(
        connect, interval_s=3600.0, retry_s=60.0, clock=lambda: now[0], log=logs.append
    )
    assert rollover.run_if_due() is None          # outage: reported, loop keeps going
    assert logs == ["[history-partitions] rollover error: RuntimeError"]
    now[0] += 30.0
    assert rollover.run_if_due() is None and len(conns) == 1   # not yet due for retry
    fail[0] = False
    now[0] += 30.0
    assert rollover.run_if_due() == ["observation_history_m2027_03"]
    assert len(conns) == 2
    now[0] += 3599.0
    assert rollover.run_if_due() is None and len(conns) == 2   # within the interval
    now[0] += 1.0
    assert rollover.run_if_due() == ["observation_history_m2027_03"] and len(conns) == 3


def test_ingest_worker_loop_calls_the_rollover() -> None:
    import inspect

    source = inspect.getsource(pg_backend._serve_worker_cli)
    loop = source[source.index("while not stop.is_set():"):]
    assert "HistoryPartitionRollover(" in source
    assert loop.index("rollover.run_if_due()") < loop.index("worker.drain(")
