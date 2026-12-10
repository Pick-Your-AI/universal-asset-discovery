"""Readiness marker contract for the alpha live-lab ingest worker.

The Compose healthcheck reports the worker healthy while /run/uad-worker/ready
exists. The marker must therefore exist only after a drain succeeded, and must
disappear when a drain fails, so `docker compose up --wait` cannot pass with a
worker that cannot reach PostgreSQL or the queue.
"""

from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
for _candidate in (str(ROOT), str(ROOT / "packages")):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from services.runtime import pg_backend  # noqa: E402


class _StopAfter:
    """Stand-in for threading.Event: stops the loop after a fixed number of passes."""

    def __init__(self, passes: int) -> None:
        self._remaining = passes

    def is_set(self) -> bool:
        return self._remaining <= 0

    def set(self) -> None:
        self._remaining = 0

    def wait(self, _timeout: float) -> bool:
        self._remaining -= 1
        return self.is_set()


class _ScriptedWorker:
    """Drain outcomes in order; records whether the marker existed before each drain."""

    def __init__(self, marker: Path, outcomes: list[bool]) -> None:
        self.marker = marker
        self.outcomes = list(outcomes)
        self.marker_seen: list[bool] = []

    def drain(self, _tenants: list[str], *, max_messages: int) -> None:
        assert max_messages == 50
        self.marker_seen.append(self.marker.is_file())
        if not self.outcomes.pop(0):
            raise ConnectionError("synthetic queue outage")


def _run_worker(monkeypatch: Any, marker: Path, outcomes: list[bool]) -> _ScriptedWorker:
    worker = _ScriptedWorker(marker, outcomes)
    backend = SimpleNamespace(build_worker=lambda worker_id: worker)
    monkeypatch.setenv("UAD_PG_DSN", "postgresql://synthetic.invalid/uad")
    monkeypatch.setenv("UAD_WORKER_READY_FILE", str(marker))
    monkeypatch.setattr(pg_backend, "_wait_and_bootstrap_db", lambda dsn: None)
    monkeypatch.setattr(pg_backend, "PgTxManager", lambda dsn: object())
    monkeypatch.setattr(pg_backend, "PgBackedRuntimeBackend", lambda tx: backend)
    monkeypatch.setattr(pg_backend.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(pg_backend, "threading", SimpleNamespace(Event=lambda: _StopAfter(len(outcomes))))
    assert pg_backend._serve_worker_cli() == 0
    return worker


def test_marker_exists_only_after_a_successful_drain(monkeypatch: Any, tmp_path: Path) -> None:
    marker = tmp_path / "run" / "ready"
    worker = _run_worker(monkeypatch, marker, [True, False, False, True])
    # Before drain 1: not ready. After success: ready. After each failure: not ready.
    assert worker.marker_seen == [False, True, False, False]
    assert marker.is_file()


def test_failed_drain_removes_marker(monkeypatch: Any, tmp_path: Path) -> None:
    marker = tmp_path / "ready"
    _run_worker(monkeypatch, marker, [True, False])
    assert not marker.exists()


def test_stale_marker_from_earlier_run_is_cleared_before_first_drain(monkeypatch: Any, tmp_path: Path) -> None:
    marker = tmp_path / "ready"
    marker.write_text("ready\n", encoding="utf-8")
    worker = _run_worker(monkeypatch, marker, [False])
    assert worker.marker_seen == [False]
    assert not marker.exists()


def test_unwritable_marker_keeps_worker_running_and_unready(monkeypatch: Any, tmp_path: Path, capsys: Any) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("", encoding="utf-8")
    marker = blocker / "ready"
    worker = _run_worker(monkeypatch, marker, [True, True])
    assert len(worker.marker_seen) == 2
    assert not marker.exists()
    assert "readiness marker write failed" in capsys.readouterr().err


def test_marker_is_written_once_while_drains_keep_succeeding(monkeypatch: Any, tmp_path: Path) -> None:
    marker = tmp_path / "run" / "ready"
    writes: list[Path] = []
    real_write_text = Path.write_text

    def counting_write_text(self: Path, *args: Any, **kwargs: Any) -> int:
        if self == marker:
            writes.append(self)
        return real_write_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", counting_write_text)
    worker = _run_worker(monkeypatch, marker, [True, True, True, False, True])
    assert worker.marker_seen == [False, True, True, True, False]
    # Written after the first success, removed after the failure, written again after recovery.
    assert len(writes) == 2
    assert marker.is_file()
