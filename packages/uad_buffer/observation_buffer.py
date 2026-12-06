"""Local observation buffering contract: bounded, recoverable, payload-minimized.

Versioned, standard-library-only (Python 3.12+) contract for
``UAD-E03-WP09-T01`` / #308. A bounded local queue for collector
observations with stable observation IDs, atomic journal writes, a
quarantine path for truncated or invalid records, payload deduplication
(fingerprint-addressed side store), and payload-free logging. Recovery
restores in-flight records after a crash instead of losing them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import uuid
from typing import Any


CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

TARGET_COLLECTION = "user_data"

OBSERVATION_NAMESPACE = uuid.UUID("9b1e5f7a-2c4d-4e6b-8f0a-1d3c5e7b9a24")

DEFAULT_MAX_RECORDS = 100


class BufferError(Exception):
    """Base error for the local observation buffering contract."""


class BufferFullError(BufferError):
    """Raised when the bounded queue cannot accept another record."""


class BufferWriteError(BufferError):
    """Raised when a journal or payload write fails (e.g. full disk)."""


class InvalidObservationRecordError(BufferError):
    """Raised when an observation is not a valid envelope v1 object."""


class DuplicateObservationError(BufferError):
    """Raised when an identical observation is already buffered."""


class UnknownAckError(BufferError):
    """Raised when an ack references an observation that is not in flight."""


class BufferLogSink:
    """Payload-free log capture: ids, counts and reasons only, never content."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def emit(self, message: str) -> None:
        self.lines.append(message)


@dataclass(frozen=True)
class AppendResult:
    disposition: str  # "accepted" | "refused"
    reason: str
    observation_id: str | None = None


@dataclass(frozen=True)
class DequeueResult:
    disposition: str  # "accepted" | "empty"
    reason: str
    observation_id: str | None = None
    envelope: dict[str, Any] | None = None
    ack_token: str | None = None


@dataclass(frozen=True)
class AckResult:
    disposition: str  # "accepted" | "refused"
    reason: str


@dataclass(frozen=True)
class RecoveryReport:
    restored_in_flight: int
    quarantined: int
    ready_count: int
    quarantine_reasons: tuple[str, ...] = ()


def stable_observation_id(envelope: dict[str, Any]) -> str:
    """Deterministic observation ID from the canonical envelope content."""
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return str(uuid.uuid5(OBSERVATION_NAMESPACE, digest.hex()))


def payload_fingerprint(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class BufferStore:
    """Synthetic filesystem store: atomic journal, fingerprint payload store,
    quarantine list, and injectable failure points for crash/full-disk tests."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.journal_path = directory / "journal.json"
        self.payload_dir = directory / "payloads"
        self.quarantine_path = directory / "quarantine.json"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.payload_dir.mkdir(exist_ok=True)
        self.disk_full = False
        self.journal_replace_crash = False
        if not self.journal_path.exists():
            self.atomic_write(self.journal_path, "[]")
        if not self.quarantine_path.exists():
            self.atomic_write(self.quarantine_path, "[]")

    def atomic_write(self, path: Path, data: str) -> None:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(data, encoding="utf-8")
        if self.journal_replace_crash:
            raise BufferWriteError("simulated crash before journal replace")
        os.replace(tmp, path)

    def read_json(self, path: Path) -> Any:
        return json.loads(path.read_text(encoding="utf-8"))

    def load_journal(self) -> list[dict[str, Any]]:
        return self.read_json(self.journal_path)

    def save_journal(self, entries: list[dict[str, Any]]) -> None:
        self.atomic_write(self.journal_path, json.dumps(entries, indent=2))

    def load_quarantine(self) -> list[dict[str, Any]]:
        return self.read_json(self.quarantine_path)

    def save_quarantine(self, entries: list[dict[str, Any]]) -> None:
        self.atomic_write(self.quarantine_path, json.dumps(entries, indent=2))

    def write_payload(self, fingerprint: str, content: str) -> None:
        if self.disk_full:
            raise BufferWriteError("[Errno 28] No space left on device")
        target = self.payload_dir / fingerprint
        if not target.exists():
            target.write_text(content, encoding="utf-8")

    def read_payload(self, fingerprint: str) -> str | None:
        target = self.payload_dir / fingerprint
        if not target.exists():
            return None
        return target.read_text(encoding="utf-8")


class ObservationBuffer:
    """Bounded, recoverable observation queue with minimized raw storage."""

    def __init__(
        self,
        store: BufferStore,
        max_records: int = DEFAULT_MAX_RECORDS,
        log: BufferLogSink | None = None,
        minimize_raw: bool = True,
    ) -> None:
        if max_records < 1:
            raise ValueError("max_records must be >= 1")
        self.store = store
        self.max_records = max_records
        self.log = log if log is not None else BufferLogSink()
        self.minimize_raw = minimize_raw
        self.entries: list[dict[str, Any]] = store.load_journal()

    # -- internal helpers -------------------------------------------------

    def _payload_from(self, envelope: dict[str, Any]) -> str:
        raw = envelope.get("raw_value")
        if not isinstance(raw, str):
            raise InvalidObservationRecordError("raw_value must be a string")
        return raw

    def _persist(self) -> None:
        self.store.save_journal(self.entries)

    def _counts(self) -> tuple[int, int]:
        ready = sum(1 for e in self.entries if e["status"] == "ready")
        in_flight = sum(1 for e in self.entries if e["status"] == "in_flight")
        return ready, in_flight

    # -- public surface ---------------------------------------------------

    def append(self, envelope: Any) -> AppendResult:
        """Buffer an observation; stable ID, bounded, atomic, payload-free logs.

        Non-object inputs are refused with ``invalid_observation_record``."""
        if not isinstance(envelope, dict):
            self.log.emit("append refused: invalid_observation_record")
            return AppendResult("refused", "invalid_observation_record")

        ready, in_flight = self._counts()
        if ready + in_flight >= self.max_records:
            self.log.emit(f"append refused: buffer_full (max_records={self.max_records})")
            return AppendResult("refused", "buffer_full")

        try:
            payload = self._payload_from(envelope)
        except InvalidObservationRecordError:
            self.log.emit("append refused: invalid_observation_record")
            return AppendResult("refused", "invalid_observation_record")

        if "observation_id" in envelope:
            observation_id = str(envelope["observation_id"])
        else:
            observation_id = stable_observation_id(envelope)

        existing = {e["observation_id"] for e in self.entries}
        if observation_id in existing:
            self.log.emit(f"append refused: already_buffered ({observation_id})")
            return AppendResult("refused", "already_buffered", observation_id)

        fingerprint = payload_fingerprint(payload)
        try:
            self.store.write_payload(fingerprint, payload)
        except BufferWriteError as error:
            self.log.emit(f"append refused: buffer_write_failed ({error})")
            return AppendResult("refused", "buffer_write_failed")

        stored_envelope = dict(envelope)
        if self.minimize_raw:
            stored_envelope.pop("raw_value", None)

        entry = {
            "observation_id": observation_id,
            "status": "ready",
            "envelope": stored_envelope,
            "payload_fingerprint": fingerprint,
        }
        self.entries.append(entry)
        try:
            self._persist()
        except BufferWriteError as error:
            self.entries.pop()
            self.log.emit(f"append refused: buffer_write_failed ({error})")
            return AppendResult("refused", "buffer_write_failed")

        self.log.emit(f"append accepted: {observation_id} (ready={self._counts()[0]})")
        return AppendResult("accepted", "ok", observation_id)

    def dequeue(self) -> DequeueResult:
        """Mark the oldest ready observation in flight and hand it out.

        The caller must ack to remove it; a crash before ack leaves the
        entry restorable by :meth:`recover` — no blind loss.
        """
        for entry in self.entries:
            if entry["status"] == "ready":
                entry["status"] = "in_flight"
                self._persist()
                self.log.emit(f"dequeue in-flight: {entry['observation_id']}")
                envelope = self._reassemble(entry)
                return DequeueResult(
                    "accepted",
                    "ok",
                    entry["observation_id"],
                    envelope,
                    ack_token=f"ack-{entry['observation_id']}",
                )
        self.log.emit("dequeue empty: no ready observations")
        return DequeueResult("empty", "no_ready_observations")

    def ack(self, observation_id: str) -> AckResult:
        """Remove an in-flight observation after successful handoff."""
        for index, entry in enumerate(self.entries):
            if entry["observation_id"] == observation_id and entry["status"] == "in_flight":
                self.entries.pop(index)
                self._persist()
                self.log.emit(f"ack accepted: {observation_id}")
                return AckResult("accepted", "ok")
        self.log.emit(f"ack refused: unknown_ack ({observation_id})")
        return AckResult("refused", "unknown_ack")

    def recover(self) -> RecoveryReport:
        """Restore unacked in-flight entries and quarantine broken records."""
        restored = 0
        quarantine_entries = self.store.load_quarantine()
        kept: list[dict[str, Any]] = []
        for entry in self.entries:
            observation_id = entry.get("observation_id")
            if entry.get("status") == "in_flight":
                entry["status"] = "ready"
                restored += 1
                kept.append(entry)
                continue
            envelope = entry.get("envelope")
            fingerprint = entry.get("payload_fingerprint")
            stored = self.store.read_payload(fingerprint) if isinstance(fingerprint, str) else None
            if not isinstance(envelope, dict) or stored is None:
                quarantine_entries.append(
                    {
                        "observation_id": observation_id,
                        "reason": "truncated_record",
                        "payload_fingerprint": fingerprint,
                    }
                )
                self.log.emit(f"recover quarantined: {observation_id} (truncated_record)")
                continue
            if payload_fingerprint(stored) != fingerprint:
                quarantine_entries.append(
                    {
                        "observation_id": observation_id,
                        "reason": "payload_fingerprint_mismatch",
                        "payload_fingerprint": fingerprint,
                    }
                )
                self.log.emit(f"recover quarantined: {observation_id} (payload_fingerprint_mismatch)")
                continue
            kept.append(entry)
        self.entries = kept
        self._persist()
        self.store.save_quarantine(quarantine_entries)
        self.log.emit(
            f"recover complete: restored_in_flight={restored} "
            f"quarantined={len(quarantine_entries)} ready={self._counts()[0]}"
        )
        return RecoveryReport(
            restored_in_flight=restored,
            quarantined=len(quarantine_entries),
            ready_count=self._counts()[0],
            quarantine_reasons=tuple(q["reason"] for q in quarantine_entries),
        )

    def _reassemble(self, entry: dict[str, Any]) -> dict[str, Any]:
        envelope = dict(entry["envelope"])
        stored = self.store.read_payload(entry["payload_fingerprint"])
        if stored is not None:
            envelope["raw_value"] = stored
        return envelope

    def quarantine(self) -> list[dict[str, Any]]:
        return self.store.load_quarantine()

    def size(self) -> int:
        return len(self.entries)

    def log_lines(self) -> list[str]:
        return list(self.log.lines)


def apply(operation: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a synthetic local-observation-buffering fixture operation."""
    if operation.get("target_collection", TARGET_COLLECTION) != TARGET_COLLECTION:
        return {"disposition": "refused", "reason": "forbidden_target_collection"}

    op_type = operation.get("operation", "append_sequence")
    directory = Path(operation.get("directory") or _temp_dir(op_type))
    store = BufferStore(directory)
    store.disk_full = bool(operation.get("disk_full", False))
    store.journal_replace_crash = bool(operation.get("journal_replace_crash", False))
    max_records = int(operation.get("max_records", DEFAULT_MAX_RECORDS))
    log = BufferLogSink()
    buffer = ObservationBuffer(store, max_records=max_records, log=log)

    if op_type == "append_sequence":
        results = []
        for envelope in operation.get("records", []):
            result = buffer.append(envelope)
            results.append(
                {
                    "disposition": result.disposition,
                    "reason": result.reason,
                    "observation_id": result.observation_id,
                }
            )
        return _accepted("append_sequence", {
            "results": results,
            "ready_count": buffer._counts()[0],
            "log_contains_payload": _log_contains_payload(log, operation),
        })

    if op_type == "bounded_fill":
        results: list[dict[str, Any]] = []
        for envelope in operation.get("records", []):
            result = buffer.append(envelope)
            results.append({"disposition": result.disposition, "reason": result.reason})
        return _accepted("bounded_fill", {
            "results": results,
            "size": buffer.size(),
            "max_records": max_records,
        })

    if op_type == "full_disk_append":
        for envelope in operation.get("prior_records", []):
            buffer.append(envelope)
        store.disk_full = True
        result = buffer.append(operation.get("record", {}))
        return _accepted("full_disk_append", {
            "disposition": result.disposition,
            "reason": result.reason,
            "size_after": buffer.size(),
            "prior_size": len(operation.get("prior_records", [])),
        })

    if op_type == "atomic_write_crash":
        for envelope in operation.get("prior_records", []):
            buffer.append(envelope)
        store.journal_replace_crash = True
        result = buffer.append(operation.get("record", {}))
        reloaded = ObservationBuffer(BufferStore(directory), max_records=max_records)
        return _accepted("atomic_write_crash", {
            "disposition": result.disposition,
            "reason": result.reason,
            "size_after_reload": reloaded.size(),
            "prior_size": len(operation.get("prior_records", [])),
        })

    if op_type == "truncate_and_recover":
        for envelope in operation.get("records", []):
            buffer.append(envelope)
        truncate_fingerprint = operation.get("truncate_fingerprint")
        if not truncate_fingerprint and buffer.entries:
            truncate_fingerprint = buffer.entries[-1]["payload_fingerprint"]
        payload_dir = store.payload_dir
        if truncate_fingerprint:
            target = payload_dir / truncate_fingerprint
            if target.exists():
                target.write_text("TRUNCATED", encoding="utf-8")
        report = ObservationBuffer(store, max_records=max_records).recover()
        return _accepted("truncate_and_recover", {
            "restored_in_flight": report.restored_in_flight,
            "quarantined": report.quarantined,
            "ready_count": report.ready_count,
            "quarantine_reasons": list(report.quarantine_reasons),
        })

    if op_type == "dequeue_crash_recover":
        for envelope in operation.get("records", []):
            buffer.append(envelope)
        dequeued = buffer.dequeue()
        crashed_buffer = ObservationBuffer(BufferStore(directory), max_records=max_records)
        report = crashed_buffer.recover()
        redelivered = crashed_buffer.dequeue()
        return _accepted("dequeue_crash_recover", {
            "dequeued_id": dequeued.observation_id,
            "restored_in_flight": report.restored_in_flight,
            "redelivered_id": redelivered.observation_id,
            "redelivered_envelope_has_raw": isinstance(
                redelivered.envelope, dict
            )
            and "raw_value" in redelivered.envelope,
        })

    if op_type == "ack_flow":
        for envelope in operation.get("records", []):
            buffer.append(envelope)
        dequeued = buffer.dequeue()
        ack_result = buffer.ack(dequeued.observation_id or "")
        unknown_ack = buffer.ack("00000000-0000-4000-8000-000000000000")
        report = ObservationBuffer(BufferStore(directory), max_records=max_records).recover()
        return _accepted("ack_flow", {
            "ack_disposition": ack_result.disposition,
            "unknown_ack_disposition": unknown_ack.disposition,
            "quarantined": report.quarantined,
            "size_after": ObservationBuffer(BufferStore(directory), max_records=max_records).size(),
        })

    if op_type == "minimized_raw":
        for envelope in operation.get("records", []):
            buffer.append(envelope)
        journal = buffer.store.load_journal()
        dedupe_fingerprints = {e["payload_fingerprint"] for e in journal}
        payload_files = sorted(p.name for p in buffer.store.payload_dir.iterdir())
        dequeued = buffer.dequeue()
        return _accepted("minimized_raw", {
            "journal_entries": journal,
            "distinct_fingerprints": len(dedupe_fingerprints),
            "payload_file_count": len(payload_files),
            "journal_has_raw_value": any("raw_value" in e["envelope"] for e in journal),
            "dequeued_has_raw": isinstance(dequeued.envelope, dict)
            and "raw_value" in dequeued.envelope,
        })

    if op_type == "no_payload_logs":
        for envelope in operation.get("records", []):
            buffer.append(envelope)
        buffer.dequeue()
        buffer.recover()
        return _accepted("no_payload_logs", {
            "log_contains_payload": _log_contains_payload(log, operation),
            "log_lines": buffer.log_lines(),
        })

    if op_type == "invalid_record":
        result = buffer.append(operation.get("record", None))
        return _accepted("invalid_record", {
            "disposition": result.disposition,
            "reason": result.reason,
        })

    if op_type == "already_buffered":
        first = buffer.append(operation.get("record", {}))
        second = buffer.append(operation.get("record", {}))
        return _accepted("already_buffered", {
            "first": {"disposition": first.disposition, "observation_id": first.observation_id},
            "second": {"disposition": second.disposition, "observation_id": second.observation_id},
            "size": buffer.size(),
        })

    return {"disposition": "refused", "reason": "unknown_operation"}


def _accepted(op: str, fields: dict[str, Any]) -> dict[str, Any]:
    return {
        "disposition": "accepted",
        "reason": "ok",
        "operation": op,
        "record": {
            "contract_version": CONTRACT_VERSION_STR,
            "collection": TARGET_COLLECTION,
            "buffer_result": fields,
        },
    }


def _log_contains_payload(log: BufferLogSink, operation: dict[str, Any]) -> bool:
    marker = str(operation.get("payload_marker", ""))
    if not marker:
        return False
    return any(marker in line for line in log.lines)


def _temp_dir(op: str) -> str:
    import tempfile

    base = Path(tempfile.gettempdir()) / "uad-buffer-fixtures"
    base.mkdir(exist_ok=True)
    return str(base / f"{op}-{uuid.uuid4().hex[:12]}")
