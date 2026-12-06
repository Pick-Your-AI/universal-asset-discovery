"""Offline operation contract (UAD-E03-WP10-T01, #310).

Ordinary passive collection continues while offline; locally buffered
envelopes keep their order and dedup identity, and stale metadata is shown
explicitly. When connectivity returns, the oldest eligible envelopes
replay first (FIFO), with consent and compatibility rechecked per
envelope. Network refusal and interrupted reconnects stop the replay in
place — order, dedup, and revocation are preserved. Bounded retry backoff
and an explicit stop flow complete the contract. Standard library only
(Python 3.12+); importable with PYTHONPATH=packages.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

CONTRACT_VERSION = "1.0.0"

DEFAULT_RETRY = {"base_seconds": 2.0, "max_attempts": 4, "max_backoff_seconds": 60.0}
DEFAULT_MAX_REPLAY_BATCH = 100


class OfflineOperationError(Exception):
    def __init__(self, disposition: str, audit_reason: str) -> None:
        self.disposition = disposition
        self.audit_reason = audit_reason
        super().__init__(disposition)


def envelope_id(tenant_id: str, device_uuid: str, source_id: str, source_record_id: str) -> str:
    """Stable dedup identity for one envelope."""
    return f"{tenant_id}:{device_uuid}:{source_id}:{source_record_id}"


@dataclass(frozen=True)
class CollectResult:
    status: str  # collected_offline | collected_online
    envelope_key: str
    stale_metadata: bool


@dataclass(frozen=True)
class ReplayResult:
    uploaded: tuple[str, ...]
    skipped_dedup: tuple[str, ...]
    dropped_revoked: tuple[str, ...]
    stopped: bool
    reason: str


@dataclass
class OfflineController:
    """Offline-mode state machine over locally buffered envelopes."""

    max_retry_attempts: int = int(DEFAULT_RETRY["max_attempts"])
    base_backoff_seconds: float = DEFAULT_RETRY["base_seconds"]
    max_backoff_seconds: float = DEFAULT_RETRY["max_backoff_seconds"]
    max_replay_batch: int = DEFAULT_MAX_REPLAY_BATCH

    online: bool = False
    stopped: bool = False
    envelopes: deque[dict[str, Any]] = field(default_factory=deque)
    _seen_keys: set[str] = field(default_factory=set)
    _revoked: set[str] = field(default_factory=set)
    _attempts: int = 0
    _last_metadata: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------- collection

    def collect(
        self,
        observation: Mapping[str, Any],
        *,
        server_metadata: Mapping[str, Any] | None,
    ) -> CollectResult:
        """Ordinary passive collection; allowed online and offline.

        When offline, the envelope is buffered and the latest known (stale)
        metadata is attached explicitly, so consumers always know the
        metadata age.
        """
        for key in ("tenant_id", "device_uuid", "source_id", "source_record_id", "payload"):
            if key not in observation or observation[key] in (None, ""):
                raise OfflineOperationError("invalid_envelope", f"missing:{key}")
        key = envelope_id(
            str(observation["tenant_id"]),
            str(observation["device_uuid"]),
            str(observation["source_id"]),
            str(observation["source_record_id"]),
        )
        if key in self._seen_keys:
            raise OfflineOperationError("duplicate_envelope", "dedup_key_seen")
        self._seen_keys.add(key)
        if self.online:
            return CollectResult("collected_online", key, False)
        if server_metadata is not None:
            self._last_metadata = dict(server_metadata)
        self.envelopes.append({**observation, "envelope_key": key})
        return CollectResult("collected_offline", key, True)

    def stale_metadata(self) -> dict[str, Any]:
        """The latest known metadata, explicitly marked stale while offline."""
        return {**self._last_metadata, "stale": not self.online}

    # ------------------------------------------------------------------ flows

    def revoke(self, device_uuid: str) -> None:
        self._revoked.add(device_uuid)

    def connectivity_changed(self, online: bool) -> None:
        self.online = online
        self._attempts = 0

    def stop(self) -> None:
        """Stop flow: no further uploads this session; order preserved."""
        self.stopped = True

    def retry_delay(self, attempt: int) -> float:
        if attempt >= self.max_retry_attempts:
            return -1.0  # budget exhausted
        return min(self.max_backoff_seconds, self.base_backoff_seconds * (2 ** attempt))

    def replay_oldest(
        self,
        upload_fn: Callable[[dict[str, Any]], str],
        *,
        server_has: Callable[[str], bool],
        consent: Callable[[str, str], bool],
        compatible: Callable[[str], bool],
    ) -> ReplayResult:
        """Replay the OLDEST eligible envelopes first (FIFO).

        Per envelope: consent recheck, compatibility recheck, revocation
        check, dedup check, then upload. A network refusal (exception) or
        incompatibility stops the replay in place; remaining envelopes keep
        their order.
        """
        if not self.online:
            return ReplayResult((), (), (), False, "offline")
        if self.stopped:
            return ReplayResult((), (), (), False, "stopped")
        uploaded: list[str] = []
        skipped: list[str] = []
        dropped: list[str] = []
        batch = 0
        while self.envelopes and batch < self.max_replay_batch:
            envelope = self.envelopes[0]
            key = envelope["envelope_key"]
            device_uuid = str(envelope["device_uuid"])
            if device_uuid in self._revoked:
                dropped.append(key)
                self.envelopes.popleft()
                batch += 1
                continue
            if not consent(str(envelope["tenant_id"]), device_uuid):
                dropped.append(key)  # revocation via consent recheck
                self.envelopes.popleft()
                batch += 1
                continue
            if not compatible(str(envelope.get("collector_version", ""))):
                return ReplayResult(tuple(uploaded), tuple(skipped), tuple(dropped), True, "incompatible")
            if server_has(key):
                skipped.append(key)
                self.envelopes.popleft()
                batch += 1
                continue
            try:
                response = upload_fn(envelope)
            except Exception:
                # Network refusal: stop in place; order preserved.
                self._attempts += 1
                return ReplayResult(tuple(uploaded), tuple(skipped), tuple(dropped), True, "network_refusal")
            if response != "ack":
                self._attempts += 1
                return ReplayResult(tuple(uploaded), tuple(skipped), tuple(dropped), True, "upload_rejected")
            uploaded.append(key)
            self.envelopes.popleft()
            batch += 1
        return ReplayResult(tuple(uploaded), tuple(skipped), tuple(dropped), False, "ok")

    def pending(self) -> list[dict[str, Any]]:
        return list(self.envelopes)


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
