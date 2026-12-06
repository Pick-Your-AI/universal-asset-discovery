"""Offline sync spool (UAD-E12-WP15-T01, #907).

A bounded, encrypted local spool for ingest observations while the uplink
is down. Every spooled record preserves the device UUID, the observed
time, and the original batch order (sequence); draining after reconnect
replays in order and is idempotent (idempotency key + payload digest
checked against the server before upload). Revocation discards or blocks
according to policy. Capacity exhaustion fails closed without dropping
data. Restart restores the spool from a snapshot; clock jumps never
reorder or rewrite observations.

Standard library only (Python 3.12+). The cipher is injectable; the
default is a clearly-marked synthetic XOR cipher for offline tests only
(never a real key, never in fixtures).
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

POLICY_VERSION = "1.0.0"

#: Synthetic cipher key for offline tests only; real deployments inject a
#: real encrypt/decrypt pair. This is not a credential and never enters
#: fixtures or logs.
SYNTHETIC_CIPHER_KEY = b"synthetic-offline-spool-cipher-32b"

REVOCATION_ACTIONS = frozenset({"discard", "block"})


class SpoolError(Exception):
    """Spool contract violation with a disposition."""

    def __init__(self, disposition: str, audit_reason: str) -> None:
        self.disposition = disposition
        self.audit_reason = audit_reason
        super().__init__(disposition)


class SpoolFullError(SpoolError):
    def __init__(self) -> None:
        super().__init__("spool_full", "capacity_exhausted")


def synthetic_encrypt(data: bytes) -> bytes:
    """Synthetic XOR cipher (offline tests only)."""
    key = SYNTHETIC_CIPHER_KEY
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


synthetic_decrypt = synthetic_encrypt  # XOR is its own inverse


def spool_idempotency_key(record: Mapping[str, Any]) -> tuple[str, ...]:
    """The stable upload key: (device_uuid, namespace, source, record id)."""
    return (
        str(record["device_uuid"]),
        str(record["source_namespace"]),
        str(record["source_id"]),
        str(record["source_record_id"]),
    )


@dataclass(frozen=True)
class SpooledRecord:
    sequence: int
    observation_id: str
    device_uuid: str
    observed_at: str
    source_namespace: str
    source_id: str
    source_record_id: str
    payload_digest: str
    payload_ciphertext: str  # base64
    revoked: bool = False


@dataclass(frozen=True)
class WriteResult:
    disposition: str  # spooled | spool_full | invalid
    reason: str
    sequence: int | None = None


@dataclass(frozen=True)
class DrainResult:
    uploaded: tuple[int, ...]
    skipped_idempotent: tuple[int, ...]
    blocked_revoked: tuple[int, ...]
    discarded_revoked: tuple[int, ...]
    remaining: tuple[int, ...]
    failure: str | None = None


class OfflineSpool:
    """Bounded, encrypted, order-preserving offline spool."""

    def __init__(
        self,
        *,
        max_records: int,
        max_spool_bytes: int,
        revocation_action: str,
        encrypt: Callable[[bytes], bytes] = synthetic_encrypt,
        decrypt: Callable[[bytes], bytes] = synthetic_decrypt,
    ) -> None:
        if revocation_action not in REVOCATION_ACTIONS:
            raise SpoolError("invalid_policy", "revocation_action_unknown")
        self._max_records = max_records
        self._max_spool_bytes = max_spool_bytes
        self._revocation_action = revocation_action
        self._encrypt = encrypt
        self._decrypt = decrypt
        self._records: dict[int, SpooledRecord] = {}
        self._next_sequence = 1

    # --------------------------------------------------------------- spooling

    def write(self, observation: Mapping[str, Any]) -> WriteResult:
        for key in ("observation_id", "device_uuid", "observed_at", "source_namespace",
                    "source_id", "source_record_id", "payload", "payload_digest"):
            if key not in observation or observation[key] in (None, ""):
                return WriteResult("invalid", f"missing:{key}")
        payload_bytes = json.dumps(
            observation["payload"], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if len(self._records) >= self._max_records:
            raise SpoolFullError()
        current_bytes = sum(
            len(base64.b64decode(record.payload_ciphertext)) for record in self._records.values()
        )
        if current_bytes + len(payload_bytes) > self._max_spool_bytes:
            raise SpoolFullError()
        record = SpooledRecord(
            sequence=self._next_sequence,
            observation_id=str(observation["observation_id"]),
            device_uuid=str(observation["device_uuid"]),
            observed_at=str(observation["observed_at"]),
            source_namespace=str(observation["source_namespace"]),
            source_id=str(observation["source_id"]),
            source_record_id=str(observation["source_record_id"]),
            payload_digest=observation.get("payload_digest", ""),
            payload_ciphertext=base64.b64encode(self._encrypt(payload_bytes)).decode("ascii"),
        )
        self._records[record.sequence] = record
        self._next_sequence += 1
        return WriteResult("spooled", "ok", record.sequence)

    def revoke(self, device_uuid: str) -> None:
        for sequence, record in self._records.items():
            if record.device_uuid == device_uuid:
                self._records[sequence] = SpooledRecord(
                    **{**record.__dict__, "revoked": True}
                )

    # ------------------------------------------------------------------ drain

    def drain(
        self,
        upload_fn: Callable[[dict[str, Any]], str],
        *,
        server_has: Callable[[tuple[str, ...], str], bool],
    ) -> DrainResult:
        """Drain in sequence order, idempotently; stop on first failure."""
        uploaded: list[int] = []
        skipped: list[int] = []
        blocked: list[int] = []
        discarded: list[int] = []
        remaining: list[int] = []
        failure: str | None = None
        for sequence in sorted(self._records):
            record = self._records[sequence]
            if record.revoked:
                if self._revocation_action == "discard":
                    discarded.append(sequence)
                    del self._records[sequence]
                    continue
                blocked.append(sequence)
                continue
            key = spool_idempotency_key(record.__dict__)
            if server_has(key, record.payload_digest):
                skipped.append(sequence)
                del self._records[sequence]
                continue
            payload = json.loads(
                self._decrypt(base64.b64decode(record.payload_ciphertext)).decode("utf-8")
            )
            envelope = {
                "device_uuid": record.device_uuid,
                "observed_at": record.observed_at,
                "observation_id": record.observation_id,
                "source_namespace": record.source_namespace,
                "source_id": record.source_id,
                "source_record_id": record.source_record_id,
                "payload_digest": record.payload_digest,
                "payload": payload,
            }
            try:
                response = upload_fn(envelope)
            except Exception as error:  # uplink failure: keep the rest spooled
                failure = type(error).__name__
                remaining = sorted(self._records)
                break
            if response != "ack":
                failure = response
                remaining = sorted(self._records)
                break
            uploaded.append(sequence)
            del self._records[sequence]
        if failure is None:
            remaining = sorted(self._records)
        return DrainResult(
            uploaded=tuple(uploaded),
            skipped_idempotent=tuple(skipped),
            blocked_revoked=tuple(blocked),
            discarded_revoked=tuple(discarded),
            remaining=tuple(remaining),
            failure=failure,
        )

    # --------------------------------------------------------------- snapshot

    def snapshot(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "next_sequence": self._next_sequence,
            "revocation_action": self._revocation_action,
            "records": [
                {
                    "sequence": record.sequence,
                    "observation_id": record.observation_id,
                    "device_uuid": record.device_uuid,
                    "observed_at": record.observed_at,
                    "source_namespace": record.source_namespace,
                    "source_id": record.source_id,
                    "source_record_id": record.source_record_id,
                    "payload_digest": record.payload_digest,
                    "payload_ciphertext": record.payload_ciphertext,
                    "revoked": record.revoked,
                }
                for _, record in sorted(self._records.items())
            ],
        }

    def restore(self, snapshot: Mapping[str, Any]) -> None:
        """Rebuild the spool from a snapshot (offline restart)."""
        self._records = {
            int(entry["sequence"]): SpooledRecord(
                sequence=int(entry["sequence"]),
                observation_id=entry["observation_id"],
                device_uuid=entry["device_uuid"],
                observed_at=entry["observed_at"],
                source_namespace=entry["source_namespace"],
                source_id=entry["source_id"],
                source_record_id=entry["source_record_id"],
                payload_digest=entry["payload_digest"],
                payload_ciphertext=entry["payload_ciphertext"],
                revoked=entry["revoked"],
            )
            for entry in snapshot["records"]
        }
        self._next_sequence = int(snapshot["next_sequence"])
        self._revocation_action = snapshot.get("revocation_action", self._revocation_action)

    def pending(self) -> list[SpooledRecord]:
        return [self._records[sequence] for sequence in sorted(self._records)]


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
