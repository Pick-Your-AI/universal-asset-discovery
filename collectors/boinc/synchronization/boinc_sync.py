"""Passive BOINC UAD-store synchronization contract (#374).

Synchronize observations to the UAD store only — idempotent (observation ID +
source namespace), bounded (batch ceiling), and consent-aware (opt-out before
upload is skipped). The checkpoint records explicitly ACKed observations so a
replay re-syncs only un-ACKed data. This adapter never contacts BOINC projects
and never synchronizes client state. Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

DEFAULT_NAMESPACE = "boinc"
DEFAULT_MAX_BATCH = 100

#: Operations the passive sync adapter must never perform.
FORBIDDEN_OPERATIONS = frozenset(
    {"contact_project", "project_attach", "sync_client_state", "run_benchmarks", "set_run_mode"}
)


@dataclass(frozen=True)
class SyncResult:
    """Outcome of one bounded, idempotent, consent-aware sync pass."""

    synced: tuple[str, ...]      # observation IDs newly uploaded and ACKed
    skipped: tuple[str, ...]     # opted out before upload
    duplicates: tuple[str, ...]  # already ACKed (idempotent)
    bounded: bool                # True when the batch ceiling truncated the pass
    contacted_projects: tuple[str, ...] = ()


@dataclass
class SyncCheckpoint:
    """Checkpoint of explicitly ACKed observation IDs within one namespace."""

    namespace: str = DEFAULT_NAMESPACE
    acked: set[str] = field(default_factory=set)

    def contains(self, observation_id: str) -> bool:
        return observation_id in self.acked

    def mark_acked(self, observation_id: str) -> None:
        self.acked.add(observation_id)

    def snapshot(self) -> dict:
        return {"namespace": self.namespace, "acked": sorted(self.acked)}

    @classmethod
    def restore(cls, snapshot: dict) -> "SyncCheckpoint":
        return cls(namespace=snapshot.get("namespace", DEFAULT_NAMESPACE),
                   acked=set(snapshot.get("acked", [])))


def sync_observations(
    observations: list[dict],
    *,
    checkpoint: SyncCheckpoint,
    consent: dict[str, bool],
    max_batch: int = DEFAULT_MAX_BATCH,
) -> SyncResult:
    """Synchronize observations to the UAD store; no external contact is made."""
    synced: list[str] = []
    skipped: list[str] = []
    duplicates: list[str] = []
    truncated = False

    for index, observation in enumerate(observations):
        if index >= max_batch:
            truncated = True
            break
        observation_id = observation["observation_id"]
        if not consent.get(observation_id, False):
            skipped.append(observation_id)  # opt-out before upload
            continue
        if checkpoint.contains(observation_id):
            duplicates.append(observation_id)  # duplicated reply: idempotent
            continue
        checkpoint.mark_acked(observation_id)  # explicit ACK
        synced.append(observation_id)

    return SyncResult(
        synced=tuple(synced),
        skipped=tuple(skipped),
        duplicates=tuple(duplicates),
        bounded=truncated,
        contacted_projects=(),
    )
