# uad_agent_rollback

Agent rollback for the UAD agent runtime (E03-WP14, issue #318): returns to the last known signed agent while preserving compatible queued data, provenance and consent. The rollback transaction is journaled and crash-safe; incompatible records are quarantined, never deleted.

## Usage

```python
from uad_agent_rollback import MockTransport, QueueRecord, RollbackJournal, RollbackManager

journal = RollbackJournal(state="stable", active_version="1.5.0")
manager = RollbackManager(MockTransport(), journal)
manager.install("2.0.0")
manager.enqueue(QueueRecord("r1", "2.0.0", {"gpu": "synthetic"}, provenance=("bastet-v2",), consent_event_id="c1"))
manager.commit()
outcomes = manager.drain()  # [acked ...]
```

## Transaction

```
stable --install(v)--> installing --commit--> committed
                          |
                          +-- crash --> recover() --> rolled_back (active unchanged)
```

- `install` fails closed on unknown/unparseable versions, on a missing last known signed agent, and out of state.
- During `installing`, records are judged against the candidate version (pre-commit sends are allowed); after commit/rollback they are judged against the active agent.
- `drain` sends each queued record at most once: ids in `sent_ids` are skipped (`duplicate_skipped`), transient failures stay queued, and incompatible records move to `quarantine` with an explicit reason — nothing is deleted.
- `recover(journal_dict)` rebuilds the manager from a persisted journal; an `installing` journal rolls back to the last signed agent, quarantines incompatible queued records, keeps compatible ones queued and preserves `sent_ids` so recovery never re-sends an acked record.

Compatibility rule (`is_compatible`): the producing version must share the active version's major and be no newer. Records keep their `provenance` chain and `consent_event_id` in every state, including quarantine.
