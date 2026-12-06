# E03-WP14: Agent Rollback

Contract for `UAD-E03-WP14-T01` ([#318](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/318)). Returns the agent to the last known signed version while preserving compatible queued data, provenance and consent. The rollback transaction is journaled and crash-safe; incompatible records are quarantined for recovery, never deleted.

> **Path note:** the deliverable path `packages/agent-runtime/agent-rollback/` holds a pointer README only — hyphenated directories under `packages/` must not contain Python modules. The real stdlib package is `packages/uad_agent_rollback/` (`agent_rollback.py`, `tests/`, `README.md`).

## 1. Rollback transaction

```
stable --install(v)--> installing --commit--> committed
                          |
                          +-- crash --> recover() --> rolled_back (active unchanged)
```

- `install(candidate)` fails closed on unknown/unparseable versions, when no last known signed agent exists, when the candidate equals the active version, and out of state.
- During `installing`, queued records are judged against the **candidate** version (pre-commit sends are allowed); after commit/rollback they are judged against the **active** agent.
- `drain()` sends each queued record at most once: ids already in `sent_ids` are skipped (`duplicate_skipped`), incompatible records (after commit/rollback) move to `quarantine` with an explicit reason, and the ordered drain stops at the first transient failure — that record and everything after it stays queued for a later drain.
- `RollbackJournal.to_dict/from_dict` persists every field — state, active/candidate versions, queued records (payload, provenance, consent), `sent_ids` and quarantine — so recovery restores the exact queue.

## 2. Crash recovery (after install, before commit)

`recover(transport, journal_dict)` rebuilds the manager; an `installing` journal means the crash happened after install and before commit, so the last signed agent was never replaced:

1. state → `rolled_back`, `candidate_version` → `None`, `active_version` stays the last signed agent;
2. queued records incompatible with the active agent are **quarantined** (`incompatible_with_agent:<version>`) — never deleted, provenance and consent intact;
3. compatible records stay queued; `sent_ids` is preserved, so recovery never re-sends an acked record (no duplicate send).

Compatibility rule (`is_compatible(active, produced_by)`): the producing version must share the active version's major and be no newer; unknown version tokens are incompatible.

## 3. Fixture cases (`tests/fixtures/planning/e03/agent-rollback.json`)

| Case | Asserts |
| --- | --- |
| `rb-01-happy-path` | install → enqueue → commit → drain: both records acked exactly once, state `committed`, active 2.0.0 |
| `rb-02-crash-recovery-no-duplicate-send` | pre-commit drain acks r1, transient-fails r2; recovery from the journal rolls back to 1.5.0, quarantines r2 (`incompatible_with_agent:1.5.0`), resumes r3 (1.4.0) with final sends `["r1", "r3"]` — no duplicate |
| `rb-03-quarantine-preserves-provenance-and-consent` | 2.1.0 record quarantined with provenance `["bastet-v2.1"]` and consent `c9`; payload intact; nothing deleted |
| `rb-04-fail-closed-guards` | unknown version, out-of-state commit, same-version install and missing-signed-agent install all raise `AgentRollbackError` |

## 4. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_agent_rollback/
```

Runs the full table-driven suite offline on synthetic data only.
