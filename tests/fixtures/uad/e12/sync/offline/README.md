# E12-15 Synthetic Offline Synchronization Fixtures (`UAD-E12-WP15-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E12-WP15-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP15-T01-ST01.md) (#931), enforcing the contract in `docs/architecture/contracts/e12-15-sync-offline.md` against `services/ingest/sync/offline/offline_sync.py`.

## Files

- `cases.json`: Canonical synthetic scenarios covering offline restart (`snapshot`/`restore`, sequence continuation, interrupted drain resume, revocation survival), wall-clock jumps (`observed_at` and batch `sequence` preservation across backward and forward jumps), capacity exhaustion (`max_records` and `max_spool_bytes` fail-closed behavior and post-drain recovery), revoked upload handling (`discard` and `block` policies), and idempotent reconnect drain (same-digest skip vs. updated-digest upload).
- `negative-controls.json`: Synthetic negative controls verifying unknown `revocation_action` rejection, missing/empty required field rejection without state mutation, fail-closed capacity exhaustion with zero eviction, zero upload of revoked device records (even across offline restart), immediate drain halt on uplink error or non-ack response, and encrypted-at-rest payloads with zero leaked secrets or key material.

All identifiers, digests, timestamps, and payloads are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
