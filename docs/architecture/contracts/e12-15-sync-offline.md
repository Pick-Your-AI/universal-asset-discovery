# E12-15 Offline Sync Spool Contract (`UAD-E12-WP15-T01`)

- **Issue:** [#907](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/907)
- **Implementation:** `services/ingest/sync/offline/`
- **Fixture:** `services/ingest/sync/offline/sync-offline-fixtures.json` (synthetic only, zero secrets)
- **Depends on:** [buffer contract](../../../packages/uad_buffer/observation_buffer.py) (#859), [dedup idempotency](../../../services/ingest/dedup/idempotency/) (#860)

## 1. Purpose

While the uplink is down, ingest observations are written to a bounded, encrypted local spool. After reconnect, the spool drains in the original batch order, idempotently, preserving device UUID and observed time. Revocation discards or blocks according to policy.

## 2. Bounds and encryption

<!-- BEGIN bounds -->
| Bound | Value |
| --- | --- |
| max records | `3` (fixture); production value configurable |
| max spool bytes | `262144` |
| payload at rest | encrypted via an injectable cipher |
| cipher in fixtures | never — the synthetic XOR cipher lives in code only, marked test-only |
<!-- END bounds -->

## 3. Preservation rules

<!-- BEGIN preservation -->
- `device_uuid` is carried verbatim into every upload envelope.
- `observed_at` is carried verbatim; a wall-clock jump never rewrites or reorders it.
- Batch order is the spool `sequence`; draining always walks sequences ascending.
- Snapshot/restore rebuilds the same records with the same sequences.
<!-- END preservation -->

## 4. Drain and revocation

<!-- BEGIN drain -->
- Reconnect drain uploads in sequence order and stops on the first uplink failure, keeping the remainder spooled.
- Idempotency: before upload, the server is checked with `(device_uuid, source_namespace, source_id, source_record_id)` + payload digest; already-held records are skipped, never duplicated.
- Revocation policy `discard` removes spooled records for the revoked device; policy `block` keeps them but refuses upload.
- Capacity exhaustion fails closed (`spool_full`) — no silent drops, no eviction.
<!-- END drain -->

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q services/ingest/sync/offline/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
