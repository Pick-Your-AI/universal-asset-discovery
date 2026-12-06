# E12-14 Dead-Letter Queue Contract (`UAD-E12-WP14-T01`)

- **Issue:** [#906](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/906)
- **Implementation:** `services/ingest/queue/dead-letter/`
- **Fixture:** `services/ingest/queue/dead-letter/dead-letter-fixtures.json` (synthetic only, zero secrets)
- **Depends on:** [retry policy](e12-13-queue-retry.md) (#905)
- **Grounding:** research brief W17 (`/tmp/uad-research-w17-ingest-dlq-backfill.md`)

## 1. Purpose

Exhausted or malformed ingest items — schema violations, integrity/digest failures, retry budget exhaustion — are quarantined in a dead-letter store behind scoped access. The store is separate from live queues and raw envelopes, keeps bounded redacted payloads, and preserves routing context plus the failure reason.

## 2. Access matrix

<!-- BEGIN access -->
| Role | review | requeue |
| --- | --- | --- |
| tenant_admin | yes | yes |
| operator | yes | no |
| (any other role) | no | no |
<!-- END access -->

Denied access fails closed with a generic 403; unknown roles hold no rights.

## 3. Quarantine record

Every record carries the routing context `(tenant_id, device_id, source_namespace, source_id, source_record_id)`, the failure `reason`, the `last_error_code`, a `payload_digest`, `attempts_used`, and `dead_lettered_at`. The raw payload is never stored: it is replaced by `[REDACTED]`, its size is capped at `262144` bytes (over-cap records are flagged `payload_over_cap` and still quarantined).

## 4. Requeue rules

<!-- BEGIN requeue -->
| Rule | Behavior |
| --- | --- |
| authorization | requeue requires the `requeue` right plus an operator-approved workflow |
| correction required | the correction digest must differ from the stored payload digest |
| replay without correction | denied (`replay_without_correction`), item stays quarantined |
| new attempt record | every authorized requeue increments `requeue_attempts` and creates a fresh attempt id |
| idempotency | the stable key `(tenant_id, device_id, source_namespace, source_id, source_record_id)` is preserved |
| bounded recovery | at most `3` requeue attempts; further replays deny (`bounded_recovery_exceeded`) |
| cross-tenant | requeue of another tenant's record denies with the same reason as not-found |
<!-- END requeue -->

## 5. Redacted audit

Audit events carry only `record_id`, `tenant_id`, `action`, and `at` — payload-free, digest-free, credential-free. Quarantined items never re-enter normalization automatically.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q services/ingest/queue/dead-letter/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
