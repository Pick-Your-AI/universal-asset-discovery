# E12-14 Synthetic Dead-Letter Handling Fixtures (`UAD-E12-WP14-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E12-WP14-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP14-T01-ST01.md) (#929), enforcing the contract in `docs/architecture/contracts/e12-14-queue-dead-letter.md` against `services/ingest/queue/dead-letter/dead_letter.py`.

## Files

- `cases.json`: Canonical synthetic cases covering quarantine baseline records (within-cap, exact-cap, over-cap, retry-layer interop), tenant-scoped review and counts, role-gated access matrix (`tenant_admin`, `operator`, denied roles), replay without correction refusal, authorized bounded recovery (attempts `1..3`) with preserved idempotency key, cross-tenant denial without existence leak, and payload-free/digest-free/credential-free redacted audit logs.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed 403 access denial, zero silent replay without correction, zero recovery beyond `max_requeue_attempts` (`3`), zero cross-tenant existence leakage, zero raw payload retention (`[REDACTED]`), zero audit log leakage of digests/payloads/credentials, and rejection of invalid/duplicate quarantine metadata.

All identifiers, digests, timestamps, and payloads are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
