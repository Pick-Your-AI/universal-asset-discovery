# E13-21 Synthetic API Integration Test Fixtures (`UAD-E13-WP21-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, pinned coverage gap report, and negative controls for [UAD-E13-WP21-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP21-T01-ST01.md) (#1039), verifying the contract in `docs/architecture/contracts/e13-21-testing-integration.md` against the parent `UAD-E13-WP21-T01` harness module `services/api/testing/integration/testing_integration.py`.

## Files

- `cases.json`: Synthetic multi-step integration journeys (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) with explicit per-step expected outcomes and the pinned `expected_gaps` report:
  - `two-tenant-journey`: Synthetic two-tenant journey (tenants `A` and `B`, owners, member, device enrollment/redeem, ingest, receipt isolation, device listing, cross-tenant denials, catalog reads, anonymous refusals).
  - `invalid-receipt-replay`: First delivery, identical replay (`duplicate: 2`), changed content conflict (`conflict: 2`), unsupported batch version (`400 unsupported_batch_version`), unknown receipt (`404 UAD_RESOURCE_NOT_FOUND`), enrollment revoke, and replay after revoke (`401 UAD_AUTH_UNAUTHENTICATED`).
  - `revoke`: Enrollment, redeem, ingest before revoke, terminal revoke, ingest after revoke (`401`), re-redemption after revoke (`401`), and device removal (`0` devices).
  - `scope-drift`: Owner demotion to member, stale admin token refused (`403 UAD_AUTH_FORBIDDEN`), missing route scope (`403`), missing catalog scope (`403`), session revocation, and revoked session refused (`401`).
  - `leave`: Active member reads devices (`200`), member leaves, member refused on devices (`403`) and membership roster (`403`).
  - `supplementary_journeys`: Additional synthetic scenarios exercising clock advance past enrollment TTL (`enrollment-ttl-expiry`).
- `negative-controls.json`: Synthetic negative controls verifying policy removal detection, response validation removal detection, split-brain leave/revoke authority disagreement detection, OpenAPI scope drift detection, coverage gap pin sensitivity, adapter necessity checks, indistinguishable `404` anti-enumeration, malformed/expired bearer token refusals, and cross-device ingest refusals.

All tenant IDs, subject IDs, session IDs, device IDs, and bearer/enrollment tokens are strictly synthetic (`"synthetic": true`). Signing keys and cursor secrets are generated ephemerally in memory via `secrets.token_bytes` at test execution time.
