# E12-11 Synthetic Matching Conflict Resolution Fixtures (`UAD-E12-WP11-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP11-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP11-T01-ST01.md) (#923), enforcing the contract in [`docs/architecture/contracts/e12-11-matching-conflicts.md`](../../../../../../docs/architecture/contracts/e12-11-matching-conflicts.md) against `services/ingest/matching/conflicts/matching_conflicts.py`.

## Files

- `cases.json`: Synthetic resolution and store cases covering source disagreement (`confidence_tier`, `source_authority`, `precision`, `freshness` with null timestamp, multi-claim agreement), explicit timestamp ties (equal timestamps and dual-null timestamps), revoked sources (single, multi-claim, and all-sources revoked with append-only preservation), replay reproducibility across arrival permutations, reversible adjudication, user corrections, and tenant isolation.
- `negative-controls.json`: Synthetic negative controls verifying refusal on invalid/duplicate claims, refused adjudications/reverts, uninvolved source revocation, input immutability, and regression detection against weakened policy/tie/revocation/revert behavior.

All tenant IDs, device IDs, claim IDs, digests, and payloads are strictly synthetic (`"synthetic": true`).
