# E12-08 Synthetic Duplicate Detection Fixtures (`UAD-E12-WP08-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for
[UAD-E12-WP08-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP08-T01-ST01.md) (#917),
exercising the semantic duplicate flagging contract in
`docs/architecture/contracts/e12-08-dedup-similarity.md` against the parent
`UAD-E12-WP08-T01` (#860) implementation at
`services/ingest/dedup/similarity/dedup_similarity.py`.

## Files

- `scenarios.json`: Executable contract scenarios formatted for
  `dedup_similarity.run_fixture()`, covering:
  - Identical delivery replays (including canonical JSON key reordering)
  - Repeated timestamped snapshots vs. same-timestamp rebroadcasts
  - Conflicting source values across independent collectors
  - Divergent payloads sharing a source record ID
  - Corroboration without confidence inflation across upstream relay groups
  - Unknown/omitted `observed_at` timestamps remaining countable observations
  - Raw formatting differences with identical `normalized_value`
  - Tenant, device, and subject isolation
  - Explicit unknown (`null`) vs. `0` / `false` distinction
- `negative-controls.json`: Synthetic negative controls covering:
  - Mutation controls (weakened implementations that drop semantic duplicates,
    count rebroadcasts, inflate correlated confidence, treat `null` timestamps
    as rebroadcasts, overwrite divergent payloads, or leak across tenants)
  - Boundary and rejection controls (blank identifiers, missing required
    envelope keys, non-object payloads)
  - Integrity controls (forged payload `idempotency_key`, post-ingest caller
    mutation, zero/false/empty/`null` non-coercion)

All tenant, source, device, and record identifiers are synthetic
(`"synthetic": true`), with zero live credentials or real device telemetry.
