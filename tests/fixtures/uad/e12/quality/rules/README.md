# E12-18 Synthetic Data Quality Validation Fixtures (`UAD-E12-WP18-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E12-WP18-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP18-T01-ST01.md) (#937), enforcing the contract in `docs/architecture/contracts/e12-18-quality-rules.md` against `services/ingest/quality/rules/quality_rules.py`.

## Files

- `cases.json`: Canonical synthetic cases covering the golden quality report (missing times, different units, unresolved conflicts, multi-source/version bucketing), strict separation of `missing` / `unknown` / `invalid` states, ISO-8601 timezone timestamp validation, per-bucket unit conflict detection without unit coercion, unresolved conflict counting, and threshold flagging with `evidence_dropped == 0`.
- `negative-controls.json`: Synthetic negative controls verifying zero input mutation or unit coercion, zero evidence dropping under strict thresholds, zero merging of `unknown`/`missing`/`invalid` counts, zero invention of missing timestamps, zero auto-resolution of conflicting observations, order invariance/determinism, and rejection of blank `collector_version` as `invalid`.

All identifiers, device UUIDs, timestamps, and payloads are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
