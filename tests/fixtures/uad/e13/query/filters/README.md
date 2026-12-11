# E13-13 Synthetic Query Filtering Fixtures (`UAD-E13-WP13-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP13-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP13-T01-ST01.md) (#997), enforcing the allowlisted typed filter grammar contract in `docs/architecture/contracts/e13-13-query-filters.md` against `services/api/query/filters/query_filters.py` (`UAD-E13-WP13-T01`, #972).

## Files

- `cases.json`: Canonical synthetic cases covering empty filters, combined UTC bounds (`observed_at`, `ingested_at`) with `category`, `status`, and `source`, deterministic ordering across input permutations, explicit `_eq` vs bare filter keys, equal-instant and fractional-second UTC bounds, malformed ranges (inverted bounds, naive timestamps, non-UTC offsets, invalid calendar dates, unparseable strings), unsupported operators, unknown filters, invalid enum/string values, and invalid filter keys.
- `negative-controls.json`: Synthetic negative controls verifying exhaustive malformed-range rejection, per-filter unsupported-operator matrix enforcement, fail-closed rejection of unknown and sensitive unallowlisted fields, value/type boundary enforcement, combined-filter atomicity (no partial success), and `ParsedFilters` / `ParsedFilter` immutability and canonical serialization.

All filter inputs, timestamps, identifiers, and payloads are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
