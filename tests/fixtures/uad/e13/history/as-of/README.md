# E13-15 Synthetic Historical Query Fixtures (`UAD-E13-WP15-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP15-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP15-T01-ST01.md) (#1027), verifying the contract in `docs/architecture/contracts/e13-15-history-as-of.md` against the parent `UAD-E13-WP15-T01` reference module `services/api/history/as-of/history_as_of.py`.

## Files

- `cases.json`: Canonical synthetic `as_of` and `observed_window` cases (`synthetic: true`) covering:
  - **Same observation time ingested late**: same `observed_at` across independent sources with late ingestion, `known_at = valid_at` default immutability, explicit `known_at` before/after late arrival, `same_instant_disagreement`, `changed_since_valid_at` / `known_at_valid_at` / `changed_by`, deterministic `#1021` tie-breaking when `observed_at` and `ingested_at` match, late revision corrections (`revision: 2`), late corrections moving `observed_at` past `valid_at` (value revert and null retraction), and `observed_at: null` exclusion (`unknown_observed_time`).
  - **Timezone boundaries**: non-UTC input offsets (`+01:00`, `-05:00`, `+05:30`, `-10:00`) crossing UTC day/month boundaries, one-minute-before and exact-instant boundary checks, and UTC `Z` normalization in all output evidence timestamps.
  - **UTC range tests**: `[start, end)` half-open window inclusion/exclusion, `late_for_window` (`ingested_at >= end` including exact `end` boundary), `known_at` default (`server_now`) vs explicit `known_at`, preserved superseded revisions (`is_current: false`, `superseded_by`), 1970 epoch lower bound, 366-day max window boundary, attribute filtering, and multi-tenant isolation.
- `negative-controls.json`: Synthetic negative controls covering:
  - Explicit-offset, invalid-calendar-date, invalid-offset, out-of-range (`< 1970` and `> 9999`), future-timestamp, reversed/empty-window, and `> 366`-day window refusals (`400 UAD_REQ_INVALID_FORMAT`).
  - Authorization, plane-isolation, and anti-enumeration controls (`403 UAD_AUTH_TENANT_MISMATCH`, `403 UAD_AUTH_FORBIDDEN`, byte-identical `404 UAD_RESOURCE_NOT_FOUND` for foreign vs unknown devices).
  - Source-mutation negative controls verifying that removing any single contract invariant from a copy of `history_as_of.py` causes the targeted fixture case to fail.

All tenant IDs, device IDs, source IDs, timestamps, and values are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
