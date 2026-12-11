# E12-06 Synthetic Source Provenance & Lineage Fixtures (`UAD-E12-WP06-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP06-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP06-T01-ST01.md) (#881), enforcing the contract in `docs/architecture/contracts/e12-06-provenance-lineage.md` against `services/ingest/provenance/lineage/ingest_lineage.py` (#858).

## Files

- `cases.json`: Synthetic round-trip scenarios comparing two competing sources (BOINC vs Folding@home) on the same synthetic device across replay, plus single-record lineage build, verbatim UTC timestamp preservation, canonical SHA-256 digest checks, idempotent merge/replay semantics, and redacted catalog projection attachment.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed rejection and zero mutation/overwrite for missing `observed_at` (never invented), missing required fields, non-UTC/malformed timestamps, timestamp skew (`ingested_at < observed_at`), `payload_sha256` digest mismatches, invalid object types, provenance conflicts on merge/store/projection (prior kept intact), and redaction of unit-specific fields (`device_id`, `raw_reference`) from catalog projections.

All identifiers, timestamps, references, and payloads are strictly synthetic (`"synthetic": true`).
