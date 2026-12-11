# E12-19 Synthetic Ingestion Observability Fixtures (`UAD-E12-WP19-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E12-WP19-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP19-T01-ST01.md) (#939), enforcing the contract in `docs/architecture/contracts/e12-19-observability-metrics.md` against `services/ingest/observability/metrics/ingest_metrics.py`.

## Files

- `cases.json`: Synthetic scenarios runnable via `ingest_metrics.run_fixture()` plus structured verification cases covering stage counters, derived rates (throughput, duplicate, validation failure, dead-letter), stage lag histogram bucketing and negative-duration clamping, receipt-correlated HMAC trace IDs without exporting raw receipt IDs, closed-set label folding (`other`), `MAX_SERIES` (`256`) enforcement with `series_overflow`, and error scrubbing/truncation (`<= 120` chars).
- `negative-controls.json`: Synthetic negative controls verifying fail-closed refusal of forbidden per-device/tenant/receipt label keys, refusal of unknown `stage` and `outcome` values, series-cap enforcement under valid-label expansion, detection of unscrubbed PII/credentials/digests in spans, detection of disallowed span attributes, detection of out-of-set or identifying metric labels, detection of oversized snapshots, failure of fixture validation when scrubbing is disabled, and absence of raw receipt IDs in snapshots.

All receipt IDs, trace keys, timestamps, UUIDs, emails, IP addresses, digests, and error strings are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
