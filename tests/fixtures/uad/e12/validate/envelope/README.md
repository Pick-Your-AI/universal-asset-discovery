# E12-04 Synthetic Envelope Validation Fixtures (`UAD-E12-WP04-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP04-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP04-T01-ST01.md) (#877), enforcing the contract in `docs/architecture/contracts/e12-04-validate-envelope.md` against `services/ingest/validate/envelope/envelope_validator.py`.

## Files

- `cases.json`: Canonical synthetic cases covering valid baselines, clock skew, schema mismatch, malformed envelopes, unknown extensions (envelope, raw, normalized, quality, unregistered source), unsupported schema versions, oversized nested payloads (`depth > 8`), and multi-class error distinction.
- `negative-controls.json`: Synthetic negative controls verifying zero silent coercion (`false`/`0`/`""`/bool), zero timestamp invention, zero unknown-field dropping, zero skew repair, and Phase 1 passive-only rejection.

All identifiers, timestamps, and payloads are strictly synthetic (`"synthetic": true`).
