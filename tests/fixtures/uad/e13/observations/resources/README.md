# E13-08 Synthetic Observation & Receipt Read Fixtures (`UAD-E13-WP08-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP08-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP08-T01-ST01.md) (#987), enforcing the contract in `docs/architecture/contracts/e13-08-observations-resources.md` against `services/api/observations/resources/observation_read_service.py` and `observation_read_models.py`.

## Files

- `cases.json`: Canonical synthetic cases (validated by `observation_read_service.load_fixture`) covering redacted normalized observations (`observed`, `partial` with null `observed_at`, `conflicting` with null `value_display`, `unknown`, and catalog-matched observations), metadata-only mixed-success and single-status ingest receipts, missing/cross-tenant `404 UAD_RESOURCE_NOT_FOUND` parity, unauthorized principal/scope/raw/execution denials, and cursor pagination.
- `negative-controls.json`: Synthetic negative controls verifying indistinguishable missing and cross-tenant `404 UAD_RESOURCE_NOT_FOUND` responses, fail-closed authentication/scope/collector/write denials, tenant-override and plane-boundary rejections, raw payload redaction and forbidden raw/execution query flags, non-coercion of conflicting facts and non-invention of `observed_at`, opaque cursor scope/tamper/expiry rejections, query/path validation errors, and invalid store/fixture rejections.

All tenants, devices, observations, receipts, principals, serials, hostnames, and timestamps are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
