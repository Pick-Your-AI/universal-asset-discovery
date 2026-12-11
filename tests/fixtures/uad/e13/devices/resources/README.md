# E13-06 Synthetic Device Resource Fixtures (`UAD-E13-WP06-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP06-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP06-T01-ST01.md) (#983), enforcing the contract in `docs/architecture/contracts/e13-06-devices-resources.md` against `services/api/devices/resources/device_resource_service.py` and `device_resource_models.py`.

## Files

- `cases.json`: Canonical synthetic cases covering two tenant device lists (`tenant_alpha`, `tenant_beta`, plus `tenant_empty`), duplicate `display_name` values across and within tenants disambiguated by immutable device UUID, status distinction across `online`, `unobserved` (both no-observation and missing-`observed_at` with `ingested_at`), and `offline` (stale last observation beyond `stale_after_seconds`), deleted/revoked/expired enrollment exclusion, and keyset cursor pagination.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed UUID ownership rebind refusal (`UAD_REQ_DEVICE_UUID_REBOUND`), cross-tenant cursor replay rejection, cross-resource and wrong-secret/tampered/malformed/expired/future cursor rejection (`UAD_REQ_INVALID_CURSOR`), invalid page limit rejection (`UAD_REQ_INVALID_LIMIT`), missing `observed_at` never coerced from `ingested_at`, deleted/revoked/expired enrollment exclusion, and canonical envelope hygiene (no raw payloads or credentials).

All tenants, device UUIDs, enrollment IDs, observation envelopes, timestamps, and cursor secrets are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
