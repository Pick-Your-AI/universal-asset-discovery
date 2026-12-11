# E12-05 Synthetic Canonical Normalization Fixtures (`UAD-E12-WP05-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP05-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP05-T01-ST01.md) (#879), enforcing the contract in `docs/architecture/contracts/e12-05-normalize-canonical.md` against `services/ingest/normalize/canonical/canonical_normalizer.py`.

## Files

- `cases.json`: Canonical synthetic cases covering:
  - Golden mixed-source outputs (`boinc`, `foldingathome`, `osquery`) for locale-formatted numeric strings (`"3,14"`, `"16 384"`), firmware version strings (`"v1.2.3-beta"`), and unknown-unit numerics (`gpu_flops: 900`, single-segment `custommetric: 42.25`).
  - Typed hardware and software observations across CPU, GPU, memory, storage, system, operating system, firmware, and installed software with unit suffix mapping and float/int precision preservation.
  - Explicit verification states (`verified`, `unverified`, `unknown`) and unrecognized JSON value types.
- `negative-controls.json`: Synthetic negative controls verifying:
  - Zero silent coercion of locale-formatted strings, firmware version strings, unknown units, float precision, or `unknown`/`unavailable`/`restricted` states to `false`/`0`.
  - Zero unit/tenant/serial identity leakage into `catalog_projection` (`user_data` vs `hardware_catalog` / `software_catalog` boundary).
  - Raw payload immutability and isolation of deep-copied raw/normalized fields.
  - Fail-closed error reporting (`invalid_type`, `missing_field`) and projection leak detection.

All identifiers, timestamps, and payloads are strictly synthetic (`"synthetic": true`).
