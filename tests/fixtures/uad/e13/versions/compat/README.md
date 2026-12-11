# E13-17 Synthetic API Versioning & Compatibility Fixtures (`UAD-E13-WP17-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E13-WP17-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP17-T01-ST01.md)
(#1031), enforcing the contract in
`docs/architecture/contracts/e13-17-versions-compat.md` against
`services/api/versions/compat/versions_compat.py`.

## Files

- `cases.json`: Canonical synthetic API versioning compatibility scenarios covering:
  - `negotiation`: Known contract version negotiation (`1.0.0`, `1.1.0`) and
    breaking sunset version negotiation (`0.9.0`) returning explicit migration
    metadata (`0.9.0` -> `1.0.0`, `name` -> `device_name`).
  - `golden_prior_payload`: Golden `1.0.0` payloads (minimal, with `status: "active"`,
    `status: "stale"`) validated against both prior (`1.0.0`) and current (`1.1.0`)
    contracts.
  - `golden_current_payload`: Golden `1.1.0` payloads with additive fields
    (`device_label` and extra additive fields) validated against `1.1.0` and
    backward-compatible validation against prior `1.0.0` clients (sorted
    `ignored_additive_fields`).
  - `enum_extension`: Positive validation of the `1.1.0` extended enum value
    (`status: "deleted"`) against `1.1.0` clients (both with and without additive
    fields).
  - `sunset_migration`: Migration of `0.9.0` payloads (`name` -> `device_name`),
    preserving extra fields and passing subsequent `1.0.0` and `1.1.0` validation.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior for:
  - `unknown_negotiation`: Unknown versions (`9.9.9`, `2.0.0`, `1.2.0`, `0.8.0`),
    empty/whitespace strings, and non-canonical prefixes/suffixes (`v1.0.0`,
    `1.0.0-alpha`).
  - `enum_extension`: Prior `1.0.0` client rejecting `status: "deleted"` with
    `unknown_enum` (both alone and alongside additive fields), plus `1.1.0` client
    rejecting unrecognized enum values, empty strings, and `null`.
  - `payload_validation`: Rejecting `validate_payload` calls targeting sunset
    (`0.9.0`) or unknown (`9.9.9`) versions with `unknown_version`.
  - `sunset_migration`: Rejecting `migrate_payload` calls for non-sunset or
    unknown versions (`1.0.0`, `1.1.0`, `9.9.9`) with `no_migration_defined`.
  - `module_mutation`: In-memory mutation controls proving that dropping sunset,
    unknown, additive-sorting, enum-check, or field-map guards in
    `versions_compat.py` is detected.

All device identifiers, names, labels, and payloads are strictly synthetic
(`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
