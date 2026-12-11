# E13-09 Synthetic Hardware Catalog API Fixtures (`UAD-E13-WP09-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP09-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP09-T01-ST01.md) (#989), enforcing the contract in `docs/architecture/contracts/e13-09-catalog-hardware.md` against `services/api/catalog/hardware/hardware_catalog_api.py` and `schemas/hardware-catalog/universal-hardware-catalog-model/hardware_catalog.py`.

## Files

- `cases.json`: Canonical synthetic catalog dataset (`"synthetic": true`, validated by `hardware_catalog_api.load_fixture` and `HardwareCatalogStore`) and request cases with explicit expected outputs covering:
  - read-only shared-catalog-plane index and capability declaration (`unit_data: "denied"`, explicit unknown fields);
  - product and revision pagination with HMAC-SHA256 signed keyset cursors bound to resource and filters;
  - equal product titles across distinct vendors remaining separate products;
  - ambiguous revisions served explicitly (`evidenced` revisions `A0`/`B1` alongside an explicit `unresolved` revision with `revision_label: null` and `revision_ambiguity.unit_assignment: "never assigned by this API"`);
  - explicit unknown specifications (`present: true, value_status: "unknown", value: null` for recorded unknowns and `present: false, value_status: "unknown", value: null, id: null, evidence: []` for projected absent specs);
  - traceable `published`, `measured`, and `unknown` specification edges with `synthetic` and `cleared` (with `terms`) provenance;
  - governed identifier resolution (`pci`, `usb`, `smbios_product`) to product and revision subjects, plus collector-principal read access.
- `negative-controls.json`: Synthetic negative controls verifying:
  - unit-serial and physical-unit schema rejection at dataset load (`leak:` errors on `unit_serial`, `board_serial_number`, `serial_number`, `device_id`, `tenant_id`, `mac_address`, `raw_value`, `smbios_uuid`, etc.);
  - physical-unit query parameter rejection (`400 UAD_REQ_INVALID_FORMAT`) across endpoints;
  - fail-closed response leak guard (`500 UAD_INTERNAL`) and rights-cleared evidence enforcement (`not_cleared`, `unknown`, missing `terms`, empty evidence);
  - ambiguous-revision and unknown-spec dataset schema rejection (guessed label on unresolved revision, second unresolved revision, non-null value on unknown spec, mismatched evidence kind, missing required category spec, unknown spec name, wrong unit, ambiguous vendor alias);
  - shared-catalog-plane tenant isolation (`403 UAD_AUTH_TENANT_MISMATCH`), scope/method authorization (`403 UAD_AUTH_FORBIDDEN`), identifier format validation, cursor tampering/cross-resource/cross-filter rejection (`400 UAD_REQ_INVALID_CURSOR`), and non-synthetic fixture rejection.

All vendors, products, revisions, identifiers, specifications, UUIDs, and timestamps are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
