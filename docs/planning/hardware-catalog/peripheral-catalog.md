# Peripheral Catalog Specification (`UAD-E08-WP14-T01`)

- **Issue**: `#592` (`UAD-E08-WP14-T01`), Parent `#570` (`UAD-E08-WP14`), Subtask `#614` (`UAD-E08-WP14-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/peripheral-catalog/schema.v1.json`](../../../schemas/hardware-catalog/peripheral-catalog/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/peripheral-catalog/e08_wp14_peripheral_catalog.py`](../../../schemas/hardware-catalog/peripheral-catalog/e08_wp14_peripheral_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/peripheral-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/peripheral-catalog.json)
- **Offline Tests**: [`schemas/hardware-catalog/peripheral-catalog/test_e08_wp14_peripheral_catalog.py`](../../../schemas/hardware-catalog/peripheral-catalog/test_e08_wp14_peripheral_catalog.py)
- **Dependencies**: Hardware taxonomy (`#526` / `UAD-E08-WP01-T01`), Product model catalog (`#529` / `UAD-E08-WP04-T01`), and alignment with [`docs/architecture/three-collections.md`](../../architecture/three-collections.md).

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Stores peripheral products, device classes, transports, optional hardware revisions, vendor/model identities, interface contexts, rebrand attributions, and licensing provenance. Unit serials (`serial_number`, `i_serial_number`, `iserial`, any key containing `serial`), bus/port location keys (`bus_number`, `port_number`, `bus_port`, `device_path`, `usb_path`, `sysfs_path`), `device_id` / `device_uuid`, `tenant_id`, `user_id`, installation keys, and raw observations are rejected at any depth with `forbidden_unit_or_tenant_identifier`.
2. **Composite USB Interfaces Never Split Identity**: `peripheral_product_id` derives deterministically (`uuid5`) from transport, identifier namespace/value, `vendor_id`, normalized `model_slug`, and optional `hardware_revision` — never from `interfaces`. Attaching or replaying distinct USB interfaces (e.g., HID keyboard + consumer control + integrated USB hub) maps to one `peripheral_product_id`.
3. **Shared Identifiers Keep Unknown Models Unresolved**: When `identifier_sharing` is `shared` or `generic` (or multiple products share one identifier such as a generic wireless receiver), an absent or unknown `vendor_model` stays `model_resolution: "unresolved"` with `peripheral_product_id: null`. Resolution without a disambiguating `vendor_model` returns `outcome: "unresolved"` (`reason_code: "shared_identifier_unknown_model"`) with all candidate IDs rather than guessing.
4. **Device Class, Transport, and Optional Revision Discipline**:
   - Known peripheral classes map deterministically to `hw.class.peripheral.*` (`classification_state: "classified"`); unknown or unrecognized labels map explicitly to `device_class: "unknown"`, `canonical_class_id: "hw.class.unknown"`, and `classification_state: "unclassified"` without inventing a class.
   - Transport uses the controlled enum (`usb`, `bluetooth`, `bluetooth_le`, `thunderbolt`, `ps2`, `proprietary_rf`, `nfc`, `serial_uart`, `unresolved`). USB VID/PID values normalize to lowercase 4-hex (`vvvv:pppp`), vendor-only is refused (`vendor_only_does_not_resolve`), reserved `0000` VID/PID is refused, and non-strict BCD releases keep `bcd_device_release: null`.
   - Omitted or `null` `hardware_revision` sets `revision_status: "unresolved"`; supplied revisions default to `unverified` unless explicitly evidenced as `verified`.
5. **Rebranded Accessories Preserve Distinct Issuer Evidence**: `record_rebrand_attribution` attaches OEM/rebrander vendor and model metadata (`original_designer` | `oem_rebrander`) alongside the original product without overwriting prior issuer records. Each evidence item records `issuer_id`, `kind`, `source`, `rights`, `license_state`, `terms`, `retrieved_at`, and `source_bytes_published: false`.
6. **Decision 5A Rights-Cleared Provenance & Explicit Unproven Specs**: Every evidence item must carry `rights` in `{"cleared", "synthetic"}` (with non-empty `terms` when `cleared`) and an approved `license_state` (`rights_cleared_cc0`, `rights_cleared_mit`, `rights_cleared_open_spec`, `rights_cleared_synthetic`). `not_cleared`, `unknown`, `unapproved_proprietary`, `raw_source_bytes`, and `publish_source_bytes: true` are refused with `unapproved_source_bytes_or_license`. Unproven `spec_claims` keep `verification_state` explicitly `"unverified"` or `"unknown"`.

## Input Contract

`PeripheralCatalogStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"`:

- `register_peripheral`: `{taxonomy_revision?, device_class?, transport?, usb_vendor_id?, usb_product_id?, b_device_class?, b_device_subclass?, b_device_protocol?, bcd_device?, canonical_identifier?, identifier_namespace?, identifier_sharing?, interfaces?, vendor_id?, vendor_name?, vendor_model?, hardware_revision?, revision_status?, spec_claims?, raw_evidence?, evidence[], claims?}`
- `attach_interfaces`: `{peripheral_product_id, interfaces[], evidence[]}`
- `record_rebrand_attribution`: `{peripheral_product_id, brand_vendor_id, brand_vendor_name?, brand_model_name, relationship, recorded_at, evidence[]}`
- `resolve_peripheral`: `{transport?, usb_vendor_id?, usb_product_id?, canonical_identifier?, identifier_namespace?, interfaces?, vendor_id?, vendor_model?, hardware_revision?}`

Refusal reason codes: `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unapproved_source_bytes_or_license`, `cleared_rights_require_terms`, `missing_rights_evidence`, `invalid_rights_evidence`, `unknown_taxonomy_revision`, `invalid_device_class`, `invalid_transport`, `missing_peripheral_identity_fields`, `vendor_only_does_not_resolve`, `invalid_usb_hex_field:<field>`, `invalid_usb_vendor_identifier:zero_vid`, `invalid_usb_product_identifier:zero_pid`, `invalid_identifier_namespace`, `invalid_identifier_sharing`, `invalid_interface_descriptor`, `invalid_revision_state`, `invalid_vendor_fields`, `missing_vendor_for_model`, `invalid_spec_claim`, `invalid_claims_shape`, `invalid_claim_origin`, `invalid_claim_timestamp`, `normalization_contradiction`, `unknown_peripheral_product`, `invalid_rebrand_attribution`, `unknown_operation`.

## Expected Output Shape

- **Accepted (`register_peripheral` / `attach_interfaces` / `record_rebrand_attribution`)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: <conforms to schema.v1.json>}`.
- **Accepted (`resolve_peripheral`)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", resolution: {outcome, model_resolution, reason_code, peripheral_product_id, identifier_namespace, canonical_identifier, identifier_shared, candidate_product_ids, matched_interfaces}}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields], [field]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `PER-001-COMPOSITE-KEYBOARD-HUB-REGISTER` | Composite keyboard/hub (`0xCAFE:1001`), interfaces 0 & 1, `b_device_class: "00"`, `rev-a1` | `accepted` / `ok` | `hw.class.peripheral.composite`, `interface_defined` scope, verified revision, explicit unverified spec. |
| `PER-002-COMPOSITE-HUB-INTERFACE-MAPS-SAME-PRODUCT` | Attach USB hub interface 2 (`09/00/00`) to `PER-001` | `accepted` / `ok` | Same `peripheral_product_id`; 3 interfaces mapped to one product. |
| `PER-003-COMPOSITE-SUBSET-REPLAY-SAME-PRODUCT` | Re-register `cafe:1001` with interfaces 0 & 2 | `accepted` / `ok` | Composite USB interfaces never split identity by interface alone. |
| `PER-004-RESOLVE-COMPOSITE-BY-HUB-INTERFACE` | Resolve `cafe:1001` with only hub interface 2 | `accepted` / `ok` | `outcome: "resolved"`, `peripheral_product_id` matches `PER-001`. |
| `PER-005-GENERIC-RECEIVER-UNKNOWN-MODEL-UNRESOLVED` | Generic receiver `cafe:2002`, `identifier_sharing: "shared"`, `vendor_model: null` | `accepted` / `ok` | `model_resolution: "unresolved"`, `peripheral_product_id: null`, `revision_status: "unresolved"`. |
| `PER-006-GENERIC-RECEIVER-MODEL-ALPHA` | `SynthMouse M1` on shared `cafe:2002`, `bcd_device: "0a10"` | `accepted` / `ok` | Non-strict BCD keeps `bcd_device_release: null`; unverified revision explicit. |
| `PER-007-GENERIC-RECEIVER-MODEL-BETA` | `SynthKeypad K2` on shared `cafe:2002` | `accepted` / `ok` | Distinct `peripheral_product_id` from `PER-006`. |
| `PER-008-GENERIC-RECEIVER-REPLAY-UNKNOWN-MODEL-UNRESOLVED` | Resolve `cafe:2002` with `vendor_model: null` | `accepted` / `ok` | `outcome: "unresolved"`, `shared_identifier_unknown_model`, 2 candidates returned. |
| `PER-009-GENERIC-RECEIVER-RESOLVE-EXPLICIT-MODEL` | Resolve `cafe:2002` with `mfr-synth-rf` + `SynthMouse M1` | `accepted` / `ok` | `outcome: "resolved"` to `PER-006`. |
| `PER-010-REBRANDED-ACCESSORY-ORIGINAL-ISSUER` | OEM dock `cafe:3003` (`Dock-Core-X1`), `issuer:synthetic-usb-if` | `accepted` / `ok` | Original issuer provenance and unverified power spec preserved. |
| `PER-011-REBRANDED-ACCESSORY-SECOND-ISSUER` | Rebrand `BrandB Travel Dock Pro`, `issuer:synthetic-rebrander-b` | `accepted` / `ok` | Same product ID, 2 distinct issuer evidence entries preserved side-by-side. |
| `PER-012-RESOLVE-REBRANDED-ACCESSORY-BY-BRAND` | Resolve `cafe:3003` by `mfr-synth-brand-b` + `BrandB Travel Dock Pro` | `accepted` / `ok` | Resolves to `PER-010` via rebrand attribution. |
| `PER-013-BLUETOOTH-UNCLASSIFIED-CLASS-EXPLICIT` | Bluetooth LE `004C:0901`, unrecognized class `neural_haptic_glove_proto` | `accepted` / `ok` | Preserves `hw.class.unknown` / `unclassified` without guessing. |
| `PER-014-NON-BCD-AND-UNPROVEN-SPECS` | USB audio `cafe:4004`, `bcd_device: "0f10"`, `unverified` + `unknown` specs | `accepted` / `ok` | Non-BCD `null` release; unproven spec states preserved. |
| `PER-015-VENDOR-ONLY-REFUSED` | USB VID without PID | `refused` / `vendor_only_does_not_resolve` | Vendor-only never resolves a product. |
| `PER-016-ZERO-VID-REFUSED` | `usb_vendor_id: "0000"` | `refused` / `invalid_usb_vendor_identifier:zero_vid` | Reserved zero VID refused. |
| `PER-017-RAW-SOURCE-BYTES-REFUSED` | `raw_source_bytes` and `publish_source_bytes: true` | `refused` / `unapproved_source_bytes_or_license` | Decision 5A forbids publishing raw source bytes. |
| `PER-018-NOT-CLEARED-LICENSE-REFUSED` | `rights: "not_cleared"`, `unapproved_proprietary` | `refused` / `unapproved_source_bytes_or_license` | Decision 5A rights gate blocks unapproved licenses. |
| `PER-019-CLEARED-WITHOUT-TERMS-REFUSED` | `rights: "cleared"` with `terms: null` | `refused` / `cleared_rights_require_terms` | Cleared rights require explicit terms. |
| `PER-020-FORBIDDEN-SERIAL-BUSPORT-TENANT-REFUSED` | `i_serial_number`, `bus_port`, `device_uuid`, `tenant_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Unit serials, bus/port locations, and tenant/device UUIDs rejected. |
| `PER-021-NESTED-FORBIDDEN-KEY-REFUSED` | Nested `serial_number` in `claims` | `refused` / `forbidden_unit_or_tenant_identifier` | Forbidden keys rejected at any depth. |
| `PER-022-FORBIDDEN-TARGET-COLLECTION-REFUSED` | `target_collection: "user_data"` | `refused` / `forbidden_target_collection` | Collection boundary enforced. |
| `PER-023-NORMALIZATION-CONTRADICTION-REFUSED` | Contradictory `raw_evidence` | `refused` / `normalization_contradiction` | Evidence mismatch refused, never silently merged. |
| `PER-024-UNKNOWN-OPERATION-REFUSED` | `operation: "split_by_interface"` | `refused` / `unknown_operation` | Unsupported operation refused. |

## Traceability to Acceptance Criteria

| Criterion / Testing Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| Several interfaces may map to one product; unknown model remains unresolved when identifier is shared | `PER-001`..`PER-009`; `test_composite_usb_interfaces_never_split_product`, `test_shared_identifier_unknown_model_remains_unresolved` | `pytest -p no:cacheprovider -q schemas/hardware-catalog/peripheral-catalog/` |
| Spec names exact input contract, expected output shape, and evidence/disposition for `peripheral-catalog.json` | Input Contract, Expected Output Shape, and 24-row evidence table above | Diff review against `peripheral-catalog.json` |
| Implementation or versioned contract passes named fixture cases | `tests/fixtures/uad/hardware-catalog/peripheral-catalog.json` (24 cases) | `test_e08_wp14_peripheral_catalog_fixture_cases` |
| Replay composite keyboard/hub, generic receiver, and rebranded accessory with distinct issuer evidence | `PER-001`..`PER-004` (composite keyboard/hub), `PER-005`..`PER-009` (generic receiver), `PER-010`..`PER-012` (rebranded accessory with distinct issuers) | `test_e08_wp14_peripheral_catalog_fixture_cases`, `test_rebranded_accessory_distinct_issuer_evidence` |
