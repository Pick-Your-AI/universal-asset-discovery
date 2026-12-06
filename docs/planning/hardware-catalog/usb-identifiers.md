# USB Identifiers Specification (`UAD-E08-WP17-T01`)

- **Issue**: `#595` (`UAD-E08-WP17-T01`), Parent `#573` (`UAD-E08-WP17`), Subtask `#617` (`UAD-E08-WP17-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/usb-identifiers/schema.v1.json`](../../../schemas/hardware-catalog/usb-identifiers/schema.v1.json)
- **Normalizer**: [`schemas/hardware-catalog/usb-identifiers/usb_ids.py`](../../../schemas/hardware-catalog/usb-identifiers/usb_ids.py)
- **Validator Implementation**: [`schemas/hardware-catalog/usb-identifiers/usb_validator.py`](../../../schemas/hardware-catalog/usb-identifiers/usb_validator.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/usb-identifiers.json`](../../../tests/fixtures/uad/hardware-catalog/usb-identifiers.json)
- **Registry references**: USB-IF https://www.usb.org/getting-vendor-id ; ID list http://www.linux-usb.org/usb.ids.
- **Model alignment**: [`schemas/hardware-catalog/universal-hardware-catalog-model/contract.json`](../../../schemas/hardware-catalog/universal-hardware-catalog-model/contract.json) defines the canonical `usb` identifier pattern this contract produces: `^[0-9a-f]{4}:[0-9a-f]{4}$`.

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Stores canonical USB identifiers, model identities, device-class context, revisions and provenance. Unit serials (`serial_number`, any key containing `serial`, `i_serial_number`/`iserial`/`iserialnumber`), bus-port location keys (`bus_number`, `port_number`, `bus_port`, `device_path`, `bus_address`, `physical_location`, `usb_path`, `sysfs_path`), `device_id`/`device_uuid`, `tenant_id`, `user_id` and raw observation keys are rejected with `forbidden_unit_or_tenant_identifier` at any depth.
2. **Vendor-Only Never Resolves**: a VID without a PID is refused with `vendor_only_does_not_resolve`; both missing is `missing_usb_identity_fields`.
3. **Reversible Normalization**: hex fields normalize (strip whitespace, drop `0x`/`0X`, lowercase, left-pad: 4 hex digits for VID/PID and BCD release, 2 for class/subclass/protocol). Exact raw strings stay in `raw_evidence`. Leading zeros are insignificant; `0000` VID/PID values are refused (`invalid_usb_vendor_identifier:zero_vid` / `invalid_usb_product_identifier:zero_pid`).
4. **One Physical Product, Many Contexts**: `device_model_id` derives from device-level fields only (VID, PID, bDeviceClass/subclass/protocol, BCD release). Interface contexts, transport mode and firmware mode (normal vs bootloader) never split an identity: a composite device exposing different interfaces, or the same device in bootloader mode, resolves to the same product. `bDeviceClass 0x00` marks `device_class_scope: "interface_defined"` — interface context is recorded, not merged into identity.
5. **Shared PIDs Stay Separate**: PIDs are vendor-scoped; the same PID under two vendors is two products. The same VID:PID with a different device-level class tuple is kept separate.
6. **Raw Evidence Must Agree**: supplied `raw_evidence` must normalize to the declared values; a mismatch is refused as `normalization_contradiction`, never silently merged.
7. **Decision 5A Rights-Cleared Provenance**: evidence items (`kind`, `source`, `rights`, `terms`, `retrieved_at`) must have `rights` `cleared` (with explicit terms) or `synthetic`; `not_cleared` and `unknown` are rejected. The usb.ids list is BSD-3-Clause; a `cleared` seed records that as terms.
8. **BCD Release Discipline**: `bcd_device` normalizes to 4 hex digits. A strict-BCD value (all nibbles 0-9) decodes to a `major.minor` release string; a non-strict value keeps the raw hex with `bcd_device_release: null` — unproven values stay explicit, never guessed.

## Input Contract

`UsbIdentifierStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"`:

- `normalize_usb_identity`: `{usb_vendor_id, usb_product_id, b_device_class?, b_device_subclass?, b_device_protocol?, bcd_device?}` (raw strings) — returns normalized fields, the canonical identifier, the decoded release, and the raw evidence.
- `register_usb_identity`: the same raw identity fields plus `raw_evidence?`, `interface_contexts?`, `transport_mode?`, `firmware_mode?`, `evidence[]` and `claims[]`.

Invalid hex or over-width values are refused with `invalid_usb_hex_field:<field>`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: ...}`. `normalize_usb_identity` records the normalized fields and `canonical_identifier`; `register_usb_identity` records `usb_identity` (conforms to `schema.v1.json`) including the stable `device_model_id`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields], [field]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `USB-001-NORMALIZE-VID-PID-CASE-ZEROS` | `0x1D6B`, `0X0003` | `accepted` / `ok` | Case, 0x prefix and leading zeros normalize to `1d6b:0003`; raw strings preserved. |
| `USB-002-NORMALIZE-CLASS-SUBCLASS-PROTOCOL` | Class `0x09`, subclass `0`, protocol `00` | `accepted` / `ok` | Device class tuple normalizes to two hex digits each. |
| `USB-003-NORMALIZE-BCD-RELEASE` | BCD `0x0210` | `accepted` / `ok` | BCD release normalizes and decodes to `2.10`. |
| `USB-004-NON-BCD-KEPT-EXPLICIT` | BCD `0a10` | `accepted` / `ok` | Non-strict BCD keeps raw hex; decoded release stays null. |
| `USB-005-VENDOR-ONLY-REFUSED` | VID without PID | `refused` / `vendor_only_does_not_resolve` | Vendor-only code never resolves a product. |
| `USB-006-REGISTER-HUB` | `1d6b:0003` class 09, BCD 2.10 | `accepted` / `ok` | Device-level scope; decoded release evidenced. |
| `USB-007` / `USB-008` | PID `1234` under vendors `aaaa` and `bbbb` | `accepted` / `ok` | Reused PID across vendors is two distinct products. |
| `USB-009-SHARED-PID-DIFFERENT-CLASS` | `1d6b:0003` class 08 | `accepted` / `ok` | Same VID:PID with different device class stays separate. |
| `USB-010-SAME-TUPLE-SAME-IDENTITY` | Same tuple, different raw spellings | `accepted` / `ok` | Same `device_model_id`; raw evidence reversible. |
| `USB-011` / `USB-012` | Composite `1d6b:0003` class 00 with different interface contexts | `accepted` / `ok` | Interface contexts never split one physical product. |
| `USB-013-BOOTLOADER-NORMAL-SAME-PRODUCT` | Same tuple, bootloader transport/firmware mode | `accepted` / `ok` | Mode context never splits one physical product. |
| `USB-014-VENDOR-MISMATCH-REFUSED` | Declared `1d6b`, raw evidence `1d6c` | `refused` / `normalization_contradiction` | Evidence must agree with the declared identity. |
| `USB-015` / `USB-016` | VID or PID `0000` | `refused` / `invalid_usb_vendor_identifier:zero_vid` or `invalid_usb_product_identifier:zero_pid` | Reserved zero values refused. |
| `USB-017` / `USB-018` | Non-hex PID, over-width BCD | `refused` / `invalid_usb_hex_field:*` | Hex validation with the field named. |
| `USB-019-ISERIAL-BUSPORT-REFUSED` | `i_serial_number`, bus/port/path, tenant keys | `refused` / `forbidden_unit_or_tenant_identifier` | Negative control: zero unit serial/bus-port/user keys. |
| `USB-020-NOT-CLEARED-EVIDENCE-REFUSED` | Evidence `rights: "not_cleared"` | `refused` / `unapproved_source_bytes_or_license` | Decision 5A rights gate. |
| `USB-021-CLEARED-WITHOUT-TERMS-REFUSED` | `rights: "cleared"` with `terms: null` | `refused` / `cleared_rights_require_terms` | Cleared rights need explicit terms. |
| `USB-022-CLAIMS-ORIGINS` | Submitted + observed claims | `accepted` / `ok` | Epistemic claim separation preserved. |
| `USB-023-MISSING-BOTH-REFUSED` | No VID and no PID | `refused` / `missing_usb_identity_fields` | Required identity fields enforced. |
