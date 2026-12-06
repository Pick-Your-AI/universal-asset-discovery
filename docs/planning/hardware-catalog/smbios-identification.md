# SMBIOS Identification Specification (`UAD-E08-WP18-T01`)

- **Issue**: `#596` (`UAD-E08-WP18-T01`), Parent `#574` (`UAD-E08-WP18`), Subtask `#618` (`UAD-E08-WP18-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/smbios-identification/schema.v1.json`](../../../schemas/hardware-catalog/smbios-identification/schema.v1.json)
- **Normalizer**: [`schemas/hardware-catalog/smbios-identification/smbios_ids.py`](../../../schemas/hardware-catalog/smbios-identification/smbios_ids.py)
- **Validator Implementation**: [`schemas/hardware-catalog/smbios-identification/smbios_validator.py`](../../../schemas/hardware-catalog/smbios-identification/smbios_validator.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/smbios-identification.json`](../../../tests/fixtures/uad/hardware-catalog/smbios-identification.json)
- **Registry references**: DMTF SMBIOS DSP0134 — https://www.dmtf.org/standards/smbios (3.7.1 PDF: https://www.dmtf.org/sites/default/files/standards/documents/DSP0134_3.7.1.pdf); Windows SMBIOS notes: https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/smbios.
- **Model alignment**: [`schemas/hardware-catalog/universal-hardware-catalog-model/contract.json`](../../../schemas/hardware-catalog/universal-hardware-catalog-model/contract.json) defines the `smbios_product` pattern `^type[124]:[^|]+\|[^|]+$`; types 0, 3 and 17 use the same shape as a documented extension.

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: stores type-scoped product candidates, revisions and provenance. Unit identity keys are rejected with `forbidden_unit_or_tenant_identifier` at any depth: system serial (`system_serial_number`, any key containing `serial`), `system_uuid`/`uuid`, `sku`/`sku_number`/`system_sku`, `chassis_asset_tag`, `device_id`/`device_uuid`, `tenant_id`, `user_id` and raw observation keys. Per the assignment, system SKU is treated as unit telemetry and excluded even though the research brief listed Type 1 SKU as catalog-safe; the assignment instruction wins.
2. **OEM Placeholder Suppression**: `"To Be Filled By O.E.M."`, `"Not Specified"`, `"Default string"`, `"System Product Name"`, empty and NUL-padded strings normalize to explicit `unknown` (field `null` plus a `unknown_fields` reason: `oem_placeholder`, `empty`, `not_a_string`). Placeholders never enter the catalog as real values.
3. **Placeholders Stay Unmatched**: a record whose manufacturer+product pair is not resolved gets `identity_status` `partial` (one resolved) or `unmatched` (neither), `device_model_id: null` and no canonical identifier — generic OEM placeholders never produce a product identity.
4. **Board and System Candidates Stay Separate**: each SMBIOS type (0 BIOS, 1 system, 2 baseboard, 3 chassis, 4 processor, 17 memory) is its own candidate namespace. Conflicting chassis versus baseboard manufacturers do not merge, collide or overwrite — they are separate records with separate identities.
5. **Identity vs Revision**: `device_model_id` derives from the type plus the manufacturer/product pair (and the processor part number for Type 4). Version strings are recorded as fields, not identity: a different board version resolves to the same product identity with the revision preserved explicitly.
6. **UUID Classification**: `classify_smbios_uuid` marks every system UUID variant as `unit_telemetry_excluded`; all-zero and all-FF UUIDs (plus the legacy `03000000-…` byte-order variant) classify as unknown, never as a real UUID.
7. **Raw Evidence Must Agree**: supplied `raw_evidence` must normalize to the resolved fields; a mismatch is refused as `normalization_contradiction`, never silently merged.
8. **Decision 5A Rights-Cleared Provenance**: evidence items (`kind`, `source`, `rights`, `terms`, `retrieved_at`) must have `rights` `cleared` (with explicit terms) or `synthetic`; `not_cleared` and `unknown` are rejected.
9. **Read Errors Without Escalation**: a permission-denied or unavailable SMBIOS read reports `fields_unknown: true` and `elevated_attempted: false`; no privilege escalation is ever attempted.

## Input Contract

`SmbiosIdentifierStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"`:

- `normalize_smbios_type`: `{smbios_type, <permitted fields for that type>}` — returns resolved fields, placeholder flags, identity status and, when matched, the canonical identifier and stable `device_model_id`.
- `register_smbios_type`: the same plus `raw_evidence?`, `evidence[]` and `claims[]`.
- `classify_smbios_uuid`: `{uuid}` — returns the UUID classification (always unit telemetry excluded).
- `report_smbios_read_error`: `{smbios_type, error_kind}` — permission-denied/unavailable reads with fields left unknown.

Permitted fields per type: Type 0 `bios_vendor`/`bios_version`/`bios_release_date`; Type 1 `system_manufacturer`/`system_product_name`/`system_version`/`system_family`; Type 2 `baseboard_manufacturer`/`baseboard_product`/`baseboard_version`; Type 3 `chassis_manufacturer`/`chassis_type`/`chassis_version`; Type 4 `processor_socket`/`processor_manufacturer`/`processor_version`/`processor_part_number`/`processor_id`; Type 17 `memory_manufacturer`/`memory_part_number`/`memory_size_mb`/`memory_type`/`memory_speed_mts`. Anything else is refused as `unexpected_smbios_field`; unsupported types refuse with `unsupported_smbios_type`, a missing type with `missing_smbios_type`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: ...}`. Normalize records carry the resolved `fields`, `unknown_fields`, `identity_status`, `device_model_id`, `canonical_identifier` and `raw_evidence`; register records wrap them in `smbios_identity` (conforms to `schema.v1.json`).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields], [field]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `SMB-001-TYPE1-ALL-SENTINELS` | Type 1 fields all `To Be Filled By O.E.M.` placeholders | `accepted` / `ok` | `unmatched`, null identity, explicit `oem_placeholder` flags. |
| `SMB-002-UUID-SERIAL-SKU-BAIT` | Type 1 with UUID + serial + SKU | `refused` / `forbidden_unit_or_tenant_identifier` | Unit telemetry admission-rejected. |
| `SMB-003`..`SMB-006` | All-zero, all-FF, legacy and valid UUIDs | `accepted` / `ok` | Every UUID variant classified and excluded. |
| `SMB-007` / `SMB-008` | Baseboard vs conflicting chassis names | `accepted` / `ok` | Board and system candidates remain separate. |
| `SMB-009-VALID-MODEL-TYPE2` | Valid baseboard with revision | `accepted` / `ok` | `matched`, canonical `type2:…|…`, stable ID. |
| `SMB-010-SAME-TUPLE-SAME-ID` | Same resolved fields again | `accepted` / `ok` | Same `device_model_id`. |
| `SMB-011-DIFFERENT-VERSION-SAME-PRODUCT` | Same board, `Rev 2.0` | `accepted` / `ok` | Revision stays a field; identity unchanged. |
| `SMB-012-TYPE17-MEMORY-VALID` | Valid memory device | `accepted` / `ok` | `matched`, canonical `type17:…`. |
| `SMB-013-TYPE17-SERIAL-REFUSED` | Memory serial number | `refused` / `forbidden_unit_or_tenant_identifier` | Unit serial gated. |
| `SMB-014` / `SMB-015` | Processor, different part numbers | `accepted` / `ok` | Part number splits identity. |
| `SMB-016-TYPE0-BIOS-VALID` | Valid BIOS entry | `accepted` / `ok` | Canonical type0 extension. |
| `SMB-017` / `SMB-018` | `not_cleared` / cleared-without-terms | `refused` | Decision 5A rights gate. |
| `SMB-019-CLAIMS-ORIGINS` | Submitted + observed claims | `accepted` / `ok` | Epistemic claim separation. |
| `SMB-020` / `SMB-021` | Type 42 / missing type | `refused` / `unsupported_smbios_type` or `missing_smbios_type` | Type domain enforced. |
| `SMB-022-RAW-EVIDENCE-MISMATCH-REFUSED` | Contradicting raw evidence | `refused` / `normalization_contradiction` | Evidence must agree. |
| `SMB-023-PARTIAL-MATCH` | Real manufacturer, placeholder product | `accepted` / `ok` | `partial`, null identity. |
| `SMB-024-EMPTY-STRING-UNKNOWN` | Empty chassis manufacturer | `accepted` / `ok` | Explicit `empty` unknown. |
| `SMB-025-READ-ERROR-PERMISSION` | Permission-denied read | `accepted` / `ok` | Fields unknown, no escalation. |
| `SMB-026-UNEXPECTED-FIELD-REFUSED` | Field outside the type's set | `refused` / `unexpected_smbios_field` | Permitted-field contract. |
