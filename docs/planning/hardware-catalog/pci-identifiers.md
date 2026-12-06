# PCI Identifiers Specification (`UAD-E08-WP16-T01`)

- **Issue**: `#594` (`UAD-E08-WP16-T01`), Parent `#572` (`UAD-E08-WP16`), Subtask `#616` (`UAD-E08-WP16-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/pci-identifiers/schema.v1.json`](../../../schemas/hardware-catalog/pci-identifiers/schema.v1.json)
- **Normalizer**: [`schemas/hardware-catalog/pci-identifiers/pci_ids.py`](../../../schemas/hardware-catalog/pci-identifiers/pci_ids.py)
- **Validator Implementation**: [`schemas/hardware-catalog/pci-identifiers/validator.py`](../../../schemas/hardware-catalog/pci-identifiers/validator.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/pci-identifiers.json`](../../../tests/fixtures/uad/hardware-catalog/pci-identifiers.json)
- **Registry references**: PCI-SIG https://pcisig.com/ ; PCI ID database https://pci-ids.ucw.cz/ (mirror https://github.com/pciutils/pciids).
- **Model alignment**: [`schemas/hardware-catalog/universal-hardware-catalog-model/contract.json`](../../../schemas/hardware-catalog/universal-hardware-catalog-model/contract.json) defines the canonical `pci` identifier pattern this contract produces: `^[0-9a-f]{4}:[0-9a-f]{4}(:[0-9a-f]{4}:[0-9a-f]{4})?$`.

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Stores canonical PCI identifiers, model identities, revisions and provenance. Unit serials (`serial_number`, any key containing `serial`), `device_id` / `device_uuid`, `tenant_id`, `user_id`, `enrollment_id`, `observation_id`, `installation_id`, `hostname`, `mac_address`, `asset_tag`, `system_uuid`, `smbios_uuid`, `raw_value` and `raw_payload` are rejected with `forbidden_unit_or_tenant_identifier` at any depth.
2. **Reversible Normalization**: Hex fields are normalized (strip whitespace, drop `0x`/`0X`, lowercase, left-pad to the field width: 4 hex digits for IDs, 2 for the revision byte). The exact raw strings are preserved in `raw_evidence`, so every normalized value traces back to its source snapshot. Leading zeros are insignificant.
3. **Model Identity Never Implied by a Shared Base Device ID**: `device_model_id` is derived from the full tuple (vendor, device, subsystem vendor, subsystem device). Two products sharing a base vendor:device pair are distinct models when their subsystem pairs differ or one is missing; the same tuple always yields the same model identity. Device IDs are namespaced by vendor: the same device ID under two vendors is two different products.
4. **Raw Evidence Must Agree**: When `raw_evidence` is supplied, each field must normalize to the declared value; a mismatch (for example a raw vendor of `10df` against a declared `10de`) is refused as `normalization_contradiction`, never silently merged.
5. **Decision 5A Rights-Cleared Provenance**: Every record carries evidence items (`kind`, `source`, `rights`, `terms`, `retrieved_at`). `rights` must be `cleared` (with explicit terms, for example an SPDX id) or `synthetic`; `not_cleared` and `unknown` evidence is rejected. The pci.ids database itself is dual-licensed `GPL-2.0-or-later OR BSD-3-Clause` per file header: a `cleared` seed requires the license-compliance owner to pick one side of that dual license as the recorded terms.
6. **Revision Discipline**: A revision byte normalizes to two hex digits. An evidenced revision records `revision_status: "evidenced"`; without one the record stays `revision_status: "unresolved"`, `revision_id: null` (aligned with the universal hardware catalog model).

## Input Contract

`PciIdentifierStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"`:

- `normalize_pci_identity`: `{pci_vendor_id, pci_device_id, pci_subsystem_vendor_id?, pci_subsystem_device_id?, revision_id?}` (raw strings) — returns normalized fields, the canonical identifier, and the raw evidence.
- `register_pci_identity`: the same raw identity fields plus `raw_evidence?` (exact source strings per field), `revision_id?`, `evidence[]` (Decision 5A rights items) and `claims[]`.

Subsystem fields must come as a complete pair (`partial_subsystem_pair` otherwise). Invalid hex or over-width values are refused with `invalid_pci_hex_field:<field>`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: ...}`. `normalize_pci_identity` records the normalized fields and `canonical_identifier`; `register_pci_identity` records `pci_identity` (conforms to `schema.v1.json`) including the stable `device_model_id`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields], [field]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `PCI-001-NORMALIZE-CASE-PREFIX-ZEROS` | `0x10DE`, padded device, `0X0001` subsystem | `accepted` / `ok` | Upper/lowercase, 0x prefix, whitespace and leading zeros normalize to `10de:0010:1043:0001`; raw strings preserved. |
| `PCI-002-NORMALIZE-REVISION` | Revision `0xA1` | `accepted` / `ok` | Revision byte normalizes to two hex digits. |
| `PCI-003-REGISTER-BASE-ONLY` | Base pair without subsystem or revision | `accepted` / `ok` | Missing subsystem stays null; revision unresolved; canonical `10de:0010`. |
| `PCI-004-REGISTER-WITH-SUBSYSTEM` | Same base pair with `1043:0001` and revision `b2` | `accepted` / `ok` | Distinct model from `PCI-003`: shared base device ID does not imply model identity. |
| `PCI-005` / `PCI-006` | Device ID `1234` under vendors `aaaa` and `bbbb` | `accepted` / `ok` | Reused device IDs across vendors are distinct products. |
| `PCI-007-SAME-TUPLE-SAME-IDENTITY` | Same tuple with different raw spellings | `accepted` / `ok` | Same `device_model_id`; raw evidence remains reversible per record. |
| `PCI-008` / `PCI-009` / `PCI-017` | Non-hex device, over-width vendor, non-hex revision | `refused` / `invalid_pci_hex_field:*` | Hex validation with the field named. |
| `PCI-010-PARTIAL-SUBSYSTEM-REFUSED` | Subsystem vendor without subsystem device | `refused` / `partial_subsystem_pair` | Subsystem fields are a complete pair or absent. |
| `PCI-011-VENDOR-MISMATCH-REFUSED` | Declared `10de`, raw evidence `10df` | `refused` / `normalization_contradiction` | Evidence must agree with the declared identity; never silently merged. |
| `PCI-012-MISSING-FIELDS-REFUSED` | No vendor and device | `refused` / `missing_pci_identity_fields` | Required identity fields enforced. |
| `PCI-013-NOT-CLEARED-EVIDENCE-REFUSED` | Evidence `rights: "not_cleared"` | `refused` / `unapproved_source_bytes_or_license` | Decision 5A rights gate. |
| `PCI-014-CLEARED-WITHOUT-TERMS-REFUSED` | `rights: "cleared"` with `terms: null` | `refused` / `cleared_rights_require_terms` | Cleared rights need explicit terms. |
| `PCI-015-UNIT-SERIAL-TENANT-REFUSED` | Record carrying `device_id`, `tenant_id`, `serial_number`, `mac_address` | `refused` / `forbidden_unit_or_tenant_identifier` | Negative control: zero unit serials/user/device observations in `hardware_catalog`. |
| `PCI-016-CLAIMS-ORIGINS` | Submitted + observed claims | `accepted` / `ok` | Epistemic claim separation preserved. |
