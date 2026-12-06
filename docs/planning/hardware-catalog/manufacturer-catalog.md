# Manufacturer Catalog Specification (`UAD-E08-WP02-T01`)

- **Issue**: `#527` (`UAD-E08-WP02-T01`), Parent `#505` (`UAD-E08-WP02`), Subtask `#559` (`UAD-E08-WP02-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/manufacturer-catalog/schema.v1.json`](../../../schemas/hardware-catalog/manufacturer-catalog/schema.v1.json)
- **Reference Resolver**: [`schemas/hardware-catalog/manufacturer-catalog/resolver.py`](../../../schemas/hardware-catalog/manufacturer-catalog/resolver.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/manufacturer-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/manufacturer-catalog.json)

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Stores canonical manufacturers, evidence-scoped ID namespaces, attributed legal/brand aliases, verification evidence, ownership history, and device-model attributions. Never stores unit serials (`serial_number`, `unit_serial`), `device_id` / `device_uuid`, `tenant_id`, `installed_at`, or any other unit/tenant/installation key. The admission guard rejects them with `forbidden_unit_or_tenant_identifier`.
2. **Evidence-Scoped Identity, Never Name Equality**: Canonical `manufacturer_id` is keyed by its ID namespaces (`pci_vendor_id`, `usb_vid`, `smbios_manufacturer`). Namespaced PCI/USB/SMBIOS identifiers are matching evidence only — never unit identity. Two independent vendors with the same `display_name` or the same normalized short name remain distinct manufacturers until separate verified evidence establishes equivalence. Name normalization is a collision hint, not identity.
3. **Verification Linked to Evidence and Time**: `namespace_verification.status = "verified"` is permitted only with a `verified_at` ISO-8601 UTC timestamp and non-empty `evidence[]` records (`evidence_id`, `evidence_type`, `artifact_ref`, `recorded_at`). Unproven states stay `unverified` or `disputed`.
4. **Independent Ownership History, Acquisition, and Branding Without Assuming Equivalence**: Acquisition, transfer, spin-off, joint-branding, and OEM-branding are appended as `ownership_events` while `manufacturer_id` stays immutable. An OEM rebrand keeps the same `model_title` but receives its own `device_model_id` bound to the rebrander, with `rebranded_from_device_model_id` lineage to the original designer. Joint branding records a `counterpart_entity` without merging the two manufacturers.
5. **Epistemic Claim Separation**: Every alias and claim carries an explicit `claim_origin` (`submitted`, `observed`, or `inferred`) with `source_id` and `recorded_at`. Submitted or inferred entries never auto-promote verification. Unproven specs and licensing states stay explicit.

## Identifier registries (matching evidence only)

| Identifier | Format | Registry reference |
| --- | --- | --- |
| PCI vendor ID (+ device/sub-system IDs) | 16-bit hex, namespaced | PCI-SIG https://pcisig.com/ ; ID database https://pci-ids.ucw.cz/ |
| USB VID / PID | 16-bit hex, namespaced | USB-IF https://www.usb.org/getting-vendor-id ; ID list http://www.linux-usb.org/usb.ids |
| SMBIOS/DMI manufacturer string | String (DMTF DSP0134 tables) | https://www.dmtf.org/standards/smbios |

Revision rule (`docs/data-model/hardware-catalog.md`): a revision is a distinct evidenced product variant; a source that does not establish one records `revision_status: "unresolved"`, `revision_id: null`. Corrections and merges preserve stable IDs, source references, and verification history.

## Synthetic-only seed policy

This deliverable publishes **no real vendor seeds**. The fixture is `synthetic_only: true` with invented vendor identities (synthetic hex IDs, `*.synthetic.invalid` domains). A verified vendor or device seed may enter the catalog only with a pinned URL, license and date from an approved research brief as evidence; unapproved source bytes are never published.

## Input Contract

`ManufacturerCatalogStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"`:

- `register_manufacturer`: `{display_name, legal_name?, id_namespaces[] {kind, value}, aliases[], namespace_verification, ownership_events[], claims[]}`. A duplicate namespace pair extends the existing record's aliases/claims; a new namespace pair always creates a distinct manufacturer.
- `record_alias`: `{namespace {kind, value}, alias_entry {alias, alias_type, claim_origin, source_id, recorded_at}}`
- `record_ownership_event`: `{namespace {kind, value}, ownership_event {event_id, event_type, owner_entity, predecessor_entity?, counterpart_entity?, effective_at, evidence_ref, claim_origin}}`. `joint_branding` / `oem_branding` require `counterpart_entity`.
- `attribute_device_model`: `{namespace {kind, value}, model_title, relationship, rebranded_from? {namespace, model_title}}`. `oem_rebrander` requires an existing `rebranded_from` attribution.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: {contract_version, collection, manufacturer, device_model_attribution}}`
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [namespace], [forbidden_fields]}`

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `MFG-001-PCI-ACME-VERIFIED` | Synthetic `Acme Compute`, PCI VID `1abc`, verified registry snapshot, 3 claim origins | `accepted` / `ok` | Verification requires evidence and timestamp; claims keep distinct origins. |
| `MFG-002-SMBIOS-SAME-NAME-DISTINCT` | Unrelated `Acme Compute`, SMBIOS string, unverified | `accepted` / `ok` | Same normalized short name, distinct `manufacturer_id`. |
| `MFG-003-USB-OPENLAB-VERIFIED` | First `OpenLab`, USB VID `2b3c`, verified USB-IF snapshot | `accepted` / `ok` | USB VID namespace evidence establishes a manufacturer. |
| `MFG-004-PCI-OPENLAB-UNRELATED-DISTINCT` | Unrelated `OpenLab`, PCI VID `3c4d`, unverified | `accepted` / `ok` | Identical display name across unrelated entities stays distinct. |
| `MFG-005-LEGAL-ALIAS-ATTRIBUTED` | Legal alias appended to `1abc` | `accepted` / `ok` | Attributed legal names carry origin and source. |
| `MFG-006-BRAND-ALIAS-ATTRIBUTED` | Brand alias appended to `1abc` | `accepted` / `ok` | Brand aliases append without changing `manufacturer_id`. |
| `MFG-007-MODEL-ORIGINAL-DESIGNER` | `Example Board` attributed to `1abc` as original designer | `accepted` / `ok` | Establishes original device-model attribution. |
| `MFG-008-MODEL-OEM-REBRAND` | Same `Example Board` under USB `2b3c` as OEM rebrander | `accepted` / `ok` | Same title, distinct `device_model_id`, `rebranded_from_device_model_id` lineage; no equivalence assumed. |
| `MFG-009-ACQUISITION-EVENT` | Acquisition of `1abc` entity | `accepted` / `ok` | Ownership events append; `manufacturer_id` unchanged. |
| `MFG-010-JOINT-BRANDING-EVENT` | Joint branding between USB `2b3c` and the Acme entity | `accepted` / `ok` | Co-branding recorded with counterpart without merging identities. |
| `MFG-011-INVALID-NAMESPACE-VALUE-REFUSED` | USB VID `zzzz` (non-hex) | `refused` / `invalid_id_namespace_value` | Namespace values validated against registry formats. |
| `MFG-012-VERIFIED-WITHOUT-EVIDENCE-REFUSED` | `verified` with null timestamp and empty evidence | `refused` / `missing_verification_evidence_or_timestamp` | Evidence and timestamp prerequisite enforced. |
| `MFG-013-UNIT-SERIAL-TENANT-REFUSED` | Registration carrying `device_id`, `tenant_id`, `serial_number`, `unit_serial` | `refused` / `forbidden_unit_or_tenant_identifier` | Negative control: unit/serial/tenant keys never enter `hardware_catalog`. |
