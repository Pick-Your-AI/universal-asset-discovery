# Storage Catalog Specification (`UAD-E08-WP11-T01`)

- **Issue**: `#589` (`UAD-E08-WP11-T01`), Parent `#567` (`UAD-E08-WP11`), Subtask `#611` (`UAD-E08-WP11-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/storage-catalog/schema.v1.json`](../../../schemas/hardware-catalog/storage-catalog/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/storage-catalog/e08_wp11_storage_catalog.py`](../../../schemas/hardware-catalog/storage-catalog/e08_wp11_storage_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/storage-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/storage-catalog.json)
- **Tests**: [`schemas/hardware-catalog/storage-catalog/test_e08_wp11_storage_catalog.py`](../../../schemas/hardware-catalog/storage-catalog/test_e08_wp11_storage_catalog.py)
- **Dependencies**: hardware taxonomy (`#526` / `UAD-E08-WP01-T01`), product model catalog (`#529` / `UAD-E08-WP04-T01`).

## Core Invariants

1. **Interface / Protocol Independent of Form Factor**: `interface.protocol` (`nvme`, `sata`, `sas`, `scsi`, `usb_uas`, `unknown`) and `interface.bus_interface` (`pcie`, `sata`, `sas`, `usb`, `unknown`) are modeled independently of physical `form_factor` (`m2_2280`, `2_5_inch`, `u2`, `aic_pcie`, etc.). An M.2 2280 SATA drive and an M.2 2280 NVMe drive receive distinct `product_id` UUID5 identities; an M.2 entry with `protocol: "unknown"` never infers `"nvme"` from its form factor. Contradictory pairings (e.g., `protocol: "nvme"` over `bus_interface: "sata"`) fail closed with `invalid_interface_combination`.
2. **Exact Advertised Capacities Retained Unambiguously**: `capacity` stores `advertised_value` as an exact decimal string (`^[0-9]+(?:\.[0-9]+)?$`), `advertised_unit` (`B`..`PB` for `si_decimal`, `B`/`KiB`..`PiB` for `iec_binary`), `capacity_standard`, integer `advertised_bytes`, and `exact_label`. Validation uses `decimal.Decimal` (never binary `float`):
   - Multiple capacities under the same model family (`500 GB`, `1 TB`, `2 TB`) remain distinct `product_id` SKUs.
   - IEEE-754 floats are rejected (`float_capacity_rejected`).
   - Spreadsheet-rounded values (e.g., `"1.9 TB"` for `1,920,000,000,000` bytes) or GiB-as-GB misconversions (e.g., `"931.32 GB"` for `1,000,000,000,000` bytes) are rejected (`capacity_rounding_mismatch`).
   - Cross-standard units (e.g., `GiB` with `si_decimal`) are rejected (`ambiguous_capacity_unit`).
3. **Revision- and Firmware-Specific Claims Without Live Health**: `record_revision_claim` attaches product-level claims across `hardware_revision`, `controller_revision`, `nand_revision`, and `firmware_revision` scopes without altering `product_id`. Parallel conflicting claims from independent sources survive side by side; re-submitting the same `(source_id, claim_id)` performs a source correction in place. Unknown hardware revisions stay `hardware_revision: null` with `revision_status: "unresolved"`.
4. **Explicit Unproven Specs, Licensing States, and Curation**: `spec_claims` retain `verification_state` (`verified` | `unverified` | `unknown`; `unknown` requires `value: null`). Records with `unknown_license` or `unapproved_proprietary` stay `published: false` and cannot be published (`unapproved_license_state`); `restricted_scrape` is refused at admission. Publishing a rights-cleared record (`rights_cleared_cc0`, `rights_cleared_mit`, `rights_cleared_open_spec`, `rights_cleared_synthetic`) also requires explicit `curation` (`curation_required`).
5. **Collection Boundary (`hardware_catalog` only)**:
   - Unapproved source bytes (`raw_source_bytes`, `source_bytes`, `publish_source_bytes: true`, `raw_payload`, `raw_value`) are refused at any depth (`unapproved_source_bytes`).
   - Live SMART/health telemetry (`smart_attributes`, `wear_level_pct`, `temperature_c`, `power_on_hours`, `media_errors`, `tbw_consumed`, etc.) is refused at any depth (`forbidden_live_health_data`).
   - Unit serials, device UUIDs, tenant/user/host identifiers, and installation keys are refused at any depth (`forbidden_unit_or_tenant_identifier`).
   - Non-`hardware_catalog` `target_collection` values are refused (`forbidden_target_collection`).

## Input Contract

`StorageCatalogStore.apply(operation)` accepts JSON-compatible dictionaries with `target_collection: "hardware_catalog"` and one of:

| Operation | Required Input Fields | Optional Input Fields |
| --- | --- | --- |
| `register_product` | `manufacturer_id`, `family_id`, `model_slug`, `effective_name`, `registered_at` (ISO-8601 UTC), `protocol`, `bus_interface`, `form_factor`, `capacity` (`{advertised_value, advertised_unit, capacity_standard, advertised_bytes}`), `license_state`, `evidence` (non-empty `[{source_id, source_type, license_state, recorded_at}]`) | `interface_spec`, `media_type` (default `"unknown"`), `hardware_revision`, `part_references`, `spec_claims`, `published`, `curation` |
| `publish_product` | `product_id`, `curated_by`, `curation_status` (`"curated"` \| `"disputed"`), `curated_at` (ISO-8601 UTC) | — |
| `record_revision_claim` | `product_id`, `claim` (`{claim_id, revision_scope, revision_id, field, value, verification_state, license_state, source_id, recorded_at}`) | `claim.claim_kind`, `claim.unit`, `claim.valid_from`, `claim.valid_until`, `claim.uncertain`, `claim.curated` |
| `record_part_reference` | `product_id`, `part_number`, `source_id`, `recorded_at` | — |

Refusal codes: `forbidden_target_collection`, `unapproved_source_bytes`, `forbidden_live_health_data`, `forbidden_unit_or_tenant_identifier`, `unapproved_license_state`, `curation_required`, `invalid_product_shape`, `invalid_interface_combination`, `invalid_capacity_shape`, `float_capacity_rejected`, `ambiguous_capacity_unit`, `capacity_rounding_mismatch`, `missing_evidence`, `invalid_evidence_shape`, `duplicate_product`, `unknown_product`, `invalid_revision_claim`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{"disposition": "accepted", "reason": "ok", "record": <object conforming to schema.v1.json>}`
- **Refused**: `{"disposition": "refused", "reason": "<refusal_code>", ["forbidden_fields": ["..."]]}`

## Fixture Case Evidence and Dispositions (`storage-catalog.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `SC-001-M2-NVME-1TB-REGISTER` | M.2 2280 NVMe PCIe 1 TB, unresolved rev, unverified/unknown specs | `accepted` / `ok` | Baseline M.2 NVMe SKU, `revision_status: "unresolved"`, `published: false`. |
| `SC-002-M2-SATA-1TB-SAME-FORM-FACTOR` | M.2 2280 SATA 1 TB in same form factor | `accepted` / `ok` | Distinct `product_id` from `SC-001`; NVMe vs. SATA independent of M.2 form factor. |
| `SC-003-U2-NVME-DECIMAL-1-92-TB` | U.2 NVMe 1.92 TB (`1920000000000` bytes) | `accepted` / `ok` | Exact decimal `"1.92 TB"` retained without rounding. |
| `SC-004-MULTIPLE-CAPACITIES-500GB` | M.2 2280 NVMe 500 GB (`500000000000` bytes) | `accepted` / `ok` | Multiple capacity SKUs stay distinct (`!= SC-001`). |
| `SC-005-MULTIPLE-CAPACITIES-2TB` | M.2 2280 NVMe 2 TB (`2000000000000` bytes) | `accepted` / `ok` | Multiple capacity SKUs stay distinct (`!= SC-001`). |
| `SC-006-M2-UNKNOWN-PROTOCOL-NOT-INFERRED` | M.2 2280 with `protocol: "unknown"` | `accepted` / `ok` | Unknown protocol preserved; never inferred as NVMe from M.2. |
| `SC-007-SPREADSHEET-ROUNDED-TB-REFUSED` | `"1.9 TB"` paired with `1920000000000` bytes | `refused` / `capacity_rounding_mismatch` | Spreadsheet rounding of 1.92 TB to 1.9 TB refused. |
| `SC-008-SPREADSHEET-GIB-AS-GB-REFUSED` | `"931.32 GB"` paired with `1000000000000` bytes | `refused` / `capacity_rounding_mismatch` | Binary GiB-as-GB spreadsheet conversion refused. |
| `SC-009-FLOAT-CAPACITY-REFUSED` | JSON float `1.92` for `advertised_value` | `refused` / `float_capacity_rejected` | IEEE-754 float capacities rejected. |
| `SC-010-AMBIGUOUS-UNIT-STANDARD-REFUSED` | `"1000 GiB"` with `si_decimal` standard | `refused` / `ambiguous_capacity_unit` | SI/IEC unit-standard mismatch refused. |
| `SC-011-FIRMWARE-CLAIM-FW-2B1Q` | Firmware claim for `FW-2B1Q` on `SC-001` | `accepted` / `ok` | Firmware claim attaches to existing `product_id` (`revision_claims_count: 1`). |
| `SC-012-FIRMWARE-CLAIM-FW-3B2Q` | Second firmware claim for `FW-3B2Q` on `SC-001` | `accepted` / `ok` | Multiple firmware revision claims coexist (`revision_claims_count: 2`). |
| `SC-013-FIRMWARE-CONFLICTING-CLAIM-SURVIVES` | Conflicting `synthetic:community-lab` claim on `FW-2B1Q` | `accepted` / `ok` | Conflicting source claim survives (`revision_claims_count: 3`). |
| `SC-014-FIRMWARE-SOURCE-CORRECTION` | Replacement claim from `synthetic:community-lab` | `accepted` / `ok` | In-place source correction (`revision_claims_count: 3`). |
| `SC-015-PUBLISH-REQUIRES-CURATION` | `publish_product` on `SC-001` without curation | `refused` / `curation_required` | Curated source and status mandatory. |
| `SC-016-PUBLISH-WITH-CURATION` | `publish_product` on `SC-001` with curation | `accepted` / `ok` | Sets `published: true` and `curation_status: "curated"`. |
| `SC-017-UNKNOWN-LICENSE-STAYS-UNPUBLISHED` | Product with `license_state: "unknown_license"` | `accepted` / `ok` | Explicit `unknown_license` retained with `published: false`. |
| `SC-018-PUBLISH-UNKNOWN-LICENSE-REFUSED` | `publish_product` on `SC-017` | `refused` / `unapproved_license_state` | Unapproved license cannot be published. |
| `SC-019-SOURCE-BYTES-REFUSED` | Product with `raw_source_bytes` | `refused` / `unapproved_source_bytes` | Unapproved source bytes rejected at admission. |
| `SC-020-LIVE-HEALTH-SMART-REFUSED` | Product with `smart_attributes`, `wear_level_pct`, `temperature_c` | `refused` / `forbidden_live_health_data` | Live health / SMART data rejected from `hardware_catalog`. |
| `SC-021-UNIT-SERIAL-TENANT-REFUSED` | Product with `serial_number`, `device_id`, `tenant_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Unit serials and tenant/device IDs rejected. |
| `SC-022-WRONG-COLLECTION-REFUSED` | Operation targeting `user_data` | `refused` / `forbidden_target_collection` | Collection boundary enforced. |
| `SC-023-CONTRADICTORY-INTERFACE-REFUSED` | `protocol: "nvme"` with `bus_interface: "sata"` | `refused` / `invalid_interface_combination` | Contradictory interface/bus pairing rejected. |
| `SC-024-DUPLICATE-PRODUCT-REFUSED` | Duplicate of `SC-001` SKU tuple | `refused` / `duplicate_product` | Duplicate SKU registration rejected. |

## Traceability to Acceptance Criteria

| Criterion / Testing Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| NVMe vs. SATA distinguished independently of form factor; decimal capacities retained unambiguously | `SC-001`..`SC-006`, `test_nvme_and_sata_distinguished_independently_of_form_factor`, `test_multiple_decimal_capacities_and_iec_vs_si_boundaries` | `PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/storage-catalog/` |
| Spec names exact input contract, expected output shape, and evidence/disposition per fixture case | Input Contract, Expected Output Shape, and 24-row Fixture Case table above | Diff review against `storage-catalog.json` |
| Implementation passes named fixture cases | `tests/fixtures/uad/hardware-catalog/storage-catalog.json` (24 cases) | `test_fixture_cases_replay` |
| M.2 SATA, NVMe, multiple capacities, capacity spreadsheet rounding, and firmware-specific case | `SC-001`..`SC-014`, `test_capacity_validation_negative_and_rounding_cases`, `test_firmware_and_revision_claims_windows_and_parallel_sources` | `PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/` |
