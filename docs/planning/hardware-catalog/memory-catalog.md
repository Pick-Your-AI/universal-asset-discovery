# Memory Catalog Specification (`UAD-E08-WP10-T01`)

- **Issue**: `#588` (`UAD-E08-WP10-T01`), Parent `#566` (`UAD-E08-WP10`), Subtask `#610` (`UAD-E08-WP10-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/memory-catalog/schema.v1.json`](../../../schemas/hardware-catalog/memory-catalog/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/memory-catalog/e08_wp10_memory_catalog.py`](../../../schemas/hardware-catalog/memory-catalog/e08_wp10_memory_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/memory-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/memory-catalog.json)
- **Dependencies**:
  - Hardware taxonomy (`#526` / `UAD-E08-WP01-T01`): `canonical_class_id = "hw.class.memory.dram"`, `entity_role = "constituent_component"`, Decision 5A rights-cleared licensing, explicit unresolved revisions, and explicit unverified specs.
  - Product model catalog (`#529` / `UAD-E08-WP04-T01`): manufacturer/family-scoped product identity, evidence-backed part references, curated publication, and `hardware_catalog` collection boundary.

## Core Invariants

1. **Product-Level Memory Identity Without Stick Serials**:
   - `memory_product_id` is a deterministic `uuid5` over `(manufacturer_id, module_family, model_slug)`.
   - Describes `memory_technology`, `module_family`, `capacity`, `speed`, `form_factor`, `mounting_type`, and `ecc_claim` at product level only.
   - Stick serials (`stick_serial`, `module_serial`, `dimm_serial`, `serial_number`, `unit_serial`), `device_id` / `device_uuid`, `tenant_id`, slot/installation observations (`dimm_slot`, `slot_id`, `installed_at`), and raw observation payloads are refused at any depth with `forbidden_unit_or_tenant_identifier`.
2. **MT/s and MHz Are Distinct**:
   - `speed.transfer_rate` strictly uses unit `"MT/s"` (megatransfers per second).
   - `speed.clock_frequency` strictly uses unit `"MHz"` with `clock_domain = "io_bus_clock"` (megahertz I/O bus clock).
   - Omitted `clock_frequency` stays `{value: null, unit: "MHz", clock_domain: "io_bus_clock", verification_state: "unknown"}` rather than copying the `MT/s` value.
   - Swapped units (`unit: "MHz"` on `transfer_rate`, `unit: "MT/s"` on `clock_frequency`), `"MHz"` in `speed_grade_label` or leading `raw_notation`, or DDR/LPDDR (`DDR3`..`DDR5`, `LPDDR4`..`LPDDR5X`) claims where `transfer_rate != 2 * clock_frequency` (tolerance `<= 2` MT/s for `1/3` integer rounding such as `2666 MT/s` / `1333 MHz`) are refused with `mislabelled_mhz_speed`.
3. **Byte Units Are Explicit**:
   - Numeric capacities must declare an explicit byte unit from `BYTE_UNIT_TABLE`: IEC binary (`B`, `KiB`, `MiB`, `GiB`, `TiB` — `byte_base = 2`, `unit_standard = "IEC_binary"`) or SI decimal (`KB`, `MB`, `GB`, `TB` — `byte_base = 10`, `unit_standard = "SI_decimal"`).
   - Exact `capacity_bytes` is computed deterministically from `value` and `unit`.
   - Bit units (such as `Gb`, `Gibit`, `Mb`), rate/frequency units (`MT/s`, `MHz`), missing units, or mismatched `unit_standard` / `byte_base` / `capacity_bytes` are refused with `incompatible_capacity_unit`.
4. **Unknown ECC Stays Unasserted**:
   - `ecc_claim.support` uses the closed vocabulary `{"ecc", "non_ecc", "on_die_ecc_only", "unknown"}`.
   - Omitted `ecc_claim` or `support: "unknown"` normalizes to `{support: "unknown", asserted: false, verification_state: "unknown"}`.
   - Asserting `asserted: true` or `verification_state: "verified"` when `support == "unknown"` (or `asserted: false` when `support != "unknown"`) is refused with `invalid_ecc_claim`.
5. **Form Factor and Mounting Consistency**:
   - Socketed DIMM/SODIMM/RDIMM/LRDIMM/UDIMM/CAMM2/LPCAMM2/MRDIMM form factors require `mounting_type: "socketed"` (defaulted if omitted); soldered form factors (`soldered_on_board`, `soldered_on_package`) require `mounting_type: "soldered"`.
   - Contradictory combinations (e.g. `soldered_on_board` with `mounting_type: "socketed"`) are refused with `incompatible_form_factor_mounting`.
6. **Unproven Specs, Revisions, and Licensing States Explicit; Zero Unapproved Source Bytes**:
   - Omitted/null `revision_id` stays `{revision_status: "unresolved", revision_id: null}`.
   - Unapproved source bytes (`raw_source_bytes`, `publish_source_bytes: true`, `source_bytes_published: true`) and rejected licenses (`unapproved_proprietary`, `restricted_scrape`) are refused with `unapproved_source_bytes_or_license`.
   - `unknown_license` with `rights_cleared: false` may be stored explicitly as an unpublished quarantined record (`published: false`), and cannot be published (`publish_memory_product` returns `unapproved_source_bytes_or_license`).
   - Publication (`published: true`) requires both cleared licensing rights and explicit curation (`curated_by`, `curation_status` in `{"curated", "disputed"}`, `curated_at`).

## Input Contract

`MemoryCatalogStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"`:

- `register_memory_product`:
  `{target_collection, operation, manufacturer_id, module_family, model_slug, model_name, memory_technology, form_factor, mounting_type?, revision_id?, capacity: {value, unit, unit_standard?, byte_base?, capacity_bytes?, verification_state?}, speed: {transfer_rate: {value, unit, verification_state?}, clock_frequency?: {value, unit, verification_state?}, speed_grade_label?, raw_notation?}, ecc_claim?: {support, asserted?, verification_state?}, spec_claims?: [...], evidence: [{source_id, source_type?, recorded_at}], licensing: {license_state, rights_cleared, provenance: {source_id, source_type, rights_basis, recorded_at}}}`
- `publish_memory_product`:
  `{target_collection, operation, memory_product_id, curated_by, curation_status, curated_at}`
- `record_part_reference`:
  `{target_collection, operation, memory_product_id, part_number, source_id, recorded_at}`

Refusal codes:
`forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `invalid_memory_product_shape`, `duplicate_memory_product`, `invalid_memory_technology`, `invalid_form_factor`, `incompatible_form_factor_mounting`, `incompatible_capacity_unit`, `invalid_capacity`, `mislabelled_mhz_speed`, `invalid_speed_notation`, `invalid_ecc_claim`, `missing_evidence`, `invalid_evidence_shape`, `missing_licensing`, `incomplete_licensing_provenance`, `unapproved_source_bytes_or_license`, `unknown_memory_product`, `curation_required`, `invalid_part_reference`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{"disposition": "accepted", "reason": "ok", "record": <conforms to schema.v1.json>}`
- **Refused**: `{"disposition": "refused", "reason": <refusal_code>, ["forbidden_fields": [...]]}`

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `MC-001-DDR5-DIMM-VALID` | DDR5 UDIMM, 32 GiB, 6000 MT/s, 3000 MHz, on-die ECC, null revision | `accepted` / `ok` | MT/s vs MHz distinct, IEC `GiB` -> exact bytes, unresolved revision explicit, unpublished. |
| `MC-002-DDR4-RDIMM-UNKNOWN-ECC-UNASSERTED` | DDR4 RDIMM, 64 GiB, 3200 MT/s, omitted clock & omitted ECC | `accepted` / `ok` | Unknown ECC unasserted (`support: "unknown"`, `asserted: false`); clock frequency stays `unknown` in MHz. |
| `MC-003-SOLDERED-LPDDR5X-VALID` | Soldered LPDDR5X on board, 16 GiB, 7500 MT/s, 3750 MHz, unverified non-ECC | `accepted` / `ok` | Soldered form factor & `mounting_type: "soldered"`, explicit `unverified` ECC claim. |
| `MC-004-SI-DECIMAL-BYTE-UNIT-EXPLICIT` | DDR4 UDIMM, 32 GB (SI decimal), 3200 MT/s, 1600 MHz | `accepted` / `ok` | SI `GB` (`byte_base: 10`, `32000000000` bytes) distinguished from IEC `GiB`. |
| `MC-005-PART-REFERENCE-EVIDENCE-BACKED` | Attach vendor MPN to `MC-001` | `accepted` / `ok` | Evidence-backed part reference preserves `memory_product_id`. |
| `MC-006-PUBLISH-REQUIRES-CURATION` | Publish `MC-001` without curation metadata | `refused` / `curation_required` | Curated source and status mandatory for publication. |
| `MC-007-PUBLISH-WITH-CURATED-SOURCE` | Publish `MC-001` with curator, status `curated`, timestamp | `accepted` / `ok` | Published canonical record carries curation metadata. |
| `MC-008-MISLABELLED-MHZ-ON-TRANSFER-RATE-REFUSED` | DDR4 transfer rate submitted as `3200 MHz` | `refused` / `mislabelled_mhz_speed` | Rejects MHz unit on `transfer_rate`. |
| `MC-009-MISLABELLED-MHZ-EQUAL-TO-MTS-REFUSED` | DDR5 claiming `6000 MT/s` and `6000 MHz` I/O clock | `refused` / `mislabelled_mhz_speed` | Rejects 1:1 MHz/MT/s mislabelling on DDR memory. |
| `MC-010-MTS-ON-CLOCK-FREQUENCY-REFUSED` | `clock_frequency` submitted with unit `MT/s` | `refused` / `mislabelled_mhz_speed` | Rejects `MT/s` in `clock_frequency` field. |
| `MC-011-INCOMPATIBLE-CAPACITY-BIT-UNIT-REFUSED` | Capacity submitted in bit unit `Gb` (`16 Gb`) | `refused` / `incompatible_capacity_unit` | Rejects bit units for module byte capacity. |
| `MC-012-INCOMPATIBLE-CAPACITY-RATE-OR-MISSING-UNIT-REFUSED` | Capacity submitted with unit `MT/s` | `refused` / `incompatible_capacity_unit` | Rejects non-capacity units. |
| `MC-013-INCOMPATIBLE-CAPACITY-STANDARD-MISMATCH-REFUSED` | Capacity `16 GiB` claiming `unit_standard: "SI_decimal"` | `refused` / `incompatible_capacity_unit` | Rejects contradictory unit standard / byte base. |
| `MC-014-UNKNOWN-ECC-ASSERTED-REFUSED` | `ecc_claim` with `support: "unknown"` and `asserted: true` | `refused` / `invalid_ecc_claim` | Unknown ECC can never be asserted. |
| `MC-015-SOLDERED-SOCKETED-CONTRADICTION-REFUSED` | `form_factor: "soldered_on_board"` with `mounting_type: "socketed"` | `refused` / `incompatible_form_factor_mounting` | Enforces soldered vs socketed consistency. |
| `MC-016-STICK-SERIAL-AND-TENANT-REFUSED` | Payload containing `stick_serial`, `serial_number`, `device_id`, `tenant_id`, nested `dimm_slot` | `refused` / `forbidden_unit_or_tenant_identifier` | Zero stick serials or user/device data in `hardware_catalog`. |
| `MC-017-UNAPPROVED-SOURCE-BYTES-REFUSED` | `raw_source_bytes` and `unapproved_proprietary` license | `refused` / `unapproved_source_bytes_or_license` | Unapproved source bytes never published. |
| `MC-018-WRONG-COLLECTION-REFUSED` | `target_collection: "user_data"` | `refused` / `forbidden_target_collection` | Strict `hardware_catalog` collection boundary. |
| `MC-019-QUARANTINED-UNKNOWN-LICENSE-EXPLICIT` | `license_state: "unknown_license"`, `rights_cleared: false` | `accepted` / `ok` | Explicit quarantined licensing state (`published: false`). |
| `MC-020-PUBLISH-QUARANTINED-LICENSE-REFUSED` | Attempt to publish `MC-019` without cleared rights | `refused` / `unapproved_source_bytes_or_license` | Uncleared records remain unpublished. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| MT/s and MHz are distinct, byte units explicit, and unknown ECC unasserted | `MC-001`..`MC-004`, `MC-008`..`MC-014`; `schema.v1.json`; `e08_wp10_memory_catalog.py` | `test_fixture_cases_replay`, `test_mts_and_mhz_distinct_and_mislabelled_refused`, `test_explicit_byte_units_and_incompatible_units_refused`, `test_unknown_ecc_remains_unasserted` |
| Spec names exact input contract, expected output shape, and evidence/disposition for `memory-catalog.json` | Input Contract, Expected Output Shape, and 20-row Fixture Case table above | Reviewer diff against `tests/fixtures/uad/hardware-catalog/memory-catalog.json` |
| Implementation passes named fixture cases and testing requirements (DDR DIMM, soldered memory, mislabelled MHz, incompatible capacity-unit) | `tests/fixtures/uad/hardware-catalog/memory-catalog.json` (20 cases) | `PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/memory-catalog/` |
