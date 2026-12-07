# Motherboard Catalog Specification (`UAD-E08-WP12-T01`)

- **Issue**: `#590` (`UAD-E08-WP12-T01`), Parent `#568` (`UAD-E08-WP12`), Subtask `#612` (`UAD-E08-WP12-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Dependencies**: `UAD-E08-WP01-T01` (`#526`, Hardware Taxonomy), `UAD-E08-WP07-T01` (`#532`, Hardware Revisions)
- **Schema Contract**: [`schemas/hardware-catalog/motherboard-catalog/motherboard-catalog.v1.json`](../../../schemas/hardware-catalog/motherboard-catalog/motherboard-catalog.v1.json)
- **Reference Implementation**: [`schemas/hardware-catalog/motherboard-catalog/e08_wp12_motherboard_catalog.py`](../../../schemas/hardware-catalog/motherboard-catalog/e08_wp12_motherboard_catalog.py)
- **Test Suite**: [`schemas/hardware-catalog/motherboard-catalog/test_e08_wp12_motherboard_catalog.py`](../../../schemas/hardware-catalog/motherboard-catalog/test_e08_wp12_motherboard_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/motherboard-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/motherboard-catalog.json)

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Stores product-level motherboard models, documented PCB revisions, sockets, chipsets, supported memory, revision/firmware-scoped compatibility notes, and provenance. Unit serials (`board_serial`, `baseboard_serial`, `serial_number`), host asset tags (`host_asset_tag`, `asset_tag`, `chassis_asset_tag`), device UUIDs, tenant/user IDs, and raw observations are rejected at any depth with `forbidden_unit_or_tenant_identifier`.
2. **Board Model vs Documented PCB Revisions**: Model-level facts remain available when PCB revision is unknown (`pcb_revisions: []`). Multiple PCB revisions under the same board marketing name remain distinct records (`revision_id`) and lookup without an explicit `pcb_revision` returns `ambiguous_revision` with `default_revision_inferred: false`.
3. **Compatibility Tied to Explicit Board and Firmware Qualifiers**: Every compatibility note requires `board_qualifier.pcb_revision` (matching a documented revision on the board model) and `firmware_qualifier` (`firmware_vendor` + at least one concrete version bound `exact_version`, `min_version`, or `max_version`). Generic firmware support claims (`any`, `all`, `generic`, `latest`, or missing qualifiers) are refused with `missing_compatibility_qualifiers`.
4. **Explicit Unproven Specs and Licensing States (Decision 5A)**: Every spec carries `verification_state` (`verified`, `unverified`, `unknown`, with `unknown` requiring `value: null`). Mutating operations require explicit rights-cleared `licensing` (`rights_cleared: true` and an approved `license_state`) plus non-empty `evidence` (`rights` in `{"cleared", "synthetic"}`, with non-empty `terms` when `"cleared"`). Unapproved source bytes (`raw_source_bytes`, `source_bytes`, `unapproved_source_bytes`, or `publish_source_bytes: true`) and unapproved licenses are refused with `unapproved_source_bytes_or_license` and `source_bytes_published` is always `false`.

## Input Contract

`MotherboardCatalogStore.apply(operation)` accepts JSON objects targeting `target_collection: "hardware_catalog"`:

- `register_board_model`: `{manufacturer_id, model_slug, marketing_name, form_factor, socket, chipset, supported_memory, spec_claims?, licensing, evidence, registered_at}`
- `register_pcb_revision`: `{board_model_id, pcb_revision, revision_status?, socket?, chipset?, supported_memory?, spec_claims?, valid_from?, valid_until?, licensing, evidence, recorded_at}`
- `record_compatibility_note`: `{board_model_id, board_qualifier: {pcb_revision}, firmware_qualifier: {firmware_vendor, exact_version?|min_version?|max_version?, agesa_or_microcode?}, target_component_class, target_identifier, compatibility_status, verification_state, note, licensing, evidence, recorded_at}`
- `lookup_board_by_marketing_name`: `{marketing_name, pcb_revision?}`
- `resolve_compatibility`: `{board_model_id, pcb_revision, firmware_version, firmware_vendor?, target_component_class?, target_identifier?}`

Refusal codes: `invalid_operation_shape`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unapproved_source_bytes_or_license`, `missing_licensing`, `missing_evidence`, `invalid_evidence_shape`, `cleared_rights_require_terms`, `invalid_board_model_shape`, `duplicate_board_model`, `unknown_board_model`, `invalid_pcb_revision`, `invalid_pcb_revision_shape`, `duplicate_pcb_revision`, `missing_compatibility_qualifiers`, `unknown_pcb_revision`, `invalid_compatibility_note_shape`, `duplicate_compatibility_note`, `invalid_lookup_query`, `unknown_operation`.

## Expected Output Shape

- **Accepted (mutating operations)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", [revision_id|note_id], record: <conforms to motherboard-catalog.v1.json>}`
- **Accepted (`lookup_board_by_marketing_name`)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", lookup: {marketing_name, pcb_revision_filter, resolution_status, ambiguous, default_revision_inferred: false, candidates: [...]}}`
- **Accepted (`resolve_compatibility`)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", resolution: {board_model_id, pcb_revision, firmware_version, firmware_vendor, matched_notes: [...], unmatched_note_count}}`
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields], [missing_qualifiers], [license_state]}`

## Fixture Case Evidence and Dispositions (`motherboard-catalog.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Evidence / Invariant Verified |
| --- | --- | --- | --- |
| `MB-001-REGISTER-BOARD-MODEL` | Valid board model with `unverified` memory speed and synthetic licensing | `accepted` / `ok` | Model facts registered with `pcb_revisions: []`, `source_bytes_published: false`. |
| `MB-002-REGISTER-PCB-REV-1-0` | Register PCB revision `1.0` on `MB-001` | `accepted` / `ok` | First documented revision recorded (`pcb_revisions_count: 1`). |
| `MB-003-REGISTER-PCB-REV-2-0` | Register PCB revision `2.0` on `MB-001` (`CC0-1.0` cleared + unverified VRM claim) | `accepted` / `ok` | Second revision under same marketing name kept separate (`pcb_revisions_count: 2`). |
| `MB-004-LOOKUP-MARKETING-NAME-AMBIGUOUS-REVISIONS` | Lookup `"SynthBoard Z790 Pro"` without `pcb_revision` | `accepted` / `ok` | `ambiguous_revision`, candidates `["1.0", "2.0"]`, `default_revision_inferred: false`. |
| `MB-005-LOOKUP-MARKETING-NAME-EXPLICIT-REVISION` | Lookup `"SynthBoard Z790 Pro"` with `pcb_revision: "2.0"` | `accepted` / `ok` | `resolved`, candidate `["2.0"]`, `default_revision_inferred: false`. |
| `MB-006-GENERIC-FIRMWARE-CLAIM-REFUSED` | Compatibility note with `pcb_revision: "any"`, `firmware_vendor: "generic"`, `min_version: "generic"` | `refused` / `missing_compatibility_qualifiers` | Generic firmware support claim rejected; missing qualifiers enumerated. |
| `MB-007-UNQUALIFIED-FIRMWARE-VERSION-REFUSED` | Compatibility note with `pcb_revision: "1.0"` and `min_version: "latest"` | `refused` / `missing_compatibility_qualifiers` | Generic `"latest"` firmware bound rejected. |
| `MB-008-COMPAT-NOTE-REV-1-WITH-EXPLICIT-FIRMWARE` | Compatibility note for PCB `1.0`, `Synthetic-AMI >= 1.20` | `accepted` / `ok` | Compatibility tied to explicit board + firmware qualifiers. |
| `MB-009-COMPAT-NOTE-REV-2-UNVERIFIED-MEMORY` | Unverified memory note for PCB `2.0`, `Synthetic-AMI >= 2.00` | `accepted` / `ok` | Unproven compatibility stored explicitly as `unverified`. |
| `MB-010-RESOLVE-COMPAT-REV-1-MATCHES` | Resolve compatibility for PCB `1.0`, BIOS `1.25` | `accepted` / `ok` | Returns `matched_note_count: 1`. |
| `MB-011-RESOLVE-COMPAT-REV-2-ISOLATED-AT-1-25` | Resolve compatibility for PCB `2.0`, BIOS `1.25` | `accepted` / `ok` | Returns `matched_note_count: 0` (Rev `1.0` note does not apply to Rev `2.0`). |
| `MB-012-BOARD-SERIAL-REJECTED` | `register_board_model` with `board_serial` | `refused` / `forbidden_unit_or_tenant_identifier` | `forbidden_fields: ["board_serial"]`. |
| `MB-013-HOST-ASSET-TAG-REJECTED` | `record_compatibility_note` with nested `host_asset_tag` | `refused` / `forbidden_unit_or_tenant_identifier` | `forbidden_fields: ["host_asset_tag"]`. |
| `MB-014-UNAPPROVED-SOURCE-BYTES-REFUSED` | `register_board_model` with `raw_source_bytes` | `refused` / `unapproved_source_bytes_or_license` | Unapproved source bytes refused. |
| `MB-015-UNAPPROVED-LICENSE-REFUSED` | `register_board_model` with `unapproved_proprietary` | `refused` / `unapproved_source_bytes_or_license` | Rejected licensing state enforced. |
| `MB-016-CLEARED-WITHOUT-TERMS-REFUSED` | Evidence with `rights: "cleared"` and empty `terms` | `refused` / `cleared_rights_require_terms` | Cleared rights require explicit license terms. |
| `MB-017-USER-DATA-COLLECTION-REFUSED` | Operation with `target_collection: "user_data"` | `refused` / `forbidden_target_collection` | Collection boundary enforced. |
| `MB-018-UNKNOWN-SPEC-AND-NO-REVISION-MODEL-FACTS` | Board model with `unknown` chipset/memory and no PCB revisions | `accepted` / `ok` | Unknown specs and absent revision kept explicit without invention. |

## Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/motherboard-catalog/
```
