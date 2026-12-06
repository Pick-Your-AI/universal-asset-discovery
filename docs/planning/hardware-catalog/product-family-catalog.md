# Product Family Catalog Specification (`UAD-E08-WP03-T01`)

- **Issue**: `#528` (`UAD-E08-WP03-T01`), Parent `#506` (`UAD-E08-WP03`), Subtask `#560` (`UAD-E08-WP03-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/product-family-catalog/schema.v1.json`](../../../schemas/hardware-catalog/product-family-catalog/schema.v1.json)
- **Resolver Implementation**: [`schemas/hardware-catalog/product-family-catalog/product_family_catalog.py`](../../../schemas/hardware-catalog/product-family-catalog/product_family_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/product-family-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/product-family-catalog.json)
- **Dependency**: manufacturer catalog (#527) — family records reference the manufacturer's namespaced identifier.

## Core Invariants

1. **Manufacturer-Scoped Canonical Families**: a family is identified by a UUID (uuid5 over manufacturer id plus family slug). The same slug under two manufacturers yields two distinct family ids — identity is never shared across brands based on text.
2. **Stable Family IDs Across Rename**: renames append as-of versioned effective names (`name`, `as_of`, `until`) and never change the family id. Rename times must advance; a rename before the previous boundary is refused with `rename_time_must_advance`.
3. **Marketing Series Separate From Microarchitecture And Revision**: marketing aliases (`marketing` / `oem` / `historical`) are attributed with a source and timestamp and never change the canonical effective name; the microarchitecture is its own optional field; a missing revision stays `revision_status: "unresolved"` instead of being invented.
4. **Rebrands Are Explicit Relationships**: a rebrand, acquisition or spin-off links two distinct families (`link_families`) with a recorded time; self-links are refused with `self_link_refused`.
5. **Collection Boundary (`hardware_catalog` only)**: tenant, serial, unit, device, installation and raw observation keys are refused at any depth with `forbidden_unit_or_tenant_identifier`; a non-hardware_catalog target refuses with `forbidden_target_collection`.
6. **Evidence And Explicit Verification**: registration requires evidence with a source and an ISO-8601 UTC `recorded_at`; spec claims keep explicit `verified` / `unverified` / `unknown` states and unproven claims stay `unverified`.

## Input Contract

`ProductFamilyCatalogStore.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_family`: `{manufacturer_id, family_slug, effective_name, registered_at, microarchitecture?, revision_id?, spec_claims?, evidence[]}`
- `rename_family`: `{family_id, new_effective_name, as_of}`
- `record_alias`: `{family_id, alias, alias_type, source_id, recorded_at}`
- `link_families`: `{family_id, other_family_id, relationship, recorded_at}`
- `family_as_of`: `{family_id, at}`

Refusals: `invalid_family_shape`, `duplicate_family`, `missing_evidence`, `invalid_evidence_shape`, `unknown_family`, `rename_time_must_advance`, `invalid_alias_shape`, `self_link_refused`, `invalid_relationship`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: <conforms to schema.v1.json>}` (register/rename/alias), `{..., link: {...}}` (link_families), `{..., record: {family_id, at, effective_name, family_slug}}` (family_as_of).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `PF-001` | valid family, unresolved revision, unverified claim | `accepted` / `ok` | Stable UUID; explicit unresolved revision. |
| `PF-002` | same slug under a second manufacturer | `accepted` / `ok` | Distinct family id — never shared by text. |
| `PF-003` | rename with advancing as-of | `accepted` / `ok` | Same family id, two as-of versioned names. |
| `PF-004` / `PF-005` | as-of lookups before/after the rename | `accepted` / `ok` | Correct effective name per boundary. |
| `PF-006` | marketing alias attributed | `accepted` / `ok` | Alias separate from canonical name. |
| `PF-007` | family with microarchitecture and revision | `accepted` / `ok` | Marketing series vs microarchitecture vs revision separate. |
| `PF-008` | rebrand between the two distinct families | `accepted` / `ok` | Explicit relationship link. |
| `PF-009` | self rebrand | `refused` / `self_link_refused` | No self links. |
| `PF-010` | tenant/serial/device keys | `refused` / `forbidden_unit_or_tenant_identifier` | Zero unit data in hardware_catalog. |
| `PF-011` | unit key nested in evidence | `refused` / `forbidden_unit_or_tenant_identifier` | Refused at any depth. |
| `PF-012` | user_data target | `refused` / `forbidden_target_collection` | Collection boundary. |
| `PF-013` | no evidence | `refused` / `missing_evidence` | Evidence mandatory. |
| `PF-014` | duplicate manufacturer + slug | `refused` / `duplicate_family` | One identity per scope. |
| `PF-015` | rename unknown family | `refused` / `unknown_family` | Unknown ids refused. |
| `PF-016` | rename time going backwards | `refused` / `rename_time_must_advance` | Monotonic as-of boundaries. |
| `PF-017` | alias for unknown family | `refused` / `unknown_family` | Unknown ids refused. |
| `PF-018` | alias type outside vocabulary | `refused` / `invalid_alias_shape` | Closed alias vocabulary. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Family IDs stable across rename and never shared across brands based on text | `PF-001`..`PF-003`, `PF-008`; `test_rename_keeps_id_stable_and_as_of_labels_switch`, `test_same_slug_two_manufacturers_never_share_identity` | `pytest -q schemas/hardware-catalog/product-family-catalog/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 18-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/product-family-catalog.json` (18 cases) | `test_fixture_cases_replay` |
| Testing requirement: same family slug from two manufacturers and a rebrand; assert links and as-of labels | `PF-002`, `PF-008`, `PF-004`/`PF-005` | `test_fixture_cases_replay` |
