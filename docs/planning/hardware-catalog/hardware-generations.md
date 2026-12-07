# Hardware Generations Specification (`UAD-E08-WP06-T01`)

- **Issue**: `#531` (`UAD-E08-WP06-T01`), Parent `#509` (`UAD-E08-WP06`), Subtask `#563` (`UAD-E08-WP06-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/hardware-generations/hardware-generations.schema.json`](../../../schemas/hardware-catalog/hardware-generations/hardware-generations.schema.json)
- **Implementation**: [`schemas/hardware-catalog/hardware-generations/e08_wp06_hardware_generations.py`](../../../schemas/hardware-catalog/hardware-generations/e08_wp06_hardware_generations.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/hardware-generations.json`](../../../tests/fixtures/uad/hardware-catalog/hardware-generations.json)
- **Test Suite**: [`schemas/hardware-catalog/hardware-generations/test_e08_wp06_hardware_generations.py`](../../../schemas/hardware-catalog/hardware-generations/test_e08_wp06_hardware_generations.py)
- **Dependency**: product model catalog (`#529`, `UAD-E08-WP04-T01`)

## Core Invariants

1. **Vendor-Scoped Generation Identities**: Every generation definition is identified by deterministic UUID5 over `(vendor_id, vocabulary, generation_code)`. Overlapping labels across vendors (e.g. `"Gen 4"` under Vendor Alpha vs Vendor Beta) never collide or merge.
2. **Controlled Technical Vocabularies & Source Dates**: Technical claims require a vocabulary in `{microarchitecture, silicon_generation, bus_generation, compute_architecture, vendor_technical_taxonomy}` and an explicit ISO-8601 `source_date`.
3. **Independent of Launch Dates & Product Family**: `launch_date` is stored strictly as optional reference metadata and never determines technical generation or overrides `source_date`. `product_family_id` is independent: products sharing one family can hold distinct technical generations (mixed-generation product families).
4. **Unverified Generation Remains Unknown**: Only active, in-window, non-superseded technical claims with `verification_state == "verified"` resolve `effective_generation`. Unverified claims, unknown claims, expired claims, and conflicting parallel claims leave `effective_generation == "unknown"` and `resolved_generation == null`.
5. **Marketing Names Never Overwrite Technical Claims**: Vendor marketing names are recorded separately in `marketing_names`. They never enter technical generation resolution, never overwrite a technical generation claim, and never synthesize a technical generation when no verified technical claim exists.
6. **Revised Publications Preserve Lineage**: Superseding a prior claim via `supersedes_claim_id` requires a non-regressing `source_date`, marks the prior claim `status: "superseded"` with `superseded_by`, and preserves full claim history without destroying source provenance.
7. **Collection Boundary & Unapproved Source Protection**: `hardware_catalog` only (`user_data` and `software_catalog` refused). Unit serials, tenant/user/device/observation keys, and raw source byte fields are refused at any depth. Publication is refused if any active backing claim or definition carries `source_approval_state: "unapproved"`. Unproven `spec_claims` keep explicit `verification_state` and `license_state`.

## Input Contract

`HardwareGenerationCatalogStore.apply(operation)` accepts operations targeting `target_collection: "hardware_catalog"` (omitted only for read-only `resolve_generation`):

- `register_generation_definition`: `{vendor_id, vocabulary, generation_code, canonical_label, source_id, source_date, evidence[], launch_date?, verification_state?, license_state?, source_approval_state?, spec_claims?}`
- `record_generation_claim`: `{claim_id, vendor_id, subject_type, subject_id, vocabulary, generation_code, source_id, source_date, evidence[], product_family_id?, generation_id?, observed_at?, valid_from?, valid_until?, launch_date?, verification_state?, license_state?, source_approval_state?, supersedes_claim_id?, spec_claims?}`
- `record_marketing_name`: `{claim_id, vendor_id, subject_type, subject_id, marketing_name, source_id, source_date, evidence[], product_family_id?, launch_date?, verification_state?, source_approval_state?}`
- `publish_generation_record`: `{vendor_id, subject_id}`
- `resolve_generation`: `{vendor_id, subject_id, vocabulary?, at?}`

Refusal codes: `invalid_operation`, `unknown_operation`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unapproved_source_bytes_refused`, `unapproved_source_refused`, `invalid_generation_definition`, `duplicate_generation_definition`, `unknown_generation_definition`, `vendor_scope_mismatch`, `generation_definition_mismatch`, `invalid_vocabulary`, `invalid_source_date`, `invalid_launch_date`, `invalid_query_date`, `invalid_validity_window`, `invalid_claim_shape`, `invalid_marketing_claim`, `duplicate_claim`, `unknown_superseded_claim`, `source_date_regression`, `unknown_subject`, `missing_evidence`, `invalid_evidence_shape`, `invalid_spec_claims`.

## Expected Output Shape

- **Accepted (`register_generation_definition`)**: `{disposition: "accepted", reason: "ok", definition: {generation_id, vendor_id, vocabulary, generation_code, canonical_label, source_id, source_date, launch_date, verification_state, license_state, source_approval_state, evidence, spec_claims}}`.
- **Accepted (`record_generation_claim`, `record_marketing_name`, `publish_generation_record`, `resolve_generation`)**: `{disposition: "accepted", reason: "ok", record: <conforms to hardware-generations.schema.json>}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions (`tests/fixtures/uad/hardware-catalog/hardware-generations.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `HG-001` | Register `gen-4` under `uad-hw-ven:synthetic-alpha` | `accepted` / `ok` | Vendor-scoped UUID5 generation definition. |
| `HG-002` | Register overlapping `Gen 4` under `uad-hw-ven:synthetic-beta` | `accepted` / `ok` | Distinct `generation_id` across vendors. |
| `HG-003` | Register `gen-3` under `uad-hw-ven:synthetic-alpha` | `accepted` / `ok` | Second generation available for mixed-family test. |
| `HG-004` | Unverified claim + unverified spec/license on `m1` | `accepted` / `ok` | `generation_status: "unknown"`, `effective_generation: "unknown"`, explicit `unverified` states. |
| `HG-005` | Verified `gen-4` claim with `source_date` != `launch_date` | `accepted` / `ok` | `effective_generation: "gen-4"`; `source_date` independent of `launch_date`. |
| `HG-006` | Verified marketing name `"Alpha Ultra Series 9000"` on `m2` | `accepted` / `ok` | Marketing name kept separate; technical `gen-4` untouched. |
| `HG-007` | Marketing name `"Alpha NextGen X"` alone on `m3` | `accepted` / `ok` | Marketing name never synthesizes technical generation (`unknown`). |
| `HG-008` | Verified `gen-3` claim on `m4` in same family as `m2` | `accepted` / `ok` | Mixed-generation product family supported. |
| `HG-009` | Initial unverified `gen-3` claim `rev1` on `m5-b0` | `accepted` / `ok` | Initial claim stays `unknown` before revision. |
| `HG-010` | Revised publication `rev2` superseding `rev1` with newer `source_date` | `accepted` / `ok` | Lineage preserved (`superseded_by`), active becomes `gen-4`. |
| `HG-011` | Revised publication with earlier `source_date` than `rev2` | `refused` / `source_date_regression` | Source date monotonicity enforced on revisions. |
| `HG-012` | Parallel verified claim part 1 (`gen-3`) on `m6` | `accepted` / `ok` | Single verified claim resolves `gen-3`. |
| `HG-013` | Conflicting parallel verified claim part 2 (`gen-4`) on `m6` | `accepted` / `ok` | Both claims survive; `generation_status: "disputed"`, `effective_generation: "unknown"`. |
| `HG-014` | Validity window bounded claim (`2025-01-01`..`2025-12-31`) on `m7` | `accepted` / `ok` | Verified inside window (`2025-06-01`), `unknown` outside (`2026-01-15`). |
| `HG-015` | Beta claim referencing Alpha's `generation_id` (`HG-001`) | `refused` / `vendor_scope_mismatch` | Cross-vendor generation reuse refused. |
| `HG-016` | Definition using vocabulary `"marketing_buzzword"` | `refused` / `invalid_vocabulary` | Closed technical vocabulary enforced. |
| `HG-017` | Claim carrying `unit_serial`, `tenant_id`, `device_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Zero unit/tenant/device fields in `hardware_catalog`. |
| `HG-018` | Claim targeting `target_collection: "user_data"` | `refused` / `forbidden_target_collection` | Strict collection boundary. |
| `HG-019` | Claim carrying `raw_source_bytes` | `refused` / `unapproved_source_bytes_refused` | Raw source bytes never admitted. |
| `HG-020` | Claim with `source_approval_state: "unapproved"` on `m8` | `accepted` / `ok` | Provenance recorded without publishing. |
| `HG-021` | `publish_generation_record` on `m8` with unapproved source | `refused` / `unapproved_source_refused` | Unapproved sources blocked from publication. |
| `HG-022` | `publish_generation_record` on `m2` with synthetic/approved sources | `accepted` / `ok` | Published document conforms to schema (`published: true`). |
| `HG-023` | Definition with empty `evidence: []` | `refused` / `missing_evidence` | Evidence mandatory. |
| `HG-024` | Definition with invalid calendar `source_date: "2025-02-30"` | `refused` / `invalid_source_date` | Strict ISO-8601 date validation. |

## Traceability to Acceptance Criteria & Testing Requirements

| Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| Unverified generation remains unknown; vendor marketing name does not overwrite technical generation claim | `HG-004`, `HG-006`, `HG-007`; `test_marketing_name_never_overwrites_or_synthesizes_generation` | `pytest -q schemas/hardware-catalog/hardware-generations/` |
| Exact input contract, expected output shape, and evidence/disposition for `hardware-generations.json` | Input contract, output shape, and 24-row evidence table above | Diff against `hardware-generations.json` |
| Implementation or versioned contract passes the named fixture cases | `hardware-generations.schema.json`, `e08_wp06_hardware_generations.py`, `hardware-generations.json` | `test_fixture_cases_replay_and_round_trip` |
| Overlapping vendor labels, revised publication, and mixed generation product family | `HG-001`..`HG-002`, `HG-005`/`HG-008`, `HG-009`..`HG-011`; dedicated tests | `test_overlapping_vendor_labels_never_collide`, `test_mixed_generation_product_family_and_independent_launch_dates` |

## Verification

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-generations/
python3 -B scripts/validation/validate_artifacts.py
```
