# GPU Catalog Specification (`UAD-E08-WP09-T01`)

- **Issue**: `#587` (`UAD-E08-WP09-T01`), Parent `#565` (`UAD-E08-WP09`), Subtask `#609` (`UAD-E08-WP09-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/gpu-catalog/gpu-catalog.schema.json`](../../../schemas/hardware-catalog/gpu-catalog/gpu-catalog.schema.json)
- **Implementation**: [`schemas/hardware-catalog/gpu-catalog/e08_wp09_gpu_catalog.py`](../../../schemas/hardware-catalog/gpu-catalog/e08_wp09_gpu_catalog.py)
- **Tests**: [`schemas/hardware-catalog/gpu-catalog/test_e08_wp09_gpu_catalog.py`](../../../schemas/hardware-catalog/gpu-catalog/test_e08_wp09_gpu_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/gpu-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/gpu-catalog.json)
- **Dependencies**: hardware taxonomy (`#526`), product model catalog (`#529`).

## Core Invariants

1. **Variant-Level Identity (Form Factor, Memory, Revision, Interface)**: `gpu_variant_id` is a deterministic `uuid5` over `manufacturer_id`, `family_id`, `model_slug`, `form_factor`, `revision`, `memory_variant` (`memory_kind`, `dedicated_vram_bytes`, `shared_memory_pool`, `memory_type`), and `interface` (`bus_type`, PCIe generation/lanes, PCI IDs). Same marketing name with differing VRAM or laptop vs. desktop form factor always produces distinct `gpu_variant_id`s.
2. **Integrated Shared Memory & Unknown VRAM Discipline**: `integrated_shared` GPUs model `shared_memory_pool` (`system_ram_shared` / `bios_carveout`) and optional `max_shared_memory_bytes` with `dedicated_vram_bytes: 0` or `null`. Dedicated GPUs with unknown VRAM store `dedicated_vram_bytes: null` with `verification_state: "unknown"` — VRAM is never fabricated as `0`.
3. **Marketed Capability vs. Runtime Compatibility Separation**: `marketed_capabilities` (`claim_scope: "marketed_hardware"`) capture vendor/datasheet feature claims with context. `runtime_compatibility` tracks explicit `(api, platform, driver_constraint, status)` assertions with `inferred: false`. Querying an unrecorded runtime API returns `status: "unknown", inferred: false` even when a matching marketed capability exists; attempting to ingest an inferred runtime claim (`inferred_from_marketed: true` or `claim_origin: "inferred"`) is refused with `cannot_infer_runtime_api`.
4. **Parallel Contradictory Source Specs**: Conflicting `spec_claims` from distinct sources survive side-by-side. `spec_consensus[field]` transitions to `status: "contradictory"` (`value: null`) and `has_contradictory_specs` becomes `true`, blocking clean `"curated"` publication (`contradictory_spec_conflict`). Re-submitting the same `(source_id, claim_id)` updates that source's claim in place.
5. **Explicit Unproven Specs & Licensing Gates**: Every evidence entry carries an explicit `license_state`. Publishable states are `rights_cleared_cc0`, `rights_cleared_mit`, `rights_cleared_open_spec`, `rights_cleared_synthetic`. Unapproved/unknown states (`unapproved_proprietary`, `unknown_license`, `restricted_scrape`, `unverified`) may remain in unpublished drafts and are refused on `publish_variant` with `unapproved_license_state`.
6. **Collection & Passive Discovery Boundary (`hardware_catalog` only)**: Records carry `catalog_role: "passive_reference_only"`. Unit serials, device UUIDs, tenant/user keys, installation keys, and compute/workload keys (`compute_opt_in`, `workload_id`, `benchmark_run_id`) are refused at any depth with `forbidden_unit_or_tenant_identifier` (while structural PCI fields `pci_vendor_id`, `pci_device_id`, `pci_subsystem_vendor_id`, `pci_subsystem_device_id` remain valid). Unapproved source-byte keys (`raw_source_bytes`, `publish_source_bytes`, `source_bytes`, `raw_payload`, `raw_value`, `binary_blob`, `html_snapshot`) are refused at any depth with `unapproved_source_bytes`.

## Input Contract

`GpuCatalogStore.apply(operation)` accepts JSON objects with `target_collection: "hardware_catalog"` and `operation`:

- `register_gpu_variant`: `{manufacturer_id, family_id, model_slug, marketing_name, form_factor, registered_at, revision?, memory_variant, interface, marketed_capabilities?, runtime_compatibility?, spec_claims?, evidence[]}`
- `record_marketed_capability`: `{variant_id, capability, spec_version_or_level?, context, verification_state?, source_id, recorded_at}`
- `record_runtime_compatibility`: `{variant_id, api, platform, driver_constraint?, status, inferred_from_marketed?, context, verification_state?, source_id, recorded_at}`
- `record_spec_claim`: `{variant_id, claim_id, field, value, unit?, verification_state?, context, source_id, recorded_at}`
- `publish_variant`: `{variant_id, curated_by, curation_status, curated_at}`
- `query_runtime_compatibility`: `{variant_id, api, platform}`

Refusal codes: `invalid_operation`, `forbidden_target_collection`, `unapproved_source_bytes`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`, `invalid_variant_shape`, `invalid_revision`, `invalid_memory_variant`, `invalid_interface`, `missing_evidence`, `invalid_evidence_shape`, `invalid_capability_shape`, `invalid_runtime_compatibility_shape`, `cannot_infer_runtime_api`, `invalid_spec_claim`, `duplicate_variant`, `unknown_variant`, `curation_required`, `unapproved_license_state`, `contradictory_spec_conflict`, `invalid_runtime_query`.

## Expected Output Shape

- **Accepted mutation**: `{disposition: "accepted", reason: "ok", record: <conforms to gpu-catalog.schema.json>}`.
- **Accepted runtime query**: `{disposition: "accepted", reason: "ok", runtime_compatibility: {variant_id, api, platform, status, inferred: false, conflict, marketed_capability_present, note}}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields], [unapproved_license_states]}`.

## Fixture Case Evidence and Dispositions (`gpu-catalog.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `GPU-001-REGISTER-DESKTOP-12G-UNPUBLISHED` | Desktop 12 GiB GDDR6, PCIe 4 x16, rev A1, unverified `compute_units` | `accepted` / `ok` | Unpublished draft, explicit unverified spec. |
| `GPU-002-SAME-MARKETING-NAME-8G-DISTINCT` | Same marketing name (`SynthForce GX 4060`), 8 GiB VRAM | `accepted` / `ok` | Distinct `gpu_variant_id` for differing VRAM. |
| `GPU-003-SAME-MARKETING-NAME-LAPTOP-DISTINCT` | Same marketing name, 8 GiB VRAM, `laptop` form factor | `accepted` / `ok` | Laptop vs. desktop distinguishable. |
| `GPU-004-INTEGRATED-SHARED-MEMORY` | Integrated SoC GPU (`integrated_shared`, `system_ram_shared`, 0 dedicated) | `accepted` / `ok` | Shared system RAM modeled cleanly. |
| `GPU-005-UNKNOWN-VRAM-NOT-FABRICATED-ZERO` | Dedicated GPU with `dedicated_vram_bytes: null`, `unknown` | `accepted` / `ok` | Unknown VRAM stays `null`, never `0`. |
| `GPU-006-MARKETED-CAPABILITY-RECORDED` | Record marketed `cuda` 12.0 datasheet claim on `GPU-001` | `accepted` / `ok` | Marketed capability carries context only. |
| `GPU-007-RUNTIME-API-NOT-INFERRED-FROM-MARKETED` | Query `cuda` on `linux-x86_64` with no runtime claim | `accepted` / `ok` | Returns `status: "unknown"`, `inferred: false`. |
| `GPU-008-EXPLICIT-UNAVAILABLE-RUNTIME-API` | Record explicit `unavailable` for `cuda` on `macos-arm64` | `accepted` / `ok` | Platform unavailability recorded explicitly. |
| `GPU-009-QUERY-EXPLICIT-UNAVAILABLE-RUNTIME-API` | Query `cuda` on `macos-arm64` on `GPU-001` | `accepted` / `ok` | Returns `status: "unavailable"`, `inferred: false`. |
| `GPU-010-INFERRED-RUNTIME-API-REFUSED` | Submit runtime compatibility with `inferred_from_marketed: true` | `refused` / `cannot_infer_runtime_api` | Runtime API inference rejected. |
| `GPU-011-CONTRADICTORY-SOURCE-SPEC-PRESERVED` | Second source claims `compute_units: 48` vs `36` | `accepted` / `ok` | Both claims preserved; `has_contradictory_specs: true`. |
| `GPU-012-PUBLISH-CONTRADICTORY-SPEC-REFUSED` | Curated publish on `GPU-001` while contradictory | `refused` / `contradictory_spec_conflict` | Contradictory specs block curated publish. |
| `GPU-013-PUBLISH-WITHOUT-CURATION-REFUSED` | Publish `GPU-002` without curation metadata | `refused` / `curation_required` | Curated source and status mandatory. |
| `GPU-014-PUBLISH-RIGHTS-CLEARED-CURATED` | Publish `GPU-002` with curated metadata and cleared license | `accepted` / `ok` | Published canonical record (`published: true`). |
| `GPU-015A-UNAPPROVED-LICENSE-DRAFT-ACCEPTED` | Register variant with `license_state: "unknown_license"` | `accepted` / `ok` | Kept unpublished with explicit license state. |
| `GPU-015B-PUBLISH-UNAPPROVED-LICENSE-REFUSED` | Publish `GPU-015A` with `unknown_license` evidence | `refused` / `unapproved_license_state` | Unapproved license blocks publication. |
| `GPU-016-UNAPPROVED-SOURCE-BYTES-REFUSED` | Register variant carrying `raw_source_bytes` | `refused` / `unapproved_source_bytes` | Unapproved source bytes never admitted/published. |
| `GPU-017-UNIT-SERIAL-AND-TENANT-REFUSED` | Payload with `serial_number`, `device_id`, `tenant_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Zero unit/tenant identifiers in `hardware_catalog`. |
| `GPU-018-NESTED-INSTALLATION-KEY-REFUSED` | `installed_at` nested inside `evidence[].meta` | `refused` / `forbidden_unit_or_tenant_identifier` | Forbidden keys refused at any depth. |
| `GPU-019-WRONG-TARGET-COLLECTION-REFUSED` | `target_collection: "user_data"` | `refused` / `forbidden_target_collection` | Strict collection boundary. |
| `GPU-020-DUPLICATE-VARIANT-REFUSED` | Re-register identical `GPU-002` variant | `refused` / `duplicate_variant` | Deterministic variant uniqueness. |
| `GPU-021-MISSING-EVIDENCE-REFUSED` | Register variant with `evidence: []` | `refused` / `missing_evidence` | Evidence mandatory. |
| `GPU-022-UNKNOWN-OPERATION-REFUSED` | Unknown operation `auto_infer_all` | `refused` / `unknown_operation` | Unknown operations fail closed. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Laptop/desktop or memory variants remain distinguishable; unavailable runtime APIs are not inferred | `GPU-001`..`GPU-003`, `GPU-006`..`GPU-010`; `test_same_marketing_name_differing_vram_and_form_factor_stay_distinct`, `test_marketed_capability_never_infers_runtime_compatibility` | `pytest -p no:cacheprovider -q schemas/hardware-catalog/gpu-catalog/` |
| Spec names exact input contract, expected output shape, and evidence/disposition per case | Input Contract, Expected Output Shape, and 23-row evidence table above | Spec vs. `gpu-catalog.json` |
| Implementation passes named fixture cases (and retains case IDs, SHA-256 digest, pass/refusal states) | `tests/fixtures/uad/hardware-catalog/gpu-catalog.json` (23 cases) | `test_fixture_cases_replay_and_digest` (`verify_fixture_file`) |
| Testing requirement: same marketing name with differing VRAM, integrated shared memory, and contradictory source spec | `GPU-001`/`GPU-002`, `GPU-004`, `GPU-011`/`GPU-012`; `test_integrated_shared_memory_and_unknown_vram_semantics`, `test_contradictory_source_specs_and_source_correction` | `test_e08_wp09_gpu_catalog.py` |
