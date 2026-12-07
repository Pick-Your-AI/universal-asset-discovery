# CPU Catalog Specification (`UAD-E08-WP08-T01`)

- **Issue**: `#586` (`UAD-E08-WP08-T01`), Parent `#511` (`UAD-E08-WP08`), Subtask `#608` (`UAD-E08-WP08-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/cpu-catalog/cpu-catalog.schema.json`](../../../schemas/hardware-catalog/cpu-catalog/cpu-catalog.schema.json)
- **Resolver Implementation**: [`schemas/hardware-catalog/cpu-catalog/e08_wp08_cpu_catalog.py`](../../../schemas/hardware-catalog/cpu-catalog/e08_wp08_cpu_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/cpu-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/cpu-catalog.json)
- **Dependencies**: Hardware taxonomy (`#526`, `hw.class.compute.cpu`) and Product model catalog (`#529`, optional `model_id` linkage).

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Stores product/revision CPU capabilities, topology, power definitions, and provenance. Physical unit serials (`serial_number`, `unit_serial`, `physical_serial`), `device_id` / `device_uuid`, `tenant_id`, `user_id`, `installation_id`, and raw observation payloads are refused at any depth with `forbidden_unit_or_tenant_identifier`.
2. **Architecture, Verified Topology, and P/E Core Distinction**: Records ISA, microarchitecture, bit width, endianness, and cluster-level `core_clusters` (`performance`, `efficiency`, `low_power_efficiency`, `homogeneous`, `unknown`) with explicit `core_count`, `threads_per_core`, `smt_capable`, frequencies, L2/L3 caches, and conditions. Package `total_cores` and `total_threads` must match cluster sums.
3. **Mixed Topology Never Flattened**: Hybrid CPUs (`performance` + `efficiency` clusters) cannot be declared `homogeneous`, and package-wide (`scope: "package"`) or multi-core-type feature claims (e.g., `isa.avx512_synth` or `topology.smt`) are refused with `mixed_topology_flatten_refused` if any targeted cluster marks that feature unsupported or has `smt_capable: false`.
4. **SMT-Disabled Observations Are Not Product Specs**: Observations from `unit_observation` / `device_observation` / `runtime_observation` / `host_observation` / `telemetry_observation` or BIOS/OS runtime conditions (`smt_disabled`, `bios_smt_disabled`, etc.) are refused with `observation_not_accepted_as_product_spec`.
5. **Optional & Preproduction Stepping**: Omitting `stepping` (`null`) keeps `stepping_status: "unresolved"` without inventing a revision. Preproduction steppings (`stage: "preproduction"`, e.g. engineering/qualification samples) register explicitly with `published_as_production: false` and cannot be published under `publication_scope: "production"` (`preproduction_stepping_not_production`); they may only be published under `publication_scope: "preproduction_reference"`.
6. **Preserved SI Units & Variants**: Frequencies preserve `"Hz"`, caches preserve `"byte"`, core/thread counts preserve `"count"`, and power definitions preserve `"W"` alongside variant `definition_type` and `conditions`. Non-SI or missing units fail closed with `invalid_unit`.
7. **Explicit Unproven Specs, Licensing States & Source-Byte Guard**: Unverified specs keep `verification_state: "unverified"`, and `unknown` specs require `value: null`. Unapproved/unknown licenses may be held explicitly on unpublished drafts (`published: false`) and are refused from publication (`unapproved_license_state`). Payloads carrying `raw_source_bytes` or `publish_source_bytes: true` are refused (`unapproved_source_bytes_refused`).

## Input Contract

`CpuCatalogStore.apply(operation)` accepts JSON objects with `target_collection: "hardware_catalog"`:

- `register_cpu`: `{manufacturer_id, family_id, model_slug, effective_name, model_id?, registered_at, architecture, stepping?, topology, feature_claims?, power_definitions?, cache_specs?, evidence[], licensing}`
- `publish_cpu`: `{cpu_id, curated_by, curation_status, curated_at, publication_scope? ("production" | "preproduction_reference")}`
- `add_power_definition`: `{cpu_id, power_definition: {definition_type, value, unit: "W", conditions[], verification_state, source_id}}`
- `add_feature_claim`: `{cpu_id, feature_claim: {feature_id, supported, scope, target_core_types?, target_cluster_ids?, conditions[], verification_state, source_id}}`

Refusal reasons: `forbidden_target_collection`, `unapproved_source_bytes_refused`, `forbidden_unit_or_tenant_identifier`, `observation_not_accepted_as_product_spec`, `invalid_cpu_shape`, `duplicate_cpu`, `missing_evidence`, `invalid_evidence_shape`, `invalid_licensing_shape`, `unapproved_license_state`, `invalid_topology_shape`, `mixed_topology_flatten_refused`, `invalid_unit`, `invalid_spec_claim`, `invalid_power_definition`, `invalid_feature_claim`, `unknown_cpu`, `curation_required`, `preproduction_stepping_not_production`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: <conforms to cpu-catalog.schema.json>}` (`canonical_class_id: "hw.class.compute.cpu"`, `collection: "hardware_catalog"`).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `CPU-001-HYBRID-CPU-PE-CORES` | Hybrid 8P+16E CPU, SI units, `stepping: null`, scoped AVX-512 & SMT | `accepted` / `ok` | Hybrid P/E topology, unresolved stepping, units preserved. |
| `CPU-002-MIXED-TOPOLOGY-FLATTEN-FEATURE-REFUSED` | Package-wide `isa.avx512_synth` on hybrid CPU | `refused` / `mixed_topology_flatten_refused` | Mixed topology cannot flatten cluster-only feature. |
| `CPU-003-MIXED-TOPOLOGY-FLATTEN-SMT-REFUSED` | Package-wide `topology.smt` on hybrid CPU with non-SMT E-cores | `refused` / `mixed_topology_flatten_refused` | Mixed topology cannot flatten SMT onto non-SMT cluster. |
| `CPU-004-MIXED-TOPOLOGY-COLLAPSE-HOMOGENEOUS-REFUSED` | P+E clusters labeled `topology_type: "homogeneous"` | `refused` / `mixed_topology_flatten_refused` | Heterogeneous clusters cannot be collapsed. |
| `CPU-005-POWER-VARIANT-PRESERVED` | Add `configurable_tdp_down` 35 `W` variant | `accepted` / `ok` | Power variants and SI unit `W` preserved. |
| `CPU-006-BAD-POWER-UNIT-REFUSED` | Power definition with `unit: "watts_approx"` | `refused` / `invalid_unit` | Missing/non-SI units refused. |
| `CPU-007-PUBLISH-HYBRID-PRESERVES-UNVERIFIED` | Curated publication of `CPU-001` | `accepted` / `ok` | Unverified `max_turbo_power` remains `unverified`. |
| `CPU-008-SMT-DISABLED-OBSERVATION-REFUSED` | `unit_observation` claiming `smt_supported: false` | `refused` / `observation_not_accepted_as_product_spec` | SMT-disabled observation rejected as product spec. |
| `CPU-009-SMT-DISABLED-BIOS-CLAIM-REFUSED` | `topology.smt: false` with `bios_smt_disabled` condition | `refused` / `observation_not_accepted_as_product_spec` | BIOS/runtime SMT disablement rejected as product spec. |
| `CPU-010-PREPRODUCTION-STEPPING-ACCEPTED` | `A0-ES` stepping with `stage: "preproduction"` | `accepted` / `ok` | Explicit preproduction stepping, `published_as_production: false`. |
| `CPU-011-PREPRODUCTION-PUBLISH-AS-PRODUCTION-REFUSED` | Publish `A0-ES` under default `production` scope | `refused` / `preproduction_stepping_not_production` | Preproduction stepping blocked from production promotion. |
| `CPU-012-PREPRODUCTION-PUBLISH-REFERENCE-ONLY` | Publish `A0-ES` under `preproduction_reference` | `accepted` / `ok` | Explicit `published_as_production: false` reference publication. |
| `CPU-013-UNAPPROVED-LICENSE-KEPT-EXPLICIT-DRAFT` | `unknown_license` with `rights_cleared: false` | `accepted` / `ok` | Explicit license state on unpublished draft. |
| `CPU-014-PUBLISH-UNAPPROVED-LICENSE-REFUSED` | Publish draft with `unknown_license` | `refused` / `unapproved_license_state` | Unapproved license cannot be published. |
| `CPU-015-UNAPPROVED-SOURCE-BYTES-REFUSED` | Payload containing `raw_source_bytes` | `refused` / `unapproved_source_bytes_refused` | Unapproved source bytes never published. |
| `CPU-016-FORBIDDEN-UNIT-SERIAL-REFUSED` | Payload carrying `unit_serial` | `refused` / `forbidden_unit_or_tenant_identifier` | Physical unit serials refused. |
| `CPU-017-FORBIDDEN-NESTED-TENANT-DEVICE-REFUSED` | `tenant_id` and `device_uuid` nested in `evidence` | `refused` / `forbidden_unit_or_tenant_identifier` | Refused at any depth. |
| `CPU-018-FORBIDDEN-USER-DATA-TARGET-REFUSED` | `target_collection: "user_data"` | `refused` / `forbidden_target_collection` | Collection boundary enforced. |
| `CPU-019-PUBLISH-WITHOUT-CURATION-REFUSED` | Register valid CPU, attempt publish without curator | `refused` / `curation_required` | Curation metadata mandatory to publish. |
| `CPU-020-UNKNOWN-SPEC-VALUE-MUST-BE-NULL` | `verification_state: "unknown"` with non-null Hz value | `refused` / `invalid_spec_claim` | Unknown specs cannot carry fabricated numeric values. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Published specs preserve units and variants; mixed topology cannot be flattened into an unsupported feature claim | `CPU-001`..`CPU-007`, `test_mixed_topology_cannot_be_flattened`, `test_units_and_power_variants_preserved` | `PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/cpu-catalog/` |
| Spec names exact input contract, expected output shape, and evidence/disposition per case in `cpu-catalog.json` | Input Contract, Expected Output Shape, and 20-row evidence table above | Diff against `cpu-catalog.json` |
| Implementation passes named fixture cases (hybrid CPU, SMT disabled observation not accepted as product spec, preproduction stepping) | `tests/fixtures/uad/hardware-catalog/cpu-catalog.json` (20 cases) | `test_fixture_cases_replay` |
