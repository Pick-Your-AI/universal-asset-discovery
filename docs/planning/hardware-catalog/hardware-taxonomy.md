# Hardware Taxonomy Specification (`UAD-E08-WP01-T01`)

- **Issue**: `#526` (`UAD-E08-WP01-T01`), Parent `#504` (`UAD-E08-WP01`), Subtask `#558` (`UAD-E08-WP01-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/hardware-taxonomy/schema.v1.json`](../../../schemas/hardware-catalog/hardware-taxonomy/schema.v1.json)
- **Taxonomy Vocabulary**: [`schemas/hardware-catalog/hardware-taxonomy/taxonomy.v1.json`](../../../schemas/hardware-catalog/hardware-taxonomy/taxonomy.v1.json)
- **Validator Implementation**: [`schemas/hardware-catalog/hardware-taxonomy/validator.py`](../../../schemas/hardware-catalog/hardware-taxonomy/validator.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/hardware-taxonomy.json`](../../../tests/fixtures/uad/hardware-catalog/hardware-taxonomy.json)

## Architectural & Decision 5A Rules

1. **Collection Boundary (`hardware_catalog` only)**: Stores canonical products, component classes, revisions, and licensing provenance. Individual physical serials (`serial_number`, `unit_serial`), `device_id` / `device_uuid`, `tenant_id`, and raw observation payloads are strictly rejected at catalog admission.
2. **Stable Canonical Class IDs**: Canonical identifiers (e.g., `hw.class.compute.cpu`, `hw.class.compute.gpu`, `hw.class.system.composite_appliance`) remain immutable across display label updates between taxonomy revisions `1.0.0` and `1.1.0`.
3. **Explicit Extension & Unknown Handling**: Unrecognized labels resolve to `canonical_class_id: "hw.class.unknown"` with `classification_state: "unclassified"` and `entity_role: "unclassified"`; the classifier never guesses or infers a class. Registered extensions (`ext.*`) resolve deterministically only under taxonomy revisions that define them.
4. **Chassis/Device vs. Constituent Components**: `chassis_or_device` products (e.g., `hw.class.system.composite_appliance`) carry `constituent_components` references; `constituent_component` classes (CPU, GPU, DRAM, NVMe, extension cards) cannot contain nested subcomponents.
5. **Decision 5A Rights-Cleared CPU/GPU Seed Rules**:
   - Every seed entry requires explicit `seed_licensing.rights_cleared = true` with an approved `license_state` (`rights_cleared_cc0`, `rights_cleared_mit`, `rights_cleared_open_spec`, `rights_cleared_synthetic`) and complete provenance (`source_id`, `source_type`, `rights_basis`, `recorded_at`).
   - Unapproved source bytes (`raw_source_bytes`, `publish_source_bytes: true`) or `unapproved_proprietary` / `unknown_license` states are refused.
   - Unresolved hardware revisions remain explicit (`revision_status: "unresolved"`, `revision_id: null`), and unverified specs retain `verification_state: "unverified"`.

## Input Contract

`classify_hardware_item(request)` accepts:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `target_collection` | string | Yes (default `hardware_catalog`) | Must equal `"hardware_catalog"`. |
| `taxonomy_revision` | `"1.0.0"` \| `"1.1.0"` | Yes | Deterministic vocabulary revision selector. |
| `raw_class_input` | string | Yes | Source class token or canonical ID. |
| `manufacturer_ns` | string | Yes | Namespaced manufacturer identifier. |
| `model_code` | string | Yes | Product model identifier. |
| `revision_id` | string \| null | No | `null`/omitted sets `revision_status = "unresolved"`. |
| `constituent_components` | array | Conditional | Required for `chassis_or_device`; forbidden for `constituent_component`. |
| `spec_claims` | array | No | `{field, value, verification_state}` with explicit `verified` / `unverified` / `unknown`. |
| `seed_licensing` | object | Yes | Decision 5A rights-cleared license state and provenance. |

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: <conforms to schema.v1.json>}`
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `HWT-001-CPU-SEED-REV-1-0-0` | Decision 5A CPU seed, rev `1.0.0`, `revision_id: null` | `accepted` / `ok` | `hw.class.compute.cpu`, `revision_status: "unresolved"`, unverified TDP preserved. |
| `HWT-002-CPU-LABEL-CHANGE-STABLE-ID-REV-1-1-0` | Same CPU seed under rev `1.1.0` | `accepted` / `ok` | Label updates to `"Processor / CPU"`, `canonical_class_id` identical to `HWT-001`. |
| `HWT-003-GPU-ACCELERATOR-SEED` | Decision 5A GPU seed, rev `1.1.0`, `rev-b1` | `accepted` / `ok` | `hw.class.compute.gpu`, `revision_status: "verified"`, explicit `unverified` OpenCL claim. |
| `HWT-004-COMPOSITE-APPLIANCE` | 2U node with 2x CPU + 4x GPU constituents | `accepted` / `ok` | `chassis_or_device` distinguished from constituent CPU/GPU entries. |
| `HWT-005-UNKNOWN-CLASS-PRESERVED` | Novel label `quantum_flux_coprocessor_proto` | `accepted` / `ok` | Preserved as `hw.class.unknown` / `unclassified` without inferred class. |
| `HWT-006-EXTENSION-REVISION-DETERMINISTIC-1-0-0` | `synth_npu_card` queried against rev `1.0.0` | `accepted` / `ok` | Deterministic `1.0.0` selection yields `hw.class.unknown` (`unclassified`). |
| `HWT-007-EXTENSION-REVISION-DETERMINISTIC-1-1-0` | `synth_npu_card` queried against rev `1.1.0` | `accepted` / `ok` | Deterministic `1.1.0` selection resolves `ext.synth_vendor.npu_card` (`extension`). |
| `HWT-008-UNAPPROVED-SOURCE-BYTES-REFUSED` | `unapproved_proprietary` + `raw_source_bytes` | `refused` / `unapproved_source_bytes_or_license` | Decision 5A blocks unapproved source bytes and uncleared licenses. |
| `HWT-009-PHYSICAL-SERIAL-REFUSED` | CPU entry carrying synthetic `serial_number` | `refused` / `forbidden_unit_or_tenant_identifier` | Negative control: rejects physical unit serials from `hardware_catalog`. |
| `HWT-010-TENANT-AND-DEVICE-UUID-REFUSED` | GPU entry carrying `tenant_id` and `device_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Negative control: rejects tenant/device UUIDs from `hardware_catalog`. |
