# Publisher Catalog Specification (`UAD-E10-WP01-T01`)

- **Issue**: `#667` (`UAD-E10-WP01-T01`), Parent `#646` (`UAD-E10-WP01`), Subtask `#689` (`UAD-E10-WP01-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/software-catalog/publisher-catalog/schema.v1.json`](../../../schemas/software-catalog/publisher-catalog/schema.v1.json)
- **Reference Resolver**: [`schemas/software-catalog/publisher-catalog/publisher_resolver.py`](../../../schemas/software-catalog/publisher-catalog/publisher_resolver.py)
- **Fixture**: [`tests/fixtures/uad/software-catalog/publisher-catalog.json`](../../../tests/fixtures/uad/software-catalog/publisher-catalog.json)

## Core Invariants

1. **Collection Boundary (`software_catalog` only)**: Stores canonical publishers, ecosystem namespaces, ownership history, product attributions, and licensing/provenance claims. Never persists device installations (`installed_at`, `installation_id`), `device_id` / `device_uuid`, `tenant_id`, or `serial_number`.
2. **Ecosystem-Scoped Identity**: Canonical `publisher_id` is scoped to `(ecosystem, namespace)`. Identical or similar `display_name` values across ecosystems (e.g., `pypi` vs `npm`) or across unrelated entities (`OpenLab` in `apt` vs `github`) remain strictly distinct.
3. **Verification Linked to Evidence and Time**: `namespace_verification.status = "verified"` is permitted only when `verified_at` (ISO-8601 UTC) and non-empty `evidence[]` records (with `evidence_id`, `evidence_type`, `artifact_ref`, `recorded_at`) are supplied.
4. **Independent Ownership History & Forks**: Corporate acquisitions or ownership transfers append `ownership_events` (`initial_registration`, `acquisition`, `transfer`, `spin_off`) while keeping `publisher_id` immutable. Product forks that retain the same `product_title` receive a distinct `product_id` bound to the fork maintainer's `publisher_id` with `forked_from_product_id` lineage.
5. **Epistemic Claim Separation**: Every claim carries an explicit `claim_origin` (`submitted`, `observed`, or `inferred`). Submitted or inferred claims are preserved with their `source_id` and `recorded_at` without auto-promoting namespace verification.

## Input Contract

`PublisherCatalogStore.apply(operation)` accepts operations targeting `target_collection: "software_catalog"`:

- `register_publisher`: `{display_name, ecosystem, namespace, roles[], namespace_verification, ownership_events[], claims[]}`
- `attribute_product`: `{ecosystem, namespace, product_title, relationship, [forked_from]}`
- `record_ownership_event`: `{ecosystem, namespace, ownership_event}`

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "software_catalog", record: <conforms to schema.v1.json>}`
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `PUB-001-PYPI-ACME-VERIFIED` | `Acme Compute` (`pypi:acme-compute`), verified DNS/publisher evidence, 3 claim origins | `accepted` / `ok` | Links verification to evidence & timestamp; preserves `submitted`/`observed`/`inferred` claims distinctly. |
| `PUB-002-NPM-SAME-DISPLAY-NAME-DISTINCT` | `Acme Compute` (`npm:@acme-compute`), unverified | `accepted` / `ok` | Distinct `publisher_id` from `PUB-001` despite identical display name. |
| `PUB-003-UNRELATED-SAME-DISPLAY-NAME-OPENLAB` | `OpenLab` (`apt:deb.openlab-one.synthetic.invalid`), verified GPG key | `accepted` / `ok` | Establishes first `OpenLab` publisher with signed release key evidence. |
| `PUB-004-UNRELATED-SAME-DISPLAY-NAME-OPENLAB-TWO` | `OpenLab` (`github:openlab-unrelated-synth`), unverified | `accepted` / `ok` | Unrelated same display name remains distinct `publisher_id`. |
| `PUB-005-UPSTREAM-PRODUCT-ATTRIBUTION` | Attribute `"Example Solver"` to `pypi:acme-compute` | `accepted` / `ok` | Establishes upstream product attribution. |
| `PUB-006-FORK-SAME-TITLE-CHANGED-PUBLISHER` | Fork `"Example Solver"` under `github:openlab-unrelated-synth` | `accepted` / `ok` | Keeps identical `product_title` while isolating new publisher & `product_id` with `forked_from_product_id`. |
| `PUB-007-ACQUISITION-OWNERSHIP-EVENT` | Acquisition event for `pypi:acme-compute` | `accepted` / `ok` | Appends `acquisition` event independently; `publisher_id` stays identical to `PUB-001`. |
| `PUB-008-VERIFIED-WITHOUT-EVIDENCE-REFUSED` | `status: "verified"` with `verified_at: null` and empty `evidence` | `refused` / `missing_verification_evidence_or_timestamp` | Enforces evidence and timestamp prerequisite for verified namespaces. |
| `PUB-009-DEVICE-INSTALLATION-REFUSED` | Registration carrying `device_id`, `tenant_id`, `installed_at`, `serial_number` | `refused` / `forbidden_installation_or_tenant_data` | Negative control: blocks private installation/device/tenant/serial data from `software_catalog`. |
