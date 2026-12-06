# Software Product Catalog Specification (`UAD-E10-WP02-T01`)

- **Issue**: `#668` (`UAD-E10-WP02-T01`), Parent `#647` (`UAD-E10-WP02`), Subtask `#690` (`UAD-E10-WP02-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/software-catalog/software-product-catalog/software-product-catalog.schema.json`](../../../schemas/software-catalog/software-product-catalog/software-product-catalog.schema.json)
- **Resolver Implementation**: [`schemas/software-catalog/software-product-catalog/software_product_catalog.py`](../../../schemas/software-catalog/software-product-catalog/software_product_catalog.py)
- **Fixture**: [`tests/fixtures/uad/software-catalog/software-product-catalog.json`](../../../tests/fixtures/uad/software-catalog/software-product-catalog.json)
- **Dependency**: publisher catalog (#667) — product records reference the publisher id from that contract.

## Core Invariants

1. **Upstream, Fork And Distribution Are Distinct Durable Identities**: a product id is uuid5 over publisher id, product slug and product kind. The same title under two independent publishers, or the same slug as an upstream and a fork of the same publisher, yields distinct ids. Identity is never merged from a plain title.
2. **Spoofed Display Names Never Merge**: a product whose title equals another product's title but carries a different publisher (and no lineage) stays a separate record with its own evidence.
3. **Explicit Lineage**: forks, repacks and distributions record `derived_from` with a relationship (`fork` / `repack` / `distribution`). Lineage without a relationship is refused; self-lineage is refused with `self_lineage_refused`; unknown targets are refused with `unknown_product`.
4. **Claim Origins Stay Distinct**: claims carry `submitted` / `observed` / `inferred` origins with a source and time, and never alter product identity.
5. **Software Catalog Never Stores Installations**: installation, device, tenant, user and serial keys are refused at any depth with `forbidden_installation_or_tenant_data`. A product is not an observed installation.
6. **Evidence And Explicit Licensing**: registration requires evidence with a source and ISO-8601 UTC time; license claims keep explicit `verified` / `unverified` / `unknown` states.

## Input Contract

`SoftwareProductCatalogStore.apply(operation)` accepts operations with `target_collection: "software_catalog"`:

- `register_product`: `{publisher_id, product_slug, title, product_kind, registered_at, derived_from?, relationship?, license_claims?, evidence[]}`
- `add_claim`: `{product_id, claim: {claim_id?, field, value, claim_origin, source_id, recorded_at}}`

Refusals: `invalid_product_shape`, `invalid_product_kind`, `duplicate_product`, `missing_evidence`, `invalid_evidence_shape`, `invalid_relationship`, `self_lineage_refused`, `unknown_product`, `invalid_claim_shape`, `invalid_claim_origin`, `forbidden_target_collection`, `forbidden_installation_or_tenant_data`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: <conforms to software-product-catalog.schema.json>}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `SP-001` | valid upstream with license claims | `accepted` / `ok` | Upstream identity; explicit unverified license. |
| `SP-002` | same title, independent publisher | `accepted` / `ok` | Distinct product id across publishers. |
| `SP-003` | fork with derived_from | `accepted` / `ok` | Distinct id; fork lineage recorded. |
| `SP-004` | repack distribution | `accepted` / `ok` | Distinct id; repack lineage recorded. |
| `SP-005` | spoofed display name, no lineage | `accepted` / `ok` | Separate record, no merge, no lineage. |
| `SP-006` | same publisher+slug, different kind | `accepted` / `ok` | Kind is part of identity. |
| `SP-007` | installation/device keys | `refused` / `forbidden_installation_or_tenant_data` | Zero install state in software_catalog. |
| `SP-008` | install key nested in evidence | `refused` / `forbidden_installation_or_tenant_data` | Refused at any depth. |
| `SP-009` | user_data target | `refused` / `forbidden_target_collection` | Collection boundary. |
| `SP-010` | no evidence | `refused` / `missing_evidence` | Evidence mandatory. |
| `SP-011` / `SP-012` | submitted then observed claim | `accepted` / `ok` | Origins distinct, identity unchanged. |
| `SP-013` | claim origin outside vocabulary | `refused` / `invalid_claim_origin` | Closed origin vocabulary. |
| `SP-014` | lineage without relationship | `refused` / `invalid_relationship` | Relationship mandatory with lineage. |
| `SP-015` | lineage to unknown product | `refused` / `unknown_product` | Unknown targets refused. |
| `SP-016` | duplicate publisher+slug+kind | `refused` / `duplicate_product` | One identity per scope. |
| `SP-017` | product kind outside vocabulary | `refused` / `invalid_product_kind` | Closed kind vocabulary. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Upstream product, fork and distribution representation have distinct durable identity when provenance requires it | `SP-001`..`SP-006`; `test_upstream_fork_and_repack_have_distinct_durable_identity` | `pytest -q schemas/software-catalog/software-product-catalog/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 17-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/software-catalog/software-product-catalog.json` (17 cases) | `test_fixture_cases_replay` |
| Testing requirement: same title from two independent publishers, repack and spoofed display name; no user install state in catalog | `SP-002`, `SP-004`, `SP-005`, `SP-007`/`SP-008`; `test_no_user_install_state_in_software_catalog` | `test_fixture_cases_replay` |
