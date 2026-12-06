# E02 planning: three collections (#235, UAD-E02-WP02-T01)

Parent: [UAD-E02-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/77). Dependency: [UAD-E02-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/233).

## Scope

A versioned contract for the `user_data`, `hardware_catalog` and `software_catalog` PostgreSQL schemas: owners, migration boundary and reference directions. Catalogs never hold tenant data. Deliverable: [`docs/data-model/three-collection-architecture/`](../../data-model/three-collection-architecture/README.md).

Out of scope: SQL migrations, roles and grants, row-level security, the user data model (#237), device identity (#243) and the observation envelope (#251).

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Document each schema owner, migration boundary and tenant-qualified links | `README.md` sections "Schema owners", "Migration boundary", "Reference contract"; the same rules in `contract.json` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/collections.json`: `two-tenants-one-public-product` accepted; `negative-catalog-tenant-leak`, `negative-catalog-serial-leak` and `negative-shared-device-record` rejected with their codes |
| Testing requirement: two tenants reference one public product without shared device records | `test_two_tenants_share_one_product_but_no_device` |

## Decisions for review

1. No cross-schema foreign keys. Catalog IDs in `user_data` are resolved by the application with authorization.
2. Catalog-to-catalog references are not allowed in v1.
3. Owner role names are placeholders.

## Follow-up and dependencies

- The #233 deliverable (`docs/data-model/overall-architecture`) is not on `main` at the base commit. This contract does not depend on its content.
- Live checks (real schemas, roles, grants, RLS) belong to the data-plane migration issues.
