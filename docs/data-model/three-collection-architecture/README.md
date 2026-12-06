# Three-collection architecture contract (UAD-E02-WP02-T01, #235)

Status: proposed, version 1.0.0. Sources: [three collections](../../architecture/three-collections.md) and [ADR 0001](../../adrs/0001-separate-collections.md).

The machine-readable contract is [`contract.json`](contract.json). [`three_collections.py`](three_collections.py) checks datasets and migration SQL against it (standard library, Python 3.12+). [`test_three_collections.py`](test_three_collections.py) runs the synthetic cases.

## Schema owners

| PostgreSQL schema | Owner role (proposed name) | Tenant-scoped | Owns |
|---|---|---|---|
| `user_data` | `uad_user_data_owner` | yes | Tenants, users, enrollments, platform device UUIDs, user-device relationships, observations, software installations, consent, retention, audit. Protected serials, if lawfully collected. |
| `hardware_catalog` | `uad_hardware_catalog_owner` | no | Manufacturers, families, models, SKUs, generations, evidenced revisions, identifiers, specifications, provenance. Products, never physical units. |
| `software_catalog` | `uad_software_catalog_owner` | no | Publishers, products, editions, releases, versions, packages, dependencies, licenses, lifecycle, provenance. Never installations. |

Role names are placeholders for the role design in later data-plane work. This contract fixes only that each schema has its own owner role.

## Migration boundary

- Each schema has its own migration directory: `database/migrations/<schema>/` (see `database/README.md`).
- A migration for one schema names only that schema. `validate_migration_sql()` rejects SQL that names another declared schema.
- No cross-schema foreign keys (`cross_schema_foreign_keys: false`). `user_data` stores stable catalog IDs. The application resolves them with explicit authorization (ADR 0001). This lets each schema migrate, back up and restore on its own lifecycle.

## Reference contract

References are unidirectional and leave `user_data` only:

| From | Field | To | Rule |
|---|---|---|---|
| `user_data` | `hardware_catalog_id` | `hardware_catalog` | must resolve to a catalog record |
| `user_data` | `software_catalog_id` | `software_catalog` | must resolve to a catalog record |
| `user_data` | `device_id` | `user_data` | must resolve, and both records must have the same `tenant_id` |

- Every `user_data` record carries `tenant_id`. Catalog records are public and carry none.
- One device record belongs to one tenant. The same device ID under two tenants is rejected.
- Catalog records contain no `tenant_id`, `user_id`, `device_id`, `device_uuid`, `enrollment_id`, `observation_id`, `installation_id`, `raw_value` or `raw_payload`, and no key containing `serial`, at any depth.
- Catalog-to-catalog references are not declared in v1 and are rejected. Adding one (for example, driver compatibility between software releases and hardware products) needs a contract version change.

## Failure cases checked

| Code | Meaning |
|---|---|
| `unknown_schema` | data outside the three schemas |
| `missing_id`, `duplicate_id` | record identity broken |
| `missing_tenant` | `user_data` record without `tenant_id` |
| `catalog_forbidden_field` | tenant, user, device, raw payload or serial data in a catalog |
| `shared_device` | one device record under several tenants |
| `reference_direction` | a reference from a catalog, or an undeclared direction |
| `dangling_reference` | target record not found |
| `cross_tenant_reference` | `user_data` reference into another tenant |
| `cross_schema_migration` | migration SQL names another schema |

## Verification

Synthetic and in memory only. Fixture: `tests/fixtures/planning/e02/collections.json`.

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/data-model/three-collection-architecture/
python3 docs/data-model/three-collection-architecture/three_collections.py tests/fixtures/planning/e02/collections.json
```

Not verified here: real PostgreSQL schemas, roles, grants or row-level security. Those belong to the data-plane migration issues.
