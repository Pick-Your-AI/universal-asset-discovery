# User data collection model (UAD-E02-WP03-T01, #237)

Status: proposed, version 1.0.0. Sources: [user data](../../../docs/data-model/user-data.md), [three collections](../../../docs/architecture/three-collections.md), [ADR 0001](../../../docs/adrs/0001-separate-collections.md). Depends on the three-collection contract (#235).

- [`user_data.sql`](user_data.sql): PostgreSQL 16 DDL for the `user_data` schema.
- [`model.json`](model.json): each relation's keys, collection purpose and visibility.
- [`user_data_model.py`](user_data_model.py): checks that the SQL matches `model.json` and runs the synthetic SQL cases (standard library, Python 3.12+).
- [`test_user_data_model.py`](test_user_data_model.py): tests, including negative controls for the checker.

## Relations

| Relation | Primary key | Foreign keys (all tenant-qualified) | Purpose | Visibility |
|---|---|---|---|---|
| `tenant` | `tenant_id` | none | The organization or account that owns devices, members and policy | Tenant owners/admins; platform operators for support under audit |
| `tenant_member` | `tenant_id, member_id` | `tenant` | Accounts in a tenant, with role and effective dates | Admins of the tenant; the member sees their own row |
| `device` | `tenant_id, device_id`; unique `device_id` | `tenant` | Platform-generated device UUID in exactly one tenant; no serials | Tenant members with an association or admin role |
| `device_association` | `tenant_id, association_id` | `tenant_member`, `device` | Member-device links with role and effective dates (shared devices, re-enrollment, transfers) | Admins of the tenant; the member sees their own |
| `software_installation_observation` | `tenant_id, observation_id` | `device` | Observed installation with raw evidence, lineage, timestamps and an explicit, possibly empty catalog match | Tenant members who can see the device; never catalog writers |
| `consent_event` | `tenant_id, consent_event_id` | `tenant_member`, `consent_event` (supersedes) | Full consent history per member and purpose; `passive_discovery` and `compute_participation` are separate purposes | Admins of the tenant, the member, privacy auditors |

## Rules

- **Tenant-scoped keys.** Every primary key starts with `tenant_id`. Every foreign key inside `user_data` includes `tenant_id`, so an association, observation or consent event cannot point into another tenant.
- **One device, one tenant.** `device_id` is unique across tenants.
- **Consent is append-only.** A change is a new `consent_event` that may supersede an earlier one in the same tenant. PostgreSQL triggers reject `UPDATE`, `DELETE` and `TRUNCATE`. Authorized erasure is a separate lifecycle path for the retention work, not part of this model.
- **Catalog references without foreign keys.** `software_catalog_id` is stored as an ID (#235: no cross-schema foreign keys). `software_catalog_id` and `match_confidence` are both set or both empty, so an unmatched installation stays explicit.
- **Lineage.** Observations keep `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version` and `raw_value` (all required).

## Verification

Synthetic only. The table section of `user_data.sql` (outside the `pg-only` blocks) is valid SQLite. The checker loads it into in-memory SQLite, compares the real keys with `model.json`, and runs the cases in `tests/fixtures/planning/e02/user-data.json`. Append-only behavior runs through an equivalent SQLite trigger. The PostgreSQL trigger is only checked to exist.

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/user-data-collection-model/
python3 schemas/user-data/user-data-collection-model/user_data_model.py tests/fixtures/planning/e02/user-data.json
```

Not verified: the DDL on a PostgreSQL server, the PL/pgSQL trigger, roles, grants and row-level security.
