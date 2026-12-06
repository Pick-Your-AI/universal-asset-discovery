# E14-02 tenant-side user_data tables contract

- Work item: `UAD-E14-WP02-T01` ([#1015](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1015))
- Depends on:
  - `UAD-E02-WP03-T01` (#237), the user data collection model in [`schemas/user-data/user-data-collection-model/`](../../../schemas/user-data/user-data-collection-model/)
  - `UAD-E14-WP01-T01` (#1014), storage ownership and roles in [`e14-01-architecture-storage.md`](e14-01-architecture-storage.md)

  Both are merged on `main`.
- Contract version: `1.0.0`
- Implementation: [`database/user_data/tables/`](../../../database/user_data/tables/)
- Fixtures: [`tests/fixtures/uad/e14/user_data/tables/cases.json`](../../../tests/fixtures/uad/e14/user_data/tables/cases.json) (synthetic)

## Path mapping

The work item names `db/user_data/tables/`. This repository has no top-level `db/` directory: PostgreSQL work lives under `database/` ([database/README.md](../../../database/README.md)), and the pre-flight audit rejects new `db/` paths. So:

| Work item path | Repository path |
|---|---|
| `db/user_data/tables/` | `database/user_data/tables/` |

## 1. Scope

This contract defines the tenant-side tables for devices, variables, consent, observations and installations, as PostgreSQL 16 DDL. The DDL applies on top of the #1014 base (`database/architecture/storage/storage.sql`), which already creates:

- the three schemas and the roles;
- `user_data.tenants`;
- `user_data.devices`, where `device_id` is the primary key and therefore unique across tenants;
- `user_data.raw_envelopes`;
- `user_data.observations`.

It turns the #237 model (members, associations, installation observations, consent events) into tables that run on that base, and adds device lifecycle, source identifiers and device variables.

| File | Purpose |
|---|---|
| `user_data_tables.sql` | seven tables, the append-only trigger, forced RLS and grants; runs as `uad_migrator` |
| `user_data_tables_rollback.sql` | drops the seven tables and the trigger function; the #1014 base stays |
| `verify_user_data_tables.py` | static checks, fixture checks, and the live run of every fixture case; reuses the psql runner of `database/architecture/storage/verify_storage.py` |
| `test_user_data_tables.py` | pytest; the live test is skipped unless `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set |

## 2. Tables

| Table | Primary key | Tenant-qualified foreign keys | History |
|---|---|---|---|
| `tenant_members` | `tenant_id, member_id` | `tenants` | effective dates |
| `device_associations` | `tenant_id, association_id` | `tenant_members (tenant_id, member_id)`, `devices (device_id, tenant_id)` | effective dates |
| `device_lifecycle_events` | `tenant_id, event_id` | `devices` | **append-only** (`enrolled`, `credential_revoked`, `transferred_out`, `retired`) |
| `device_identifiers` | `tenant_id, namespace, identifier` | `devices` | **append-only** |
| `device_variables` | `tenant_id, variable_event_id` | `devices`, `raw_envelopes (envelope_id, tenant_id)` | **append-only**: a changed value is a new row |
| `software_installations` | `tenant_id, installation_id` | `devices`, `raw_envelopes (envelope_id, tenant_id)` | **append-only** |
| `consent_events` | `tenant_id, consent_event_id` | `tenant_members`, `consent_events (tenant_id, supersedes_event_id)` | **append-only**: a revocation is a new event |

## 3. Rules

- **Device UUID namespace.** `device_id` is unique across all tenants (the #1014 primary key): a device UUID cannot be registered in a second tenant. Source identifiers are unique per tenant and namespace; the same value may exist in another tenant or another namespace.
- **Tenant-qualified references.** Every foreign key inside `user_data` includes `tenant_id`. A row of tenant B cannot point at a device, member, envelope or consent event of tenant A. The static check rejects a foreign key without `tenant_id`.
- **Lineage.** `software_installations` and `device_variables` reference the raw envelope they came from, with the same tenant. Installations keep `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version` and `schema_version`. `observed_at` may be null and is never filled in.
- **Revocation does not rewrite prior facts.** Consent revocation is a new `consent_events` row that supersedes the grant. Device credential revocation is a new `device_lifecycle_events` row. Earlier installations, variables and identifiers stay unchanged and readable, and a device with history cannot be deleted (foreign keys without cascade).
- **Append-only.** The trigger `user_data.reject_history_rewrite()` refuses `UPDATE`, `DELETE` and `TRUNCATE` on the five history tables, with SQLSTATE `42501`. Authorized erasure belongs to the retention policy work, not to these tables.
- **No catalog foreign keys.** `software_catalog_id` is stored as an ID. It and `match_confidence` are both set or both empty (`software_installations_catalog_pair`).
- **Ownership, RLS and grants.**
  - Everything is created as `uad_migrator` and owned by it.
  - All seven tables force tenant RLS on `uad.tenant_id`.
  - `uad_ingest_writer` may INSERT into identifiers, variables and installations.
  - `uad_tenant_reader` may SELECT all seven tables.
  - No role gets UPDATE or DELETE.

## 4. Ephemeral SQL cases

Each case runs in its own transaction after a synthetic seed and is rolled back. The live verifier matches the SQLSTATE and the constraint name or message exactly.

| Group | Case | Expected |
|---|---|---|
| Duplicate UUID and namespace | `duplicate-device-uuid-in-other-tenant` | SQLSTATE `23505`, constraint `devices_pkey` |
| Duplicate UUID and namespace | `duplicate-identifier-in-same-tenant-namespace` | SQLSTATE `23505`, constraint `device_identifiers_pkey` |
| Duplicate UUID and namespace | `same-identifier-in-other-tenant-is-allowed` | succeeds |
| Duplicate UUID and namespace | `same-identifier-in-other-namespace-is-allowed` | succeeds |
| Wrong-tenant foreign keys | `association-to-device-of-other-tenant` | SQLSTATE `23503`, constraint `device_associations_device_id_tenant_id_fkey` |
| Wrong-tenant foreign keys | `association-to-member-of-other-tenant` | SQLSTATE `23503`, constraint `device_associations_tenant_id_member_id_fkey` |
| Wrong-tenant foreign keys | `installation-from-envelope-of-other-tenant` | SQLSTATE `23503`, constraint `software_installations_envelope_id_tenant_id_fkey` |
| Wrong-tenant foreign keys | `variable-for-device-of-other-tenant` | SQLSTATE `23503`, constraint `device_variables_device_id_tenant_id_fkey` |
| Wrong-tenant foreign keys | `consent-superseding-event-of-other-tenant` | SQLSTATE `23503`, constraint `consent_events_tenant_id_supersedes_event_id_fkey` |
| Revocation keeps history | `consent-revocation-is-a-new-event` | succeeds; then reads `granted,revoked` |
| Revocation keeps history | `consent-update-is-refused` | SQLSTATE `42501`, message contains `append-only` |
| Revocation keeps history | `consent-delete-is-refused` | SQLSTATE `42501`, message contains `append-only` |
| Revocation keeps history | `device-credential-revocation-keeps-prior-facts` | succeeds; then reads `1,1,1,enrolled,credential_revoked` |
| Revocation keeps history | `device-delete-with-history-is-refused` | SQLSTATE `23503` |
| Revocation keeps history | `lifecycle-event-update-is-refused` | SQLSTATE `42501`, message contains `append-only` |
| Lineage and history | `installation-rewrite-is-refused` | SQLSTATE `42501`, message contains `append-only` |
| Lineage and history | `installations-truncate-is-refused` | SQLSTATE `42501`, message contains `append-only` |
| Lineage and history | `variable-change-is-a-new-row` | succeeds; then reads `8,16` |
| Lineage and history | `installation-catalog-id-without-confidence` | SQLSTATE `23514`, constraint `software_installations_catalog_pair` |
| Lineage and history | `installation-lineage-reads-back` | succeeds; then reads `synthetic-boinc-client,synthetic-boinc-cpu-observation,fixture-1` |

## 5. Acceptance traceability

| Requirement | Sections | Evidence |
|---|---|---|
| Device UUID and tenant-qualified references preserve lineage and history | 2, 3 | cases in the groups *Duplicate UUID and namespace*, *Wrong-tenant foreign keys*, *Lineage and history*; static foreign key check |
| Revocation does not rewrite prior facts | 3 | cases in the group *Revocation keeps history* |
| Ephemeral SQL test: duplicate UUID namespace and wrong-tenant foreign key (testing requirement) | 4 | `test_live_postgres_runs_every_fixture_case` |
| Fixtures with explicit expected outcomes, labelled synthetic (ST01) | 4 | `test_every_fixture_case_has_an_explicit_expected_outcome`, `test_case_checker_catches_missing_expectations` |

## 6. Open items

- **"Variables" needs confirmation.** The work item names "variables" without a definition anywhere in the repository. This contract reads it as observed, named device attributes with history (`device_variables`). Review before building on it.
- **No writer role yet.** No role may write members, associations, consent or lifecycle events until an enrollment or consent service role exists. Until then only the owner can.
- **Number the DDL.** The DDL is unnumbered; it moves into the #1018 release format together with the #1014 base.
- **Overlap with the #237 SQL.** The singular-named `user_data.sql` from #237 stays as the model. These tables are the deployable form, and the two should be reconciled when #237 is revised.
