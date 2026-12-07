# Security Architecture and Service Role Boundaries

Status: Active architectural baseline (`UAD-E16-WP02-T01` / `#1156`, `#1185`, `#1186`)

## 1. Three-collection isolation and single collector path

PostgreSQL isolates three independent schemas with distinct roles, network access, and lifecycle policies ([ADR 0001](../adrs/0001-separate-collections.md), [Three independent collections](../architecture/three-collections.md)):

- `user_data`: Tenant-owned enrollments, platform-generated `device_id` UUIDs, user-device associations, raw and normalized observations, software installations, consent, retention, deletion tombstones, and payload-free audit records. Row-Level Security (RLS) scopes every read, write, and replay to the authenticated `tenant_id` (and `subject_id` where subject-scoped).
- `hardware_catalog`: Public/shared product definitions (manufacturers, families, models, SKUs, revisions, PCI/USB/SMBIOS product identifiers, specifications, and source provenance). **Forbidden fields**: `device_id`, `unit_serial`, `serial_number`, `tenant_id`, `user_id`, `raw_value`.
- `software_catalog`: Public/shared software definitions (publishers, products, editions, releases, versions, builds, package identifiers, SPDX/license metadata, advisories, and provenance). **Forbidden fields**: `device_id`, `unit_serial`, `serial_number`, `tenant_id`, `user_id`, `raw_value`.

### Only allowed path from collector to tenant storage

```text
Endpoint Collector (role_collector_client)
  --[mTLS + revocable scoped device token + envelope v1]-->
Authenticated Ingestion API (interface_ingest_submit)
  --[validated tenant_id + device_id binding + schema check]-->
Ingestion Service (role_collector_ingest)
  --[tenant-scoped INSERT with RLS]-->
PostgreSQL user_data schema
```

Direct collector-to-database connections, collector-to-catalog writes, and unauthenticated ingestion routes are prohibited and fail closed. Neither `hardware_catalog` nor `software_catalog` accepts `device_id` UUIDs or physical unit serial numbers.

## 2. Service roles and schema/action matrix

| Service Identity / Role | Responsibility | `user_data` | `hardware_catalog` | `software_catalog` | Catalog Promotion |
| --- | --- | --- | --- | --- | --- |
| `role_collector_client` | Passive endpoint discovery adapter | No direct DB access (submits only via `interface_ingest_submit`) | None | None | Denied |
| `role_collector_ingest` | Ingestion service validating envelopes & idempotency | `INSERT` (and idempotent conflict check) scoped by `tenant_id` RLS | None | None | Denied |
| `role_normalization_matcher` | Normalization & catalog candidate matching | `READ` / `UPDATE` normalized projection & `catalog_id` under tenant job scope | `READ` | `READ` | Denied (cannot mutate catalogs) |
| `role_catalog_maintainer` | Curated catalog ingestion, merges & corrections | **None** (zero access to `user_data`) | `READ`, `INSERT`, `UPDATE` (admission gate strips/rejects unit IDs) | `READ`, `INSERT`, `UPDATE` (admission gate strips/rejects unit IDs) | **Allowed only for sanitized product evidence** (`catalog_promotion`) |
| `role_user_api` | Tenant & subject read, export, consent & deletion APIs | `READ`, `UPDATE`, `DELETE` scoped by `(tenant_id, subject_id)` RLS | `READ` | `READ` | Denied |
| `role_release_ops` | Schema migrations, signing, SBOM & key-rotation metadata | DDL/migration only (no runtime row reads/writes of tenant payloads) | DDL/migration only | DDL/migration only | Denied |

## 3. Trust-boundary interface contracts (`UAD-E16-WP02-T01-ST01`)

Every declared interface specifies caller role, data classification, allowed read/write actions, and fail-closed error behavior. **Any unclassified path or undeclared interface is rejected fail-closed (`403 / unclassified_interface_rejected`).**

| Interface ID | Caller Role | Target Boundary | Data Classification | Allowed Read Actions | Allowed Write Actions | Fail-Closed Error Behavior |
| --- | --- | --- | --- | --- | --- | --- |
| `interface_enroll_device` | `role_collector_client` | Enrollment Service | `tenant_confidential` | `read_enrollment_policy` | `create_device_enrollment` | `401/403`: reject expired/invalid bootstrap token or tenant policy mismatch; issue no credential |
| `interface_ingest_submit` | `role_collector_client` | Ingestion Gateway | `tenant_restricted` | `none` | `submit_observation_envelope_v1` | `401/403/422`: reject revoked credential, `(tenant_id, device_id)` mismatch, extra properties, or oversized payload; zero writes |
| `interface_user_data_ingest_write` | `role_collector_ingest` | `user_data` Schema (RLS) | `tenant_restricted` | `none` | `insert_user_data_observation` | `403`: reject cross-tenant RLS violation or any write targeting `hardware_catalog` or `software_catalog` |
| `interface_match_lookup` | `role_normalization_matcher` | Catalog Read Views | `catalog_public_or_curated` | `read_hardware_catalog`, `read_software_catalog` | `none` | `403/503`: reject write attempts; return unresolved `catalog_id: null` when catalog unavailable rather than guessing |
| `interface_catalog_promote` | `role_catalog_maintainer` | Catalog Admission Gate | `catalog_public_or_curated` | `read_hardware_catalog`, `read_software_catalog` | `insert_catalog_product`, `promote_sanitized_catalog_definition` | `400/403`: reject immediately if payload contains `device_id`, `unit_serial`, `serial_number`, `tenant_id`, `user_id`, or `raw_value` |
| `interface_user_lifecycle` | `role_user_api` | User Data API | `tenant_restricted` | `read_tenant_devices`, `export_subject_observations` | `record_consent_revocation`, `request_subject_deletion` | `403/404`: reject missing or cross-tenant `(tenant_id, subject_id)` authorization; audit without logging payloads |
| `interface_release_gate` | `role_release_ops` | Release & Migration Pipeline | `release_integrity` | `read_sbom_and_license_attestations` | `publish_signed_release_manifest` | `412/blocked`: halt release if signature missing, SBOM incomplete, or license compatibility fails |

### Data classification tiers and fail-closed boundary rules

Each declared interface binds its caller role to one explicit data classification tier:

- `tenant_confidential`: Enrollment policy and revocable device-binding metadata scoped to a single tenant (`interface_enroll_device`); never exposed to public catalogs or unauthenticated callers.
- `tenant_restricted`: Tenant-owned observations, platform-generated `device_id` UUIDs, lawful-purpose physical unit serials, consent records, and deletion tombstones scoped by `(tenant_id, subject_id)` RLS inside `user_data`; never copied into `hardware_catalog`, `software_catalog`, or payload logs.
- `catalog_public_or_curated`: Shared hardware and software product definitions (`hardware_catalog`, `software_catalog`) stripped of `device_id`, `unit_serial`, `serial_number`, `tenant_id`, `user_id`, and `raw_value`.
- `release_integrity`: Signed release manifests, SBOMs, license attestations, and schema migration metadata; never grants runtime read or write access to tenant payloads.

Boundary enforcement fails closed with zero partial writes on any of the following conditions:
1. **Unclassified path or missing interface ID** (`403 / unclassified_interface_rejected`).
2. **Unrecognized or mismatched data classification** (`403 / unclassified_data_classification_rejected` or `data_classification_mismatch`).
3. **Unknown service role or role-to-interface mismatch** (`403 / unknown_service_role` or `role_interface_mismatch`).
4. **Undeclared read or write action** (`403 / undeclared_interface_action`).
5. **Direct collector-to-database bypass** (`403 / direct_collector_db_access_denied`) or **schema/role matrix denial** (`403 / matrix_permission_denied`).
6. **Cross-tenant RLS violation** (`403 / cross_tenant_rls_violation`), **forbidden unit identifier in catalog payload** (`400 / forbidden_unit_identifier_in_catalog`), or **unsigned release gate** (`412 / release_gate_precondition_failed`).

## 4. Defensive defaults and capability states (`UAD-E16-WP02-T01-ST02`)

### Default-off optional capabilities and bounded limits

All optional collector capabilities and elevated resource limits are **disabled (`false`) by default** and require explicit, policy-signed configuration changes:

| Setting | Default Value | Explicit Change Required to Enable/Raise |
| --- | --- | --- |
| `capabilities.compute_participation` | `false` | Signed user opt-in + separate compute credential + resource ceiling |
| `capabilities.new_benchmark_execution` | `false` | Explicit policy authorization (`ADR 0002`) |
| `capabilities.raw_serial_collection` | `false` | Tenant lawful-purpose policy approval (`user-data.md`) |
| `capabilities.remote_query_push` | `false` | Phase 2 signed query-pack policy (`osquery.md`) |
| `capabilities.dormant_integrations` | `false` | Explicit per-integration enablement and verified build gate |
| `limits.max_cpu_percent` | `5` (bounded) | Explicit policy override up to approved ceiling |
| `limits.max_payload_bytes` | `262144` (256 KiB) | Explicit ingestion schema/policy change |
| `limits.min_poll_interval_seconds` | `300` | Explicit policy override; `<= 0` rejected fail-closed |

### Distinct unavailability vs. denial semantics

Collectors and APIs must never collapse missing platform support into permission denial or empty inventory:

- `capability_unavailable`: The platform, OS API, or local source version does not expose the requested field (recorded with `quality.state = "unknown"` or `"partial"`).
- `permission_denied`: The capability exists on the platform, but OS permissions, MDM scope, or tenant policy deny access (fail closed for that field; no privilege escalation; distinct error reason `permission_denied`).
- `observed_empty`: The probe succeeded and was permitted, and the source reported zero items (e.g., zero GPUs).

### Negative configuration handling

Configuration loaders fail closed on:
1. **Absent required fields** (`tenant_id`, `device_id`, `schema_version`, or `limits` omitted).
2. **Invalid settings** (e.g., `max_cpu_percent <= 0` or `> 100`, negative `min_poll_interval_seconds`, non-UUID `tenant_id`, unknown capability key).
3. **Unapproved capability enablement** (e.g., `compute_participation: true` without explicit opt-in and separate execution credential).
