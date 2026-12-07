# Deployment Topology, Trust Zones, and Component Placement (`UAD-E17-WP06-T01`)

- **Issue:** [UAD-E17-WP06-T01 (#1283)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1283) · subtask [UAD-E17-WP06-T01-ST01 (#1306)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1306)
- **Parent:** [UAD-E17-WP06 (#1262)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1262) · epic [UAD-E17 (#19)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)
- **Synthetic topology fixture:** [`tests/fixtures/architecture/e17-wp06-deployment-topology.json`](../../tests/fixtures/architecture/e17-wp06-deployment-topology.json)
- **Executable verifier:** [`tests/contracts/e17_wp06_document_trust_zones_and_component_placement.py`](../../tests/contracts/e17_wp06_document_trust_zones_and_component_placement.py)
- **Contract tests:** [`tests/contracts/test_e17_wp06_document_trust_zones_and_component_placement.py`](../../tests/contracts/test_e17_wp06_document_trust_zones_and_component_placement.py)
- **Grounded in:** [Three independent collections](three-collections.md), [System overview](system-overview.md), [Data flow](data-flow.md), [Security architecture](../security/architecture.md), [Threat model](../security/threat-model.md), [Tenant isolation](../security/tenant-isolation.md), [Encryption in transit](../security/encryption-transit.md), [Secrets management](../security/secrets.md), [E12-01 pipeline contract](contracts/e12-01-architecture-pipeline.md), [E12-12 durable queue](contracts/e12-12-queue-durable.md), [E13-01 API contracts](contracts/e13-01-architecture-contracts.md), [ADR 0001](../adrs/0001-separate-collections.md), [ADR 0002](../adrs/0002-passive-source-contract.md), [ADR 0003](../adrs/0003-open-decisions.md)

## 1. Architectural Invariants and Scope

This topology defines trust zones, component placement, one-way trust boundaries, staging isolation, and failure/isolation behavior across passive collector egress, ingestion, tenants/identity, catalogs, PostgreSQL, and the dashboard.

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated under schema-specific roles and Row-Level Security (`tenant_id` on `user_data`). Unit-specific records (`device_id`, `tenant_id`, physical serials when lawfully collected, raw observations, and installations) stay inside `user_data` and never enter `hardware_catalog` or `software_catalog`.
2. **Source payload lineage and explicit unknowns:** Raw envelopes preserve `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, `match_confidence`, and explicit `unknown`/`partial`/`conflicting` quality states.
3. **Passive discovery only — BOINC and Folding@home execution controls remain absent:** Passive collectors emit read-only observations over outbound-only egress. Project attachment, work-unit fetching, benchmarking, slot start/stop, and resource ceiling mutation controls remain absent across collectors, ingestion, API, and dashboard. Compute participation requires a separate explicit opt-in (`compute_opt_in = true`), separate credentials (`role_compute_worker`), and an isolated execution boundary (`TZ-EXEC`) unreachable from passive discovery.
4. **One-way trust boundaries and least reachability:** Every collector does **not** reach every zone. Collectors communicate exclusively with `TZ-2` (Enrollment and Ingestion Gateway) over outbound TLS 1.3 + mTLS. Reverse connections into collectors (`TZ-2/3/5/7 -> TZ-1`) and direct collector-to-database/catalog connections (`TZ-1 -> TZ-5/6`) are denied fail-closed.
5. **Synthetic fixtures only:** All topology fixtures and tabletop exercises use synthetic, non-production identifiers (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `operational_approval_granted: false`).

## 2. Trust Zones and Component Placement

```mermaid
flowchart LR
  subgraph TZ0["TZ-0: Endpoint Local Passive Sources"]
    BOINC["BOINC Client (GUI RPC Read-Only)"]
    FAH["Folding@home Bastet (Local API Read-Only)"]
    OSQ["Phase 2 Local Sources (osquery/Fleet Read-Only)"]
    EXEC["TZ-EXEC: Compute Execution (Separate Opt-In, Absent Here)"]
  end

  subgraph TZ1["TZ-1: Endpoint Collector Runtime & Buffer (No Inbound Ports)"]
    COL["Passive Collector Adapter (role_collector_client)"]
    BUF["Bounded Encrypted Local Buffer"]
  end

  subgraph TZ2["TZ-2: Edge Enrollment & Ingestion Gateway"]
    ENR["Enrollment & Token Service (interface_enroll_device)"]
    ING["Ingestion API Gateway (interface_ingest_submit, mTLS)"]
  end

  subgraph TZ4["TZ-4: Identity Provider & Tenant Auth"]
    IDP["OIDC Identity Provider (role_idp_verifier)"]
  end

  subgraph TZ3["TZ-3: Internal Processing & Queue Plane"]
    IW["Ingestion Writer (role_collector_ingest)"]
    NM["Normalization & Catalog Matcher (role_normalization_matcher)"]
    API["Tenant & Catalog API (services/api, role_user_api)"]
  end

  subgraph TZ6["TZ-6: Curated Catalog Maintenance"]
    CM["Catalog Maintainer & Admission Gate (role_catalog_maintainer)"]
  end

  subgraph TZ5["TZ-5: Restricted Data Plane (PostgreSQL + Backups)"]
    UD[("user_data Schema (RLS by tenant_id + outbox)")]
    HWC[("hardware_catalog Schema (tenant-free)")]
    SWC[("software_catalog Schema (tenant-free)")]
    BKP[("Encrypted Backup & WAL Archive")]
  end

  subgraph TZ7["TZ-7: Presentation Zone"]
    DASH["Dashboard BFF & UI (apps/dashboard, role_dashboard_bff)"]
  end

  subgraph TZ8["TZ-8: Release & Supply Chain"]
    REL["Signed Build / Migration / SBOM Gate (role_release_ops)"]
  end

  BOINC -- "one_way_local_probe (127.0.0.1)" --> COL
  FAH -- "one_way_local_probe (127.0.0.1)" --> COL
  OSQ -. "one_way_local_probe (opt-in Phase 2)" .-> COL
  COL -. "BLOCKED (controls absent)" .-> EXEC
  COL --> BUF
  BUF -- "one_way_egress (TLS 1.3 + mTLS)" --> ING
  COL -- "one_way_egress (TLS 1.3 + bootstrap)" --> ENR
  ING -- "one_way_internal" --> IW
  IW -- "tenant_id RLS INSERT + outbox" --> UD
  UD -- "tenant-scoped job read" --> NM
  HWC -- "read-only catalog lookup" --> NM
  SWC -- "read-only catalog lookup" --> NM
  NM -- "normalized projection + catalog_id" --> UD
  CM -- "sanitized admission gate only" --> HWC
  CM -- "sanitized admission gate only" --> SWC
  DASH -- "HTTPS TLS 1.3 + OIDC" --> API
  API -- "JWKS / token verify" --> IDP
  ENR -- "admin bootstrap OIDC verify" --> IDP
  API -- "RLS tenant-scoped R/W" --> UD
  API -- "tenant-free read-only" --> HWC
  API -- "tenant-free read-only" --> SWC
  UD --> BKP
  HWC --> BKP
  SWC --> BKP
  REL -- "signed artifacts / DDL" --> TZ2
  REL -- "signed artifacts / DDL" --> TZ3
  REL -- "signed artifacts / DDL" --> TZ5
```

<!-- BEGIN trust-zones -->
| Zone ID | Zone Name | Placed Components | Inbound Network Exposure | Reachable Downstream Zones | Primary Owner |
| --- | --- | --- | --- | --- | --- |
| `TZ-0` | Endpoint Local Passive Sources | BOINC read-only GUI RPC, Folding@home read-only Bastet API, Phase 2 local osquery/Fleet host interface | Loopback (`127.0.0.1` / `::1`) or local Unix socket only; zero remote ingress | `TZ-1` (local read-only probe reply) | `Collector Runtime Owner` |
| `TZ-1` | Endpoint Collector Runtime & Buffer | Passive collector adapters (`boinc`, `foldingathome`, Phase 2 adapters) and bounded encrypted local buffer | **None** (zero listening server sockets; reverse connections denied fail-closed) | `TZ-2` only (`ENR`, `ING`) | `Collector Runtime Owner` |
| `TZ-2` | Edge Enrollment & Ingestion Gateway | Enrollment & Token Service (`interface_enroll_device`), Ingestion API Gateway (`interface_ingest_submit`) | Authenticated TLS 1.3 / mTLS ingress from enrolled or bootstrapping collectors | `TZ-3`, `TZ-4` | `Ingestion Service Owner` |
| `TZ-3` | Internal Processing, Queue & API Plane | Ingestion Writer (`role_collector_ingest`), Durable Outbox/Worker (`role_normalization_matcher`), Tenant & Catalog API (`role_user_api`) | Internal service mesh / gateway-only TLS 1.3 from `TZ-2` and `TZ-7` | `TZ-4`, `TZ-5` | `Ingestion and API Owners` |
| `TZ-4` | Identity Provider & Tenant Auth | External/platform OIDC Identity Provider (`role_idp_verifier`) | HTTPS TLS 1.3 JWKS and token endpoints from `TZ-2` and `TZ-7`/`TZ-3` | None (leaf auth authority) | `Platform Security Owner` |
| `TZ-5` | Restricted Data Plane | PostgreSQL (`user_data`, `hardware_catalog`, `software_catalog`), partitioned tenant cache, encrypted backup/WAL archive | Internal mTLS (`sslmode=verify-full`) from `TZ-3` and `TZ-6` (catalogs only) | Backup object storage (`TZ-5` internal) | `Data Platform Owner` |
| `TZ-6` | Curated Catalog Maintenance | Catalog Maintainer & Admission Gate (`role_catalog_maintainer`, `interface_catalog_promote`) | Internal operator/pipeline mTLS only; zero collector or tenant API ingress | `TZ-5` (`hardware_catalog`, `software_catalog` only) | `Catalog Owner` |
| `TZ-7` | Presentation & Dashboard Zone | Dashboard BFF & Web UI (`apps/dashboard`, `role_dashboard_bff`) | HTTPS TLS 1.3 user browser ingress (OIDC-authenticated) | `TZ-3` (`services/api` only), `TZ-4` (OIDC login redirect) | `API and Dashboard Owner` |
| `TZ-8` | Release & Supply Chain | CI/CD runner, signed build pipeline, SBOM/license gate, migration runner (`role_release_ops`) | Isolated CI/release control plane; no tenant runtime ingress | `TZ-1` (signed artifact pull), `TZ-2`, `TZ-3`, `TZ-5` (DDL only), `TZ-6`, `TZ-7` | `Release and Infra Security Owner` |
<!-- END trust-zones -->

## 3. Connection Matrix and One-Way Trust Boundaries

Every permitted and explicitly denied connection specifies **direction**, **owner**, **service identity**, **allowed destination**, and **data classification**. Any undeclared path or unclassified interface fails closed (`unclassified_interface_rejected`). **BOINC and Folding@home execution controls are `absent` across every connection.**

<!-- BEGIN connection-matrix -->
| Connection ID | Source -> Dest | Direction | Owner | Service Identity | Allowed Destination | Data Classification | Transport Profile | BOINC/FAH Execution Controls |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `conn_local_source_probe` | `TZ-0 -> TZ-1` | `one_way_local_probe` | `Collector Runtime Owner` | `role_collector_client` | `tz1_passive_adapter_local_loopback` | `tenant_restricted` | `exception_local_passive_source_ipc` | `absent` |
| `conn_collector_enroll` | `TZ-1 -> TZ-2` | `one_way_egress` | `Platform Security Owner` | `role_collector_client` | `enroll.synthetic.uad.invalid/v1/enroll` | `tenant_confidential` | `profile_collector_enroll_tls` | `absent` |
| `conn_collector_ingest_submit` | `TZ-1 -> TZ-2` | `one_way_egress` | `Ingestion Service Owner` | `role_collector_client` | `ingest.synthetic.uad.invalid/v1/observations` | `tenant_restricted` | `profile_collector_ingest_mtls` | `absent` |
| `conn_gateway_to_ingest_writer` | `TZ-2 -> TZ-3` | `one_way_internal` | `Ingestion Service Owner` | `role_collector_ingest` | `ingest-writer.internal.synthetic.uad.invalid` | `tenant_restricted` | `profile_service_internal_mtls` | `absent` |
| `conn_ingest_write_userdata` | `TZ-3 -> TZ-5` | `one_way_internal` | `Data Platform Owner` | `role_collector_ingest` | `pg-userdata.internal.synthetic.uad.invalid:user_data` | `tenant_restricted` | `profile_service_db_userdata_mtls` | `absent` |
| `conn_matcher_read_project_userdata` | `TZ-3 -> TZ-5` | `one_way_internal` | `Data Platform Owner` | `role_normalization_matcher` | `pg-userdata.internal.synthetic.uad.invalid:user_data` | `tenant_restricted` | `profile_service_db_userdata_mtls` | `absent` |
| `conn_matcher_read_catalogs` | `TZ-3 -> TZ-5` | `one_way_internal` | `Catalog Owner` | `role_normalization_matcher` | `pg-catalog.internal.synthetic.uad.invalid:catalog_read_views` | `catalog_public_or_curated` | `profile_service_db_catalog_mtls` | `absent` |
| `conn_catalog_promote_write` | `TZ-6 -> TZ-5` | `one_way_internal` | `Catalog Owner` | `role_catalog_maintainer` | `pg-catalog.internal.synthetic.uad.invalid:catalog_admission_gate` | `catalog_public_or_curated` | `profile_service_db_catalog_mtls` | `absent` |
| `conn_dashboard_to_api` | `TZ-7 -> TZ-3` | `one_way_ingress` | `API and Dashboard Owner` | `role_dashboard_bff` | `api.synthetic.uad.invalid/api/v1/*` | `tenant_restricted` | `profile_user_api_tls` | `absent` |
| `conn_api_read_write_userdata` | `TZ-3 -> TZ-5` | `one_way_internal` | `API and Dashboard Owner` | `role_user_api` | `pg-userdata.internal.synthetic.uad.invalid:user_data` | `tenant_restricted` | `profile_service_db_userdata_mtls` | `absent` |
| `conn_api_read_catalogs` | `TZ-3 -> TZ-5` | `one_way_internal` | `API and Dashboard Owner` | `role_user_api` | `pg-catalog.internal.synthetic.uad.invalid:catalog_read_views` | `catalog_public_or_curated` | `profile_service_db_catalog_mtls` | `absent` |
| `conn_api_idp_verify` | `TZ-3 -> TZ-4` | `one_way_egress` | `Platform Security Owner` | `role_idp_verifier` | `idp.synthetic.uad.invalid/.well-known/jwks.json` | `auth_token_metadata` | `profile_idp_oidc_tls` | `absent` |
| `conn_enroll_idp_admin_verify` | `TZ-2 -> TZ-4` | `one_way_egress` | `Platform Security Owner` | `role_idp_verifier` | `idp.synthetic.uad.invalid/oauth2/introspect` | `auth_token_metadata` | `profile_idp_oidc_tls` | `absent` |
| `conn_release_gate_deploy` | `TZ-8 -> TZ-5` | `one_way_internal` | `Release and Infra Security Owner` | `role_release_ops` | `ops.internal.synthetic.uad.invalid:ddl_migrations_only` | `release_integrity` | `profile_ops_management_mtls` | `absent` |
| `conn_deny_reverse_control_to_collector` | `TZ-2 -> TZ-1` | `denied_reverse` | `Platform Security Owner` | `role_collector_ingest` | `none_denied` | `none_prohibited` | `denied_fail_closed` | `absent` |
| `conn_deny_dashboard_to_collector` | `TZ-7 -> TZ-1` | `denied_reverse` | `API and Dashboard Owner` | `role_dashboard_bff` | `none_denied` | `none_prohibited` | `denied_fail_closed` | `absent` |
| `conn_deny_collector_direct_db` | `TZ-1 -> TZ-5` | `denied_cross_zone` | `Data Platform Owner` | `role_collector_client` | `none_denied` | `none_prohibited` | `denied_fail_closed` | `absent` |
| `conn_deny_catalog_maintainer_userdata` | `TZ-6 -> TZ-5` | `denied_cross_zone` | `Data Platform Owner` | `role_catalog_maintainer` | `none_denied` | `none_prohibited` | `denied_fail_closed` | `absent` |
| `conn_deny_dashboard_direct_db` | `TZ-7 -> TZ-5` | `denied_cross_zone` | `Data Platform Owner` | `role_dashboard_bff` | `none_denied` | `none_prohibited` | `denied_fail_closed` | `absent` |
| `conn_deny_passive_to_compute_exec` | `TZ-1 -> TZ-EXEC` | `denied_cross_zone` | `Collector Runtime Owner` | `role_collector_client` | `none_denied` | `none_prohibited` | `denied_fail_closed` | `absent` |
<!-- END connection-matrix -->

## 4. Staging Isolation and Environment Boundaries

Deployment environments (`local_test`, `staging`, `production`) are isolated end-to-end across DNS, TLS trust roots, PostgreSQL instances, IdP realms, secret namespaces (`secretref://<env>/...`), and collector enrollment pools.

<!-- BEGIN staging-isolation -->
| Environment | Network & DNS Scope | Trust Root & Secret Namespace | Database & Catalog Isolation | Data Policy & Operational Approval | Cross-Environment Bridges Allowed |
| --- | --- | --- | --- | --- | --- |
| `local_test` | Loopback-only (`127.0.0.1:54329` via `dev/compose.yaml`); zero external ingress | `uad-local-test-ca-example` / `secretref://local-test/...` | Throwaway local PostgreSQL (`uad_dev`) with separate `user_data`, `hardware_catalog`, `software_catalog` schemas | Synthetic/disposable fixtures only; zero production data; `operational_approval_granted: false` | `false` |
| `staging` | Isolated non-prod VPC/subnet (`*.staging.synthetic.uad.invalid`); no routing to `production` | `uad-staging-ca-example` / `secretref://staging/...` | Dedicated staging PostgreSQL instance (`pg-staging`) with TLS 1.3 + `sslmode=verify-full` and isolated staging backups | Synthetic/sanitized pre-production fixtures only (`staging_disposable`); no real user/device data (`ADR 0003` `1A`/`2A`); `operational_approval_granted: false` | `false` |
| `production` | Isolated prod VPC/subnet (`*.prod.synthetic.uad.invalid`); strict egress allowlists | `uad-prod-ca-example` / `secretref://production/...` | Dedicated production PostgreSQL cluster (`pg-prod`) with RLS, schema roles, and KMS-wrapped backups/WAL | Enrolled tenant/device data only under explicit privacy/security/ops sign-off (`ADR 0003` `6A`) | `false` |
<!-- END staging-isolation -->

### Staging Isolation Guardrails

1. **No shared credentials or trust roots:** A `staging` or `local_test` service or collector referencing `secretref://production/...` or signed by a production CA is rejected (`cross_environment_bridge_denied` / `shared_production_credential_forbidden`).
2. **No staging-to-production DB or catalog sync shortcuts:** Staging catalog testing reads synthetic or sanitized public catalog exports packaged via `TZ-8` release gates; it never connects to production `TZ-5` PostgreSQL or production backup buckets.
3. **Environment-pinned collector enrollment:** A collector enrolled against `staging` holds a credential bound to `staging` DNS/SAN and `uad-staging-ca-example` and cannot authenticate to `production` `TZ-2` (or vice versa).

## 5. Failure Modes, Isolation, and Bounded Recovery (`UAD-E17-WP06-T01-ST01`)

The topology does **not** assume every collector can reach every zone. Only `TZ-2` (Enrollment and Ingestion Gateway) is reachable from `TZ-1` collectors. Backpressure, PostgreSQL outages, and IdP outages surface at distinct boundaries, each with explicit user-visible behavior and a bounded retry or stop condition.

<!-- BEGIN failure-isolation-matrix -->
| Failure ID | Fault & Surfaced Zone | Reachability Assumption | User-Visible Behavior (API / Dashboard) | Collector / Service Behavior | Bounded Retry or Stop Condition | Isolation Invariant |
| --- | --- | --- | --- | --- | --- | --- |
| `fail_ingestion_backpressure` | Queue/gateway saturation at `TZ-2` / `TZ-3` | Collectors reach `TZ-2` only; `TZ-3` per-tenant `max_inflight_per_tenant` isolates noisy tenants | Dashboard/API reads still serve committed `user_data` with freshness lag badge; writes return HTTP `429` (`UAD_RATE_LIMITED`, `retryable: true`) with `Retry-After` | `TZ-1` pauses upload, retains signed envelopes in encrypted local buffer (`max_buffer_bytes=16777216`), backs off `5s -> 300s` | Max `10` upload attempts per cycle, `backoff_cap_seconds=300`; stops new local spooling at `buffer_capacity_exhausted` (`stop_condition`) | Healthy tenants stay schedulable; zero dropped acked records; zero workload start |
| `fail_postgresql_outage` | `TZ-5` PostgreSQL unavailable (surfaced to `TZ-3` and `TZ-2`) | Collectors **cannot** reach `TZ-5`; collectors see only `503` from `TZ-2` | Dashboard displays service-unavailable banner (`503 UAD_DEPENDENCY_UNAVAILABLE`, `retryable: true`); zero fabricated catalog matches or unverified inventory claims | `TZ-2` fails closed `503` with zero partial writes; `TZ-3` outbox workers nack with backoff; `TZ-1` buffers encrypted envelopes locally up to `72h` TTL | Workers cap at `max_attempts=5` before dead-lettering; `TZ-1` backs off `15s -> 300s` and stops buffering at `72h` TTL or `16 MiB` (`stop_condition`) | Zero plaintext DB fallback; zero cross-tenant cache bleed; no local gateway shadow DB |
| `fail_idp_outage` | `TZ-4` OIDC IdP unreachable (surfaced at `TZ-2` admin enroll & `TZ-7`/`TZ-3` user auth) | Already-enrolled `TZ-1` collectors use mTLS + local `TZ-2` revocation store and do **not** require live `TZ-4` login for passive submit | Interactive logins and uncached token checks show `503 UAD_DEPENDENCY_UNAVAILABLE` (`retryable: true`); expired/unverifiable tokens return `401 UAD_AUTH_UNAUTHENTICATED`; new admin enrollments fail closed (`enrollment_blocked_idp_unavailable`) | `TZ-3`/`TZ-2` IdP client attempts `3` bounded probes (`2s, 4s, 8s`) then opens circuit breaker (`60s` cooldown); enrolled `TZ-1 -> TZ-2` ingest continues if `TZ-2` revocation store is healthy | Max `3` IdP retries within `15s` budget, then `60s` circuit-breaker open stop; manual user retry after cooldown; zero anonymous fallback | Zero unsigned-JWT acceptance; zero stale-beyond-TTL session extension; collector ingest isolated from interactive IdP outage |
| `fail_disconnected_collector` | Network partition isolating `TZ-1` from `TZ-2` | `TZ-1` cannot reach `TZ-2`, `TZ-3`, `TZ-4`, `TZ-5`, or `TZ-7` | Dashboard marks device `connectivity_state = "stale_or_offline"` with last `ingested_at` timestamp (never fabricated as online) | `TZ-0 -> TZ-1` read-only probes buffer encrypted envelopes locally with original `observed_at`; zero plaintext disk fallback | Exponential backoff `30s -> 300s`; after `max_consecutive_failures=12` enters `disconnected_backoff` probing at `300s`; stops spooling at `max_buffer_records=1000` or `72h` TTL | Preserves original `observed_at` and source lineage; zero inbound listener opened; zero compute execution |
| `fail_denied_reverse_connection` | Inbound request from `TZ-2`/`TZ-3`/`TZ-5`/`TZ-7` targeting `TZ-1` | `TZ-1` exposes zero inbound network listeners | Operator/API caller receives `403 UAD_AUTH_FORBIDDEN` (`reverse_connection_denied`, `retryable: false`) and payload-free security audit entry | `TZ-1` network boundary drops/refuses inbound TCP; no RPC/command handler exists on collector | **Immediate stop (`max_attempts=0`)** — zero automatic retries, zero fallback polling bypass | Guarantees passive one-way egress; BOINC/Folding@home execution controls remain absent |
| `fail_denied_cross_zone_request` | Direct `TZ-1 -> TZ-5`, `TZ-6 -> TZ-5:user_data`, `TZ-7 -> TZ-5`, or `staging -> production` access | Zones cannot bypass declared gateway/API/catalog-admission paths | Caller receives `403 UAD_AUTH_FORBIDDEN` (`retryable: false`) or `403 UAD_AUTH_TENANT_MISMATCH`; zero rows returned | Network ACL, TLS SAN/CA trust root, and PostgreSQL schema/RLS roles reject connection before query execution | **Immediate stop (`max_attempts=0`)** — zero retries, zero fallback | Preserves three-collection isolation, tenant isolation, and staging-vs-production isolation |
<!-- END failure-isolation-matrix -->

## 6. Synthetic Review Scenarios and Tabletop Verification

### 6.1 Synthetic Passive Observation Flow (`scenario_synthetic_passive_observation_flow`)

Using synthetic device `15941709-aeca-49bd-bad5-7bda6f21a620` and tenant `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa` (aligned with `tests/fixtures/observations/dual-source.json`):

1. `TZ-0 -> TZ-1` (`conn_local_source_probe`): Passive `boinc` and `foldingathome` adapters execute read-only local probes on `127.0.0.1` (`raw_value` retained with `observed_at`, `source_id`, `source_record_id`). `boinc_fah_execution_controls = absent`.
2. `TZ-1 -> TZ-2` (`conn_collector_ingest_submit`): Collector sends envelope `v1` over outbound TLS 1.3 + mTLS (`profile_collector_ingest_mtls`) to `interface_ingest_submit`.
3. `TZ-2 -> TZ-3 -> TZ-5` (`conn_gateway_to_ingest_writer` -> `conn_ingest_write_userdata`): Ingestion validates credential `(tenant_id, device_id)` binding, checks `raw_value` allowlist and zero workload keys, seals digest, and atomically writes raw envelope + outbox row (`kind = "observation"`) to `user_data`.
4. `TZ-3 -> TZ-5` (`conn_matcher_read_project_userdata` + `conn_matcher_read_catalogs`): Normalization matcher reads `user_data` under tenant job scope, performs read-only candidate lookup in `hardware_catalog` / `software_catalog` (never writing `device_id`, `tenant_id`, or `unit_serial` into catalogs), and writes projection with explicit `unknown` quality fields (`catalog_id: null`).
5. `TZ-7 -> TZ-3 -> TZ-5` (`conn_dashboard_to_api` -> `conn_api_read_write_userdata` / `conn_api_read_catalogs`): Authenticated dashboard user views tenant-scoped device inventory and tenant-free catalog details through `services/api`.

### 6.2 Denied Reverse-Connection Scenario (`scenario_denied_reverse_connection`)

- **Trigger:** Compromised or misconfigured `TZ-3` worker or `TZ-7` dashboard action attempts to initiate an inbound TCP/HTTPS command directly to `TZ-1` (`device_id` `15941709-aeca-49bd-bad5-7bda6f21a620`) to force an immediate BOINC benchmark or on-demand poll.
- **Result:** Denied at `conn_deny_reverse_control_to_collector` / `conn_deny_dashboard_to_collector` (`allowed: false`, `reason_code: "reverse_connection_denied"`, `http_status: 403`, `max_attempts: 0`, `boinc_fah_execution_controls: "absent"`).

### 6.3 ST01 Failure & Isolation Tabletop (`tabletop_st01_failures_and_isolation`)

1. **Disconnected collector (`fail_disconnected_collector`):** `TZ-1` loses reachability to `TZ-2` -> buffers locally encrypted up to `max_buffer_records=1000` / `72h` TTL with bounded `30s -> 300s` backoff; dashboard shows `stale_or_offline`; no plaintext fallback or compute trigger.
2. **Unavailable database (`fail_postgresql_outage`):** `TZ-5` goes down -> `TZ-2` returns `503 UAD_DEPENDENCY_UNAVAILABLE` (collector never reaches `TZ-5`); `TZ-3` workers bound retries (`max_attempts=5`); `TZ-7` renders `503` dependency-unavailable banner without cross-tenant or fabricated data.
3. **IdP outage (`fail_idp_outage`):** `TZ-4` goes down -> interactive logins/new enrollments stop after `3` bounded retries (`60s` circuit breaker, `503 UAD_DEPENDENCY_UNAVAILABLE`), while already-enrolled `TZ-1 -> TZ-2` mTLS passive ingestion continues if `TZ-2` revocation store is healthy.
4. **Denied cross-zone requests (`fail_denied_cross_zone_request`):** Direct `TZ-1 -> TZ-5`, `TZ-6 -> TZ-5:user_data`, `TZ-7 -> TZ-5`, and `staging -> production` requests fail closed immediately (`403`, `max_attempts=0`, zero leaked rows).

## 7. Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp06_document_trust_zones_and_component_placement.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/
python3 -B scripts/validation/validate_artifacts.py
```
