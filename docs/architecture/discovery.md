# Discovery Trust Boundaries and Phased Data Flow (`UAD-E19-WP02-T01`)

- **Issue:** [UAD-E19-WP02-T01 (#1411)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1411) · subtask [UAD-E19-WP02-T01-ST01 (#1432)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1432)
- **Parent:** [UAD-E19-WP02 (#1389)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1389)
- **Synthetic flow fixture:** [`tests/fixtures/architecture/e19-wp02-discovery-flow.json`](../../tests/fixtures/architecture/e19-wp02-discovery-flow.json)
- **Executable verifier:** [`tests/contracts/e19_wp02_draw_trust_boundaries_phased_dat.py`](../../tests/contracts/e19_wp02_draw_trust_boundaries_phased_dat.py)
- **Contract tests:** [`tests/contracts/test_e19_wp02_draw_trust_boundaries_phased_dat.py`](../../tests/contracts/test_e19_wp02_draw_trust_boundaries_phased_dat.py)
- **Grounded in:** [Three independent collections](three-collections.md), [Data flow and provenance](data-flow.md), [Deployment topology](deployment-topology.md), [E12-01 ingest pipeline](contracts/e12-01-architecture-pipeline.md), [E12-02 HTTP observations](contracts/e12-02-http-observations.md), [E12-03 collector auth](contracts/e12-03-auth-collector.md), [E12-09 hardware matching](contracts/e12-09-matching-hardware.md), [E13-01 API contracts](contracts/e13-01-architecture-contracts.md), [E13-03 auth policy](contracts/e13-03-auth-policy.md), [E13-08 observation resources](contracts/e13-08-observations-resources.md), [E13-09 hardware catalog API](contracts/e13-09-catalog-hardware.md), [E13-10 software catalog API](contracts/e13-10-catalog-software.md), [E13-20 tenant isolation](contracts/e13-20-isolation-tenant.md), [E14-01 storage ownership](contracts/e14-01-architecture-storage.md), [Explicit consent](../security/consent.md), [Tenant isolation](../security/tenant-isolation.md), [ADR 0001](../adrs/0001-separate-collections.md), [ADR 0002](../adrs/0002-passive-source-contract.md), [ADR 0003](../adrs/0003-open-decisions.md), [Delivery roadmap](../release/roadmap.md), [Phase one](../release/phase-one.md), [Phase two](../release/phase-two.md)

## 1. Architectural Invariants and Scope

This document traces the phased passive discovery data flow from source adapter to normalized observation, catalog matching, and API readback. It separates **authenticated intake** and **single-tenant private views** (`user_data`) from **tenant-free shared catalog reads** (`hardware_catalog`, `software_catalog`), and inspects every depicted hop against merged boundary contracts to flag unresolved routes and unknown ownership.

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated under schema-specific `NOLOGIN` roles (`uad_ingest_writer`, `uad_tenant_reader`, `uad_raw_envelope_reader`, `uad_hw_catalog_writer`, `uad_sw_catalog_writer`, `uad_catalog_reader`, `uad_migrator`) and Row-Level Security (`tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid` on `user_data`). Unit-specific records (`device_id`, `tenant_id`, physical serials, raw payloads, installations, consent records) stay strictly inside `user_data`.
2. **Source payload lineage and explicit unverified fields:** Every observation preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, `match_confidence`, and explicit `quality` (`state`, `reasons`). Missing `observed_at` remains `null` (`observed_at_status = "unknown"`) and is never copied from `ingested_at`; unmatched catalog references stay `catalog_id = null`, `match_confidence = null`.
3. **Consent gate and passive-only discovery:** `passive_discovery` authorizes read-only inspection only (`compute_opt_in = off` by default). Compute participation requires a separate explicit `compute_participation` opt-in grant with complete `resource_limits` targeting an isolated `TZ-EXEC` boundary that passive discovery cannot reach.
4. **Synthetic and source-pinned baseline:** All sample identifiers, payloads, and walkthroughs are synthetic (`synthetic_only: true`, `contains_real_pii_or_serials: false`) and pinned against [`schemas/observations/v1.json`](../../schemas/observations/v1.json), [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json), and [`docs/architecture/three-collections.md`](three-collections.md).

## 2. Trust Boundaries, Consent Gate, Timestamps, and Phased Flow Diagram

The diagram below traces every hop from local passive source adapters (`TZ-0`/`TZ-1`) through edge intake (`TZ-2`), internal ingestion/normalization/matching (`TZ-3`), PostgreSQL three-collection storage (`TZ-5`), and the dual-plane API (`TZ-3` -> `TZ-7`), explicitly labeling the **tenant boundary**, **consent gate**, **`observed_at` / `ingested_at` timestamps**, and **unresolved routes**.

```mermaid
flowchart LR
  subgraph TZ0["TZ-0: Phased Passive Sources (Read-Only)"]
    P1["Phase 1 (M1): BOINC GUI RPC & FAH Bastet WS (127.0.0.1)"]
    P2["Phase 2 (M2): Fleet REST GET & Recorded osquery"]
    P3["Phase 3-4 (M3-M4): Unified Intake & Gated Platform Adapters"]
    EXEC["TZ-EXEC: Compute Workload Execution (Separate Opt-In Required)"]
  end

  subgraph TZ1["TZ-1: Endpoint Collector & Local Buffer (No Inbound Listeners)"]
    CG_PASSIVE{"Consent Gate: passive_discovery=active; compute_opt_in=off"}
    ADAPT["H1 Adapter Probe -> Capture observed_at (UTC or null)"]
    BUF["H2 Bounded Encrypted Buffer (retains observed_at, source_record_id)"]
  end

  subgraph TZ2["TZ-2: Edge Intake Gateway (mTLS)"]
    ING["H3 Intake POST /v1/observations:batch | Tenant Boundary: Principal Credential -> (tenant_id, device_id)"]
  end

  subgraph TZ3["TZ-3: Ingestion, Matching & Dual-Plane API"]
    WRITER["H4 validate_seal + persist_raw -> Stamp ingested_at (UTC) | Reject body tenant_id & workload keys"]
    NORM["H5 Outbox Relay [UNRESOLVED ROUTE: queue/schedule] & normalize -> Preserve observed_at + ingested_at"]
    MATCH["H6 Catalog Matcher -> Strip unit keys; allowlisted product query only"]
    API_PRIV["H7 Single-Tenant Read API: TenantScope.from_principal -> Private Views (raw redacted)"]
    API_CAT["H8 Shared Catalog Read API | Tenant-Free Boundary: tenant_id MUST be absent (403 on leak)"]
    EXPORT_ASYNC["Async Raw Export Worker [UNRESOLVED ROUTE: unknown_ownership]"]
  end

  subgraph TZ5["TZ-5: PostgreSQL Three Collections"]
    UD[("user_data (RLS tenant_id; uad_ingest_writer I / uad_tenant_reader S / uad_raw_envelope_reader S)")]
    HWC[("hardware_catalog (tenant-free; uad_catalog_reader S)")]
    SWC[("software_catalog (tenant-free; uad_catalog_reader S)")]
  end

  subgraph TZ7["TZ-7: Presentation & Client"]
    UI["Dashboard BFF / API Caller (OIDC Principal)"]
  end

  P1 -- "H1 read-only probe (observed_at)" --> CG_PASSIVE
  P2 -- "H1 read-only probe (observed_at or null)" --> CG_PASSIVE
  P3 -. "H1 gated probe [UNRESOLVED: M2+ daemon / M4 bridge]" .-> CG_PASSIVE
  CG_PASSIVE -- "active passive_discovery" --> ADAPT
  CG_PASSIVE -. "BLOCKED (compute_opt_in=off)" .-> EXEC
  ADAPT --> BUF
  BUF -- "H2 -> H3 one-way egress TLS 1.3 + mTLS (observed_at)" --> ING
  ING -- "H3 -> H4 verified principal tenant_id + device_id" --> WRITER
  WRITER -- "H4 uad_ingest_writer INSERT + ingested_at" --> UD
  UD -- "H5 outbox ids only + observed_at/ingested_at" --> NORM
  NORM -- "H5 normalized observation -> user_data" --> UD
  UD -- "H6 tenant-scoped job read" --> MATCH
  MATCH -- "H6 allowlisted query (no unit/tenant keys)" --> HWC
  MATCH -- "H6 allowlisted query (no unit/tenant keys)" --> SWC
  HWC -. "read-only candidate/confidence" .-> MATCH
  SWC -. "read-only candidate/confidence" .-> MATCH
  MATCH -- "H6 catalog_id + match_confidence -> user_data" --> UD
  UI -- "H7 OIDC + X-Request-Id (TenantScope.from_principal)" --> API_PRIV
  API_PRIV -- "H7 uad_tenant_reader + SET LOCAL uad.tenant_id (no raw_envelopes)" --> UD
  UI -- "H8 GET catalog (tenant context absent)" --> API_CAT
  API_CAT -- "H8 uad_catalog_reader (tenant-free)" --> HWC
  API_CAT -- "H8 uad_catalog_reader (tenant-free)" --> SWC
  UI -. "Async export [UNRESOLVED ROUTE]" .-> EXPORT_ASYNC
  EXPORT_ASYNC -. "uad_raw_envelope_reader + dual-auth [UNRESOLVED]" .-> UD
```

## 3. Phased Source Adapters and Source-Pinned Provenance

Each discovery phase introduces read-only source adapters without altering the passive-only contract or the three-collection storage boundary.

<!-- BEGIN phased-sources -->
| Phase | Milestone | Source Adapters | Read-Only Interface | Pinned Source / Version | `observed_at` Semantics | Consent & Opt-In Gate |
| --- | --- | --- | --- | --- | --- | --- |
| `phase_1` | `M1` | `boinc`, `foldingathome` | BOINC GUI RPC (`get_host_info`, `get_state`, `get_cc_status`, `get_disk_usage`); FAH Bastet WS (`ws://127.0.0.1:7396/api/websocket` `info`, `status_snapshot`) | BOINC `2feb97963f86a2e483d399adbf627696b8b05b82`; FAH `7c4363ae7981ece320047e26200fc244442a91bf` | Captured by adapter in UTC ISO-8601 when source provides valid time; `null` if unavailable | `passive_discovery` active; `compute_participation` remains `off` (`ADR 0002`) |
| `phase_2` | `M2` | `fleet`, `osquery` | Fleet REST `GET`-only host/software endpoints; recorded read-only osquery tables | Fleet `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`); osquery `5.14.1` | Preserved from source query clock or explicit `null` (`clock.quality = "missing"`) | Requires enrolled host + `passive_discovery`; mutating Fleet endpoints blocked |
| `phase_3` | `M3` | `unified_pipeline` | Unified `schemas/observations/v1.json` + v2 batch envelope over `POST /v1/observations:batch` | `schemas/observations/v1.json` (`1.0.0`); `dual-source.json` | Carried unchanged from `user_data.raw_envelopes` to `user_data.observations` | Tenant-scoped intake; zero unit identifiers in `hardware_catalog` or `software_catalog` |
| `phase_4` | `M4` | `mobile_and_extended` | Scoped native OS / MDM capability surfaces (Android, Apple MDM, network import) | `docs/architecture/contracts/e11-02-android-platform.md`, `e11-07-apple-mdm.md`, `e11-17-network-import.md` | Source-native capture timestamp or explicit `unknown` per platform capability | Gated on real platform enrollment evidence (`not_run` in synthetic alpha); zero inferred parity |
<!-- END phased-sources -->

## 4. Hop-by-Hop Ownership, Boundary Contracts, and Unresolved Routes (`ST01`)

Every hop in the diagram maps to its controlling component, owner, tenant boundary, consent gate, timestamp rule, and contract status. Routes whose runtime product, scheduler, or owning service remains undecided in merged ADRs/contracts are explicitly flagged as `unresolved_route` with `unknown_ownership`.

<!-- BEGIN hop-contracts -->
| Hop ID | Edge (`From -> To`) | Controlling Component | Primary Owner | Ownership Status | Tenant Boundary Rule | Consent Gate Rule | Timestamp Rule (`observed_at` / `ingested_at`) | Target Schema & Role | Contract Reference |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `H1` | `TZ-0 -> TZ-1` (Local source probe) | `collectors/` Passive Adapter (`role_collector_client`) | `Collector Runtime Owner` | `assigned` | Device-local only; no cross-tenant view | `passive_discovery` must be `active`; `compute_opt_in = off` (`TZ-EXEC` blocked) | Adapter records `observed_at` (UTC) or `null` if source omits clock; `ingested_at` not set yet | None (endpoint memory) | `docs/adrs/0002-passive-source-contract.md` |
| `H2` | `TZ-1 -> TZ-2` (Outbound mTLS batch submit) | `Collector Buffer -> Edge Ingestion Gateway` (`interface_ingest_submit`) | `Ingestion Service Owner` | `assigned` | mTLS client cert + Bearer collector credential bound to enrollment `(tenant_id, device_id)` | Passive scope `ingest:write` only; no compute or remote-command listener | Carries source `observed_at` (or `null`); collector retry preserves original `observed_at` | None (in-transit encrypted) | `docs/architecture/contracts/e12-03-auth-collector.md` |
| `H3` | `TZ-2 -> TZ-3` (Intake authenticate & validate_seal) | `services/ingest/http/observations` (`receive`, `validate_seal`) | `Ingestion Service Owner` | `assigned` | `tenant_id` and `device_id` derived solely from verified enrollment principal; body mismatch rejects batch (`403 mixed_tenant` / `device_mismatch`) | Rejects workload/compute keys (`command`, `exec`, `attach_project`, `enable_compute`) at any depth (`422 UAD_PASSIVE_POLICY_VIOLATION` / record `rejected`) | Validates `observed_at` format (or explicit `null`); rejects fabrication | None (pre-commit validation) | `docs/architecture/contracts/e12-02-http-observations.md` |
| `H4` | `TZ-3 -> TZ-5:user_data` (persist_raw + outbox) | `services/ingest/architecture/pipeline` (`persist_raw`) | `Data Platform Owner` | `assigned` | Single-transaction INSERT under verified `tenant_id`; idempotency key `(tenant_id, source_namespace, source_id, source_record_id)` | Non-passive source registration rejected fail-closed | **Assigns `ingested_at` (server UTC)** at commit; preserves `observed_at` unchanged (`observed_at <= ingested_at` when known) | `user_data` via `uad_ingest_writer` | `docs/architecture/contracts/e12-01-architecture-pipeline.md` |
| `H5` | `TZ-5:user_data -> TZ-3` (Outbox relay & normalize) | `services/ingest/normalize` (`normalize`, `project`) | `Ingestion Service Owner` | `assigned` | Outbox message carries IDs only (`tenant_id`, `device_id`, `envelope_id`); loads raw envelope under tenant scope | Rejects any queue message `kind != "observation"` | Preserves both `observed_at` (never copied from `ingested_at`) and `ingested_at` on `user_data.observations` | `user_data` via `uad_ingest_writer` / worker role | `docs/architecture/contracts/e12-05-normalize-canonical.md` |
| `H6` | `TZ-3 -> TZ-5` (Allowlisted catalog matching) | `services/ingest/matching` (`HardwareIngestMatcher` / software matcher) | `Catalog Owner` | `assigned` | Strips all unit/tenant/serial keys by key and substring before catalog query; writes match result only to `user_data` | Evaluates alias validity at `observed_at`; zero compute actions | Preserves `observed_at` & `ingested_at` in `user_data.observations`; catalogs carry no observation timestamps | Read `hardware_catalog` / `software_catalog` via `uad_catalog_reader`; write `user_data` | `docs/architecture/contracts/e12-09-matching-hardware.md` |
| `H7` | `TZ-7 -> TZ-3 -> TZ-5:user_data` (Single-tenant readback) | `services/api` (`TenantScope.from_principal`, `observation_read_service`) | `API and Dashboard Owner` | `assigned` | Path & context `tenant_id` must match verified `TenantScope`; SQL `SET LOCAL uad.tenant_id`; cross-tenant object returns `404 UAD_RESOURCE_NOT_FOUND` | Read-only `tenant:read`; `raw_envelopes` denied to `uad_tenant_reader`; execution params (`execute`, `run`) refused `403` | Serves `observed_at` (`known` or `unknown`/`null`) and `ingested_at` separately; orders by `ingested_at` | `user_data` (`devices`, `observations`) via `uad_tenant_reader` | `docs/architecture/contracts/e13-08-observations-resources.md` |
| `H8` | `TZ-7 -> TZ-3 -> TZ-5:catalogs` (Shared catalog reads) | `services/api/catalog` (`hardware_catalog_api`, `software_catalog_api`) | `API and Dashboard Owner` | `assigned` | **Tenant context MUST be absent (`None`)**; any `tenant_id` header/context/query param fails closed (`403 UAD_AUTH_TENANT_MISMATCH`) | Read-only `GET` with `catalog:read`; unit/serial query params rejected (`400 UAD_REQ_INVALID_FORMAT`) | Serves rights-cleared `retrieved_at` catalog provenance only; zero observation `observed_at`/`ingested_at` | `hardware_catalog`, `software_catalog` via `uad_catalog_reader` | `docs/architecture/contracts/e13-09-catalog-hardware.md` |
| `H_UNRESOLVED_QUEUE` | `TZ-5:outbox -> TZ-3:normalize` (Queue product & relay schedule) | `Unassigned Queue Relay` | `unknown_ownership` | `unresolved_route` | Must preserve `(tenant_id, device_id)` scoping without payload in queue (`e12-01` §8) | Must accept `kind = "observation"` only | Must not mutate `observed_at` or `ingested_at` | `user_data.outbox` | `docs/architecture/contracts/e12-01-architecture-pipeline.md` |
| `H_UNRESOLVED_RAW_EXPORT` | `TZ-7 -> TZ-3 -> TZ-5:raw_envelopes` (Async raw payload export) | `Unassigned Async Raw Export Service` | `unknown_ownership` | `unresolved_route` | Dual-authorized on `(tenant_id, subject_id)` with bounded export (`e13-08` §5, `e13-20` §6) | Requires explicit export authorization; synchronous read forbidden (`403`) | Must include original `observed_at` and `ingested_at` in export manifest | `user_data.raw_envelopes` via `uad_raw_envelope_reader` | `docs/architecture/contracts/e13-08-observations-resources.md` |
| `H_UNRESOLVED_DAEMON_M2` | `TZ-0 -> TZ-1` (M2+ daemon runtime & M4 mobile bridge) | `Unassigned M2+ Endpoint Daemon / M4 Enrollment Bridge` | `unknown_ownership` | `unresolved_route` | Must bind enrollment `(tenant_id, device_id)` per `e12-03` | Must enforce `passive_discovery` vs `compute_participation` separation | Must preserve source `observed_at` or explicit `null` | `user_data` via `TZ-2` intake | `docs/adrs/0003-open-decisions.md` |
<!-- END hop-contracts -->

### Explicit Unresolved Routes and Unknown Ownership (`ST01`)

Inspecting the diagram against the merged contracts (`e12-01`, `e13-08`, `e14-01`, `e13-20`, `ADR 0003`) surfaces three explicitly flagged unresolved routes with `unknown_ownership`:

1. **`H_UNRESOLVED_QUEUE` (Outbox queue product & relay scheduler):** `e12-01` §8 explicitly defers the concrete queue product and relay scheduling mechanism. Ownership between `Ingestion Service Owner` and `Release and Infra Security Owner` is not yet assigned; the contract still binds any future implementation to ID-only `kind = "observation"` messages.
2. **`H_UNRESOLVED_RAW_EXPORT` (Asynchronous raw-evidence export worker):** `e13-08` §5 forbids raw payloads on synchronous `GET /observations` reads and points to an asynchronous authorized export surface using `uad_raw_envelope_reader`, while `e14-01` §8 and `e13-20` §6 define export bounds without yet assigning the runtime service boundary or worker owner (`unknown_ownership`).
3. **`H_UNRESOLVED_DAEMON_M2` (M2+ endpoint daemon language & M4 mobile/MDM bridge):** `ADR 0003` keeps the M2+ endpoint collector daemon language (Python vs. Go spike) and M4 native mobile/MDM enrollment bridge explicitly open pending measured Alpha/M2 criteria (`unknown_ownership`, `unresolved_route`).

In addition, **compute execution dispatch (`TZ-1/TZ-3 -> TZ-EXEC`)** is intentionally **blocked (`denied_cross_zone`)** across all passive discovery paths: passive discovery never routes to `TZ-EXEC`.

## 5. Intake and Single-Tenant Views vs. Shared Catalog Reads

Intake, single-tenant API reads, and shared catalog reads obey strictly separated planes, principals, PostgreSQL roles, and tenant-context rules:

<!-- BEGIN plane-separation -->
| Surface | Plane | Path / Endpoint | Allowed Principal | Tenant Context Rule | PostgreSQL Schema & Role | Raw Payload Visibility |
| --- | --- | --- | --- | --- | --- | --- |
| `intake_batch` | `private_intake` | `POST /v1/observations:batch` | `collector_service` (`ingest:write`) | Derived solely from mTLS/Bearer enrollment credential; body mismatch rejects batch (`403`) | `user_data` (`uad_ingest_writer`: `INSERT` only) | Accepted, validated, SHA-256 sealed, stored in `user_data.raw_envelopes` |
| `single_tenant_views` | `private_user_device` | `GET /api/v1/tenants/{tenant_id}/observations`, `/devices`, `/installations`, `/receipts` | `interactive_user` (`tenant:read`) | `TenantScope.from_principal`; path & context `tenant_id` must match (`403 UAD_AUTH_TENANT_MISMATCH`); RLS `uad.tenant_id`; cross-tenant object -> `404 UAD_RESOURCE_NOT_FOUND` | `user_data` (`uad_tenant_reader`: `SELECT` `devices`/`observations`; `raw_envelopes` denied) | `redacted` (`raw_present` + count only; synchronous raw read refused `403`) |
| `shared_catalog_reads` | `shared_catalog` | `GET /api/v1/hardware/catalog/*`, `/api/v1/software/catalog/*` | `interactive_user` or `collector_service` (`catalog:read`) | **Must be `None` (absent)**; any tenant context or `tenant_id` query param rejected (`403 UAD_AUTH_TENANT_MISMATCH`) | `hardware_catalog`, `software_catalog` (`uad_catalog_reader`: `SELECT` only; zero `user_data` access) | `never_present` (unit/serial/tenant keys forbidden at schema & API gates) |
<!-- END plane-separation -->

## 6. Edge Checklist: Passive Source, Normalization, Storage, and Readback (`ST01`)

<!-- BEGIN edge-checklist -->
| Edge Stage | Controlling Component | Required Invariant | Failure / Rejection Behavior | Verification Link |
| --- | --- | --- | --- | --- |
| `passive_source` | `collectors/` (`role_collector_client`) | Read-only local/authorized API probe; `passive_discovery = active`, `compute_opt_in = off`; captures `observed_at` or `null` | Rejects workload/compute keys (`422` / `rejected`); never opens inbound listener (`max_attempts = 0`) | `docs/adrs/0002-passive-source-contract.md` |
| `normalization` | `services/ingest/normalize` (`role_normalization_matcher`) | Preserves `raw_value` + lineage alongside `normalized_value`; missing fields stay `null` (`unknown`); `observed_at` never copied from `ingested_at` | Rejects non-`observation` queue messages; marks source disagreements `conflicting` while retaining all revisions | `docs/architecture/contracts/e12-01-architecture-pipeline.md` |
| `storage` | `database/architecture/storage` (`uad_ingest_writer`, `uad_catalog_reader`) | Three separate schemas (`user_data`, `hardware_catalog`, `software_catalog`); `FORCE ROW LEVEL SECURITY` on `user_data`; no cross-schema FKs; zero unit keys in catalogs | Missing/empty `uad.tenant_id` returns `0` rows and blocks writes; catalog CHECK rejects unit/serial/tenant keys | `docs/architecture/contracts/e14-01-architecture-storage.md` |
| `readback` | `services/api` (`role_user_api`) | Private single-tenant views enforce `TenantScope` and redact raw payloads; shared catalog reads forbid any tenant context | Cross-tenant path/context or catalog tenant context -> `403 UAD_AUTH_TENANT_MISMATCH`; cross-tenant object -> `404 UAD_RESOURCE_NOT_FOUND` | `docs/architecture/contracts/e13-08-observations-resources.md` |
<!-- END edge-checklist -->

## 7. Synthetic Hop-by-Hop Walkthroughs (`T01` Testing Requirements)

### 7.1 Sample Source Record Through Every Depicted Hop (`walk_sample_source_record`)

Pinned to [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json) (`device_id`: `15941709-aeca-49bd-bad5-7bda6f21a620`, `source_id`: `b418a908-a91a-4e19-aea9-6313375a8a53`, `source_record_id`: `synthetic-boinc-cpu-observation`) under synthetic tenant `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa`:

1. **`H1` (`TZ-0 -> TZ-1` Passive Source Probe):** Consent gate verifies `passive_discovery = "active"` and `compute_opt_in = "off"`. BOINC read-only probe reads `Example CPU A` (`logical_cpus: 8`) and stamps `observed_at = "2026-01-01T00:00:00Z"`.
2. **`H2` (`TZ-1 -> TZ-2` Outbound Buffer & Submit):** Encrypted local buffer transmits observation envelope v1 (`schema_version = "1.0.0"`, `collector_version = "fixture-1"`) over outbound TLS 1.3 + mTLS to `POST /v1/observations:batch`.
3. **`H3` (`TZ-2 -> TZ-3` Intake Auth & Validate Seal):** Gateway resolves `collector_service` principal to enrollment `(tenant_id: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa, device_id: 15941709-aeca-49bd-bad5-7bda6f21a620)`, confirms zero workload keys, and seals `raw_value`.
4. **`H4` (`TZ-3 -> TZ-5:user_data` Persist Raw):** `persist_raw` stamps `ingested_at = "2026-01-01T00:00:01Z"` (`observed_at <= ingested_at`) and atomically inserts the raw envelope and `pending` outbox row into `user_data` as `uad_ingest_writer`.
5. **`H5` (`TZ-5 -> TZ-3` Normalize):** `normalize` consumes the `kind = "observation"` outbox message, writes `normalized_value` (`kind: "cpu"`, `logical_processors: 8`) alongside `raw_value` into `user_data.observations`, preserving `observed_at = "2026-01-01T00:00:00Z"`, `ingested_at = "2026-01-01T00:00:01Z"`, and explicit `quality: {"state": "partial", "reasons": ["physical_core_count_unknown"]}`.
6. **`H6` (`TZ-3 -> TZ-5` Catalog Match):** `matching` strips unit/tenant keys and queries `hardware_catalog` read-only via `uad_catalog_reader`. When unverified, `catalog_id: null` and `match_confidence: null` stay explicit in `user_data.observations` with zero catalog writes.
7. **`H7` (`TZ-7 -> TZ-3 -> TZ-5:user_data` Single-Tenant API Readback):** Interactive principal in `tenant_a` calls `GET /api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations` (`uad_tenant_reader` + `SET LOCAL uad.tenant_id`). Response returns the observation with `observed_at` and `ingested_at` preserved and `raw_evidence.disposition = "redacted"`.
8. **`H8` (`TZ-7 -> TZ-3 -> TZ-5:catalogs` Shared Catalog Readback):** Caller queries `GET /api/v1/hardware/catalog/products` with **no** tenant context (`uad_catalog_reader`), receiving tenant-free product metadata only.

### 7.2 Rejected Cross-Tenant Read Through Every Depicted Hop (`walk_rejected_cross_tenant_read`)

Synthetic principal in `tenant_b` (`bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb`) attempts to read `tenant_a`'s (`aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa`) observation `fa58fb8a-6f0c-4dfe-8d2d-ea111e7c5fae` across every read and storage hop:

1. **Path / Header Tenant Mismatch (`H7` Endpoint Auth):** `tenant_b` principal requests `GET /api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations`. `TenantScope.from_principal` binds `tenant_b`, detects mismatch against path `tenant_a`, and fails closed with `403 UAD_AUTH_TENANT_MISMATCH` (`details: {}`).
2. **Cross-Tenant Object Probe (`H7` Object Auth):** `tenant_b` principal requests `GET /api/v1/tenants/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/observations/fa58fb8a-6f0c-4dfe-8d2d-ea111e7c5fae`. Object tenant (`tenant_a`) != scope (`tenant_b`), so API returns `404 UAD_RESOURCE_NOT_FOUND` (identical to non-existent ID — zero existence leakage).
3. **Database RLS Boundary (`H7` Storage):** Even if a query reaches PostgreSQL under `uad_tenant_reader` with `SET LOCAL uad.tenant_id = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'` (or unset `''`), `FORCE ROW LEVEL SECURITY` evaluates `tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid` and returns **`0` rows**.
4. **Raw Envelope Isolation (`H_UNRESOLVED_RAW_EXPORT` / `H7`):** `uad_tenant_reader` is denied `SELECT` on `user_data.raw_envelopes`, and synchronous API requests carrying `include_raw` fail closed (`403 UAD_AUTH_FORBIDDEN`).
5. **Catalog Plane Tenant Leak (`H8` Shared Catalog Read):** Any request to `/api/v1/hardware/catalog/*` or `/api/v1/software/catalog/*` carrying a `tenant_id` header, context, or query parameter fails closed (`403 UAD_AUTH_TENANT_MISMATCH`), ensuring shared catalog reads never carry or filter by tenant state.

## 8. Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp02_draw_trust_boundaries_phased_dat.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
