# Security Threat Model

Status: Active architectural baseline (`UAD-E16-WP01-T01` / `#1155`, `#1183`, `#1184`)

## 1. Scope and architectural invariants

This threat model covers the six end-to-end platform flows—**enrollment**, **collection**, **ingestion**, **storage**, **administration**, and **release**—for the Universal Asset & Computational Discovery Platform. It enforces the project invariants defined in [Three independent collections](../architecture/three-collections.md), [Security architecture](../architecture/security.md), [User data](../data-model/user-data.md), [ADR 0001](../adrs/0001-separate-collections.md), and [ADR 0002](../adrs/0002-passive-source-contract.md):

1. **Three independent PostgreSQL schemas**: `user_data`, `hardware_catalog`, and `software_catalog`. Individual device UUIDs, tenant identifiers, physical serial numbers (when lawfully permitted), and raw observations remain strictly inside `user_data` (and encrypted user-data raw object storage).
2. **Passive-only discovery boundary**: Discovery collectors perform read-only probes against local or authorized management APIs. They must never start workloads, attach projects, fetch work units, run new benchmarks, or mutate compute resource ceilings. Volunteer workload participation requires a separate explicit opt-in, separate credentials, and a separate execution boundary.
3. **Lineage without raw exposure at crossings**: Trust-boundary crossings carry scoped identifiers (`tenant_id`, platform-generated `device_id` UUID, `source_id`, `source_record_id`, `observation_id`), dual timestamps (`observed_at`, `ingested_at`), and version tags (`collector_version`, `schema_version`) without copying raw hardware serials, user PII, or credentials into catalog schemas, logs, or unauthenticated channels.
4. **Explicit unknown and fail-closed states**: Unsupported platforms and unavailable permissions are never marked safe by default; every high-severity residual risk carries an explicit owner and decision gate.

## 2. Trust boundaries and data-flow model

```mermaid
flowchart LR
  subgraph TB0["TB-0: Endpoint Host / Local Passive Sources"]
    BOINC["BOINC Client (GUI RPC Read-Only)"]
    FAH["Folding@home Bastet (Local API Read-Only)"]
    EXEC["Compute Execution Boundary (Separate Opt-In Gate)"]
  end

  subgraph TB1["TB-1: Collector Runtime & Local Buffer"]
    COL["Passive Collector Adapter"]
    BUF["Bounded Encrypted Local Buffer"]
  end

  subgraph TB2["TB-2: Enrollment & Ingestion Gateway"]
    ENR["Enrollment & Token Service"]
    ING["Ingestion API (mTLS + Schema Gate)"]
  end

  subgraph TB3["TB-3: Storage & Three-Collection Boundary"]
    UD[("PostgreSQL: user_data + Raw Store")]
    NORM["Normalization & Catalog Matcher"]
    HWC[("PostgreSQL: hardware_catalog")]
    SWC[("PostgreSQL: software_catalog")]
  end

  subgraph TB4["TB-4: Administration, Consent & Lifecycle"]
    ADM["Tenant Admin / User API (RLS + Audit)"]
    DEL["Export / Deletion / Restore Reconciliation"]
  end

  subgraph TB5["TB-5: Release & Supply Chain"]
    REL["Signed Build / SBOM / License Gate"]
  end

  BOINC -- "read_only_probe (no work start)" --> COL
  FAH -- "read_only_probe (no work start)" --> COL
  COL -. "BLOCKED without explicit opt-in" .-> EXEC
  COL --> BUF
  BUF -- "mTLS + scoped device token + envelope v1" --> ING
  ENR -- "issues revocable device_id + token" --> COL
  ING -- "tenant-scoped write" --> UD
  UD -- "read under tenant job scope" --> NORM
  HWC -- "read product specs" --> NORM
  SWC -- "read release/SPDX specs" --> NORM
  NORM -- "normalized projection + catalog_id" --> UD
  ADM -- "subject/tenant authorized" --> UD
  DEL -- "lifecycle & backup reconciliation" --> UD
  REL -- "signed collector/service artifacts" --> ENR
  REL -- "signed collector/service artifacts" --> ING
```

## 3. End-to-end flows: trust boundaries, owners, threats, mitigations, and residual risk

| Flow ID | Flow | Trust Boundary | Owner | Identifiers & Source Evidence at Crossing (No Raw PII/Serials Copied) | Primary Threats | Mitigations | Residual Risk & Decision | High-Severity Decision Gate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `flow_enrollment` | Enrollment | `TB-1` -> `TB-2` (Collector to Enrollment Service) | Platform Security Owner | `tenant_id`, platform-generated `device_id` UUID, `enrollment_id`, `collector_version`, `enrolled_at` timestamp, `policy_version` | Unauthorized host enrollment; token replay across devices; silent promotion from passive discovery to compute participation | Short-lived bootstrap token; device key pair bound to single `(tenant_id, device_id)`; passive-only scope by default; explicit consent record required for any future compute scope | **Medium** — Mitigated; residual risk of stolen local device key on compromised endpoint (`accept_with_rotation_control`) | N/A (Medium) |
| `flow_collection` | Collection | `TB-0` -> `TB-1` (Local Source API to Passive Collector) | Collector Runtime Owner | `source_id` UUID, `source_record_id`, `device_id` UUID, `observed_at` UTC timestamp, `collector_version`, capability state (`observed`/`partial`/`unknown`/`conflicting`) | Passive probe triggers compute/benchmarks or mutates local config; elevated privilege creep; unredacted local buffer leakage | Read-only command allowlist; fake-client rejection tests for write/start RPCs; all optional capabilities off by default; bounded encrypted buffer with TTL | **High** — Host OS permission models vary across desktop/mobile platforms (`mitigate_with_gate`) | `gate_e16_platform_capability_evidence`: Security & Collector Owners must approve per-OS privilege matrix before enabling any new host probe |
| `flow_ingestion` | Ingestion | `TB-1` -> `TB-2` -> `TB-3` (Collector to Ingestion API to `user_data`) | Ingestion Service Owner | `tenant_id` (from auth context), `device_id` UUID, `source_id`, `source_record_id`, `observation_id` UUID, `observed_at`, `ingested_at`, `schema_version`, `collector_version` | Spoofed `tenant_id` or `device_id`; schema smuggling; replay flooding / duplicate observation corruption; log leakage of raw payloads | mTLS + revocable device credential bound to enrolled `(tenant_id, device_id)`; strict JSON Schema validation (`additionalProperties: false` on `v1.json`); idempotency on `(source_id, source_record_id)`; structured audit logs redact payloads | **High** — Credential compromise before revocation window (`mitigate_with_gate`) | `gate_e16_token_revocation_sla`: Security & Ingestion Owners must validate revocable token TTL and immediate revocation drill before Beta |
| `flow_storage` | Storage & Catalog Matching | `TB-3` (`user_data` <-> Matcher <-> `hardware_catalog` / `software_catalog`) | Data Platform & Catalog Owners | `user_data` carries `tenant_id`, `device_id`, `observation_id`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `catalog_id`, `match_confidence`; catalogs carry only `catalog_id` and source/product provenance | Cross-tenant read/write leakage; accidental leakage of `device_id` or physical unit serials into universal catalogs; destructive overwrite of raw evidence | Separate PostgreSQL roles per schema; Row-Level Security (RLS) by `tenant_id` on `user_data`; catalog admission filter rejects `device_id`, `tenant_id`, `serial_number`, `raw_value`; immutable raw lineage + separate versioned conflict resolution | **High** — Misconfigured DB role grants or ad-hoc promotion script bypassing admission gate (`mitigate_with_gate`) | `gate_e16_schema_role_verification`: Data Platform & Security Owners must pass automated role-matrix and catalog-admission checks on every migration |
| `flow_administration` | Administration & Lifecycle | `TB-4` -> `TB-3` (User/Tenant Admin API & Deletion/Backup Reconciliation) | Privacy & API Owners | `tenant_id`, `subject_id`, `device_id` UUID, `audit_event_id`, `consent_version`, `effective_at` timestamp, `retention_expires_at` (no private payload in audit logs) | Unauthorized cross-tenant export or deletion; orphaned deleted records reappearing on backup restore; silent consent bypass | Dual authorization check on `(tenant_id, subject_id)`; cryptographically/tombstone-tracked deletion queue; mandatory restore-time deletion reconciliation before dataset exposure; payload-free audit trail | **High** — Restore-time resurrection of deleted/expired user records (`mitigate_with_gate`) | `gate_m6_restore_deletion_drill`: Privacy & Operations Owners must pass backup-restore deletion reconciliation drill before M6 production gate |
| `flow_release` | Release & Supply Chain | `TB-5` -> `TB-1` / `TB-2` (Build, Signing, SBOM & License Gate) | Release & License Compliance Owners | `release_id`, `artifact_digest`, `collector_version`, `schema_version`, `sbom_id`, `spdx_license_id`, `signed_at` timestamp | Tampered collector binary; transitive dependency vulnerability; incompatible license mixing (e.g., `GPL-2.0-only` combined with `GPL-3.0-only`) | Reproducible signed builds; pinned upstream refs; release SBOM + automated license gate blocking unknown/contradictory notices or GPLv3/GPL-2.0-only conflicts | **High** — Unaudited transitive build dependency or contradictory upstream file headers (`mitigate_with_gate`) | `gate_release_sbom_and_license`: Release & License Compliance Owners must pass SBOM, signature, and license-gate checks on every release candidate |

## 4. Separate passive discovery vs. consented workload flows (`UAD-E16-WP01-T01-ST01`)

Per [ADR 0002](../adrs/0002-passive-source-contract.md), BOINC and Folding@home each separate passive discovery from consented workload execution. **Zero workloads, project attachments, work-unit fetches, or benchmarks start during discovery.**

```mermaid
flowchart TB
  subgraph BOINC_FLOW["BOINC Source Flows"]
    B1["1. Read-Only Probe (BOINC GUI RPC: get_host_info / get_state read-only)"]
    B2["2. Normalized Match (user_data envelope v1 + optional hardware_catalog CPU/GPU lookup)"]
    B3["3. Execution Boundary (BLOCKED during discovery; requires separate opt-in + workload credential + resource ceiling)"]
    B1 -- "device_id, source_id, observed_at, raw_value" --> B2
    B2 -. "Denied by passive adapter" .-> B3
  end

  subgraph FAH_FLOW["Folding@home Source Flows"]
    F1["1. Read-Only Probe (Bastet read-only local API: info/status snapshot)"]
    F2["2. Normalized Match (user_data envelope v1 + optional hardware_catalog CPU/GPU lookup)"]
    F3["3. Execution Boundary (BLOCKED during discovery; requires separate opt-in + workload credential + resource ceiling)"]
    F1 -- "device_id, source_id, observed_at, raw_value" --> F2
    F2 -. "Denied by passive adapter" .-> F3
  end
```

### Synthetic two-source transition walkthrough

Using the synthetic records aligned with [dual-source.json](../../tests/fixtures/observations/dual-source.json) (both referencing synthetic `device_id` `15941709-aeca-49bd-bad5-7bda6f21a620`, `observed_at` `2026-01-01T00:00:00Z`, `schema_version` `1.0.0`):

1. **BOINC record (`source_record_id`: `synthetic-boinc-cpu-observation`, `source_id`: `b418a908-a91a-4e19-aea9-6313375a8a53`)**:
   - **Stage 1 — `read_only_probe`**: Passive BOINC adapter executes read-only host inspection; captures `raw_value: {"label": "Example CPU A", "logical_cpus": 8}` with `observed_at: 2026-01-01T00:00:00Z`. No `project_attach`, `run_benchmarks`, or `set_run_mode` RPC is invoked.
   - **Stage 2 — `normalized_match`**: Ingestion validates envelope v1 (`ingested_at: 2026-01-01T00:00:01Z`), writes immutable observation to `user_data`, normalizes `{"kind": "cpu", "product_display": "Example CPU A", "logical_processors": 8}`, and leaves `catalog_id: null`, `match_confidence: null`, `quality: {"state": "partial", "reasons": ["physical_core_count_unknown"]}`.
   - **Stage 3 — `execution_boundary`**: Passive collector token lacks `compute:execute` scope; no consent record exists. Any workload start attempt fails closed (`execution_blocked_passive_only`).
2. **Folding@home record (`source_record_id`: `synthetic-fah-cpu-observation`, `source_id`: `cd62f310-20d0-4ade-8835-5ad9a3d13a7e`)**:
   - **Stage 1 — `read_only_probe`**: Passive Folding@home adapter reads local Bastet status snapshot; captures `raw_value: {"label": "Example CPU A", "threads": 8}` with `observed_at: 2026-01-01T00:00:00Z`. No work unit fetch, folding slot start, or power/CPU ceiling mutation occurs.
   - **Stage 2 — `normalized_match`**: Ingestion stores a **separate** source observation in `user_data` (`ingested_at: 2026-01-01T00:00:02Z`), preserving both raw records independently alongside normalized `logical_processors: 8` and `quality.state: "partial"`.
   - **Stage 3 — `execution_boundary`**: Blocked identically (`execution_blocked_passive_only`); neither source triggers compute participation.

### Separate consented workload flows

Passive discovery never shares an entry point, credential, or default-on path with volunteer compute participation. If consented workload participation is enabled later, each source uses a separate control-plane boundary gated on recorded informed consent (`ACTIVE`), a separate `compute:execute` credential, a configurable resource ceiling, pause and immediate revocation controls, and fail-closed policy evaluation:

```mermaid
flowchart TB
  subgraph BOINC_CONSENTED_WORKLOAD["BOINC Consented Workload Flow (Separate Entry Point)"]
    BC1["Separate Opt-In Gate (consent_state=active, compute:execute credential)"]
    BC2["Policy & Resource Ceiling Check (fail closed if policy unreadable/revoked/expired)"]
    BC3["Consented BOINC Workload Path (pause & immediate revocation supported)"]
    BC1 --> BC2 --> BC3
  end

  subgraph FAH_CONSENTED_WORKLOAD["Folding@home Consented Workload Flow (Separate Entry Point)"]
    FC1["Separate Opt-In Gate (consent_state=active, compute:execute credential)"]
    FC2["Policy & Resource Ceiling Check (fail closed if policy unreadable/revoked/expired)"]
    FC3["Consented Bastet Workload Path (pause & immediate revocation supported)"]
    FC1 --> FC2 --> FC3
  end
```

### Transition reconciliation and negative controls

Every transition of the two synthetic source records in [dual-source.json](../../tests/fixtures/observations/dual-source.json) reconciles as follows across `user_data`, `hardware_catalog`, and `software_catalog`:

| Source Kind | `source_record_id` | Stage | Trust Boundary Crossing | Schema Writes | Catalog Reads | Lineage & Unverified Fields | Workload Started? |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `boinc` | `synthetic-boinc-cpu-observation` | `read_only_probe` | `TB-0 -> TB-1` | None | None | Raw host CPU payload captured in memory; no mutating GUI RPC sent | **No** (`false`) |
| `boinc` | `synthetic-boinc-cpu-observation` | `normalized_match` | `TB-1 -> TB-2 -> TB-3` | `user_data` | `hardware_catalog` (read-only lookup) | Source lineage preserved (`source_id`, `source_record_id`, `observed_at`, `ingested_at`); `catalog_id: null`, `match_confidence: null`, `quality.state: partial` | **No** (`false`) |
| `boinc` | `synthetic-boinc-cpu-observation` | `execution_boundary` | `TB-0 execution_boundary` | None | None | Separate opt-in absent (`off`), compute credential absent; fails closed (`blocked_fail_closed`) | **No** (`false`) |
| `foldingathome` | `synthetic-fah-cpu-observation` | `read_only_probe` | `TB-0 -> TB-1` | None | None | Bastet snapshot read only; no command frame or legacy v7 port 36330 fallback | **No** (`false`) |
| `foldingathome` | `synthetic-fah-cpu-observation` | `normalized_match` | `TB-1 -> TB-2 -> TB-3` | `user_data` | `hardware_catalog` (read-only lookup) | Separate observation written to `user_data`; raw lineage preserved; `catalog_id: null`, `match_confidence: null`, `quality.state: partial` | **No** (`false`) |
| `foldingathome` | `synthetic-fah-cpu-observation` | `execution_boundary` | `TB-0 execution_boundary` | None | None | Separate opt-in absent (`off`), compute credential absent; fails closed (`blocked_fail_closed`) | **No** (`false`) |

Negative controls verified against the passive discovery and execution boundaries (`passive_collector_negative_controls` in [threat-model.json](../../tests/fixtures/security/threat-model.json)):

- **BOINC mutating RPCs & non-loopback endpoints**: `project_attach`, `run_benchmarks`, `set_run_mode`, and non-loopback hosts are rejected pre-wire (`forbidden_runtime_action` / `unsupported_transport`).
- **Folding@home Bastet command frames & legacy fallback**: Client-to-backend command frames (`cmd: "state"` with `fold`, `cmd: "config"`) and legacy v7 TCP port `36330` fallback are denied fail-closed (`DENY_BY_DEFAULT` / `unavailable`).
- **Execution boundary consent & policy failures**: Missing (`off`), `pending`, `revoked`, or `expired` opt-in, missing `compute:execute` credential, or unreadable policy all fail closed (`blocked_fail_closed`) with zero workloads started.
- **Catalog boundary isolation**: Attempting to promote unit-specific identifiers (`device_id`, `source_record_id`, `serial_number`, or raw payload values) into `hardware_catalog` or `software_catalog` is rejected fail-closed (`forbidden_unit_identifier_in_catalog`).

## 5. Scenario reviews against the data-flow model

1. **Fictional collector reconnect (`scenario_collector_reconnect`)**:
   - An enrolled collector goes offline for 6 hours, buffers two synthetic observations locally, reconnects with a valid non-revoked scoped device token, and replays the buffer.
   - Ingestion checks token status and `(tenant_id, device_id)` binding, preserves the original `observed_at` while stamping new `ingested_at`, and deduplicates any previously persisted `(source_id, source_record_id)` via idempotency keys without dropping original records or triggering compute.
2. **Tenant mismatch (`scenario_tenant_mismatch`)**:
   - A collector presenting credentials for `tenant-alpha` attempts to submit an observation claiming `device_id` owned by `tenant-beta` (or an overridden `tenant_id` header).
   - `TB-2` Ingestion rejects the request fail-closed (`403 tenant_device_mismatch`) before schema persistence; zero rows enter `user_data`, `hardware_catalog`, or `software_catalog`; a payload-free security audit event records the mismatch.
3. **Dormant integration path (`scenario_dormant_integration_path`)**:
   - Phase 2 integrations (e.g., Fleet/osquery) or optional compute execution handlers remain unconfigured/dormant during Phase 1.
   - Feature flags and runtime bindings are off by default, no listener ports or outbound poll loops are started, and direct invocation returns `503 / capability_disabled_fail_closed` without touching `user_data` or upstream endpoints.

## 6. Residual-risk ownership & unknown platform capabilities (`UAD-E16-WP01-T01-ST02`)

Every high-severity residual risk has a named owner and an explicit release decision gate (Section 3). Where platform capabilities are unsupported or permissions are unavailable, **neither is marked safe by default**:

| Case ID | Condition | Classification | Marked Safe by Default? | Fail-Closed Behavior | Owner & Follow-Up Gate |
| --- | --- | --- | --- | --- | --- |
| `unsupported_platform_ios_unmanaged` | Unmanaged iOS/iPadOS endpoint without Apple MDM enrollment | `unsupported` | **No** (`false`) | Collector refuses unrestricted hardware/software inventory; emits explicit `unsupported` capability status rather than guessing fields or bypassing OS sandboxing | Platform Support & Security Owners (`gate_m4_mdm_evidence`: require MDM enrollment proof before enabling iOS capability) |
| `unavailable_permission_smbios_denied` | Desktop endpoint running under non-privileged user account where OS denies SMBIOS/serial read | `limited_by_os_permissions` (`permission_denied`) | **No** (`false`) | Adapter records `permission_denied` (distinct from `capability_unavailable` and empty result), leaves hardware revision/serial `unknown`, and does not attempt privilege escalation | Collector Runtime & Security Owners (`gate_e16_platform_capability_evidence`: document non-privileged fallback and explicit admin opt-in path) |
