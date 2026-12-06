# Overall Architecture Contract (`uad.overall-architecture.v1`)

This directory defines the canonical end-to-end architecture contract for the Universal Asset & Computational Discovery Platform across collector, queue, authorized ingest, resolution, three-collection PostgreSQL storage, and authorized serving boundaries.

## Artifacts

- [Trust Boundaries](trust-boundaries.md) — Boundary definitions, allowed data flows, passive vs. workload control-plane separation, and failure ownership.
- [Threat Model](threat-model.md) — Threat analysis for offline hosts, untrusted sources, and prevention of implicit remote command channels.
- [Machine-Readable Contract (`contract.v1.json`)](contract.v1.json) — Versioned JSON contract (`1.0.0`) encoding control planes, trust boundaries, failure ownership, and threat-model verification cases.

## System Context Diagram

```mermaid
flowchart LR
    Endpoint["Enrolled Endpoint (Untrusted Zone)"] -->|"Passive Observations (TLS + Scoped Token)"| Ingest["Authorized Ingest Gateway"]
    Endpoint -.->|"Separate Opt-In Workload Plane Only"| Workload["Volunteer Workload Controller"]
    Ingest -->|"Validated Envelopes"| Queue["Durable Ingest Queue"]
    Queue -->|"Async Consumption"| Resolver["Normalization & Catalog Resolution"]
    Resolver -->|"Private Unit & Observation Writes"| UserData[("PostgreSQL: user_data")]
    Resolver -->|"Read-Only Product Lookup"| HwCat[("PostgreSQL: hardware_catalog")]
    Resolver -->|"Read-Only Release Lookup"| SwCat[("PostgreSQL: software_catalog")]
    UserData -->|"Tenant-Scoped Reads"| Serving["Authorized Serving API"]
    HwCat -->|"Catalog Metadata"| Serving
    SwCat -->|"Catalog Metadata"| Serving
    Serving -->|"Provenance-Attributed Views"| Operator["Authorized User / Tenant Admin"]
```

## Core Architectural Invariants

1. **Three Independent Collections (`ADR 0001`)**: `user_data`, `hardware_catalog`, and `software_catalog` reside in isolated PostgreSQL schemas with separate database roles. Unit-specific records (`device_id`, `tenant_id`, `serial_number`, raw payloads) never enter universal catalogs.
2. **Passive-Only Discovery Boundary (`ADR 0002`)**: Passive collectors operate strictly read-only with bounded local buffering and zero implicit remote command channels. Volunteer compute participation requires a separate entry point, separate credentials, explicit recorded consent, and fail-closed resource ceilings.
3. **Lineage and Explicit Uncertainty**: Every observation conforms to [`schemas/observations/v1.json`](../../../schemas/observations/v1.json), preserving `raw_value`, `normalized_value`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and explicit `quality` states (`observed`, `partial`, `unknown`, `conflicting`) with `catalog_id: null` when unresolved.
