# Trust Boundaries and Control Plane Separation

## Container Architecture Diagram

```mermaid
flowchart TD
    subgraph Z1["Zone 1: Untrusted Endpoint"]
        PassiveAgent["Passive Collector Adapters (BOINC / F@H / osquery / Native)"]
        LocalBuf["Bounded Local Ring Buffer"]
        PassiveAgent --> LocalBuf
    end

    subgraph Z2["Zone 2: DMZ / Authorized Ingest"]
        Gateway["Ingest Gateway (mTLS / Scoped Device Token)"]
        Quarantine["Untrusted / Malformed Quarantine"]
        Queue["Durable Message Queue"]
        Gateway -->|"Valid Envelope & Active Enrollment"| Queue
        Gateway -->|"Invalid Signature / Schema / Untrusted Source"| Quarantine
    end

    subgraph Z3["Zone 3: Internal Resolution"]
        Normalizer["Versioned Normalizer"]
        Matcher["Catalog Matcher (Read-Only Catalog Access)"]
        Queue --> Normalizer --> Matcher
    end

    subgraph Z4["Zone 4: Restricted Data Tier (PostgreSQL)"]
        UD[("user_data Schema (Tenant RLS)")]
        HC[("hardware_catalog Schema (Curated Products)")]
        SC[("software_catalog Schema (Curated Releases)")]
        Matcher -->|"Write Observations & Lineage"| UD
        Matcher -.->|"Read Product Candidates"| HC
        Matcher -.->|"Read Release Candidates"| SC
    end

    subgraph Z5["Zone 5: Serving & Separate Workload Plane"]
        API["Authorized Serving API"]
        WorkloadCtrl["Separate Opt-In Workload Control Plane"]
        UD --> API
        HC --> API
        SC --> API
    end

    LocalBuf -->|"Outbound-Only HTTPS Push (No Inbound Command Channel)"| Gateway
```

## Trust Boundaries

| Boundary ID | Name | Verification at Crossing | Failure Owner |
| --- | --- | --- | --- |
| `tb.collector` | Endpoint Collector Boundary | Read-only local API calls; bounded disk/memory buffer; unavailable fields emitted as `quality.state = "unknown"` | Agent |
| `tb.queue_ingest` | Queue & Authorized Ingest | Validate revocable device credential, tenant enrollment state, and `uad.observation.v1` contract; deduplicate via `(tenant_id, source_id, source_record_id)`; quarantine invalid payloads | Service |
| `tb.resolution` | Normalization & Catalog Resolution | Preserve `raw_value` unchanged; versioned normalization; ambiguous matches remain `catalog_id = null`; never pass `serial_number`, `device_id`, or `tenant_id` to catalog writers | Service |
| `tb.storage` | Three-Collection PostgreSQL Storage | Separate DB roles per schema; row-level tenant isolation in `user_data`; catalog admission guards reject unit/tenant fields; retention & restore-time deletion | Catalog & Data Tier |
| `tb.serving` | Authorized Read API & Serving | Enforce subject and tenant authorization; expose source attribution (`source_id`, `observed_at`, `ingested_at`, `match_confidence`); prevent cross-tenant leakage | Service |

## Control-Plane Separation (`ADR 0002`)

- **Passive Discovery Plane (`plane.passive_discovery`)**: Outbound-only reporting from collector to ingest gateway. No remote shell, no project attach, no benchmark execution, and no workload start directives may be accepted on discovery channels.
- **Volunteer Workload Plane (`plane.volunteer_workload`)**: Completely separate entry point and credential scope. Requires explicit recorded opt-in, configured resource ceilings, immediate pause/revocation controls, and fail-closed behavior whenever policy cannot be verified.

## Failure Ownership Matrix

| Domain | Owned Failure Modes | Required Deterministic Behavior |
| --- | --- | --- |
| **Agent** | Offline host connectivity loss, local buffer pressure, local API permission denial, collector crash/rollback | Buffer bounded records locally with original `observed_at`; mark unreadable attributes `unknown` without guessing; retry with exponential backoff; never initiate compute workloads. |
| **Service** | Untrusted/tampered source payload, revoked device credential, schema mismatch, duplicate queue delivery, ambiguous catalog match | Reject/quarantine untrusted payloads before `user_data` persistence; enforce idempotency on `(tenant_id, source_id, source_record_id)`; retain conflicting source records separately; leave unresolved `catalog_id = null`. |
| **Catalog** | Private field leakage (`serial_number`, `device_id`, `tenant_id`), unapproved source bytes/license gap, taxonomy/publisher merge conflict, unresolved revision | Reject admission of unit or tenant identifiers; keep unverified specs/revisions explicit; preserve stable IDs and merge lineage across revisions. |
