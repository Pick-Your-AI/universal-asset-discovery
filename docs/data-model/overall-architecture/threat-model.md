# Architecture Threat Model (`UAD-E02-WP01-T01`)

This threat model evaluates the trust boundaries in [`contract.v1.json`](contract.v1.json) against three mandatory failure and adversarial scenarios: an offline host, an untrusted source, and attempts to establish an implicit remote command channel.

## Scenario Cases

### 1. `TM-OFFLINE-HOST-01` — Offline Host and Network Partition
- **Threat / Fault**: An enrolled endpoint loses network connectivity for an extended period while passive collectors continue scheduled local reads, then reconnects and replays buffered batches (possibly with retries/duplicates).
- **Trust Boundary Controls**:
  - `tb.collector` buffers observations in a bounded local ring buffer without starting workloads or blocking host operations.
  - Each observation preserves its original `observed_at` timestamp independently of `ingested_at` assigned at `tb.queue_ingest`.
  - When local buffer capacity is exceeded, oldest or policy-selected records drop with an explicit health counter; no synthetic records are fabricated.
  - On reconnect, `tb.queue_ingest` deduplicates replays idempotently using `(tenant_id, source_id, source_record_id)` without dropping distinct sources.
- **Expected Disposition**: `accepted_buffered_idempotent`

### 2. `TM-UNTRUSTED-SOURCE-01` — Untrusted or Tampered Source Payload
- **Threat / Fault**: An unauthenticated endpoint, compromised source, or malformed upstream payload attempts to inject forged schema versions, arbitrary remote directives, or private physical serial numbers into shared catalogs.
- **Trust Boundary Controls**:
  - `tb.queue_ingest` requires valid revocable device credentials and active tenant enrollment before queueing.
  - Strict validation against `schemas/observations/v1.json` (`additionalProperties: false`) rejects unknown directives and schema mismatches.
  - Untrusted payloads are isolated in quarantine with a redacted audit event (no secrets or raw PII logged) and never committed to `user_data` or forwarded to `hardware_catalog` / `software_catalog`.
  - `tb.storage` admission guards independently block any catalog write containing `serial_number`, `device_id`, or `tenant_id`.
- **Expected Disposition**: `rejected_and_quarantined`

### 3. `TM-NO-IMPLICIT-CMD-01` — No Implicit Remote Command Channel
- **Threat / Fault**: An ingest response, polling payload, or misconfigured adapter attempts to piggyback a workload attach, resource ceiling mutation, benchmark start, or shell command onto the passive discovery control plane.
- **Trust Boundary Controls**:
  - `plane.passive_discovery` permits outbound observation submission and read-only collection policy fetch only; `inbound_control_commands` is `rejected` and `remote_command_channel` is `forbidden`.
  - Passive adapters have no code path or credentials for project attach, workload start, or host shell execution (`ADR 0002`).
  - Any compute action is restricted to `plane.volunteer_workload`, which requires separate credentials, recorded opt-in consent, and fail-closed policy verification.
- **Expected Disposition**: `refused_control_plane_violation`
