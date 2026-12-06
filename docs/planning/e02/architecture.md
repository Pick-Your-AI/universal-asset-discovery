# Overall Architecture Planning Specification (`UAD-E02-WP01-T01`)

- **Issue**: `#233` (`UAD-E02-WP01-T01`), Parent `#76` (`UAD-E02-WP01`)
- **Role**: `DATA_ARCHITECT`
- **Canonical Contract Directory**: [`docs/data-model/overall-architecture/`](../../data-model/overall-architecture/README.md)
- **Machine-Readable Contract**: [`docs/data-model/overall-architecture/contract.v1.json`](../../data-model/overall-architecture/contract.v1.json)

## Scope and Deliverables

This specification links the planning deliverable to the versioned architecture contract in `docs/data-model/overall-architecture/`:

1. **Context & Container Diagrams**: Published in [`README.md`](../../data-model/overall-architecture/README.md) and [`trust-boundaries.md`](../../data-model/overall-architecture/trust-boundaries.md).
2. **Trust Boundaries & Control-Plane Separation**: Defines `tb.collector`, `tb.queue_ingest`, `tb.resolution`, `tb.storage`, and `tb.serving` across `plane.passive_discovery` and `plane.volunteer_workload`.
3. **Failure Ownership**: Explicitly assigns deterministic handling for `agent`, `service`, and `catalog` failure modes.
4. **Threat-Model Verification Cases**:
   - `TM-OFFLINE-HOST-01`: Offline host buffering, bounded retention, separate `observed_at`/`ingested_at`, and idempotent reconnect replay.
   - `TM-UNTRUSTED-SOURCE-01`: Untrusted/malformed source rejection, quarantine without catalog mutation, and redacted audit logging.
   - `TM-NO-IMPLICIT-CMD-01`: Passive discovery rejects any piggybacked remote command or compute attach directive; zero implicit remote command channels.

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Publish context/container diagrams and failure ownership for agent, service and catalog | `docs/data-model/overall-architecture/README.md`, `trust-boundaries.md`, `contract.v1.json` | Verified structurally by `docs/data-model/overall-architecture/test_overall_architecture.py` |
| Threat-model an offline host and an untrusted source; no implicit remote command channel | `docs/data-model/overall-architecture/threat-model.md`, `contract.v1.json#threat_model_cases` | Verified offline via `pytest -q docs/data-model/overall-architecture/` |
| Preserve three independent collections and passive-only discovery boundary | `contract.v1.json#control_planes`, `contract.v1.json#collections` | Verified against `ADR 0001`, `ADR 0002`, and `schemas/observations/v1.json` |
