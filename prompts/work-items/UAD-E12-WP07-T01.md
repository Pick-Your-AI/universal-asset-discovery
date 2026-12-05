# UAD-E12-WP07-T01 — Bind idempotency key to authenticated namespace and payload digest

## Description
Bind idempotency key to authenticated namespace and payload digest. Deliver the checked contract at docs/architecture/contracts/e12-07-dedup-idempotency.md and scope implementation or research evidence to services/ingest/dedup/idempotency/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/859)

## Parent
[UAD-E12-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/839)

## Objective and scope
Bind idempotency key to authenticated namespace and payload digest. Deliver the checked contract at docs/architecture/contracts/e12-07-dedup-idempotency.md and scope implementation or research evidence to services/ingest/dedup/idempotency/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Bind idempotency key to authenticated namespace and payload digest. Deliver the checked contract at docs/architecture/contracts/e12-07-dedup-idempotency.md and scope implementation or research evidence to services/ingest/dedup/idempotency/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E12-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/854)
- [UAD-E02-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253)

## Task breakdown
- [UAD-E12-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/883)
- [UAD-E12-WP07-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/884)

## Acceptance criteria
- [ ] Identical retry returns same receipt; same key with different bytes conflicts; one durable record under concurrent retry

## Testing requirements
- Crash replay, two tenants sharing a key and concurrent identical batch

## Deliverables
- `services/ingest/dedup/idempotency/`
- `docs/architecture/contracts/e12-07-dedup-idempotency.md`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/859 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
