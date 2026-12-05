# UAD-E12-WP01-T01 — Specify receive, validate, persist raw, queue, normalize and project boundaries

## Description
Specify receive, validate, persist raw, queue, normalize and project boundaries. Deliver the checked contract at docs/architecture/contracts/e12-01-architecture-pipeline.md and scope implementation or research evidence to services/ingest/architecture/pipeline/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/853)

## Parent
[UAD-E12-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/833)

## Objective and scope
Specify receive, validate, persist raw, queue, normalize and project boundaries. Deliver the checked contract at docs/architecture/contracts/e12-01-architecture-pipeline.md and scope implementation or research evidence to services/ingest/architecture/pipeline/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify receive, validate, persist raw, queue, normalize and project boundaries. Deliver the checked contract at docs/architecture/contracts/e12-01-architecture-pipeline.md and scope implementation or research evidence to services/ingest/architecture/pipeline/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E12-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/871)
- [UAD-E12-WP01-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/872)

## Acceptance criteria
- [ ] Versioned diagram and failure table preserve tenant, device UUID and source-specific namespace; passive collectors cannot start workloads

## Testing requirements
- Tabletop synthetic crash before/after raw persist and queue publish

## Deliverables
- `services/ingest/architecture/pipeline/`
- `docs/architecture/contracts/e12-01-architecture-pipeline.md`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/853 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
