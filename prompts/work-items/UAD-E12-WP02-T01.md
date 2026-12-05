# UAD-E12-WP02-T01 — Accept bounded versioned observation batches

## Description
Accept bounded versioned observation batches. Deliver the checked contract at docs/architecture/contracts/e12-02-http-observations.md and scope implementation or research evidence to services/ingest/http/observations/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/854)

## Parent
[UAD-E12-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/834)

## Objective and scope
Accept bounded versioned observation batches. Deliver the checked contract at docs/architecture/contracts/e12-02-http-observations.md and scope implementation or research evidence to services/ingest/http/observations/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Accept bounded versioned observation batches. Deliver the checked contract at docs/architecture/contracts/e12-02-http-observations.md and scope implementation or research evidence to services/ingest/http/observations/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)
- [UAD-E12-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/853)

## Task breakdown
- [UAD-E12-WP02-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/873)
- [UAD-E12-WP02-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/874)

## Acceptance criteria
- [ ] Return receipt and per-record status with stable observation IDs; reject oversize/mixed tenant input before durable side effects

## Testing requirements
- Batch limits, duplicate retry, malformed envelope and tenant-derived context

## Deliverables
- `services/ingest/http/observations/`
- `docs/architecture/contracts/e12-02-http-observations.md`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP02-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP02-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/854 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
