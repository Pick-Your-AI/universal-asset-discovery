# UAD-E12-WP05-T01 — Transform source records to typed hardware/software observations

## Description
Transform source records to typed hardware/software observations. Deliver the checked contract at docs/architecture/contracts/e12-05-normalize-canonical.md and scope implementation or research evidence to services/ingest/normalize/canonical/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/857)

## Parent
[UAD-E12-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/837)

## Objective and scope
Transform source records to typed hardware/software observations. Deliver the checked contract at docs/architecture/contracts/e12-05-normalize-canonical.md and scope implementation or research evidence to services/ingest/normalize/canonical/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Transform source records to typed hardware/software observations. Deliver the checked contract at docs/architecture/contracts/e12-05-normalize-canonical.md and scope implementation or research evidence to services/ingest/normalize/canonical/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E12-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/856)

## Task breakdown
- [UAD-E12-WP05-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/879)
- [UAD-E12-WP05-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/880)

## Acceptance criteria
- [ ] Deterministic normalization keeps original units, precision and unrecognized labels recoverable; raw remains immutable

## Testing requirements
- Golden mixed-source output covering locale, firmware string and unknown unit

## Deliverables
- `services/ingest/normalize/canonical/`
- `docs/architecture/contracts/e12-05-normalize-canonical.md`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/857 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
