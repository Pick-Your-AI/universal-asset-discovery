# UAD-E12-WP18-T01 — Publish completeness, validity and consistency outcomes by source/version

## Description
Publish completeness, validity and consistency outcomes by source/version. Deliver the checked contract at docs/architecture/contracts/e12-18-quality-rules.md and scope implementation or research evidence to services/ingest/quality/rules/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/910)

## Parent
[UAD-E12-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/894)

## Objective and scope
Publish completeness, validity and consistency outcomes by source/version. Deliver the checked contract at docs/architecture/contracts/e12-18-quality-rules.md and scope implementation or research evidence to services/ingest/quality/rules/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Publish completeness, validity and consistency outcomes by source/version. Deliver the checked contract at docs/architecture/contracts/e12-18-quality-rules.md and scope implementation or research evidence to services/ingest/quality/rules/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E12-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/857)

## Task breakdown
- [UAD-E12-WP18-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/937)
- [UAD-E12-WP18-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/938)

## Acceptance criteria
- [ ] Unknown, missing and invalid remain separately counted; threshold policy does not drop evidence

## Testing requirements
- Golden quality report using missing times, different units and unresolved conflicts

## Deliverables
- `services/ingest/quality/rules/`
- `docs/architecture/contracts/e12-18-quality-rules.md`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/910 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
