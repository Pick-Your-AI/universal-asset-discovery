# UAD-E12-WP06-T01 — Carry source identifier, raw reference, schema/collector versions and timestamps to projections

## Description
Carry source identifier, raw reference, schema/collector versions and timestamps to projections. Deliver the checked contract at docs/architecture/contracts/e12-06-provenance-lineage.md and scope implementation or research evidence to services/ingest/provenance/lineage/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/858)

## Parent
[UAD-E12-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/838)

## Objective and scope
Carry source identifier, raw reference, schema/collector versions and timestamps to projections. Deliver the checked contract at docs/architecture/contracts/e12-06-provenance-lineage.md and scope implementation or research evidence to services/ingest/provenance/lineage/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Carry source identifier, raw reference, schema/collector versions and timestamps to projections. Deliver the checked contract at docs/architecture/contracts/e12-06-provenance-lineage.md and scope implementation or research evidence to services/ingest/provenance/lineage/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E12-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/857)

## Task breakdown
- [UAD-E12-WP06-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/881)
- [UAD-E12-WP06-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/882)

## Acceptance criteria
- [ ] Every normalized value has resolvable evidence; redacted evidence lacks raw sensitive fields and confidence stays attributable

## Testing requirements
- Round trip two competing sources and validate lineage across replay

## Deliverables
- `services/ingest/provenance/lineage/`
- `docs/architecture/contracts/e12-06-provenance-lineage.md`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/858 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
