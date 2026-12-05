# UAD-E13-WP15-T01 — Supply as-of and observed-window reads with explicit time semantics

## Description
Supply as-of and observed-window reads with explicit time semantics. Deliver the checked contract at docs/architecture/contracts/e13-15-history-as-of.md and scope implementation or research evidence to services/api/history/as-of/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/974)

## Parent
[UAD-E13-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/958)

## Objective and scope
Supply as-of and observed-window reads with explicit time semantics. Deliver the checked contract at docs/architecture/contracts/e13-15-history-as-of.md and scope implementation or research evidence to services/api/history/as-of/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Supply as-of and observed-window reads with explicit time semantics. Deliver the checked contract at docs/architecture/contracts/e13-15-history-as-of.md and scope implementation or research evidence to services/api/history/as-of/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1027)
- [UAD-E13-WP15-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1028)

## Acceptance criteria
- [ ] Late ingestion does not change historical reconstructed truth without showing evidence timestamp

## Testing requirements
- Same observation time ingested late, timezone boundary and UTC range test

## Deliverables
- `services/api/history/as-of/`
- `docs/architecture/contracts/e13-15-history-as-of.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/974 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
