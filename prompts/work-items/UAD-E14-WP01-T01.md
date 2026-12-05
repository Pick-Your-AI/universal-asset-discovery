# UAD-E14-WP01-T01 — Map storage ownership and access roles for exactly three logical schemas

## Description
Map storage ownership and access roles for exactly three logical schemas. Deliver the checked contract at docs/architecture/contracts/e14-01-architecture-storage.md and scope implementation or research evidence to db/architecture/storage/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1014)

## Parent
[UAD-E14-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1001)

## Objective and scope
Map storage ownership and access roles for exactly three logical schemas. Deliver the checked contract at docs/architecture/contracts/e14-01-architecture-storage.md and scope implementation or research evidence to db/architecture/storage/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map storage ownership and access roles for exactly three logical schemas. Deliver the checked contract at docs/architecture/contracts/e14-01-architecture-storage.md and scope implementation or research evidence to db/architecture/storage/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E14-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1041)
- [UAD-E14-WP01-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1042)

## Acceptance criteria
- [ ] Define tenant access roles, catalog writers, migration owner and raw observation isolation without shared catalog unit details

## Testing requirements
- Role/DDL design review uses a matrix of allowed vs denied cross-schema queries

## Deliverables
- `db/architecture/storage/`
- `docs/architecture/contracts/e14-01-architecture-storage.md`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1014 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
