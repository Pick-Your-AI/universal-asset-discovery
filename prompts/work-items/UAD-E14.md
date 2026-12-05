# UAD-E14 — Database and Data Management

## Description
Implement PostgreSQL roles, schemas, constraints, migrations, indexes and lifecycle controls. Exercise consistency, recovery and access boundaries.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/16)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Implement PostgreSQL roles, schemas, constraints, migrations, indexes and lifecycle controls. Exercise consistency, recovery and access boundaries.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Implement PostgreSQL roles, schemas, constraints, migrations, indexes and lifecycle controls. Exercise consistency, recovery and access boundaries.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- UAD-E14-WP01
- UAD-E14-WP02
- UAD-E14-WP03
- UAD-E14-WP04
- UAD-E14-WP05
- UAD-E14-WP06
- UAD-E14-WP07
- UAD-E14-WP08
- UAD-E14-WP09
- UAD-E14-WP10
- UAD-E14-WP11
- UAD-E14-WP12
- UAD-E14-WP13
- UAD-E14-WP14
- UAD-E14-WP15
- UAD-E14-WP16
- UAD-E14-WP17
- UAD-E14-WP18

## Acceptance criteria
- [ ] All 18 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the database and data management deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `database`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/16 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
