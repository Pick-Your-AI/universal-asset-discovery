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
- [UAD-E14-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1001)
- [UAD-E14-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1002)
- [UAD-E14-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1003)
- [UAD-E14-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1004)
- [UAD-E14-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1005)
- [UAD-E14-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1006)
- [UAD-E14-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1007)
- [UAD-E14-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1008)
- [UAD-E14-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1009)
- [UAD-E14-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1010)
- [UAD-E14-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1011)
- [UAD-E14-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1012)
- [UAD-E14-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1013)
- [UAD-E14-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1065)
- [UAD-E14-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1066)
- [UAD-E14-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1067)
- [UAD-E14-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1068)
- [UAD-E14-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1069)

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
