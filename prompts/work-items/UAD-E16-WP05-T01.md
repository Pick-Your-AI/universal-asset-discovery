# UAD-E16-WP05-T01 — Specify storage and processing tenant boundaries

## Description
Apply tenant scoping to user_data, asynchronous jobs, search/cache keys and exports; catalog product data stays tenant-free.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1159)

## Parent
[UAD-E16-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1143)

## Objective and scope
Apply tenant scoping to user_data, asynchronous jobs, search/cache keys and exports; catalog product data stays tenant-free.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Apply tenant scoping to user_data, asynchronous jobs, search/cache keys and exports; catalog product data stays tenant-free.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP05-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1191)
- [UAD-E16-WP05-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1192)

## Acceptance criteria
- [ ] Two synthetic tenants sharing node names and source record IDs produce isolated queries, exports, and job results.

## Testing requirements
- Validate application and PostgreSQL scoping using a non-owner application role against two fictional tenants.

## Deliverables
- `docs/security/tenant-isolation.md`
- `tests/fixtures/security/tenant-isolation.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1159 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
