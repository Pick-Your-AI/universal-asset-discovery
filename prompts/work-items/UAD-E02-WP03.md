# UAD-E02-WP03 — User Data Collection model

## Description
Model tenants, device UUID, tenant members, device associations, install observations and consent history with tenant-scoped keys.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/78)

## Parent
[UAD-E02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/4)

## Objective and scope
Model tenants, device UUID, tenant members, device associations, install observations and consent history with tenant-scoped keys.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model tenants, device UUID, tenant members, device associations, install observations and consent history with tenant-scoped keys.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/237)
- [UAD-E02-WP03-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/238)

## Acceptance criteria
- [ ] Specify PK/FK constraints, collection purpose and visibility for each relation.

## Testing requirements
- Reject a cross-tenant association and destructive consent rewrite in synthetic SQL.

## Deliverables
- `docs/planning/e02/user-data.md`
- `tests/fixtures/planning/e02/user-data.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP03` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP03.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/78 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
