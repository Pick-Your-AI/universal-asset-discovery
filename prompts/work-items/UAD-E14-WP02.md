# UAD-E14-WP02 — User Data schema

## Description
Model devices, variables, consent, observations and installations tenant-side.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1002)

## Parent
[UAD-E14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/16)

## Objective and scope
Model devices, variables, consent, observations and installations tenant-side.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model devices, variables, consent, observations and installations tenant-side.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E14-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1015)

## Acceptance criteria
- [ ] Device UUID and tenant-qualified references preserve lineage and history; revocation does not rewrite prior facts

## Testing requirements
- Ephemeral SQL test exercises duplicate UUID namespace and wrong-tenant FK

## Deliverables
- `db/user_data/tables/`
- `docs/architecture/contracts/e14-02-user_data-tables.md`
- `tests/fixtures/uad/e14/user_data/tables/`
- `tests/contracts/uad/e14/user_data/tables/`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1002 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
