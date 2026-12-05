# UAD-E02-WP07 — User-device relationships

## Description
Model scoped owner/authorized observer relationships and audit grants/revocations independently from inventory records.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/82)

## Parent
[UAD-E02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/4)

## Objective and scope
Model scoped owner/authorized observer relationships and audit grants/revocations independently from inventory records.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model scoped owner/authorized observer relationships and audit grants/revocations independently from inventory records.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/245)
- [UAD-E02-WP07-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/246)

## Acceptance criteria
- [ ] Specify effective dates and historical visibility without returning unrelated account data.

## Testing requirements
- Verify revoke doesn't delete another member's authorized data or expose previous tenants.

## Deliverables
- `docs/planning/e02/user-device.md`
- `tests/fixtures/planning/e02/user-device.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP07` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP07.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/82 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
