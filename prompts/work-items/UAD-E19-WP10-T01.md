# UAD-E19-WP10-T01 — Write a repeatable staged rollout

## Description
Describe pinned artifact IDs, database preflight, synthetic smoke, config validation and rollback stop points. Keep examples synthetic and source-pinned.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1419)

## Parent
[UAD-E19-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1397)

## Objective and scope
Describe pinned artifact IDs, database preflight, synthetic smoke, config validation and rollback stop points. Keep examples synthetic and source-pinned.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Describe pinned artifact IDs, database preflight, synthetic smoke, config validation and rollback stop points. Keep examples synthetic and source-pinned.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E19-WP10-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1440)

## Acceptance criteria
- [ ] Commands prevent proceeding on schema mismatch and record verifiable image and migration digests.

## Testing requirements
- Walk disposable deployment with success and incompatible migration cases.

## Deliverables
- `docs/runbooks/deploy.md`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1419 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
