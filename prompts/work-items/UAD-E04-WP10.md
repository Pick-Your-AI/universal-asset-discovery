# UAD-E04-WP10 — Resource availability

## Description
Treat read-only activity/policy snapshot as observed availability, not authorization or a capacity promise.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/122)

## Parent
[UAD-E04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/6)

## Objective and scope
Treat read-only activity/policy snapshot as observed availability, not authorization or a capacity promise.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Treat read-only activity/policy snapshot as observed availability, not authorization or a capacity promise.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E04-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/366)
- [UAD-E04-WP10-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/367)

## Acceptance criteria
- [ ] Output scoped status with observed time and unknown reason, omitting project/task details.

## Testing requirements
- Simulate paused/battery/suspended/ambiguous state and no transition requests.

## Deliverables
- `docs/planning/e04/availability.md`
- `tests/fixtures/planning/e04/availability.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP10` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP10.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/122 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
