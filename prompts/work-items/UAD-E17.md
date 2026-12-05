# UAD-E17 — DevOps, Deployment and Observability

## Description
Create reproducible environments and releases, database deployment, CI, structured observability, capacity checks and backup and recovery automation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Create reproducible environments and releases, database deployment, CI, structured observability, capacity checks and backup and recovery automation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create reproducible environments and releases, database deployment, CI, structured observability, capacity checks and backup and recovery automation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- UAD-E17-WP01
- UAD-E17-WP02
- UAD-E17-WP03
- UAD-E17-WP04
- UAD-E17-WP05
- UAD-E17-WP06
- UAD-E17-WP07
- UAD-E17-WP08
- UAD-E17-WP09
- UAD-E17-WP10
- UAD-E17-WP11
- UAD-E17-WP12
- UAD-E17-WP13
- UAD-E17-WP14
- UAD-E17-WP15
- UAD-E17-WP16
- UAD-E17-WP17
- UAD-E17-WP18
- UAD-E17-WP19
- UAD-E17-WP20
- UAD-E17-WP21
- UAD-E17-WP22

## Acceptance criteria
- [ ] All 22 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the devops, deployment and observability deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `infrastructure`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
