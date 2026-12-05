# UAD-E19 — Documentation and Agent Prompt System

## Description
Publish issue-linked execution prompts, reusable roles, handoff practice and authoritative documentation for the architecture, development, deployment and operations.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/40)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Publish issue-linked execution prompts, reusable roles, handoff practice and authoritative documentation for the architecture, development, deployment and operations.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Publish issue-linked execution prompts, reusable roles, handoff practice and authoritative documentation for the architecture, development, deployment and operations.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- UAD-E19-WP01
- UAD-E19-WP02
- UAD-E19-WP03
- UAD-E19-WP04
- UAD-E19-WP05
- UAD-E19-WP06
- UAD-E19-WP07
- UAD-E19-WP08
- UAD-E19-WP09
- UAD-E19-WP10
- UAD-E19-WP11
- UAD-E19-WP12
- UAD-E19-WP13
- UAD-E19-WP14
- UAD-E19-WP15
- UAD-E19-WP16
- UAD-E19-WP17
- UAD-E19-WP18
- UAD-E19-WP19
- UAD-E19-WP20
- UAD-E19-WP21

## Acceptance criteria
- [ ] All 21 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the documentation and agent prompt system deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `prompts`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/40 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
