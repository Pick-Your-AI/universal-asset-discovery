# UAD-E11-WP20-T01 — Publish versioned platform-by-permission capability evidence

## Description
Publish versioned platform-by-permission capability evidence. Deliver the checked contract at docs/architecture/contracts/e11-20-capability-matrix.md and scope implementation or research evidence to collectors/capability/matrix/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/843)

## Parent
[UAD-E11-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/823)

## Objective and scope
Publish versioned platform-by-permission capability evidence. Deliver the checked contract at docs/architecture/contracts/e11-20-capability-matrix.md and scope implementation or research evidence to collectors/capability/matrix/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Publish versioned platform-by-permission capability evidence. Deliver the checked contract at docs/architecture/contracts/e11-20-capability-matrix.md and scope implementation or research evidence to collectors/capability/matrix/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP20-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/865)
- [UAD-E11-WP20-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/866)

## Acceptance criteria
- [ ] Matrix distinguishes unmanaged, managed and uncertain coverage for hardware/software; each supported cell cites a source and fixture

## Testing requirements
- Reject unsupported claims and validate matrix renders unknown instead of false

## Deliverables
- `collectors/capability/matrix/`
- `docs/architecture/contracts/e11-20-capability-matrix.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP20-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP20-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/843 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
