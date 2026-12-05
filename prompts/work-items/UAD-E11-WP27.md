# UAD-E11-WP27 — Container inventory

## Description
A container inventory contract distinguishing container namespace, image metadata and host context using approved read-only sources and minimized identifiers.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/830)

## Parent
[UAD-E11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)

## Objective and scope
A container inventory contract distinguishing container namespace, image metadata and host context using approved read-only sources and minimized identifiers.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
A container inventory contract distinguishing container namespace, image metadata and host context using approved read-only sources and minimized identifiers.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP27-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/850)

## Acceptance criteria
- [ ] The reviewed deliverable covers a container inventory contract distinguishing container namespace, image metadata and host context using approved read-only sources and minimized identifiers.
- [ ] The linked execution issue records evidence for the applicable release gate.

## Testing requirements
- Review docs/work-packages/UAD-E11-WP27.md and reproduce the linked execution issue’s verification evidence.

## Deliverables
- `docs/platform-support`
- `docs/work-packages/UAD-E11-WP27.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP27` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP27.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/830 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
