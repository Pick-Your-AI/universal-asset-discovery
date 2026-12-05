# UAD-E11-WP14-T01 — Parse authorized FreeBSD package and hardware snapshots

## Description
Parse authorized FreeBSD package and hardware snapshots. Deliver the checked contract at docs/architecture/contracts/e11-14-bsd-freebsd.md and scope implementation or research evidence to collectors/bsd/freebsd/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/785)

## Parent
[UAD-E11-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/769)

## Objective and scope
Parse authorized FreeBSD package and hardware snapshots. Deliver the checked contract at docs/architecture/contracts/e11-14-bsd-freebsd.md and scope implementation or research evidence to collectors/bsd/freebsd/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Parse authorized FreeBSD package and hardware snapshots. Deliver the checked contract at docs/architecture/contracts/e11-14-bsd-freebsd.md and scope implementation or research evidence to collectors/bsd/freebsd/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP14-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/813)
- [UAD-E11-WP14-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/814)

## Acceptance criteria
- [ ] Distinguish pkg product/version/origin from kernel/userland and preserve unknown revisions

## Testing requirements
- Scripted authorized fixture outputs for jail vs host and unknown package origin

## Deliverables
- `collectors/bsd/freebsd/`
- `docs/architecture/contracts/e11-14-bsd-freebsd.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP14-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP14-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/785 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
