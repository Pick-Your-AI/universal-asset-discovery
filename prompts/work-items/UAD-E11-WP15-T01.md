# UAD-E11-WP15-T01 — Compare documented OpenBSD inventory interfaces for an explicit go/no-go

## Description
Compare documented OpenBSD inventory interfaces for an explicit go/no-go. Deliver the checked contract at docs/architecture/contracts/e11-15-bsd-openbsd-study.md and scope implementation or research evidence to collectors/bsd/openbsd-study/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/786)

## Parent
[UAD-E11-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/770)

## Objective and scope
Compare documented OpenBSD inventory interfaces for an explicit go/no-go. Deliver the checked contract at docs/architecture/contracts/e11-15-bsd-openbsd-study.md and scope implementation or research evidence to collectors/bsd/openbsd-study/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Compare documented OpenBSD inventory interfaces for an explicit go/no-go. Deliver the checked contract at docs/architecture/contracts/e11-15-bsd-openbsd-study.md and scope implementation or research evidence to collectors/bsd/openbsd-study/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/815)
- [UAD-E11-WP15-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/816)

## Acceptance criteria
- [ ] Publish BSD-specific supported/denied/unknown fields and provenance; no production registration from research

## Testing requirements
- Reviewer checks documented command/license sources against representative offline text

## Deliverables
- `collectors/bsd/openbsd-study/`
- `docs/architecture/contracts/e11-15-bsd-openbsd-study.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/786 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
