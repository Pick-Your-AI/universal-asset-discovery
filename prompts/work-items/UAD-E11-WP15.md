# UAD-E11-WP15 — OpenBSD research

## Description
Compare documented OpenBSD inventory interfaces for an explicit go/no-go.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/770)

## Parent
[UAD-E11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)

## Objective and scope
Compare documented OpenBSD inventory interfaces for an explicit go/no-go.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Compare documented OpenBSD inventory interfaces for an explicit go/no-go.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/786)

## Acceptance criteria
- [ ] Publish BSD-specific supported/denied/unknown fields and provenance; no production registration from research

## Testing requirements
- Reviewer checks documented command/license sources against representative offline text

## Deliverables
- `collectors/bsd/openbsd-study/`
- `docs/architecture/contracts/e11-15-bsd-openbsd-study.md`
- `tests/fixtures/uad/e11/bsd/openbsd-study/`
- `tests/contracts/uad/e11/bsd/openbsd-study/`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP15` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP15.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/770 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
