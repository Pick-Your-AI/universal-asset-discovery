# UAD-E15-WP19 — Accessibility

## Description
Define keyboard, semantics and manual assistive-device acceptance.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1136)

## Parent
[UAD-E15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/17)

## Objective and scope
Define keyboard, semantics and manual assistive-device acceptance.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define keyboard, semantics and manual assistive-device acceptance.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E15-WP19-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1152)

## Acceptance criteria
- [ ] Key task paths navigable with visible focus and clear status; automated results do not substitute for device evidence

## Testing requirements
- Axe fixture plus manual checklist for focused row changes and screen-reader announcements

## Deliverables
- `apps/dashboard/a11y/verification/`
- `docs/architecture/contracts/e15-19-a11y-verification.md`
- `tests/fixtures/uad/e15/a11y/verification/`
- `tests/contracts/uad/e15/a11y/verification/`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15-WP19` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15-WP19.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1136 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
