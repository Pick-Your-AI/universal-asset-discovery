# UAD-E15 — Dashboard and User Experience

## Description
Deliver accessible device, catalog, history, attribution, consent and administration flows using versioned API contracts and bounded exports.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/17)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Deliver accessible device, catalog, history, attribution, consent and administration flows using versioned API contracts and bounded exports.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Deliver accessible device, catalog, history, attribution, consent and administration flows using versioned API contracts and bounded exports.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- UAD-E15-WP01
- UAD-E15-WP02
- UAD-E15-WP03
- UAD-E15-WP04
- UAD-E15-WP05
- UAD-E15-WP06
- UAD-E15-WP07
- UAD-E15-WP08
- UAD-E15-WP09
- UAD-E15-WP10
- UAD-E15-WP11
- UAD-E15-WP12
- UAD-E15-WP13
- UAD-E15-WP14
- UAD-E15-WP15
- UAD-E15-WP16
- UAD-E15-WP17
- UAD-E15-WP18
- UAD-E15-WP19
- UAD-E15-WP20
- UAD-E15-WP21

## Acceptance criteria
- [ ] All 21 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the dashboard and user experience deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `apps/dashboard`

## Agent role and prompt
[FRONTEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FRONTEND_ENGINEER.md) · Prompt ID `UAD-E15` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E15.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/17 as FRONTEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
