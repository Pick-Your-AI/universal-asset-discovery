# UAD-E00-WP08 — Milestones and delivery phases

## Description
Map BOINC/FAH to P1, Fleet/osquery to P2, unified model to P3, extended collectors to P4; dates are unset until owner agreement.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/51)

## Parent
[UAD-E00](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/2)

## Objective and scope
Map BOINC/FAH to P1, Fleet/osquery to P2, unified model to P3, extended collectors to P4; dates are unset until owner agreement.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map BOINC/FAH to P1, Fleet/osquery to P2, unified model to P3, extended collectors to P4; dates are unset until owner agreement.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E00-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/164)
- [UAD-E00-WP08-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/165)

## Acceptance criteria
- [ ] Provide milestone keys and entry/exit evidence, not fictitious dates or issue assignments.

## Testing requirements
- Gate tests reject P2 without accepted passive P1 evidence and reject missing phase keys.

## Deliverables
- `docs/planning/e00/milestones.md`
- `tests/fixtures/planning/e00/milestones.json`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/51 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
