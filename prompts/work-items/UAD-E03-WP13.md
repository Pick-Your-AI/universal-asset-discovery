# UAD-E03-WP13 — Agent updates

## Description
Define signed artifact verification, staged installation and compatibility policy scoped to agent software, not upstream client upgrades.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/107)

## Parent
[UAD-E03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/5)

## Objective and scope
Define signed artifact verification, staged installation and compatibility policy scoped to agent software, not upstream client upgrades.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define signed artifact verification, staged installation and compatibility policy scoped to agent software, not upstream client upgrades.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E03-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/316)
- [UAD-E03-WP13-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/317)

## Acceptance criteria
- [ ] Provide update manifest, version/channel gates and interrupted update recovery; no automatic policy widening.

## Testing requirements
- Tampered fixture or backwards schema is rejected and prior version remains recoverable.

## Deliverables
- `docs/planning/e03/updates.md`
- `tests/fixtures/planning/e03/updates.json`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP13` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP13.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/107 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
