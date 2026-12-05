# UAD-E00-WP06-T01 — Specify Project workflow configuration: inputs, expected outputs and owner gates

## Description
Specify explicit intake, blocked/unblocked and terminal transitions with owner-only decisions; avoid automation writing back to itself. Deliver transition matrix with allowed actors, required evidence, and manual fallback for unsupported Project V2 automation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/160)

## Parent
[UAD-E00-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/49)

## Objective and scope
Specify explicit intake, blocked/unblocked and terminal transitions with owner-only decisions; avoid automation writing back to itself. Deliver transition matrix with allowed actors, required evidence, and manual fallback for unsupported Project V2 automation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify explicit intake, blocked/unblocked and terminal transitions with owner-only decisions; avoid automation writing back to itself. Deliver transition matrix with allowed actors, required evidence, and manual fallback for unsupported Project V2 automation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E00-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/158)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Deliver transition matrix with allowed actors, required evidence, and manual fallback for unsupported Project V2 automation.

## Testing requirements
- Review the contract against this case: Test duplicate event, invalid transition and already-closed issue against replay fixture.

## Deliverables
- `docs/planning/e00/workflows.md`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/160 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
