# UAD-E00-WP04 — Reference project configuration capture

## Description
Capture allowlisted metadata only: field types/options, visible view/group rules and supported automation settings; never clone members or issue bodies.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/47)

## Parent
[UAD-E00](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/2)

## Objective and scope
Capture allowlisted metadata only: field types/options, visible view/group rules and supported automation settings; never clone members or issue bodies.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Capture allowlisted metadata only: field types/options, visible view/group rules and supported automation settings; never clone members or issue bodies.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E00-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/156)
- [UAD-E00-WP04-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/157)

## Acceptance criteria
- [ ] Deliver a redacted, versioned reference snapshot and feature gap list showing unsupported API view/automation properties.

## Testing requirements
- Snapshot with hidden user fields redacts them; inaccessible settings remain unknown.

## Deliverables
- `docs/planning/e00/reference-project.md`
- `tests/fixtures/planning/e00/reference-project.json`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP04` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP04.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/47 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
