# UAD-E11-WP23-T01 — Deliver Windows native inventory

## Description
A permission-aware Windows native correlation adapter for x86-64 and ARM64 using approved system-information and package sources; retain observed provider and denied/unavailable states.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/846)

## Parent
[UAD-E11-WP23](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/826)

## Objective and scope
A permission-aware Windows native correlation adapter for x86-64 and ARM64 using approved system-information and package sources; retain observed provider and denied/unavailable states.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
A permission-aware Windows native correlation adapter for x86-64 and ARM64 using approved system-information and package sources; retain observed provider and denied/unavailable states.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The reviewed deliverable covers a permission-aware Windows native correlation adapter for x86-64 and ARM64 using approved system-information and package sources; retain observed provider and denied/unavailable states.
- [ ] The PR includes reproducible passing evidence for the windows native inventory contract and documents unresolved inputs.

## Testing requirements
- Reproduce the positive case defined in docs/work-packages/UAD-E11-WP23.md.
- Exercise the missing, conflicting or unauthorized input relevant to windows native inventory, and record the observed output.

## Deliverables
- `docs/platform-support`
- `docs/work-packages/UAD-E11-WP23.md`

## Agent role and prompt
[WINDOWS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/WINDOWS_ENGINEER.md) · Prompt ID `UAD-E11-WP23-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP23-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/846 as WINDOWS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
