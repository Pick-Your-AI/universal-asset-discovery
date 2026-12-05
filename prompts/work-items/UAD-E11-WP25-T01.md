# UAD-E11-WP25-T01 — Deliver macOS native inventory

## Description
A macOS Intel and Apple Silicon adapter for allowed hardware and app inventory; test signing/entitlements, Rosetta architecture interpretation and denied fields.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/848)

## Parent
[UAD-E11-WP25](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/828)

## Objective and scope
A macOS Intel and Apple Silicon adapter for allowed hardware and app inventory; test signing/entitlements, Rosetta architecture interpretation and denied fields.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
A macOS Intel and Apple Silicon adapter for allowed hardware and app inventory; test signing/entitlements, Rosetta architecture interpretation and denied fields.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The reviewed deliverable covers a macOS Intel and Apple Silicon adapter for allowed hardware and app inventory; test signing/entitlements, Rosetta architecture interpretation and denied fields.
- [ ] The PR includes reproducible passing evidence for the macos native inventory contract and documents unresolved inputs.

## Testing requirements
- Reproduce the positive case defined in docs/work-packages/UAD-E11-WP25.md.
- Exercise the missing, conflicting or unauthorized input relevant to macos native inventory, and record the observed output.

## Deliverables
- `docs/platform-support`
- `docs/work-packages/UAD-E11-WP25.md`

## Agent role and prompt
[MACOS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/MACOS_ENGINEER.md) · Prompt ID `UAD-E11-WP25-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP25-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/848 as MACOS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
