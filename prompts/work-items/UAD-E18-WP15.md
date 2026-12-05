# UAD-E18-WP15 — Android testing

## Description
Exercise Android fixtures under package visibility restrictions and managed/unmanaged policies; never assume all-app enumeration.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1336)

## Parent
[UAD-E18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/20)

## Objective and scope
Exercise Android fixtures under package visibility restrictions and managed/unmanaged policies; never assume all-app enumeration.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Exercise Android fixtures under package visibility restrictions and managed/unmanaged policies; never assume all-app enumeration.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1357)

## Acceptance criteria
- [ ] Report only eligible packages and set visibility-limited when applicable; no inventory from an unrelated profile.

## Testing requirements
- Use isolated emulator fixtures with two profiles, one denied query and one declared allowed package; report emulator separately.

## Deliverables
- `tests/platform/android/test_inventory_surface.py`

## Agent role and prompt
[MACOS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/MACOS_ENGINEER.md) · Prompt ID `UAD-E18-WP15` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP15.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1336 as MACOS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
