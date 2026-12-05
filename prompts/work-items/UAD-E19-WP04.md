# UAD-E19-WP04 — Hardware catalog documentation

## Description
Describe exact IDs, family aliases, ambiguous matches and unknown specs without unit serial storage.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1391)

## Parent
[UAD-E19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/40)

## Objective and scope
Describe exact IDs, family aliases, ambiguous matches and unknown specs without unit serial storage.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Describe exact IDs, family aliases, ambiguous matches and unknown specs without unit serial storage.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E19-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1413)

## Acceptance criteria
- [ ] One exact, one ambiguous and one unmatched synthetic hardware sample show distinct outputs.

## Testing requirements
- Load examples through match contract and compare resulting product/revision references.

## Deliverables
- `docs/catalog/hardware.md`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19-WP04` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19-WP04.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1391 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
