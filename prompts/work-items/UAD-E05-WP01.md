# UAD-E05-WP01 — Folding@home upstream architecture review

## Description
Pin client family/tag, platform support and documented read surfaces. Treat legacy and Bastet compatibility as unverified. Start from https://foldingathome.org/guides/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/129)

## Parent
[UAD-E05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/7)

## Objective and scope
Pin client family/tag, platform support and documented read surfaces. Treat legacy and Bastet compatibility as unverified. Start from https://foldingathome.org/guides/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Pin client family/tag, platform support and documented read surfaces. Treat legacy and Bastet compatibility as unverified. Start from https://foldingathome.org/guides/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E05-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/380)
- [UAD-E05-WP01-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/381)

## Acceptance criteria
- [ ] Create versioned architecture map with evidence and no-work prerequisites, leave unsupported transports unselected.

## Testing requirements
- Reviewer follows source links and confirms no legacy port or command inferred for v8.

## Deliverables
- `docs/planning/e05/upstream.md`
- `tests/fixtures/planning/e05/upstream.json`

## Agent role and prompt
[FOLDING_AT_HOME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FOLDING_AT_HOME_ENGINEER.md) · Prompt ID `UAD-E05-WP01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/129 as FOLDING_AT_HOME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
