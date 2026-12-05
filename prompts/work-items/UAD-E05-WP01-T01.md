# UAD-E05-WP01-T01 — Specify Folding@home upstream architecture review: inputs, expected outputs and owner gates

## Description
Pin client family/tag, platform support and documented read surfaces. Treat legacy and Bastet compatibility as unverified. Start from https://foldingathome.org/guides/. Create versioned architecture map with evidence and no-work prerequisites, leave unsupported transports unselected.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/380)

## Parent
[UAD-E05-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/129)

## Objective and scope
Pin client family/tag, platform support and documented read surfaces. Treat legacy and Bastet compatibility as unverified. Start from https://foldingathome.org/guides/. Create versioned architecture map with evidence and no-work prerequisites, leave unsupported transports unselected.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Pin client family/tag, platform support and documented read surfaces. Treat legacy and Bastet compatibility as unverified. Start from https://foldingathome.org/guides/. Create versioned architecture map with evidence and no-work prerequisites, leave unsupported transports unselected.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Create versioned architecture map with evidence and no-work prerequisites, leave unsupported transports unselected.

## Testing requirements
- Review the contract against this case: Reviewer follows source links and confirms no legacy port or command inferred for v8.

## Deliverables
- `docs/planning/e05/upstream.md`

## Agent role and prompt
[FOLDING_AT_HOME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FOLDING_AT_HOME_ENGINEER.md) · Prompt ID `UAD-E05-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/380 as FOLDING_AT_HOME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
