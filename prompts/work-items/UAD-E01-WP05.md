# UAD-E01-WP05 — Software discovery requirements

## Description
Define product identity and install evidence separately with versions, edition, platform and package-manager context; software license unknown is valid.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/61)

## Parent
[UAD-E01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/3)

## Objective and scope
Define product identity and install evidence separately with versions, edition, platform and package-manager context; software license unknown is valid.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define product identity and install evidence separately with versions, edition, platform and package-manager context; software license unknown is valid.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E01-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/184)
- [UAD-E01-WP05-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/185)

## Acceptance criteria
- [ ] Represent side-by-side editions and installations without making version tokens global identity.

## Testing requirements
- Exercise package aliases, portable apps and two installs of one product.

## Deliverables
- `docs/planning/e01/software-requirements.md`
- `tests/fixtures/planning/e01/software-requirements.json`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP05` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP05.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/61 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
