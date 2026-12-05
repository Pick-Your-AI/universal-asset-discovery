# UAD-E01-WP07 — Source capability assessment

## Description
Build a versioned rubric for exposed data, installation and join permissions, redistribution license and attribution; compare sources without changing their systems.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/64)

## Parent
[UAD-E01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/3)

## Objective and scope
Build a versioned rubric for exposed data, installation and join permissions, redistribution license and attribution; compare sources without changing their systems.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Build a versioned rubric for exposed data, installation and join permissions, redistribution license and attribution; compare sources without changing their systems.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E01-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/188)
- [UAD-E01-WP07-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/189)

## Acceptance criteria
- [ ] Score each candidate with source evidence, coverage and explicit unsupported/unknown reason.

## Testing requirements
- Reviewer can recompute results from pinned docs/code and spot invented columns.

## Deliverables
- `docs/planning/e01/source-assessment.md`
- `tests/fixtures/planning/e01/source-assessment.json`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP07` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP07.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/64 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
