# UAD-E02-WP05 — Universal Software Catalog model

## Description
Model publisher/product/edition/version/platform/package/license claims with evidence and effective date; no install IDs in catalog.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/80)

## Parent
[UAD-E02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/4)

## Objective and scope
Model publisher/product/edition/version/platform/package/license claims with evidence and effective date; no install IDs in catalog.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model publisher/product/edition/version/platform/package/license claims with evidence and effective date; no install IDs in catalog.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/241)
- [UAD-E02-WP05-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/242)

## Acceptance criteria
- [ ] Document release/package cardinality, unresolved license and superseding evidence.

## Testing requirements
- Test version reuse across OS, editions and SPDX-unknown values.

## Deliverables
- `docs/planning/e02/software-catalog.md`
- `tests/fixtures/planning/e02/software-catalog.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP05` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP05.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/80 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
