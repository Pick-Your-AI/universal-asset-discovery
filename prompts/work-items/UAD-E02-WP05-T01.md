# UAD-E02-WP05-T01 — Implement the Universal Software Catalog model deliverable

## Description
Model publisher/product/edition/version/platform/package/license claims with evidence and effective date; no install IDs in catalog. Implement the scoped behavior or versioned contract in schemas/software-catalog/universal-software-catalog-model. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/241)

## Parent
[UAD-E02-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/80)

## Objective and scope
Model publisher/product/edition/version/platform/package/license claims with evidence and effective date; no install IDs in catalog. Implement the scoped behavior or versioned contract in schemas/software-catalog/universal-software-catalog-model. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model publisher/product/edition/version/platform/package/license claims with evidence and effective date; no install IDs in catalog. Implement the scoped behavior or versioned contract in schemas/software-catalog/universal-software-catalog-model. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/235)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Document release/package cardinality, unresolved license and superseding evidence.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Test version reuse across OS, editions and SPDX-unknown values.

## Deliverables
- `schemas/software-catalog/universal-software-catalog-model`
- `docs/planning/e02/software-catalog.md`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/241 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
