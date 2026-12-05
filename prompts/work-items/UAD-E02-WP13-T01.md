# UAD-E02-WP13-T01 — Implement the Catalog identity resolution deliverable

## Description
Resolve candidate product keys through documented identifiers and evidence; defer ambiguous matches to human review. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-identity-resolution. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/278)

## Parent
[UAD-E02-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/88)

## Objective and scope
Resolve candidate product keys through documented identifiers and evidence; defer ambiguous matches to human review. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-identity-resolution. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Resolve candidate product keys through documented identifiers and evidence; defer ambiguous matches to human review. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-identity-resolution. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/239)
- [UAD-E02-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/241)
- [UAD-E02-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Publish normalized candidate set, matching rationale, alternatives and manual override provenance.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Treat two same-name items and a new unknown display adapter as separate unresolved cases.

## Deliverables
- `packages/hardware-matching/catalog-identity-resolution`
- `docs/planning/e02/catalog-resolution.md`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP13-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP13-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/278 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
