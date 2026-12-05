# UAD-E05-WP15-T01 — Implement the Source attribution deliverable

## Description
Preserve source family/version, field-level evidence, observed/ingested time and tenant-scoped match with allowed raw digest reference. Implement the scoped behavior or versioned contract in collectors/foldingathome/source-attribution. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/434)

## Parent
[UAD-E05-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/143)

## Objective and scope
Preserve source family/version, field-level evidence, observed/ingested time and tenant-scoped match with allowed raw digest reference. Implement the scoped behavior or versioned contract in collectors/foldingathome/source-attribution. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Preserve source family/version, field-level evidence, observed/ingested time and tenant-scoped match with allowed raw digest reference. Implement the scoped behavior or versioned contract in collectors/foldingathome/source-attribution. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/432)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Publish a sample audit trail from normalized GPU claim through sanitized record to immutable synthetic input.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Replay resolves identical provenance and separate source device matches without cross-tenant linkage.

## Deliverables
- `collectors/foldingathome/source-attribution`
- `docs/planning/e05/lineage.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/434 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
