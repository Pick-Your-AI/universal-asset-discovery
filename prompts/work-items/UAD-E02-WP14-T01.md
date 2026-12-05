# UAD-E02-WP14-T01 — Implement the Deduplication deliverable

## Description
Deduplicate retry by scoped identity and content digest without merging independent claims from different sources. Implement the scoped behavior or versioned contract in packages/deduplication/deduplication. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/280)

## Parent
[UAD-E02-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/89)

## Objective and scope
Deduplicate retry by scoped identity and content digest without merging independent claims from different sources. Implement the scoped behavior or versioned contract in packages/deduplication/deduplication. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Deduplicate retry by scoped identity and content digest without merging independent claims from different sources. Implement the scoped behavior or versioned contract in packages/deduplication/deduplication. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)
- [UAD-E02-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Define same-ID same-bytes idempotence and same-ID different-bytes conflict handling.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Replay twice and deliver inconsistent payload with same ID; verify preserved forensic evidence.

## Deliverables
- `packages/deduplication/deduplication`
- `docs/planning/e02/dedup.md`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP14-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP14-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/280 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
