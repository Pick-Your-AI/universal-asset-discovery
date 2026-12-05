# UAD-E02-WP18-T01 — Implement the Data lifecycle architecture deliverable

## Description
Define raw and normalized retention, export, consent revoke, legal hold/access and deletion receipts with domain owners. Implement the scoped behavior or versioned contract in docs/data-model/data-lifecycle-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/288)

## Parent
[UAD-E02-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/93)

## Objective and scope
Define raw and normalized retention, export, consent revoke, legal hold/access and deletion receipts with domain owners. Implement the scoped behavior or versioned contract in docs/data-model/data-lifecycle-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define raw and normalized retention, export, consent revoke, legal hold/access and deletion receipts with domain owners. Implement the scoped behavior or versioned contract in docs/data-model/data-lifecycle-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/245)
- [UAD-E02-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253)
- [UAD-E02-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/286)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Document queues, blob retention and catalog independence; schedule durations only after owner review.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Deletion fixture removes one tenant's traces, keeps unrelated product records, and exports a scoped receipt.

## Deliverables
- `docs/data-model/data-lifecycle-architecture`
- `docs/planning/e02/lifecycle.md`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/288 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
