# UAD-E12 — Unified Ingestion and Data Pipeline

## Description
Validate versioned authenticated submissions and preserve raw provenance through idempotent normalization, matching, conflict resolution, retry, replay and dead-letter handling.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/14)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Validate versioned authenticated submissions and preserve raw provenance through idempotent normalization, matching, conflict resolution, retry, replay and dead-letter handling.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Validate versioned authenticated submissions and preserve raw provenance through idempotent normalization, matching, conflict resolution, retry, replay and dead-letter handling.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E12-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/833)
- [UAD-E12-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/834)
- [UAD-E12-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/835)
- [UAD-E12-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/836)
- [UAD-E12-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/837)
- [UAD-E12-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/838)
- [UAD-E12-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/839)
- [UAD-E12-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/840)
- UAD-E12-WP09
- UAD-E12-WP10
- UAD-E12-WP11
- UAD-E12-WP12
- UAD-E12-WP13
- UAD-E12-WP14
- UAD-E12-WP15
- UAD-E12-WP16
- UAD-E12-WP17
- UAD-E12-WP18
- UAD-E12-WP19

## Acceptance criteria
- [ ] All 19 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the unified ingestion and data pipeline deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `services/ingestion`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/14 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
