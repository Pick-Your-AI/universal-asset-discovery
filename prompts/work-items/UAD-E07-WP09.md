# UAD-E07-WP09 — Device observations

## Description
Store raw and normalized device observations with UUID, source/source record, times, collector/schema versions, confidence and quality; quarantine missing identity and badly formed time. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Named gate: Dot 3 ingestion-envelope version and PostgreSQL migration interfaces.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/482)

## Parent
[UAD-E07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/9)

## Objective and scope
Store raw and normalized device observations with UUID, source/source record, times, collector/schema versions, confidence and quality; quarantine missing identity and badly formed time. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Named gate: Dot 3 ingestion-envelope version and PostgreSQL migration interfaces.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Store raw and normalized device observations with UUID, source/source record, times, collector/schema versions, confidence and quality; quarantine missing identity and badly formed time. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Named gate: Dot 3 ingestion-envelope version and PostgreSQL migration interfaces.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E07-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/514)

## Acceptance criteria
- [ ] As-of views are deterministic under late ingestion; event timestamps retained in UTC with incoming offset/source uncertainty.

## Testing requirements
- Replay valid offset, future skew, missing UUID and corrected payload without overwriting original lineage.

## Deliverables
- `docs/planning/tenant-device/device-observations.md`
- `tests/fixtures/uad/tenant-device/device-observations.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07-WP09` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07-WP09.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/482 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
