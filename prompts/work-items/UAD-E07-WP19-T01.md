# UAD-E07-WP19-T01 — Implement the Historical device records deliverable

## Description
Model effective intervals for device association/registration and observations so as-of states survive late data without reviving revoked associations or deletions. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/historical-device-records. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/524)

## Parent
[UAD-E07-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/502)

## Objective and scope
Model effective intervals for device association/registration and observations so as-of states survive late data without reviving revoked associations or deletions. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/historical-device-records. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model effective intervals for device association/registration and observations so as-of states survive late data without reviving revoked associations or deletions. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/historical-device-records. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E07-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/514)
- [UAD-E07-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/522)

## Task breakdown
- [UAD-E07-WP19-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/556)

## Acceptance criteria
- [ ] Deterministic timeline records retirement/reactivation decisions; deleted subject remains hidden where policy requires.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in historical-device-records.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay rename, registration revocation, replacement, late observation and tombstone; check past and present views.

## Deliverables
- `schemas/user-data/historical-device-records`
- `docs/planning/tenant-device/historical-device-records.md`
- `tests/fixtures/uad/tenant-device/historical-device-records.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07-WP19-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07-WP19-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/524 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
