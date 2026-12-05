# UAD-E07-WP07-T01 — Implement the User-device association deliverable

## Description
Represent users and devices as time-bounded tenant-local associations with role and grant lineage rather than a single mutable owner column. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/user-device-association. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/512)

## Parent
[UAD-E07-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/480)

## Objective and scope
Represent users and devices as time-bounded tenant-local associations with role and grant lineage rather than a single mutable owner column. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/user-device-association. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Represent users and devices as time-bounded tenant-local associations with role and grant lineage rather than a single mutable owner column. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/user-device-association. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E07-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/497)
- [UAD-E07-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/499)

## Task breakdown
- [UAD-E07-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/544)

## Acceptance criteria
- [ ] Concurrent associations preserve separate roles and disallow cross-tenant grants; removing one grant doesn't discard device history.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in user-device-association.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Test grant/revoke/re-grant as well as another tenant attempting to associate a UUID.

## Deliverables
- `schemas/user-data/user-device-association`
- `docs/planning/tenant-device/user-device-association.md`
- `tests/fixtures/uad/tenant-device/user-device-association.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/512 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
