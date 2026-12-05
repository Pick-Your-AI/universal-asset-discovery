# UAD-E07-WP11-T01 — Implement the Software installation observations deliverable

## Description
Track install state with source namespace, package, version/build/architecture, device and time; preserve explicit removals separately from missing scan evidence. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/software-installation-observations. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/516)

## Parent
[UAD-E07-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/484)

## Objective and scope
Track install state with source namespace, package, version/build/architecture, device and time; preserve explicit removals separately from missing scan evidence. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/software-installation-observations. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Track install state with source namespace, package, version/build/architecture, device and time; preserve explicit removals separately from missing scan evidence. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/software-installation-observations. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E07-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/514)

## Task breakdown
- [UAD-E07-WP11-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/548)

## Acceptance criteria
- [ ] No deletion inferred from partial scan; source installations remain in user_data with optional links to software catalog.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in software-installation-observations.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay upgrade, coexisting architectures, partial scan, and explicit uninstall for just one installation identity.

## Deliverables
- `schemas/user-data/software-installation-observations`
- `docs/planning/tenant-device/software-installation-observations.md`
- `tests/fixtures/uad/tenant-device/software-installation-observations.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07-WP11-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07-WP11-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/516 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
