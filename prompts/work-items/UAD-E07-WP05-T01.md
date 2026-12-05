# UAD-E07-WP05-T01 — Implement the Device registration deliverable

## Description
Persist an idempotent tenant/device registration bound to approved enrollment and collector claims; model revocation and distinguish re-enrollment from a new physical device. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/device-registration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/499)

## Parent
[UAD-E07-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/478)

## Objective and scope
Persist an idempotent tenant/device registration bound to approved enrollment and collector claims; model revocation and distinguish re-enrollment from a new physical device. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/device-registration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Persist an idempotent tenant/device registration bound to approved enrollment and collector claims; model revocation and distinguish re-enrollment from a new physical device. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests. Implement the scoped behavior or versioned contract in schemas/user-data/device-registration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E07-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/498)
- [UAD-E07-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/500)

## Task breakdown
- [UAD-E07-WP05-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/542)

## Acceptance criteria
- [ ] Repeated registration uses original UUID; revoked credentials fail; a collector reinstall cannot claim another device based on hostname.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in device-registration.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay same enrollment, forged UUID, revoked registration and replacement enrollment requiring explicit decision.

## Deliverables
- `schemas/user-data/device-registration`
- `docs/planning/tenant-device/device-registration.md`
- `tests/fixtures/uad/tenant-device/device-registration.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/499 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
