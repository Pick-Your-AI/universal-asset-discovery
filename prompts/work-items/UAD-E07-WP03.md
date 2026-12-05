# UAD-E07-WP03 — User accounts

## Description
Specify invitations/activation/suspension state and federated account linkage without password or token collection; record actor and reason under tenant policy. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/476)

## Parent
[UAD-E07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/9)

## Objective and scope
Specify invitations/activation/suspension state and federated account linkage without password or token collection; record actor and reason under tenant policy. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify invitations/activation/suspension state and federated account linkage without password or token collection; record actor and reason under tenant policy. Use synthetic, tenant-scoped user_data fixtures only; do not persist personal or unit-specific data in shared catalogs. Coordinate DDL, authorization and retention boundaries with the PostgreSQL/API owners; do not claim policy or legal compliance from fixture tests.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E07-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/497)

## Acceptance criteria
- [ ] Suspended accounts cannot query or enroll; unrelated verified identities never merge by display name/email.

## Testing requirements
- Exercise duplicate invitation, issuer change, suspended account and external identity with missing verification.

## Deliverables
- `docs/planning/tenant-device/user-accounts.md`
- `tests/fixtures/uad/tenant-device/user-accounts.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07-WP03` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07-WP03.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/476 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
