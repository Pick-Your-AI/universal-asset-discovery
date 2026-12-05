# UAD-E16-WP14-T01 — Specify subject deletion across storage and backups

## Description
Delete tenant/device data, permitted derived views and asynchronous copies without deleting independent catalog facts or exposing identifiers in receipts.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1216)

## Parent
[UAD-E16-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1200)

## Objective and scope
Delete tenant/device data, permitted derived views and asynchronous copies without deleting independent catalog facts or exposing identifiers in receipts.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Delete tenant/device data, permitted derived views and asynchronous copies without deleting independent catalog facts or exposing identifiers in receipts.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP14-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1241)
- [UAD-E16-WP14-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1242)

## Acceptance criteria
- [ ] Synthetic deletion completes with verifiable receipts and explicitly reports blocked backup classes or legal holds.

## Testing requirements
- Run repeated deletion, in-flight ingestion, restore-and-reapply, and shared catalog reference cases.

## Deliverables
- `docs/security/deletion.md`
- `tests/fixtures/security/deletion.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP14-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP14-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1216 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
