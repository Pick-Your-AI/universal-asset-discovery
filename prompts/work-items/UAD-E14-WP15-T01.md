# UAD-E14-WP15-T01 — Describe encrypted least-privilege backup coverage and verify fixture creation

## Description
Describe encrypted least-privilege backup coverage and verify fixture creation. Deliver the checked contract at docs/architecture/contracts/e14-15-backup-strategy.md and scope implementation or research evidence to db/backup/strategy/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1082)

## Parent
[UAD-E14-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1066)

## Objective and scope
Describe encrypted least-privilege backup coverage and verify fixture creation. Deliver the checked contract at docs/architecture/contracts/e14-15-backup-strategy.md and scope implementation or research evidence to db/backup/strategy/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Describe encrypted least-privilege backup coverage and verify fixture creation. Deliver the checked contract at docs/architecture/contracts/e14-15-backup-strategy.md and scope implementation or research evidence to db/backup/strategy/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E14-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1101)
- [UAD-E14-WP15-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1102)

## Acceptance criteria
- [ ] Document storage boundaries, recovery points and manifest; exclude secrets from receipts; no production backup operation

## Testing requirements
- Local dummy DB dump, checksum mismatch and encryption metadata validation

## Deliverables
- `db/backup/strategy/`
- `docs/architecture/contracts/e14-15-backup-strategy.md`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1082 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
