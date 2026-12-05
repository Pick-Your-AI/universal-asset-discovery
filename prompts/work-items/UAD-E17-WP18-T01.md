# UAD-E17-WP18-T01 — Generate encrypted database backups and manifests

## Description
Deliver the change at the indicated path. Capture consistency point, migration version, encrypted backup digest, retention class and UTC times; keep user_data and production keys out of fixture artifacts.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1295)

## Parent
[UAD-E17-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1274)

## Objective and scope
Deliver the change at the indicated path. Capture consistency point, migration version, encrypted backup digest, retention class and UTC times; keep user_data and production keys out of fixture artifacts.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Deliver the change at the indicated path. Capture consistency point, migration version, encrypted backup digest, retention class and UTC times; keep user_data and production keys out of fixture artifacts.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP18-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1318)

## Acceptance criteria
- [ ] Every successful backup has a verified, decryptable test manifest; failure leaves prior known-good snapshot intact.

## Testing requirements
- Back up disposable PostgreSQL, inject interrupted export and inspect the last retained manifest.

## Deliverables
- `ops/backup/backup-policy.yaml`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1295 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
