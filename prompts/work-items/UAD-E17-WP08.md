# UAD-E17-WP08 — Database deployment

## Description
Provision user_data, hardware_catalog and software_catalog for a pinned supported PostgreSQL release; separate application, migration and backup grants.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1264)

## Parent
[UAD-E17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)

## Objective and scope
Provision user_data, hardware_catalog and software_catalog for a pinned supported PostgreSQL release; separate application, migration and backup grants.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Provision user_data, hardware_catalog and software_catalog for a pinned supported PostgreSQL release; separate application, migration and backup grants.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1285)

## Acceptance criteria
- [ ] Bootstrap reruns cleanly; service roles cannot create schemas and hardware catalog has no device serial column.

## Testing requirements
- On a disposable database, inspect catalog grants and attempt known allowed/denied statements with fixture identities.

## Deliverables
- `deploy/postgres/bootstrap.sql`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1264 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
