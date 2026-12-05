# UAD-E17-WP06-T01 — Document trust zones and component placement

## Description
Deliver the change at the indicated path. Map passive collector egress, ingestion, tenants, catalog, database and dashboard, including one-way trust boundaries and staging isolation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1283)

## Parent
[UAD-E17-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1262)

## Objective and scope
Deliver the change at the indicated path. Map passive collector egress, ingestion, tenants, catalog, database and dashboard, including one-way trust boundaries and staging isolation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Deliver the change at the indicated path. Map passive collector egress, ingestion, tenants, catalog, database and dashboard, including one-way trust boundaries and staging isolation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP06-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1306)

## Acceptance criteria
- [ ] Every connection has direction, owner, service identity, allowed destination and data classification; BOINC and Folding@home execution controls remain absent.

## Testing requirements
- Review synthetic passive observation flow and denied reverse-connection scenario against the topology.

## Deliverables
- `docs/architecture/deployment-topology.md`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1283 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
