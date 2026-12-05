# UAD-E17 — DevOps, Deployment and Observability

## Description
Create reproducible environments and releases, database deployment, CI, structured observability, capacity checks and backup and recovery automation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Create reproducible environments and releases, database deployment, CI, structured observability, capacity checks and backup and recovery automation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create reproducible environments and releases, database deployment, CI, structured observability, capacity checks and backup and recovery automation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1257)
- [UAD-E17-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1258)
- [UAD-E17-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1259)
- [UAD-E17-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1260)
- [UAD-E17-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1261)
- [UAD-E17-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1262)
- [UAD-E17-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1263)
- [UAD-E17-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1264)
- [UAD-E17-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1265)
- [UAD-E17-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1266)
- [UAD-E17-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1267)
- [UAD-E17-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1268)
- [UAD-E17-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1269)
- [UAD-E17-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1270)
- [UAD-E17-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1271)
- [UAD-E17-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1272)
- [UAD-E17-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1273)
- [UAD-E17-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1274)
- [UAD-E17-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1275)
- [UAD-E17-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1276)
- [UAD-E17-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1277)
- [UAD-E17-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1321)

## Acceptance criteria
- [ ] All 22 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the devops, deployment and observability deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `infrastructure`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
