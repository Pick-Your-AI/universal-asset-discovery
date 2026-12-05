# UAD-E19 — Documentation and Agent Prompt System

## Description
Publish issue-linked execution prompts, reusable roles, handoff practice and authoritative documentation for the architecture, development, deployment and operations.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/40)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Publish issue-linked execution prompts, reusable roles, handoff practice and authoritative documentation for the architecture, development, deployment and operations.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Publish issue-linked execution prompts, reusable roles, handoff practice and authoritative documentation for the architecture, development, deployment and operations.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E19-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1388)
- [UAD-E19-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1389)
- [UAD-E19-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1390)
- [UAD-E19-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1391)
- [UAD-E19-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1392)
- [UAD-E19-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1393)
- [UAD-E19-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1394)
- [UAD-E19-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1395)
- [UAD-E19-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1396)
- [UAD-E19-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1397)
- [UAD-E19-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1398)
- [UAD-E19-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1399)
- [UAD-E19-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1400)
- [UAD-E19-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1401)
- [UAD-E19-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1402)
- [UAD-E19-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1403)
- [UAD-E19-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1404)
- [UAD-E19-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1405)
- [UAD-E19-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1406)
- [UAD-E19-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1449)
- [UAD-E19-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1450)

## Acceptance criteria
- [ ] All 21 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the documentation and agent prompt system deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `prompts`

## Agent role and prompt
[DOCUMENTATION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DOCUMENTATION_ENGINEER.md) · Prompt ID `UAD-E19` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E19.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/40 as DOCUMENTATION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
