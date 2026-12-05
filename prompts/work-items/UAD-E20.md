# UAD-E20 — Release, Operations and Long-Term Maintenance

## Description
Require accepted release evidence before graduation from phase gates through alpha, beta and production. Plan upgrades, rollback, incidents, dependency health and catalog maintenance.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/41)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Require accepted release evidence before graduation from phase gates through alpha, beta and production. Plan upgrades, rollback, incidents, dependency health and catalog maintenance.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Require accepted release evidence before graduation from phase gates through alpha, beta and production. Plan upgrades, rollback, incidents, dependency health and catalog maintenance.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1451)
- [UAD-E20-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1452)
- [UAD-E20-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1453)
- [UAD-E20-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1454)
- [UAD-E20-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1455)
- [UAD-E20-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1456)
- [UAD-E20-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1457)
- [UAD-E20-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1458)
- [UAD-E20-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1459)
- [UAD-E20-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1460)
- [UAD-E20-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1461)
- [UAD-E20-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1462)
- [UAD-E20-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1463)
- [UAD-E20-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1464)
- [UAD-E20-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1513)
- [UAD-E20-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1514)
- [UAD-E20-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1515)
- [UAD-E20-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1516)
- [UAD-E20-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1517)

## Acceptance criteria
- [ ] All 19 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the release, operations and long-term maintenance deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `docs/release`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/41 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
