# UAD-E18 — Quality Assurance and Platform Compatibility

## Description
Verify contracts and cross-source inventory against representative sanitized data and real enrolled test devices. Exercise data boundaries, workloads, accessibility, performance and regressions.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/20)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Verify contracts and cross-source inventory against representative sanitized data and real enrolled test devices. Exercise data boundaries, workloads, accessibility, performance and regressions.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Verify contracts and cross-source inventory against representative sanitized data and real enrolled test devices. Exercise data boundaries, workloads, accessibility, performance and regressions.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1322)
- [UAD-E18-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1323)
- [UAD-E18-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1324)
- [UAD-E18-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1325)
- [UAD-E18-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1326)
- [UAD-E18-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1327)
- [UAD-E18-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1328)
- [UAD-E18-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1329)
- [UAD-E18-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1330)
- [UAD-E18-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1331)
- [UAD-E18-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1332)
- [UAD-E18-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1333)
- [UAD-E18-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1334)
- [UAD-E18-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1335)
- [UAD-E18-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1336)
- [UAD-E18-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1337)
- [UAD-E18-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1338)
- [UAD-E18-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1339)
- [UAD-E18-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1340)
- [UAD-E18-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1341)
- [UAD-E18-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1385)
- [UAD-E18-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1386)
- [UAD-E18-WP23](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1387)

## Acceptance criteria
- [ ] All 23 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the quality assurance and platform compatibility deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `tests`

## Agent role and prompt
[QA_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/QA_ENGINEER.md) · Prompt ID `UAD-E18` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/20 as QA_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
