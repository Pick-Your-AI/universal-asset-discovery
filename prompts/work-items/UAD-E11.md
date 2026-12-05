# UAD-E11 — Mobile and Extended Platform Collectors

## Description
Verify and implement scoped inventory for mobile, desktop and extended platforms using platform-specific APIs and enrollment modes, evidenced permissions and a capability matrix.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Verify and implement scoped inventory for mobile, desktop and extended platforms using platform-specific APIs and enrollment modes, evidenced permissions and a capability matrix.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Verify and implement scoped inventory for mobile, desktop and extended platforms using platform-specific APIs and enrollment modes, evidenced permissions and a capability matrix.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/713)
- [UAD-E11-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/757)
- [UAD-E11-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/758)
- [UAD-E11-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/759)
- [UAD-E11-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/760)
- [UAD-E11-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/761)
- [UAD-E11-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/762)
- [UAD-E11-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/763)
- [UAD-E11-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/764)
- [UAD-E11-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/765)
- [UAD-E11-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/766)
- [UAD-E11-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/767)
- [UAD-E11-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/768)
- [UAD-E11-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/769)
- [UAD-E11-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/770)
- [UAD-E11-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/771)
- [UAD-E11-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/772)
- [UAD-E11-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/821)
- [UAD-E11-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/822)
- [UAD-E11-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/823)
- [UAD-E11-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/824)
- [UAD-E11-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/825)
- [UAD-E11-WP23](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/826)
- [UAD-E11-WP24](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/827)
- [UAD-E11-WP25](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/828)
- [UAD-E11-WP26](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/829)
- [UAD-E11-WP27](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/830)
- [UAD-E11-WP28](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/831)
- [UAD-E11-WP29](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/832)

## Acceptance criteria
- [ ] All 29 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the mobile and extended platform collectors deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `docs/platform-support`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
