# UAD-E03 — Collector Framework and Agent Runtime

## Description
Provide versioned, capability-gated plugins with offline buffering, scoped credentials, signed updates, health and scheduled resource ceilings.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/5)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Provide versioned, capability-gated plugins with offline buffering, scoped credentials, signed updates, health and scheduled resource ceilings.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Provide versioned, capability-gated plugins with offline buffering, scoped credentials, signed updates, health and scheduled resource ceilings.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E03-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/95)
- [UAD-E03-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/96)
- [UAD-E03-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/97)
- [UAD-E03-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/98)
- [UAD-E03-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/99)
- [UAD-E03-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/100)
- [UAD-E03-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/101)
- [UAD-E03-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/102)
- [UAD-E03-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/103)
- [UAD-E03-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/104)
- [UAD-E03-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/105)
- [UAD-E03-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/106)
- [UAD-E03-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/107)
- [UAD-E03-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/108)
- [UAD-E03-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/109)
- [UAD-E03-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/110)
- [UAD-E03-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/111)

## Acceptance criteria
- [ ] All 17 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the collector framework and agent runtime deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `packages/agent-runtime`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/5 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
