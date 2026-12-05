# UAD-E03-WP17-T01 — Implement the Capability registration deliverable

## Description
Register platform, plugin version, permissions and observable source features before scheduling; never register workload capability by implication. Implement the scoped behavior or versioned contract in packages/agent-runtime/capability-registration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/346)

## Parent
[UAD-E03-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/111)

## Objective and scope
Register platform, plugin version, permissions and observable source features before scheduling; never register workload capability by implication. Implement the scoped behavior or versioned contract in packages/agent-runtime/capability-registration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Register platform, plugin version, permissions and observable source features before scheduling; never register workload capability by implication. Implement the scoped behavior or versioned contract in packages/agent-runtime/capability-registration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E03-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/292)
- [UAD-E03-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/294)
- [UAD-E03-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/344)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Build static+runtime capability manifest with explicit supported/unsupported/unknown and update rules.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Read denial, unsigned descriptor and opt-out fixtures create no false supported capability.

## Deliverables
- `packages/agent-runtime/capability-registration`
- `docs/planning/e03/registration.md`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP17-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP17-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/346 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
