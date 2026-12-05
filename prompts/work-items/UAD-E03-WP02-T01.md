# UAD-E03-WP02-T01 — Implement the Common collector interface deliverable

## Description
Specify probe, collect, cancel and health with bounded typed results, context/deadline and explicit unsupported states. Implement the scoped behavior or versioned contract in packages/agent-runtime/common-collector-interface. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/294)

## Parent
[UAD-E03-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/96)

## Objective and scope
Specify probe, collect, cancel and health with bounded typed results, context/deadline and explicit unsupported states. Implement the scoped behavior or versioned contract in packages/agent-runtime/common-collector-interface. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify probe, collect, cancel and health with bounded typed results, context/deadline and explicit unsupported states. Implement the scoped behavior or versioned contract in packages/agent-runtime/common-collector-interface. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)
- [UAD-E03-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/292)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Create a minimal stub and shared contract fixtures for cancellation, backpressure and partial data.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Validate no side effects in probe and distinguish timeout from unsupported.

## Deliverables
- `packages/agent-runtime/common-collector-interface`
- `docs/planning/e03/interface.md`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP02-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP02-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/294 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
