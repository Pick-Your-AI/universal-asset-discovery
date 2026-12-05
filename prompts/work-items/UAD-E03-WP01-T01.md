# UAD-E03-WP01-T01 — Implement the Collector plugin architecture deliverable

## Description
Define plugin metadata, capabilities, permission manifest, isolation and output validation; no implicit enrollment or generic remote execution. Implement the scoped behavior or versioned contract in packages/agent-runtime/collector-plugin-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/292)

## Parent
[UAD-E03-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/95)

## Objective and scope
Define plugin metadata, capabilities, permission manifest, isolation and output validation; no implicit enrollment or generic remote execution. Implement the scoped behavior or versioned contract in packages/agent-runtime/collector-plugin-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define plugin metadata, capabilities, permission manifest, isolation and output validation; no implicit enrollment or generic remote execution. Implement the scoped behavior or versioned contract in packages/agent-runtime/collector-plugin-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Specify a versioned descriptor and load/deny contract for a passive adapter.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Load a valid mock and reject undeclared permissions, duplicate ID and version mismatch.

## Deliverables
- `packages/agent-runtime/collector-plugin-architecture`
- `docs/planning/e03/plugins.md`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/292 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
