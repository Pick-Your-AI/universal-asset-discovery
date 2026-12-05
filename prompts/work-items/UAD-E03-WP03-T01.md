# UAD-E03-WP03-T01 — Implement the Agent lifecycle deliverable

## Description
Define start, ready, drain, suspend and teardown, honoring stop or opt-out mid-batch and preserving allowed buffered data. Implement the scoped behavior or versioned contract in packages/agent-runtime/agent-lifecycle. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/296)

## Parent
[UAD-E03-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/97)

## Objective and scope
Define start, ready, drain, suspend and teardown, honoring stop or opt-out mid-batch and preserving allowed buffered data. Implement the scoped behavior or versioned contract in packages/agent-runtime/agent-lifecycle. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define start, ready, drain, suspend and teardown, honoring stop or opt-out mid-batch and preserving allowed buffered data. Implement the scoped behavior or versioned contract in packages/agent-runtime/agent-lifecycle. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E03-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/294)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Provide lifecycle state machine and deterministic interrupted restart recovery.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Test double start, cancel during I/O, drain crash and clean stop.

## Deliverables
- `packages/agent-runtime/agent-lifecycle`
- `docs/planning/e03/lifecycle.md`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/296 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
