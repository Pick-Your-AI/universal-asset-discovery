# UAD-E03-WP06-T01 — Implement the Software capability detection deliverable

## Description
Read only authorized app/package inventory and scope; distinguish inaccessible sources and aliases from removal. Implement the scoped behavior or versioned contract in packages/agent-runtime/software-capability-detection. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/302)

## Parent
[UAD-E03-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/100)

## Objective and scope
Read only authorized app/package inventory and scope; distinguish inaccessible sources and aliases from removal. Implement the scoped behavior or versioned contract in packages/agent-runtime/software-capability-detection. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Read only authorized app/package inventory and scope; distinguish inaccessible sources and aliases from removal. Implement the scoped behavior or versioned contract in packages/agent-runtime/software-capability-detection. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E03-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/298)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Build passive source adapter fixture for package, platform and installation occurrences.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Exercise duplicate entries, side-by-side versions and absent API without listing private user paths.

## Deliverables
- `packages/agent-runtime/software-capability-detection`
- `docs/planning/e03/software-detection.md`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/302 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
