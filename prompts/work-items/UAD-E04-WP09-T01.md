# UAD-E04-WP09-T01 — Implement the Benchmark data collection deliverable

## Description
Read existing benchmark figures only if source exposes them safely; distinguish method, age, unit and missing values without launching a run. Implement the scoped behavior or versioned contract in collectors/boinc/benchmark-data-collection. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/364)

## Parent
[UAD-E04-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/121)

## Objective and scope
Read existing benchmark figures only if source exposes them safely; distinguish method, age, unit and missing values without launching a run. Implement the scoped behavior or versioned contract in collectors/boinc/benchmark-data-collection. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Read existing benchmark figures only if source exposes them safely; distinguish method, age, unit and missing values without launching a run. Implement the scoped behavior or versioned contract in collectors/boinc/benchmark-data-collection. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
- [UAD-E04-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/348)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Define passive metrics adapter and freshness policy, preserving origin and units.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Fixture covers stale score, disabled metrics and no benchmark execution even when absent.

## Deliverables
- `collectors/boinc/benchmark-data-collection`
- `docs/planning/e04/benchmarks.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP09-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP09-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/364 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
