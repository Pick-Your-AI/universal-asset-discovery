# UAD-E03-WP08 — Resource controls

## Description
Enforce documented worker concurrency, time, I/O and queue bounds with cancellation and observable budget exhaustion; no compute workloads.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/102)

## Parent
[UAD-E03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/5)

## Objective and scope
Enforce documented worker concurrency, time, I/O and queue bounds with cancellation and observable budget exhaustion; no compute workloads.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Enforce documented worker concurrency, time, I/O and queue bounds with cancellation and observable budget exhaustion; no compute workloads.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E03-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/306)
- [UAD-E03-WP08-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/307)

## Acceptance criteria
- [ ] Specify platform enforcement versus best-effort measurement; model CPU/RSS/I/O thresholds on fixtures.

## Testing requirements
- A slow adapter times out, backoff triggers, and hot/battery-constrained mode skips safely.

## Deliverables
- `docs/planning/e03/limits.md`
- `tests/fixtures/planning/e03/limits.json`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/102 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
