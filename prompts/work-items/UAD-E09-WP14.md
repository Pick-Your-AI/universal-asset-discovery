# UAD-E09-WP14 — Query scheduling

## Description
Apply interval, jitter, timeout, concurrency and on-battery rules per pack with fake clock support and immediate pause on revoked authorization; no live query as silent fallback. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/640)

## Parent
[UAD-E09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/11)

## Objective and scope
Apply interval, jitter, timeout, concurrency and on-battery rules per pack with fake clock support and immediate pause on revoked authorization; no live query as silent fallback. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Apply interval, jitter, timeout, concurrency and on-battery rules per pack with fake clock support and immediate pause on revoked authorization; no live query as silent fallback. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E09-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/661)

## Acceptance criteria
- [ ] Bounded dispatch and retry, no overlap per host/query, and oversize output is explicit failure rather than silently truncated success.

## Testing requirements
- Drive fake-clock burst, missed tick, service backoff, cancellation and offline host; count permitted synthetic dispatches.

## Deliverables
- `docs/planning/fleet-osquery/query-scheduling.md`
- `tests/fixtures/uad/fleet-osquery/query-scheduling.json`

## Agent role and prompt
[OSQUERY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/OSQUERY_ENGINEER.md) · Prompt ID `UAD-E09-WP14` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP14.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/640 as OSQUERY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
