# UAD-E09-WP05-T01 — Implement the Query pack architecture deliverable

## Description
Define versioned allowlisted queries with selected columns, supported OS, stability, sensitivity/consent owner, interval/budget and retention purpose; default deny unknown tables and fields. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/query-pack-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)

## Parent
[UAD-E09-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/631)

## Objective and scope
Define versioned allowlisted queries with selected columns, supported OS, stability, sensitivity/consent owner, interval/budget and retention purpose; default deny unknown tables and fields. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/query-pack-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define versioned allowlisted queries with selected columns, supported OS, stability, sensitivity/consent owner, interval/budget and retention purpose; default deny unknown tables and fields. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/query-pack-architecture. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
- [UAD-E09-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)

## Task breakdown
- [UAD-E09-WP05-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/674)

## Acceptance criteria
- [ ] Every query has a reviewable purpose, fixture and bound; never ship SELECT * or implicit privilege change.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in query-pack-architecture.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Lint sample packs with secret-like columns, broad match, invalid platform, duplicate ID and disabled query fixture.

## Deliverables
- `collectors/osquery/query-pack-architecture`
- `docs/planning/fleet-osquery/query-pack-architecture.md`
- `tests/fixtures/uad/fleet-osquery/query-pack-architecture.json`

## Agent role and prompt
[OSQUERY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/OSQUERY_ENGINEER.md) · Prompt ID `UAD-E09-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652 as OSQUERY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
