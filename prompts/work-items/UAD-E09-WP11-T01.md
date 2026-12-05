# UAD-E09-WP11-T01 — Implement the User account discovery deliverable

## Description
Keep local-user discovery optional and privacy minimized; classify local/service categories or counts without collecting names, home paths, email or account secrets unless separately scoped and approved. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/user-account-discovery. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/658)

## Parent
[UAD-E09-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/637)

## Objective and scope
Keep local-user discovery optional and privacy minimized; classify local/service categories or counts without collecting names, home paths, email or account secrets unless separately scoped and approved. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/user-account-discovery. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Keep local-user discovery optional and privacy minimized; classify local/service categories or counts without collecting names, home paths, email or account secrets unless separately scoped and approved. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/user-account-discovery. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
- [UAD-E09-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)
- [UAD-E09-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)

## Task breakdown
- [UAD-E09-WP11-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/680)

## Acceptance criteria
- [ ] Default discovery emits no personal identifiers, and unverifiable classification remains unknown.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in user-account-discovery.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Use synthetic system/service/regular users and malformed hive fixture with denied permission; inspect redactions.

## Deliverables
- `collectors/osquery/user-account-discovery`
- `docs/planning/fleet-osquery/user-account-discovery.md`
- `tests/fixtures/uad/fleet-osquery/user-account-discovery.json`

## Agent role and prompt
[OSQUERY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/OSQUERY_ENGINEER.md) · Prompt ID `UAD-E09-WP11-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP11-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/658 as OSQUERY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
