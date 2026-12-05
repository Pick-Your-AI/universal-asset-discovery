# UAD-E09-WP16-T01 — Implement the Fleet device identity mapping deliverable

## Description
Map Fleet instance/team/host installation identities to tenant-local device UUID through authorized enrollment or verified binding; never trust hostname or hardware serial alone. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: E07 authorized enrollment/device UUID contract; test against an explicit synthetic binding. Implement the scoped behavior or versioned contract in collectors/fleet/fleet-device-identity-mapping. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/663)

## Parent
[UAD-E09-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/642)

## Objective and scope
Map Fleet instance/team/host installation identities to tenant-local device UUID through authorized enrollment or verified binding; never trust hostname or hardware serial alone. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: E07 authorized enrollment/device UUID contract; test against an explicit synthetic binding. Implement the scoped behavior or versioned contract in collectors/fleet/fleet-device-identity-mapping. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map Fleet instance/team/host installation identities to tenant-local device UUID through authorized enrollment or verified binding; never trust hostname or hardware serial alone. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: E07 authorized enrollment/device UUID contract; test against an explicit synthetic binding. Implement the scoped behavior or versioned contract in collectors/fleet/fleet-device-identity-mapping. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
- [UAD-E09-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/650)

## Task breakdown
- [UAD-E09-WP16-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/685)

## Acceptance criteria
- [ ] Deleted/re-enrolled hosts and shared names do not collapse; preexisting approved links survive refresh.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in fleet-device-identity-mapping.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay recycled host IDs, multi-server teams, tenant mismatch and unresolved bindings.

## Deliverables
- `collectors/fleet/fleet-device-identity-mapping`
- `docs/planning/fleet-osquery/fleet-device-identity-mapping.md`
- `tests/fixtures/uad/fleet-osquery/fleet-device-identity-mapping.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP16-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP16-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/663 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
