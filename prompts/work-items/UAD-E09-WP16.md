# UAD-E09-WP16 — Fleet device identity mapping

## Description
Map Fleet instance/team/host installation identities to tenant-local device UUID through authorized enrollment or verified binding; never trust hostname or hardware serial alone. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: E07 authorized enrollment/device UUID contract; test against an explicit synthetic binding.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/642)

## Parent
[UAD-E09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/11)

## Objective and scope
Map Fleet instance/team/host installation identities to tenant-local device UUID through authorized enrollment or verified binding; never trust hostname or hardware serial alone. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: E07 authorized enrollment/device UUID contract; test against an explicit synthetic binding.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map Fleet instance/team/host installation identities to tenant-local device UUID through authorized enrollment or verified binding; never trust hostname or hardware serial alone. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: E07 authorized enrollment/device UUID contract; test against an explicit synthetic binding.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E09-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/663)

## Acceptance criteria
- [ ] Deleted/re-enrolled hosts and shared names do not collapse; preexisting approved links survive refresh.

## Testing requirements
- Replay recycled host IDs, multi-server teams, tenant mismatch and unresolved bindings.

## Deliverables
- `docs/planning/fleet-osquery/fleet-device-identity-mapping.md`
- `tests/fixtures/uad/fleet-osquery/fleet-device-identity-mapping.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP16` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP16.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/642 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
