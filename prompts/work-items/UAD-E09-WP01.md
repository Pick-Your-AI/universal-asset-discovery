# UAD-E09-WP01 — Fleet architecture assessment

## Description
Produce a source-pinned capability and deployment-options table for Fleet REST and direct osquery; distinguish edition, Fleet version, OS, management profile, permission and support status. Use Fleet REST docs and versioned schema sources. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: Phase 1 acceptance owner; source and capability research can proceed in parallel before integrated Phase 2. Primary evidence: https://fleetdm.com/docs/api/rest-api and https://github.com/osquery/osquery/tree/master/specs ; pin the selected version and edition before making support claims.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/584)

## Parent
[UAD-E09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/11)

## Objective and scope
Produce a source-pinned capability and deployment-options table for Fleet REST and direct osquery; distinguish edition, Fleet version, OS, management profile, permission and support status. Use Fleet REST docs and versioned schema sources. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: Phase 1 acceptance owner; source and capability research can proceed in parallel before integrated Phase 2. Primary evidence: https://fleetdm.com/docs/api/rest-api and https://github.com/osquery/osquery/tree/master/specs ; pin the selected version and edition before making support claims.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Produce a source-pinned capability and deployment-options table for Fleet REST and direct osquery; distinguish edition, Fleet version, OS, management profile, permission and support status. Use Fleet REST docs and versioned schema sources. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Named gate: Phase 1 acceptance owner; source and capability research can proceed in parallel before integrated Phase 2. Primary evidence: https://fleetdm.com/docs/api/rest-api and https://github.com/osquery/osquery/tree/master/specs ; pin the selected version and edition before making support claims.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E09-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/606)

## Acceptance criteria
- [ ] Every proposed inventory field has a source/permission status; unverified features remain unknown or deferred; no endpoint assumed live.

## Testing requirements
- Compare documented hosts/software variants and pinned osquery table metadata against fixture capability rows.

## Deliverables
- `docs/planning/fleet-osquery/fleet-architecture-assessment.md`
- `tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/584 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
