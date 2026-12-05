# UAD-E09-WP01-T01 — Specify fleet architecture assessment in fleet-architecture-assessment.md

## Description
Produce a source-pinned capability and deployment-options table for Fleet REST and direct osquery; distinguish edition, Fleet version, OS, management profile, permission and support status. Use Fleet REST docs and versioned schema sources. Named gate: Phase 1 acceptance owner; source and capability research can proceed in parallel before integrated Phase 2. Primary evidence: https://fleetdm.com/docs/api/rest-api and https://github.com/osquery/osquery/tree/master/specs ; pin the selected version and edition before making support claims. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/606)

## Parent
[UAD-E09-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/584)

## Objective and scope
Produce a source-pinned capability and deployment-options table for Fleet REST and direct osquery; distinguish edition, Fleet version, OS, management profile, permission and support status. Use Fleet REST docs and versioned schema sources. Named gate: Phase 1 acceptance owner; source and capability research can proceed in parallel before integrated Phase 2. Primary evidence: https://fleetdm.com/docs/api/rest-api and https://github.com/osquery/osquery/tree/master/specs ; pin the selected version and edition before making support claims. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Produce a source-pinned capability and deployment-options table for Fleet REST and direct osquery; distinguish edition, Fleet version, OS, management profile, permission and support status. Use Fleet REST docs and versioned schema sources. Named gate: Phase 1 acceptance owner; source and capability research can proceed in parallel before integrated Phase 2. Primary evidence: https://fleetdm.com/docs/api/rest-api and https://github.com/osquery/osquery/tree/master/specs ; pin the selected version and edition before making support claims. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E09-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/628)

## Acceptance criteria
- [ ] Every proposed inventory field has a source/permission status; unverified features remain unknown or deferred; no endpoint assumed live.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in fleet-architecture-assessment.json.

## Testing requirements
- Compare documented hosts/software variants and pinned osquery table metadata against fixture capability rows.

## Deliverables
- `docs/planning/fleet-osquery/fleet-architecture-assessment.md`
- `tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/606 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
