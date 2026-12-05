# UAD-E09 — Fleet and osquery Integration

## Description
Integrate authorized endpoint enrollment and queries. Capture permissioned hardware, software and system inventory, time and source metadata with explicit capability constraints.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/11)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Integrate authorized endpoint enrollment and queries. Capture permissioned hardware, software and system inventory, time and source metadata with explicit capability constraints.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Integrate authorized endpoint enrollment and queries. Capture permissioned hardware, software and system inventory, time and source metadata with explicit capability constraints.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E09-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/584)
- [UAD-E09-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/585)
- [UAD-E09-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/629)
- [UAD-E09-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/630)
- [UAD-E09-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/631)
- [UAD-E09-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/632)
- [UAD-E09-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/633)
- [UAD-E09-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/634)
- [UAD-E09-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/635)
- [UAD-E09-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/636)
- [UAD-E09-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/637)
- [UAD-E09-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/638)
- [UAD-E09-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/639)
- [UAD-E09-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/640)
- [UAD-E09-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/641)
- [UAD-E09-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/642)
- [UAD-E09-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/643)
- [UAD-E09-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/644)
- [UAD-E09-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/645)

## Acceptance criteria
- [ ] All 19 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the fleet and osquery integration deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `collectors/fleet`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/11 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
