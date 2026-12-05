# UAD-E09-WP06 — Hardware inventory

## Description
Extract allowed hardware product facts from recorded fixtures and tenant-scoped Fleet host detail or eligible osquery tables. Keep typed units and separate product identifiers from prohibited raw asset identifiers. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/632)

## Parent
[UAD-E09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/11)

## Objective and scope
Extract allowed hardware product facts from recorded fixtures and tenant-scoped Fleet host detail or eligible osquery tables. Keep typed units and separate product identifiers from prohibited raw asset identifiers. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Extract allowed hardware product facts from recorded fixtures and tenant-scoped Fleet host detail or eligible osquery tables. Keep typed units and separate product identifiers from prohibited raw asset identifiers. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E09-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/653)

## Acceptance criteria
- [ ] Host results map to a device UUID or quarantine; hardware facts link to lineaged observations, not new global products.

## Testing requirements
- Replay missing CPU model, SKU mismatch, partial hardware and serial column excluded before persistence.

## Deliverables
- `docs/planning/fleet-osquery/hardware-inventory.md`
- `tests/fixtures/uad/fleet-osquery/hardware-inventory.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP06` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP06.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/632 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
