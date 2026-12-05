# UAD-E09-WP07-T01 — Implement the Installed software inventory deliverable

## Description
Read permitted source package/app metadata using documented versioned interface; support source, package identity, installed version and architecture without collecting user file paths. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/fleet/installed-software-inventory. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/654)

## Parent
[UAD-E09-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/633)

## Objective and scope
Read permitted source package/app metadata using documented versioned interface; support source, package identity, installed version and architecture without collecting user file paths. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/fleet/installed-software-inventory. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Read permitted source package/app metadata using documented versioned interface; support source, package identity, installed version and architecture without collecting user file paths. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/fleet/installed-software-inventory. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
- [UAD-E09-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/650)
- [UAD-E09-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)
- [UAD-E09-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)

## Task breakdown
- [UAD-E09-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/676)

## Acceptance criteria
- [ ] Normalized installations distinguish source ecosystems and partial reads never mark software absent.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in installed-software-inventory.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Fixture same name RPM and Flatpak, versions differing by epoch, per-user path bait and missing architecture.

## Deliverables
- `collectors/fleet/installed-software-inventory`
- `docs/planning/fleet-osquery/installed-software-inventory.md`
- `tests/fixtures/uad/fleet-osquery/installed-software-inventory.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/654 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
