# UAD-E11-WP18-T01 — Map owner-authorized read-only SNMPv3 MIB observations from test transport

## Description
Map owner-authorized read-only SNMPv3 MIB observations from test transport. Deliver the checked contract at docs/architecture/contracts/e11-18-network-snmp.md and scope implementation or research evidence to collectors/network/snmp/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/841)

## Parent
[UAD-E11-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/821)

## Objective and scope
Map owner-authorized read-only SNMPv3 MIB observations from test transport. Deliver the checked contract at docs/architecture/contracts/e11-18-network-snmp.md and scope implementation or research evidence to collectors/network/snmp/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map owner-authorized read-only SNMPv3 MIB observations from test transport. Deliver the checked contract at docs/architecture/contracts/e11-18-network-snmp.md and scope implementation or research evidence to collectors/network/snmp/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E11-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/788)

## Task breakdown
- [UAD-E11-WP18-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/861)
- [UAD-E11-WP18-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/862)

## Acceptance criteria
- [ ] Accept approved system and entity fields from configured devices; read-only scope, no sets/sweeps, no secret fields

## Testing requirements
- Mocked transport success, timeout, unknown object and unauthorized endpoint without real network

## Deliverables
- `collectors/network/snmp/`
- `docs/architecture/contracts/e11-18-network-snmp.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/841 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
