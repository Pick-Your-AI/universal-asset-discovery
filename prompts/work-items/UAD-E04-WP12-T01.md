# UAD-E04-WP12-T01 — Implement the Observation normalization deliverable

## Description
Map BOINC host, CPU/GPU and approved metadata to a typed envelope without inventing identity, timestamp or precision. Implement the scoped behavior or versioned contract in collectors/boinc/observation-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/370)

## Parent
[UAD-E04-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/124)

## Objective and scope
Map BOINC host, CPU/GPU and approved metadata to a typed envelope without inventing identity, timestamp or precision. Implement the scoped behavior or versioned contract in collectors/boinc/observation-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map BOINC host, CPU/GPU and approved metadata to a typed envelope without inventing identity, timestamp or precision. Implement the scoped behavior or versioned contract in collectors/boinc/observation-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
- [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)
- [UAD-E03-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/294)
- [UAD-E04-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/354)
- [UAD-E04-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/356)
- [UAD-E04-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/358)
- [UAD-E04-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/360)
- [UAD-E04-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/362)
- [UAD-E04-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/364)
- [UAD-E04-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/366)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Publish field mapping with source references, units and normalized synthetic records.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Replay mixed partial data and reject invalid type or reuse as unsupported.

## Deliverables
- `collectors/boinc/observation-normalization`
- `docs/planning/e04/normalize.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/370 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
