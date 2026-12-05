# UAD-E04-WP11-T01 — Implement the BOINC RPC/API integration deliverable

## Description
Use version-scoped allowlist over approved local GUI RPC; validate framing, bounded XML parse, deadlines and reject mutation/remote endpoints. Keep credential handling out of fixture. Implement the scoped behavior or versioned contract in collectors/boinc/boinc-rpc-api-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/368)

## Parent
[UAD-E04-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/123)

## Objective and scope
Use version-scoped allowlist over approved local GUI RPC; validate framing, bounded XML parse, deadlines and reject mutation/remote endpoints. Keep credential handling out of fixture. Implement the scoped behavior or versioned contract in collectors/boinc/boinc-rpc-api-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Use version-scoped allowlist over approved local GUI RPC; validate framing, bounded XML parse, deadlines and reject mutation/remote endpoints. Keep credential handling out of fixture. Implement the scoped behavior or versioned contract in collectors/boinc/boinc-rpc-api-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
- [UAD-E04-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/348)
- [UAD-E04-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/352)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Implement read-only connector contract with fake framed replies and strict permitted message inventory.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Assert wrong version, truncated reply, unexpected opcode and zero outbound work-management messages.

## Deliverables
- `collectors/boinc/boinc-rpc-api-integration`
- `docs/planning/e04/rpc.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP11-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP11-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/368 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
