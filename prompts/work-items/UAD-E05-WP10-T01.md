# UAD-E05-WP10-T01 — Implement the Client telemetry deliverable

## Description
Define allowlisted status metadata from authorized endpoints only; exclude donor/account identity, raw work units, project data and credentials. Implement the scoped behavior or versioned contract in collectors/foldingathome/client-telemetry. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/424)

## Parent
[UAD-E05-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/138)

## Objective and scope
Define allowlisted status metadata from authorized endpoints only; exclude donor/account identity, raw work units, project data and credentials. Implement the scoped behavior or versioned contract in collectors/foldingathome/client-telemetry. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define allowlisted status metadata from authorized endpoints only; exclude donor/account identity, raw work units, project data and credentials. Implement the scoped behavior or versioned contract in collectors/foldingathome/client-telemetry. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/384)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Map observable health/status to minimal safe fields; retain minimized synthetic raw lineage hash.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Redaction fixture blocks accidental donor IDs, project names and tokens.

## Deliverables
- `collectors/foldingathome/client-telemetry`
- `docs/planning/e05/telemetry.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/424 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
