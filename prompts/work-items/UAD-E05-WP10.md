# UAD-E05-WP10 — Client telemetry

## Description
Define allowlisted status metadata from authorized endpoints only; exclude donor/account identity, raw work units, project data and credentials.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/138)

## Parent
[UAD-E05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/7)

## Objective and scope
Define allowlisted status metadata from authorized endpoints only; exclude donor/account identity, raw work units, project data and credentials.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define allowlisted status metadata from authorized endpoints only; exclude donor/account identity, raw work units, project data and credentials.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E05-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/424)
- [UAD-E05-WP10-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/425)

## Acceptance criteria
- [ ] Map observable health/status to minimal safe fields; retain minimized synthetic raw lineage hash.

## Testing requirements
- Redaction fixture blocks accidental donor IDs, project names and tokens.

## Deliverables
- `docs/planning/e05/telemetry.md`
- `tests/fixtures/planning/e05/telemetry.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP10` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP10.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/138 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
