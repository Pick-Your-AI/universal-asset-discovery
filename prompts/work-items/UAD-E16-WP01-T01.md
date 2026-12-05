# UAD-E16-WP01-T01 — Map assets and trust boundaries

## Description
Model enrollment, collection, ingestion, storage, administration, and release flows; mark tenant/device IDs, timestamps, and source evidence at each crossing without copying raw values.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1155)

## Parent
[UAD-E16-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1139)

## Objective and scope
Model enrollment, collection, ingestion, storage, administration, and release flows; mark tenant/device IDs, timestamps, and source evidence at each crossing without copying raw values.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model enrollment, collection, ingestion, storage, administration, and release flows; mark tenant/device IDs, timestamps, and source evidence at each crossing without copying raw values.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1183)
- [UAD-E16-WP01-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1184)

## Acceptance criteria
- [ ] Every flow has a trust boundary, an owner, a threat, a mitigation, and a residual risk decision.

## Testing requirements
- Review a fictional collector reconnect, tenant mismatch, and dormant integration path against the data-flow diagram.

## Deliverables
- `docs/security/threat-model.md`
- `tests/fixtures/security/threat-model.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1155 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
