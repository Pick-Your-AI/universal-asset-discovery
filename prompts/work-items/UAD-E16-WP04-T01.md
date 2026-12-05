# UAD-E16-WP04-T01 — Specify action-by-role policy

## Description
Define explicit permissions for enrollment, device ingest, tenant inventory read, consent administration, and catalog curation; derive tenant from trusted context.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1158)

## Parent
[UAD-E16-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1142)

## Objective and scope
Define explicit permissions for enrollment, device ingest, tenant inventory read, consent administration, and catalog curation; derive tenant from trusted context.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define explicit permissions for enrollment, device ingest, tenant inventory read, consent administration, and catalog curation; derive tenant from trusted context.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1189)
- [UAD-E16-WP04-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1190)

## Acceptance criteria
- [ ] Default deny applies to unlisted role/action pairs and scope mismatches.

## Testing requirements
- Table-test every declared permission with same-tenant positive and synthetic mismatched-scope negative controls.

## Deliverables
- `docs/security/authorization.md`
- `tests/fixtures/security/authorization.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1158 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
