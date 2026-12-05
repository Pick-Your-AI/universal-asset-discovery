# UAD-E16-WP12-T01 — Specify security audit records and protected access

## Description
Record actor category, action, tenant scope, outcome and observed/ingested timestamps for authentication, consent, exports, deletion and admin changes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1214)

## Parent
[UAD-E16-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1198)

## Objective and scope
Record actor category, action, tenant scope, outcome and observed/ingested timestamps for authentication, consent, exports, deletion and admin changes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record actor category, action, tenant scope, outcome and observed/ingested timestamps for authentication, consent, exports, deletion and admin changes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP12-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1237)
- [UAD-E16-WP12-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1238)

## Acceptance criteria
- [ ] Every security-sensitive operation has a documented event type and restricted reader; payload omits credentials and raw source bodies.

## Testing requirements
- Append fictional events and verify ordering, event ID deduplication and denial visibility.

## Deliverables
- `docs/security/audit.md`
- `tests/fixtures/security/audit.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1214 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
