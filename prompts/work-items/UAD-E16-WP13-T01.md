# UAD-E16-WP13-T01 — Define enforceable retention by data class

## Description
Specify retention clock and expiration for raw lineage, device observations, normalized catalog references, audit and backups; include holds and reprocessing.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1215)

## Parent
[UAD-E16-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1199)

## Objective and scope
Specify retention clock and expiration for raw lineage, device observations, normalized catalog references, audit and backups; include holds and reprocessing.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify retention clock and expiration for raw lineage, device observations, normalized catalog references, audit and backups; include holds and reprocessing.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP13-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1239)
- [UAD-E16-WP13-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1240)

## Acceptance criteria
- [ ] Every stored class has an owner, retention rule, clock and documented policy for expiry plus backups.

## Testing requirements
- Use a fake clock around expiry, hold release and late ingestion; compare exact affected IDs.

## Deliverables
- `docs/security/retention.md`
- `tests/fixtures/security/retention.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP13-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP13-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1215 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
