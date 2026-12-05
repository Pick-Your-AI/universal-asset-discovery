# UAD-E16-WP02-T01 — Specify security boundaries and service roles

## Description
Separate user_data from hardware_catalog and software_catalog; isolate ingestion, catalog maintenance, user APIs and release operations with least-privilege identities.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1156)

## Parent
[UAD-E16-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1140)

## Objective and scope
Separate user_data from hardware_catalog and software_catalog; isolate ingestion, catalog maintenance, user APIs and release operations with least-privilege identities.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Separate user_data from hardware_catalog and software_catalog; isolate ingestion, catalog maintenance, user APIs and release operations with least-privilege identities.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP02-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1185)
- [UAD-E16-WP02-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1186)

## Acceptance criteria
- [ ] Architecture identifies the only allowed path from a collector to tenant storage; neither catalog accepts device UUIDs or unit serials.

## Testing requirements
- Check a schema/role matrix against synthetic read, insert and catalog promotion examples.

## Deliverables
- `docs/security/architecture.md`
- `tests/fixtures/security/architecture.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP02-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP02-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1156 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
