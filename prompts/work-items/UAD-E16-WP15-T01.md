# UAD-E16-WP15-T01 — Define artifact vulnerability scan and triage gates

## Description
Scan authorized build artifacts and container inventory with pinned scanners and provenance; use synthetic findings to verify dispositions, not vulnerability reproduction.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1217)

## Parent
[UAD-E16-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1201)

## Objective and scope
Scan authorized build artifacts and container inventory with pinned scanners and provenance; use synthetic findings to verify dispositions, not vulnerability reproduction.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Scan authorized build artifacts and container inventory with pinned scanners and provenance; use synthetic findings to verify dispositions, not vulnerability reproduction.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1243)
- [UAD-E16-WP15-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1244)

## Acceptance criteria
- [ ] Reports identify artifact digest, scanner/rules revision, severity and exception expiry; unknown scan coverage can’t count as pass.

## Testing requirements
- Submit a synthetic result with missing coverage and confirm blocked release state.

## Deliverables
- `docs/security/vulnerability-scanning.md`
- `tests/fixtures/security/vulnerability-scanning.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1217 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
