# UAD-E16-WP16-T01 — Define lock-bound dependency checking

## Description
Capture resolved dependencies, transitive scope, advisory provenance and update workflow without calling live systems in fixtures.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1218)

## Parent
[UAD-E16-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1202)

## Objective and scope
Capture resolved dependencies, transitive scope, advisory provenance and update workflow without calling live systems in fixtures.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Capture resolved dependencies, transitive scope, advisory provenance and update workflow without calling live systems in fixtures.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP16-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1245)
- [UAD-E16-WP16-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1246)

## Acceptance criteria
- [ ] Every shipped lock set has an exact digest and pinned advisory snapshot reference; unresolved scans stay visible.

## Testing requirements
- Check fabricated lock graphs with duplicate versions and distinct production versus development scopes.

## Deliverables
- `docs/security/dependency-scanning.md`
- `tests/fixtures/security/dependency-scanning.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP16-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP16-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1218 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
