# UAD-E16-WP18-T01 — Record compatibility and unresolved license intake

## Description
Distinguish declared, detected and concluded license per component/version/platform; preserve source references and require authorized approval for uncertainty.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1220)

## Parent
[UAD-E16-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1204)

## Objective and scope
Distinguish declared, detected and concluded license per component/version/platform; preserve source references and require authorized approval for uncertainty.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Distinguish declared, detected and concluded license per component/version/platform; preserve source references and require authorized approval for uncertainty.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP18-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1249)
- [UAD-E16-WP18-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1250)

## Acceptance criteria
- [ ] Missing or conflicting license evidence produces unknown/hold, not a permissive default.

## Testing requirements
- Evaluate synthetic permissive, conflicting dual-expression, and missing-text cases.

## Deliverables
- `docs/security/licenses.md`
- `tests/fixtures/security/licenses.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E16-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1220 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
