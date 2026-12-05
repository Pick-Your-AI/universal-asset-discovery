# UAD-E17-WP19 — Recovery automation

## Description
Validate digest and schema version before import, replay only an approved recovery-point log, and preserve tenant isolation and provenance.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1275)

## Parent
[UAD-E17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)

## Objective and scope
Validate digest and schema version before import, replay only an approved recovery-point log, and preserve tenant isolation and provenance.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Validate digest and schema version before import, replay only an approved recovery-point log, and preserve tenant isolation and provenance.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP19-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1296)

## Acceptance criteria
- [ ] A fixture recovery into a fresh database meets recorded RPO/RTO bounds and rejects wrong-key, corrupt, or non-scratch targets.

## Testing requirements
- Run backup/restore drill, verify roles and synthetic UUID/time/lineage parity, and time completion.

## Deliverables
- `ops/backup/restore-drill.md`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP19` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP19.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1275 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
