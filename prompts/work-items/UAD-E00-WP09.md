# UAD-E00-WP09 — Project manifest

## Description
Define machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never store secrets.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/52)

## Parent
[UAD-E00](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/2)

## Objective and scope
Define machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never store secrets.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never store secrets.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E00-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/166)
- [UAD-E00-WP09-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/167)

## Acceptance criteria
- [ ] Validate manifest against a schema and render human-readable planned-versus-observed diff.

## Testing requirements
- Reject duplicate stable keys, wrong repo and accidental live-mode defaults.

## Deliverables
- `docs/planning/e00/manifest.md`
- `tests/fixtures/planning/e00/manifest.json`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP09` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP09.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/52 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
