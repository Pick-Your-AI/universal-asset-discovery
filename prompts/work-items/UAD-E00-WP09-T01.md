# UAD-E00-WP09-T01 — Specify Project manifest: inputs, expected outputs and owner gates

## Description
Define machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never store secrets. Validate manifest against a schema and render human-readable planned-versus-observed diff.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/166)

## Parent
[UAD-E00-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/52)

## Objective and scope
Define machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never store secrets. Validate manifest against a schema and render human-readable planned-versus-observed diff.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never store secrets. Validate manifest against a schema and render human-readable planned-versus-observed diff.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E00-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/158)
- [UAD-E00-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/160)
- [UAD-E00-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/162)
- [UAD-E00-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/164)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Validate manifest against a schema and render human-readable planned-versus-observed diff.

## Testing requirements
- Review the contract against this case: Reject duplicate stable keys, wrong repo and accidental live-mode defaults.

## Deliverables
- `docs/planning/e00/manifest.md`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP09-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP09-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/166 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
