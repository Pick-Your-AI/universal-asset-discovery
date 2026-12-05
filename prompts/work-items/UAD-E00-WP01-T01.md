# UAD-E00-WP01-T01 — Specify GitHub organization and repository preflight: inputs, expected outputs and owner gates

## Description
Record organization policy, private visibility, repo name availability, collaborator roles, signing requirements and sanctioned Project owner; distinguish 404 from permission denial. Run read-only org/repo checks under viewer and owner fixtures; emit a signed-off policy checklist with unresolved cells explicit.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/150)

## Parent
[UAD-E00-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/44)

## Objective and scope
Record organization policy, private visibility, repo name availability, collaborator roles, signing requirements and sanctioned Project owner; distinguish 404 from permission denial. Run read-only org/repo checks under viewer and owner fixtures; emit a signed-off policy checklist with unresolved cells explicit.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record organization policy, private visibility, repo name availability, collaborator roles, signing requirements and sanctioned Project owner; distinguish 404 from permission denial. Run read-only org/repo checks under viewer and owner fixtures; emit a signed-off policy checklist with unresolved cells explicit.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Run read-only org/repo checks under viewer and owner fixtures; emit a signed-off policy checklist with unresolved cells explicit.

## Testing requirements
- Review the contract against this case: Permission denied and existing private repo fixtures never trigger creation.

## Deliverables
- `docs/planning/e00/preflight.md`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/150 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
