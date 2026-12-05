# UAD-E04-WP01-T01 — Specify BOINC upstream architecture review: inputs, expected outputs and owner gates

## Description
Identify BOINC daemon, GUI RPC client and OS packaging at pinned revision; list documented host/status reads and exclude work controls. Build upstream cross-reference table against GUI RPC wiki and source dispatcher for one pinned version.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/348)

## Parent
[UAD-E04-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/112)

## Objective and scope
Identify BOINC daemon, GUI RPC client and OS packaging at pinned revision; list documented host/status reads and exclude work controls. Build upstream cross-reference table against GUI RPC wiki and source dispatcher for one pinned version.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Identify BOINC daemon, GUI RPC client and OS packaging at pinned revision; list documented host/status reads and exclude work controls. Build upstream cross-reference table against GUI RPC wiki and source dispatcher for one pinned version.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Build upstream cross-reference table against GUI RPC wiki and source dispatcher for one pinned version.

## Testing requirements
- Review the contract against this case: Reviewer traces each candidate field and verifies deny-by-default RPC mapping with synthetic traffic.

## Deliverables
- `docs/planning/e04/upstream.md`

## Agent role and prompt
[BOINC_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/BOINC_ENGINEER.md) · Prompt ID `UAD-E04-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/348 as BOINC_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
