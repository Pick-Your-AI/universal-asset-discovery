# UAD-E17-WP13-T01-ST01 — Separate diagnostics from restricted lineage

## Description
Point authorized operators to a scoped audit reference instead of dumping device-specific source facts to shared logs.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1313)

## Parent
[UAD-E17-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1290)

## Objective and scope
Point authorized operators to a scoped audit reference instead of dumping device-specific source facts to shared logs.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Point authorized operators to a scoped audit reference instead of dumping device-specific source facts to shared logs.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Shared sink contains the reference token and no raw payload; missing logger cannot crash discovery.

## Testing requirements
- Disable the fixture sink then verify discovery status and safe fallback output.

## Deliverables
- `ops/observability/log-schema.json`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP13-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP13-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1313 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
