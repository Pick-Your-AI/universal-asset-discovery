# UAD-E17-WP13 — Logging

## Description
Record UTC timestamp, component, severity, error code and scoped correlation ID; exclude source payloads, device UUIDs, tenant IDs and secrets from shared ops logs.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1269)

## Parent
[UAD-E17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)

## Objective and scope
Record UTC timestamp, component, severity, error code and scoped correlation ID; exclude source payloads, device UUIDs, tenant IDs and secrets from shared ops logs.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record UTC timestamp, component, severity, error code and scoped correlation ID; exclude source payloads, device UUIDs, tenant IDs and secrets from shared ops logs.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1290)

## Acceptance criteria
- [ ] Log entries conform to schema and synthetic forbidden markers never appear, including exception paths.

## Testing requirements
- Produce malformed event and denied source cases with marker-bearing input; scan output.

## Deliverables
- `ops/observability/log-schema.json`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP13` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP13.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1269 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
