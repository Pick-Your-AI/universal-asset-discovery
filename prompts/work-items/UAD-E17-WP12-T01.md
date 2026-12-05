# UAD-E17-WP12-T01 — Publish a configuration-bound static dashboard manifest

## Description
Deliver the change at the indicated path. Bind content hashes and API compatibility range without bundling tenant data or secrets; use stable cache policy for index and immutable hashed assets.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1289)

## Parent
[UAD-E17-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1268)

## Objective and scope
Deliver the change at the indicated path. Bind content hashes and API compatibility range without bundling tenant data or secrets; use stable cache policy for index and immutable hashed assets.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Deliver the change at the indicated path. Bind content hashes and API compatibility range without bundling tenant data or secrets; use stable cache policy for index and immutable hashed assets.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP12-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1312)

## Acceptance criteria
- [ ] A documented preview route loads exact candidate assets; stale cached HTML does not expose incompatible asset/API combinations.

## Testing requirements
- Serve fixture releases A and B with a mock stale index and representative deep link.

## Deliverables
- `deploy/dashboard/rollout.yaml`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1289 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
