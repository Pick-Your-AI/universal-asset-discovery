# UAD-E13-WP07-T01 — Create, redeem and revoke single-use enrollment evidence

## Description
Create, redeem and revoke single-use enrollment evidence. Deliver the checked contract at docs/architecture/contracts/e13-07-enrollments-lifecycle.md and scope implementation or research evidence to services/api/enrollments/lifecycle/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/966)

## Parent
[UAD-E13-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/950)

## Objective and scope
Create, redeem and revoke single-use enrollment evidence. Deliver the checked contract at docs/architecture/contracts/e13-07-enrollments-lifecycle.md and scope implementation or research evidence to services/api/enrollments/lifecycle/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create, redeem and revoke single-use enrollment evidence. Deliver the checked contract at docs/architecture/contracts/e13-07-enrollments-lifecycle.md and scope implementation or research evidence to services/api/enrollments/lifecycle/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E13-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)

## Task breakdown
- [UAD-E13-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/985)
- [UAD-E13-WP07-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/986)

## Acceptance criteria
- [ ] Store token digest only; grant binds to intended tenant/device and expiry; revoke prevents subsequent auth

## Testing requirements
- Synthetic expired and racing redemptions, double use and explicit revoke

## Deliverables
- `services/api/enrollments/lifecycle/`
- `docs/architecture/contracts/e13-07-enrollments-lifecycle.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/966 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
