# UAD-E13-WP04-T01 — Serve minimal self-profile and documented preference updates

## Description
Serve minimal self-profile and documented preference updates. Deliver the checked contract at docs/architecture/contracts/e13-04-users-profile.md and scope implementation or research evidence to services/api/users/profile/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/915)

## Parent
[UAD-E13-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/899)

## Objective and scope
Serve minimal self-profile and documented preference updates. Deliver the checked contract at docs/architecture/contracts/e13-04-users-profile.md and scope implementation or research evidence to services/api/users/profile/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Serve minimal self-profile and documented preference updates. Deliver the checked contract at docs/architecture/contracts/e13-04-users-profile.md and scope implementation or research evidence to services/api/users/profile/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E13-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)

## Task breakdown
- [UAD-E13-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/947)
- [UAD-E13-WP04-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/948)

## Acceptance criteria
- [ ] Permit only allowlisted own fields; exclude other tenant membership and credential information

## Testing requirements
- Synthetic users, stale edit version, hidden field write and forbidden cross-user fetch

## Deliverables
- `services/api/users/profile/`
- `docs/architecture/contracts/e13-04-users-profile.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/915 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
