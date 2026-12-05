# UAD-E13-WP03-T01 — Centralize endpoint and object authorization with deny-by-default policy

## Description
Centralize endpoint and object authorization with deny-by-default policy. Deliver the checked contract at docs/architecture/contracts/e13-03-auth-policy.md and scope implementation or research evidence to services/api/auth/policy/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)

## Parent
[UAD-E13-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/898)

## Objective and scope
Centralize endpoint and object authorization with deny-by-default policy. Deliver the checked contract at docs/architecture/contracts/e13-03-auth-policy.md and scope implementation or research evidence to services/api/auth/policy/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Centralize endpoint and object authorization with deny-by-default policy. Deliver the checked contract at docs/architecture/contracts/e13-03-auth-policy.md and scope implementation or research evidence to services/api/auth/policy/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E13-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/913)

## Task breakdown
- [UAD-E13-WP03-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/945)
- [UAD-E13-WP03-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/946)

## Acceptance criteria
- [ ] Role/action tests cover member, admin and enrolled collector; ownership never inferred from untrusted tenant hints

## Testing requirements
- Table-test policy with cross-tenant object UUID and stale membership

## Deliverables
- `services/api/auth/policy/`
- `docs/architecture/contracts/e13-03-auth-policy.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
