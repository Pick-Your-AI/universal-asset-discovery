# UAD-E11-WP08-T01 — Qualify supervised enrollment capabilities for exact query and OS

## Description
Qualify supervised enrollment capabilities for exact query and OS. Deliver the checked contract at docs/architecture/contracts/e11-08-apple-supervised.md and scope implementation or research evidence to collectors/apple/supervised/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/779)

## Parent
[UAD-E11-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/763)

## Objective and scope
Qualify supervised enrollment capabilities for exact query and OS. Deliver the checked contract at docs/architecture/contracts/e11-08-apple-supervised.md and scope implementation or research evidence to collectors/apple/supervised/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Qualify supervised enrollment capabilities for exact query and OS. Deliver the checked contract at docs/architecture/contracts/e11-08-apple-supervised.md and scope implementation or research evidence to collectors/apple/supervised/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E11-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/778)

## Task breakdown
- [UAD-E11-WP08-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/801)
- [UAD-E11-WP08-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/802)

## Acceptance criteria
- [ ] Authoritative permission record selects supervised-only fields when enrollment proves it; unknown supervision fails closed

## Testing requirements
- Synthetic supervised/unmanaged/unverified enrollment and revocation

## Deliverables
- `collectors/apple/supervised/`
- `docs/architecture/contracts/e11-08-apple-supervised.md`

## Agent role and prompt
[APPLE_MDM_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/APPLE_MDM_ENGINEER.md) · Prompt ID `UAD-E11-WP08-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP08-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/779 as APPLE_MDM_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
