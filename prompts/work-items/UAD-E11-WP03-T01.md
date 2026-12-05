# UAD-E11-WP03-T01 — Import approved Android Enterprise enrollment records in read-only mode

## Description
Import approved Android Enterprise enrollment records in read-only mode. Deliver the checked contract at docs/architecture/contracts/e11-03-android-enterprise.md and scope implementation or research evidence to collectors/android/enterprise/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/774)

## Parent
[UAD-E11-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/758)

## Objective and scope
Import approved Android Enterprise enrollment records in read-only mode. Deliver the checked contract at docs/architecture/contracts/e11-03-android-enterprise.md and scope implementation or research evidence to collectors/android/enterprise/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Import approved Android Enterprise enrollment records in read-only mode. Deliver the checked contract at docs/architecture/contracts/e11-03-android-enterprise.md and scope implementation or research evidence to collectors/android/enterprise/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP03-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/791)
- [UAD-E11-WP03-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/792)

## Acceptance criteria
- [ ] Map synthetic managed device refs and policy capabilities without importing personal apps; unavailable admin scopes fail closed

## Testing requirements
- Replay redacted pagination, retired enrollment and insufficient-scope mocks

## Deliverables
- `collectors/android/enterprise/`
- `docs/architecture/contracts/e11-03-android-enterprise.md`

## Agent role and prompt
[ANDROID_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/ANDROID_ENGINEER.md) · Prompt ID `UAD-E11-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/774 as ANDROID_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
