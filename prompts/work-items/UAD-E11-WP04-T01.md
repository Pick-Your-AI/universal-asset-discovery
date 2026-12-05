# UAD-E11-WP04-T01 — Separate work/profile-scoped inventory and revocation

## Description
Separate work/profile-scoped inventory and revocation. Deliver the checked contract at docs/architecture/contracts/e11-04-android-work-profile.md and scope implementation or research evidence to collectors/android/work-profile/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/775)

## Parent
[UAD-E11-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/759)

## Objective and scope
Separate work/profile-scoped inventory and revocation. Deliver the checked contract at docs/architecture/contracts/e11-04-android-work-profile.md and scope implementation or research evidence to collectors/android/work-profile/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Separate work/profile-scoped inventory and revocation. Deliver the checked contract at docs/architecture/contracts/e11-04-android-work-profile.md and scope implementation or research evidence to collectors/android/work-profile/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E11-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/774)

## Task breakdown
- [UAD-E11-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/793)
- [UAD-E11-WP04-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/794)

## Acceptance criteria
- [ ] Same package name under personal and managed contexts produces distinct observations; profile removal invalidates only work scope

## Testing requirements
- Synthetic work and personal records, duplicate names and removed profile

## Deliverables
- `collectors/android/work-profile/`
- `docs/architecture/contracts/e11-04-android-work-profile.md`

## Agent role and prompt
[ANDROID_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/ANDROID_ENGINEER.md) · Prompt ID `UAD-E11-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/775 as ANDROID_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
