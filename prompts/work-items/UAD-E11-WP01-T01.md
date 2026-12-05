# UAD-E11-WP01-T01 — Collect current-profile observations with PackageManager and Build via a permission-aware adapter

## Description
Collect current-profile observations with PackageManager and Build via a permission-aware adapter. Deliver the checked contract at docs/architecture/contracts/e11-01-android-collector.md and scope implementation or research evidence to collectors/android/collector/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/734)

## Parent
[UAD-E11-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/713)

## Objective and scope
Collect current-profile observations with PackageManager and Build via a permission-aware adapter. Deliver the checked contract at docs/architecture/contracts/e11-01-android-collector.md and scope implementation or research evidence to collectors/android/collector/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Collect current-profile observations with PackageManager and Build via a permission-aware adapter. Deliver the checked contract at docs/architecture/contracts/e11-01-android-collector.md and scope implementation or research evidence to collectors/android/collector/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/755)
- [UAD-E11-WP01-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/756)

## Acceptance criteria
- [ ] Synthetic local package/build snapshot → envelope with provenance and capability status; invisible apps remain unknown and never imply uninstall

## Testing requirements
- Fixture: empty visible list, denied query, same package in another profile, API unavailable

## Deliverables
- `collectors/android/collector/`
- `docs/architecture/contracts/e11-01-android-collector.md`

## Agent role and prompt
[ANDROID_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/ANDROID_ENGINEER.md) · Prompt ID `UAD-E11-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/734 as ANDROID_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
