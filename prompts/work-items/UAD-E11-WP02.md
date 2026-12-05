# UAD-E11-WP02 — Android native API integration

## Description
Build API-level capability registry for package visibility, build fields and restricted identifiers. Starting primary reference: https://developer.android.com/training/package-visibility; pin the exact platform/API version during implementation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/757)

## Parent
[UAD-E11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)

## Objective and scope
Build API-level capability registry for package visibility, build fields and restricted identifiers. Starting primary reference: https://developer.android.com/training/package-visibility; pin the exact platform/API version during implementation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Build API-level capability registry for package visibility, build fields and restricted identifiers. Starting primary reference: https://developer.android.com/training/package-visibility; pin the exact platform/API version during implementation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/773)

## Acceptance criteria
- [ ] Each field reports available, restricted or unsupported with API-level evidence; use app-scoped enrollment UUID, not restricted serial/IMEI

## Testing requirements
- Matrix tests for target SDK changes, denied permissions and platform exceptions

## Deliverables
- `collectors/android/platform/`
- `docs/architecture/contracts/e11-02-android-platform.md`
- `tests/fixtures/uad/e11/android/platform/`
- `tests/contracts/uad/e11/android/platform/`

## Agent role and prompt
[ANDROID_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/ANDROID_ENGINEER.md) · Prompt ID `UAD-E11-WP02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/757 as ANDROID_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
