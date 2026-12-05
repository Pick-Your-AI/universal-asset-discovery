# UAD-E11-WP10-T01 — Consume approved read-only Chrome Management reports

## Description
Consume approved read-only Chrome Management reports. Starting primary reference: https://developers.google.com/chrome/management; pin the exact platform/API version during implementation. Deliver the checked contract at docs/architecture/contracts/e11-10-chromeos-managed.md and scope implementation or research evidence to collectors/chromeos/managed/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/781)

## Parent
[UAD-E11-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/765)

## Objective and scope
Consume approved read-only Chrome Management reports. Starting primary reference: https://developers.google.com/chrome/management; pin the exact platform/API version during implementation. Deliver the checked contract at docs/architecture/contracts/e11-10-chromeos-managed.md and scope implementation or research evidence to collectors/chromeos/managed/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Consume approved read-only Chrome Management reports. Starting primary reference: https://developers.google.com/chrome/management; pin the exact platform/API version during implementation. Deliver the checked contract at docs/architecture/contracts/e11-10-chromeos-managed.md and scope implementation or research evidence to collectors/chromeos/managed/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP10-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/805)
- [UAD-E11-WP10-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/806)

## Acceptance criteria
- [ ] Model device, app and managed browser records separately; unmanaged ChromeOS and missing scopes reported unknown

## Testing requirements
- Fake administrator export pages, unsupported report and redacted identifiers

## Deliverables
- `collectors/chromeos/managed/`
- `docs/architecture/contracts/e11-10-chromeos-managed.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/781 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
