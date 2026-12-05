# UAD-E20-WP13-T01 — Define and verify support triage and intake checklist

## Description
Define escalation, consent-aware evidence intake, retention and support handover for failed collectors and installs. Use only disposable or synthetic evidence; do not grant operational approval.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1480)

## Parent
[UAD-E20-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1463)

## Objective and scope
Define escalation, consent-aware evidence intake, retention and support handover for failed collectors and installs. Use only disposable or synthetic evidence; do not grant operational approval.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define escalation, consent-aware evidence intake, retention and support handover for failed collectors and installs. Use only disposable or synthetic evidence; do not grant operational approval.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP13-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1509)
- [UAD-E20-WP13-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1510)

## Acceptance criteria
- [ ] Each incident ticket has product version, bounded redacted diagnostics, support owner and verified next step; devices or credentials are never requested.
- [ ] The support triage and intake checklist lists version and input digests, observed outcomes, owner, and explicit non-covered cases.

## Testing requirements
- Role-play a denied permission and old-client report with fictional identifiers; verify that an unsupported cause is not represented as a defect.

## Deliverables
- `docs/release/support.md`
- `tests/fixtures/release/e20-wp13/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP13-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP13-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1480 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
