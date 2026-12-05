# UAD-E20-WP12-T01 — Define and verify release observation dashboard contract

## Description
Tie release monitoring to ingestion lag, error rate, staleness, consent failures and schema compatibility without per-device labels. Use only disposable or synthetic evidence; do not grant operational approval.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1479)

## Parent
[UAD-E20-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1462)

## Objective and scope
Tie release monitoring to ingestion lag, error rate, staleness, consent failures and schema compatibility without per-device labels. Use only disposable or synthetic evidence; do not grant operational approval.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Tie release monitoring to ingestion lag, error rate, staleness, consent failures and schema compatibility without per-device labels. Use only disposable or synthetic evidence; do not grant operational approval.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP12-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1507)
- [UAD-E20-WP12-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1508)

## Acceptance criteria
- [ ] Each metric has a window, threshold, owner and linked runbook; payloads, UUIDs and private inventory are never emitted.
- [ ] The release observation dashboard contract lists version and input digests, observed outcomes, owner, and explicit non-covered cases.

## Testing requirements
- Inject synthetic counter spikes and overdue sources; assert alerts identify the component and cannot disclose fixture sensitive strings.

## Deliverables
- `docs/release/monitoring.md`
- `tests/fixtures/release/e20-wp12/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1479 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
