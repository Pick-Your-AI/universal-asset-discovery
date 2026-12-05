# UAD-E06-WP10-T01 — Implement the Source confidence deliverable

## Description
Define per-field confidence and rationale from specificity, permission, freshness, version and independent corroboration; avoid elevating mutually derived sources or conflating unavailable with false. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/source-confidence. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/492)

## Parent
[UAD-E06-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/471)

## Objective and scope
Define per-field confidence and rationale from specificity, permission, freshness, version and independent corroboration; avoid elevating mutually derived sources or conflating unavailable with false. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/source-confidence. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define per-field confidence and rationale from specificity, permission, freshness, version and independent corroboration; avoid elevating mutually derived sources or conflating unavailable with false. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/source-confidence. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E06-WP10-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/535)

## Acceptance criteria
- [ ] Confidence can be explained from saved evidence; correlated duplicates do not raise confidence; unknown remains explicit.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in source-confidence.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Table-drive same-age conflict, copied source, stale exact identifier and permission denied to expected confidence tiers.

## Deliverables
- `tests/integration/compute/source-confidence`
- `docs/planning/initial-inventory/source-confidence.md`
- `tests/fixtures/uad/initial-inventory/source-confidence.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/492 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
