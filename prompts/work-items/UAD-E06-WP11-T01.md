# UAD-E06-WP11-T01 — Implement the Initial inventory generation deliverable

## Description
Render first device, CPU/GPU and compute inventory from reconciled views, with source links and times and optional catalog/benchmark facets; export synthetic-only reference output. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/initial-inventory-generation. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/493)

## Parent
[UAD-E06-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/472)

## Objective and scope
Render first device, CPU/GPU and compute inventory from reconciled views, with source links and times and optional catalog/benchmark facets; export synthetic-only reference output. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/initial-inventory-generation. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Render first device, CPU/GPU and compute inventory from reconciled views, with source links and times and optional catalog/benchmark facets; export synthetic-only reference output. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/initial-inventory-generation. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
- [UAD-E06-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/441)
- [UAD-E06-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/445)
- [UAD-E06-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/446)
- [UAD-E06-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/491)
- [UAD-E06-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/492)

## Task breakdown
- [UAD-E06-WP11-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/536)

## Acceptance criteria
- [ ] Deterministic report includes one row per authorized device, source evidence and explicit unavailable optional facets.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in initial-inventory-generation.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Golden JSON covers dual/single-source hosts, orphan observations, cross-tenant denial and out-of-order replays.

## Deliverables
- `tests/integration/compute/initial-inventory-generation`
- `docs/planning/initial-inventory/initial-inventory-generation.md`
- `tests/fixtures/uad/initial-inventory/initial-inventory-generation.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP11-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP11-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/493 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
