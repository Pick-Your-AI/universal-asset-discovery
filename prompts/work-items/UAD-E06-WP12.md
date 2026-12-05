# UAD-E06-WP12 — Phase-one acceptance testing

## Description
Run a fully offline matrix for both adapters and initial inventory, tracing each required input and stop behavior to a test and a qualified evidence level. Hand results to the separate release acceptance owner. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named gate: Dot 4 final Phase 1 acceptance remains separate; provide the synthetic inventory evidence and explicit qualification gaps only.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/473)

## Parent
[UAD-E06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/8)

## Objective and scope
Run a fully offline matrix for both adapters and initial inventory, tracing each required input and stop behavior to a test and a qualified evidence level. Hand results to the separate release acceptance owner. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named gate: Dot 4 final Phase 1 acceptance remains separate; provide the synthetic inventory evidence and explicit qualification gaps only.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run a fully offline matrix for both adapters and initial inventory, tracing each required input and stop behavior to a test and a qualified evidence level. Hand results to the separate release acceptance owner. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named gate: Dot 4 final Phase 1 acceptance remains separate; provide the synthetic inventory evidence and explicit qualification gaps only.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E06-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/494)

## Acceptance criteria
- [ ] Both synthetic adapter paths and negative cases covered; zero external traffic/work execution; OS/runtime qualification gaps listed, not counted as passes.

## Testing requirements
- Run replay matrix with fake IPC/control traps, version mismatch, consent denial/revocation, malformed input, and duplicate/late records.

## Deliverables
- `docs/planning/initial-inventory/phase-one-acceptance-testing.md`
- `tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP12` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP12.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/473 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
