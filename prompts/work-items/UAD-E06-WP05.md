# UAD-E06-WP05 — Benchmark normalization

## Description
Normalize already-existing measurements only; capture metric ID, unit, source/version, workload, device, conditions and observed time. Never trigger a measurement or treat FAH credit/BOINC throughput as interchangeable. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/407)

## Parent
[UAD-E06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/8)

## Objective and scope
Normalize already-existing measurements only; capture metric ID, unit, source/version, workload, device, conditions and observed time. Never trigger a measurement or treat FAH credit/BOINC throughput as interchangeable. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Normalize already-existing measurements only; capture metric ID, unit, source/version, workload, device, conditions and observed time. Never trigger a measurement or treat FAH credit/BOINC throughput as interchangeable. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E06-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/444)

## Acceptance criteria
- [ ] Comparable readings share metric/workload/unit semantics; unrecognized units and credit remain distinct with raw evidence.

## Testing requirements
- Replay fixture FLOP rates with scale factors, negative/NaN, old undated measurements, and incomparable credit values.

## Deliverables
- `docs/planning/initial-inventory/benchmark-normalization.md`
- `tests/fixtures/uad/initial-inventory/benchmark-normalization.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP05` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP05.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/407 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
