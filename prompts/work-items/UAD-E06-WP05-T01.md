# UAD-E06-WP05-T01 — Implement the Benchmark normalization deliverable

## Description
Normalize already-existing measurements only; capture metric ID, unit, source/version, workload, device, conditions and observed time. Never trigger a measurement or treat FAH credit/BOINC throughput as interchangeable. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/benchmark-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/444)

## Parent
[UAD-E06-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/407)

## Objective and scope
Normalize already-existing measurements only; capture metric ID, unit, source/version, workload, device, conditions and observed time. Never trigger a measurement or treat FAH credit/BOINC throughput as interchangeable. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/benchmark-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Normalize already-existing measurements only; capture metric ID, unit, source/version, workload, device, conditions and observed time. Never trigger a measurement or treat FAH credit/BOINC throughput as interchangeable. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/benchmark-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
- [UAD-E06-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/440)

## Task breakdown
- [UAD-E06-WP05-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/467)

## Acceptance criteria
- [ ] Comparable readings share metric/workload/unit semantics; unrecognized units and credit remain distinct with raw evidence.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in benchmark-normalization.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay fixture FLOP rates with scale factors, negative/NaN, old undated measurements, and incomparable credit values.

## Deliverables
- `tests/integration/compute/benchmark-normalization`
- `docs/planning/initial-inventory/benchmark-normalization.md`
- `tests/fixtures/uad/initial-inventory/benchmark-normalization.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/444 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
