# UAD-E06-WP04-T01 — Implement the GPU capability normalization deliverable

## Description
Represent each enumerated GPU separately with vendor/device tuple where present, backend, memory unit and memory type; never assume shared RAM is dedicated VRAM or a driver API is available. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/gpu-capability-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/443)

## Parent
[UAD-E06-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/406)

## Objective and scope
Represent each enumerated GPU separately with vendor/device tuple where present, backend, memory unit and memory type; never assume shared RAM is dedicated VRAM or a driver API is available. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/gpu-capability-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Represent each enumerated GPU separately with vendor/device tuple where present, backend, memory unit and memory type; never assume shared RAM is dedicated VRAM or a driver API is available. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Implement the scoped behavior or versioned contract in tests/integration/compute/gpu-capability-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
- [UAD-E06-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/440)

## Task breakdown
- [UAD-E06-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/466)

## Acceptance criteria
- [ ] Integrated/discrete adapters remain distinct; unsupported backend stays unknown, and multiple GPUs are not collapsed by model label.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in gpu-capability-normalization.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay two same-model GPUs, iGPU, decimal GB versus GiB, missing vendor ID and backend reported without a device link.

## Deliverables
- `tests/integration/compute/gpu-capability-normalization`
- `docs/planning/initial-inventory/gpu-capability-normalization.md`
- `tests/fixtures/uad/initial-inventory/gpu-capability-normalization.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/443 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
