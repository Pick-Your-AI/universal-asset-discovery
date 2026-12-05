# UAD-E06-WP04-T01-ST01 — Build and validate the gpu-capability-normalization.json fixture

## Description
Create an executable data fixture for this planned fixture replay case with an expected result or refusal per input. Replay two same-model GPUs, iGPU, decimal GB versus GiB, missing vendor ID and backend reported without a device link.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/466)

## Parent
[UAD-E06-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/443)

## Objective and scope
Create an executable data fixture for this planned fixture replay case with an expected result or refusal per input. Replay two same-model GPUs, iGPU, decimal GB versus GiB, missing vendor ID and backend reported without a device link.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create an executable data fixture for this planned fixture replay case with an expected result or refusal per input. Replay two same-model GPUs, iGPU, decimal GB versus GiB, missing vendor ID and backend reported without a device link.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The fixture asserts the documented result or reason for each listed case: Integrated/discrete adapters remain distinct; unsupported backend stays unknown, and multiple GPUs are not collapsed by model label.

## Testing requirements
- Run the planned fixture replay harness locally against gpu-capability-normalization.json and retain case IDs, exact fixture digest, pass/refusal states and unexpected outputs.

## Deliverables
- `tests/fixtures/uad/initial-inventory/gpu-capability-normalization.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP04-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP04-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/466 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
