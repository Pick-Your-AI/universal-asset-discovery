# UAD-E06-WP12-T01 — Specify phase-one acceptance testing in phase-one-acceptance-testing.md

## Description
Run a fully offline matrix for both adapters and initial inventory, tracing each required input and stop behavior to a test and a qualified evidence level. Hand results to the separate release acceptance owner. Named gate: Dot 4 final Phase 1 acceptance remains separate; provide the synthetic inventory evidence and explicit qualification gaps only. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/494)

## Parent
[UAD-E06-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/473)

## Objective and scope
Run a fully offline matrix for both adapters and initial inventory, tracing each required input and stop behavior to a test and a qualified evidence level. Hand results to the separate release acceptance owner. Named gate: Dot 4 final Phase 1 acceptance remains separate; provide the synthetic inventory evidence and explicit qualification gaps only. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run a fully offline matrix for both adapters and initial inventory, tracing each required input and stop behavior to a test and a qualified evidence level. Hand results to the separate release acceptance owner. Named gate: Dot 4 final Phase 1 acceptance remains separate; provide the synthetic inventory evidence and explicit qualification gaps only. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
- [UAD-E06-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/440)
- [UAD-E06-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/493)
- [UAD-E06-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/444)
- [UAD-E06-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/447)

## Task breakdown
- [UAD-E06-WP12-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/537)

## Acceptance criteria
- [ ] Both synthetic adapter paths and negative cases covered; zero external traffic/work execution; OS/runtime qualification gaps listed, not counted as passes.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in phase-one-acceptance-testing.json.

## Testing requirements
- Run replay matrix with fake IPC/control traps, version mismatch, consent denial/revocation, malformed input, and duplicate/late records.

## Deliverables
- `docs/planning/initial-inventory/phase-one-acceptance-testing.md`
- `tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/494 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
