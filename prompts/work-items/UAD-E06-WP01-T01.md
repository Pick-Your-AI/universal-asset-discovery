# UAD-E06-WP01-T01 — Implement the BOINC and Folding@home adapter integration deliverable

## Description
Wire an already-running BOINC client’s approved GUI RPC read surface and a separately verified FAH version-specific read surface into the same offline replay; keep endpoint and command allowlists separate. Use upstream BOINC GUI RPC docs and FAH v8.5 guide/source at the reviewed revision; treat undocumented or unavailable methods as unsupported. Discovery never starts clients, attaches a project, changes settings, or executes work. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named source contract gates: foundation collector contract and Dot 1’s BOINC/FAH version, permission and licensing research. Offline stub work is independent of operator access. Any later workload requires separate informed opt-in and CPU/GPU, time and thermal/resource limits. Primary evidence: https://boinc.berkeley.edu/gui_rpc.php and https://foldingathome.org/guides/ ; pin source/protocol revisions before admitting a read operation. Implement the scoped behavior or versioned contract in tests/integration/compute/boinc-and-folding-home-adapter-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/440)

## Parent
[UAD-E06-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/146)

## Objective and scope
Wire an already-running BOINC client’s approved GUI RPC read surface and a separately verified FAH version-specific read surface into the same offline replay; keep endpoint and command allowlists separate. Use upstream BOINC GUI RPC docs and FAH v8.5 guide/source at the reviewed revision; treat undocumented or unavailable methods as unsupported. Discovery never starts clients, attaches a project, changes settings, or executes work. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named source contract gates: foundation collector contract and Dot 1’s BOINC/FAH version, permission and licensing research. Offline stub work is independent of operator access. Any later workload requires separate informed opt-in and CPU/GPU, time and thermal/resource limits. Primary evidence: https://boinc.berkeley.edu/gui_rpc.php and https://foldingathome.org/guides/ ; pin source/protocol revisions before admitting a read operation. Implement the scoped behavior or versioned contract in tests/integration/compute/boinc-and-folding-home-adapter-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Wire an already-running BOINC client’s approved GUI RPC read surface and a separately verified FAH version-specific read surface into the same offline replay; keep endpoint and command allowlists separate. Use upstream BOINC GUI RPC docs and FAH v8.5 guide/source at the reviewed revision; treat undocumented or unavailable methods as unsupported. Discovery never starts clients, attaches a project, changes settings, or executes work. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named source contract gates: foundation collector contract and Dot 1’s BOINC/FAH version, permission and licensing research. Offline stub work is independent of operator access. Any later workload requires separate informed opt-in and CPU/GPU, time and thermal/resource limits. Primary evidence: https://boinc.berkeley.edu/gui_rpc.php and https://foldingathome.org/guides/ ; pin source/protocol revisions before admitting a read operation. Implement the scoped behavior or versioned contract in tests/integration/compute/boinc-and-folding-home-adapter-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
- [UAD-E04-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/370)
- [UAD-E05-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/432)
- [UAD-E05-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/426)

## Task breakdown
- [UAD-E06-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/463)

## Acceptance criteria
- [ ] Two versioned adapter envelopes or explicit unavailable results; zero mutating calls, process starts, work-unit requests, or secret fields.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in boinc-and-folding-home-adapter-integration.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay approved BOINC host info, FAH status, client absent, access denied, missing v8 contract, and an unknown field; outbound/control traps stay empty.

## Deliverables
- `tests/integration/compute/boinc-and-folding-home-adapter-integration`
- `docs/planning/initial-inventory/boinc-and-folding-home-adapter-integration.md`
- `tests/fixtures/uad/initial-inventory/boinc-and-folding-home-adapter-integration.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/440 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
