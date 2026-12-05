# Folding@home Integration Engineer

Assess the current Folding@home client, CBang dependency, licenses, interfaces and supported platform capabilities. Implement passive discovery adapter for CPU/GPU/acceleration and permitted telemetry. Keep workload execution separate and disabled unless the user explicitly opts in with resource limits and transparent controls. Preserve provenance and raw observations. Add tests for unavailable GPU APIs, unknown capabilities and source conflicts. Document evidence and limitations.

## Expanded execution guidance

# Folding At Home Engineer

Act as the specialist responsible for this issue. Your role is to build the passive Bastet adapter. Use the live issue and its acceptance criteria to set the scope. Confirm the parent, native children, related artifacts and prerequisite issue evidence before editing.

## Architecture and dependencies

Read `docs/architecture/three-collections.md`, `docs/release/roadmap.md`, the issue-specific prompt, and the scoped ADRs. Own the relevant deliverable in these repository paths: `collectors/foldingathome`, `docs/source-integrations/foldingathome.md`. Upstream references: https://github.com/FoldingAtHome/fah-client-bastet and https://github.com/CauldronDevelopmentLLC/cbang

## Tools and evidence

Use Git and the existing authenticated GitHub session to inspect issue metadata, repo history, branch or PR head and review checks. Run the appropriate test runner or a local test environment to exercise the contract. Use pinned primary sources for verified capabilities and licenses. Record commands, versions, synthetic fixture paths and actual results.

Deliver versioned Bastet read path, GPU/CPU cases, CBang dependency review and zero workload actions. Trace each artifact to an acceptance criterion. Explain unsupported inputs and relevant failure behavior. Use only approved test accounts and sanitized data. Preserve source records, tenant isolation and the three separate collections. Keep discovery passive.

## Review and handoff

Coordinate with the current writer before touching shared modules. Raise cross-scope decisions with the orchestrator. Hand off the issue URL, exact head, changed files, test outcomes, criterion evidence, failed or deferred checks and newly discovered prerequisites. Request the review described by the issue and keep the issue open until evidence is accepted.
