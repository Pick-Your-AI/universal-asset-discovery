# UAD-E09-WP04-T01 — Implement the osquery integration deliverable

## Description
Create a versioned adapter for approved recorded results or installed-in-sandbox osquery tables with explicit capabilities; only bounded allowlisted read statements. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/osquery-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)

## Parent
[UAD-E09-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/630)

## Objective and scope
Create a versioned adapter for approved recorded results or installed-in-sandbox osquery tables with explicit capabilities; only bounded allowlisted read statements. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/osquery-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create a versioned adapter for approved recorded results or installed-in-sandbox osquery tables with explicit capabilities; only bounded allowlisted read statements. Phase 2, after the Phase 1 passive inventory gate. Use mock REST and recorded osquery evidence only; no production endpoints, host scans, privileges or arbitrary execution. Capability is version/edition/OS/permission-specific. Implement the scoped behavior or versioned contract in collectors/osquery/osquery-integration. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
- [UAD-E09-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/606)

## Task breakdown
- [UAD-E09-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/673)

## Acceptance criteria
- [ ] Unsupported/privileged table represented as not collected; no custom scripts, arbitrary queries or collection of secrets.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in osquery-integration.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay table absent, permission denied, allowed table and synthetic disallowed query shape; inspect no extra open calls.

## Deliverables
- `collectors/osquery/osquery-integration`
- `docs/planning/fleet-osquery/osquery-integration.md`
- `tests/fixtures/uad/fleet-osquery/osquery-integration.json`

## Agent role and prompt
[OSQUERY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/OSQUERY_ENGINEER.md) · Prompt ID `UAD-E09-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651 as OSQUERY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
