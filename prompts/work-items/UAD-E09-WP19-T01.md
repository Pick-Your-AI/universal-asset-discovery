# UAD-E09-WP19-T01 — Specify integration testing in integration-testing.md

## Description
Qualify fake Fleet REST and recorded osquery fixture pipeline end to end with no device action. Report actual test tiers separately from OS/edition/managed-fleet acceptance. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/666)

## Parent
[UAD-E09-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/645)

## Objective and scope
Qualify fake Fleet REST and recorded osquery fixture pipeline end to end with no device action. Report actual test tiers separately from OS/edition/managed-fleet acceptance. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Qualify fake Fleet REST and recorded osquery fixture pipeline end to end with no device action. Report actual test tiers separately from OS/edition/managed-fleet acceptance. Document the input contract and expected output with one synthetic example and its error/status semantics. Planned paths are proposals, not existing code. Publish no real records.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
- [UAD-E09-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/653)
- [UAD-E09-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/654)
- [UAD-E09-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/655)
- [UAD-E09-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/656)
- [UAD-E09-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/657)
- [UAD-E09-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/658)
- [UAD-E09-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/659)
- [UAD-E09-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/660)
- [UAD-E09-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/661)
- [UAD-E09-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/665)

## Task breakdown
- [UAD-E09-WP19-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/688)

## Acceptance criteria
- [ ] Suite proves safe paths for sync, provenance, unsupported permissions and identity isolation; lists untested runtime claims explicitly.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in integration-testing.json.

## Testing requirements
- Run no-egress harness with fake API, malformed/redacted rows, partition/retry, revocation and tenant isolation. Assert no mutating endpoints touched.

## Deliverables
- `docs/planning/fleet-osquery/integration-testing.md`
- `tests/fixtures/uad/fleet-osquery/integration-testing.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP19-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP19-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/666 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
