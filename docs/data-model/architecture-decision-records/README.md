# Architecture Decision Records Contract (`uad.architecture-decision-records.v1`)

Registry for E02 architecture decisions: schema split (three collections), passive-only discovery boundary, tenant UUID, provenance and idempotency.

- **Lifecycle**: `draft -> proposed -> accepted | rejected`; `accepted -> superseded`. Rejected and superseded are terminal.
- **Open decisions**: acceptance requires named owners and approvers; decisions stay open until named owners agree.
- **Complete records**: alternatives, consequences, migration cost, approval fields and reversibility are mandatory.
- **Immutability**: accepted, rejected and superseded records cannot be edited; replacement happens only through a new superseding record.
- **Cross-links**: references to `docs/architecture/three-collections.md` and the passive discovery ADR resolve; unresolved targets are recorded as dependencies with an owner and fail the schema-contract cross-check.

Artifacts:

- [Reference module](adr_registry.py) — stdlib registry and fixture replayer.
- [Tests](test_adr_registry.py) — replay and invariant tests, including loading the existing `docs/adrs/*.md` statuses.
- [Synthetic fixture](../../../tests/fixtures/planning/e02/adrs.json) — 19 cases.
- [Planning specification](../../planning/e02/adrs.md).
