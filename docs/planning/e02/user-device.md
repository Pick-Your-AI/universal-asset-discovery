# E02 planning: user-device relationships (#245, UAD-E02-WP07-T01)

Dependency: [UAD-E02-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/243) (canonical device identity). Deliverable: [`schemas/user-data/user-device-relationships/`](../../../schemas/user-data/user-device-relationships/README.md).

## Scope

Scoped owner and authorized-observer relationships, with audited grants and revocations, kept apart from inventory records. Out of scope: the storage migration, usage roles (`device_associations`, #237/#1015), authorization of the API that calls this, consent (#518).

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Effective dates | README "Effective dates"; scenarios `owner-and-observer-history-windows`, `owner-may-grant-earlier-history`, `ownership-transfer-preserves-history`, `guards` (membership ended) |
| Historical visibility without returning unrelated account data | observers start at their grant; new owners start at the transfer; scenarios above; `cross-tenant-isolation`, `previous-tenant-not-exposed` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/user-device.json`, 7 scenarios; `test_every_scenario_behaves_as_declared` |
| Testing requirement: revoke doesn't delete another member's authorized data or expose previous tenants | `test_revoke_keeps_other_members_data_and_hides_previous_tenants` (scenarios `revoke-keeps-other-members-and-data`, `cross-tenant-isolation`, `previous-tenant-not-exposed`); every scenario also checks that observations are unchanged |

## Decisions for review

1. Access relationships are a separate append-only log, not columns on `device_associations`.
2. One active owner; ownership changes only by transfer.
3. A new owner does not see the previous owner's period by default.
4. Former members and revoked relationships see nothing; the history stays for auditors.

## Follow-up

- Migration for `device_access_events` in `database/user_data/tables/`.
- Who may read `audit()` (auditor role) in the API authorization work.
