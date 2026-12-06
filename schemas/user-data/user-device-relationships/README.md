# User-device relationships (UAD-E02-WP07-T01, #245)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on canonical device identity (#243). Sources: [three collections](../../../docs/architecture/three-collections.md), [user data](../../../docs/data-model/user-data.md).

- [`user_device_relationships.py`](user_device_relationships.py): reference model of the relationship ledger.
- [`test_user_device_relationships.py`](test_user_device_relationships.py): tests, including negative controls.

## What it models

Owner and authorized-observer **access** to a device's data, as an append-only log of grant and revocation events. This is separate from:
- inventory (devices, observations), which the ledger only reads and never changes;
- `user_data.device_associations` (#237, #1015), which records usage roles (primary, shared user, administrator), not data access.

## Relationship kinds and rules

| Rule | Detail |
|---|---|
| Tenant scope | A device belongs to one tenant. Grants, revocations, queries and audits happen in that tenant. Another tenant's device or relationship is reported as `UnknownDevice`, like a missing one. |
| Members only | Grants go to active tenant members (`NotAMember` otherwise). |
| One owner | At most one active `owner` per device (`OwnerExists`). Changing owners is `transfer_owner()`: revoke the old owner and grant the new one in one step. |
| Effective dates | Active from `granted_at` until `revoked_at`. `history_from` is the earliest observation time visible; it defaults to the grant time. Only the current owner may grant an observer earlier history, and never earlier than the owner's own `history_from`. A new owner after a transfer starts at the transfer time. |
| Visibility | Needs an active relationship and an active membership at query time. Returns observations of that tenant and device from `history_from` up to the query time. Revoked or former members see nothing. |
| Revocation | Appends a `revoked` event for that one relationship. It never deletes observations or touches other members' relationships. |
| History | `history()` lists all current and past relationships of a device; `audit()` lists all events (who, what, when, by whom, why) for the tenant only. |

## Proposed storage shape

One append-only table in `user_data`, alongside the merged tables in `database/user_data/tables/`: `device_access_events (tenant_id, event_id, relationship_id, device_id, member_id, kind, action, history_from, occurred_at, actor_member_id, reason)`, primary key `(tenant_id, event_id)`, foreign keys including `tenant_id` to `tenant_members` and `devices`, tenant row policy, no update or delete. Not included in this PR; the migration belongs with the data-plane owners.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/user-device-relationships/
python3 -B schemas/user-data/user-device-relationships/user_device_relationships.py tests/fixtures/planning/e02/user-device.json
```

Synthetic and in memory. No database.
