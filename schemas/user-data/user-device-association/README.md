# User-device association (UAD-E07-WP07-T01, #512)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on user accounts (#497) and device registration (#499). Related: user-device relationships (#245, data access) and the `device_associations` table (#237, #1015).

- [`user_device_association.py`](user_device_association.py): association ledger.
- [`test_user_device_association.py`](test_user_device_association.py): tests, including negative controls and an integration with the real #497 and #499 services.

## Model

Users and devices are joined by **time-bounded, tenant-local association records** with a role and grant lineage, not by one mutable owner column.

Record: `association_id`, `tenant_id`, `device_uuid`, `account_id`, `role`, `granted_by`, `granted_at`, `reason`, `revoked_at`, `revoked_by`, `revoke_reason`, `re_grant_of`.

| Rule | Detail |
|---|---|
| Roles | `primary_user`, `shared_user`, `administrator` (the roles of #237) |
| Concurrent associations | several accounts and roles at once, each grant its own record; at most one active `primary_user` per device and one active grant per account, device and role |
| Grant preconditions | the account is `active` (#497) and the device `registered` (#499) in the same tenant; a reason is given; the grantor is a tenant owner or admin, or holds an active `administrator` grant on the device |
| Cross-tenant | another tenant's device UUID is refused exactly like an unknown one (`UnknownDevice`); other tenants cannot revoke |
| Revoke | ends one grant with actor, reason and time; deletes nothing; other grants, association history and the device's own history are unchanged |
| Re-grant | a new record whose `re_grant_of` points to the revoked one; `lineage()` walks the chain |

Associations describe use of a device. Who may see the device's data (owner and observer) is the separate relationship contract (#245).

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/user-device-association/
python3 -B schemas/user-data/user-device-association/user_device_association.py
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
