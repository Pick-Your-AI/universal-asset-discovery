# uad_identity: canonical device identity (UAD-E02-WP06-T01, #243)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on the user data model (#237): device UUIDs are unique across tenants and belong to one tenant.

Work-item path `packages/identity/canonical-device-identity` maps to this package (Python cannot import hyphenated folders). See [docs/planning/e02/device-id.md](../../docs/planning/e02/device-id.md).

## Rules

- **Server-issued, immutable UUID.** `DeviceRegistry.enroll()` issues the device UUID. It never changes and stays in one tenant. No UUID is issued twice, in any tenant, including retired and merged devices. A generator collision is skipped and logged as `uuid_collision_rejected`. After 8 collisions in a row, enrollment fails with `UuidExhausted`.
- **Opaque scoped source matches.** A source-local id (for example a BOINC host id) is stored only as HMAC-SHA256 over (tenant, source, local id) with a server secret. The raw id is never stored. The same local id in two tenants or two sources gives unrelated tokens.
- **No hardware fingerprinting.** No method takes hardware attributes, and no identity is derived from them.
- **Tenant isolation.** Every operation takes `tenant_id`. Another tenant's device is reported as `UnknownDevice`, so its existence does not leak. Merges across tenants are impossible.

## Lifecycle (each step is an append-only `IdentityEvent` with evidence)

| Operation | Behavior | Event |
|---|---|---|
| Enrollment | new server-issued UUID | `enrolled` (enrollment id) |
| Source binding | scoped token bound to the device; a token held by another active device in the tenant raises `SourceConflict` | `source_bound` (source, token) |
| Credential rotation | generation + 1; UUID unchanged | `credential_rotated` |
| Reinstall | the agent lost its credential, so it gets a new UUID. If its scoped source match belongs to an active device in the tenant, that device is recorded as a candidate. No automatic merge. | `enrolled`, `merge_candidate` |
| Reset (retire) | the UUID is retired for good; its source matches stop resolving; re-enrollment gets a new UUID | `retired` (reason) |
| Merge correction | needs an actor and evidence; both UUIDs stay; the merged device resolves to the survivor | `merged` |
| Undo merge | needs an actor and evidence; restores the merged device | `merge_undone` |

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_identity/tests/
PYTHONPATH=packages python3 -B -c 'from uad_identity import run_fixture; print(run_fixture("tests/fixtures/planning/e02/device-id.json") or "OK")'
```

Synthetic and in memory. No database: persistence of identities and events in `user_data` is later work.
