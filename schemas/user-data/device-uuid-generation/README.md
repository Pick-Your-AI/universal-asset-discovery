# Device UUID generation (UAD-E07-WP06-T01, #500)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on the organization and tenant model (#496). Works with canonical device identity (#243, `packages/uad_identity/`) and device enrollment (#498).

- [`device_uuid_generation.py`](device_uuid_generation.py): the UUID issuer and its provenance records.
- [`test_device_uuid_generation.py`](test_device_uuid_generation.py): tests, including negative controls and a #243 integration.

## Generation

- **Randomness:** bits come only from the OS cryptographic source (`secrets.token_bytes`). Tests inject fixed bytes to force collisions; the provenance records which source was used (`os_csprng` or `injected_test_source`).
- **Versions:** version 4 by default. Version 7 is optional for index locality: its first 48 bits are the generation time in milliseconds (RFC 9562), which says when it was made but nothing about the device. Name-based versions 3 and 5 are never made.
- **No derived material:** only `tenant_id`, `request_id` and `replaces` are read from a request. Serial numbers, MAC addresses, SMBIOS data, host names and owners are ignored, so they cannot reach the UUID. UUIDs live in `user_data` and never go to the shared catalogs.

## Identity state

| Situation | Result |
|---|---|
| new request | new UUID; provenance `{device_uuid, tenant_id, request_id, uuid_version, generator, generated_at, attempts, rejected_collisions, replaces}` |
| authorized retry (same tenant, same `request_id`) | the same UUID and unchanged provenance |
| candidate already issued (any tenant) | discarded and redrawn, up to `max_attempts` (default 4) |
| all attempts collide | `CollisionLimit`; no UUID assigned |
| replacement (`replaces` an issued UUID in the same tenant) | new UUID naming the old one; the old record is not edited; a UUID can be replaced once |
| `replaces` from another tenant, or a missing `request_id` | refused |

An issued UUID is never issued again. `lineage()` walks `replaces` from the newest UUID back.

`DeviceUuidIssuer.factory` can be passed to the #243 `DeviceRegistry` as its `uuid_factory`.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/device-uuid-generation/
python3 -B schemas/user-data/device-uuid-generation/device_uuid_generation.py
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
