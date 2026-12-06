# Device Resources: Enrolled Devices and Scoped Status (`UAD-E13-WP06-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/api/devices/resources/`](../../../../services/api/devices/resources/).

## 1. Purpose

List enrolled devices and their scoped last observation/status. Devices are
identified by immutable device UUID, never by display name; lists are
tenant-scoped and paginated with an opaque, tenant-bound cursor.

## 2. Device status

`DeviceResourceService` derives each device's `status` from its last
observation:

| Status | Meaning |
| --- | --- |
| `unobserved` | Enrolled but has no observation |
| `online` | Last observation is within the freshness window |
| `offline` | Last observation is stale (older than `STALE_AFTER_SECONDS`) |

A missing `observed_at` counts as `unobserved` — it is never copied from
`ingested_at`.

## 3. Identity and ownership

- **UUID references:** a device is keyed by `device_id` (immutable UUID).
  Two tenants with the same display name are distinct devices; the service
  never conflates them.
- **No silent ownership moves:** binding a device UUID already enrolled to
  another tenant is refused (`UAD_REQ_DEVICE_UUID_REBOUND`).
- **Deleted enrollment:** an enrollment in a deleted/revoked/expired state is
  excluded from the list.

## 4. Scoped last observation

Each `DeviceSummary` carries the device's `last_observation` as a scoped
canonical envelope (observation id, timestamps, normalized facts). Raw
payloads are never served by this API.

## 5. Tenant-bound cursors

`list_devices(tenant_id, cursor, limit, now)` returns
`{cursor, next_cursor, items[]}` using the E13 opaque signed cursor
(`pagination.encode_cursor` / `decode_cursor`) bound to resource `devices` and
the tenant. A cursor presented against a different tenant fails closed.

## 6. Synthetic verification

The fixture [`services/api/devices/resources/devices-resources-fixtures.json`](../../../../services/api/devices/resources/devices-resources-fixtures.json)
covers two tenant lists, a shared display name, a stale device, and a deleted
enrollment, verified by
[`test_api_devices_resources.py`](../../../../services/api/devices/resources/test_api_devices_resources.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/devices/resources/
```

## 7. Dependencies

- **#914 (Enrollment lifecycle)** — supplies the enrollment records and statuses.
- **#499 (Device UUID)** — supplies the immutable device UUID binding.
