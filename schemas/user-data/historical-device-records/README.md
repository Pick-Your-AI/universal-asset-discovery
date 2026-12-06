# Historical device records (UAD-E07-WP19-T01, #524)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on device observations (#514, used for observation admission and storage) and verified deletion (#522, whose principal tombstones it honours). Follows device registration (#499) and user-device association (#512).

- [`historical_device_records.py`](historical_device_records.py): bitemporal device history.
- [`test_historical_device_records.py`](test_historical_device_records.py): tests, including negative controls.

## Two times per event

Every event has a valid time (`effective_at`: when it was true) and a transaction time (`recorded_at`: when the platform learned it). Events are appended with non-decreasing `recorded_at` and never edited.

## Events

| Kind | Content | Rules |
|---|---|---|
| `registered`, `suspended`, `reactivated` | actor, reason | every registration decision is on record |
| `revoked`, `retired`, `replaced` (`new_device`) | actor, reason | terminal: an event effective after them is refused, even if it arrives late; `replaced` retires the device and registers `new_device`, which `replaces` it |
| `renamed` | tenant-local `label` | |
| `association_granted` / `association_revoked` | `grant_id`, account, role | a revoked grant is never revived; a late duplicate grant is refused |
| `observation` | `principal_id`, #514 observation | admitted through the #514 store (UTC times, corrections, quarantine) |
| `principal_deleted` | `principal_id`, `deletion_request_id` | the #522 tombstone of a deleted principal |

## As-of views

`as_of(device, valid_at, known_at)` uses only events recorded by `known_at`, replayed in valid-time order (ties by `recorded_at`, then `event_id`), so:

- a late event changes answers only from its `recorded_at` on; earlier `known_at` answers never change;
- status, label, associations, `replaced_by` / `replaces` and the decisions so far are reported;
- observations count only while the device was registered; others are kept and counted as `outside_registration`; corrections replace what they supersede.

`timeline(device, known_at)` lists the events in valid-time order.

## Deleted principals

A deleted principal is hidden in **every** view, past and present: associations show `<deleted principal>`, the timeline masks the account, and the principal's observations are left out. Other principals' data is unchanged.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/historical-device-records/
python3 -B schemas/user-data/historical-device-records/historical_device_records.py
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
