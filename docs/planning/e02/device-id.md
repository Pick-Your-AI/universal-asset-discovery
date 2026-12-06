# E02 planning: canonical device identity (#243, UAD-E02-WP06-T01)

Dependency: [UAD-E02-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/237) (user data model).

## Path mapping

| Work-item path | Delivered at | Why |
|---|---|---|
| `packages/identity/canonical-device-identity` | [`packages/uad_identity/`](../../../packages/uad_identity/README.md) | Python cannot import a folder with a hyphen in its name. The work-item folder keeps only a pointer README, no code. |

Import with `PYTHONPATH=packages`: `from uad_identity import DeviceRegistry`.

## Scope

Server-issued immutable tenant device UUIDs, opaque scoped source matches, no hardware fingerprinting, and the enrollment, rotation, reinstall, reset and merge-correction lifecycle with evidence. Out of scope: database persistence, the enrollment protocol and credentials themselves, and the observation envelope (#251).

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Enrollment, rotation, reinstall and merge-correction behavior with stable evidence | `packages/uad_identity/README.md` lifecycle table; `test_lifecycle_keeps_uuid_and_records_evidence` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/device-id.json`, 7 scenarios; `test_every_scenario_behaves_as_declared` |
| Two users on a shared host never conflate identity across tenants; reset; UUID collision | scenarios `shared-host-two-users-two-tenants`, `reset-retires-uuid`, `uuid-collision-retried`, `uuid-collision-exhausted` |

## Decisions for review

1. Reinstall issues a new UUID and only records a merge candidate. A person merges with evidence. No automatic matching.
2. Reset retires the UUID for good. It is never reissued.
3. Source-local ids are kept only as tenant- and source-scoped HMAC tokens. Rotating the server secret needs a re-keying plan (follow-up).

## Follow-up

- Persist devices, bindings and events in `user_data` (tables from #237).
- Server secret storage and rotation.
