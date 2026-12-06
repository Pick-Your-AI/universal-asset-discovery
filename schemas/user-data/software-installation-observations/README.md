# Software installation observations (1.0.0)

Per-device software install/upgrade/uninstall sightings with source
namespace, package, version/build/architecture, device and time, profile
scope (user vs system), and explicit partial-snapshot uncertainty. Explicit
removals are preserved separately from missing scan evidence: absence from
a partial scan never deletes or removes install state. user_data holds the
sightings plus an optional software-catalog link; catalog software
definitions are never duplicated inside user_data.

## Files

- `software_installation_observations.py` — the versioned contract: `SoftwareSighting`, `DeviceSoftwareLedger`, `validate_sighting`, `validate_document`, `load_document`, `find_catalog_definition_keys`.
- `test_software_installation_observations.py` — the table-driven suite over `tests/fixtures/uad/tenant-device/software-installation-observations.json`.
- `README.md` — this file.

## Semantics

- **Installation identity** is `(source_namespace, package, scope, architecture)`: coexisting architectures are distinct identities; an upgrade shares the identity it updates; an uninstall targets exactly one identity and leaves the others untouched.
- **Partial snapshots merge, never delete.** `snapshot(..., partial=True)` adds new sightings only; missing scan evidence never implies an uninstall. Full snapshots replace the device list.
- **Explicit removals are separate.** `explicit_removals(device_key)` returns the uninstall sightings; `current_installs(device_key)` folds events per identity in order.
- **Catalog pointers, not definitions.** `catalog_link` links to the software_catalog; definition keys (`name`, `vendor`, `description`, `license`, …) are rejected on sightings and documents (fail closed).
- **Uncertainty is explicit.** `partial_snapshot` and `unverified` default true-ish semantics; an upgrade sighting requires `previous_version` unless the snapshot is partial.

## Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/user-data/software-installation-observations/
```
