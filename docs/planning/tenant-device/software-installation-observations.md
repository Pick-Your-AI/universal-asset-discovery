# E07-WP11: Software Installation Observations

Contract for `UAD-E07-WP11-T01` ([#516](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/516)). Tracks per-device software install/upgrade/uninstall sightings with source namespace, package, version/build/architecture, device and time, profile scope (user vs system), and explicit partial-snapshot uncertainty. Explicit removals are preserved separately from missing scan evidence; source installations stay in `user_data` with optional links to the software catalog, and catalog software definitions are never duplicated inside `user_data`. Implementation: `schemas/user-data/software-installation-observations/software_installation_observations.py` (Python 3.12+ stdlib only). Test suite: `schemas/user-data/software-installation-observations/test_software_installation_observations.py`. Fixtures: `tests/fixtures/uad/tenant-device/software-installation-observations.json`.

## 1. Input contract

A document `{schema_version: "1.0.0", device_key, sightings: [sighting, ...]}` where each sighting is:

```json
{
  "sighting_id": "...", "source_namespace": "winget", "package": "...",
  "kind": "install|upgrade|uninstall", "scope": "user|system",
  "observed_at": "...", "version": null, "build": null, "architecture": "amd64",
  "previous_version": null, "catalog_link": "catalog/<key>|null",
  "partial_snapshot": false, "unverified": true, "provenance": ["..."]
}
```

Fail-closed rules: `kind`/`scope` must be known values; `upgrade` requires `previous_version` unless the snapshot is partial; sighting ids are unique per device; catalog definition keys (`name`, `vendor`, `publisher`, `description`, `license`, `license_url`, `homepage`, `website`, `download_url`, `category`) are rejected on sightings and documents — `catalog_link` is the only software-catalog reference inside `user_data`.

## 2. Output shape and semantics

- **Installation identity** is `(source_namespace, package, scope, architecture)`. Coexisting architectures are distinct identities; an upgrade updates the identity it was installed under; an uninstall targets exactly one identity.
- **`current_installs(device_key)`** folds events per identity in append order → `{identity: bool}`; `installed_identities` projects the installed set; `scope_stats` counts user vs system installs.
- **Explicit removals** (`explicit_removals`) return the uninstall sightings themselves, kept separate from scan evidence. Missing scan evidence never produces a removal.
- **Snapshots**: `snapshot(..., partial=True)` merges new sightings only — it never deletes sightings and never infers uninstalls; a full snapshot replaces the device list.
- Every sighting keeps `unverified`, `partial_snapshot` and its `provenance` chain explicit.

## 3. Fixture cases (`tests/fixtures/uad/tenant-device/software-installation-observations.json`)

| Case | Disposition |
| --- | --- |
| `sw-01-install-and-upgrade-replay` | install + upgrade replay onto one identity; scope stats `{user: 1, system: 0}`; no removals |
| `sw-02-coexisting-architectures` | amd64 + arm64 installs of the same package are two installed identities |
| `sw-03-partial-scan-infer-no-deletion` | partial snapshot adds `synthetic-tool-b`; `synthetic-tool-a` stays installed; no explicit removal; both sightings retained |
| `sw-04-explicit-uninstall-one-identity` | uninstall for amd64 removes only that identity; arm64 stays installed; the uninstall sighting is preserved |
| `sw-05-catalog-definition-refused` | `name`/`vendor`/`license` keys rejected (catalog definition keys not allowed) |
| `sw-06-upgrade-without-previous-refused-unless-partial` | upgrade without `previous_version` rejected; allowed when `partial_snapshot: true` |

## 4. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/user-data/software-installation-observations/
```

Runs the full table-driven suite offline on synthetic, tenant-scoped fixtures only. No DDL, authorization or retention policy is claimed by these tests — those boundaries are owned by the PostgreSQL/API owners.
