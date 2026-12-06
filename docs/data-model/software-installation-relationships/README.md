# Software installation relationships (UAD-E02-WP09-T01, #249)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Builds on the user data model (#237; per-sighting rows in `user_data.software_installations`), the software catalog model (#241), canonical device identity (#243) and catalog identity resolution (#278).

- [`install_relationships.py`](install_relationships.py): reference model.
- [`test_install_relationships.py`](test_install_relationships.py): tests, including negative controls and an integration with the merged #278 resolver.
- [`install-links.json`](install-links.json): synthetic fixture (catalog ids from `tests/fixtures/planning/e02/software-catalog.json`).

## Install instances

An instance is one installation on one device as seen by one source, kept in `user_data`:

| Field | Meaning |
|---|---|
| key | tenant + device + source + package identity (canonical PURL, or the source's local key when no PURL is known) |
| `software_catalog_id` | release or product id from #278 when resolved to an entry that exists; otherwise `null` (`match_status: unmatched`) |
| `source_claim` | identity, name, raw version, os, arch as the source reported them |
| `first_seen`, `last_seen`, `ended_at` | sighting dates and end of the instance |
| `transitions` | every state change with its evidence (append-only) |
| `reinstall_of` | the earlier instance when a package comes back after an uninstall |

- Two versions on one device are two instances (the version is part of the PURL).
- Two sources reporting the same package keep separate instances; joining them is a later projection, not this record.
- A resolution naming a catalog entry that does not exist is refused; the catalog is never changed.
- A snapshot is validated in full before anything changes.

## Lifecycle by evidence

| Evidence | Effect |
|---|---|
| sighting | `installed` (new instance, or back to `installed`) |
| explicit uninstall event | `uninstalled` |
| full inventory from the same, accessible source that no longer lists it | `uninstalled` (`absent_from_full_inventory`) |
| source reports the inventory is inaccessible | `unverified`; never `uninstalled` |
| partial inventory | never ends an instance |
| report older than the instance's latest evidence (stale) | recorded as late; state and dates do not move back |

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/data-model/software-installation-relationships/
python3 -B docs/data-model/software-installation-relationships/install_relationships.py
```

Synthetic and in memory. No database.
