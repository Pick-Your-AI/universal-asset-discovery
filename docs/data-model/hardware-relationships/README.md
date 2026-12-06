# Hardware relationships (UAD-E02-WP08-T01, #247)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Builds on the user data model (#237), the hardware catalog model (#239), canonical device identity (#243) and catalog identity resolution (#278).

- [`hardware_relationships.py`](hardware_relationships.py): reference model.
- [`test_hardware_relationships.py`](test_hardware_relationships.py): tests, including negative controls and an integration with the merged #278 resolver.
- [`hardware-links.json`](hardware-links.json): synthetic fixture (catalog subjects from `tests/fixtures/planning/e02/hardware-catalog.json`).

## Two kinds of links, one per side of the boundary

| Kind | Collection | Key | Holds |
|---|---|---|---|
| Component link | `user_data` | tenant + device + slot | which component sits in which slot of one device, its observation, source claim and catalog subject id |
| Structural link | `hardware_catalog` | from subject + relation + to subject | `integrates` or `compatible_with` between products or revisions, with evidence; no tenant, device, slot or serial field |

## Component links

Each link is backed by an observation and keeps the source claim (source id, display name, identifiers, raw digest). Its `resolution_status` comes from the #278 resolution:

| Resolution | `resolution_status` | `catalog_subject_id` |
|---|---|---|
| resolved to an evidenced revision | `resolved` | the revision |
| resolved to a product or an unresolved revision | `partial` | that subject |
| `needs_review`, `unresolved_unknown` or anything else | `unmatched` | `null`; only the source claim is kept |

A resolution that names a subject missing from the catalog is refused: no product record is ever invented.

## Replace and remove history

A full snapshot of a device's components, applied in observed-time order:
- a new slot installs a link;
- a slot whose subject or claim changed ends the old link (`removed_at`, `replaced_by`) and installs a new one;
- a slot missing from the snapshot ends its link (`removed_at`, no `replaced_by`);
- an unchanged slot changes nothing.

Links are never deleted; `slot_history()` returns every link a slot has had. Two identical components in two slots are two links. A snapshot older than the last applied one is kept as late and does not change current state (see the historical observation model, #286).

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/data-model/hardware-relationships/
python3 -B docs/data-model/hardware-relationships/hardware_relationships.py
```

Synthetic and in memory. No database.
