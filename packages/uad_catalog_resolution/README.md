# uad_catalog_resolution: catalog identity resolution (UAD-E02-WP13-T01, #278)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Builds on the hardware catalog model (#239), the software catalog model (#241) and source provenance (#253).

Work-item path `packages/hardware-matching/catalog-identity-resolution` maps to this package (Python cannot import hyphenated folders). See [docs/planning/e02/catalog-resolution.md](../../docs/planning/e02/catalog-resolution.md).

## Input

An observation from `user_data`: `tenant_id`, `observation_id`, `raw_digest` (provenance link, #253), optional `display_name`, and `identifiers` as `{namespace, value}` in normalized form:

| Namespace | Form | Catalog source |
|---|---|---|
| `pci` | lowercase `vvvv:dddd[:ssss:ssss]` | hardware `identifiers` |
| `usb` | lowercase `vvvv:pppp` | hardware `identifiers` |
| `smbios_product` | `typeN:<manufacturer>|<product>` | hardware `identifiers` |
| `purl` | canonical PURL (`pkg:` + lowercase type) | software `packages` |

An identifier not in normalized form is listed in `rejected_inputs` and not used. Normalization belongs to the collectors and the identifier contracts (PCI identifiers, package identifiers).

## Normalized candidate set and decision

- Strong evidence: exact identifier match to a product, revision or release.
- Weak evidence: the display name equals a product title or governed alias (case-insensitive).

| Situation | `status` | `method` |
|---|---|---|
| One identifier subject; the name does not point only elsewhere | `resolved` (confidence 1.0) | `identifier_exact` |
| Identifiers point to several subjects | `needs_review` | `identifier_conflict` |
| Identifier and name point to different products | `needs_review` | `identifier_name_disagree` |
| Only name matches (one or many) | `needs_review` | `name_only` |
| No candidate | `unresolved_unknown` | `no_candidate` |

## Output (resolution record, stored with the observation in `user_data`)

`tenant_id`, `observation_id`, `raw_digest`, `status`, `subject_id`, `confidence`, `method`, `candidates` (each with subject, kind and evidence), `alternatives` (candidates not chosen), `rationale` (one line per step), `rejected_inputs`, `overrides`.

## Review and manual overrides

- `ReviewQueue` creates one item per unresolved observation, keyed by tenant and observation. Items are never merged by name.
- `apply_override()` needs `reviewer`, `reason`, `evidence`, `decided_at` and `decision` (`accept` with `subject_id`, `reject_all`, or `new_entry_requested`). Accepting a subject outside the candidate set needs `outside_candidates: true`. The override is appended to `overrides`; earlier overrides stay.
- The catalog is only read. Resolution never writes catalog records.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_catalog_resolution/
PYTHONPATH=packages python3 -B -c 'from uad_catalog_resolution import run_fixture; print(run_fixture("tests/fixtures/planning/e02/catalog-resolution.json") or "OK")'
```

Synthetic and in memory, using the merged synthetic catalog fixtures. No database, no fuzzy matching.
