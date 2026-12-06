# Ingest Software Matching (`UAD-E12-WP10-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/ingest/matching/software/`](../../../../services/ingest/matching/software/).

## 1. Purpose

Match installation evidence to product/version/platform/package identities.
Unit identifiers stay tenant-side; the catalog is only read; and a same
display name across publishers or ecosystems is never merged into an
automatic link.

## 2. Matching rules

`SoftwareIngestMatcher.match(observation)`:

1. **Tenant-side split** — the catalog query is built from product-class fields
   only (`title`, `publisher_id`, `ecosystem`, `version`, `platform`,
   `package_id`) and checked with #726's forbidden-key scan. Serials, device,
   tenant, installation and user ids never leave the record.
2. **Exact product identity** — `(publisher_id, name, ecosystem)` or an
   explicit `product_id`. A shared display name across publishers or
   ecosystems therefore resolves to distinct products.
3. **Alias fallback** — an alias-only title match returns candidate products
   with `conflict: true` when several products share the name (never an
   automatic link).
4. **Version / platform / package** — the observed version resolves through
   #726 `resolve_version` (the package ecosystem maps to a version-comparison
   ecosystem, e.g. `flatpak` → `semver`).
5. **License** — `license_state` (`confirmed` / `unconfirmed`) is preserved,
   never forced.

## 3. Ecosystem distinction

flatpak, Debian and Windows records with an identical product title stay
distinct because their `ecosystem` (flatpak / deb / msi) differs.

## 4. Output

The result echoes `tenant_id` / `device_id` / `observation_id`,
`unit_identifiers` (tenant-side), then `product_id`, `version_id`, `build_id`,
`candidate_products`, `candidate_builds`, `conflict`, `license_state`,
`quality_state`, and a `match` block with the algorithm revisions.

## 5. Module loading

`matching_software.py` is a flat module (no `__init__.py`) loaded via
`sys.path` / `importlib` (with `sys.modules[spec.name] = module` before
`exec_module`), so a full-repo `pytest -q services/` never collides on a bare
`software` package name.

## 6. Synthetic verification

The fixture [`services/ingest/matching/software/matching-software-fixtures.json`](../../../../services/ingest/matching/software/matching-software-fixtures.json)
covers flatpak, Debian and Windows records with identical titles, a shared
display name (alias conflict), and an unconfirmed license, verified by
[`test_ingest_matching_software.py`](../../../../services/ingest/matching/software/test_ingest_matching_software.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/ingest/matching/software/ services/
```

## 7. Dependencies

- **#726 (Software version matching)** — `resolve_version` / `register_version` / `register_build`.
- **#724 (Software aliases)** — `match_alias`.
- **#857 (Canonical normalization)** — the observation this stage receives.
