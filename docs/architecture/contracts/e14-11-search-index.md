# E14-11: Search Index — Text and Identifier Indexing Scoped by Data Plane

Contract for `UAD-E14-WP11-T01` ([#1024](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1024)). Defines text and identifier search indexes scoped by data plane: shared `hardware_catalog`/`software_catalog` search for products and packages, and tenant-scoped `user_data` search with row-level security intact. Implementation: `database/search/index/search_index.sql` (target PostgreSQL 16), rollback `search_index_rollback.sql`, static/live verifier `verify_db_search_index.py`, test suite `test_db_search_index.py`, golden normalization fixture `fixtures/normalization-cases.json`.

## 1. Path mapping

The work-item deliverable path `db/search/index/` **maps to `database/search/index/`**. The repository convention forbids a top-level `db/` directory (enforced by the advisory pre-flight audit); all database artifacts live under `database/`. Tests assert that no top-level `db/` path exists.

## 2. Scope by data plane

| Plane | Tables indexed | Tenant scoping |
| --- | --- | --- |
| `hardware_catalog` | `vendors`, `products`, `aliases`, `identifiers` | none — shared product data, never units |
| `software_catalog` | `software_products`, `software_product_aliases`, `software_packages` | none — shared product data |
| `user_data` | `device_identifiers`, `software_installations`, `device_variables` | `tenant_id` is the **leading index column**; every table keeps its `FORCE ROW LEVEL SECURITY` policy from #1015 |

The search DDL never disables, drops or rewrites RLS; tenant isolation comes from the policies, the indexes merely serve tenant-scoped lookups. Catalog indexes never reference `tenant_id`.

## 3. Explicit text normalization

Every text search goes through `normalize_search_text(text)` — one identical `IMMUTABLE` SQL function per schema:

1. `normalize(..., NFKC)` — canonical compatibility decomposition (full-width `Ｃ＋＋` becomes `c++`, ligatures decompose).
2. ASCII-only lowercasing via `translate` — locale-independent, deterministic.
3. `regexp_replace('[[:punct:][:space:]]+', ' ', 'g')` — punctuation and whitespace collapse to single spaces.
4. `btrim` — leading/trailing whitespace removed.

**Unsupported locales are never silently mangled**: no locale-specific folding is attempted, and non-ASCII characters are preserved verbatim (e.g. `ファンタジー OS` → `ファンタジー os`). Golden cases (punctuation, dots, case, composed Latin, full-width, unsupported locale, blank) live in `fixtures/normalization-cases.json` and are checked by a Python mirror statically and by the SQL functions live.

## 4. Index inventory

Shared catalog search (trigram GIN on normalized text; B-tree identifier lookups):

| Index | Table |
| --- | --- |
| `vendors_search_trgm` | `hardware_catalog.vendors` |
| `products_search_trgm` | `hardware_catalog.products` |
| `aliases_search_trgm` | `hardware_catalog.aliases` |
| `identifiers_search_identifier_idx` | `hardware_catalog.identifiers` |
| `software_products_search_trgm` | `software_catalog.software_products` |
| `software_product_aliases_search_trgm` | `software_catalog.software_product_aliases` |
| `software_packages_search_trgm` | `software_catalog.software_packages` |
| `software_packages_search_identifier_idx` | `software_catalog.software_packages` |

Tenant-scoped user_data search (GIN trigram with `tenant_id` leading via `btree_gin`; identifier B-tree):

| Index | Table |
| --- | --- |
| `device_identifiers_search_trgm` | `user_data.device_identifiers` |
| `software_installations_search_trgm` | `user_data.software_installations` |
| `device_variables_search_identifier_idx` | `user_data.device_variables` |

Extensions: `pg_trgm`, `btree_gin` (created `IF NOT EXISTS`; the rollback drops indexes and functions but keeps the extensions as shared cluster infrastructure).

## 5. Acceptance behavior

- **Vendor and package aliases match with explicit normalization**: `"C++ Builder"` is found by the normalized term `c builder`, and `"C++ Toolkit"` by `c toolkit` — both via the trigram indexes (asserted live).
- **Tenant results stay isolated**: two tenants sharing the same identifier text each see exactly their own row, and an unset `uad.tenant_id` sees none (RLS).
- **Rollback** drops every index and every normalization function; static checks flag any missing piece.

## 6. Verification

Static (always run, no SQL):

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q database/search/index/
```

Live (PostgreSQL 16+, only when `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set; otherwise skipped, never reported as passed):

```sh
python3 database/search/index/verify_db_search_index.py --live
```

The live run applies the full database stack (#1014–#1020) plus this DDL on a disposable scratch database, re-checks every golden normalization case in SQL, and proves tenant isolation and vendor/package alias matching.
