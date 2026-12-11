# E14-11 Synthetic Search Index Fixtures (`UAD-E14-WP11-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP11-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP11-T01-ST01.md) (#1061),
enforcing the contract in `docs/architecture/contracts/e14-11-search-index.md`
against `database/search/index/verify_db_search_index.py`,
`database/search/index/search_index.sql`, and
`database/search/index/search_index_rollback.sql`.

## Files

- `cases.json`: Synthetic seed rows across all three data planes (`hardware_catalog`,
  `software_catalog`, `user_data`), explicit normalization golden cases, and
  expected-outcome search cases covering:
  - **Different tenants sharing tokens**: `tenant_alpha` and `tenant_beta` store
    identical and punctuation-variant tokens (`Shared-Token 42`, `shared.token/42`,
    `C++ Builder`, `C++/Builder`, `C++ Toolkit`, `ファンタジー OS`) across
    `user_data.device_identifiers`, `user_data.software_installations`, and
    `user_data.device_variables`; queries under `tenant_alpha`, `tenant_beta`,
    and `tenant_gamma` return strictly tenant-isolated results.
  - **Punctuation & NFKC normalization**: `C++ Builder`, `C++/Builder`,
    `C++ Toolkit`, `A.B.C`, `APEX-1`, `C++/CLI.Runtime`, `foo::bar--baz_1`,
    `ﬁle-server`, `ＴＯＫＥＮ＿４２`, and `Full‐Width Ｃ＋＋` exercise NFKC
    compatibility decomposition, ASCII-only lowercasing, and ASCII punctuation /
    whitespace collapse via `normalize_search_text`.
  - **Unsupported locale preservation**: non-ASCII characters (`ファンタジー OS`,
    `Über-cool`, `bïos`, `Тест-Сервис 2.0`, `한국어-Toolkit`, `İstanbul-Agent`)
    are preserved verbatim without locale-specific case folding or mangling.
  - **Data-plane scoping**: shared `hardware_catalog` and `software_catalog`
    indexes serve product, alias, and package lookups without `tenant_id`, while
    `user_data` indexes lead with `tenant_id` and preserve `FORCE ROW LEVEL SECURITY`.
- `negative-controls.json`: Synthetic negative controls covering:
  - **Tenant isolation negative controls (`tenant_isolation_negative`)**: unset
    `uad.tenant_id` (`""` or `NULL`), cross-tenant lookups, and unknown tenant
    UUIDs returning zero rows.
  - **Normalization negative controls (`normalization_negative`)**: assertions that
    unsupported locales are never silently mangled/folded, raw ASCII punctuation
    is not left uncollapsed, and blank/NULL inputs normalize to `""`.
  - **DDL & rollback contract mutations (`ddl_mutation`)**: mutated forward and
    rollback SQL verified to fail `verify_db_search_index.check_static`, plus
    verification that rollback keeps shared `pg_trgm`/`btree_gin` extensions.
  - **Plane boundary negative controls (`plane_boundary_negative`)**: ensuring
    catalog search indexes and catalog seed records never contain unit-specific
    fields (`tenant_id`, `device_id`, `serial_number`, `mac_address`).

All tenants, devices, identifiers, vendors, products, aliases, packages, and SQL
examples are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
