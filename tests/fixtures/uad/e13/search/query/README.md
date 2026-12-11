# E13-12 Synthetic Search Query Fixtures (`UAD-E13-WP12-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP12-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP12-T01-ST01.md) (#995), enforcing the contract in `docs/architecture/contracts/e13-12-search-query.md` against `services/api/search/query/search_query.py` (`UAD-E13-WP12-T01`, #971).

## Files

- `cases.json`: Canonical synthetic cases (loadable via `search_query.load_fixture` and `search_query.index_from_fixture`) covering:
  - synthetic shared terms (`aurora 14 laptop`, `nimbus`) isolated strictly to the requested plane (`shared_catalog` vs `private_user_device`);
  - ambiguous queries (cross-type exact ties, vendor-prefix ties with `limit` truncation, multi-type inventory ties) and explicit disambiguation via `type:` or extra terms;
  - tenant access isolation (Tenant A vs Tenant B inventory separation, tenant mismatch 403, missing scope 403, collector device-only scoping and installation refusal);
  - query normalization (`NFKC`, ASCII-only case folding, non-ASCII preserved verbatim), bounds (`MAX_QUERY_LENGTH`, `RAW_LENGTH_CAP`, `MAX_TERMS`, `MIN_TERM_LENGTH`, `limit` range), and unsupported syntax refusals (`boolean_operator`, `unsupported_wildcard`, `unsupported_regex`, `unsupported_grouping`, `unsupported_fuzzy`, `unsupported_boost`, `unsupported_escape`, `unsupported_prefix_operator`, `unbalanced_quote`, `control_character`, `unknown_qualifier`, `type_not_on_plane`, `malformed_item`).
- `negative-controls.json`: Synthetic negative controls verifying cross-tenant count/ambiguity invariance, plane/unit-field/tenant load-time enforcement, per-type collector authorization, NFKC and raw-cap refusal without query echo, result projection allowlists, and reference-module mutation controls.

All catalog records, tenants, devices, installations, labels, and queries are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
